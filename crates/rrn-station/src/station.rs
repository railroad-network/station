//! Wiring: turn a data directory + passphrase into a running station.
//!
//! [`Station::open`] is the one place that assembles the pieces — load the
//! config, open the database, decrypt the wallet, spawn the [`core`](crate::core)
//! thread, bind the Unix socket and the peer TCP listener, and start the three
//! background loops (CLI server, peer gossip server, gossip client, settlement
//! timer). The `station` binary calls it; so does the in-process e2e test, which
//! is why `Station` hands back a [`CoreHandle`] and the injected [`Clock`] for
//! direct, deterministic control.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use rrn_identity::address::Address;
use rrn_identity::wallet::WalletContents;
use rrn_ledger::settlement::SettlementConfig;
use rrn_marketplace::search::SearchIndex;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use rrn_protocol::airtime::AirtimeBudget;
use rrn_protocol::transport::FrameTransport;
use tokio::sync::mpsc;

use crate::clock::Clock;
use crate::config::StationConfig;
use crate::core::{Core, CoreHandle};
use crate::dtn_loop::{DtnLoop, DtnOutbound};
use crate::storage::layout::{refuse_encrypted_artifacts_without_profile, Layout};
use crate::storage::volume;
use crate::{gossip, mdns, mobile_server, paired, server};

/// Bound on the outbound DTN wake channel. A wake signal is best-effort
/// — the durable record is the `dtn_pushes` table — so a full channel is dropped,
/// not blocked on: the periodic re-scan re-sends anything a dropped signal missed.
const DTN_OUTBOUND_QUEUE: usize = 256;

/// Wallet file name within the data dir.
pub const WALLET_FILE: &str = "wallet.rrnwallet";
/// SQLite database file name within the data dir.
pub const DB_FILE: &str = "station.db";
/// Unix socket file name within the data dir.
pub const SOCKET_FILE: &str = "station.sock";
/// Config file name within the data dir.
pub const CONFIG_FILE: &str = "config.toml";
/// Paired-mobiles list file name within the data dir.
pub const PAIRED_FILE: &str = "paired_mobiles.json";
/// Marketplace full-text index directory within the data dir.
///
/// A derived cache, not data: per ADR-0010 deleting this directory is a
/// supported repair, and the core rebuilds it from the log at startup.
pub const LISTING_INDEX_DIR: &str = "marketplace_index";

/// How many entries at the tail of the log have their signatures verified at
/// every start. The whole hash chain is checked every time; every signature is
/// checked when a backup is restored.
pub const STARTUP_SIGNATURE_TAIL: u64 = 1024;

/// The lock file in a directory a station process is using.
pub const LOCK_FILE: &str = "station.lock";

/// Exclusive use of a station directory by one process, until dropped. The
/// operating system releases it when the process ends, however it ends, so the
/// empty lock file is left in place and never needs cleaning up.
#[derive(Debug)]
pub struct DataDirLock {
    file: std::fs::File,
}

impl Drop for DataDirLock {
    fn drop(&mut self) {
        // Closing is not enough: a child that another thread is starting holds
        // a copy of the file, and with it the lock, until it execs.
        let _ = self.file.unlock();
    }
}

impl DataDirLock {
    /// Takes the lock on `dir`. Fails, naming `dir`, when another process is
    /// using it, and when the disk cannot lock files.
    pub fn acquire(dir: &Path) -> Result<Self> {
        let path = dir.join(LOCK_FILE);
        let mut options = std::fs::OpenOptions::new();
        options.create(true).truncate(false).write(true);
        #[cfg(unix)]
        {
            // Another user who can open the file can hold its lock.
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        let in_use = || {
            anyhow::anyhow!(
                "another station process is using {}; stop it first",
                dir.display()
            )
        };
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(in_use()),
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(e).with_context(|| {
                    format!(
                        "lock {}: a station directory must be on a disk that supports \
                         file locks",
                        path.display()
                    )
                })
            }
        }
        if pre_lock_daemon_live(dir) {
            return Err(in_use());
        }
        Ok(Self { file })
    }
}

/// Whether a station from a release that took no lock is serving on the socket
/// in `boot_dir`. A socket file nothing listens on, left by a crash, does not
/// count.
fn pre_lock_daemon_live(boot_dir: &Path) -> bool {
    let socket = boot_dir.join(SOCKET_FILE);
    #[cfg(unix)]
    {
        socket.exists() && std::os::unix::net::UnixStream::connect(&socket).is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = socket;
        false
    }
}

fn refuse_plaintext_dir_without_wallet(data_dir: &Path, config: &StationConfig) -> Result<()> {
    let wallet_path = data_dir.join(WALLET_FILE);
    if config.storage.at_rest != crate::config::AtRestProfile::Plaintext
        || wallet_path
            .try_exists()
            .with_context(|| format!("look for {}", wallet_path.display()))?
    {
        return Ok(());
    }
    crate::backup::refuse_interrupted_restore(data_dir)?;
    anyhow::bail!(
        "no wallet at {}: run `station init` first",
        wallet_path.display()
    )
}

fn verify_log_at_startup(db: &Database) -> Result<()> {
    let started = std::time::Instant::now();
    let log = AppendLog::new(db);
    let entries = log
        .verify_chain()
        .and_then(|entries| {
            log.verify_tail_signatures(STARTUP_SIGNATURE_TAIL)?;
            Ok(entries)
        })
        .context(
            "the log does not verify; refusing to serve a ledger that may be tampered or \
             corrupted — restore from a backup or a replica",
        )?;
    tracing::info!(
        entries,
        elapsed_ms = started.elapsed().as_millis() as u64,
        "verified the log"
    );
    Ok(())
}

/// The directories whose volumes the station in `data_dir` writes to, for a
/// start that failed before it could say.
pub fn volumes_of(data_dir: &Path) -> Vec<PathBuf> {
    crate::storage::admin::load_config(data_dir)
        .and_then(|config| Layout::resolve(data_dir, &config))
        .map_or_else(|_| vec![data_dir.to_path_buf()], |layout| volumes(&layout))
}

/// The directories whose volumes a station writes to, the ledger's last.
fn volumes(layout: &Layout) -> Vec<PathBuf> {
    let mut dirs = vec![layout.boot_dir().to_path_buf()];
    // A config may keep the container, a sparse file, on yet another volume.
    if layout.is_encrypted() {
        dirs.extend(layout.container_path().parent().map(Path::to_path_buf));
    }
    dirs.push(layout.state_dir().to_path_buf());
    dirs
}

/// Inputs needed to bring a station up.
pub struct StationParams {
    /// The station's data directory (wallet, db, socket, config live here).
    pub data_dir: PathBuf,
    /// Passphrase that decrypts the wallet.
    pub passphrase: String,
    /// The clock the station (and its settlement timer) reads. Use
    /// [`Clock::system`] in production, [`Clock::manual`] in tests.
    pub clock: Clock,
}

/// A running station and the handles needed to drive or stop it.
pub struct Station {
    core: CoreHandle,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    socket_path: PathBuf,
    address: String,
    peer_addr: SocketAddr,
    mobile_addr: SocketAddr,
    clock: Clock,
    config: StationConfig,
    _data_dir_lock: DataDirLock,
    _state_dir_lock: Option<DataDirLock>,
}

impl Station {
    /// Bootstraps a fresh data directory: generates an identity, writes the
    /// encrypted wallet, initializes the database, and writes a default config.
    /// Returns the new identity's address. Errors if a wallet already exists.
    pub fn init(data_dir: &Path, passphrase: &str) -> Result<Address> {
        crate::fsutil::create_private_dir_all(data_dir)
            .with_context(|| format!("create data dir {}", data_dir.display()))?;
        let _lock = DataDirLock::acquire(data_dir)?;

        let wallet_path = data_dir.join(WALLET_FILE);
        if wallet_path.exists() {
            anyhow::bail!("a wallet already exists at {}", wallet_path.display());
        }

        // `init` bootstraps a *plaintext* station. If a config here already selects
        // the encrypted profile, writing a plaintext wallet + DB onto this
        // (unencrypted boot) dir would be exactly the leak the profile prevents —
        // refuse, and point at the real path (init plaintext elsewhere, then
        // `encrypt-in-place`).
        let config_path = data_dir.join(CONFIG_FILE);
        let cfg = crate::storage::admin::load_config(data_dir).context("load config")?;
        refuse_encrypted_artifacts_without_profile(data_dir, &cfg)?;
        if cfg.storage.at_rest == crate::config::AtRestProfile::Encrypted {
            anyhow::bail!(
                "{} selects the encrypted at-rest profile; `station init` only bootstraps a \
                 plaintext station. Initialise a plaintext station and run \
                 `station encrypt-in-place` to migrate (ADR-0024).",
                config_path.display()
            );
        }

        let wallet = WalletContents::create_new();
        let address = wallet.address;
        wallet
            .save_to_file(&wallet_path, passphrase)
            .context("write wallet")?;

        // Create + migrate the database file.
        let db = Database::open(&data_dir.join(DB_FILE)).context("open database")?;
        migrations::run(&db).context("run migrations")?;

        // Write a default config if none exists yet.
        StationConfig::load_or_create(&data_dir.join(CONFIG_FILE)).context("write config")?;

        Ok(address)
    }

    /// Opens an already-initialized data directory and starts all background
    /// tasks on the current Tokio runtime.
    pub async fn open(params: StationParams) -> Result<Station> {
        let data_dir = params.data_dir;
        // The `--data-dir` is the (unencrypted) boot dir; `config.toml` always lives
        // here so a locked node can read it.
        let config = crate::storage::admin::load_config(&data_dir).context("load config")?;
        refuse_encrypted_artifacts_without_profile(&data_dir, &config)?;
        refuse_plaintext_dir_without_wallet(&data_dir, &config)?;
        let data_dir_lock = DataDirLock::acquire(&data_dir)?;
        let config_path = data_dir.join(CONFIG_FILE);
        if !config_path.exists() {
            config.save(&config_path).context("write config")?;
        }

        // Single-writer discipline (ADR-0020 §1/§7): a writer never pulls, so a
        // writer configured with peers is a misconfiguration — refuse fast with a
        // message that names the fix, rather than silently ignoring the peers and
        // leaving the operator to think the second box is replicating. This is the
        // same appliance posture as the sidecar version pin and the config bails
        // below.
        if let Err(msg) = config.check_role_peers() {
            anyhow::bail!("config: {msg}");
        }

        // Resolve the two-root layout. Under the plaintext profile both roots are the
        // flat data dir (today's behavior); under the encrypted profile the state dir
        // is the container's mount point.
        let layout = Layout::resolve(&data_dir, &config).context("resolve storage layout")?;

        // Encrypted-profile **mount guard** (ADR-0024): refuse to touch any file
        // unless the state dir is a *live* `dm-crypt` mount. Otherwise a mis-ordered
        // restart (daemon up before the volume is unlocked) would create a fresh
        // plaintext `station.db`, wallet, adapter identity, and index on the
        // unencrypted root and serve them.
        if layout.is_encrypted()
            && !volume::state_dir_is_crypt_mount(layout.state_dir(), &layout.mapping_name())?
        {
            anyhow::bail!(
                "the encrypted state volume is not mounted at {} (expected the dm-crypt mapping \
                 {}) — run `station unlock` to perform the boot ceremony first (ADR-0024)",
                layout.state_dir().display(),
                layout.mapping_name()
            );
        }

        // Refuse to serve if plaintext originals remain on the (unencrypted) boot dir:
        // an `encrypt-in-place` that crashed after flipping the config but before the
        // secure-erase would otherwise leave the whole ledger and wallet in the clear
        // beside a mounted encrypted volume, silently voiding the brick property
        // (ADR-0024). Fail closed until the operator shreds them.
        if layout.is_encrypted() {
            let leftovers = crate::storage::admin::boot_dir_plaintext_leftovers(layout.boot_dir());
            if !leftovers.is_empty() {
                let names = leftovers
                    .iter()
                    .map(|p| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::bail!(
                    "plaintext station files remain on the unencrypted boot dir {} — an \
                     `encrypt-in-place` was interrupted after the encrypted copy was verified but \
                     before the originals were erased. The mounted volume is authoritative; \
                     securely erase these leftovers (e.g. `shred -u`) before starting: {}",
                    layout.boot_dir().display(),
                    names
                );
            }
        }

        let state_dir_lock = layout
            .is_encrypted()
            .then(|| DataDirLock::acquire(layout.state_dir()))
            .transpose()?;

        crate::backup::refuse_interrupted_restore(layout.state_dir())?;

        for dir in [layout.boot_dir(), layout.state_dir()] {
            if crate::fsutil::tighten_dir(dir)
                .with_context(|| format!("narrow the mode of {}", dir.display()))?
            {
                tracing::warn!(
                    dir = %dir.display(),
                    "the directory was readable by other users; narrowed it to 0700"
                );
            }
        }

        let db = Database::open(&layout.db_path()).context("open database")?;
        migrations::run(&db).context("run migrations")?;
        verify_log_at_startup(&db)?;
        let now = params.clock.now();
        for warning in crate::trouble::standing(&db, now, config.network.role, &volumes(&layout)) {
            tracing::warn!("{warning}");
        }

        let wallet = WalletContents::load_from_file(&layout.wallet_path(), &params.passphrase)
            .context("open wallet (wrong passphrase, or run `station init` first)")?;
        let address = wallet.address.to_string();

        // A `window_seconds` override collapses every tier to one window (the
        // demo/test knob); otherwise each tier keeps its own configured window.
        let settlement = match config.settlement.window_seconds {
            Some(window) => SettlementConfig::uniform(window),
            None => SettlementConfig {
                tier1_window_seconds: config.settlement.tier1_window_seconds,
                tier2_window_seconds: config.settlement.tier2_window_seconds,
                reopened_at: None,
            },
        };
        for warning in crate::config::window_warnings(&settlement) {
            tracing::warn!("{warning}");
        }
        let paired =
            paired::PairedMobiles::load(layout.state_dir()).context("load paired mobiles")?;

        // The marketplace index. Failing to open it must not keep the
        // station down — it is a cache the core rebuilds from the log anyway — so
        // fall back to an in-memory index, which costs this run's browse nothing
        // and simply does not survive a restart.
        let index_dir = layout.index_dir();
        let listings = match SearchIndex::open(&index_dir) {
            Ok(index) => index,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    dir = %index_dir.display(),
                    "could not open the marketplace index; using an in-memory one for this run"
                );
                SearchIndex::in_memory()
            }
        }
        .with_refresh_interval(config.timers.reputation_refresh_interval_secs);

        if config.limits.member_write_burst_bytes == 0
            || config.limits.member_write_bytes_per_day == 0
        {
            anyhow::bail!(
                "config: [limits] member_write_burst_bytes and member_write_bytes_per_day must \
                 both be > 0"
            );
        }
        // The floor is "how far below zero", so it must not be positive — a
        // positive value would silently refuse every payment from members whose
        // projected balance sits below it (ADR-0018).
        if config.credit.debt_floor_centi > 0 {
            anyhow::bail!(
                "config: [credit] debt_floor_centi must be <= 0 (got {})",
                config.credit.debt_floor_centi
            );
        }
        // Certificate parameters (ADR-0021). The cap is hard-bounded to the
        // Tier-2 single-transaction ceiling (§1: offline trade is Tier-1/2
        // commerce, not exceptional transfers); a cap above the debt-floor
        // magnitude is unreachable at zero balance, so it only warns.
        if config.credit.cert_validity_seconds <= 0 {
            anyhow::bail!(
                "config: [credit] cert_validity_seconds must be > 0 (got {})",
                config.credit.cert_validity_seconds
            );
        }
        if config.credit.cert_delivery_grace_seconds < 0 {
            anyhow::bail!(
                "config: [credit] cert_delivery_grace_seconds must be >= 0 (got {})",
                config.credit.cert_delivery_grace_seconds
            );
        }
        if config.credit.cert_max_cap_centi <= 0 {
            anyhow::bail!(
                "config: [credit] cert_max_cap_centi must be > 0 (got {})",
                config.credit.cert_max_cap_centi
            );
        }
        // A cap of exactly TIER_3_FLOOR_CENTI is already a Tier-3 (blocked) amount
        // — the Tier-2 band is half-open (`magnitude < TIER_3_FLOOR_CENTI`, see
        // `tier::tier_floor`), so the ceiling is strict.
        if config.credit.cert_max_cap_centi >= rrn_ledger::tier::TIER_3_FLOOR_CENTI {
            anyhow::bail!(
                "config: [credit] cert_max_cap_centi must be < the Tier-3 floor of {} \
                 centicommons (ADR-0021 §1: certificates are Tier-1/2 commerce, not \
                 exceptional transfers); got {}",
                rrn_ledger::tier::TIER_3_FLOOR_CENTI,
                config.credit.cert_max_cap_centi
            );
        }
        if config.credit.cert_max_outstanding == 0 {
            anyhow::bail!(
                "config: [credit] cert_max_outstanding must be >= 1 (0 refuses every \
                 certificate request)"
            );
        }
        if config.credit.cert_max_cap_centi > config.credit.debt_floor_centi.saturating_abs() {
            tracing::warn!(
                cert_max_cap_centi = config.credit.cert_max_cap_centi,
                debt_floor_centi = config.credit.debt_floor_centi,
                "config: [credit] cert_max_cap_centi exceeds the debt-floor magnitude; a \
                 member at zero balance cannot reserve a full certificate at this cap"
            );
        }
        let credit = rrn_ledger::credit::CreditConfig {
            debt_floor_centi: config.credit.debt_floor_centi,
            cert_validity_seconds: config.credit.cert_validity_seconds,
            cert_max_cap_centi: config.credit.cert_max_cap_centi,
            cert_delivery_grace_seconds: config.credit.cert_delivery_grace_seconds,
            cert_max_outstanding: config.credit.cert_max_outstanding,
        };

        // Shared, in-memory connectivity snapshot for the `status` RPC's
        // degradation-legibility block: the gossip loop writes per-peer
        // reachability, the mobile-bind path below marks it bound, and
        // the status handler reads it. Purely derived — no signed/persisted state.
        let connectivity = Arc::new(gossip::ConnectivityState::new(
            config.peers.list.clone(),
            config.mobile.listen.clone(),
            config.mobile.advertise,
        ));

        // Outbound DTN wake channel: created only when a DTN transport
        // will actually run (`[sidecar]` on *and* `[lora] adapter_script` set), so
        // the `dtn_push` RPC refuses rather than queue a push nothing will drain.
        // The `Sender` goes into the core; the `Receiver` into the DTN loop below.
        let dtn_enabled = config.sidecar.enabled && config.lora.adapter_script.is_some();
        let (dtn_tx, dtn_rx) = mpsc::channel::<DtnOutbound>(DTN_OUTBOUND_QUEUE);
        let mut dtn_rx = if dtn_enabled { Some(dtn_rx) } else { None };

        let tcp = TcpListener::bind(&config.network.listen)
            .await
            .with_context(|| format!("bind peer listener on {}", config.network.listen))?;
        let peer_addr = tcp.local_addr().context("peer listener address")?;
        let mobile_listener = TcpListener::bind(&config.mobile.listen)
            .await
            .with_context(|| {
                format!(
                    "bind mobile listener on {} ([mobile] listen)",
                    config.mobile.listen
                )
            })?;
        let mobile_addr = mobile_listener
            .local_addr()
            .context("mobile listener address")?;

        let mut core_builder = Core::new(
            db,
            wallet,
            settlement,
            credit,
            params.clock.clone(),
            paired,
            listings,
        )
        .with_receipt_retention_secs(config.dtn.receipt_retention_secs as i64)
        .with_write_limits(config.limits.write_limits())
        .with_connectivity(connectivity.clone())
        .with_backup_record(data_dir.join(crate::backup::LAST_BACKUP_FILE))
        .with_role(config.network.role)
        .with_restore_review(layout.state_dir().to_path_buf())
        .with_volumes(volumes(&layout));
        if crate::restore_review::is_pending(layout.state_dir()) {
            tracing::warn!(
                "restored from a backup and not yet reviewed: phones, radio, SMS and carried \
                 deliveries are refused until the operator runs `station restore-review --confirm`"
            );
        }
        if dtn_enabled {
            core_builder = core_builder.with_dtn_outbound(dtn_tx);
        }
        let core = core_builder.spawn();

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::new();

        // CLI Unix-socket server. The socket lives on the boot dir so the operator
        // can reach the daemon (and a locked, pre-unlock one) without the container.
        let socket_path = layout.socket_path();
        let unix = server::bind(&socket_path).context("bind unix socket")?;
        tracing::info!(socket = %socket_path.display(), "Listening on Unix socket");
        tasks.push(tokio::spawn(server::serve(
            unix,
            core.clone(),
            shutdown_rx.clone(),
        )));

        // Peer TCP listener. Both roles *serve* the peer port so a replica can
        // pull the chain from a writer (ADR-0020 §7) — it is a read-only surface
        // (handshake / log_tail / log_range), gated to loopback and
        // `[network] replicas`.
        tracing::info!(listen = %config.network.listen, "Listening for peers");
        // The chain is served only to loopback and the configured replicas
        // (ADR-0020 Clarification 2026-10-14). A non-loopback bind with no
        // replicas listed is almost certainly a missing setting.
        let replicas = config.network.replicas.clone();
        let bound_loopback = peer_addr.ip().to_canonical().is_loopback();
        if !bound_loopback && replicas.is_empty() {
            tracing::warn!(
                listen = %config.network.listen,
                "the peer port is bound beyond loopback but [network] replicas is empty — \
                 it serves the chain to loopback only; list each replica's address there"
            );
        } else if !replicas.is_empty() {
            tracing::info!(
                ?replicas,
                "serving the chain to loopback and these replicas"
            );
        }
        tasks.push(tokio::spawn(gossip::serve_peers(
            tcp,
            core.clone(),
            Arc::new(gossip::PeerGate::new(replicas)),
            shutdown_rx.clone(),
        )));

        // The gossip *client* (the pull loop) runs only on a replica: a writer
        // never pulls (ADR-0020 §1/§7). A writer's peer list is empty by
        // construction (`check_role_peers` above), so there is nothing to pull;
        // a replica with an empty list starts but warns, since it will never
        // receive anything.
        match config.network.role {
            crate::config::StationRole::Replica => {
                if config.peers.list.is_empty() {
                    tracing::warn!(
                        "this station is a read-replica but [peers] list is empty — it will \
                         never receive the writer's chain; add the writer's peer address"
                    );
                }
                let peers = Arc::new(config.peers.list.clone());
                tasks.push(tokio::spawn(gossip::gossip_loop(
                    Duration::from_secs(config.timers.gossip_interval_secs.max(1)),
                    peers,
                    address.clone(),
                    core.clone(),
                    connectivity.clone(),
                    params.clock.clone(),
                    shutdown_rx.clone(),
                )));
            }
            crate::config::StationRole::Writer => {
                tracing::info!(
                    "role=writer: serving the peer port but never pulling (ADR-0020 §7)"
                );
            }
        }

        tracing::info!(listen = %config.mobile.listen, "Listening for mobiles");
        connectivity
            .mobile_bound
            .store(true, std::sync::atomic::Ordering::Relaxed);
        tasks.push(tokio::spawn(mobile_server::serve(
            mobile_listener,
            core.clone(),
            std::time::Duration::from_secs(config.mobile.subscribe_hold_secs),
            shutdown_rx.clone(),
        )));

        // Local-network advertisement, so a mobile can find this station
        // without being told an IP address.
        //
        // Best-effort by design: a station that cannot advertise — no
        // multicast-capable interface, a locked-down network, another daemon
        // holding the mDNS port — is still perfectly usable by a mobile that is
        // pointed at it by hand, which is why the mobile keeps a manual-add
        // path. So a failure here warns and carries on rather than refusing to
        // bring the station up.
        if config.mobile.advertise {
            let name = config
                .mobile
                .name
                .clone()
                .unwrap_or_else(|| mdns::station_name(&address));
            match mdns::advertise(&config.mobile.listen, &name, &address) {
                Ok(ad) => {
                    tracing::info!(
                        name = %name,
                        listen = %config.mobile.listen,
                        "Advertising on the local network"
                    );
                    tasks.push(tokio::spawn(mdns::serve(ad, shutdown_rx.clone())));
                }
                Err(e) => tracing::warn!(error = %e, "not advertising on the local network"),
            }
        }

        // Airtime-budget sanity: a frame must fit the framing header and
        // the burst bucket, and the rates must be finite and non-negative — else
        // the pacer would refuse every frame (silent starvation) or misbehave.
        if config.lora.adapter_script.is_some() {
            let header = rrn_protocol::framing::HEADER_LEN;
            if config.lora.frame_bytes <= header {
                anyhow::bail!(
                    "config: [lora] frame_bytes must be > the {header}-byte framing header (got {})",
                    config.lora.frame_bytes
                );
            }
            if config.lora.frame_bytes > config.lora.burst_bytes as usize {
                anyhow::bail!(
                    "config: [lora] frame_bytes ({}) must be <= burst_bytes ({}), or every full \
                     frame is refused by the airtime bucket",
                    config.lora.frame_bytes,
                    config.lora.burst_bytes
                );
            }
            let usable = |n: f64| n.is_finite() && n > 0.0;
            for (key, set) in [
                ("raw_bytes_per_sec", config.lora.raw_bytes_per_sec),
                ("duty_cycle_percent", config.lora.duty_cycle_percent),
            ] {
                if let Some(value) = set.filter(|&n| !usable(n)) {
                    anyhow::bail!("config: [lora] {key} must be finite and positive (got {value})");
                }
            }
            if !usable(config.lora.budget().sustained_bytes_per_sec) {
                anyhow::bail!(
                    "config: [lora.rnode] spreading_factor, bandwidth_hz and coding_rate give no \
                     pace; set values the radio accepts"
                );
            }
        }

        // A duty cycle becomes the radio's own airtime limit. The radio reads
        // one below 0.01 % as no limit, and Reticulum refuses one above 100 %.
        if let Some(duty) = config.lora.duty_cycle_percent {
            if config.lora.rnode.is_some() && !(0.01..=100.0).contains(&duty) {
                anyhow::bail!(
                    "config: [lora] duty_cycle_percent must be between 0.01 and 100 with a radio \
                     configured (got {duty})"
                );
            }
        }

        // Supervised Reticulum sidecar (ADR-0013). Off unless the
        // operator opts in; when on, it runs `rnsd` as an appliance-style managed
        // child. A carrier only — its failures degrade to "sidecar unavailable"
        // inside the supervisor and never keep the station down.
        if config.sidecar.enabled {
            let config_dir = config
                .sidecar
                .config_dir
                .clone()
                .map(PathBuf::from)
                .unwrap_or_else(|| layout.reticulum_dir());
            let sidecar_cfg = crate::sidecar::SidecarConfig {
                rnsd_path: PathBuf::from(&config.sidecar.rnsd_path),
                config_dir,
                pinned_version: config.sidecar.pinned_version.clone(),
                allow_version_drift: config.sidecar.allow_version_drift,
                restart_backoff: Duration::from_secs(config.sidecar.restart_backoff_secs.max(1)),
                tcp_listen: config.sidecar.tcp_listen.clone(),
                tcp_peers: config.sidecar.tcp_peers.clone(),
                lora: config.lora.clone(),
                shutdown_grace: Duration::from_secs(crate::sidecar::SHUTDOWN_GRACE_SECS),
                env: crate::sidecar::ChildEnv::inherit(),
            };
            tracing::info!(
                rnsd = %config.sidecar.rnsd_path,
                pinned = %config.sidecar.pinned_version,
                "Starting the supervised Reticulum sidecar"
            );
            tasks.push(tokio::spawn(crate::sidecar::supervise(
                sidecar_cfg,
                connectivity.clone(),
                shutdown_rx.clone(),
            )));

            // Reticulum DTN transport (ADR-0026 §3): when an adapter
            // script is configured, spawn the supervised Python LXMF adapter and
            // run the DtnSyncer over it — receiving deliveries, ingesting them, and
            // returning sealed answers, paced to the [lora] airtime budget. Only
            // with a live `rnsd` + adapter does this carry traffic; failure to
            // spawn is a connectivity event, never fatal.
            if let Some(script) = config.lora.adapter_script.clone() {
                let reticulum_dir = config
                    .sidecar
                    .config_dir
                    .clone()
                    .map(PathBuf::from)
                    .unwrap_or_else(|| layout.reticulum_dir());
                let adapter_cfg = crate::reticulum::AdapterConfig {
                    python: PathBuf::from(&config.lora.adapter_python),
                    script: PathBuf::from(script),
                    config_dir: reticulum_dir.clone(),
                    identity_path: reticulum_dir.join("adapter.identity"),
                    max_frame_bytes: config.lora.frame_bytes,
                    sustained_bytes_per_sec: Some(
                        config.lora.budget().sustained_bytes_per_sec as u32,
                    ),
                    env: crate::sidecar::ChildEnv::inherit(),
                };
                // The loop waits for the sidecar to be `Running` before spawning
                // the adapter (which attaches to `rnsd`'s shared instance and would
                // fail before `rnsd` is up), and re-spawns it with backoff on exit
                // — so an `rnsd` restart, or a wedged adapter, self-heals.
                // The outbound receiver (Some iff `dtn_enabled`, which is exactly
                // this branch) rides into the loop, held stable across adapter
                // re-spawns so a push queued while an adapter is down is not lost.
                let outbound = dtn_rx
                    .take()
                    .expect("dtn_rx present when adapter configured");
                tasks.push(tokio::spawn(reticulum_dtn_loop(
                    adapter_cfg,
                    config.lora.budget(),
                    config.lora.push_ttl_secs,
                    config.lora.push_rescan_secs,
                    core.clone(),
                    connectivity.clone(),
                    params.clock.clone(),
                    outbound,
                    shutdown_rx.clone(),
                )));
            }
        }

        // SMS carrier: the wire codec, the [`crate::sms`] seam + relay
        // engine, and the [`sms_gateway_loop`] bridge all ship here — but the
        // modem/HTTP-provider backend that drives them is not yet wired. An enabled `[sms]`
        // without that backend is therefore supervised-but-idle, mirroring
        // `[sidecar]` enabled without `[lora] adapter_script`; log the state so the
        // operator sees it rather than silence.
        if config.sms.enabled {
            if config.sms.max_parts_per_message == 0 {
                anyhow::bail!("config: [sms] max_parts_per_message must be >= 1 (got 0)");
            }
            match config.sms.station_msisdn.as_deref() {
                Some(msisdn) if rrn_protocol::binding::valid_msisdn(msisdn) => tracing::info!(
                    station_msisdn = msisdn,
                    allowed_senders = ?config.sms.allowed_senders,
                    "SMS carrier enabled; awaiting a gateway backend (the modem gateway is not yet wired)"
                ),
                Some(bad) => anyhow::bail!(
                    "config: [sms] station_msisdn is not valid E.164 (got {bad:?}); \
                     expected +<8..15 digits>"
                ),
                None => tracing::warn!(
                    "SMS carrier enabled but [sms] station_msisdn is unset; \
                     set it before a gateway backend is wired"
                ),
            }
        }

        // Log-appending sweep timers run only on a writer (ADR-0020 §1/§7): each
        // of these admits station-signed records (settlement/cancellation,
        // listing/inquiry expiry, contract charges, governance enactment, dispute
        // resolution) at the front door. A replica admits nothing.
        if config.network.role.admits() {
            // Settlement sweep timer.
            tasks.push(tokio::spawn(sweep_timer(
                Duration::from_secs(config.timers.sweep_interval_secs.max(1)),
                core.clone(),
                shutdown_rx.clone(),
            )));

            // Listing expiry sweep timer.
            tasks.push(tokio::spawn(listing_expiry_timer(
                Duration::from_secs(config.timers.listing_expiry_interval_secs.max(1)),
                core.clone(),
                shutdown_rx.clone(),
            )));

            // Inquiry expiry sweep timer.
            tasks.push(tokio::spawn(inquiry_expiry_timer(
                Duration::from_secs(config.timers.inquiry_expiry_interval_secs.max(1)),
                core.clone(),
                shutdown_rx.clone(),
            )));

            // Service-contract charge sweep timer.
            tasks.push(tokio::spawn(contract_charge_timer(
                Duration::from_secs(config.timers.contract_charge_interval_secs.max(1)),
                core.clone(),
                shutdown_rx.clone(),
            )));

            // Governance-enactment sweep timer.
            tasks.push(tokio::spawn(governance_implementation_timer(
                Duration::from_secs(config.timers.governance_implementation_interval_secs.max(1)),
                core.clone(),
                shutdown_rx.clone(),
            )));

            // Dispute-resolution sweep timer.
            tasks.push(tokio::spawn(dispute_resolution_timer(
                Duration::from_secs(config.timers.dispute_resolution_interval_secs.max(1)),
                core.clone(),
                shutdown_rx.clone(),
            )));
        } else {
            tracing::info!(
                "role=replica: settlement/expiry/contract/governance/dispute sweep timers are \
                 not spawned; this state is re-derived from the writer's chain (ADR-0018)"
            );
        }

        // Reputation snapshot refresh timer — a *cache* rebuild (ADR-0009), not a
        // log append, so it runs on both roles: a replica keeps its reputation
        // snapshot warm off the chain it replicates.
        tasks.push(tokio::spawn(reputation_refresh_timer(
            Duration::from_secs(config.timers.reputation_refresh_interval_secs.max(1)),
            core.clone(),
            shutdown_rx.clone(),
        )));

        // DTN receipt-delivery prune timer — local receipt-table
        // maintenance, not a log append; harmless on a replica (which holds none)
        // and correct on a writer.
        tasks.push(tokio::spawn(dtn_prune_timer(
            Duration::from_secs(config.timers.dtn_prune_interval_secs.max(1)),
            core.clone(),
            shutdown_rx.clone(),
        )));

        Ok(Station {
            core,
            shutdown_tx,
            tasks,
            socket_path,
            address,
            peer_addr,
            mobile_addr,
            clock: params.clock,
            config,
            _data_dir_lock: data_dir_lock,
            _state_dir_lock: state_dir_lock,
        })
    }

    /// A handle to the core, for in-process drivers (the e2e test).
    pub fn core(&self) -> CoreHandle {
        self.core.clone()
    }

    /// The path to this station's CLI Unix socket.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// This station's own `rrn1…` address.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The address the peer listener bound. It differs from `[network] listen`
    /// when that names port 0.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// The address the mobile listener bound. It differs from `[mobile] listen`
    /// when that names port 0.
    pub fn mobile_addr(&self) -> SocketAddr {
        self.mobile_addr
    }

    /// The clock this station reads (clone to advance it in tests).
    pub fn clock(&self) -> Clock {
        self.clock.clone()
    }

    /// The loaded config.
    pub fn config(&self) -> &StationConfig {
        &self.config
    }

    /// Forces an immediate settlement sweep; returns the number settled. Used by
    /// the e2e test for deterministic settlement without waiting on the timer.
    pub async fn sweep(&self) -> usize {
        self.core.sweep().await
    }

    /// Forces an immediate reputation-snapshot refresh; returns the number of
    /// identities refreshed. Lets a driver refresh deterministically without
    /// waiting on the hourly timer.
    pub async fn refresh_reputation(&self) -> usize {
        self.core.refresh_reputation().await
    }

    /// Forces an immediate listing-expiry sweep; returns the number closed. Lets
    /// a driver advance the clock past an expiry and see the close record
    /// written without waiting on the timer.
    pub async fn expire_listings(&self) -> usize {
        self.core.expire_listings().await
    }

    /// Forces an immediate service-contract charge sweep; returns the number of
    /// charge records appended. Lets a driver advance the clock past a period and
    /// see the direct debit taken without waiting on the timer.
    pub async fn charge_contracts(&self) -> usize {
        self.core.charge_contracts().await
    }

    /// Forces an immediate governance-enactment sweep; returns the number of
    /// proposals put into force. Lets a driver advance the clock past an
    /// implementation delay and see the enactment recorded without waiting on the
    /// hourly timer.
    pub async fn enact_governance(&self) -> usize {
        self.core.enact_governance().await
    }

    /// Forces an immediate dispute-resolution sweep; returns the number of
    /// disputes given a terminal outcome. Lets a driver advance the clock past a
    /// jury's majority (or a window's close) and see the outcome enacted without
    /// waiting on the hourly timer.
    pub async fn resolve_disputes(&self) -> usize {
        self.core.resolve_disputes().await
    }

    /// Forces an immediate DTN receipt-delivery prune sweep; returns the number of
    /// rows removed. Lets a driver advance the clock past a receipt's retention and
    /// see the row reclaimed without waiting on the timer.
    pub async fn prune_receipts(&self) -> usize {
        self.core.prune_receipts().await
    }

    /// Signals all tasks to stop, stops the core thread, awaits the tasks, and
    /// removes the socket file. Idempotent-ish: safe to call once.
    pub async fn shutdown(mut self) {
        tracing::info!("Shutting down");
        let _ = self.shutdown_tx.send(true);
        self.core.shutdown();
        for task in self.tasks.drain(..) {
            let _ = task.await;
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

/// The SMS gateway bridge: drives an [`crate::sms::SmsRelay`] over a real
/// [`crate::sms::SmsGateway`] the way [`run_dtn_syncer`] drives the Reticulum
/// carrier. Each second it polls inbound texts, ingests each completed delivery
/// through the core's front door, and queues the sealed answers back over
/// SMS — paced money-first. Ingest stays the core's job (ADR-0020 single writer);
/// this only carries bytes. Never fatal to the daemon.
///
/// The log-derived sender registry (consulted only in `"paired"` mode) reads every
/// SMS binding on the log, so it is **cached and refreshed only when the log
/// grows** — the loop checks the cheap `log_tail` each tick and re-derives the
/// registry only when the tail seq changed (a binding can only enter via a log
/// append). An idle tick costs one indexed row read and decodes no binding.
///
/// The modem/HTTP-provider [`SmsGateway`](crate::sms::SmsGateway) this drives is
/// not yet wired (`Station::open` does not spawn this loop until that backend
/// exists); the bridge is exercised with [`crate::sms::MockSmsGateway`].
pub async fn sms_gateway_loop<G: crate::sms::SmsGateway + 'static>(
    mut relay: crate::sms::SmsRelay<G>,
    paired_mode: bool,
    core: CoreHandle,
    clock: Clock,
    mut shutdown: watch::Receiver<bool>,
) {
    use crate::sms::BoundSenders;
    use rrn_protocol::airtime::Priority;
    use rrn_protocol::paper::PaperKind;

    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Registry cache: re-derived only when the log tail advances (paired mode only).
    let mut bound: BoundSenders = BoundSenders::new();
    let mut registry_tail: Option<u64> = None;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let now = clock.now();
                // Refresh the cached registry only when the log has grown since we
                // last derived it — a binding enters only via an append.
                if paired_mode {
                    let tail = core.log_tail().await;
                    if registry_tail != Some(tail) {
                        bound = core.sms_bound_senders().await;
                        registry_tail = Some(tail);
                    }
                }
                match relay.poll(now, &bound) {
                    Ok(completed) => {
                        for c in completed {
                            if c.kind == PaperKind::Bundle {
                                for answer in core.ingest_delivery_bytes(c.bytes).await {
                                    let _ = relay.queue_payload(
                                        &c.from,
                                        PaperKind::Receipt,
                                        &answer,
                                        Priority::Economic,
                                    );
                                }
                            } else {
                                tracing::debug!(
                                    from = %c.from,
                                    kind = ?c.kind,
                                    "inbound SMS payload is not a delivery; ignored"
                                );
                            }
                        }
                    }
                    Err(e) => tracing::warn!(error = %e, "SMS gateway poll failed"),
                }
                relay.pump(now);
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
    tracing::info!("SMS gateway loop stopped");
}

/// Manages the Reticulum DTN transport: waits for the sidecar to be
/// `Running`, spawns the LXMF adapter, then each second pumps the paced sender
/// onto the carrier and drains arrivals — ingesting each completed bundle through
/// the core's front door and sending its answers back. An adapter that
/// exits, or that the station can no longer hear, is re-spawned with backoff; on
/// shutdown the adapter is torn down cleanly. Never fatal to the daemon.
#[allow(clippy::too_many_arguments)]
async fn reticulum_dtn_loop(
    adapter: crate::reticulum::AdapterConfig,
    budget: rrn_protocol::airtime::AirtimeBudget,
    push_ttl_secs: i64,
    push_rescan_secs: i64,
    core: CoreHandle,
    connectivity: Arc<gossip::ConnectivityState>,
    clock: Clock,
    mut outbound: mpsc::Receiver<DtnOutbound>,
    mut shutdown: watch::Receiver<bool>,
) {
    use crate::reticulum::AdapterState;

    const BASE_BACKOFF: Duration = Duration::from_secs(2);
    let healthy_after = Duration::from_secs(crate::sidecar::HEALTHY_AFTER_SECS);
    let mut attempt = 0u32;
    loop {
        if *shutdown.borrow() {
            break;
        }
        // Wait until the sidecar is actually running before attaching the adapter.
        if !matches!(
            connectivity.sidecar_snapshot(),
            crate::sidecar::SidecarState::Running { .. }
        ) {
            connectivity.set_adapter(AdapterState::Waiting);
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(2)) => continue,
                _ = shutdown.changed() => { if *shutdown.borrow() { break; } continue; }
            }
        }

        let cause = match crate::reticulum::ReticulumTransport::spawn(adapter.clone()) {
            Ok(transport) => {
                tracing::info!("Reticulum DTN transport started");
                connectivity.set_adapter(AdapterState::Running);
                let started = std::time::Instant::now();
                let mut cause = None;
                let stopped = run_dtn_syncer(
                    transport,
                    |t: &crate::reticulum::ReticulumTransport| t.is_alive(),
                    |t: crate::reticulum::ReticulumTransport| {
                        cause = t.down_cause();
                        t.shutdown();
                    },
                    budget,
                    &core,
                    &clock,
                    &mut outbound,
                    push_ttl_secs,
                    push_rescan_secs,
                    &mut shutdown,
                )
                .await;
                if stopped {
                    break; // clean shutdown; the syncer already tore the adapter down
                }
                if started.elapsed() >= healthy_after {
                    attempt = 0;
                }
                cause.unwrap_or_else(|| "it stopped".to_string())
            }
            Err(e) => format!("it could not be started: {e}"),
        };

        attempt = attempt.saturating_add(1);
        let backoff = crate::sidecar::backoff_for(attempt, BASE_BACKOFF);
        tracing::warn!(
            %cause,
            backoff_secs = backoff.as_secs(),
            "Reticulum DTN adapter is down; will re-spawn after backoff"
        );
        connectivity.set_adapter(AdapterState::Restarting {
            attempt,
            backoff_secs: backoff.as_secs(),
            cause,
        });
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = shutdown.changed() => { if *shutdown.borrow() { break; } }
        }
    }
    tracing::info!("Reticulum DTN transport stopped");
}

/// Runs one carrier's [`DtnLoop`] until shutdown (returns `true`) or the carrier
/// is down (returns `false`, `is_alive` gone). On either exit `shutdown_transport`
/// tears the carrier down. Generic over the carrier: the daemon instantiates it
/// with the [`ReticulumTransport`](crate::reticulum::ReticulumTransport)
/// (`is_alive` is its inherent liveness probe, not a trait method — hence the
/// injected closures), the hermetic tests with the mock carriers.
#[allow(clippy::too_many_arguments)]
async fn run_dtn_syncer<T, A, S>(
    transport: T,
    is_alive: A,
    shutdown_transport: S,
    budget: AirtimeBudget,
    core: &CoreHandle,
    clock: &Clock,
    outbound: &mut mpsc::Receiver<DtnOutbound>,
    push_ttl_secs: i64,
    push_rescan_secs: i64,
    shutdown: &mut watch::Receiver<bool>,
) -> bool
where
    T: FrameTransport,
    A: Fn(&T) -> bool,
    S: FnOnce(T),
{
    let mut dtn_loop = DtnLoop::new(
        transport,
        budget,
        push_ttl_secs,
        push_rescan_secs,
        clock.now(),
    );
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let clean = loop {
        tokio::select! {
            _ = ticker.tick() => {
                if !is_alive(dtn_loop.transport()) {
                    break false; // adapter gone → caller re-spawns
                }
                dtn_loop.step(clock.now(), core, outbound).await;
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break true; }
            }
        }
    };
    shutdown_transport(dtn_loop.into_transport());
    clean
}

/// Periodically asks the core to sweep settlement at the current clock time.
async fn sweep_timer(interval: Duration, core: CoreHandle, mut shutdown: watch::Receiver<bool>) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The first tick fires immediately; skip it so startup doesn't sweep an
    // empty log (harmless, but noisy).
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.sweep().await;
                if n > 0 {
                    tracing::info!(settled = n, "settlement sweep");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Periodically asks the core to close listings whose expiry has passed.
///
/// Latency here is not a correctness problem — every reader already treats a
/// past-expiry listing as off the market (ADR-0010), so this converts a
/// derivation into a signed record rather than deciding anything.
async fn listing_expiry_timer(
    interval: Duration,
    core: CoreHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick, as the other timers do.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.expire_listings().await;
                if n > 0 {
                    tracing::info!(closed = n, "listing expiry sweep");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Periodically asks the core to close inquiries gone quiet past the TTL.
///
/// Like the listing sweep, this converts a derivation into a signed record
/// rather than deciding anything: a party already treats a long-dormant thread
/// as done, and this writes that down.
async fn inquiry_expiry_timer(
    interval: Duration,
    core: CoreHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick, as the other timers do.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.expire_inquiries().await;
                if n > 0 {
                    tracing::info!(closed = n, "inquiry expiry sweep");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Periodically asks the core to bill every service contract's due periods.
///
/// Unlike the settlement sweep, a charge here has no window to close and no party
/// to confirm it — the buyer's contract signature pre-authorized it — so this is
/// the only thing that turns an owed period into a balance move. A missed or
/// coalesced tick is caught up on the next one: the sweep bills every period due,
/// not just the newest, and a re-charge is idempotent.
async fn contract_charge_timer(
    interval: Duration,
    core: CoreHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick, as the other timers do.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.charge_contracts().await;
                if n > 0 {
                    tracing::info!(charged = n, "contract charge sweep");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Periodically asks the core to refresh reputation snapshots at the current
/// clock time.
async fn reputation_refresh_timer(
    interval: Duration,
    core: CoreHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick so startup doesn't refresh an empty log.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.refresh_reputation().await;
                if n > 0 {
                    tracing::info!(refreshed = n, "reputation snapshot refresh");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Periodically asks the core to enact passed proposals whose implementation delay
/// has run.
///
/// Like the contract charge sweep, this is the only thing that turns a decided
/// proposal into a recorded fact — the community's vote authorized it, and the
/// delay only defers *writing it down*. A missed tick is caught up on the next:
/// the sweep enacts every proposal now due, not just the newest, and an already-
/// enacted proposal is skipped.
async fn governance_implementation_timer(
    interval: Duration,
    core: CoreHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick, as the other timers do.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.enact_governance().await;
                if n > 0 {
                    tracing::info!(enacted = n, "governance enactment sweep");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Periodically asks the core to resolve disputes: enact the outcome of any whose
/// jury has reached a majority, and lapse (settle as confirmed) any whose window
/// has closed unresolved.
///
/// Like the governance-enactment sweep, this is what turns a decided dispute into
/// a recorded fact. A missed tick is caught up on the next — the sweep resolves
/// every dispute now terminal, not just the newest — and a dispute already moved
/// out of `Disputed` is skipped.
async fn dispute_resolution_timer(
    interval: Duration,
    core: CoreHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick, as the other timers do.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.resolve_disputes().await;
                if n > 0 {
                    tracing::info!(resolved = n, "dispute resolution sweep");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

/// Periodically prunes DTN receipt-delivery rows past their retention (ADR-0020
/// §3): confirmed receipts older than `[dtn] receipt_retention_secs`, and
/// unconfirmed ones older than four times that. Pure housekeeping on a bounded
/// queue — a missed tick is caught up on the next, since the sweep removes every
/// row now past retention, not just the newest.
async fn dtn_prune_timer(
    interval: Duration,
    core: CoreHandle,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Skip the immediate first tick, as the other timers do.
    ticker.tick().await;
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                let n = core.prune_receipts().await;
                if n > 0 {
                    tracing::info!(pruned = n, "dtn receipt prune sweep");
                }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() { break; }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dropped_lock_is_free_while_a_copy_of_its_file_is_open() {
        let dir = tempfile::tempdir().unwrap();
        let lock = DataDirLock::acquire(dir.path()).unwrap();
        let _held_by_a_starting_child = lock.file.try_clone().unwrap();
        drop(lock);
        DataDirLock::acquire(dir.path()).unwrap();
    }
}
