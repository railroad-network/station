//! The `station` daemon binary: a thin clap shell over the `rrn_station`
//! library. Subcommands:
//!
//! - `init` — bootstrap a data directory (wallet + database + config).
//! - `run` (default) — open the data directory and run the daemon until
//!   Ctrl-C / SIGTERM.
//! - `peers list` — print the role, who the chain is served to, and the
//!   configured peer list, and exit.
//!
//! The passphrase is read from the owner-only file named by
//! `RRN_PASSPHRASE_FILE` (inside the mounted state volume under the encrypted
//! profile), else the `RRN_PASSPHRASE` environment variable, else prompted
//! without echo (via `rpassword`).

#![forbid(unsafe_code)]

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

use rrn_station::config::StationConfig;
use rrn_station::enrollment_view::Ending;
use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{DataDirLock, Station, StationParams, CONFIG_FILE, SOCKET_FILE};
use rrn_station::storage::vmk::{self, UnlockSession};
use rrn_station::Clock;
use serde_json::json;

/// The Railroad Network station daemon.
#[derive(Parser)]
#[command(name = "station", version = rrn_station::VERSION, about)]
struct Cli {
    /// Data directory (wallet, database, socket, config).
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Bootstrap a new station: generate an identity and initialize storage.
    Init,
    /// Run the daemon (default).
    Run,
    /// Inspect the static peer configuration.
    Peers {
        #[command(subcommand)]
        cmd: PeersCmd,
    },
    /// Confirm a device's pairing request (ADR-0008). With no address, lists the
    /// pending requests and their confirmation codes; pass an address and the
    /// code the device shows to confirm it. The station checks the code
    /// against its own and refuses a mismatch.
    PairMobile {
        /// The bech32 address of the pending device to confirm.
        #[arg(requires = "code")]
        address: Option<String>,
        /// The confirmation code shown on the device (`XXXXX-XXXXX`), typed
        /// from the device's screen.
        #[arg(long, requires = "address")]
        code: Option<String>,
        /// Do not ask before enrolling a key whose enrollment was ended, or
        /// before pairing one for its money only; for scripts.
        #[arg(long, requires = "code")]
        yes: bool,
        /// Pair a retired key without enrolling it, so that its owner can pay
        /// out what it holds and nothing else (ADR-0049). Unpair it afterwards.
        #[arg(long, requires = "code")]
        money_only: bool,
    },
    /// List the mobiles currently paired with this station.
    ListMobiles,
    /// Revoke a mobile's pairing by its bech32 address. The member stays
    /// enrolled; see `station enroll --retire-key` and `--revoke-fake`.
    ///
    /// Records the key signs are still taken from paper or radio, and pairing
    /// the same key again lets every copy of it back in. For a stolen wallet
    /// that someone else can open, retire the key.
    Unpair {
        /// The mobile's bech32 address.
        address: String,
    },
    /// Enroll a member who never pairs — paper-first or radio-only — after the
    /// same in-person check as pairing (ADR-0038). Only an enrolled member may
    /// go into debt; any other key can spend only what it holds. Pairing a
    /// phone enrolls it automatically.
    ///
    /// To end an enrollment, say which kind: `--retire-key` or `--revoke-fake`.
    /// From then on the key spends only what it holds, vouches for nobody, and
    /// joins no electorate or jury pool drawn afterwards; certificates already
    /// issued to it are still honored. Votes and juries already open, an
    /// emergency's electorate, and a charter founder's seat while the founders
    /// hold the vote are unchanged. Both show what would change and ask first.
    ///
    /// Enrolling an ended key again, here or by pairing it, lets every copy of
    /// it back in, so both commands say how and when it was ended and ask.
    #[command(group(clap::ArgGroup::new("enroll_mode").args(["address", "list"]).required(true)))]
    #[command(group(
        clap::ArgGroup::new("ending")
            .args(["retire_key", "revoke_fake", "revoke"])
            .requires("address")
    ))]
    Enroll {
        /// The member's bech32 address.
        address: Option<String>,
        /// End a real person's finished key: a lost phone that could not be
        /// recovered, a stolen one someone else can open, a departure, a death.
        /// The people they vouched for keep their place.
        #[arg(long)]
        retire_key: bool,
        /// Revoke a key that is not a real, separate person. Its vouches are
        /// void, so the people it brought in lose their place too, and whoever
        /// vouched for it loses standing.
        #[arg(long)]
        revoke_fake: bool,
        #[arg(long, hide = true)]
        revoke: bool,
        /// Do not ask before ending an enrollment, or before enrolling an ended
        /// key again; for scripts.
        #[arg(long, conflicts_with = "list")]
        yes: bool,
        /// List the enrolled members, who is established, and whose vouch
        /// anchors each.
        #[arg(long, conflicts_with_all = ["address", "ending"])]
        list: bool,
    },
    /// Write an encrypted backup of this station (wallet + ledger + config).
    ///
    /// Safe to run while the station is running: the ledger is captured as a
    /// consistent live snapshot. Prompts for the wallet passphrase, which both
    /// protects the archive and is verified before anything is written.
    Backup {
        /// Where to write the archive. Defaults to a timestamped file
        /// `station-backup-<unix>.rrnbak` in the current directory.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Restore a station from an encrypted backup archive into the data dir.
    ///
    /// Refuses to overwrite a data dir that already holds a station unless
    /// `--force` is given. Restore into a stopped station (or a fresh dir).
    Restore {
        /// The backup archive to restore.
        archive: PathBuf,
        /// Overwrite even if the data dir already holds a wallet or database.
        #[arg(long)]
        force: bool,
    },
    /// After a restore, list the keys that can act and say how to shut out
    /// again what the backup has forgotten. Members' phones and carried
    /// deliveries are refused until you confirm the list.
    RestoreReview {
        /// Let members in, after showing the list and asking.
        #[arg(long)]
        confirm: bool,
        /// Do not ask; for scripts.
        #[arg(long, requires = "confirm")]
        yes: bool,
    },
    /// Manage key recovery: split the station key across trusted holders so a
    /// threshold of them can restore it after a lost passphrase (ADR-0016).
    Recovery {
        #[command(subcommand)]
        cmd: RecoveryCmd,
    },
    /// Report the at-rest storage profile, and (encrypted profile) whether the
    /// state volume is currently unlocked. Works with the daemon stopped.
    Status,
    /// Migrate this plaintext station to the encrypted at-rest profile: provision a
    /// member-keyed LUKS container, move the wallet and ledger inside, and split the
    /// Volume Master Key across holders (ADR-0024). Linux only. One-way — keep a
    /// backup first, and destroy the old media afterward (secure erase is unreliable
    /// on flash/SD). The holders must be present: their shares are shown, and the
    /// operator must confirm every holder recorded theirs before the station
    /// switches to the encrypted profile.
    EncryptInPlace {
        /// A VMK holder's `rrn1…` address. Repeat once per holder (N total).
        #[arg(long = "holder", required = true, value_name = "ADDRESS")]
        holders: Vec<String>,
        /// K — how many holders must cooperate at each boot ceremony (2 ≤ K ≤ N).
        /// Defaults to the configured `[storage.encrypted] threshold` (3 if unset).
        #[arg(long)]
        threshold: Option<u8>,
    },
    /// Run the boot ceremony and unlock (mount) the encrypted state volume, so the
    /// daemon can then be started (ADR-0024). Linux only. Prints a request QR and a
    /// ceremony fingerprint for holders to confirm, then reads their responses.
    Unlock,
    /// Manage the Volume Master Key custody (encrypted profile, ADR-0024).
    Vmk {
        #[command(subcommand)]
        cmd: VmkCmd,
    },
}

#[derive(Subcommand)]
enum VmkCmd {
    /// Show the VMK descriptor (address, K/N) and, when the volume is mounted, the
    /// current holder set.
    Status,
    /// Re-split the VMK to a new holder set. Old and new shards cannot be combined,
    /// but a full quorum of the *old* holders can still reconstruct the same key — to
    /// truly revoke, rotate the VMK (re-migrate). Runs a boot ceremony (the volume
    /// must already be unlocked) and prints the new shard QRs.
    Refresh {
        /// The new holder set: an `rrn1…` address, repeated once per holder.
        #[arg(long = "holder", required = true, value_name = "ADDRESS")]
        holders: Vec<String>,
        /// The new threshold K (2 ≤ K ≤ N). Defaults to the current configured
        /// threshold when omitted.
        #[arg(long)]
        threshold: Option<u8>,
    },
}

#[derive(Subcommand)]
enum RecoveryCmd {
    /// Arm recovery: split the station key across holders and print a shard QR
    /// for each. Prompts for the wallet passphrase.
    ///
    /// Re-running splits the same key again. Shards handed out before stay
    /// valid: enough of them together still rebuild the key. Ask anyone you
    /// remove to forget theirs (Settings → Shards you hold).
    Setup {
        /// A holder's `rrn1…` address. Repeat once per holder (N total).
        #[arg(long = "holder", required = true, value_name = "ADDRESS")]
        holders: Vec<String>,
        /// K — how many holders must cooperate to recover (2 ≤ K ≤ N).
        #[arg(long)]
        threshold: u8,
    },
    /// Show the current recovery configuration.
    Status,
    /// Re-display one holder's shard QR (for redelivery).
    ShowShard {
        /// The holder's `rrn1…` address.
        address: String,
    },
    /// Reconstruct the station key from a threshold of holders after a lost
    /// passphrase. Prints a request QR for holders to scan, then reads their
    /// responses. In place by default (data dir intact); pass a backup archive
    /// to rebuild on a fresh machine.
    Restore {
        /// Rebuild from this backup archive (total-loss recovery). Omit to
        /// re-key an intact data dir whose passphrase was lost.
        #[arg(long = "from-backup", value_name = "ARCHIVE")]
        from_backup: Option<PathBuf>,
        /// Overwrite even if the data dir already holds a station.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum PeersCmd {
    /// Print the role, the replicas the chain is served to, and the configured
    /// peers.
    List,
}

fn main() -> Result<()> {
    // SQLite creates its database `0644` less the umask
    // (`SQLITE_DEFAULT_FILE_PERMISSIONS` in `os_unix.c`).
    #[cfg(unix)]
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o077));
    init_tracing();
    let cli = Cli::parse();
    let data_dir = cli.data_dir.clone().unwrap_or_else(default_data_dir);
    let station_command = match &cli.data_dir {
        Some(dir) if dir.to_string_lossy().contains(' ') => {
            format!("station --data-dir '{}'", dir.display())
        }
        Some(dir) => format!("station --data-dir {}", dir.display()),
        None => "station".to_string(),
    };

    match cli.command.unwrap_or(Command::Run) {
        Command::Init => cmd_init(&data_dir),
        Command::Run => cmd_run(&data_dir),
        Command::Peers { cmd } => match cmd {
            PeersCmd::List => cmd_peers_list(&data_dir),
        },
        Command::PairMobile {
            address,
            code,
            yes,
            money_only,
        } => cmd_pair_mobile(&data_dir, address, code, yes, money_only),
        Command::ListMobiles => cmd_list_mobiles(&data_dir),
        Command::Unpair { address } => cmd_unpair(&data_dir, address),
        Command::Enroll {
            address,
            retire_key,
            revoke_fake,
            revoke,
            yes,
            list,
        } => {
            if revoke {
                anyhow::bail!(
                    "say which ending you mean:\n  \
                     --retire-key   a real person's finished key (lost or stolen phone, departure, death); \
                     the people they vouched for keep their place\n  \
                     --revoke-fake  not a real, separate person; the people it brought in lose \
                     their place too"
                );
            }
            let ending = match (retire_key, revoke_fake) {
                (true, _) => Some(Ending::Retire),
                (_, true) => Some(Ending::RevokeFake),
                _ => None,
            };
            match (ending, address) {
                (Some(ending), Some(address)) => {
                    cmd_end_enrollment(&data_dir, &address, ending, yes)
                }
                (_, address) => cmd_enroll(&data_dir, address, list, yes),
            }
        }
        Command::Backup { out } => cmd_backup(&data_dir, out),
        Command::Restore { archive, force } => {
            cmd_restore(&data_dir, &archive, force, &station_command)
        }
        Command::RestoreReview { confirm, yes } => {
            cmd_restore_review(&data_dir, confirm, yes, &station_command)
        }
        Command::Recovery { cmd } => match cmd {
            RecoveryCmd::Setup { holders, threshold } => {
                cmd_recovery_setup(&data_dir, &holders, threshold)
            }
            RecoveryCmd::Status => cmd_recovery_status(&data_dir),
            RecoveryCmd::ShowShard { address } => cmd_recovery_show_shard(&data_dir, &address),
            RecoveryCmd::Restore { from_backup, force } => {
                cmd_recovery_restore(&data_dir, from_backup.as_deref(), force, &station_command)
            }
        },
        Command::Status => cmd_status(&data_dir),
        Command::EncryptInPlace { holders, threshold } => {
            cmd_encrypt_in_place(&data_dir, &holders, threshold)
        }
        Command::Unlock => cmd_unlock(&data_dir),
        Command::Vmk { cmd } => match cmd {
            VmkCmd::Status => cmd_vmk_status(&data_dir),
            VmkCmd::Refresh { holders, threshold } => {
                cmd_vmk_refresh(&data_dir, &holders, threshold)
            }
        },
    }
}

/// `station status` — the at-rest profile and (encrypted) unlock state.
fn cmd_status(data_dir: &std::path::Path) -> Result<()> {
    let report = rrn_station::storage::admin::status(data_dir)?;
    println!("at-rest profile: {}", report.profile);
    if let Some(enc) = report.encrypted {
        println!(
            "state volume:    {}",
            if enc.mounted {
                "UNLOCKED (mounted)"
            } else {
                "LOCKED (not mounted)"
            }
        );
        println!("state dir:       {}", enc.state_dir);
        match (enc.vmk_address, enc.threshold, enc.total) {
            (Some(addr), Some(k), Some(n)) => {
                println!("VMK address:     {addr}");
                println!("VMK custody:     {k}-of-{n} holders");
            }
            _ => println!("VMK:             not armed (no descriptor)"),
        }
        if !enc.mounted {
            eprintln!("\nRun `station unlock` to perform the boot ceremony before `station run`.");
        }
    }
    if let Ok(target) = ops_target(data_dir) {
        if rrn_station::restore_review::is_pending(&target.dir) {
            println!(
                "restore review:  PENDING, members are refused and nothing settles (run `station \
                 restore-review`)"
            );
        } else if let Some(at) = rrn_station::restore_review::confirmed_at(&target.dir) {
            println!(
                "restore review:  confirmed {}; windows then running restarted",
                rrn_station::clock::utc(at)
            );
        }
    }
    Ok(())
}

/// Prints a set of holder shard QRs (shared by encrypt-in-place and vmk refresh).
fn print_holder_shards(shards: &[rrn_station::recovery::HolderShard], threshold: u8) {
    eprintln!(
        "\nVMK armed: {}-of-{} holders. Show each holder their QR to scan into their wallet.\n",
        threshold,
        shards.len()
    );
    for (i, shard) in shards.iter().enumerate() {
        eprintln!(
            "── Holder {} of {} — {}",
            i + 1,
            shards.len(),
            shard.address
        );
        println!("{}", rrn_station::recovery::render_qr(&shard.qr_payload));
        eprintln!("(or paste this if scanning fails: {})\n", shard.qr_payload);
    }
}

/// `station encrypt-in-place` — migrate to the encrypted profile.
fn cmd_encrypt_in_place(
    data_dir: &std::path::Path,
    holders: &[String],
    threshold: Option<u8>,
) -> Result<()> {
    let threshold = threshold
        .unwrap_or_else(|| rrn_station::storage::admin::configured_vmk_threshold(data_dir));
    eprintln!(
        "This migrates {} to the encrypted at-rest profile. It is one-way: after it \n\
         succeeds, the station only starts after a `station unlock` boot ceremony.\n\
         Make a backup FIRST (`station backup --out` onto removable media), and plan to\n\
         physically destroy the old media — secure erase is unreliable on flash/SD.\n",
        data_dir.display()
    );
    let passphrase = read_run_passphrase(data_dir)?;
    eprintln!(
        "Choose a NEW station passphrase. The current one may be stored on this unencrypted\n\
         disk, and it keeps opening every backup made before the migration."
    );
    let new_passphrase = read_new_passphrase()?;
    rrn_station::storage::admin::encrypt_in_place(
        data_dir,
        &passphrase,
        &new_passphrase,
        holders,
        threshold,
        &mut |armed| {
            print_holder_shards(armed.shards, armed.threshold);
            eprintln!("VMK address: {}", armed.vmk_address);
            confirm_shares_recorded(&armed.vmk_address)
        },
    )?;
    eprintln!(
        "Migration complete and the volume is mounted. Start the daemon with `station run`.\n\
         On the next reboot the volume is a locked brick until `station unlock`."
    );
    Ok(())
}

/// Waits for the operator to type the last 6 characters of `vmk_address` on
/// stdin, the sign that every holder has stored their shard.
fn confirm_shares_recorded(vmk_address: &str) -> Result<()> {
    use std::io::BufRead;
    let tail = &vmk_address[vmk_address.len().saturating_sub(6)..];
    eprint!(
        "The station switches to the encrypted profile next; from then on these shares are the \
         only way to unlock it.\nOnce every holder has scanned and stored their share, type the \
         last 6 characters of the VMK address: "
    );
    for line in std::io::stdin().lock().lines() {
        if line
            .context("read the confirmation")?
            .trim()
            .eq_ignore_ascii_case(tail)
        {
            return Ok(());
        }
        eprint!("That is not the end of the VMK address. Type its last 6 characters: ");
    }
    eprintln!();
    anyhow::bail!(
        "the key shares were not confirmed, so nothing was switched: the plaintext station is \
         unchanged. Run `station status` to see whether the half-built container is still \
         in place"
    )
}

/// Reads holder `rrnrecover-resp:` response lines from stdin until a blank line.
/// `None` once stdin has closed with no response left to read.
fn read_response_batch(already_collected: usize) -> Result<Option<Vec<String>>> {
    use std::io::BufRead;
    let mut responses = Vec::new();
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.context("read response")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Ok(Some(responses));
        }
        if trimmed.starts_with(rrn_station::recovery::RESPONSE_PREFIX) {
            responses.push(trimmed.to_string());
            eprintln!(
                "  collected {} response(s)",
                already_collected + responses.len()
            );
        } else {
            eprintln!(
                "  (ignored — not an {} line)",
                rrn_station::recovery::RESPONSE_PREFIX
            );
        }
    }
    Ok((!responses.is_empty()).then_some(responses))
}

fn gather_ceremony_responses(session: &UnlockSession) -> Result<Vec<String>> {
    eprintln!(
        "Paste each holder's response line below as it comes in. Press Enter on an empty line \
         when you have enough:"
    );
    let mut responses = read_response_batch(0)?.unwrap_or_default();
    if responses.is_empty() {
        anyhow::bail!("no responses collected");
    }
    while let Err(e) = vmk::finish_unlock(session, &responses) {
        eprintln!("\n{e:#}");
        eprintln!(
            "The responses so far are kept. Paste more, then press Enter on an empty line (Ctrl-D \
             gives up):"
        );
        let Some(more) = read_response_batch(responses.len())? else {
            return Err(e);
        };
        responses.extend(more);
    }
    eprintln!("Enough responses: the volume key is rebuilt.");
    Ok(responses)
}

/// `station unlock` — boot ceremony + mount.
fn cmd_unlock(data_dir: &std::path::Path) -> Result<()> {
    let (session, request_qr, fingerprint, descriptor) =
        rrn_station::storage::admin::begin_unlock(data_dir)?;
    eprintln!(
        "Unlocking the encrypted state volume for VMK {}",
        descriptor.vmk_address
    );
    eprintln!("\nCeremony fingerprint:");
    eprintln!("    {fingerprint}");
    eprintln!(
        "Read all four groups aloud. Every holder must see exactly this code before responding."
    );
    eprintln!(
        "A holder who got the request as a message reads the code back to you by voice; \
         never send the code with the request.\n"
    );
    eprintln!(
        "Have at least {} of the {} holders scan this request in their wallet's \"help recover\" \
         flow:\n",
        descriptor.threshold, descriptor.total
    );
    println!("{}", rrn_station::recovery::render_qr(&request_qr));
    eprintln!("(or send them this line: {request_qr})\n");

    let responses = gather_ceremony_responses(&session)?;
    rrn_station::storage::admin::finish_unlock_and_mount(data_dir, &session, &responses)?;
    eprintln!("Unlocked. The state volume is mounted; start the daemon with `station run`.");
    Ok(())
}

/// `station vmk status` — descriptor + (when mounted) holder set.
fn cmd_vmk_status(data_dir: &std::path::Path) -> Result<()> {
    let report = rrn_station::storage::admin::status(data_dir)?;
    match report.encrypted {
        None => anyhow::bail!("this station is not running the encrypted profile"),
        Some(enc) => {
            match (enc.vmk_address, enc.threshold, enc.total) {
                (Some(addr), Some(k), Some(n)) => {
                    println!("VMK {addr}: {k}-of-{n} custody");
                }
                _ => eprintln!("VMK is not armed (no descriptor on the boot dir)"),
            }
            if enc.mounted {
                for h in rrn_station::storage::admin::vmk_holders(data_dir)? {
                    println!("  holder {h}");
                }
            } else {
                eprintln!("(volume locked — unlock to list the holder set)");
            }
        }
    }
    Ok(())
}

/// `station vmk refresh` — ceremony + re-split to a new holder set.
fn cmd_vmk_refresh(
    data_dir: &std::path::Path,
    holders: &[String],
    threshold: Option<u8>,
) -> Result<()> {
    let threshold = threshold
        .unwrap_or_else(|| rrn_station::storage::admin::configured_vmk_threshold(data_dir));
    vmk::validate_holders(holders, threshold)?;
    let (session, request_qr, fingerprint, descriptor) =
        rrn_station::storage::admin::begin_unlock(data_dir)?;
    eprintln!(
        "Re-splitting VMK {} to a new holder set",
        descriptor.vmk_address
    );
    eprintln!("\nCeremony fingerprint:\n    {fingerprint}");
    eprintln!(
        "Read all four groups aloud. Every holder must see exactly this code before responding."
    );
    eprintln!(
        "A holder who got the request as a message reads the code back to you by voice; \
         never send the code with the request.\n"
    );
    eprintln!(
        "Have at least {} of the {} current holders scan this request:\n",
        descriptor.threshold, descriptor.total
    );
    println!("{}", rrn_station::recovery::render_qr(&request_qr));
    eprintln!("(or send them this line: {request_qr})\n");

    let responses = gather_ceremony_responses(&session)?;
    let shards = rrn_station::storage::admin::finish_refresh(
        data_dir, &session, &responses, holders, threshold,
    )?;
    print_holder_shards(&shards, threshold);
    eprintln!(
        "Holder set refreshed. Old and new shards cannot be mixed, but a full quorum of the\n\
         OLD holders can still reconstruct this key — the volume key itself is unchanged. To\n\
         lock former holders out entirely you must rotate the key onto a NEW container:\n\
         `station backup`, then `station restore` into a fresh plaintext data dir, then\n\
         `station encrypt-in-place` there with the new holders, and destroy the old media\n\
         (`encrypt-in-place` refuses to run on an already-encrypted station). See §4.4."
    );
    Ok(())
}

/// `station init` — prompt for a passphrase (twice) and bootstrap the dir.
fn cmd_init(data_dir: &std::path::Path) -> Result<()> {
    let passphrase = match std::env::var("RRN_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            let first =
                rpassword::prompt_password("New wallet passphrase: ").context("read passphrase")?;
            let second =
                rpassword::prompt_password("Confirm passphrase: ").context("read passphrase")?;
            if first != second {
                anyhow::bail!("passphrases did not match");
            }
            first
        }
    };

    let address = Station::init(data_dir, &passphrase)?;
    println!("{address}");
    eprintln!("Initialized station at {}", data_dir.display());
    Ok(())
}

/// `station run` — open the dir and serve until a shutdown signal.
fn cmd_run(data_dir: &std::path::Path) -> Result<()> {
    let passphrase = read_run_passphrase(data_dir)?;
    let runtime = tokio::runtime::Runtime::new().context("build tokio runtime")?;
    tracing::info!(version = rrn_station::VERSION, "starting the station");
    runtime.block_on(async move {
        let station = Station::open(StationParams {
            data_dir: data_dir.to_path_buf(),
            passphrase,
            clock: Clock::system(),
        })
        .await
        .map_err(|error| {
            let volumes = rrn_station::station::volumes_of(data_dir);
            rrn_station::trouble::blame_the_disk(error, &volumes)
        })?;

        wait_for_shutdown().await;
        station.shutdown().await;
        Ok::<(), anyhow::Error>(())
    })
}

/// `station peers list` — print this station's role, who its peer port serves
/// the chain to (loopback plus `[network] replicas`), and its configured peers
/// (read-only). A writer never pulls, so it reports no peers; only a replica
/// copies the writer's chain from the listed peers (ADR-0020 §7).
fn cmd_peers_list(data_dir: &std::path::Path) -> Result<()> {
    let config = StationConfig::load_or_create(&data_dir.join(CONFIG_FILE))?;
    eprintln!("role: {}", config.network.role.as_str());
    // Who this station's peer port serves the chain to (ADR-0020 Clarification
    // 2026-10-14): loopback always, plus `[network] replicas`.
    let mut readers = vec!["loopback".to_string()];
    readers.extend(config.network.replicas.iter().map(|ip| ip.to_string()));
    eprintln!("serves the chain to: {}", readers.join(", "));
    if config.peers.list.is_empty() {
        eprintln!("(no peers configured)");
    } else {
        for peer in &config.peers.list {
            println!("{peer}");
        }
    }
    Ok(())
}

/// The directory the backup/recovery commands should read and write.
///
/// Under the plaintext profile this is the data dir (today's behavior). Under the
/// encrypted profile the wallet/ledger/recovery package live inside the container,
/// so these commands must operate on the mounted `state_dir` — and are refused when
/// the volume is locked, so a restore can never write a plaintext wallet or database
/// onto the unencrypted boot dir (ADR-0024).
fn ops_dir(data_dir: &std::path::Path) -> Result<PathBuf> {
    Ok(ops_target(data_dir)?.dir)
}

struct OpsTarget {
    dir: PathBuf,
    encrypted: bool,
}

fn ops_target(data_dir: &std::path::Path) -> Result<OpsTarget> {
    let report = rrn_station::storage::admin::status(data_dir)?;
    let Some(enc) = report.encrypted else {
        return Ok(OpsTarget {
            dir: data_dir.to_path_buf(),
            encrypted: false,
        });
    };
    if !enc.mounted {
        anyhow::bail!(
            "the encrypted state volume is locked — run `station unlock` before this command \
             (the wallet and ledger live inside the container)"
        );
    }
    Ok(OpsTarget {
        dir: PathBuf::from(enc.state_dir),
        encrypted: true,
    })
}

fn lock_ops_target(data_dir: &std::path::Path) -> Result<(OpsTarget, Vec<DataDirLock>)> {
    rrn_station::fsutil::create_private_dir_all(data_dir)
        .with_context(|| format!("create data dir {}", data_dir.display()))?;
    let mut locks = vec![DataDirLock::acquire(data_dir)?];
    let target = ops_target(data_dir)?;
    if target.encrypted {
        locks.push(DataDirLock::acquire(&target.dir)?);
    }
    Ok((target, locks))
}

fn print_restore_summary(summary: &rrn_station::backup::RestoreSummary) {
    eprintln!("Archive verified for station {}", summary.address);
    match summary.created_at {
        Some(created_at) => eprintln!(
            "  signed backup taken at {created_at} (unix), ledger at entry {}",
            summary.log_seq
        ),
        None => eprintln!(
            "  WARNING: unsigned archive (format {}), made before backups were signed; \
             ledger at entry {}. Take a fresh backup once the station is running.",
            summary.format, summary.log_seq
        ),
    }
    if summary.config_written_as == Some(rrn_station::backup::RESTORED_CONFIG_FILE) {
        eprintln!(
            "  the archived config is not adopted: it is written beside as {} for you to review",
            rrn_station::backup::RESTORED_CONFIG_FILE
        );
    }
}

/// Runs a single Unix-socket RPC against the live daemon and returns its result.
///
/// These operator commands are separate processes from `station run`; they reach
/// the daemon's in-memory pairing state the same way the `rrn` CLI does — over
/// the owner-only Unix socket.
fn socket_call(
    data_dir: &std::path::Path,
    method: &str,
    params: serde_json::Value,
) -> Result<serde_json::Value> {
    let client = UnixClient::new(data_dir.join(SOCKET_FILE));
    let runtime = tokio::runtime::Runtime::new().context("build tokio runtime")?;
    runtime
        .block_on(client.call(method, params))
        .with_context(|| format!("call `{method}` (is the station running?)"))
}

/// `station pair-mobile [<address> --code <code>]` — list pending pairing
/// requests, or confirm one with the code typed from the device's screen.
fn cmd_pair_mobile(
    data_dir: &std::path::Path,
    address: Option<String>,
    code: Option<String>,
    yes: bool,
    money_only: bool,
) -> Result<()> {
    match (address, code) {
        (None, _) | (_, None) => {
            let result = socket_call(data_dir, "pair_list_pending", json!({}))?;
            let pending = result["pending"].as_array().cloned().unwrap_or_default();
            if pending.is_empty() {
                eprintln!("(no pending pairing requests)");
                return Ok(());
            }
            eprintln!("Pending pairing requests — compare the code with the device, then");
            eprintln!("run `station pair-mobile <address> --code <code>` with the code");
            eprintln!("read from the device's screen:\n");
            eprintln!("  code          address");
            for entry in &pending {
                let addr = entry["address"].as_str().unwrap_or("?");
                let code = entry["code"].as_str().unwrap_or("?");
                let age = entry["age_secs"].as_i64().unwrap_or(0);
                println!("  {code}   {addr}   ({age}s ago)");
                if let Some(how) = entry["ended"]["how"].as_str() {
                    let at = entry["ended"]["at"].as_i64().unwrap_or(0);
                    let since = result["now"].as_i64().unwrap_or(0) - at;
                    eprintln!(
                        "                this key {}; pairing it asks first",
                        was_ended(how, since)
                    );
                    if how == "retired" {
                        eprintln!(
                            "                --money-only lets it only pay out what it holds"
                        );
                    }
                }
            }
            let total = result["total"].as_u64().unwrap_or(0);
            if total > pending.len() as u64 {
                eprintln!(
                    "\nShowing the newest {} of {total}. A phone not listed can still be\n\
                     confirmed with its address and code.",
                    pending.len()
                );
            }
        }
        (Some(addr), Some(code)) if money_only => {
            ask_before_pairing_for_money_only(data_dir, &addr, yes)?;
            let result = socket_call(
                data_dir,
                "pair_confirm",
                json!({ "address": addr, "code": code, "money_only": true }),
            )?;
            let confirmed = result["address"].as_str().unwrap_or(&addr);
            println!("{confirmed}");
            eprintln!(
                "Paired for its money only. Once they have paid, unpair it: station unpair {confirmed}"
            );
        }
        (Some(addr), Some(code)) => {
            let enroll_again = agreed_to_enroll_again(data_dir, &addr, yes)?;
            let result = socket_call(
                data_dir,
                "pair_confirm",
                json!({ "address": addr, "code": code, "enroll_again": enroll_again }),
            )?;
            let confirmed = result["address"].as_str().unwrap_or(&addr);
            println!("{confirmed}");
            eprintln!("Paired.");
        }
    }
    Ok(())
}

/// `station list-mobiles` — the mobiles currently paired with this station.
fn cmd_list_mobiles(data_dir: &std::path::Path) -> Result<()> {
    let result = socket_call(data_dir, "list_mobiles", json!({}))?;
    let mobiles = result["mobiles"].as_array().cloned().unwrap_or_default();
    if mobiles.is_empty() {
        eprintln!("(no paired mobiles)");
        return Ok(());
    }
    for entry in &mobiles {
        let addr = entry["address"].as_str().unwrap_or("?");
        let paired_at = entry["paired_at"].as_i64().unwrap_or(0);
        let money_only = if entry["money_only"] == true {
            ", money only"
        } else {
            ""
        };
        println!("{addr}   (paired at {paired_at}{money_only})");
    }
    Ok(())
}

/// `station unpair <address>` — revoke a mobile's pairing.
fn cmd_unpair(data_dir: &std::path::Path, address: String) -> Result<()> {
    let result = socket_call(data_dir, "unpair", json!({ "address": address }))?;
    if result["removed"].as_bool().unwrap_or(false) {
        eprintln!("Unpaired {address}.");
        eprintln!(
            "Unpairing does not end an enrollment. If its wallet was stolen and someone else \
             can open it, do not pair that key again, and retire it if you have not: \
             station enroll {address} --retire-key"
        );
    } else {
        eprintln!("{address} was not paired.");
    }
    Ok(())
}

/// `station enroll <address>` and `station enroll --list` (ADR-0038).
fn cmd_enroll(
    data_dir: &std::path::Path,
    address: Option<String>,
    list: bool,
    yes: bool,
) -> Result<()> {
    if list {
        let result = socket_call(data_dir, "list_enrolled", json!({}))?;
        let members = result["members"].as_array().cloned().unwrap_or_default();
        if members.is_empty() {
            eprintln!("(no enrolled members)");
            return Ok(());
        }
        for entry in &members {
            let addr = entry["address"].as_str().unwrap_or("?");
            let basis = entry["basis"].as_str().unwrap_or("?");
            let seq = entry["seq"].as_u64().unwrap_or(0);
            let established = if entry["established"] == true {
                "established"
            } else {
                "not established"
            };
            let anchor = match entry["anchored_by"].as_str() {
                Some(voucher) => format!("anchored by {voucher}"),
                None if entry["anchored"] == true => "a founder".to_string(),
                None => "not anchored".to_string(),
            };
            println!(
                "{addr}   {basis}   (enrolled at log position {seq})   {established}, {anchor}"
            );
        }
        return Ok(());
    }
    let address = address.context("an address is required")?;
    let enroll_again = agreed_to_enroll_again(data_dir, &address, yes)?;
    let result = socket_call(
        data_dir,
        "enroll",
        json!({ "address": address, "enroll_again": enroll_again }),
    )?;
    let basis = result["basis"].as_str().unwrap_or("?");
    if result["appended"].as_bool().unwrap_or(false) {
        eprintln!("Enrolled {address}.");
    } else {
        eprintln!("{address} was already enrolled ({basis}).");
    }
    Ok(())
}

/// Asks before a key whose enrollment was ended is enrolled again, unless
/// `yes`. Returns whether it was ended, so the station can be told it was
/// agreed to; an answer of no ends the command.
fn agreed_to_enroll_again(data_dir: &std::path::Path, address: &str, yes: bool) -> Result<bool> {
    let reply = socket_call(data_dir, "enroll_ended", json!({ "address": address }))?;
    let Some(how) = reply["ended"]["how"].as_str() else {
        return Ok(false);
    };
    let since = reply["now"].as_i64().unwrap_or(0) - reply["ended"]["at"].as_i64().unwrap_or(0);
    eprintln!(
        "{} {}.\n\
         Enrolling it again lets every copy of the key back in, a thief's included: it can\n\
         spend, and vouch and vote once it has the standing. A new key is the safe way.",
        reply["address"].as_str().unwrap_or(address),
        was_ended(how, since)
    );
    if how == "revoked_fake" {
        eprintln!("Whoever vouched for it stops losing standing for it.");
    }
    if how == "retired" {
        eprintln!(
            "To let its owner only pay out what it holds, use instead:\n  \
             station pair-mobile <address> --code <code> --money-only"
        );
    }
    if !yes {
        ask("Enroll it again?")?;
    }
    Ok(true)
}

fn ask_before_pairing_for_money_only(
    data_dir: &std::path::Path,
    address: &str,
    yes: bool,
) -> Result<()> {
    let reply = socket_call(data_dir, "enroll_ended", json!({ "address": address }))?;
    if reply["ended"]["how"] != "retired" {
        return Ok(());
    }
    let since = reply["now"].as_i64().unwrap_or(0) - reply["ended"]["at"].as_i64().unwrap_or(0);
    eprintln!(
        "{} {}.\n\
         Pairing it for its money only does not enroll it. The device sees this key's balance\n\
         and payments and can pay out what it holds, and nothing else: it accepts no payment,\n\
         vouches for nobody, votes on nothing, has no part in the market and goes no lower\n\
         than zero.\n\n\
         Every copy of the key can use the pairing while it stands, a thief's too, and holding\n\
         the key proves nothing. Say yes only if you know the person in front of you as the\n\
         one the key belonged to, and they read you the code from their own device. Once they\n\
         have paid, unpair it.",
        reply["address"].as_str().unwrap_or(address),
        was_ended("retired", since)
    );
    if !yes {
        ask("Pair it for its money only?")?;
    }
    Ok(())
}

/// How an ended enrollment reads to the operator, `since` seconds after.
fn was_ended(how: &str, since: i64) -> String {
    let what = match how {
        "retired" => "was retired",
        "revoked_fake" => "was revoked as not a real, separate person",
        _ => "was revoked",
    };
    format!("{what} {} ago", age(since))
}

fn age(seconds: i64) -> String {
    match seconds.max(0) / 86_400 {
        0 => "less than a day".to_string(),
        1 => "1 day".to_string(),
        n => format!("{n} days"),
    }
}

/// Asks the operator `question`, and ends the command unless they say yes.
fn ask(question: &str) -> Result<()> {
    use std::io::BufRead;
    eprint!("\n{question} [y/N] ");
    let mut answer = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut answer)
        .context("read the answer")?;
    if !["y", "yes"].contains(&answer.trim().to_ascii_lowercase().as_str()) {
        eprintln!();
        anyhow::bail!("nothing was changed");
    }
    Ok(())
}

/// `station enroll <address> --retire-key` and `--revoke-fake`: show what the
/// ending would change, ask unless `yes`, then record it.
fn cmd_end_enrollment(
    data_dir: &std::path::Path,
    address: &str,
    ending: Ending,
    yes: bool,
) -> Result<()> {
    let preview = socket_call(
        data_dir,
        "enroll_preview",
        json!({ "address": address, "ending": ending.as_str() }),
    )?;
    let address = preview["address"].as_str().unwrap_or(address);
    print_ending_preview(address, ending, &preview);
    if !yes {
        ask("End this enrollment?")?;
    }
    let method = format!("enroll_{}", ending.as_str());
    socket_call(data_dir, &method, json!({ "address": address }))?;
    match ending {
        Ending::Retire => eprintln!("Retired {address}. The vouches it gave stand."),
        Ending::RevokeFake => {
            eprintln!("Revoked {address} as a fake. The vouches it took part in are void.");
        }
    }
    Ok(())
}

/// Writes an `enroll_preview` reply for the operator.
fn print_ending_preview(address: &str, ending: Ending, preview: &serde_json::Value) {
    let list = |key: &str| preview[key].as_array().cloned().unwrap_or_default();
    let number = |key: &str| preview[key].as_i64().unwrap_or(0);

    let (verb, kind) = match ending {
        Ending::Retire => ("Retiring", "a real person's finished key"),
        Ending::RevokeFake => ("Revoking", "not a real, separate person"),
    };
    eprintln!(
        "{verb} {address}: {kind}.\n\
         It will spend only what it holds, vouch for nobody, and join no electorate or jury\n\
         pool drawn from now on. A dispute already open keeps the jury order it was drawn with."
    );
    if preview["paired"] == true {
        eprintln!("It is still paired. Unpair it first: station unpair {address}");
    }

    let vouches = list("recent_vouches");
    eprintln!("\nVouches it gave in the last 30 days:");
    for vouch in &vouches {
        eprintln!(
            "  {}   {} ago",
            vouch["subject_address"].as_str().unwrap_or("?"),
            age(number("now") - vouch["admitted_at"].as_i64().unwrap_or(0))
        );
    }
    if vouches.is_empty() {
        eprintln!("  (none)");
    }
    if number("older_vouches") > 0 {
        eprintln!("  ({} older not listed)", number("older_vouches"));
    }
    let waiting = number("waiting_vouches");
    if waiting > 0 {
        eprintln!(
            "{waiting} of its vouches have not started, and {}. Unless somebody else's vouch\n\
             holds those people, they need one.",
            match ending {
                Ending::Retire => "will not while the key is retired",
                Ending::RevokeFake => "never will",
            }
        );
    }
    if matches!(ending, Ending::Retire) {
        eprintln!(
            "Those that count stand. One given by somebody else holding the phone can only be undone with\n\
             --revoke-fake, which voids every other vouch too."
        );
    }

    eprintln!();
    for member in list("unseated") {
        eprintln!(
            "  {}   will stop being established (no vote, no jury duty)",
            member.as_str().unwrap_or("?")
        );
    }
    for member in list("unanchored") {
        eprintln!(
            "  {}   will be held to the newcomer limit again",
            member.as_str().unwrap_or("?")
        );
    }
    let charged = list("charged");
    if !charged.is_empty() {
        eprintln!(
            "\nThese vouched for it. Until the key is enrolled again, each loses what that earned\n\
             them and {:.2} of attestation accuracy besides:",
            number("fake_cost_centi") as f64 / 100.0
        );
        let unseated = list("unseated");
        for member in &charged {
            eprintln!(
                "  {}{}",
                member.as_str().unwrap_or("?"),
                if unseated.contains(member) {
                    "   (and stops being established)"
                } else {
                    ""
                }
            );
        }
        eprintln!();
    }
    eprintln!(
        "Established members: {} now, {} after.",
        number("established_now"),
        number("established_after")
    );
    if preview["founders_govern_after"] == true {
        eprintln!("With fewer than 3 established, the founders hold the vote and the juries.");
    }
    if preview["charter_founder"] == true {
        eprintln!(
            "The charter names this key a founder. While the founders hold the vote it keeps its\n\
             seat, on new proposals and juries too, and no ending removes that."
        );
    }

    print_market_list(
        &preview["listings"],
        match ending {
            Ending::Retire => "Taken off the market, until the key is enrolled again:",
            Ending::RevokeFake => "Taken off the market:",
        },
    );
    print_market_list(
        &preview["waiting_payers"],
        "A payment to it from each of these is still waiting for a yes. An ending does not\n\
         stop that yes, so tell them:",
    );
    print_market_list(
        &preview["contract_partners"],
        "Each of these has a regular service with it still running. It goes on until somebody\n\
         ends it. Unless put out themselves, they may now do that at once, with no notice and\n\
         no fee. Nothing tells them, so you should:",
    );

    let proposals = list("open_proposals");
    if preview["emergency_vote"] == true {
        eprintln!(
            "\nAn emergency is in force and the key is in its electorate: it can still vote on\n\
             every emergency proposal opened before the emergency ends, until that vote closes,\n\
             and co-sign ending the emergency."
        );
    }
    if !proposals.is_empty() {
        eprintln!("\nOpen proposals it keeps its vote on (an ending does not change that):");
    }
    for proposal in proposals {
        let closes = proposal["voting_ends_at"].as_i64().unwrap_or(0) - number("now");
        eprintln!(
            "  \"{}\"   closes in {}{}",
            proposal["title"].as_str().unwrap_or("?").escape_debug(),
            age(closes),
            if proposal["voted"] == true {
                "; its ballot is already counted"
            } else {
                ""
            }
        );
    }
}

fn print_market_list(list: &serde_json::Value, heading: &str) {
    let first = list["first"].as_array().cloned().unwrap_or_default();
    if first.is_empty() {
        return;
    }
    eprintln!("\n{heading}");
    for name in &first {
        // Escaped so that a title cannot write to the terminal; quotes are harmless.
        let shown = name.as_str().unwrap_or("?").escape_debug().to_string();
        eprintln!("  {}", shown.replace("\\'", "'").replace("\\\"", "\""));
    }
    let unlisted = list["total"].as_u64().unwrap_or(0) - first.len() as u64;
    if unlisted > 0 {
        eprintln!("  (and {unlisted} more)");
    }
}

/// `station backup [--out FILE]` — write an encrypted backup archive.
fn cmd_backup(data_dir: &std::path::Path, out: Option<PathBuf>) -> Result<()> {
    let out_path = out.unwrap_or_else(default_backup_path);
    let target = ops_target(data_dir)?;
    if target.encrypted {
        rrn_station::backup::check_destination_off_boot_media(data_dir, &out_path)?;
    }
    let passphrase = read_run_passphrase(data_dir)?;
    let written =
        rrn_station::backup::create_backup(&target.dir, &passphrase, &out_path, now_secs())?;
    println!("{}", written.display());
    eprintln!("Backed up station to {}", written.display());
    eprintln!("Keep this file safe: it holds the ledger and the (encrypted) wallet.");
    Ok(())
}

/// `station restore <archive> [--force]` — restore a station into the data dir.
fn cmd_restore(
    data_dir: &std::path::Path,
    archive: &std::path::Path,
    force: bool,
    station_command: &str,
) -> Result<()> {
    let (target, _locks) = lock_ops_target(data_dir)?;
    let passphrase = read_run_passphrase(data_dir)?;
    let options = rrn_station::backup::RestoreOptions {
        force,
        adopt_config: !target.encrypted,
    };
    let staged =
        rrn_station::backup::stage_with_passphrase(archive, &target.dir, &passphrase, options)?;
    print_restore_summary(staged.summary());
    let address = staged.commit()?;
    rrn_station::backup::forget_last_backup(data_dir)?;
    println!("{address}");
    eprintln!("Restored station {address} into {}", target.dir.display());
    eprintln!("The search index rebuilds on the first run.");
    print_review_after_restore(&target.dir, station_command);
    Ok(())
}

/// The restore has happened, so a list that cannot be read is reported and does
/// not fail it.
fn print_review_after_restore(state_dir: &std::path::Path, station_command: &str) {
    match rrn_station::restore_review::report(state_dir, station_command, now_secs()) {
        Ok(Some(report)) => eprintln!("\n{report}"),
        Ok(None) => {}
        Err(e) => eprintln!(
            "\nMembers are refused until you review who can act, and the list could not be \
             read: {e:#}\nRun `{station_command} restore-review`."
        ),
    }
}

fn cmd_restore_review(
    data_dir: &std::path::Path,
    confirm: bool,
    yes: bool,
    station_command: &str,
) -> Result<()> {
    let dir = ops_dir(data_dir)?;
    match rrn_station::restore_review::report(&dir, station_command, now_secs()) {
        Ok(Some(report)) => eprintln!("{report}"),
        Ok(None) => {
            eprintln!("No restore is waiting to be reviewed.");
            return Ok(());
        }
        // A damaged list must not leave the station held for good.
        Err(e) => {
            eprintln!(
                "The list could not be read: {e:#}\n`{station_command} list-mobiles` and \
                 `{station_command} enroll --list` show who can act, once the station runs."
            );
            if !confirm {
                anyhow::bail!("the restore is still waiting to be reviewed");
            }
        }
    }
    if confirm {
        let asked_at = now_secs();
        eprintln!(
            "\nWindows are counted from when you confirm, by this machine's clock, which now \
             reads {}.",
            rrn_station::clock::utc(asked_at)
        );
        match rrn_station::restore_review::newest_record_at(&dir) {
            Ok(Some(newest)) if asked_at < newest => eprintln!(
                "WARNING: that is before the newest record in the ledger, {}. This clock is \
                 behind: set it right before you confirm.",
                rrn_station::clock::utc(newest)
            ),
            Ok(_) => {}
            Err(e) => eprintln!("The clock could not be checked against the ledger: {e:#}"),
        }
        if !yes {
            ask("Have you shut out again every key you shut out before? Let members in?")?;
        }
        let confirmed_at = now_secs();
        rrn_station::restore_review::confirm(&dir, confirmed_at)?;
        eprintln!(
            "Members are let in again. Windows are counted from {}.",
            rrn_station::clock::utc(confirmed_at)
        );
    }
    Ok(())
}

/// `station recovery setup` — split the key across holders and print shard QRs.
fn cmd_recovery_setup(data_dir: &std::path::Path, holders: &[String], threshold: u8) -> Result<()> {
    let passphrase = read_run_passphrase(data_dir)?;
    let dir = ops_dir(data_dir)?;
    let shards = rrn_station::recovery::setup(&dir, &passphrase, holders, threshold)?;
    eprintln!(
        "Recovery armed: {}-of-{} holders. Show each holder their QR to scan into their wallet.\n",
        threshold,
        shards.len()
    );
    for (i, shard) in shards.iter().enumerate() {
        eprintln!(
            "── Holder {} of {} — {}",
            i + 1,
            shards.len(),
            shard.address
        );
        println!("{}", rrn_station::recovery::render_qr(&shard.qr_payload));
        eprintln!("(or paste this if scanning fails: {})\n", shard.qr_payload);
    }
    eprintln!(
        "Keep at least {threshold} holders reachable — any {threshold} of them can restore the \
         station key even if the passphrase is lost."
    );
    Ok(())
}

/// `station recovery status` — print the current recovery configuration.
fn cmd_recovery_status(data_dir: &std::path::Path) -> Result<()> {
    let st = rrn_station::recovery::status(&ops_dir(data_dir)?)?;
    println!("{}-of-{} recovery", st.threshold, st.total);
    eprintln!("Holders:");
    for h in &st.holders {
        println!("  {h}");
    }
    eprintln!("Armed at (unix): {}", st.created_at);
    Ok(())
}

/// `station recovery show-shard <address>` — re-print one holder's shard QR.
fn cmd_recovery_show_shard(data_dir: &std::path::Path, address: &str) -> Result<()> {
    let shard = rrn_station::recovery::shard_for(&ops_dir(data_dir)?, address)?;
    eprintln!("Shard for {} — have them scan this:", shard.address);
    println!("{}", rrn_station::recovery::render_qr(&shard.qr_payload));
    eprintln!("(or paste: {})", shard.qr_payload);
    Ok(())
}

/// `station recovery restore [--from-backup ARCHIVE]` — reconstruct the key from
/// a threshold of holder responses and re-key the station.
fn cmd_recovery_restore(
    data_dir: &std::path::Path,
    from_backup: Option<&std::path::Path>,
    force: bool,
    station_command: &str,
) -> Result<()> {
    use std::io::BufRead;

    let (OpsTarget { dir, .. }, _locks) = lock_ops_target(data_dir)?;
    let (mut session, request_qr) = rrn_station::recovery::begin_restore(&dir, from_backup)?;
    eprintln!("Recovering station {}", session.target());
    eprintln!("\nHave each holder scan this request in their wallet's \"help recover\" flow:\n");
    println!("{}", rrn_station::recovery::render_qr(&request_qr));
    eprintln!("(or send them this line: {request_qr})\n");
    println!("Ceremony fingerprint: {}", session.fingerprint());
    eprintln!(
        "Read all four groups aloud. Every holder must see exactly this code before responding."
    );
    eprintln!(
        "A holder who got the request as a message reads the code back to you by voice; \
         never send the code with the request.\n"
    );
    eprintln!(
        "Paste each holder's response line below as it comes in. Press Enter on an empty line \
         when you have enough:"
    );

    let mut responses = Vec::new();
    let stdin = std::io::stdin();
    for line in stdin.lock().lines() {
        let line = line.context("read response")?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            break;
        }
        if trimmed.starts_with(rrn_station::recovery::RESPONSE_PREFIX) {
            responses.push(trimmed.to_string());
            eprintln!("  collected {} response(s)", responses.len());
        } else {
            eprintln!(
                "  (ignored — not an {} line)",
                rrn_station::recovery::RESPONSE_PREFIX
            );
        }
    }
    if responses.is_empty() {
        anyhow::bail!("no responses collected");
    }

    let new_passphrase = read_new_passphrase()?;
    let address = rrn_station::recovery::finish_restore(
        &mut session,
        &responses,
        &new_passphrase,
        &dir,
        force,
        now_secs(),
        print_restore_summary,
    )?;
    if from_backup.is_some() {
        rrn_station::backup::forget_last_backup(data_dir)?;
    }
    println!("{address}");
    eprintln!("Recovered station {address}. Its passphrase is now the new one.");
    if from_backup.is_none() {
        eprintln!("Start it with `station run`.");
    }
    print_review_after_restore(&dir, station_command);
    Ok(())
}

/// Reads a new wallet passphrase: from `RRN_NEW_PASSPHRASE`, or prompted
/// (twice, without echo).
fn read_new_passphrase() -> Result<String> {
    if let Ok(p) = std::env::var("RRN_NEW_PASSPHRASE") {
        return Ok(p);
    }
    let first = rpassword::prompt_password("New wallet passphrase: ").context("read passphrase")?;
    let second = rpassword::prompt_password("Confirm passphrase: ").context("read passphrase")?;
    if first != second {
        anyhow::bail!("passphrases did not match");
    }
    Ok(first)
}

/// Wall-clock Unix seconds, read at the CLI edge for the recovered wallet's
/// cosmetic `created_at` (the library takes it as an injected parameter).
fn now_secs() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Default archive path for `station backup`: a timestamped file in the cwd.
fn default_backup_path() -> PathBuf {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    PathBuf::from(format!(
        "station-backup-{secs}.{}",
        rrn_station::backup::BACKUP_EXTENSION
    ))
}

fn read_run_passphrase(data_dir: &std::path::Path) -> Result<String> {
    if let Some(path) = std::env::var_os("RRN_PASSPHRASE_FILE") {
        return rrn_station::storage::admin::read_passphrase_file(
            data_dir,
            std::path::Path::new(&path),
        );
    }
    if let Ok(p) = std::env::var("RRN_PASSPHRASE") {
        let encrypted = rrn_station::storage::admin::status(data_dir)
            .is_ok_and(|report| report.encrypted.is_some());
        if encrypted {
            eprintln!(
                "warning: the passphrase came from the environment; if it is stored on the \
                 unencrypted root it opens every backup — use RRN_PASSPHRASE_FILE inside the \
                 volume (ADR-0024)"
            );
        }
        return Ok(p);
    }
    rpassword::prompt_password("Wallet passphrase: ").context("read passphrase")
}

/// Resolves once Ctrl-C or SIGTERM arrives.
async fn wait_for_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(_) => {
                let _ = tokio::signal::ctrl_c().await;
                return;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

fn default_data_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".railroad").join("station")
}

/// The default log filter: our own crates at `info`, and tantivy quieted to
/// `warn`.
///
/// The marketplace index commits once per listing change, and tantivy's
/// bookkeeping for each commit — "Preparing commit", "save metas", "Running
/// garbage collection" — would drown out the station's own events. tantivy logs
/// it at `debug`: `RRN_LOG=tantivy=debug` shows it when the index itself is what
/// you are debugging.
const DEFAULT_LOG_FILTER: &str = "info,tantivy=warn";

fn init_tracing() {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter =
        EnvFilter::try_from_env("RRN_LOG").unwrap_or_else(|_| EnvFilter::new(DEFAULT_LOG_FILTER));
    let _ = fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}
