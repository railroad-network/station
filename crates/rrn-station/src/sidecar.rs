//! Supervised Reticulum daemon (`rnsd`) sidecar — ADR-0013.
//!
//! ADR-0013 committed to Reticulum as the federation/collapse-mode carrier and,
//! critically, to running it as an **external, supervised, version-pinned OS
//! service** — "treated like `tor` or `postgres`, not like a library" — because
//! the LoRa/RNode and LXMF capabilities that motivate the whole adoption live
//! only in the Python reference today. This module is that supervisor: it runs
//! `rnsd` as an appliance-style managed child.
//!
//! # Carrier only (ADR-0013 non-goals)
//!
//! The sidecar is a **dumb carrier**. Nothing here leaks a Reticulum identity
//! into RRN identity, and nothing trusts Reticulum's transport crypto for
//! integrity. A compromise of `rnsd` is exactly a compromised carrier:
//! it can drop, delay, reorder, or observe traffic metadata, but it cannot forge
//! a record, because it never holds an RRN key. See the threat model's
//! Reticulum-transport section.
//!
//! # Appliance discipline
//!
//! - **Version-pinned.** On start the supervisor runs `rnsd --version` and
//!   refuses to manage a build that does not match the configured pin — it runs
//!   *degraded, without the sidecar*, rather than with an unpinned one. The
//!   [`allow_version_drift`](crate::config::SidecarSection::allow_version_drift)
//!   knob is a development-only escape hatch.
//! - **Never fatal.** Every failure — missing binary, version drift, a config it
//!   cannot write, a child that will not stay up — degrades to "sidecar
//!   unavailable". The daemon never exits because the sidecar failed; its loss is
//!   a connectivity event, exactly like an unreachable peer.
//! - **Supervised.** The child's stdout/stderr are captured into `tracing`, it is
//!   restarted with exponential backoff on exit, and it is stopped cleanly
//!   (SIGTERM, then SIGKILL after a grace period) on daemon shutdown.
//!
//! This module delivers the supervisor and the integration spike. The
//! `FrameTransport` impl over the sidecar and announce-budget tuning come with the
//! Reticulum transport; the RNode/LoRa interface template comes later.

use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::{Child, Command};
use tokio::sync::watch;

use crate::config::LoraSection;
use crate::gossip::ConnectivityState;
use crate::log_drain::{LogDrain, LogSource};

/// The `rnsd` version this station is validated against by default, as a
/// dotted-prefix pin (`"1.5"` accepts any `1.5.x`). Set from the version the
/// Spike pins — `rns` 1.5.2 (PyPI, 2026-08-29) with `lxmf` 1.1.1;
/// overridable per-station via
/// [`[sidecar] pinned_version`](crate::config::SidecarSection::pinned_version).
pub const DEFAULT_PINNED_RNSD_VERSION: &str = "1.5";

/// The limit the radio itself puts on its airtime over about 15 seconds, the
/// value in Reticulum's example config. A short limit near the long one would
/// hold back a link handshake for the whole window, and the link can time out.
const SHORT_AIRTIME_LIMIT_PERCENT: f64 = 33.0;

/// Reticulum's default `announce_cap`, the percentage of an interface's bit rate
/// it may spend repeating other stations' announcements.
const DEFAULT_ANNOUNCE_CAP_PERCENT: f64 = 2.0;

/// The generated Reticulum config file name within the sidecar's config dir.
/// (`rnsd --config <dir>` reads `<dir>/config`.)
pub const RETICULUM_CONFIG_FILE: &str = "config";

/// A child that has stayed up at least this long is treated as healthy, so its
/// eventual exit restarts at the base backoff rather than a climbed one.
pub(crate) const HEALTHY_AFTER_SECS: u64 = 30;
/// Default grace between SIGTERM and SIGKILL when stopping the child on shutdown.
pub const SHUTDOWN_GRACE_SECS: u64 = 10;
/// The backoff ceiling (ADR-0013 appliance framing; ticket: doubling, cap 300).
const BACKOFF_CAP_SECS: u64 = 300;
/// Bound on the startup `rnsd --version` probe. A binary that never exits on
/// `--version` (a misconfigured wrapper) must not wedge the supervisor — which
/// would wedge `Station::shutdown`, since it awaits this task — so the probe is
/// raced against both a timeout and the shutdown signal.
const VERSION_CHECK_TIMEOUT_SECS: u64 = 15;

/// The supervisor's live state, mirrored into the `status` RPC's connectivity
/// block so an operator can read the sidecar's posture at a glance.
/// Purely derived degradation-legibility state — nothing here is signed or
/// persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SidecarState {
    /// Not configured to run (`[sidecar] enabled = false`), the default.
    Disabled,
    /// Enabled and coming up: validating the version pin and generating the
    /// config, before the first spawn.
    Starting,
    /// Running a managed `rnsd` of the given version.
    Running {
        /// The `rnsd` version string the supervisor validated at start.
        version: String,
    },
    /// Not running, and will not be retried this run: version drift (with drift
    /// disallowed), a missing/unrunnable binary, or a config that could not be
    /// written. The daemon runs on without the carrier.
    Degraded {
        /// A human-readable reason, surfaced in `status`.
        reason: String,
    },
    /// The child exited and the supervisor is waiting out its backoff before the
    /// next spawn attempt.
    Restarting {
        /// The consecutive-failure count (1 = first restart).
        attempt: u32,
        /// Whole seconds of backoff before the next attempt.
        backoff_secs: u64,
    },
}

impl SidecarState {
    /// Flattens the state into `(tag, version, reason)` for the status wire form,
    /// keeping this module independent of the RPC types.
    pub fn describe(&self) -> (&'static str, Option<String>, Option<String>) {
        match self {
            SidecarState::Disabled => ("disabled", None, None),
            SidecarState::Starting => ("starting", None, None),
            SidecarState::Running { version } => ("running", Some(version.clone()), None),
            SidecarState::Degraded { reason } => ("degraded", None, Some(reason.clone())),
            SidecarState::Restarting {
                attempt,
                backoff_secs,
            } => (
                "restarting",
                None,
                Some(format!("attempt {attempt}, next in {backoff_secs}s")),
            ),
        }
    }
}

/// Resolved supervisor inputs, assembled by [`Station::open`](crate::station::Station::open)
/// from the `[sidecar]` config and the data dir (the config carries paths and
/// whole seconds; this carries resolved paths and `Duration`s so tests can drive
/// it with sub-second backoff).
#[derive(Clone, Debug)]
pub struct SidecarConfig {
    /// The `rnsd` binary (path or bare name resolved via `PATH`).
    pub rnsd_path: PathBuf,
    /// The directory holding the generated Reticulum `config`.
    pub config_dir: PathBuf,
    /// The version pin (see [`DEFAULT_PINNED_RNSD_VERSION`]).
    pub pinned_version: String,
    /// Whether a version mismatch is permitted (development only).
    pub allow_version_drift: bool,
    /// The base restart backoff; doubles per consecutive failure, capped at
    /// [`BACKOFF_CAP_SECS`].
    pub restart_backoff: Duration,
    /// The TCP server interface (`host:port`) to template, if any.
    pub tcp_listen: Option<String>,
    /// The TCP client interfaces (`host:port`) to template.
    pub tcp_peers: Vec<String>,
    /// `[lora]`: the radio interface (`rnode`) to template, if configured, and
    /// the duty cycle that becomes its airtime limit. Without a radio the
    /// generated config carries a commented example.
    pub lora: LoraSection,
    /// Grace between SIGTERM and SIGKILL when stopping the child on shutdown
    /// (default [`SHUTDOWN_GRACE_SECS`]; small in tests).
    pub shutdown_grace: Duration,
    /// The environment `rnsd` and its version probe start with.
    pub env: ChildEnv,
}

impl SidecarConfig {
    /// The healthy-uptime threshold above which an exit resets the backoff.
    fn healthy_after(&self) -> Duration {
        Duration::from_secs(HEALTHY_AFTER_SECS)
    }
}

/// Runs the sidecar supervisor until `shutdown` is signalled.
///
/// Validates the `rnsd` version pin and generates the Reticulum config once, then
/// supervises the child: capturing its output, restarting it with backoff on
/// exit, and stopping it cleanly on shutdown. Any startup failure degrades to
/// [`SidecarState::Degraded`] and returns without ever propagating an error to
/// the daemon (ADR-0013: the sidecar's loss is a connectivity event, not fatal).
pub async fn supervise(
    cfg: SidecarConfig,
    state: Arc<ConnectivityState>,
    mut shutdown: watch::Receiver<bool>,
) {
    state.set_sidecar(SidecarState::Starting);

    // 1. Version pin. A mismatch (or an unrunnable binary) degrades and returns:
    // appliance discipline runs *without* the carrier rather than with an
    // unpinned one. The probe is bounded by a timeout AND raced against shutdown,
    // so a wrapper that never exits on `--version` cannot wedge this task — which
    // would in turn wedge `Station::shutdown`, which awaits it.
    let checked = tokio::select! {
        r = tokio::time::timeout(
            Duration::from_secs(VERSION_CHECK_TIMEOUT_SECS),
            check_version(&cfg),
        ) => r,
        _ = shutdown.changed() => return, // shutdown during startup: nothing to clean up
    };
    let version = match checked {
        Ok(Ok(v)) if matches_pin(&v, &cfg.pinned_version) => v,
        Ok(Ok(v)) if cfg.allow_version_drift => {
            tracing::warn!(
                found = %v,
                pinned = %cfg.pinned_version,
                "rnsd version drift permitted by [sidecar] allow_version_drift; \
                 running an UNPINNED Reticulum carrier (development only)"
            );
            v
        }
        Ok(Ok(v)) => {
            let reason = format!(
                "rnsd version {v} does not match pinned {} (set [sidecar] \
                 allow_version_drift for development)",
                cfg.pinned_version
            );
            tracing::warn!(%reason, "running degraded WITHOUT the Reticulum sidecar");
            state.set_sidecar(SidecarState::Degraded { reason });
            return;
        }
        Ok(Err(e)) => {
            let reason = format!("cannot run `{} --version`: {e}", cfg.rnsd_path.display());
            tracing::warn!(%reason, "running degraded WITHOUT the Reticulum sidecar");
            state.set_sidecar(SidecarState::Degraded { reason });
            return;
        }
        Err(_elapsed) => {
            let reason = format!(
                "`{} --version` did not return within {VERSION_CHECK_TIMEOUT_SECS}s",
                cfg.rnsd_path.display()
            );
            tracing::warn!(%reason, "running degraded WITHOUT the Reticulum sidecar");
            state.set_sidecar(SidecarState::Degraded { reason });
            return;
        }
    };

    // Warn (do not refuse) on a malformed interface address: it is silently
    // dropped from the generated config otherwise, leaving a `running` sidecar
    // with an interface the operator expected but does not have.
    for addr in cfg.tcp_listen.iter().chain(cfg.tcp_peers.iter()) {
        if split_host_port(addr).is_none() {
            tracing::warn!(
                addr = %addr,
                "malformed [sidecar] interface address (want host:port); omitted from the \
                 generated Reticulum config"
            );
        }
    }

    // 2. Generate the Reticulum config once (never overwrite an operator's edits).
    if let Err(e) = write_config_if_absent(
        &cfg.config_dir,
        cfg.tcp_listen.as_deref(),
        &cfg.tcp_peers,
        &cfg.lora,
    ) {
        let reason = format!(
            "cannot write Reticulum config in {}: {e}",
            cfg.config_dir.display()
        );
        tracing::warn!(%reason, "running degraded WITHOUT the Reticulum sidecar");
        state.set_sidecar(SidecarState::Degraded { reason });
        return;
    }

    // 3. Supervise loop: spawn, watch, restart with backoff, stop on shutdown.
    let mut attempt: u32 = 0;
    loop {
        if *shutdown.borrow() {
            break;
        }

        match spawn_rnsd(&cfg) {
            Ok(mut child) => {
                tracing::info!(
                    rnsd = %cfg.rnsd_path.display(),
                    version = %version,
                    config_dir = %cfg.config_dir.display(),
                    "Reticulum sidecar started"
                );
                state.set_sidecar(SidecarState::Running {
                    version: version.clone(),
                });
                capture_output(&mut child);
                let started = Instant::now();

                tokio::select! {
                    status = child.wait() => {
                        let ran = started.elapsed();
                        tracing::warn!(
                            ?status,
                            ran_secs = ran.as_secs(),
                            "rnsd exited; will restart after backoff"
                        );
                        // A child that stayed up counts as healthy: reset the
                        // backoff so a long-lived carrier that finally dies retries
                        // promptly, while a crash loop keeps climbing.
                        if ran >= cfg.healthy_after() {
                            attempt = 0;
                        }
                    }
                    // A change to `true`, or the sender dropped (`Err`) without a
                    // clean `shutdown()`, both mean "stop" — either way, do not
                    // fall through and respawn.
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            stop_child(&mut child, cfg.shutdown_grace).await;
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, rnsd = %cfg.rnsd_path.display(), "failed to spawn rnsd");
            }
        }

        // Back off before the next attempt, cut short by shutdown (or a dropped
        // sender — an `Err` from `changed()` — so a `Station` dropped without
        // `shutdown()` cannot spin this into a fork/kill hot loop).
        attempt = attempt.saturating_add(1);
        let backoff = backoff_for(attempt, cfg.restart_backoff);
        state.set_sidecar(SidecarState::Restarting {
            attempt,
            backoff_secs: backoff.as_secs(),
        });
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() { break; }
            }
        }
    }

    tracing::info!("Reticulum sidecar supervisor stopped");
}

const CHILD_ENV_ALLOWLIST: &[&str] = &[
    "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR",
];

/// The environment a sidecar child (`rnsd`, its version probe, the LXMF
/// adapter) starts with. It is built only through the allowlist filter, so it
/// can never hold an `RRN_*` variable such as the wallet passphrase.
#[derive(Clone, Debug)]
pub struct ChildEnv(Vec<(OsString, OsString)>);

impl ChildEnv {
    /// The station's own environment, filtered to the allowlist.
    pub fn inherit() -> Self {
        Self::from_source(std::env::vars_os())
    }

    pub(crate) fn from_source(source: impl IntoIterator<Item = (OsString, OsString)>) -> Self {
        Self(
            source
                .into_iter()
                .filter(|(name, _)| CHILD_ENV_ALLOWLIST.iter().any(|a| name.as_os_str() == *a))
                .collect(),
        )
    }
}

/// The only way to start a sidecar child: a command that runs `program` with
/// `env` and nothing else from the station's environment.
pub(crate) fn child_command(program: impl AsRef<OsStr>, env: &ChildEnv) -> std::process::Command {
    let mut cmd = std::process::Command::new(program);
    cmd.env_clear()
        .envs(env.0.iter().map(|(name, value)| (name, value)));
    cmd
}

/// Spawns `rnsd --config <dir>` with piped stdout/stderr, killed if the handle
/// drops.
fn spawn_rnsd(cfg: &SidecarConfig) -> std::io::Result<Child> {
    let mut cmd = Command::from(child_command(&cfg.rnsd_path, &cfg.env));
    cmd.arg("--config")
        .arg(&cfg.config_dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    // Put the child in its own process group so stop/restart can signal the
    // whole group: a wrapper `rnsd_path` that does not `exec` would otherwise
    // orphan the real `rnsd`, which keeps the shared-instance / TCP ports bound
    // and makes every later spawn fail (backoff climbs while it runs unmanaged).
    #[cfg(unix)]
    cmd.process_group(0);
    cmd.spawn()
}

/// Drains the child's stdout and stderr into `tracing` on background tasks.
fn capture_output(child: &mut Child) {
    if let Some(out) = child.stdout.take() {
        tokio::spawn(drain(out, "stdout"));
    }
    if let Some(err) = child.stderr.take() {
        tokio::spawn(drain(err, "stderr"));
    }
}

/// Reading to the end, whatever the bytes, keeps `rnsd` from blocking on a full
/// pipe with the liveness-only supervisor none the wiser.
async fn drain<R: AsyncRead + Unpin>(mut reader: R, stream: &'static str) {
    let mut chunk = [0u8; 4096];
    let mut log = LogDrain::new(LogSource::Rnsd { stream }, Instant::now());
    while let Ok(n @ 1..) = reader.read(&mut chunk).await {
        log.feed(&chunk[..n], Instant::now());
    }
    log.finish(Instant::now());
}

/// Stops the child: SIGTERM for a graceful exit, then SIGKILL if it outlasts the
/// grace period.
async fn stop_child(child: &mut Child, grace: Duration) {
    tracing::info!(grace_secs = grace.as_secs(), "stopping Reticulum sidecar");
    // Signal the child's whole process group (it leads its own, see `spawn_rnsd`),
    // so a non-exec wrapper's real `rnsd` goes down with it. `killpg` on a leader
    // pid targets exactly that group; a stray call is a harmless `ESRCH`.
    #[cfg(unix)]
    let pgid = child.id().map(|p| nix::unistd::Pid::from_raw(p as i32));
    #[cfg(unix)]
    if let Some(pgid) = pgid {
        let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGTERM);
    }
    match tokio::time::timeout(grace, child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            tracing::warn!("rnsd did not exit within grace; sending SIGKILL");
            #[cfg(unix)]
            if let Some(pgid) = pgid {
                let _ = nix::sys::signal::killpg(pgid, nix::sys::signal::Signal::SIGKILL);
            }
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
    }
}

/// Runs `rnsd --version` and extracts a dotted version. `rnsd` prints to stdout;
/// stderr is a fallback for builds that log it there.
async fn check_version(cfg: &SidecarConfig) -> std::io::Result<String> {
    // `kill_on_drop` so that if the caller's timeout fires (or shutdown cancels
    // this future), the probe child is reaped rather than leaked.
    let out = Command::from(child_command(&cfg.rnsd_path, &cfg.env))
        .arg("--version")
        .kill_on_drop(true)
        .output()
        .await?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    extract_version(&stdout)
        .or_else(|| extract_version(&stderr))
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "no version in `rnsd --version` output: {}",
                    stdout.trim().chars().take(200).collect::<String>()
                ),
            )
        })
}

/// Pulls the first dotted-numeric token (e.g. `0.9.6`) out of a `--version` line,
/// tolerating a leading `v` and trailing junk (`rnsd 0.9.6 (abc)` → `0.9.6`).
fn extract_version(text: &str) -> Option<String> {
    for tok in text.split_whitespace() {
        let v: String = tok
            .trim_start_matches('v')
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let mut parts = v.split('.');
        let major_ok = parts
            .next()
            .is_some_and(|f| !f.is_empty() && f.chars().all(|c| c.is_ascii_digit()));
        if major_ok && v.contains('.') {
            return Some(v);
        }
    }
    None
}

/// Whether `found` satisfies the `pin`. The pin is a dotted prefix — `"0.9"`
/// accepts any `0.9.x` — and a component of `x` or `*` is an explicit wildcard,
/// so `"0.9.x"` also accepts `0.9.6`. An empty pin accepts anything.
fn matches_pin(found: &str, pin: &str) -> bool {
    if pin.is_empty() {
        return true;
    }
    let fp: Vec<&str> = found.split('.').collect();
    let pp: Vec<&str> = pin.split('.').collect();
    if pp.len() > fp.len() {
        return false;
    }
    pp.iter()
        .zip(fp.iter())
        .all(|(p, f)| *p == "x" || *p == "*" || p == f)
}

/// The backoff for the `attempt`-th consecutive failure: `base * 2^(attempt-1)`,
/// capped at [`BACKOFF_CAP_SECS`].
pub(crate) fn backoff_for(attempt: u32, base: Duration) -> Duration {
    // Cap the shift below u32's 31-bit limit; `checked_mul` catches the rest and
    // the final `min` clamps to the ceiling regardless.
    let shift = attempt.saturating_sub(1).min(31);
    let scaled = base
        .checked_mul(1u32 << shift)
        .unwrap_or_else(|| Duration::from_secs(BACKOFF_CAP_SECS));
    scaled.min(Duration::from_secs(BACKOFF_CAP_SECS))
}

/// Writes the generated Reticulum config into `dir` if `dir/config` is absent,
/// creating `dir`. Returns the config path. Never overwrites an existing file —
/// an operator's hand-tuned config wins.
pub fn write_config_if_absent(
    dir: &Path,
    tcp_listen: Option<&str>,
    tcp_peers: &[String],
    lora: &LoraSection,
) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(RETICULUM_CONFIG_FILE);
    if !path.exists() {
        std::fs::write(&path, render_reticulum_config(tcp_listen, tcp_peers, lora))?;
    }
    Ok(path)
}

/// Renders a minimal Reticulum config (RNS ConfigObj format) with the TCP
/// interfaces the station names — a server stanza for `tcp_listen` and one client
/// stanza per `tcp_peers` entry — plus, when `[lora.rnode]` is set, an active
/// `RNodeInterface` stanza for the physical LoRa radio (ADR-0013), limited in
/// airtime only if `[lora] duty_cycle_percent` is set. When `rnode` is absent the
/// config carries
/// a **commented** RNode example and a docs pointer instead, so a station never
/// transmits on a frequency or power nobody chose.
///
/// Transport forwarding and a shared instance are enabled: a station is a relay
/// node, and the shared instance's local control socket is what a later health
/// probe (`rnstatus`) and the Reticulum transport will speak to.
pub fn render_reticulum_config(
    tcp_listen: Option<&str>,
    tcp_peers: &[String],
    lora: &LoraSection,
) -> String {
    let mut s = String::new();
    s.push_str(
        "# Generated by the Railroad Network station (ADR-0013).\n\
         # Reticulum is a CARRIER ONLY: integrity and authenticity live in the\n\
         # signatures on the carried records, never in this transport. Edit to\n\
         # taste; the station regenerates this file only when it is absent.\n\n",
    );
    // Keys verified against the RNS 1.5 manual (using.html example config): a
    // relay node forwards (enable_transport), and the shared instance exposes the
    // local control socket that `rnstatus` and the status probe query.
    s.push_str(
        "[reticulum]\n  \
         enable_transport = Yes\n  \
         share_instance = Yes\n  \
         shared_instance_port = 37428\n  \
         instance_control_port = 37429\n\n",
    );
    s.push_str("[logging]\n  loglevel = 4\n\n");
    s.push_str("[interfaces]\n\n");

    if let Some(listen) = tcp_listen {
        if let Some((ip, port)) = split_host_port(listen) {
            s.push_str(&format!(
                "  [[TCP Server Interface]]\n    \
                 type = TCPServerInterface\n    \
                 interface_enabled = True\n    \
                 listen_ip = {ip}\n    \
                 listen_port = {port}\n\n"
            ));
        }
    }

    for (i, peer) in tcp_peers.iter().enumerate() {
        if let Some((host, port)) = split_host_port(peer) {
            s.push_str(&format!(
                "  [[TCP Client Interface {n}]]\n    \
                 type = TCPClientInterface\n    \
                 interface_enabled = True\n    \
                 target_host = {host}\n    \
                 target_port = {port}\n\n",
                n = i + 1
            ));
        }
    }

    let limit = airtime_limit_keys(lora.duty_cycle_percent);
    match &lora.rnode {
        Some(r) => {
            // Physical LoRa radio (ADR-0013). RNS RNodeInterface keys, verified
            // against the RNS 1.5 manual (interfaces.html, "RNode LoRa Interface").
            // frequency/txpower carry no defaults in [lora.rnode] — an active radio
            // is always a deliberate, region-aware operator choice.
            s.push_str(&format!(
                "  [[RNode LoRa Interface]]\n    \
                 type = RNodeInterface\n    \
                 interface_enabled = True\n    \
                 port = {port}\n    \
                 frequency = {freq}\n    \
                 bandwidth = {bw}\n    \
                 txpower = {txp}\n    \
                 spreadingfactor = {sf}\n    \
                 codingrate = {cr}\n",
                port = r.port,
                freq = r.frequency_hz,
                bw = r.bandwidth_hz,
                txp = r.tx_power_dbm,
                sf = r.spreading_factor,
                cr = r.coding_rate,
            ));
            for line in &limit {
                s.push_str(&format!("    {line}\n"));
            }
            s.push('\n');
        }
        None => {
            // No radio configured: leave a commented example, never an active
            // interface. Frequency and TX power MUST be chosen for the operator's
            // region — see docs/lora-radio-bringup.md and its compliance table.
            s.push_str(
                "  # No LoRa radio configured. To carry station traffic over a\n  \
                 # radio, set [lora.rnode] in the station config (frequency_hz and\n  \
                 # tx_power_dbm have NO defaults — you must choose values that are\n  \
                 # legal for your region; see docs/lora-radio-bringup.md and its\n  \
                 # regional compliance table), or add a stanza like the one below by\n  \
                 # hand. Every node on one LoRa network must share the same\n  \
                 # frequency, bandwidth, and spreading factor.\n  \
                 #  [[RNode LoRa Interface]]\n  \
                 #    type = RNodeInterface\n  \
                 #    interface_enabled = True\n  \
                 #    port = /dev/ttyACM0\n  \
                 #    frequency = 867200000\n  \
                 #    bandwidth = 125000\n  \
                 #    txpower = 7\n  \
                 #    spreadingfactor = 8\n  \
                 #    codingrate = 5\n",
            );
            for line in &limit {
                s.push_str(&format!("  #    {line}\n"));
            }
            s.push('\n');
        }
    }

    s
}

fn airtime_limit_keys(duty_cycle_percent: Option<f64>) -> Vec<String> {
    let Some(long) = duty_cycle_percent else {
        return Vec::new();
    };
    let short = long.max(SHORT_AIRTIME_LIMIT_PERCENT);
    // Half the limit at most, as a share of the bit rate, so that however many
    // stations are heard their repeats cannot use up the radio's hour.
    let announce_cap = (long / 2.0).min(DEFAULT_ANNOUNCE_CAP_PERCENT);
    vec![
        format!("airtime_limit_long = {long}"),
        format!("airtime_limit_short = {short}"),
        format!("announce_cap = {announce_cap}"),
    ]
}

/// Splits `host:port` on the last colon; a bracketed IPv6 literal keeps its
/// bracket-stripped form (`[::1]:4242` → `::1`, `4242`), since RNS wants a bare
/// `listen_ip` / `target_host`.
fn split_host_port(s: &str) -> Option<(&str, &str)> {
    let (host, port) = s.rsplit_once(':')?;
    let host = host.strip_prefix('[').unwrap_or(host);
    let host = host.strip_suffix(']').unwrap_or(host);
    if host.is_empty() || port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((host, port))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::log_drain::tests::{assert_bounded_and_escaped, captured_log, hostile_output};
    use std::io::Write;

    // --- pure helpers ------------------------------------------------------

    #[test]
    fn extract_version_pulls_dotted_token() {
        assert_eq!(extract_version("rnsd 0.9.6").as_deref(), Some("0.9.6"));
        assert_eq!(extract_version("rnsd v0.9.6").as_deref(), Some("0.9.6"));
        assert_eq!(
            extract_version("Reticulum Network Stack 0.9.6 (rnsd)").as_deref(),
            Some("0.9.6")
        );
        assert_eq!(extract_version("0.9").as_deref(), Some("0.9"));
        // No dotted-numeric token.
        assert_eq!(extract_version("rnsd"), None);
        assert_eq!(extract_version(""), None);
    }

    #[test]
    fn pin_matching_is_a_dotted_prefix_with_wildcards() {
        assert!(matches_pin("0.9.6", "0.9"));
        assert!(matches_pin("0.9.6", "0.9.6"));
        assert!(matches_pin("0.9.6", "0.9.x"));
        assert!(matches_pin("0.9.6", "0.9.*"));
        assert!(matches_pin("0.9.6", "")); // empty pin accepts anything
                                           // Non-matches.
        assert!(!matches_pin("0.10.0", "0.9"));
        assert!(!matches_pin("0.9.6", "0.9.7"));
        assert!(!matches_pin("0.9", "0.9.6")); // pin longer than found
        assert!(!matches_pin("1.0.0", "0.9"));
    }

    #[test]
    fn backoff_doubles_and_caps() {
        let base = Duration::from_secs(5);
        assert_eq!(backoff_for(1, base), Duration::from_secs(5));
        assert_eq!(backoff_for(2, base), Duration::from_secs(10));
        assert_eq!(backoff_for(3, base), Duration::from_secs(20));
        assert_eq!(backoff_for(4, base), Duration::from_secs(40));
        // Climbs to the 300s ceiling and stays there (no overflow at high attempt).
        assert_eq!(backoff_for(20, base), Duration::from_secs(BACKOFF_CAP_SECS));
        assert_eq!(backoff_for(64, base), Duration::from_secs(BACKOFF_CAP_SECS));
    }

    // --- config template (step 2) -----------------------------------------

    fn lora_eu868() -> LoraSection {
        LoraSection {
            rnode: Some(crate::config::RNodeSection {
                port: "/dev/ttyACM0".to_string(),
                frequency_hz: 867_200_000,
                tx_power_dbm: 7,
                bandwidth_hz: 125_000,
                spreading_factor: 8,
                coding_rate: 5,
            }),
            ..LoraSection::default()
        }
    }

    #[test]
    fn config_template_renders_named_interfaces() {
        let cfg = render_reticulum_config(
            Some("0.0.0.0:4242"),
            &[
                "203.0.113.7:4242".to_string(),
                "198.51.100.9:5000".to_string(),
            ],
            &LoraSection::default(),
        );
        // Section headers RNS expects.
        assert!(cfg.contains("[reticulum]"));
        assert!(cfg.contains("[interfaces]"));
        assert!(cfg.contains("enable_transport = Yes"));
        // The server interface.
        assert!(cfg.contains("[[TCP Server Interface]]"));
        assert!(cfg.contains("type = TCPServerInterface"));
        assert!(cfg.contains("listen_ip = 0.0.0.0"));
        assert!(cfg.contains("listen_port = 4242"));
        // Both client interfaces.
        assert!(cfg.contains("type = TCPClientInterface"));
        assert!(cfg.contains("target_host = 203.0.113.7"));
        assert!(cfg.contains("target_port = 4242"));
        assert!(cfg.contains("target_host = 198.51.100.9"));
        assert!(cfg.contains("target_port = 5000"));
    }

    #[test]
    fn config_template_omits_absent_interfaces() {
        let cfg = render_reticulum_config(None, &[], &LoraSection::default());
        assert!(cfg.contains("[interfaces]"));
        assert!(!cfg.contains("TCPServerInterface"));
        assert!(!cfg.contains("TCPClientInterface"));
    }

    #[test]
    fn config_template_renders_active_rnode_interface_when_configured() {
        let cfg = render_reticulum_config(None, &[], &lora_eu868());
        assert!(cfg.contains("[[RNode LoRa Interface]]"));
        assert!(cfg.contains("type = RNodeInterface"));
        assert!(cfg.contains("interface_enabled = True"));
        assert!(cfg.contains("port = /dev/ttyACM0"));
        assert!(cfg.contains("frequency = 867200000"));
        assert!(cfg.contains("bandwidth = 125000"));
        assert!(cfg.contains("txpower = 7"));
        assert!(cfg.contains("spreadingfactor = 8"));
        assert!(cfg.contains("codingrate = 5"));
        // The configured stanza is live, not left commented out.
        assert!(!cfg.contains("#    type = RNodeInterface"));
    }

    #[test]
    fn config_template_leaves_commented_rnode_example_when_absent() {
        let cfg = render_reticulum_config(Some("0.0.0.0:4242"), &[], &LoraSection::default());
        // No active radio: the RNodeInterface appears only inside a comment, with a
        // pointer to the bring-up runbook so the operator makes a deliberate choice.
        assert!(cfg.contains("docs/lora-radio-bringup.md"));
        assert!(cfg.contains("#    type = RNodeInterface"));
        assert!(!cfg.contains("\n    type = RNodeInterface"));
        // No line enables a radio interface — every RNodeInterface mention is a
        // comment.
        for line in cfg.lines() {
            if line.contains("RNodeInterface") {
                assert!(
                    line.trim_start().starts_with('#'),
                    "uncommented RNodeInterface line leaked: {line:?}"
                );
            }
        }
    }

    #[test]
    fn the_commented_radio_example_carries_the_configured_duty_cycle() {
        let unlimited = render_reticulum_config(None, &[], &LoraSection::default());
        assert!(!unlimited.contains("airtime_limit"), "{unlimited}");
        assert!(!unlimited.contains("announce_cap"), "{unlimited}");

        let lora = LoraSection {
            duty_cycle_percent: Some(10.0),
            ..LoraSection::default()
        };
        let cfg = render_reticulum_config(None, &[], &lora);
        assert!(cfg.contains("#    airtime_limit_long = 10\n"), "{cfg}");
        assert!(cfg.contains("#    airtime_limit_short = 33\n"), "{cfg}");
        assert!(cfg.contains("#    announce_cap = 2\n"), "{cfg}");
    }

    #[test]
    fn write_config_is_idempotent_and_never_clobbers() {
        let dir = tempfile::tempdir().unwrap();
        let cfgdir = dir.path().join("reticulum");
        let path =
            write_config_if_absent(&cfgdir, Some("0.0.0.0:4242"), &[], &LoraSection::default())
                .unwrap();
        assert!(path.exists());
        assert_eq!(path.file_name().unwrap(), RETICULUM_CONFIG_FILE);
        // An operator edit survives a second call (absent-only write).
        std::fs::write(&path, "OPERATOR EDIT").unwrap();
        let again =
            write_config_if_absent(&cfgdir, Some("0.0.0.0:4242"), &[], &LoraSection::default())
                .unwrap();
        assert_eq!(again, path);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "OPERATOR EDIT");
    }

    // --- supervisor, against a fake `rnsd` shell script --------------------

    /// Writes an executable shell script standing in for `rnsd`, and runs it
    /// once before handing it over. The first run of a new file can fail as
    /// "text file busy" on Linux, while a child another test started still holds
    /// the handle it was written with, and can take seconds on a busy macOS,
    /// which checks it first. Neither may count against the time limits below.
    #[cfg(unix)]
    fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        const FIRST_RUN: &str = "--first-run";
        let body = body.replacen('\n', &format!("\n[ \"$1\" = {FIRST_RUN} ] && exit 0\n"), 1);
        let path = dir.join(name);
        std::fs::write(&path, body).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let started = Instant::now();
        loop {
            match std::process::Command::new(&path).arg(FIRST_RUN).status() {
                Ok(status) => {
                    assert!(status.success(), "{name}: {status}");
                    return path;
                }
                Err(e)
                    if e.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && started.elapsed() < Duration::from_secs(30) =>
                {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("run {name}: {e}"),
            }
        }
    }

    #[cfg(unix)]
    fn test_cfg(rnsd: PathBuf, config_dir: PathBuf) -> SidecarConfig {
        SidecarConfig {
            rnsd_path: rnsd,
            config_dir,
            pinned_version: "1.5".to_string(),
            allow_version_drift: false,
            // Sub-second base so restart tests run in tens of milliseconds.
            restart_backoff: Duration::from_millis(20),
            tcp_listen: Some("127.0.0.1:4242".to_string()),
            tcp_peers: vec![],
            lora: LoraSection::default(),
            // Short grace so the SIGKILL-fallback path is fast to exercise.
            shutdown_grace: Duration::from_millis(500),
            env: ChildEnv::inherit(),
        }
    }

    #[cfg(unix)]
    fn state_for() -> Arc<ConnectivityState> {
        Arc::new(ConnectivityState::new(vec![], "127.0.0.1:0".into(), false))
    }

    /// Spawns the supervisor and returns its join handle plus the shutdown sender.
    #[cfg(unix)]
    fn run_supervisor(
        cfg: SidecarConfig,
        state: Arc<ConnectivityState>,
    ) -> (tokio::task::JoinHandle<()>, watch::Sender<bool>) {
        let (tx, rx) = watch::channel(false);
        let handle = tokio::spawn(supervise(cfg, state, rx));
        (handle, tx)
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn version_mismatch_degrades_without_running() {
        let dir = tempfile::tempdir().unwrap();
        // A fake rnsd whose version does not match the "0.9" pin.
        let rnsd = write_script(
            dir.path(),
            "rnsd",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"rnsd 0.1.0\"; exit 0; fi\nsleep 3600\n",
        );
        let state = state_for();
        let (handle, _tx) =
            run_supervisor(test_cfg(rnsd, dir.path().join("reticulum")), state.clone());
        // It should return promptly, having degraded.
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor returned")
            .unwrap();
        match state.sidecar_snapshot() {
            SidecarState::Degraded { reason } => assert!(reason.contains("0.1.0")),
            other => panic!("expected Degraded, got {other:?}"),
        }
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn missing_binary_degrades() {
        let dir = tempfile::tempdir().unwrap();
        let rnsd = dir.path().join("does-not-exist");
        let state = state_for();
        let (handle, _tx) =
            run_supervisor(test_cfg(rnsd, dir.path().join("reticulum")), state.clone());
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor returned")
            .unwrap();
        assert!(matches!(
            state.sidecar_snapshot(),
            SidecarState::Degraded { .. }
        ));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn drift_allowed_runs_and_writes_config() {
        let dir = tempfile::tempdir().unwrap();
        let rnsd = write_script(
            dir.path(),
            "rnsd",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"rnsd 0.1.0\"; exit 0; fi\nsleep 3600\n",
        );
        let cfgdir = dir.path().join("reticulum");
        let mut cfg = test_cfg(rnsd, cfgdir.clone());
        cfg.allow_version_drift = true;
        let state = state_for();
        let (handle, tx) = run_supervisor(cfg, state.clone());
        // Wait for it to reach Running.
        wait_for(&state, Duration::from_secs(5), |s| {
            matches!(s, SidecarState::Running { .. })
        })
        .await;
        // The config was generated.
        assert!(cfgdir.join(RETICULUM_CONFIG_FILE).exists());
        // Clean shutdown.
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor stopped")
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crash_loop_backs_off_and_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let counter = dir.path().join("starts.log");
        // A fake rnsd that reports a matching version, records each run start,
        // then exits non-zero — a crash loop.
        let body = format!(
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"rnsd 1.5.2\"; exit 0; fi\n\
             echo start >> \"{}\"\nexit 1\n",
            counter.display()
        );
        let rnsd = write_script(dir.path(), "rnsd", &body);
        let state = state_for();
        let (handle, tx) =
            run_supervisor(test_cfg(rnsd, dir.path().join("reticulum")), state.clone());
        // Poll until the crash loop has restarted at least once (spawning real
        // shell processes is slow under a loaded test run, so wait rather than
        // fix a sleep). The 20ms base backoff keeps this well under the bound.
        let start = Instant::now();
        let mut starts = 0;
        while start.elapsed() < Duration::from_secs(10) {
            starts = std::fs::read_to_string(&counter)
                .map(|s| s.lines().count())
                .unwrap_or(0);
            if starts >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor stopped")
            .unwrap();
        assert!(
            starts >= 2,
            "expected the crash loop to restart at least once, saw {starts} start(s)"
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clean_shutdown_stops_a_running_child() {
        let dir = tempfile::tempdir().unwrap();
        let rnsd = write_script(
            dir.path(),
            "rnsd",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"rnsd 1.5.2\"; exit 0; fi\n\
             echo up\nwhile true; do sleep 0.05; done\n",
        );
        let state = state_for();
        let (handle, tx) =
            run_supervisor(test_cfg(rnsd, dir.path().join("reticulum")), state.clone());
        wait_for(&state, Duration::from_secs(5), |s| {
            matches!(s, SidecarState::Running { .. })
        })
        .await;
        tx.send(true).unwrap();
        // The supervisor must return promptly (well within the SIGTERM grace).
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor stopped after shutdown")
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_child_that_ignores_sigterm_is_sigkilled_after_grace() {
        let dir = tempfile::tempdir().unwrap();
        // Traps (ignores) SIGTERM, so only the SIGKILL fallback can stop it.
        let rnsd = write_script(
            dir.path(),
            "rnsd",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo \"rnsd 1.5.2\"; exit 0; fi\n\
             trap '' TERM\necho up\nwhile true; do sleep 0.05; done\n",
        );
        let state = state_for();
        let (handle, tx) =
            run_supervisor(test_cfg(rnsd, dir.path().join("reticulum")), state.clone());
        wait_for(&state, Duration::from_secs(5), |s| {
            matches!(s, SidecarState::Running { .. })
        })
        .await;
        tx.send(true).unwrap();
        // SIGTERM is ignored, so the supervisor waits the 500ms grace then
        // SIGKILLs — it must still return (well under this bound).
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor SIGKILLed the child and stopped")
            .unwrap();
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_during_a_hanging_version_probe_does_not_wedge() {
        let dir = tempfile::tempdir().unwrap();
        // `--version` never returns: without the shutdown race this would wedge
        // the supervisor (and, in the daemon, `Station::shutdown`).
        let rnsd = write_script(
            dir.path(),
            "rnsd",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then sleep 3600; fi\nsleep 3600\n",
        );
        let state = state_for();
        let (handle, tx) =
            run_supervisor(test_cfg(rnsd, dir.path().join("reticulum")), state.clone());
        // Let the probe get going, then signal shutdown; the supervisor must
        // return promptly rather than block on the hung `--version`.
        tokio::time::sleep(Duration::from_millis(100)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor returned despite the hung version probe")
            .unwrap();
    }

    #[test]
    fn child_env_keeps_only_the_allowlist() {
        let source = [
            ("PATH", "/usr/bin:/bin"),
            ("RRN_PASSPHRASE", "hunter2"),
            ("RRN_WALLET_PASSPHRASE", "hunter3"),
            ("PYTHONPATH", "/tmp/evil"),
        ]
        .map(|(k, v)| (OsString::from(k), OsString::from(v)));
        let cmd = child_command("rnsd", &ChildEnv::from_source(source));
        assert_eq!(
            cmd.get_envs().collect::<Vec<_>>(),
            vec![(OsStr::new("PATH"), Some(OsStr::new("/usr/bin:/bin")))]
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rnsd_child_does_not_inherit_the_wallet_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let rnsd = write_script(
            dir.path(),
            "rnsd",
            "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then env > \"$(dirname \"$0\")/probe-env.txt\"; \
             echo \"rnsd 1.5.2\"; exit 0; fi\n\
             env > \"$2/env.tmp\" && mv \"$2/env.tmp\" \"$2/env.txt\"\n\
             while true; do sleep 0.05; done\n",
        );
        let cfgdir = dir.path().join("reticulum");
        let state = state_for();
        let cfg = SidecarConfig {
            env: ChildEnv::from_source(test_env_with_passphrase()),
            ..test_cfg(rnsd, cfgdir.clone())
        };
        let (handle, tx) = run_supervisor(cfg, state.clone());
        let env_file = cfgdir.join("env.txt");
        let start = Instant::now();
        while !env_file.exists() && start.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .expect("supervisor stopped")
            .unwrap();
        for file in [env_file, dir.path().join("probe-env.txt")] {
            let env = std::fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("{} not written: {e}", file.display()));
            assert_child_env_is_scrubbed(&env, &file.display().to_string());
        }
    }

    /// A source environment holding `PATH` and the wallet passphrase.
    #[cfg(unix)]
    pub(crate) fn test_env_with_passphrase() -> Vec<(OsString, OsString)> {
        vec![
            ("PATH".into(), std::env::var_os("PATH").expect("PATH set")),
            ("RRN_PASSPHRASE".into(), "sentinel-passphrase".into()),
            ("RRN_WALLET_PASSPHRASE".into(), "sentinel-wallet".into()),
        ]
    }

    /// Asserts a child's `env` dump came from the injected allowlist alone.
    /// Cargo sets `CARGO_*` in every test process, so one of those in the dump
    /// means a spawn did not start from a cleared environment.
    #[cfg(unix)]
    pub(crate) fn assert_child_env_is_scrubbed(env: &str, child: &str) {
        assert!(
            env.lines().any(|l| l.starts_with("PATH=")),
            "{child}: PATH missing"
        );
        assert!(!env.contains("sentinel"), "{child}: passphrase inherited");
        assert!(
            !env.lines().any(|l| l.starts_with("CARGO_")),
            "{child}: inherited the parent environment"
        );
    }

    #[test]
    fn split_host_port_handles_ipv6_and_rejects_malformed() {
        assert_eq!(split_host_port("0.0.0.0:4242"), Some(("0.0.0.0", "4242")));
        assert_eq!(split_host_port("[::1]:4242"), Some(("::1", "4242")));
        assert_eq!(split_host_port("4242"), None); // no colon
        assert_eq!(split_host_port("host:"), None); // empty port
        assert_eq!(split_host_port(":4242"), None); // empty host
        assert_eq!(split_host_port("host:abc"), None); // non-numeric port
    }

    /// A fake child line reaches `tracing` at debug on target `rnsd`.
    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn child_output_is_captured_to_tracing() {
        use std::sync::{Arc as StdArc, Mutex};
        use tracing::Level;

        // A subscriber that appends formatted events into a shared buffer.
        #[derive(Clone)]
        struct BufWriter(StdArc<Mutex<Vec<u8>>>);
        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for BufWriter {
            type Writer = BufGuard;
            fn make_writer(&'a self) -> Self::Writer {
                BufGuard(self.0.clone())
            }
        }
        struct BufGuard(StdArc<Mutex<Vec<u8>>>);
        impl Write for BufGuard {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let buf = StdArc::new(Mutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(Level::DEBUG)
            .with_writer(BufWriter(buf.clone()))
            .finish();
        // Single-threaded runtime: the drain task polls on this thread, so the
        // thread-local default subscriber applies to it.
        let _guard = tracing::subscriber::set_default(subscriber);

        // A pipe carrying one sentinel line, closed so the drain reaches EOF.
        let (mut w, r) = tokio::io::duplex(64);
        {
            use tokio::io::AsyncWriteExt;
            w.write_all(b"RNSD-SENTINEL up\n").await.unwrap();
            w.shutdown().await.unwrap();
        }
        drain(r, "stdout").await;

        let logged = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
        assert!(
            logged.contains("RNSD-SENTINEL up"),
            "sentinel not captured; log was: {logged}"
        );
    }

    #[test]
    fn rnsd_log_text_is_escaped_cut_and_rate_limited() {
        let stream = hostile_output();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let log = captured_log(|| runtime.block_on(drain(&stream[..], "stdout")));
        assert_bounded_and_escaped(&log);
    }

    /// Polls `state`'s sidecar snapshot until `pred` holds or the timeout elapses.
    #[cfg(unix)]
    async fn wait_for(
        state: &Arc<ConnectivityState>,
        timeout: Duration,
        pred: impl Fn(&SidecarState) -> bool,
    ) {
        let start = Instant::now();
        loop {
            if pred(&state.sidecar_snapshot()) {
                return;
            }
            if start.elapsed() > timeout {
                panic!(
                    "state did not satisfy predicate within {timeout:?}; last = {:?}",
                    state.sidecar_snapshot()
                );
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
