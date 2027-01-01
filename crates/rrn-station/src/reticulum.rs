//! `FrameTransport` over the supervised Reticulum LXMF adapter (ADR-0026 §3).
//!
//! ADR-0026 ratified the sidecar and found the decisive constraint: **RNS exposes
//! no language-neutral send/receive RPC**. The supported way to move an LXMF
//! message is the in-process Python `RNS` + `LXMF` API attaching to a running
//! `rnsd` shared instance. So the station drives a small, supervised **Python
//! adapter co-process** (`scripts/reticulum/lxmf_adapter.py`) over a local
//! length-prefixed binary pipe: hand it `{destination, opaque frame bytes}`, it
//! does the `LXMF.LXMessage` / `handle_outbound` dance; it hands back
//! `{source, opaque frame bytes}` on delivery. The adapter is carrier plumbing and
//! holds no RRN key — integrity stays in the app-layer sealed/signed envelopes the
//! [`DtnSyncer`](crate::dtn_sync) moves (ADR-0013).
//!
//! This module is the Rust half: the [line protocol](`codec`) (unit-tested) and
//! [`ReticulumTransport`], a [`FrameTransport`] that spawns the adapter, writes
//! outbound frames to its stdin, and drains inbound frames a background reader
//! thread collects from its stdout. The real end-to-end path (adapter ↔ `rnsd` ↔
//! `rnsd` ↔ adapter) is exercised in the integration spike lane.
//!
//! The adapter's stdout carries frames and nothing else; its stderr is its log.
//! An adapter the station can no longer read is down even while its process
//! runs ([`ReticulumTransport::is_alive`]), and the daemon restarts it.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use rrn_protocol::transport::{Endpoint, FrameTransport, TransportError, TransportProfile};

use crate::sidecar::{child_command, ChildEnv};

type Inbox = Arc<Mutex<VecDeque<(Endpoint, Vec<u8>)>>>;

/// The length-prefixed binary framing the station and the Python adapter speak
/// over the pipe. Each message is `u32` big-endian total body length, then the
/// body: a `u16` endpoint-string length, the endpoint (UTF-8 Reticulum
/// destination hex), then the raw carrier frame. Deliberately tiny and explicit
/// so the two languages cannot disagree about it.
///
/// One adapter → station message is a **drop notice** rather than a delivery:
/// when the adapter drops an outbound frame before handing it to LXMF (a bad
/// destination, or an identity it cannot recall), it writes the frame back
/// verbatim under the endpoint [`DROPPED_PREFIX`](codec::DROPPED_PREFIX) +
/// destination, so the station can refund the airtime it charged for it. A
/// real source is lowercase hex and never starts with `!`.
pub mod codec {
    /// The endpoint prefix of an adapter drop notice.
    pub const DROPPED_PREFIX: &str = "!dropped:";

    /// Encodes one `(endpoint, frame)` message. Same shape both directions
    /// (outbound `endpoint` = destination, inbound `endpoint` = source).
    pub fn encode(endpoint: &str, frame: &[u8]) -> Vec<u8> {
        let ep = endpoint.as_bytes();
        let body_len = 2 + ep.len() + frame.len();
        let mut out = Vec::with_capacity(4 + body_len);
        out.extend_from_slice(&(body_len as u32).to_be_bytes());
        out.extend_from_slice(&(ep.len() as u16).to_be_bytes());
        out.extend_from_slice(ep);
        out.extend_from_slice(frame);
        out
    }

    /// Reads one message from `r`, or `None` at clean EOF. Returns the endpoint
    /// string and the frame bytes. Refuses a body larger than `max_body` **before
    /// allocating it**, so a peer (or a buggy adapter) cannot make us allocate an
    /// arbitrary `u32` of memory per message.
    pub fn read_message<R: std::io::Read>(
        r: &mut R,
        max_body: usize,
    ) -> std::io::Result<Option<(String, Vec<u8>)>> {
        let mut len_buf = [0u8; 4];
        match r.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e),
        }
        let body_len = u32::from_be_bytes(len_buf) as usize;
        if body_len > max_body {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("adapter message body {body_len} exceeds the {max_body}-byte cap"),
            ));
        }
        let mut body = vec![0u8; body_len];
        r.read_exact(&mut body)?;
        if body.len() < 2 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "adapter message shorter than its endpoint-length prefix",
            ));
        }
        let ep_len = u16::from_be_bytes([body[0], body[1]]) as usize;
        if body.len() < 2 + ep_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "adapter message endpoint length exceeds the message body",
            ));
        }
        let endpoint = String::from_utf8_lossy(&body[2..2 + ep_len]).into_owned();
        let frame = body[2 + ep_len..].to_vec();
        Ok(Some((endpoint, frame)))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Inbound {
    Frame { source: Endpoint, frame: Vec<u8> },
    Dropped { dest: Endpoint, frame: Vec<u8> },
}

fn route_inbound(endpoint: String, frame: Vec<u8>) -> Inbound {
    match endpoint.strip_prefix(codec::DROPPED_PREFIX) {
        Some(dest) => Inbound::Dropped {
            dest: Endpoint::new(dest),
            frame,
        },
        None => Inbound::Frame {
            source: Endpoint::new(endpoint),
            frame,
        },
    }
}

const LOG_LINE_MAX_BYTES: usize = 512;
/// The most adapter log lines the station records per [`LOG_WINDOW`]. A stranger
/// on the radio can make Reticulum log, so the station's own log is rate limited.
const LOG_LINES_PER_WINDOW: u32 = 20;
const LOG_WINDOW: Duration = Duration::from_secs(10);

struct LogRate {
    window_start: Instant,
    recorded: u32,
    suppressed: u64,
}

impl LogRate {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            recorded: 0,
            suppressed: 0,
        }
    }

    fn record(&mut self, line: &[u8], now: Instant) {
        if now.duration_since(self.window_start) >= LOG_WINDOW {
            self.report_suppressed();
            self.window_start = now;
            self.recorded = 0;
        }
        if self.recorded == LOG_LINES_PER_WINDOW {
            self.suppressed += 1;
            return;
        }
        self.recorded += 1;
        let line = String::from_utf8_lossy(line);
        tracing::debug!(target: "lxmf_adapter", "{line:?}");
    }

    fn report_suppressed(&mut self) {
        if self.suppressed > 0 {
            tracing::debug!(
                target: "lxmf_adapter",
                suppressed = self.suppressed,
                "adapter log lines not recorded"
            );
            self.suppressed = 0;
        }
    }
}

/// Reads the adapter's log stream to its end, whatever it holds, so the adapter
/// never blocks writing to it.
fn drain_log(mut stream: impl Read) {
    let mut chunk = [0u8; 4096];
    let mut line = Vec::with_capacity(LOG_LINE_MAX_BYTES);
    let mut rate = LogRate::new(Instant::now());
    loop {
        let read = match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        for &byte in &chunk[..read] {
            if byte == b'\n' {
                rate.record(&line, Instant::now());
                line.clear();
            } else if line.len() < LOG_LINE_MAX_BYTES {
                line.push(byte);
            }
        }
    }
    if !line.is_empty() {
        rate.record(&line, Instant::now());
    }
    rate.report_suppressed();
}

/// The adapter supervisor's live state, mirrored into the `status` RPC's
/// connectivity block. Nothing here is signed or persisted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdapterState {
    /// No adapter is configured, or the sidecar is off.
    Disabled,
    /// Waiting for the sidecar to be running.
    Waiting,
    /// Running, and the station is reading it.
    Running,
    /// Down, and waiting out a backoff before the next spawn.
    Restarting {
        /// The consecutive-failure count (1 = first restart).
        attempt: u32,
        /// Whole seconds of backoff before the next attempt.
        backoff_secs: u64,
        /// Why the last one counted as down.
        cause: String,
    },
}

impl AdapterState {
    /// Flattens the state into `(tag, reason)` for the status wire form.
    pub fn describe(&self) -> (&'static str, Option<String>) {
        match self {
            AdapterState::Disabled => ("disabled", None),
            AdapterState::Waiting => ("waiting", None),
            AdapterState::Running => ("running", None),
            AdapterState::Restarting {
                attempt,
                backoff_secs,
                cause,
            } => (
                "restarting",
                Some(format!(
                    "{cause}; attempt {attempt}, next in {backoff_secs}s"
                )),
            ),
        }
    }
}

/// How to launch the Reticulum LXMF adapter co-process.
#[derive(Clone, Debug)]
pub struct AdapterConfig {
    /// The Python interpreter that has `rns` + `lxmf` (the pinned venv).
    pub python: PathBuf,
    /// The adapter script (`scripts/reticulum/lxmf_adapter.py`).
    pub script: PathBuf,
    /// The `rnsd` config dir the adapter attaches its shared instance to.
    pub config_dir: PathBuf,
    /// Where the adapter persists its LXMF identity (the reachability key — its
    /// custody is the at-rest scope, ADR-0026 §7).
    pub identity_path: PathBuf,
    /// The largest carrier frame, in bytes — the [`TransportProfile::max_frame_bytes`].
    pub max_frame_bytes: usize,
    /// Advisory sustained throughput for the airtime budgeter, or `None`.
    pub sustained_bytes_per_sec: Option<u32>,
    /// The environment the adapter starts with.
    pub env: ChildEnv,
}

/// A [`FrameTransport`] backed by the supervised Reticulum LXMF adapter.
///
/// Owns the adapter child: outbound [`send`](FrameTransport::send) writes to its
/// stdin; a background thread drains its stdout into a queue that
/// [`poll_recv`](FrameTransport::poll_recv) empties. A write to an exited
/// adapter surfaces as [`TransportError::Backend`], a connectivity event the
/// [`DtnSyncer`](crate::dtn_sync) tolerates, never a panic.
pub struct ReticulumTransport {
    child: Mutex<Child>,
    /// The adapter's stdin. `None` after shutdown takes it (dropping it EOFs the
    /// adapter's input so it can exit gracefully before the kill fallback).
    stdin: Mutex<Option<ChildStdin>>,
    inbox: Inbox,
    dropped: Inbox,
    profile: TransportProfile,
    reader: Option<std::thread::JoinHandle<()>>,
    reader_end_cause: Arc<OnceLock<String>>,
}

impl ReticulumTransport {
    /// Spawns the adapter and starts draining its output.
    pub fn spawn(cfg: AdapterConfig) -> std::io::Result<Self> {
        let mut child = child_command(&cfg.python, &cfg.env)
            .arg(&cfg.script)
            .arg("--config")
            .arg(&cfg.config_dir)
            .arg("--identity")
            .arg(&cfg.identity_path)
            .arg("--max-frame")
            .arg(cfg.max_frame_bytes.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let stdin = child.stdin.take().expect("adapter stdin piped");
        let mut stdout = child.stdout.take().expect("adapter stdout piped");
        let inbox: Inbox = Arc::new(Mutex::new(VecDeque::new()));
        let dropped: Inbox = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(err) = child.stderr.take() {
            std::thread::spawn(move || drain_log(err));
        }
        // Drain stdout messages into the inbox, capping each at the frame budget
        // plus a small endpoint/prefix allowance so a runaway adapter cannot make
        // us allocate unboundedly.
        let inbox_reader = inbox.clone();
        let dropped_reader = dropped.clone();
        let max_body = cfg.max_frame_bytes.saturating_add(2 + 128);
        let reader_end_cause = Arc::new(OnceLock::new());
        let ended = reader_end_cause.clone();
        let reader = std::thread::spawn(move || {
            let cause = loop {
                let (ep, frame) = match codec::read_message(&mut stdout, max_body) {
                    Ok(Some(message)) => message,
                    Ok(None) => break "it closed its output".to_string(),
                    Err(e) => break format!("its output was not a frame: {e}"),
                };
                let (queue, item) = match route_inbound(ep, frame) {
                    Inbound::Frame { source, frame } => (&inbox_reader, (source, frame)),
                    Inbound::Dropped { dest, frame } => (&dropped_reader, (dest, frame)),
                };
                queue.lock().expect("adapter inbox mutex").push_back(item);
            };
            let _ = ended.set(cause);
        });

        Ok(Self {
            child: Mutex::new(child),
            stdin: Mutex::new(Some(stdin)),
            inbox,
            dropped,
            profile: TransportProfile {
                max_frame_bytes: cfg.max_frame_bytes,
                sustained_bytes_per_sec: cfg.sustained_bytes_per_sec,
                lossy: true,
            },
            reader: Some(reader),
            reader_end_cause,
        })
    }

    /// Whether the adapter is running and the station can still hear it (a
    /// cheap, non-blocking check the daemon loop polls to decide when to
    /// re-spawn).
    pub fn is_alive(&self) -> bool {
        self.down_cause().is_none()
    }

    /// Why the adapter counts as down, or `None` while it is up.
    pub fn down_cause(&self) -> Option<String> {
        match self.child.lock().expect("adapter child mutex").try_wait() {
            Ok(None) => {}
            Ok(Some(status)) => return Some(format!("it exited ({status})")),
            Err(e) => return Some(format!("its process cannot be checked: {e}")),
        }
        if self.reader.as_ref().is_some_and(|r| r.is_finished()) {
            let cause = self.reader_end_cause.get().cloned();
            return Some(cause.unwrap_or_else(|| "its reader stopped".to_string()));
        }
        None
    }

    /// Stops the adapter: closes its stdin (EOF → it should exit), waits a bounded
    /// grace, then **kills** it if it has not exited — so a wedged adapter cannot
    /// hang station shutdown. Bounded, unlike a bare `wait()`.
    pub fn shutdown(mut self) {
        self.stop_child();
        if let Some(r) = self.reader.take() {
            let _ = r.join();
        }
    }

    /// Closes stdin, polls for exit up to a grace period, then kills.
    fn stop_child(&mut self) {
        // Take (drop) stdin → the adapter reaches EOF on its input and should exit.
        if let Ok(mut guard) = self.stdin.lock() {
            guard.take();
        }
        // Bounded wait: up to ~2s in 50ms polls, then SIGKILL via kill().
        if let Ok(mut child) = self.child.lock() {
            for _ in 0..40 {
                match child.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
                    Err(_) => break,
                }
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ReticulumTransport {
    fn drop(&mut self) {
        // Belt-and-braces: never orphan the Python process, even on a panic path.
        if let Ok(mut child) = self.child.lock() {
            let _ = child.kill();
            let _ = child.try_wait();
        }
    }
}

impl FrameTransport for ReticulumTransport {
    fn profile(&self) -> TransportProfile {
        self.profile
    }

    fn send(&self, to: &Endpoint, frame: Vec<u8>) -> Result<(), TransportError> {
        if frame.len() > self.profile.max_frame_bytes {
            return Err(TransportError::FrameTooLarge {
                found: frame.len(),
                max: self.profile.max_frame_bytes,
            });
        }
        let msg = codec::encode(&to.0, &frame);
        let mut guard = self.stdin.lock().expect("adapter stdin mutex");
        let stdin = guard
            .as_mut()
            .ok_or_else(|| TransportError::Backend("adapter stopped".into()))?;
        stdin
            .write_all(&msg)
            .and_then(|()| stdin.flush())
            .map_err(|e| TransportError::Backend(format!("adapter write failed: {e}")))
    }

    fn poll_recv(&self) -> Result<Vec<(Endpoint, Vec<u8>)>, TransportError> {
        let mut inbox = self.inbox.lock().expect("adapter inbox mutex");
        Ok(inbox.drain(..).collect())
    }

    fn poll_dropped(&self) -> Result<Vec<(Endpoint, Vec<u8>)>, TransportError> {
        let mut dropped = self.dropped.lock().expect("adapter drop-notice mutex");
        Ok(dropped.drain(..).collect())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    const MAX: usize = 4096;

    #[test]
    fn codec_roundtrips_one_message() {
        let msg = codec::encode("a1b2c3d4", b"\x00\x01\xff frame bytes");
        let mut cursor = std::io::Cursor::new(msg);
        let (ep, frame) = codec::read_message(&mut cursor, MAX).unwrap().unwrap();
        assert_eq!(ep, "a1b2c3d4");
        assert_eq!(frame, b"\x00\x01\xff frame bytes");
        // A second read hits clean EOF.
        assert_eq!(codec::read_message(&mut cursor, MAX).unwrap(), None);
    }

    #[test]
    fn codec_streams_multiple_messages_back_to_back() {
        let mut buf = codec::encode("aa", b"one");
        buf.extend(codec::encode("bb", b"two"));
        buf.extend(codec::encode("cc", b""));
        let mut cursor = std::io::Cursor::new(buf);
        let mut got = Vec::new();
        while let Some(m) = codec::read_message(&mut cursor, MAX).unwrap() {
            got.push(m);
        }
        assert_eq!(
            got,
            vec![
                ("aa".to_string(), b"one".to_vec()),
                ("bb".to_string(), b"two".to_vec()),
                ("cc".to_string(), Vec::new()),
            ]
        );
    }

    #[test]
    fn codec_rejects_a_truncated_body() {
        // A length prefix promising 10 body bytes, but only 3 follow.
        let mut buf = 10u32.to_be_bytes().to_vec();
        buf.extend_from_slice(&[0, 1, 2]);
        let mut cursor = std::io::Cursor::new(buf);
        assert!(codec::read_message(&mut cursor, MAX).is_err());
    }

    #[test]
    fn bang_endpoints_route_to_drop_notices() {
        assert_eq!(
            route_inbound("!dropped:ab".into(), b"frame".to_vec()),
            Inbound::Dropped {
                dest: Endpoint::new("ab"),
                frame: b"frame".to_vec()
            }
        );
        assert_eq!(
            route_inbound("ab".into(), b"frame".to_vec()),
            Inbound::Frame {
                source: Endpoint::new("ab"),
                frame: b"frame".to_vec()
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn adapter_child_does_not_inherit_the_wallet_passphrase() {
        use crate::sidecar::tests::{assert_child_env_is_scrubbed, test_env_with_passphrase};
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let python = dir.path().join("python");
        std::fs::write(
            &python,
            "#!/bin/sh\nenv > \"$3/env.tmp\" && mv \"$3/env.tmp\" \"$3/env.txt\"\nexec cat > /dev/null\n",
        )
        .unwrap();
        std::fs::set_permissions(&python, std::fs::Permissions::from_mode(0o755)).unwrap();
        let transport = ReticulumTransport::spawn(AdapterConfig {
            python,
            script: dir.path().join("lxmf_adapter.py"),
            config_dir: dir.path().to_path_buf(),
            identity_path: dir.path().join("identity"),
            max_frame_bytes: 500,
            sustained_bytes_per_sec: None,
            env: ChildEnv::from_source(test_env_with_passphrase()),
        })
        .unwrap();
        let env_file = dir.path().join("env.txt");
        let start = std::time::Instant::now();
        while !env_file.exists() && start.elapsed() < std::time::Duration::from_secs(10) {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        transport.shutdown();
        let env = std::fs::read_to_string(&env_file).expect("fake adapter wrote its env");
        assert_child_env_is_scrubbed(&env, "adapter");
    }

    /// Stands in for `RNS` and `LXMF` so the production adapter runs without a
    /// radio.
    const STUB_RETICULUM: &str = r#"
import runpy, sys, threading, time, types

KNOWN = bytes.fromhex("11" * 16)
REPEATED = bytes.fromhex("55" * 16)
clock = [1000.0]
time.monotonic = lambda: clock[0]
RNS = types.ModuleType("RNS")
class Reticulum:
    TRUNCATED_HASHLENGTH = 128
    def __init__(self, *a, **k): pass
class Identity:
    def to_file(self, path): open(path, "wb").close()
    @staticmethod
    def from_file(path): return Identity()
    @staticmethod
    def recall(h): return Identity() if h == KNOWN else None
class Transport:
    @staticmethod
    def has_path(h): return h == KNOWN
    @staticmethod
    def request_path(h):
        with open("__PATH_LOG__", "a") as log: log.write(h.hex() + "\n")
class Destination:
    OUT = 1
    SINGLE = 2
    def __init__(self, *a): pass
RNS.Reticulum, RNS.Identity, RNS.Transport, RNS.Destination = Reticulum, Identity, Transport, Destination

LXMF = types.ModuleType("LXMF")
class LXMessage:
    SOURCE_UNKNOWN = 0x01
    SIGNATURE_INVALID = 0x02
    DIRECT = 0x02
    def __init__(self, dest, source, content, desired_method=None): self.content = content
def deliver(cb):
    time.sleep(0.2)
    m = types.SimpleNamespace
    unknown = lambda h: m(source_hash=h, content=b"forged", signature_validated=False, unverified_reason=LXMessage.SOURCE_UNKNOWN)
    cb(m(source_hash=bytes.fromhex("44" * 16), content=b"forged", signature_validated=False, unverified_reason=LXMessage.SIGNATURE_INVALID))
    for _ in range(50): cb(unknown(REPEATED))
    for i in range(50): cb(unknown(bytes([0x66, i]) + bytes(14)))
    clock[0] += 601
    cb(unknown(REPEATED))
    cb(m(source_hash=bytes.fromhex("33" * 16), content=b"validated", signature_validated=True, unverified_reason=None))
class LXMRouter:
    def __init__(self, storagepath): pass
    def register_delivery_identity(self, ident, display_name): return types.SimpleNamespace(hash=bytes(16))
    def announce(self, h): pass
    def register_delivery_callback(self, cb): threading.Thread(target=deliver, args=(cb,), daemon=True).start()
    def handle_outbound(self, lxm): pass
LXMF.LXMessage, LXMF.LXMRouter = LXMessage, LXMRouter
sys.modules["RNS"], sys.modules["LXMF"] = RNS, LXMF
sys.argv[0] = "__ADAPTER__"
runpy.run_path("__ADAPTER__", run_name="__main__")
"#;

    fn python3_on_path() -> Option<std::path::PathBuf> {
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|dir| dir.join("python3"))
            .find(|p| p.is_file())
    }

    #[test]
    fn the_production_adapter_drops_forged_messages_and_never_kills_the_reader() {
        let Some(python) = python3_on_path() else {
            eprintln!("skipped: no python3 on PATH to run the production adapter under stubs");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let adapter = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/reticulum/lxmf_adapter.py")
            .canonicalize()
            .unwrap();
        let stub = dir.path().join("stub_reticulum.py");
        let path_log = dir.path().join("path_requests.log");
        std::fs::write(
            &stub,
            STUB_RETICULUM
                .replace("__ADAPTER__", adapter.to_str().unwrap())
                .replace("__PATH_LOG__", path_log.to_str().unwrap()),
        )
        .unwrap();
        let max_frame_bytes = 500;
        let transport = ReticulumTransport::spawn(AdapterConfig {
            python,
            script: stub,
            config_dir: dir.path().to_path_buf(),
            identity_path: dir.path().join("identity"),
            max_frame_bytes,
            sustained_bytes_per_sec: None,
            env: ChildEnv::inherit(),
        })
        .unwrap();
        let full = |b: u8| vec![b; max_frame_bytes];
        let padded = format!("{}{}", "ab".repeat(16), " ".repeat(120));
        for (dest, frame) in [
            (padded.as_str(), full(1)),
            (&*"ab".repeat(100), full(2)),
            ("zz-not-hex", full(3)),
            (&*"22".repeat(16), full(4)),
            (&*"11".repeat(16), full(5)),
        ] {
            transport.send(&Endpoint::new(dest), frame).unwrap();
        }
        let (mut received, mut dropped) = (Vec::new(), Vec::new());
        let start = std::time::Instant::now();
        while (received.is_empty() || dropped.len() < 2)
            && start.elapsed() < std::time::Duration::from_secs(15)
        {
            received.extend(transport.poll_recv().unwrap());
            dropped.extend(transport.poll_dropped().unwrap());
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        transport.shutdown();
        assert_eq!(
            received,
            vec![(Endpoint::new("33".repeat(16)), b"validated".to_vec())],
            "only the validated message is forwarded"
        );
        assert_eq!(
            dropped,
            vec![
                (Endpoint::new("ab".repeat(16)), full(1)),
                (Endpoint::new("22".repeat(16)), full(4)),
            ],
            "notices name the parsed destination, and the reader outlives a padded one"
        );
        let per_minute = std::fs::read_to_string(&adapter)
            .unwrap()
            .lines()
            .find_map(|l| l.strip_prefix("PATH_REQUESTS_PER_MINUTE = "))
            .and_then(|n| n.trim().parse::<usize>().ok())
            .expect("the adapter names PATH_REQUESTS_PER_MINUTE");
        let requested = std::fs::read_to_string(&path_log).unwrap_or_default();
        let requests_for =
            |source: &str| requested.lines().filter(|l| l.starts_with(source)).count();
        assert_eq!(
            requests_for(&"44".repeat(16)),
            0,
            "a bad signature asks for no path"
        );
        assert_eq!(
            requests_for(&"55".repeat(16)),
            2,
            "a repeated sender gets one path request per window, and another once it expires"
        );
        assert_eq!(
            requests_for("66"),
            per_minute - 1,
            "distinct senders share one per-minute budget"
        );
    }

    const CHATTY_RNS: &str = r#"
import os, subprocess, sys
def chatter(when):
    print(when, "print", flush=True)
    sys.__stdout__.write(when + " sys.__stdout__\n")
    sys.__stdout__.flush()
    os.write(1, (when + " file descriptor 1\n").encode())
    subprocess.run(["echo", when + " child process"], check=True)
chatter("importing RNS")
class Reticulum:
    TRUNCATED_HASHLENGTH = 128
    def __init__(self, *a, **k): chatter("attaching")
class Identity:
    def to_file(self, path): open(path, "wb").close()
"#;

    const CHATTY_LXMF: &str = r#"
import threading, types
from RNS import chatter
chatter("importing LXMF")
class LXMRouter:
    def __init__(self, storagepath): pass
    def register_delivery_identity(self, ident, display_name): return types.SimpleNamespace(hash=bytes(16))
    def announce(self, h): chatter("announcing")
    def register_delivery_callback(self, cb):
        def deliver():
            chatter("delivering")
            cb(types.SimpleNamespace(source_hash=bytes.fromhex("33" * 16), content=b"validated", signature_validated=True, unverified_reason=None))
            chatter("delivered")
        threading.Thread(target=deliver, daemon=True).start()
"#;

    /// Stands in for `RNS` and `LXMF` and records each announcement and each
    /// pause between them, so the announce schedule can be read without waiting.
    const ANNOUNCE_RNS: &str = r#"
import sys, threading, time
real_sleep = time.sleep
pauses = [0]
def record(line):
    with open(sys.argv[2] + "/announce.log", "a") as log: log.write(line + "\n")
def sleep(secs):
    if threading.current_thread() is threading.main_thread(): return real_sleep(secs)
    pauses[0] += 1
    if pauses[0] > 40: real_sleep(3600)
    record("pause %f" % secs)
time.sleep = sleep
class Reticulum:
    TRUNCATED_HASHLENGTH = 128
    def __init__(self, *a, **k): pass
class Identity:
    def to_file(self, path): open(path, "wb").close()
"#;

    const ANNOUNCE_LXMF: &str = r#"
import types
from RNS import record
class LXMRouter:
    def __init__(self, storagepath): pass
    def register_delivery_identity(self, ident, display_name): return types.SimpleNamespace(hash=bytes(16))
    def announce(self, h): record("announce")
    def register_delivery_callback(self, cb): pass
"#;

    #[test]
    fn the_production_adapter_announces_at_start_and_then_about_every_ten_minutes() {
        let Some(python) = python3_on_path() else {
            eprintln!("skipped: no python3 on PATH to run the production adapter under stubs");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let transport = stubbed_adapter(python, dir.path(), ANNOUNCE_RNS, ANNOUNCE_LXMF);
        let log = dir.path().join("announce.log");
        let read = || std::fs::read_to_string(&log).unwrap_or_default();
        wait_until(|| read().matches("pause").count() == 40);
        transport.shutdown();
        let log = read();
        let mut lines = log.lines();
        assert_eq!(lines.next(), Some("announce"), "at start: {log}");
        let mut pauses = Vec::new();
        while let Some(line) = lines.next() {
            let pause = line
                .strip_prefix("pause ")
                .expect("a pause, then an announce");
            pauses.push(pause.parse::<f64>().unwrap());
            if let Some(next) = lines.next() {
                assert_eq!(next, "announce", "{log}");
            }
        }
        assert_eq!(pauses.len(), 40, "{log}");
        assert!(
            pauses.iter().all(|p| (540.0..=660.0).contains(p)),
            "about ten minutes apart: {pauses:?}"
        );
        assert!(
            pauses.iter().any(|p| (p - pauses[0]).abs() > 1.0),
            "spread, so neighbours do not stay in step: {pauses:?}"
        );
    }

    fn stubbed_adapter(
        python: std::path::PathBuf,
        dir: &std::path::Path,
        rns: &str,
        lxmf: &str,
    ) -> ReticulumTransport {
        let adapter = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../scripts/reticulum/lxmf_adapter.py")
            .canonicalize()
            .unwrap();
        std::fs::write(dir.join("RNS.py"), rns).unwrap();
        std::fs::write(dir.join("LXMF.py"), lxmf).unwrap();
        let runner = dir.join("run_adapter.py");
        std::fs::write(
            &runner,
            format!(
                "import runpy, sys\nsys.path.insert(0, {stubs:?})\n\
                 runpy.run_path({adapter:?}, run_name=\"__main__\")\n",
                stubs = dir.to_str().unwrap(),
                adapter = adapter.to_str().unwrap(),
            ),
        )
        .unwrap();
        ReticulumTransport::spawn(AdapterConfig {
            python,
            script: runner,
            config_dir: dir.to_path_buf(),
            identity_path: dir.join("identity"),
            max_frame_bytes: 500,
            sustained_bytes_per_sec: None,
            env: ChildEnv::inherit(),
        })
        .unwrap()
    }

    fn wait_until(mut done: impl FnMut() -> bool) -> bool {
        let start = std::time::Instant::now();
        while start.elapsed() < std::time::Duration::from_secs(10) {
            if done() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        done()
    }

    #[test]
    fn the_production_adapter_keeps_printed_text_out_of_the_frames() {
        let Some(python) = python3_on_path() else {
            eprintln!("skipped: no python3 on PATH to run the production adapter under stubs");
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let transport = stubbed_adapter(python, dir.path(), CHATTY_RNS, CHATTY_LXMF);
        let mut received = Vec::new();
        wait_until(|| {
            received.extend(transport.poll_recv().unwrap());
            !received.is_empty() || !transport.is_alive()
        });
        let alive = transport.is_alive();
        transport.shutdown();
        assert_eq!(
            received,
            vec![(Endpoint::new("33".repeat(16)), b"validated".to_vec())]
        );
        assert!(alive, "the adapter is still heard");
    }

    #[cfg(unix)]
    fn shell_adapter(dir: &std::path::Path, body: &str) -> ReticulumTransport {
        let script = dir.join("adapter.sh");
        std::fs::write(&script, body).unwrap();
        ReticulumTransport::spawn(AdapterConfig {
            python: "/bin/sh".into(),
            script,
            config_dir: dir.to_path_buf(),
            identity_path: dir.join("identity"),
            max_frame_bytes: 500,
            sustained_bytes_per_sec: None,
            env: ChildEnv::inherit(),
        })
        .unwrap()
    }

    pub(crate) fn captured_log(run: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl Write for Buf {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn adapter_log_text_is_escaped_cut_and_rate_limited() {
        let mut stream = b"\x1b[2Jforged\rline\n".to_vec();
        stream.extend(vec![b'a'; 100_000]);
        stream.push(b'\n');
        for _ in 0..1000 {
            stream.extend_from_slice(b"again\n");
        }
        let log = captured_log(|| drain_log(std::io::Cursor::new(stream)));
        assert!(log.contains(r"\u{1b}[2Jforged\rline"), "{log}");
        assert!(!log.contains(['\x1b', '\r']));
        assert_eq!(log.lines().count(), LOG_LINES_PER_WINDOW as usize + 1);
        assert!(log.len() < 8192, "a long line is cut: {} bytes", log.len());
        assert!(log.contains("suppressed=982"), "{log}");
    }

    #[test]
    fn adapter_log_lines_are_recorded_again_in_the_next_window() {
        let start = Instant::now();
        let log = captured_log(|| {
            let mut rate = LogRate::new(start);
            for _ in 0..LOG_LINES_PER_WINDOW + 3 {
                rate.record(b"early", start);
            }
            rate.record(b"later", start + LOG_WINDOW);
        });
        assert!(log.contains("suppressed=3"), "{log}");
        assert!(log.contains("later"), "{log}");
    }

    #[cfg(unix)]
    #[test]
    fn a_running_adapter_that_can_no_longer_be_heard_counts_as_down() {
        for (case, output) in [
            ("a log line", "echo '[Notice] something happened'"),
            ("a short body", r"printf '\000\000\000\001x'"),
            (
                "an endpoint longer than its body",
                r"printf '\000\000\000\002\000\011'",
            ),
            ("output that closes", "exec 1>&-"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let transport = shell_adapter(dir.path(), &format!("{output}\nexec cat >/dev/null\n"));
            assert!(wait_until(|| !transport.is_alive()), "{case}");
            transport.shutdown();
        }
    }

    #[cfg(unix)]
    #[test]
    fn no_log_output_stops_the_adapter_from_being_heard() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("frame"), codec::encode("ab", b"ok!")).unwrap();
        let not_utf8 = "printf '\\377\\n' >&2";
        let more_than_a_pipe_holds_without_a_newline = "head -c 4000000 /dev/zero >&2";
        let transport = shell_adapter(
            dir.path(),
            &format!(
                "config_dir=$2\n\
                 {not_utf8}\n\
                 {more_than_a_pipe_holds_without_a_newline} && cat \"$config_dir/frame\"\n\
                 exec cat >/dev/null\n"
            ),
        );
        let mut received = Vec::new();
        wait_until(|| {
            received.extend(transport.poll_recv().unwrap());
            !received.is_empty()
        });
        transport.shutdown();
        assert_eq!(received, vec![(Endpoint::new("ab"), b"ok!".to_vec())]);
    }

    #[test]
    fn codec_rejects_an_oversize_body_before_allocating() {
        // A 1 GiB length prefix must be refused against the cap, not allocated.
        let buf = (1u32 << 30).to_be_bytes().to_vec();
        let mut cursor = std::io::Cursor::new(buf);
        assert!(codec::read_message(&mut cursor, MAX).is_err());
    }
}
