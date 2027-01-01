//! What the station records of a carrier child's log output.
//!
//! A stranger in radio range can make Reticulum and LXMF log, so each line is
//! cut, escaped and rate limited before it reaches the station's own log. The
//! caller reads the child's stream to its end and feeds it here, so the child
//! never blocks writing.

use std::time::{Duration, Instant};

const LINE_MAX_BYTES: usize = 512;
/// The most lines recorded from one stream per [`WINDOW`].
const LINES_PER_WINDOW: u32 = 20;
const WINDOW: Duration = Duration::from_secs(10);

/// Which child stream the lines came from.
#[derive(Clone, Copy)]
pub(crate) enum LogSource {
    Adapter,
    Rnsd { stream: &'static str },
}

pub(crate) struct LogDrain {
    source: LogSource,
    line: Vec<u8>,
    window_start: Instant,
    recorded: u32,
    suppressed: u64,
}

impl LogDrain {
    pub(crate) fn new(source: LogSource, now: Instant) -> Self {
        Self {
            source,
            line: Vec::with_capacity(LINE_MAX_BYTES),
            window_start: now,
            recorded: 0,
            suppressed: 0,
        }
    }

    pub(crate) fn feed(&mut self, bytes: &[u8], now: Instant) {
        for &byte in bytes {
            if byte == b'\n' {
                self.record_line(now);
            } else if self.line.len() < LINE_MAX_BYTES {
                self.line.push(byte);
            }
        }
    }

    /// Records an unterminated last line and what the rate limit left out.
    pub(crate) fn finish(mut self, now: Instant) {
        if !self.line.is_empty() {
            self.record_line(now);
        }
        self.report_suppressed();
    }

    fn record_line(&mut self, now: Instant) {
        if now.duration_since(self.window_start) >= WINDOW {
            self.report_suppressed();
            self.window_start = now;
            self.recorded = 0;
        }
        if self.recorded == LINES_PER_WINDOW {
            self.suppressed += 1;
        } else {
            self.recorded += 1;
            let line = String::from_utf8_lossy(&self.line);
            match self.source {
                LogSource::Adapter => tracing::debug!(target: "lxmf_adapter", "{line:?}"),
                LogSource::Rnsd { stream } => {
                    tracing::debug!(target: "rnsd", stream, "{line:?}")
                }
            }
        }
        self.line.clear();
    }

    fn report_suppressed(&mut self) {
        if self.suppressed == 0 {
            return;
        }
        let suppressed = self.suppressed;
        match self.source {
            LogSource::Adapter => tracing::debug!(
                target: "lxmf_adapter",
                suppressed,
                "adapter log lines not recorded"
            ),
            LogSource::Rnsd { stream } => tracing::debug!(
                target: "rnsd",
                stream,
                suppressed,
                "rnsd log lines not recorded"
            ),
        }
        self.suppressed = 0;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::{Arc, Mutex};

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

    /// Output a stranger could provoke: control bytes, one enormous line, and
    /// more lines than the rate limit lets through.
    pub(crate) fn hostile_output() -> Vec<u8> {
        let mut stream = b"\x1b[2Jforged\rline\n".to_vec();
        stream.extend(vec![b'a'; 100_000]);
        stream.push(b'\n');
        for _ in 0..1000 {
            stream.extend_from_slice(b"again\n");
        }
        stream
    }

    pub(crate) fn assert_bounded_and_escaped(log: &str) {
        assert!(log.contains(r"\u{1b}[2Jforged\rline"), "{log}");
        assert!(!log.contains(['\x1b', '\r']));
        assert_eq!(log.lines().count(), LINES_PER_WINDOW as usize + 1);
        assert!(log.len() < 8192, "a long line is cut: {} bytes", log.len());
        assert!(log.contains("suppressed=982"), "{log}");
    }

    #[test]
    fn lines_are_recorded_again_in_the_next_window() {
        let start = Instant::now();
        let log = captured_log(|| {
            let mut drain = LogDrain::new(LogSource::Adapter, start);
            for _ in 0..LINES_PER_WINDOW + 3 {
                drain.feed(b"early\n", start);
            }
            drain.feed(b"later\n", start + WINDOW);
        });
        assert!(log.contains("suppressed=3"), "{log}");
        assert!(log.contains("later"), "{log}");
    }
}
