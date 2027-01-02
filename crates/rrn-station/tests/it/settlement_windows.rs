//! A station whose settlement windows are outside ADR-0011's bounds says so
//! when it starts, and runs all the same.

use std::io::{BufRead as _, BufReader, Write as _};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use rrn_station::station::Station;

use crate::data_dir_lock::{station, write_config, PASSPHRASE};

/// Starts a station with `settlement` as its `[settlement]` section and returns
/// what it logged up to the line that says it listens for mobiles.
fn start_up_log(settlement: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path(), 0);
    let mut config = std::fs::OpenOptions::new()
        .append(true)
        .open(dir.path().join("config.toml"))
        .unwrap();
    write!(config, "\n[settlement]\n{settlement}").unwrap();

    let mut command: Command = station(dir.path(), &["run"]);
    let mut child = command.stderr(Stdio::piped()).spawn().unwrap();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let (lines, seen) = mpsc::channel();
    std::thread::spawn(move || {
        for line in stderr.lines().map_while(Result::ok) {
            let _ = lines.send(line);
        }
    });
    let mut log = String::new();
    while !log.contains("Listening for mobiles") {
        match seen.recv_timeout(Duration::from_secs(60)) {
            Ok(line) => log.push_str(&format!("{line}\n")),
            Err(e) => {
                let _ = child.kill();
                panic!("the station never listened for mobiles ({e}):\n{log}");
            }
        }
    }
    child.kill().unwrap();
    child.wait().unwrap();
    log
}

#[test]
fn short_or_crossed_windows_are_warned_about_at_start() {
    let log = start_up_log("tier1_window_seconds = 200000\ntier2_window_seconds = 100000\n");
    assert!(log.contains("shorter than the default 172800"), "{log}");
    assert!(log.contains("longer than the Tier-2 window"), "{log}");

    let log = start_up_log("tier1_window_seconds = 86400\ntier2_window_seconds = 172800\n");
    assert!(!log.contains("settlement window"), "{log}");
}
