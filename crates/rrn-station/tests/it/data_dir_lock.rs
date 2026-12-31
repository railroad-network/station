//! One station process per data directory, driven through the real `station`
//! binary: what a second start, a restore, and a crash do to a running station.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use rrn_station::station::Station;

pub(crate) const PASSPHRASE: &str = "data-dir-lock-test";
const DEADLINE: Duration = Duration::from_secs(60);

pub(crate) fn station(dir: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_station"));
    command
        .arg("--data-dir")
        .arg(dir)
        .args(args)
        .env("RRN_PASSPHRASE", PASSPHRASE)
        .env("RRN_NEW_PASSPHRASE", "data-dir-lock-test-new")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    command
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn write_config(dir: &Path, peer_port: u16) {
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "[network]\nlisten = \"127.0.0.1:{peer_port}\"\n\n\
             [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n"
        ),
    )
    .unwrap();
}

fn init(dir: &Path, peer_port: u16) {
    Station::init(dir, PASSPHRASE).unwrap();
    write_config(dir, peer_port);
}

fn answers_whoami(dir: &Path) -> bool {
    let Ok(mut stream) = UnixStream::connect(dir.join("station.sock")) else {
        return false;
    };
    stream.set_read_timeout(Some(DEADLINE)).unwrap();
    let request = b"{\"id\":\"1\",\"method\":\"whoami\",\"params\":{}}\n";
    let mut line = String::new();
    stream.write_all(request).is_ok()
        && BufReader::new(stream).read_line(&mut line).is_ok()
        && line.contains("rrn1")
}

fn start(dir: &Path) -> KillOnDrop {
    let mut daemon = KillOnDrop(
        station(dir, &["run"])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let began = Instant::now();
    while !answers_whoami(dir) {
        assert!(
            daemon.0.try_wait().unwrap().is_none(),
            "the daemon exited at startup"
        );
        assert!(began.elapsed() < DEADLINE, "the daemon never answered");
        std::thread::sleep(Duration::from_millis(50));
    }
    daemon
}

fn run_to_exit(mut command: Command) -> Output {
    let mut child = KillOnDrop(command.spawn().unwrap());
    let began = Instant::now();
    while child.0.try_wait().unwrap().is_none() {
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "the command was let in and kept running"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let mut stderr = Vec::new();
    std::io::Read::read_to_end(&mut child.0.stderr.take().unwrap(), &mut stderr).unwrap();
    Output {
        status: child.0.wait().unwrap(),
        stdout: Vec::new(),
        stderr,
    }
}

#[track_caller]
pub(crate) fn assert_refused(command: Command, dir: &Path) {
    let out = run_to_exit(command);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected = format!(
        "another station process is using {}; stop it first",
        dir.display()
    );
    assert!(
        !out.status.success() && stderr.contains(&expected),
        "expected the refusal {expected:?}, got {}:\n{stderr}",
        out.status
    );
}

#[test]
fn a_second_start_is_refused_and_the_first_station_is_unharmed() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let port = free_port();
    init(&dir, port);
    let _first = start(&dir);

    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    let backup = run_to_exit(station(&dir, &["backup", "--out", archive]));
    assert!(backup.status.success(), "a live station can be backed up");

    for ports in [port, 0] {
        write_config(&dir, ports);
        assert_refused(station(&dir, &["run"]), &dir);
        assert!(
            answers_whoami(&dir),
            "the first station stopped answering its socket"
        );
    }

    assert_refused(station(&dir, &["restore", archive, "--force"]), &dir);
    assert_refused(
        station(
            &dir,
            &["recovery", "restore", "--from-backup", archive, "--force"],
        ),
        &dir,
    );
    assert!(answers_whoami(&dir));
}

#[test]
fn a_killed_station_leaves_nothing_to_clean_up() {
    let work = tempfile::tempdir().unwrap();
    init(work.path(), 0);
    let first = start(work.path());
    drop(first); // SIGKILL: no shutdown path runs.

    let _second = start(work.path());
}

#[test]
fn a_station_cannot_start_under_a_recovery_restore() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    init(&dir, 0);
    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    assert!(run_to_exit(station(&dir, &["backup", "--out", archive]))
        .status
        .success());

    let mut restore_awaiting_responses = KillOnDrop(
        station(&dir, &["recovery", "restore", "--from-backup", archive])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut prompts = BufReader::new(restore_awaiting_responses.0.stderr.take().unwrap()).lines();
    assert!(
        prompts.any(|line| line.unwrap().contains("Paste each holder's response")),
        "the restore never asked for responses"
    );

    assert_refused(station(&dir, &["run"]), &dir);
}

#[cfg(target_os = "linux")]
#[test]
fn encrypt_in_place_is_refused_under_a_running_station() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    init(&dir, free_port());
    let _first = start(&dir);
    assert_refused(station(&dir, &["run"]), &dir);

    let holders: Vec<String> = (0..3)
        .map(|n| {
            let holder = work.path().join(format!("holder{n}"));
            Station::init(&holder, PASSPHRASE).unwrap().to_string()
        })
        .collect();
    let mut encrypt = station(&dir, &["encrypt-in-place", "--threshold", "2"]);
    for holder in &holders {
        encrypt.args(["--holder", holder]);
    }
    assert_refused(encrypt, &dir);
    assert!(!dir.join("state.img").exists());
    assert!(answers_whoami(&dir));
}

#[test]
fn run_without_a_wallet_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();

    let output = station(dir.path(), &["run"]).output().unwrap();

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success());
    assert!(stderr.contains("station init"), "{stderr}");
    let written: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(written.is_empty(), "{written:?}");
}
