use std::path::Path;
use std::process::Command;

use rrn_station::station::{Station, StationParams};
use rrn_station::Clock;

const PASSPHRASE: &str = "cli-version";
const RRN: &str = env!("CARGO_BIN_EXE_rrn");

fn stdout(args: &[&str], socket: Option<&Path>) -> String {
    let mut command = Command::new(RRN);
    if let Some(socket) = socket {
        command.arg("--socket").arg(socket);
    }
    let out = command.args(args).output().expect("spawn rrn");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout)
        .unwrap()
        .trim_end()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_names_the_daemons_build() {
    let version = stdout(&["--version"], None);
    let built = version
        .strip_prefix("rrn ")
        .unwrap_or_else(|| panic!("{version:?}"));
    assert!(built.contains(" ("), "no commit in {version:?}");

    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[network]\nlisten = \"127.0.0.1:0\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();
    let status = tokio::task::spawn_blocking(move || stdout(&["status"], Some(&socket)))
        .await
        .unwrap();
    station.shutdown().await;

    // The daemon's build, which leaves out changes to this crate alone.
    let line = format!("station version: {}", rrn_station::VERSION);
    assert!(status.lines().any(|l| l == line), "{status}");
    assert_eq!(
        status.contains("differs"),
        built != rrn_station::VERSION,
        "{status}"
    );
}
