//! `rrn status` puts what is wrong with the machine before everything else.

use std::process::Command;

use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{Station, StationParams};
use rrn_station::Clock;
use serde_json::json;

const RRN: &str = env!("CARGO_BIN_EXE_rrn");
/// 2027-01-15 08:00:00 UTC.
const WRITTEN: i64 = 1_800_000_000;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_leads_with_the_clock_warning() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), "cli-trouble").unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[network]\nlisten = \"127.0.0.1:0\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    let clock = Clock::manual(WRITTEN);
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: "cli-trouble".into(),
        clock: clock.clone(),
    })
    .await
    .unwrap();
    let client = UnixClient::new(station.socket_path());
    let me = client.call("whoami", json!({})).await.unwrap()["address"].clone();
    client
        .call("vouch", json!({ "subject": me, "statement": "self" }))
        .await
        .unwrap();
    clock.set(WRITTEN - 86_400);

    let socket = station.socket_path().to_path_buf();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(RRN)
            .arg("--socket")
            .arg(socket)
            .arg("status")
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    station.shutdown().await;
    let status = String::from_utf8(out.stdout).unwrap();

    let first = status.lines().next().unwrap();
    assert!(first.starts_with("WARNING: station clock "), "{status}");
    // `rrn` escapes control characters in what a station sends, so a warning
    // of more than one line would show its line breaks as text.
    assert!(!status.contains('\\'), "{status}");
}
