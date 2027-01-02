use std::path::Path;
use std::process::Command;
use std::time::Duration;

use rrn_station::backup::LAST_BACKUP_FILE;
use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{Station, StationParams, DB_FILE};
use rrn_station::Clock;
use serde_json::json;

const RRN: &str = env!("CARGO_BIN_EXE_rrn");
const WRITTEN: i64 = 1_800_000_000;

async fn open(dir: &Path, clock: Clock) -> Station {
    Station::init(dir, "cli-trouble").unwrap();
    std::fs::write(
        dir.join("config.toml"),
        "[network]\nlisten = \"127.0.0.1:0\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n",
    )
    .unwrap();
    Station::open(StationParams {
        data_dir: dir.to_path_buf(),
        passphrase: "cli-trouble".into(),
        clock,
    })
    .await
    .unwrap()
}

/// `rrn status` against `station`, which is then shut down.
async fn status_of(station: Station) -> String {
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
    String::from_utf8(out.stdout).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_leads_with_the_clock_warning() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Clock::manual(WRITTEN);
    let station = open(dir.path(), clock.clone()).await;
    let client = UnixClient::new(station.socket_path());
    let me = client.call("whoami", json!({})).await.unwrap()["address"].clone();
    client
        .call("vouch", json!({ "subject": me, "statement": "self" }))
        .await
        .unwrap();
    clock.set(WRITTEN - 86_400);

    let status = status_of(station).await;

    let first = status.lines().next().unwrap();
    assert!(first.starts_with("WARNING: station clock "), "{status}");
    assert!(
        !status.contains('\\'),
        "a warning shows an escaped line break: {status}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_leads_with_an_overdue_backup() {
    let dir = tempfile::tempdir().unwrap();
    let station = open(dir.path(), Clock::manual(WRITTEN)).await;
    let three_days_before = WRITTEN - 3 * 86_400;
    std::fs::write(
        dir.path().join(LAST_BACKUP_FILE),
        format!("{three_days_before}\n"),
    )
    .unwrap();

    let status = status_of(station).await;

    let first = status.lines().next().unwrap();
    assert!(
        first.starts_with("WARNING: the nightly backup is overdue"),
        "{status}"
    );
    let last = status.lines().last().unwrap();
    assert!(
        last.starts_with("last nightly backup: 3 days ago"),
        "{status}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_writer_is_not_said_to_be_both_reached_and_never_reached() {
    let (writer_dir, replica_dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let writer = open(writer_dir.path(), Clock::system()).await;
    rusqlite::Connection::open(writer_dir.path().join(DB_FILE))
        .unwrap()
        .execute(
            "INSERT INTO _migrations (version, applied_at, checksum) VALUES (999, 0, x'')",
            [],
        )
        .unwrap();

    Station::init(replica_dir.path(), "cli-trouble").unwrap();
    std::fs::write(
        replica_dir.path().join("config.toml"),
        format!(
            "[peers]\nlist = [\"{}\"]\n\n\
             [network]\nlisten = \"127.0.0.1:0\"\nrole = \"replica\"\n\n\
             [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n\n\
             [timers]\ngossip_interval_secs = 1\n",
            writer.peer_addr()
        ),
    )
    .unwrap();
    let replica = Station::open(StationParams {
        data_dir: replica_dir.path().to_path_buf(),
        passphrase: "cli-trouble".into(),
        clock: Clock::system(),
    })
    .await
    .unwrap();
    let client = UnixClient::new(replica.socket_path());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while !client.call("status", json!({})).await.unwrap()["warnings"]
        .to_string()
        .contains("newer build")
    {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let status = status_of(replica).await;
    writer.shutdown().await;

    assert!(
        status.contains("reachable (nothing copied yet)"),
        "{status}"
    );
    assert!(!status.contains("never reached"), "{status}");
}
