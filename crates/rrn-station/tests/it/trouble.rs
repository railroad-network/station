use std::path::Path;

use rrn_station::restore_review::RESTORE_REVIEW_FILE;
use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{Station, StationParams, DB_FILE};
use rrn_station::Clock;
use serde_json::{json, Value};

const PASSPHRASE: &str = "trouble-test";
const WRITTEN: i64 = 1_800_000_000;

async fn open(dir: &Path, clock: Clock) -> Station {
    Station::init(dir, PASSPHRASE).unwrap();
    start(dir, "writer", clock).await
}

async fn start(dir: &Path, role: &str, clock: Clock) -> Station {
    std::fs::write(
        dir.join("config.toml"),
        format!(
            "[network]\nlisten = \"127.0.0.1:0\"\nrole = \"{role}\"\n\n\
             [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n"
        ),
    )
    .unwrap();
    Station::open(StationParams {
        data_dir: dir.to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock,
    })
    .await
    .unwrap()
}

async fn vouch(client: &UnixClient) -> anyhow::Result<Value> {
    let me = client.call("whoami", json!({})).await?["address"].clone();
    client
        .call("vouch", json!({ "subject": me, "statement": "self" }))
        .await
}

async fn warnings(client: &UnixClient) -> String {
    client.call("status", json!({})).await.unwrap()["warnings"].to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clock_behind_the_newest_record_is_a_warning_and_writes_go_on() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Clock::manual(WRITTEN);
    let station = open(dir.path(), clock.clone()).await;
    let client = UnixClient::new(station.socket_path());
    vouch(&client).await.unwrap();

    clock.set(WRITTEN - 300);
    let said = warnings(&client).await;
    assert!(!said.contains("clock"), "within the slack: {said}");

    clock.set(WRITTEN - 86_400);
    let said = warnings(&client).await;
    assert!(said.contains("clock 2027-01-14 08:00 UTC"), "{said}");
    assert!(said.contains("dated 2027-01-15 08:00 UTC"), "{said}");
    // Deadlines are judged by the newest record's date too, not only waits.
    assert!(said.contains("already closed"), "{said}");

    vouch(&client).await.unwrap();
    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_says_a_write_failed_for_lack_of_room() {
    let dir = tempfile::tempdir().unwrap();
    let station = open(dir.path(), Clock::manual(WRITTEN)).await;
    let client = UnixClient::new(station.socket_path());
    assert!(!warnings(&client).await.contains("a write failed"));

    // SQLite's own words for a full disk, without filling one.
    rusqlite::Connection::open(dir.path().join(DB_FILE))
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON log_entries \
             BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END;",
        )
        .unwrap();
    vouch(&client).await.unwrap_err();

    let said = warnings(&client).await;
    assert!(
        said.contains("a write failed for lack of disk space"),
        "{said}"
    );
    assert!(said.contains("2027-01-15 08:00 UTC"), "{said}");
    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn status_says_a_restore_is_still_holding_members_out() {
    let dir = tempfile::tempdir().unwrap();
    let station = open(dir.path(), Clock::manual(WRITTEN)).await;
    let client = UnixClient::new(station.socket_path());
    assert!(!warnings(&client).await.contains("restore-review"));

    std::fs::write(dir.path().join(RESTORE_REVIEW_FILE), "{}").unwrap();

    let said = warnings(&client).await;
    assert!(said.contains("station restore-review"), "{said}");
    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_replica_with_a_slow_clock_speaks_of_phones_only() {
    let dir = tempfile::tempdir().unwrap();
    let writer = open(dir.path(), Clock::manual(WRITTEN)).await;
    vouch(&UnixClient::new(writer.socket_path())).await.unwrap();
    writer.shutdown().await;

    let replica = start(dir.path(), "replica", Clock::manual(WRITTEN - 86_400)).await;
    let said = warnings(&UnixClient::new(replica.socket_path())).await;
    replica.shutdown().await;

    assert!(said.contains("station clock"), "{said}");
    assert!(said.contains("phones"), "{said}");
    assert!(!said.contains("waiting times"), "{said}");
    assert!(!said.contains("already closed"), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_short_settlement_window_is_a_warning() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[network]\nlisten = \"127.0.0.1:0\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n\n\
         [settlement]\ntier1_window_seconds = 60\n",
    )
    .unwrap();
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await
    .unwrap();

    let said = warnings(&UnixClient::new(station.socket_path())).await;
    assert!(said.contains("shorter than the default 86400"), "{said}");
    station.shutdown().await;
}
