use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_identity::address::Address;
use rrn_station::backup::RESTORE_MARKER_FILE;
use rrn_station::channel_client::ChannelClient;
use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{Station, StationParams, SOCKET_FILE};
use rrn_station::Clock;
use serde_json::json;

use crate::data_dir_lock::{station, write_config, PASSPHRASE};

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn address(key: &Keypair) -> String {
    Address::from_public_key(key.public_key()).to_string()
}

struct Running {
    station: Station,
    operator: UnixClient,
    phones: ChannelClient,
}

impl Running {
    async fn open(dir: &Path) -> Self {
        Self::open_at(dir, Clock::system()).await
    }

    async fn open_at(dir: &Path, clock: Clock) -> Self {
        let station = Station::open(StationParams {
            data_dir: dir.to_path_buf(),
            passphrase: PASSPHRASE.into(),
            clock,
        })
        .await
        .unwrap();
        let key: PublicKey = *station.address().parse::<Address>().unwrap().public_key();
        let phones = ChannelClient::new(station.mobile_addr().to_string(), key);
        let operator = UnixClient::new(dir.join(SOCKET_FILE));
        Self {
            station,
            operator,
            phones,
        }
    }

    async fn pair(&self, phone: &Keypair) {
        let outcome = self.phones.pair(phone, now_secs()).await.unwrap();
        self.operator
            .call(
                "pair_confirm",
                json!({ "address": address(phone), "code": outcome.code }),
            )
            .await
            .unwrap();
    }

    async fn phone_is_answered(&self, phone: &Keypair, nonce: u64) -> Result<(), String> {
        self.phones
            .call(
                phone,
                "balance",
                &json!({ "address": address(phone) }),
                nonce,
                now_secs(),
            )
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

fn run(dir: &Path, args: &[&str]) -> String {
    let out = station(dir, args).output().unwrap();
    let said = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "station {args:?} failed:\n{said}");
    said
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_names_the_keys_it_brings_back_and_keeps_them_out_until_confirmed() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    let older = work.path().join("older.rrnbak");
    let older = older.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let (member, stolen) = (Keypair::generate(), Keypair::generate());
    let running = Running::open(&dir).await;
    let station_address = running.station.address().to_string();
    running
        .operator
        .call(
            "governance_init_charter",
            json!({ "community_id": "c", "founding_principles": [], "rights_floor": [] }),
        )
        .await
        .unwrap();
    running.pair(&member).await;
    run(&dir, &["backup", "--out", older]);
    running.pair(&stolen).await;
    running.phone_is_answered(&stolen, 1).await.unwrap();
    run(&dir, &["backup", "--out", archive]);

    let stolen_address = address(&stolen);
    for method in ["unpair", "enroll_retire"] {
        running
            .operator
            .call(method, json!({ "address": stolen_address }))
            .await
            .unwrap();
    }
    running.station.shutdown().await;

    run(&dir, &["restore", older, "--force"]);
    let said = run(&dir, &["restore", archive, "--force"]);
    for expected in [
        "The newest record in it is from",
        &stolen_address,
        &address(&member),
        "was unpaired and retired",
        &format!("unpair {stolen_address}"),
        "--retire-key",
        "--revoke-fake",
        "restore-review --confirm",
    ] {
        assert!(
            said.contains(expected),
            "{expected:?} missing from:\n{said}"
        );
    }

    let running = Running::open(&dir).await;
    running
        .operator
        .call("unpair", json!({ "address": stolen_address }))
        .await
        .unwrap();
    running.station.shutdown().await;
    let said = run(&dir, &["restore", archive, "--force"]);
    assert!(said.contains("was unpaired and retired"), "{said}");

    let running = Running::open(&dir).await;
    let refused = running.phone_is_answered(&stolen, 2).await.unwrap_err();
    assert!(refused.contains("503"), "{refused}");
    running.phone_is_answered(&member, 2).await.unwrap_err();
    let bundle = rrn_protocol::bundle::Bundle {
        entries: vec![],
        assembled_at: 0,
    };
    let carried = running
        .operator
        .call(
            "bundle_submit",
            json!({ "bundle_hex": rrn_station::core::hex(&bundle.encode()) }),
        )
        .await
        .unwrap_err();
    assert!(carried.to_string().contains("restore-review"), "{carried}");

    let again = run(&dir, &["restore-review"]);
    assert!(again.contains(&stolen_address), "{again}");
    assert!(!again.contains(&station_address), "{again}");

    assert!(!station(&dir, &["restore-review", "--confirm"])
        .status()
        .unwrap()
        .success());
    running.phone_is_answered(&member, 3).await.unwrap_err();
    running
        .operator
        .call("unpair", json!({ "address": stolen_address }))
        .await
        .unwrap();
    run(&dir, &["restore-review", "--confirm", "--yes"]);

    running.phone_is_answered(&member, 4).await.unwrap();
    running.phone_is_answered(&stolen, 4).await.unwrap_err();
    running.station.shutdown().await;

    let review = dir.join("restore_review.json");
    let half_done = dir.join(RESTORE_MARKER_FILE);
    std::fs::write(&half_done, "").unwrap();
    std::fs::write(&review, "{").unwrap();
    let confirm = ["restore-review", "--confirm", "--yes"];
    assert!(!station(&dir, &confirm).status().unwrap().success());
    assert!(review.exists(), "a half-finished restore is not confirmed");
    std::fs::remove_file(&half_done).unwrap();
    assert!(!station(&dir, &["restore-review"])
        .status()
        .unwrap()
        .success());
    let said = run(&dir, &confirm);
    assert!(
        !review.exists(),
        "a damaged list does not strand the operator"
    );
    assert!(said.contains("Windows are counted from"), "{said}");
    assert!(!said.contains("WARNING"), "{said}");
}

#[tokio::test]
async fn a_restore_marks_what_a_money_only_pairing_would_lose() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let full = work.path().join("full.rrnbak");
    let full = full.to_str().unwrap();
    let paying_out = work.path().join("paying-out.rrnbak");
    let paying_out = paying_out.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let member = Keypair::generate();
    let named = json!({ "address": address(&member) });
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    run(&dir, &["backup", "--out", full]);
    for method in ["unpair", "enroll_retire"] {
        running.operator.call(method, named.clone()).await.unwrap();
    }
    let outcome = running.phones.pair(&member, now_secs()).await.unwrap();
    let confirm = json!({
        "address": address(&member), "code": outcome.code, "money_only": true,
    });
    running
        .operator
        .call("pair_confirm", confirm)
        .await
        .unwrap();
    run(&dir, &["backup", "--out", paying_out]);
    running.station.shutdown().await;

    // The older backup would give the key a full pairing again.
    let said = run(&dir, &["restore", full, "--force"]);
    assert!(
        said.contains("was paired for its money only and retired"),
        "{said}"
    );
    assert!(
        said.contains(&format!("unpair {}", address(&member))),
        "{said}"
    );
    assert!(said.contains("--retire-key"), "{said}");

    // A fake found out since the backup is still one.
    run(&dir, &["restore", paying_out, "--force"]);
    run(&dir, &["restore-review", "--confirm", "--yes"]);
    let running = Running::open(&dir).await;
    running
        .operator
        .call("enroll_revoke_fake", named.clone())
        .await
        .unwrap();
    running.station.shutdown().await;
    // A restore repeated before it is confirmed still says so.
    for _ in 0..2 {
        let said = run(&dir, &["restore", paying_out, "--force"]);
        assert!(said.contains("money only"), "{said}");
        assert!(said.contains("was revoked as fake"), "{said}");
        assert!(said.contains("--revoke-fake"), "{said}");
    }
}

#[test]
fn a_later_restore_does_not_keep_the_earlier_confirmation() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);
    run(&dir, &["backup", "--out", archive]);
    run(&dir, &["restore", archive, "--force"]);
    run(&dir, &["restore-review", "--confirm", "--yes"]);

    let confirmed = dir.join("restore_confirmed.json");
    assert!(confirmed.exists());
    run(&dir, &["restore", archive, "--force"]);
    assert!(!confirmed.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_clock_behind_the_ledger_is_named_before_members_are_let_in() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let running = Running::open_at(&dir, Clock::manual(now_secs() + 86_400)).await;
    running
        .operator
        .call(
            "enroll",
            json!({ "address": address(&Keypair::generate()) }),
        )
        .await
        .unwrap();
    run(&dir, &["backup", "--out", archive]);
    running.station.shutdown().await;

    run(&dir, &["restore", archive, "--force"]);
    let said = run(&dir, &["restore-review", "--confirm", "--yes"]);
    assert!(said.contains("This clock is behind"), "{said}");
}

#[test]
fn the_windows_are_counted_from_the_answer_not_from_the_question() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);
    run(&dir, &["backup", "--out", archive]);
    run(&dir, &["restore", archive, "--force"]);

    let mut asking = station(&dir, &["restore-review", "--confirm"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let answered = now_secs();
    asking.stdin.take().unwrap().write_all(b"y\n").unwrap();
    assert!(asking.wait_with_output().unwrap().status.success());

    let confirmed = rrn_station::restore_review::confirmed_at(&dir).unwrap();
    assert!(confirmed >= answered, "{confirmed} is before {answered}");
}

async fn next_backup_second() {
    tokio::time::sleep(Duration::from_millis(1_100)).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_backup_restored_first_leaves_no_mark_against_a_newer_one() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let older = work.path().join("older.rrnbak");
    let older = older.to_str().unwrap();
    let newer = work.path().join("newer.rrnbak");
    let newer = newer.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let (member, other) = (Keypair::generate(), Keypair::generate());
    let (member_address, other_address) = (address(&member), address(&other));
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    running.pair(&other).await;
    let unpair = |address: &str| json!({ "address": address });
    running
        .operator
        .call("unpair", unpair(&member_address))
        .await
        .unwrap();
    run(&dir, &["backup", "--out", older]);
    next_backup_second().await;
    running.pair(&member).await;
    run(&dir, &["backup", "--out", newer]);
    running.station.shutdown().await;

    run(&dir, &["restore", older, "--force"]);
    let running = Running::open(&dir).await;
    running
        .operator
        .call("unpair", unpair(&other_address))
        .await
        .unwrap();
    running.station.shutdown().await;
    let said = run(&dir, &["restore", newer, "--force"]);
    assert!(said.contains(&member_address), "{said}");
    assert!(
        !said.contains(&format!("unpair {member_address}")),
        "paired again before the newer backup:\n{said}"
    );
    assert!(said.contains(&format!("unpair {other_address}")), "{said}");

    run(&dir, &["restore-review", "--confirm", "--yes"]);
    let running = Running::open(&dir).await;
    running.pair(&other).await;
    running
        .operator
        .call("unpair", unpair(&member_address))
        .await
        .unwrap();
    run(&dir, &["backup", "--out", newer]);
    running.pair(&member).await;
    running.station.shutdown().await;
    run(&dir, &["restore", newer, "--force"]);
    let said = run(&dir, &["restore", older, "--force"]);
    assert!(
        !said.contains(&format!("unpair {member_address}")),
        "the older backup has the key unpaired itself:\n{said}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_backup_restored_second_marks_what_the_newer_one_had_shut_out() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let older = work.path().join("older.rrnbak");
    let older = older.to_str().unwrap();
    let newer = work.path().join("newer.rrnbak");
    let newer = newer.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let member = Keypair::generate();
    let member_address = address(&member);
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    run(&dir, &["backup", "--out", older]);
    running
        .operator
        .call("unpair", json!({ "address": member_address }))
        .await
        .unwrap();
    run(&dir, &["backup", "--out", newer]);
    running.pair(&member).await;
    running.station.shutdown().await;

    run(&dir, &["restore", newer, "--force"]);
    let said = run(&dir, &["restore", older, "--force"]);

    assert!(
        said.contains(&format!("unpair {member_address}")),
        "unpaired when the newer backup was taken:\n{said}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_backup_made_from_an_older_ledger_does_not_clear_a_newer_unpairing() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let paired = work.path().join("paired.rrnbak");
    let paired = paired.to_str().unwrap();
    let unpaired = work.path().join("unpaired.rrnbak");
    let unpaired = unpaired.to_str().unwrap();
    let rebuilt = work.path().join("rebuilt.rrnbak");
    let rebuilt = rebuilt.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let member = Keypair::generate();
    let member_address = address(&member);
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    run(&dir, &["backup", "--out", paired]);
    running
        .operator
        .call("unpair", json!({ "address": member_address }))
        .await
        .unwrap();
    run(&dir, &["backup", "--out", unpaired]);
    running.station.shutdown().await;

    run(&dir, &["restore", paired, "--force"]);
    run(&dir, &["restore-review", "--confirm", "--yes"]);
    next_backup_second().await;
    run(&dir, &["backup", "--out", rebuilt]);
    run(&dir, &["restore", unpaired, "--force"]);
    let said = run(&dir, &["restore", rebuilt, "--force"]);

    assert!(
        said.contains(&format!("unpair {member_address}")),
        "unpaired after the last pairing this backup knows:\n{said}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unpairing_made_during_a_review_counts_against_a_later_restore() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let older = work.path().join("older.rrnbak");
    let older = older.to_str().unwrap();
    let newer = work.path().join("newer.rrnbak");
    let newer = newer.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let member = Keypair::generate();
    let named = json!({ "address": address(&member) });
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    running
        .operator
        .call("unpair", named.clone())
        .await
        .unwrap();
    run(&dir, &["backup", "--out", older]);
    next_backup_second().await;
    running.pair(&member).await;
    run(&dir, &["backup", "--out", newer]);
    running.station.shutdown().await;

    run(&dir, &["restore", older, "--force"]);
    next_backup_second().await;
    let running = Running::open(&dir).await;
    running.operator.call("unpair", named).await.unwrap();
    running.station.shutdown().await;
    let said = run(&dir, &["restore", newer, "--force"]);

    assert!(
        said.contains(&format!("unpair {}", address(&member))),
        "{said}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_enrolled_again_before_the_newer_backup_is_not_marked_from_the_older() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let older = work.path().join("older.rrnbak");
    let older = older.to_str().unwrap();
    let newer = work.path().join("newer.rrnbak");
    let newer = newer.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let member = Keypair::generate();
    let member_address = address(&member);
    let named = json!({ "address": member_address });
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    for method in ["unpair", "enroll_retire"] {
        running.operator.call(method, named.clone()).await.unwrap();
    }
    run(&dir, &["backup", "--out", older]);
    next_backup_second().await;
    let again = json!({ "address": member_address, "enroll_again": true });
    running.operator.call("enroll", again).await.unwrap();
    run(&dir, &["backup", "--out", newer]);
    running.station.shutdown().await;

    run(&dir, &["restore", older, "--force"]);
    let said = run(&dir, &["restore", newer, "--force"]);

    assert!(!said.contains("was retired"), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutting_a_key_out_while_the_clock_is_behind_still_marks_it() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let member = Keypair::generate();
    let named = json!({ "address": address(&member) });
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    run(&dir, &["backup", "--out", archive]);
    running.station.shutdown().await;

    let running = Running::open_at(&dir, Clock::manual(now_secs() - 86_400)).await;
    for method in ["unpair", "enroll_retire"] {
        running.operator.call(method, named.clone()).await.unwrap();
    }
    running.station.shutdown().await;
    let said = run(&dir, &["restore", archive, "--force"]);

    assert!(said.contains("was unpaired and retired"), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_enrollment_the_station_adds_by_itself_clears_no_mark() {
    let work = tempfile::tempdir().unwrap();
    let dir = work.path().join("station");
    let archive = work.path().join("backup.rrnbak");
    let archive = archive.to_str().unwrap();
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    // Paired in the archive's files, never enrolled in its ledger, as in a
    // backup from before enrollment records.
    let member = address(&Keypair::generate());
    let named = json!({ "address": member });
    let paired = json!({
        "mobiles": [{ "address": member, "paired_at": 1_000, "last_nonce": 0 }],
    });
    let running = Running::open(&dir).await;
    std::fs::write(dir.join("paired_mobiles.json"), paired.to_string()).unwrap();
    run(&dir, &["backup", "--out", archive]);
    for method in ["enroll", "enroll_revoke_fake"] {
        running.operator.call(method, named.clone()).await.unwrap();
    }
    running.station.shutdown().await;

    let said = run(&dir, &["restore", archive, "--force"]);
    assert!(said.contains("was revoked as fake"), "{said}");
    next_backup_second().await;
    let running = Running::open(&dir).await;
    let listed = running
        .operator
        .call("list_enrolled", json!({}))
        .await
        .unwrap();
    assert_eq!(listed["members"][0]["basis"], "pairing", "{listed}");
    running.station.shutdown().await;
    let said = run(&dir, &["restore-review"]);

    assert!(said.contains("was revoked as fake"), "{said}");
}
