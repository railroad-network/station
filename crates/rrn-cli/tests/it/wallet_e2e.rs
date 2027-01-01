//! End-to-end tests for `rrn wallet` (ADR-0028): the real `rrn` binary drives a
//! live in-process station over its Unix socket (operator side) and its mobile
//! sealed channel (member side). Everything that touches the binary runs off the
//! reactor via `spawn_blocking`.
//!
//! The station clock is set to real time so the wallet's system-clock request
//! timestamps stay inside the channel skew window; settlement (which needs a
//! long window) is proven in the ledger/station suites, so these tests assert
//! admission, receipts, chain integrity, and the pin — the wallet's own logic.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use std::collections::BTreeMap;

use dcbor::prelude::*;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_identity::recovery::ceremony::{self, RecoveryRequest};
use rrn_identity::recovery::flow::RecoveryPackage;
use rrn_identity::wallet::WalletContents;
use rrn_ledger::credit::DEFAULT_CERT_VALIDITY_SECS;
use rrn_ledger::dispute::DisputeRecord;
use rrn_ledger::engine::Engine;
use rrn_ledger::escrow::{
    encode_certificate_envelope, CertId, CertificateRequest, HeadroomCertificate, RequestId,
    SignedCertificateRequest,
};
use rrn_ledger::settlement::SettlementConfig;
use rrn_ledger::state::{LedgerSnapshot, TransactionState};
use rrn_ledger::transaction::{
    SignedProposal, TransactionConfirmation, TransactionId, TransactionProposal,
};
use rrn_protocol::bundle::{Bundle, EntryEnvelope};
use rrn_protocol::delivery::{
    SealedAnswer, SealedDelivery, ANSWER_CONTEXT, ANSWER_FIRST_BYTE, MAX_DELIVERY_BYTES,
};
use rrn_protocol::outbox::OutboxEntry;
use rrn_protocol::paper::{self, PaperKind, PaperReassembler, SpendVoucher};
use rrn_protocol::receipt::{self, DeliveryReceipt, Disposition, Outcome, SignedReceipt};
use rrn_station::rpc_client::UnixClient;
use rrn_station::station::{Station, StationParams, WALLET_FILE};
use rrn_station::Clock;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::outbox::OutboxStore;
use rrn_storage::wallet_meta::WalletMeta;

const RRN: &str = env!("CARGO_BIN_EXE_rrn");
const GUARD_DIR_ENV: &str = "RRN_WALLET_GUARD_DIR";
const PASS: &str = "wallet-e2e-pass";
const STATION_PASS: &str = "station-e2e-pass";

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

fn write_config(dir: &Path, replica: bool) {
    let role = if replica {
        "\n[network]\nlisten = \"127.0.0.1:0\"\nrole = \"replica\"\n"
    } else {
        "\n[network]\nlisten = \"127.0.0.1:0\"\n"
    };
    let text = format!(
        "[peers]\nlist = []\n{role}\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\nsubscribe_hold_secs = 2\n\n\
         [settlement]\nwindow_seconds = 1\n\n\
         [timers]\nsweep_interval_secs = 60\ngossip_interval_secs = 60\n"
    );
    std::fs::write(dir.join("config.toml"), text).unwrap();
}

/// A running station and the handles a test drives it through.
struct Harness {
    station: Station,
    socket: PathBuf,
    station_addr: String,
    url: String,
    _dir: tempfile::TempDir,
}

impl Harness {
    async fn start(replica: bool) -> Self {
        Self::start_at(replica, now_secs()).await
    }

    async fn start_at(replica: bool, start: i64) -> Self {
        let dir = tempfile::tempdir().unwrap();
        Station::init(dir.path(), STATION_PASS).unwrap();
        write_config(dir.path(), replica);
        let station = Station::open(StationParams {
            data_dir: dir.path().to_path_buf(),
            passphrase: STATION_PASS.into(),
            clock: Clock::manual(start),
        })
        .await
        .unwrap();
        let socket = station.socket_path().to_path_buf();
        let station_addr = station.address().to_string();
        let url = station.mobile_addr().to_string();
        Self {
            station,
            socket,
            station_addr,
            url,
            _dir: dir,
        }
    }

    fn client(&self) -> UnixClient {
        UnixClient::new(&self.socket)
    }

    async fn shutdown(self) {
        self.station.shutdown().await;
    }
}

/// The machine-wide guard dir a home uses: homes under one parent share a
/// machine, and a home under another parent is on another machine.
fn guard_dir(home: &Path) -> PathBuf {
    home.parent().unwrap().join("guard")
}

/// The guard file of `member` for the machine `home` is on.
fn guard_file(home: &Path, member: &str) -> PathBuf {
    let key = member.parse::<Address>().unwrap().public_key().to_bytes();
    guard_dir(home).join(format!("{}.guard", hex(&key)))
}

/// Runs `rrn --format json wallet --home H <args>` with the wallet passphrase in
/// the environment, off the reactor. Returns `(success, stdout, stderr)`.
fn run_wallet(home: &Path, pass: Option<&str>, args: &[&str]) -> (bool, String, String) {
    let mut cmd = wallet_command(home, "json", args);
    match pass {
        Some(p) => {
            cmd.env("RRN_WALLET_PASSPHRASE", p);
        }
        None => {
            cmd.env_remove("RRN_WALLET_PASSPHRASE");
        }
    }
    finish(cmd)
}

/// `rrn --format F wallet --home H <args>`, without a passphrase.
fn wallet_command(home: &Path, format: &str, args: &[&str]) -> Command {
    let mut cmd = Command::new(RRN);
    cmd.env(GUARD_DIR_ENV, guard_dir(home))
        .arg("--format")
        .arg(format)
        .arg("wallet")
        .arg("--home")
        .arg(home)
        .args(args)
        .stdin(Stdio::null());
    cmd
}

fn finish(mut cmd: Command) -> (bool, String, String) {
    let out = cmd.output().expect("spawn rrn wallet");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A wallet command expected to succeed; returns parsed JSON stdout.
async fn wjson(home: &Path, args: &[&str]) -> serde_json::Value {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (ok, stdout, stderr) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        run_wallet(&home, Some(PASS), &refs)
    })
    .await
    .unwrap();
    assert!(ok, "wallet {args:?} failed: {stderr}");
    serde_json::from_str(&stdout)
        .unwrap_or_else(|e| panic!("wallet {args:?} stdout not JSON ({e}): {stdout:?}"))
}

/// A wallet command expected to fail; returns stderr.
async fn wfail(home: &Path, pass: Option<&str>, args: &[&str]) -> String {
    let home = home.to_path_buf();
    let pass = pass.map(str::to_string);
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (ok, _stdout, stderr) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        run_wallet(&home, pass.as_deref(), &refs)
    })
    .await
    .unwrap();
    assert!(!ok, "wallet {args:?} unexpectedly succeeded");
    stderr
}

/// One line-delimited operator RPC over the socket.
async fn socket_call(
    client: &UnixClient,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    client.call(method, params).await.unwrap()
}

/// Inits a fresh wallet home pinned to `station`; returns `(home, member_addr)`.
async fn init_wallet(dir: &Path, name: &str, station: &str) -> (PathBuf, String) {
    let home = dir.join(name);
    let v = wjson(&home, &["init", "--station", station]).await;
    let addr = v["address"].as_str().unwrap().to_string();
    (home, addr)
}

/// Pairs `home` to the harness and confirms it over the operator socket with
/// the code `rrn wallet pair` printed, as the operator would type it.
async fn pair_and_confirm(h: &Harness, home: &Path, member_addr: &str) {
    let paired = wjson(home, &["pair", "--url", &h.url]).await;
    let code = paired["code"].as_str().expect("pair prints a code");
    assert_eq!(code.len(), 11, "XXXXX-XXXXX: {code}");
    assert_eq!(code.as_bytes()[5], b'-');
    assert!(paired.get("sas").is_none());
    let confirmed = socket_call(
        &h.client(),
        "pair_confirm",
        serde_json::json!({ "address": member_addr, "code": code }),
    )
    .await;
    assert_eq!(confirmed["address"], member_addr, "{confirmed}");
}

/// The number of pending outbox rows for `member_addr` in the wallet's own db.
fn pending_rows(home: &Path, member_addr: &str) -> usize {
    let db = Database::open(&home.join("wallet.db")).unwrap();
    let author = member_addr
        .parse::<Address>()
        .unwrap()
        .public_key()
        .to_bytes();
    OutboxStore::new(&db).pending(&author, None).unwrap().len()
}

// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_dir_refused() {
    // A --home pointing at a station's data dir is refused before any prompt —
    // even with no passphrase in the environment and stdin closed.
    let h = Harness::start(false).await;
    let stderr = wfail(&h.station_data_dir(), None, &["status"]).await;
    assert!(
        stderr.contains("station data directory"),
        "expected a station-dir refusal, got: {stderr}"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_station_at_pair_refused() {
    // A wallet pinned to station A that pairs at station B's URL is refused, and
    // its stored URL is left unchanged.
    let a = Harness::start(false).await;
    let b = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &a.station_addr).await;

    let stderr = wfail(&home, Some(PASS), &["pair", "--url", &b.url]).await;
    assert!(
        stderr.contains("not the pinned") || stderr.contains("identifies as"),
        "expected a station-mismatch refusal, got: {stderr}"
    );
    // The failed pair must not have stored station B's URL.
    let after_fail = wjson(&home, &["status"]).await;
    assert_ne!(
        after_fail["url"].as_str().unwrap(),
        b.url,
        "a refused pair must not persist the wrong URL"
    );

    // Pairing to the right station still works afterward.
    pair_and_confirm(&a, &home, &member).await;
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["url"].as_str().unwrap(), a.url);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_against_station_with_no_record_stays_unknown() {
    // The no-self-fork guard (ADR-0028 §7): a restored wallet whose key the
    // station has no record of — e.g. synced against a read replica (which never
    // sees carried bundles) or the wrong station — must NOT conclude "fresh" and
    // sign position 0. It stays `unknown` and keeps refusing to sign.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();

    // A known key with NO history at this station, written into a backup file.
    let m = Keypair::generate();
    let m_addr = Address::from_public_key(m.public_key());
    let mut metadata = BTreeMap::new();
    metadata.insert("role".to_string(), "member".to_string());
    metadata.insert("schema".to_string(), "1".to_string());
    let contents = WalletContents {
        secret_key: m.secret_key().clone(),
        address: m_addr,
        created_at: now_secs(),
        metadata,
    };
    let backup = dir.path().join("backup.rrnwallet");
    contents.save_to_file(&backup, PASS).unwrap();

    let home = dir.path().join("w");
    wjson(
        &home,
        &[
            "init",
            "--station",
            &h.station_addr,
            "--restore",
            backup.to_str().unwrap(),
        ],
    )
    .await;
    pair_and_confirm(&h, &home, &m_addr.to_string()).await;

    // Sync finds no station record → the chain stays `unknown`, not `fresh`.
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(
        synced["chain_state"], "unknown",
        "a restored key the station has never seen must not become fresh"
    );
    assert!(
        synced["blocked"]
            .as_str()
            .is_some_and(|b| b.contains("the writer has no outbox record")
                && b.contains("--start-new-chain")),
        "sync surfaces why it is blocked and how to start a chain: {synced}"
    );

    // Signing is still refused (no silent fork of position 0).
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1"]).await;
    assert!(stderr.contains("re-anchor"), "got: {stderr}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forged_receipt_is_rejected() {
    // A receipt signed by a random key, and one signed correctly but naming a
    // different station, are both rejected; pending rows stay pending.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    // Author one pending record so there is something an apply could touch.
    wjson(&home, &["pay", &h.station_addr, "1"]).await;
    assert_eq!(pending_rows(&home, &member), 1);

    let record_hash = Hash::from_bytes([7u8; 32]);
    // (a) signed by a random key.
    let imposter = Keypair::generate();
    let forged = SignedReceipt::sign(
        DeliveryReceipt {
            station: Address::from_public_key(imposter.public_key()),
            outcomes: vec![Outcome {
                record_hash,
                disposition: Disposition::Admitted { seq: 9 },
            }],
            received_at: now_secs(),
        },
        &imposter,
    );
    let forged_path = home.join("forged.txt");
    let said = sealed_to(&home, &hex(&receipt::encode_signed(&forged)));
    std::fs::write(&forged_path, said).unwrap();
    let stderr = wfail(
        &home,
        Some(PASS),
        &["receipts", "apply", "--in", forged_path.to_str().unwrap()],
    )
    .await;
    assert!(
        stderr.contains("pinned station"),
        "expected a pin refusal, got: {stderr}"
    );
    assert_eq!(pending_rows(&home, &member), 1, "rows stay pending");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offline_paper_round_trip() {
    // Author offline, export QR, ingest via the operator socket, carry receipts
    // back, apply them — idempotently — and confirm the row is acked.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    // A fresh chain (position 0 legitimate) needs no re-anchor to sign.
    wjson(&home, &["pay", &h.station_addr, "3.00", "--memo", "eggs"]).await;
    assert_eq!(pending_rows(&home, &member), 1);

    let out = home.join("out");
    let written = wjson(&home, &["export", "qr", "--out", out.to_str().unwrap()]).await;
    let payload = PathBuf::from(written["path"].as_str().unwrap());
    assert!(payload.exists());

    // Operator ingests the exported bundle from the file (existing paper tool).
    let carry = home.join("carry");
    let socket = h.socket.to_str().unwrap().to_string();
    let payload_s = payload.to_str().unwrap().to_string();
    let carry_s = carry.to_str().unwrap().to_string();
    let member_s = member.clone();
    tokio::task::spawn_blocking(move || {
        run_paper(&socket, &["ingest", "--in", &payload_s, "--out", &carry_s]);
        run_paper(
            &socket,
            &["export-receipts", "--author", &member_s, "--out", &carry_s],
        );
    })
    .await
    .unwrap();

    // Apply the carried-back receipts: the row is acked, and re-applying is a
    // no-op (idempotent).
    let receipts = carry.join("receipts.txt");
    let applied = wjson(
        &home,
        &["receipts", "apply", "--in", receipts.to_str().unwrap()],
    )
    .await;
    assert_eq!(applied["applied"].as_u64().unwrap(), 1);
    assert_eq!(pending_rows(&home, &member), 0, "row acked and pruned");

    let again = wjson(
        &home,
        &["receipts", "apply", "--in", receipts.to_str().unwrap()],
    )
    .await;
    assert_eq!(again["applied"].as_u64().unwrap(), 0, "idempotent re-apply");

    // With nothing pending, export refuses cleanly.
    // (Bundle export of an empty set is still valid CBOR; submit is the guard.)
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn online_round_trip_admits_and_advances_cursor() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;

    // Sync a fresh, never-seen chain: cursor 0, head null.
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "fresh");
    assert_eq!(synced["nonce_cursor"].as_u64().unwrap(), 0);

    // Pay the station 2 Commons, submit online, and confirm the receipt admitted.
    wjson(&home, &["pay", &h.station_addr, "2.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1);
    assert_eq!(pending_rows(&home, &member), 0, "acked and pruned");

    // The cursor advanced to 1, and the station saw the chain.
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["nonce_cursor"].as_u64().unwrap(), 1);

    // A second sync now reports the chain anchored (the station has seen it).
    let synced2 = wjson(&home, &["sync"]).await;
    assert_eq!(synced2["chain_state"], "anchored");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_reanchors_and_never_forks() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;

    // Back up the wallet file, then restore into a brand-new home.
    let backup = dir.path().join("backup.rrnwallet");
    std::fs::copy(home.join("member.rrnwallet"), &backup).unwrap();
    let home2 = dir.path().join("w2");
    wjson(
        &home2,
        &[
            "init",
            "--station",
            &h.station_addr,
            "--restore",
            backup.to_str().unwrap(),
        ],
    )
    .await;

    // Signing is refused until a sync re-anchors the unknown chain.
    let stderr = wfail(&home2, Some(PASS), &["pay", &h.station_addr, "1"]).await;
    assert!(stderr.contains("re-anchor"), "got: {stderr}");

    pair_and_confirm(&h, &home2, &member).await;
    let synced = wjson(&home2, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored");
    assert!(synced["reanchored"].as_bool().unwrap());

    // A pay after re-anchor admits, and the station records NO fork.
    wjson(&home2, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home2, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1);
    assert!(
        !station_recorded_fork(&h.station_data_dir(), &member),
        "no outbox fork must be recorded"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replica_keeps_records_pending() {
    let h = Harness::start(true).await; // replica
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    // A replica still serves reads, so sync works; outbox_head reads empty.
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;

    let stderr = wfail(&home, Some(PASS), &["submit"]).await;
    assert!(stderr.contains("read replica"), "got: {stderr}");
    assert_eq!(pending_rows(&home, &member), 1, "rows stay pending");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vouch_is_online_only() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let subject = Address::from_public_key(Keypair::generate().public_key()).to_string();

    // Offline: refused, and no outbox row is written.
    let stderr = wfail(
        &home,
        Some(PASS),
        &[
            "vouch",
            &subject,
            "--statement",
            "I know them",
            "--stake",
            "0.50",
        ],
    )
    .await;
    assert!(stderr.contains("reachable"), "got: {stderr}");
    assert_eq!(
        pending_rows(&home, &member),
        0,
        "vouch never touches the outbox"
    );

    // Online: returns a vouch id.
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let voucher = wjson(
        &home,
        &[
            "vouch",
            &subject,
            "--statement",
            "I know them",
            "--stake",
            "0.50",
        ],
    )
    .await;
    assert_eq!(voucher["vouch_id"].as_str().unwrap().len(), 64);
    assert_eq!(voucher["effect"], "not_enrolled");
    assert_eq!(pending_rows(&home, &member), 0, "still no outbox row");
    h.shutdown().await;
}

fn queue_as_an_older_wallet(home: &Path, position: u64, record: &SignedProposal) {
    let kp = member_key(home);
    let author = Address::from_public_key(kp.public_key());
    let db = Database::open(&home.join("wallet.db")).unwrap();
    let mut store = OutboxStore::new(&db);
    let prev = store
        .head(&author.public_key().to_bytes())
        .unwrap()
        .unwrap()
        .entry_hash;
    let entry = OutboxEntry::wrapping(author, position, Hash::from_bytes(prev), record, now_secs());
    let signed = SignedPayload::sign(entry, &kp);
    let envelope = rrn_crypto::serialize::to_canonical_bytes(EntryEnvelope::from_signed(&signed));
    store
        .append_with(
            rrn_storage::outbox::NewOutboxEntry {
                author: author.public_key().to_bytes(),
                position,
                entry_hash: signed.payload.entry_hash().to_bytes(),
                prev_hash: prev,
                record_hash: signed.payload.record_hash().to_bytes(),
                record_kind: "rrn.tx.proposal",
                envelope: &envelope,
                authored_at: now_secs(),
            },
            || Ok(()),
        )
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_over_its_limit_is_named_and_never_signed() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let long = "\u{e9}".repeat(1500);
    let tx = "00".repeat(32);

    let stderr = wfail(
        &home,
        Some(PASS),
        &["pay", &h.station_addr, "1.00", "--memo", &long],
    )
    .await;
    assert!(stderr.contains("memo is 3000 bytes"), "got: {stderr}");
    let stderr = wfail(&home, Some(PASS), &["dispute", "raise", &tx, &long]).await;
    assert!(stderr.contains("reason is 3000 bytes"), "got: {stderr}");
    let statement = "a".repeat(1025);
    let stderr = wfail(
        &home,
        Some(PASS),
        &[
            "vouch",
            &h.station_addr,
            "--statement",
            &statement,
            "--stake",
            "0",
        ],
    )
    .await;
    assert!(stderr.contains("1025 bytes"), "got: {stderr}");
    assert_eq!(pending_rows(&home, &member), 0, "nothing was queued");

    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;

    let oversize = TransactionProposal::new(
        member.parse().unwrap(),
        h.station_addr.parse().unwrap(),
        100,
        Some(long),
        1,
        now_secs(),
        now_secs() + 86_400,
    );
    let record_hash = hex(&oversize.id.to_bytes());
    queue_as_an_older_wallet(
        &home,
        1,
        &SignedProposal::sign(oversize, &member_key(&home)),
    );
    // The wallet that queued it moved its cursor past it.
    set_wallet_meta(&home, "nonce_cursor", "2");
    let submit_home = home.clone();
    let (ok, stdout, stderr) =
        tokio::task::spawn_blocking(move || run_wallet(&submit_home, Some(PASS), &["submit"]))
            .await
            .unwrap();
    assert!(ok, "{stderr}");
    assert!(
        stdout.contains("\"applied\": 2") || stdout.contains("\"applied\":2"),
        "{stdout}"
    );
    let named = stderr
        .lines()
        .find(|l| l.contains("memo is 3000 bytes"))
        .unwrap_or_else(|| panic!("no line names the oversize record: {stderr}"));
    assert!(named.contains(&record_hash[..8]), "{named}");
    // It can never be admitted, so it blocks nothing and frees its number.
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["refused_payments"], serde_json::json!([]));
    assert_eq!(status["nonce_cursor"], 1);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cert_backed_spend_and_return() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;

    // Request a 5-Common certificate over the channel.
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    let list = wjson(&home, &["cert", "list"]).await;
    assert_eq!(list["certificates"].as_array().unwrap().len(), 1);

    // A within-cap cert-backed spend is accepted locally and chains.
    wjson(&home, &["pay", &h.station_addr, "2.00", "--cert", &cert_id]).await;
    assert_eq!(pending_rows(&home, &member), 1);

    // Over the remaining cap is refused locally (5 − 2 = 3 remaining).
    let stderr = wfail(
        &home,
        Some(PASS),
        &["pay", &h.station_addr, "4.00", "--cert", &cert_id],
    )
    .await;
    assert!(stderr.contains("remaining allowance"), "got: {stderr}");

    // Return the certificate: a chained record.
    wjson(&home, &["cert", "return", &cert_id]).await;
    assert_eq!(pending_rows(&home, &member), 2, "spend + return pending");
    h.shutdown().await;
}

fn station_ledger(h: &Harness) -> LedgerSnapshot {
    let db = Database::open(&h._dir.path().join("station.db")).unwrap();
    let station = *h.station_addr.parse::<Address>().unwrap().public_key();
    LedgerSnapshot::derive(&AppendLog::new(&db), &station).unwrap()
}

/// The last pending entry of `home`'s outbox: a copy a courier could take.
async fn last_record(home: &Path) -> OutboxEntry {
    let out = tempfile::tempdir().unwrap();
    let folder = out.path().join("copy");
    let folder = folder.to_str().unwrap();
    let reader = Keypair::generate();
    let to = Address::from_public_key(reader.public_key()).to_string();
    let args = ["export", "bundle", "--out", folder, "--to", &to];
    let path = wjson(home, &args).await;
    let bytes = std::fs::read(path["path"].as_str().unwrap()).unwrap();
    let delivery = SealedDelivery::parse(bytes).unwrap();
    let bundle = delivery.open(reader.secret_key()).unwrap().bundle;
    bundle.entries.last().unwrap().to_signed().unwrap().payload
}

/// `receipt_hex` sealed to the wallet at `home`, as hex. The station seals a
/// receipt only to the author of the entries it answers, so this is how a test
/// shows a wallet what the station said of a record another key delivered.
fn sealed_to(home: &Path, receipt_hex: &str) -> String {
    let bytes = rrn_station::core::unhex(receipt_hex).unwrap();
    let signed = receipt::decode_signed(&bytes).unwrap();
    let member = member_key(home).public_key();
    hex(SealedAnswer::seal(&signed, &member, None)
        .unwrap()
        .as_bytes())
}

/// Delivers the record in `entry`, and nothing before it, in a courier's own
/// chain: an entry's author need not be its record's signer (ADR-0020).
async fn courier_delivers(h: &Harness, entry: &OutboxEntry) -> String {
    let courier = Keypair::generate();
    let carried = OutboxEntry {
        author: Address::from_public_key(courier.public_key()),
        position: 0,
        prev_hash: Hash::from_bytes([0u8; 32]),
        ..entry.clone()
    };
    let signed = SignedPayload::sign(carried, &courier);
    let bytes = Bundle::new(vec![EntryEnvelope::from_signed(&signed)], now_secs()).encode();
    let reply = socket_call(
        &h.client(),
        "bundle_submit",
        serde_json::json!({ "bundle_hex": hex(&bytes) }),
    )
    .await;
    reply["receipt_hex"].as_str().unwrap().to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cert_backed_spend_delivered_early_bounces_no_earlier_payment() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    for amount in ["1.00", "1.10", "1.20"] {
        wjson(&home, &["pay", &h.station_addr, amount]).await;
    }
    wjson(&home, &["pay", &h.station_addr, "2.00", "--cert", &cert_id]).await;

    courier_delivers(&h, &last_record(&home).await).await;
    assert_eq!(
        station_ledger(&h).iter().count(),
        1,
        "only the spend landed"
    );
    wjson(&home, &["submit"]).await;

    assert_eq!(pending_rows(&home, &member), 0);
    assert_eq!(station_ledger(&h).iter().count(), 4);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_cert_backed_spend_holds_no_number_in_the_wallet() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    // A cursor ahead of the station's next number, 1.
    set_wallet_meta(&home, "nonce_cursor", "2");

    let spend = ["pay", &h.station_addr, "2.00", "--cert", &cert_id];
    let first = wjson(&home, &spend).await;
    let second = wjson(&home, &spend).await;
    assert_ne!(first["nonce"], second["nonce"], "{first} {second}");
    assert_eq!(wjson(&home, &["status"]).await["nonce_cursor"], 2);

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["nonce_cursor"], 1, "{synced}");

    wjson(&home, &["pay", &h.station_addr, "0.10"]).await;
    wjson(&home, &["submit"]).await;
    assert_eq!(station_ledger(&h).iter().count(), 3);
    h.shutdown().await;
}

/// A paired wallet whose 18.00 payment to the station, number 1, was refused
/// `debt-floor` because its own 5.00 certificate reserves the headroom.
/// Returning the certificate makes the refused copy admissible.
struct Refusal {
    h: Harness,
    dir: tempfile::TempDir,
    home: PathBuf,
    cert_id: String,
    copy: OutboxEntry,
}

impl Refusal {
    async fn new(expires_in: &str) -> Self {
        let h = Harness::start(false).await;
        let dir = tempfile::tempdir().unwrap();
        let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
        pair_and_confirm(&h, &home, &member).await;
        wjson(&home, &["sync"]).await;
        let issued = wjson(&home, &["cert", "request", "5"]).await;
        let cert_id = issued["cert_id"].as_str().unwrap().to_string();
        let expires = format!("--expires-in={expires_in}");
        wjson(&home, &["pay", &h.station_addr, "18.00", &expires]).await;
        let copy = last_record(&home).await;
        wjson(&home, &["submit"]).await;
        assert_eq!(station_ledger(&h).iter().count(), 0, "refused");
        Self {
            h,
            dir,
            home,
            cert_id,
            copy,
        }
    }

    /// The error `rrn wallet pay --cert` gives for a payment to the station.
    async fn pay_the_same_receiver_by_certificate_fails(&self) -> String {
        let station = &self.h.station_addr;
        let args = ["pay", station, "3.00", "--cert", &self.cert_id];
        wfail(&self.home, Some(PASS), &args).await
    }

    async fn refused_on_record(&self) -> usize {
        refused_on_record(&self.home).await
    }
}

async fn refused_on_record(home: &Path) -> usize {
    wjson(home, &["status"]).await["refused_payments"]
        .as_array()
        .expect("status lists refused payments")
        .len()
}

fn someone_else() -> String {
    Address::from_public_key(Keypair::generate().public_key()).to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_payment_blocks_a_certificate_payment_to_its_receiver() {
    let r = Refusal::new("86400").await;
    let stderr = r.pay_the_same_receiver_by_certificate_fails().await;
    for said in ["not signed", "18.00", "UTC", "without --cert"] {
        assert!(stderr.contains(said), "no {said:?} in: {stderr}");
    }
    assert_eq!(
        wjson(&r.home, &["show", "--pending"]).await["rows"],
        serde_json::json!([])
    );
    r.h.shutdown().await;
}

/// A payment request from a receiver with a refused payment is that payment
/// asked for again, under a number of theirs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_payment_blocks_confirming_its_receivers_request() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    wjson(&home, &["pay", &seller, "25.00"]).await;
    wjson(&home, &["submit"]).await;

    let stderr = wfail(&home, Some(PASS), &["confirm", &request, "--accept-debit"]).await;
    assert!(stderr.contains("not signed"), "got: {stderr}");
    assert_eq!(pending_rows(&home, &member), 0);
    h.shutdown().await;
}

/// `outbox-fork` judges how a record was carried, which its carrier chooses, so
/// the payment can still be admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_of_the_carriage_alone_keeps_the_payment_on_record() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "w", &h.station_addr).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let payment = last_record(&home).await;

    // A courier's own chain already holds position 0.
    let courier = Keypair::generate();
    let author = Address::from_public_key(courier.public_key());
    let carried = |entry: OutboxEntry| {
        let signed = SignedPayload::sign(entry, &courier);
        let bytes = Bundle::new(vec![EntryEnvelope::from_signed(&signed)], now_secs()).encode();
        serde_json::json!({ "bundle_hex": hex(&bytes) })
    };
    let entry = OutboxEntry {
        author,
        position: 0,
        prev_hash: Hash::from_bytes([0u8; 32]),
        ..payment
    };
    let filler = OutboxEntry {
        authored_at: entry.authored_at - 1,
        ..entry.clone()
    };
    socket_call(&h.client(), "bundle_submit", carried(filler)).await;
    let reply = socket_call(&h.client(), "bundle_submit", carried(entry)).await;
    let receipt = home.join("receipt.txt");
    let said = sealed_to(&home, reply["receipt_hex"].as_str().unwrap());
    std::fs::write(&receipt, said).unwrap();
    wjson(
        &home,
        &["receipts", "apply", "--in", receipt.to_str().unwrap()],
    )
    .await;

    assert_eq!(refused_on_record(&home).await, 1);
    h.shutdown().await;
}

/// Whichever copy lands first, the other is refused: they share a number.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paying_again_without_a_certificate_takes_the_refused_number() {
    for old_copy_first in [true, false] {
        let h = Harness::start(false).await;
        let dir = tempfile::tempdir().unwrap();
        // Never paired, so not enrolled, so refused until the operator enrolls.
        let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
        wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
        let old = last_record(&home).await;
        by_paper(&h, &home).await;

        // A second later, so it is not the same bytes as the refused one.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let again = wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
        assert_eq!(again["nonce"], 0, "{again}");
        let new = last_record(&home).await;

        socket_call(
            &h.client(),
            "enroll",
            serde_json::json!({ "address": member }),
        )
        .await;
        let (first, second) = if old_copy_first {
            (&old, &new)
        } else {
            (&new, &old)
        };
        courier_delivers(&h, first).await;
        courier_delivers(&h, second).await;
        assert_eq!(station_ledger(&h).iter().count(), 1, "{old_copy_first}");
        h.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_to_someone_else_is_not_blocked() {
    let r = Refusal::new("86400").await;
    let other = someone_else();
    wjson(&r.home, &["pay", &other, "1.00", "--cert", &r.cert_id]).await;
    wjson(&r.home, &["pay", &other, "1.00"]).await;
    r.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_block_lifts_when_the_station_shows_the_number_used() {
    let r = Refusal::new("86400").await;
    assert_eq!(r.refused_on_record().await, 1);
    // Another payment takes the refused one's number and is admitted.
    let used = wjson(&r.home, &["pay", &someone_else(), "1.00"]).await;
    assert_eq!(used["nonce"], 1, "{used}");
    wjson(&r.home, &["submit"]).await;

    assert_eq!(r.refused_on_record().await, 0);
    let station = &r.h.station_addr;
    wjson(&r.home, &["pay", station, "1.00", "--cert", &r.cert_id]).await;
    r.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_payment_admitted_later_is_reported_and_not_paid_again() {
    let r = Refusal::new("86400").await;
    wjson(&r.home, &["cert", "return", &r.cert_id]).await;
    wjson(&r.home, &["submit"]).await;
    courier_delivers(&r.h, &r.copy).await;
    assert_eq!(station_ledger(&r.h).iter().count(), 1, "the copy landed");

    let home = r.home.clone();
    let (ok, _, stderr) =
        tokio::task::spawn_blocking(move || run_wallet(&home, Some(PASS), &["sync"]))
            .await
            .unwrap();
    assert!(ok, "{stderr}");
    assert!(stderr.contains("after all"), "got: {stderr}");
    assert!(stderr.contains("Do not pay it again"), "got: {stderr}");
    // The row still says refused, so the listing keeps saying it was admitted,
    // and it blocks nothing.
    let listed = wjson(&r.home, &["show"]).await["refused_payments"].clone();
    assert_eq!(listed[0]["admitted"], true, "{listed}");
    let station = &r.h.station_addr;
    wjson(&r.home, &["pay", station, "1.00"]).await;
    r.h.shutdown().await;
}

/// The payment may have been admitted before it expired, so an expiry the
/// wallet sees pass lifts nothing until the station's clock is surely past it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wallets_own_clock_does_not_lift_the_block() {
    let r = Refusal::new("1").await;
    tokio::time::sleep(std::time::Duration::from_millis(2100)).await;
    let before = r.pay_the_same_receiver_by_certificate_fails().await;
    assert!(before.contains("not signed"), "got: {before}");
    wjson(&r.home, &["sync"]).await;
    let after = r.pay_the_same_receiver_by_certificate_fails().await;
    assert!(after.contains("not signed"), "got: {after}");
    r.h.shutdown().await;
}

/// The refusal is stored before the outbox row is acknowledged, so a wallet
/// stopped between the two still has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_is_stored_before_the_receipt_is_acknowledged() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let db = rusqlite::Connection::open(home.join("wallet.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER stop BEFORE UPDATE OF acked_outcome ON outbox_entries \
         BEGIN SELECT RAISE(ABORT, 'stopped'); END;",
    )
    .unwrap();

    let receipt = paper_receipt(&h, &home).await;
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    wfail(&home, Some(PASS), &apply).await;
    assert_eq!(pending_rows(&home, &member), 1, "never acknowledged");
    assert_eq!(refused_on_record(&home).await, 1, "already stored");

    db.execute_batch("DROP TRIGGER stop;").unwrap();
    wjson(&home, &apply).await;
    assert_eq!(pending_rows(&home, &member), 0);
    assert_eq!(refused_on_record(&home).await, 1, "stored once");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backup_carries_the_refused_payment() {
    let r = Refusal::new("86400").await;
    let backup = r.dir.path().join("backup");
    wjson(&r.home, &["backup", backup.to_str().unwrap()]).await;
    restore_home(&backup, &r.home);
    wjson(&r.home, &["sync"]).await;
    assert_eq!(r.refused_on_record().await, 1);
    // A payment that would not carry the refused number is still not signed.
    set_wallet_meta(&r.home, "nonce_cursor", "7");
    let station = &r.h.station_addr;
    let stderr = wfail(&r.home, Some(PASS), &["pay", station, "1.00"]).await;
    assert!(stderr.contains("not signed"), "got: {stderr}");
    r.h.shutdown().await;
}

/// A wallet command expected to succeed; returns what it said on stderr.
async fn wsaid(home: &Path, args: &[&str]) -> String {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (ok, _, stderr) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        run_wallet(&home, Some(PASS), &refs)
    })
    .await
    .unwrap();
    assert!(ok, "{stderr}");
    stderr
}

/// The row is gone by the time the receipt says the station has the payment, and
/// the listing is then all that says it went through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_the_station_holds_stays_listed_after_its_row_is_pruned() {
    let r = Refusal::new("86400").await;
    wjson(&r.home, &["cert", "return", &r.cert_id]).await;
    wjson(&r.home, &["submit"]).await;
    let receipt = r.dir.path().join("scanned-again.txt");
    let said = courier_delivers(&r.h, &r.copy).await;
    std::fs::write(&receipt, sealed_to(&r.home, &said)).unwrap();
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    wjson(&r.home, &apply).await;

    let listed = wjson(&r.home, &["status"]).await["refused_payments"].clone();
    assert_eq!(listed[0]["admitted"], true, "{listed}");
    // Until `sync` settles it, which leaves one still unconfirmed listed.
    wjson(&r.home, &["sync"]).await;
    let listed = wjson(&r.home, &["status"]).await["refused_payments"].clone();
    assert_eq!(listed[0]["admitted"], true, "{listed}");
    r.h.shutdown().await;
}

/// A station whose clock is behind refuses the spend as future-dated, and takes
/// it once the clock is right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_payment_refused_for_now_stays_pending_and_is_not_paid_again() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "10"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    let seller = someone_else();
    wjson(&home, &["pay", &seller, "3.00", "--cert", &cert_id]).await;

    let now = h.station.clock().now();
    h.station.clock().set(now - 1_200);
    let receipt = paper_receipt(&h, &home).await;
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    let said = wsaid(&home, &apply).await;
    assert!(said.contains("do not pay it again"), "got: {said}");
    assert!(!said.contains("abandon"), "got: {said}");
    assert_eq!(pending_rows(&home, &member), 1, "it is carried again");
    assert_eq!(refused_on_record(&home).await, 1);

    let ordinary = ["pay", &seller, "3.00"];
    let certificate = ["pay", &seller, "3.00", "--cert", &cert_id];
    for again in [&ordinary[..], &certificate[..]] {
        let stderr = wfail(&home, Some(PASS), again).await;
        assert!(stderr.contains("not signed"), "got: {stderr}");
        assert!(!stderr.contains("abandon"), "got: {stderr}");
    }
    wjson(&home, &["pay", &someone_else(), "1.00", "--cert", &cert_id]).await;

    h.station.clock().set(now);
    wjson(&home, &["submit"]).await;
    assert_eq!(station_ledger(&h).iter().count(), 2, "one for each bill");
    // Admitted and not confirmed, so it is still named, though it was refused
    // when the wallet last signed.
    let said = wsaid(&home, &ordinary).await;
    assert!(warned_of(&said, "3.00 Commons", &seller), "{said}");
    h.shutdown().await;
}

/// Confirming a payment request pays it, under the requester's number, so
/// nothing else the payer signs excludes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_confirmation_of_a_request_blocks_paying_its_requester() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    wjson(&home, &["pay", &someone_else(), "18.00"]).await;
    wjson(&home, &["submit"]).await;
    let confirm = ["confirm", &request, "--accept-debit"];
    wjson(&home, &confirm).await;

    let said = wsaid(&home, &["submit"]).await;
    assert!(said.contains("do not pay it again"), "got: {said}");
    assert!(!said.contains("abandon"), "got: {said}");
    assert_eq!(refused_on_record(&home).await, 1);
    let stderr = wfail(&home, Some(PASS), &["pay", &seller, "5.00"]).await;
    assert!(stderr.contains("not signed"), "got: {stderr}");

    // Abandoning stops the wallet carrying it, and revokes nothing.
    let rows = wjson(&home, &["show", "--pending"]).await["rows"].clone();
    wjson(
        &home,
        &["abandon", rows[0]["record_hash"].as_str().unwrap()],
    )
    .await;
    let stderr = wfail(&home, Some(PASS), &["pay", &seller, "5.00"]).await;
    assert!(stderr.contains("not signed"), "got: {stderr}");
    // The same request again is the same transaction, so it cannot pay twice.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(&home, &confirm).await;
    h.shutdown().await;
}

/// `tx-closed` does not say the request went unpaid: here an earlier
/// confirmation of it paid.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_confirmation_refused_as_closed_is_not_paid_by_hand() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    let confirm = ["confirm", &request, "--accept-debit"];
    wjson(&home, &confirm).await;
    wjson(&home, &["submit"]).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(&home, &confirm).await;
    wjson(&home, &["submit"]).await;

    let stderr = wfail(&home, Some(PASS), &["pay", &seller, "5.00"]).await;
    assert!(
        stderr.contains("may already have been paid"),
        "got: {stderr}"
    );
    let said = wsaid(&home, &["sync"]).await;
    assert!(said.contains("Do not pay it again"), "got: {said}");
    h.shutdown().await;
}

/// The station goes on answering `not-proposed` for a request it never got,
/// however old.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_can_no_longer_be_confirmed_stops_being_carried() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;

    let kp = member_key(&seller_home);
    let seller_addr: Address = seller.parse().unwrap();
    let now = now_secs();
    let amount = -500;
    let request = TransactionProposal::new(
        seller_addr,
        member.parse().unwrap(),
        amount,
        None,
        0,
        now,
        now + 86_400,
    );
    let tx_id = hex(&request.id.to_bytes());
    let carried = dir.path().join("note.txt");
    write_note(&SignedProposal::sign(request, &kp), &carried);
    let from = carried.to_str().unwrap();
    wjson(
        &home,
        &["confirm", &tx_id, "--from", from, "--accept-debit"],
    )
    .await;
    // The request as the wallet would see it a day and more later.
    let key = format!("request:{tx_id}");
    let facts = wallet_meta(&home, &key).unwrap();
    let aged = facts.replace(&(now + 86_400).to_string(), &(now - 10_000).to_string());
    set_wallet_meta(&home, &key, &aged);
    wjson(&home, &["submit"]).await;
    assert_eq!(refused_on_record(&home).await, 1);

    wjson(&home, &["sync"]).await;
    assert_eq!(refused_on_record(&home).await, 0);
    assert_eq!(pending_rows(&home, &member), 0, "no longer carried");
    wjson(&home, &["pay", &seller, "1.00"]).await;
    h.shutdown().await;
}

/// Exports the pending records, gives them to the station as a courier does,
/// and returns the file holding its receipt.
async fn paper_receipt(h: &Harness, home: &Path) -> PathBuf {
    let out = home.join(format!("paper-{}", now_secs()));
    let (_, delivery) = exported(home, &out).await;
    let reply = courier_submits(h, &delivery).await;
    let receipt = out.join("receipt.txt");
    std::fs::write(&receipt, reply["answers_hex"][0].as_str().unwrap()).unwrap();
    receipt
}

/// Delivers the pending bundle on paper and applies the receipt.
async fn by_paper(h: &Harness, home: &Path) {
    let receipt = paper_receipt(h, home).await;
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    wjson(home, &apply).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bundle_export_matches_ingest() {
    // A `export bundle` file, given to the station, yields the same admitted
    // receipt shape an online submit would.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    // This wallet never pairs, so the operator enrolls it (ADR-0038) before it
    // may spend from zero.
    socket_call(
        &h.client(),
        "enroll",
        serde_json::json!({ "address": member }),
    )
    .await;
    wjson(&home, &["pay", &h.station_addr, "1.50"]).await;
    let (_, delivery) = exported(&home, &home.join("out")).await;

    let res = courier_submits(&h, &delivery).await;
    let receipt_hex = res["receipt_hex"].as_str().unwrap();
    let signed = receipt::decode_signed(&rrn_station::core::unhex(receipt_hex).unwrap()).unwrap();
    assert!(matches!(
        signed.payload().outcomes[0].disposition,
        Disposition::Admitted { .. }
    ));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nonce_refusal_resets_cursor() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;

    // Two offline pays: the first already expired (--expires-in in the past),
    // the second normal — so on submit the first is `expired` and the second
    // `nonce-gap` (its nonce 1 never follows an admitted 0). Cursor is now 2.
    wjson(&home, &["pay", &h.station_addr, "1", "--expires-in=-5"]).await;
    wjson(&home, &["pay", &h.station_addr, "1"]).await;
    assert_eq!(wjson(&home, &["status"]).await["nonce_cursor"], 2);

    // Submit: both refused, nothing admitted.
    wjson(&home, &["submit"]).await;
    assert_eq!(pending_rows(&home, &member), 0, "both acked (refused)");

    // Sync with nothing pending resets the cursor to the station's next (0).
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["nonce_cursor"], 0, "cursor reset after refusals");

    // A third pay at the reset nonce now admits. It goes to someone else: two
    // refused payments to the station hold different numbers, so nothing new to
    // the station can carry both.
    wjson(&home, &["pay", &someone_else(), "1"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transient_refusal_of_a_confirmation_stays_pending_and_retries() {
    // B confirms A's offline payment and submits before A does: the station
    // answers `not-proposed`, a refusal that can change, so B's confirmation
    // stays pending. Once A's proposal lands, B's next submit carries the same
    // entry again and it is admitted (ADR-0020 Clarification).
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    pair_and_confirm(&h, &home_a, &a).await;
    pair_and_confirm(&h, &home_b, &b).await;
    wjson(&home_a, &["sync"]).await;
    wjson(&home_b, &["sync"]).await;

    let paid = wjson(&home_a, &["pay", &b, "1.00"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    // B confirms from A's payment note: the station has not seen it yet.
    let note = note_from(&home_a, &tx_id, &dir.path().join("note.txt")).await;
    wjson(&home_b, &["confirm", &tx_id, "--from", &note, "--unbacked"]).await;

    let first_b = {
        let home_b = home_b.clone();
        tokio::task::spawn_blocking(move || run_wallet(&home_b, Some(PASS), &["submit"]))
            .await
            .unwrap()
    };
    assert!(first_b.0, "submit failed: {}", first_b.2);
    assert!(
        first_b.2.contains("refused for now (not-proposed)"),
        "expected the retry notice, got: {}",
        first_b.2
    );
    assert_eq!(
        pending_rows(&home_b, &b),
        1,
        "the confirmation stays pending"
    );

    let submitted_a = wjson(&home_a, &["submit"]).await;
    assert_eq!(submitted_a["applied"].as_u64().unwrap(), 1);

    let submitted_b = wjson(&home_b, &["submit"]).await;
    assert_eq!(submitted_b["applied"].as_u64().unwrap(), 1);
    assert_eq!(pending_rows(&home_b, &b), 0, "admitted on retry");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_confirmation_of_a_paid_transaction_is_refused_for_good() {
    // B confirms A's payment twice (two different confirmations of one id).
    // The first is admitted; the transaction is then no longer open, so the
    // second is refused `tx-closed` — a final answer the wallet acks at once
    // instead of carrying it forever.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    pair_and_confirm(&h, &home_a, &a).await;
    pair_and_confirm(&h, &home_b, &b).await;
    wjson(&home_a, &["sync"]).await;
    wjson(&home_b, &["sync"]).await;

    let paid = wjson(&home_a, &["pay", &b, "1.00"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    wjson(&home_a, &["submit"]).await;
    wjson(&home_b, &["confirm", &tx_id]).await;
    // A confirmation's bytes carry a seconds timestamp; wait so the second one
    // is a different record.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    wjson(&home_b, &["confirm", &tx_id]).await;
    wjson(&home_b, &["submit"]).await;
    assert_eq!(
        pending_rows(&home_b, &b),
        0,
        "the refusal is final, so acked"
    );
    assert_eq!(wjson(&home_b, &["status"]).await["refused_for_now"], 0);
    let shown = wjson(&home_b, &["show", "--all"]).await;
    let rows = shown["rows"].as_array().unwrap();
    assert_eq!(
        rows.last().unwrap()["disposition"],
        "refused (tx-closed)",
        "got: {shown}"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_whose_payment_never_arrives_can_be_abandoned() {
    // A signs a payment to B offline and never submits it (say A's laptop is
    // lost). B confirms the id; the station has never seen the proposal, so it
    // answers `not-proposed` — transient, because the proposal could still
    // arrive. The wallet keeps it pending, says why, and lets B abandon it.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    pair_and_confirm(&h, &home_a, &a).await;
    pair_and_confirm(&h, &home_b, &b).await;
    wjson(&home_a, &["sync"]).await;
    wjson(&home_b, &["sync"]).await;

    let paid = wjson(&home_a, &["pay", &b, "1.00"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    // B confirms from A's payment note; A never delivers the payment.
    let note = note_from(&home_a, &tx_id, &dir.path().join("note.txt")).await;
    wjson(&home_b, &["confirm", &tx_id, "--from", &note, "--unbacked"]).await;
    wjson(&home_b, &["submit"]).await;
    assert_eq!(
        pending_rows(&home_b, &b),
        1,
        "the confirmation stays pending"
    );
    assert_eq!(wjson(&home_b, &["status"]).await["refused_for_now"], 1);

    // `show` says why, and gives the hash to abandon.
    let shown = wjson(&home_b, &["show", "--pending"]).await;
    let row = &shown["rows"][0];
    assert_eq!(row["last_refusal_reason"], "not-proposed");
    assert!(row["last_refused_at"].as_i64().is_some());
    let record_hash = row["record_hash"].as_str().unwrap().to_string();

    // A re-submit carries it again and it is refused again; still pending.
    wjson(&home_b, &["submit"]).await;
    assert_eq!(pending_rows(&home_b, &b), 1);

    // A prefix in any case resolves to the row.
    let prefix = record_hash[..12].to_ascii_uppercase();
    let abandoned = wjson(&home_b, &["abandon", &prefix]).await;
    assert_eq!(abandoned["abandoned"], record_hash.as_str());
    assert_eq!(abandoned["last_refusal"], "not-proposed");
    assert_eq!(pending_rows(&home_b, &b), 0, "no longer carried");
    assert_eq!(wjson(&home_b, &["status"]).await["refused_for_now"], 0);
    let stderr = wfail(&home_b, Some(PASS), &["submit"]).await;
    assert!(stderr.contains("nothing pending"), "got: {stderr}");
    h.shutdown().await;
}

// --- confirm signs only a verified, displayed proposal ---------------------

/// Submits a proposal hand-signed by the member whose wallet lives in `home`
/// over the sealed channel — as a hostile or buggy client could — and returns
/// its transaction id.
async fn submit_hand_signed(h: &Harness, home: &Path, receiver: &str, amount_centi: i64) -> String {
    let kp = member_key(home);
    let now = now_secs();
    let p = TransactionProposal::new(
        Address::from_public_key(kp.public_key()),
        receiver.parse().unwrap(),
        amount_centi,
        None,
        0,
        now,
        now + 86_400,
    );
    submit_signed_as(h, &kp, p).await
}

fn member_key(home: &Path) -> Keypair {
    let contents = WalletContents::load_from_file(&home.join("member.rrnwallet"), PASS).unwrap();
    Keypair::from_secret(contents.secret_key.clone())
}

/// Signs `p` with `kp` and submits it over the sealed channel; returns its
/// transaction id.
async fn submit_signed_as(h: &Harness, kp: &Keypair, p: TransactionProposal) -> String {
    let now = now_secs();
    let tx_id = hex(&p.id.to_bytes());
    let signed = SignedProposal::sign(p, kp);
    let frame = rrn_station::rpc_envelope::frame_signed_record(
        &rrn_crypto::serialize::to_canonical_bytes(signed.payload.clone()),
        &signed.signer,
        &signed.signature,
    );
    let client = rrn_station::channel_client::ChannelClient::new(
        h.url.clone(),
        *h.station_addr.parse::<Address>().unwrap().public_key(),
    );
    let nonce = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64)
        + 1_000;
    client
        .call(
            kp,
            "submit_proposal",
            &serde_json::json!({ "signed_proposal": hex(&frame) }),
            nonce,
            now,
        )
        .await
        .expect("the station admits the hand-signed proposal");
    tx_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_shows_payment_request_and_requires_accept_debit() {
    // B sends A a −5.00 proposal: a payment *request*, which debits whoever
    // confirms it (ADR-0018). "Confirm this id, I paid you" must not get A to
    // sign a debit unseen.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    pair_and_confirm(&h, &home_a, &a).await;
    pair_and_confirm(&h, &home_b, &b).await;
    wjson(&home_a, &["sync"]).await;
    let tx_id = submit_hand_signed(&h, &home_b, &a, -500).await;

    let stderr = wfail(&home_a, Some(PASS), &["confirm", &tx_id]).await;
    assert!(stderr.contains("you would PAY 5.00"), "got: {stderr}");
    assert!(stderr.contains("--accept-debit"), "got: {stderr}");
    assert_eq!(pending_rows(&home_a, &a), 0, "nothing was signed");

    let confirmed = wjson(&home_a, &["confirm", &tx_id, "--accept-debit"]).await;
    assert_eq!(confirmed["direction"], "you-pay");
    assert_eq!(confirmed["proposal_amount_centi"], -500);
    assert_eq!(confirmed["counterparty"], b.as_str());
    assert_eq!(pending_rows(&home_a, &a), 1);
    h.shutdown().await;
}

/// The station admits a confirmation of a cert-backed spend until the
/// certificate's admissibility boundary, not the proposal's own expiry
/// (ADR-0040 §6), so the receiver's wallet signs one past that expiry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_signs_a_cert_backed_spend_past_its_own_expiry() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let (home_c, c) = init_wallet(dir.path(), "c", &h.station_addr).await;
    pair_and_confirm(&h, &home_b, &b).await;
    pair_and_confirm(&h, &home_c, &c).await;
    wjson(&home_b, &["sync"]).await;
    wjson(&home_c, &["sync"]).await;
    let issued = wjson(&home_b, &["cert", "request", "5"]).await;
    let cert = rrn_ledger::escrow::CertId(Hash::from_bytes(
        rrn_station::core::unhex(issued["cert_id"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
    ));
    let now = now_secs();
    let spend = TransactionProposal::new(
        b.parse().unwrap(),
        c.parse().unwrap(),
        200,
        None,
        1,
        now - 1_000,
        now - 900,
    )
    .with_certificate(cert);
    let tx_id = submit_signed_as(&h, &member_key(&home_b), spend).await;

    let confirmed = wjson(&home_c, &["confirm", &tx_id]).await;
    assert_eq!(confirmed["direction"], "you-receive", "{confirmed}");
    let submitted = wjson(&home_c, &["submit"]).await;
    assert_eq!(
        submitted["applied"].as_u64().unwrap(),
        1,
        "admitted past expires_at plus skew: {submitted}"
    );
    h.shutdown().await;
}

/// An ordinary proposal past its own expiry is refused before the receiver
/// signs: the station would refuse the confirmation anyway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_refuses_an_ordinary_proposal_past_its_expiry() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, _b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let paid = wjson(&home_b, &["pay", &a, "1.00", "--expires-in=-301"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    let note = note_from(&home_b, &tx_id, &dir.path().join("note.txt")).await;

    let stderr = wfail(
        &home_a,
        Some(PASS),
        &["confirm", &tx_id, "--from", &note, "--unbacked"],
    )
    .await;
    assert!(
        stderr.contains("this proposal has expired"),
        "got: {stderr}"
    );
    assert_eq!(pending_rows(&home_a, &a), 0, "nothing was signed");
    h.shutdown().await;
}

/// The station confirms up to five minutes past the expiry by its clock, so the
/// wallet does not call one expired sooner by its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_allows_the_clock_difference_the_station_allows() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, _b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let paid = wjson(&home_b, &["pay", &a, "1.00", "--expires-in=-200"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    let note = note_from(&home_b, &tx_id, &dir.path().join("note.txt")).await;

    wjson(&home_a, &["confirm", &tx_id, "--from", &note, "--unbacked"]).await;
    h.shutdown().await;
}

/// Only a positive amount naming a certificate is judged by the certificate's
/// window (`LedgerSnapshot::confirmable_until`); an expired payment request
/// naming one is refused locally like any other proposal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_refuses_an_expired_payment_request_naming_a_certificate() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let kp = member_key(&home_b);
    let b_addr: Address = b.parse().unwrap();
    let now = now_secs();
    let request = TransactionProposal::new(
        b_addr,
        a.parse().unwrap(),
        -200,
        None,
        0,
        now - 1_000,
        now - 900,
    )
    .with_certificate(rrn_ledger::escrow::CertId(Hash::of(b"cert")));
    let tx_id = hex(&request.id.to_bytes());
    let carried = dir.path().join("note.txt");
    write_note(&SignedProposal::sign(request, &kp), &carried);

    let stderr = wfail(
        &home_a,
        Some(PASS),
        &[
            "confirm",
            &tx_id,
            "--from",
            carried.to_str().unwrap(),
            "--accept-debit",
        ],
    )
    .await;
    assert!(
        stderr.contains("this proposal has expired"),
        "got: {stderr}"
    );
    assert_eq!(pending_rows(&home_a, &a), 0, "nothing was signed");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_refuses_a_proposal_not_addressed_to_you() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_c, c) = init_wallet(dir.path(), "c", &h.station_addr).await;
    pair_and_confirm(&h, &home_a, &a).await;
    pair_and_confirm(&h, &home_c, &c).await;
    wjson(&home_a, &["sync"]).await;
    wjson(&home_c, &["sync"]).await;
    // A pays the station; C is shown the id and told to confirm it.
    let paid = wjson(&home_a, &["pay", &h.station_addr, "1.00"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    wjson(&home_a, &["submit"]).await;

    let stderr = wfail(&home_c, Some(PASS), &["confirm", &tx_id]).await;
    assert!(stderr.contains("no servable record"), "got: {stderr}");
    assert_eq!(pending_rows(&home_c, &c), 0);
    let stderr = wfail(&home_a, Some(PASS), &["confirm", &tx_id]).await;
    assert!(stderr.contains("not addressed to you"), "got: {stderr}");

    // An id the station does not serve is refused, not signed blind.
    let stderr = wfail(&home_c, Some(PASS), &["confirm", &"ab".repeat(32)]).await;
    assert!(stderr.contains("no servable record"), "got: {stderr}");
    assert_eq!(pending_rows(&home_c, &c), 0);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_from_a_payment_note_offline() {
    // B pays A offline with a memo too long for one code; A — never paired —
    // confirms straight from the note's sheets.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let memo = "eggs ".repeat(200);
    let paid = wjson(&home_b, &["pay", &a, "2.50", "--memo", &memo]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    let note = note_from(&home_b, &tx_id, &dir.path().join("note.txt")).await;
    assert!(std::fs::read_to_string(&note)
        .unwrap()
        .starts_with("rrnp:n/"));

    let stderr = wfail(
        &home_a,
        Some(PASS),
        &["confirm", &"cd".repeat(32), "--from", &note, "--unbacked"],
    )
    .await;
    assert!(stderr.contains("carries no payment"), "got: {stderr}");

    let said = wsaid(&home_a, &["confirm", "--from", &note, "--unbacked"]).await;
    assert!(said.contains("No certificate."), "got: {said}");
    assert!(said.contains(&format!("{b} pays you 2.50")), "got: {said}");
    assert_eq!(pending_rows(&home_a, &a), 1);
    h.shutdown().await;
}

/// An ordinary payment is handed over as a payment note: the receiver reads
/// that payment and no other, and signs it only after being told it is unbacked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_payment_is_confirmed_from_its_payment_note() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let (receiver, receiver_addr) = init_wallet(dir.path(), "c", &h.station_addr).await;
    pair_and_confirm(&h, &payer, &payer_addr).await;
    pair_and_confirm(&h, &receiver, &receiver_addr).await;
    wjson(&payer, &["sync"]).await;
    wjson(&receiver, &["sync"]).await;
    wjson(
        &payer,
        &["pay", &someone_else(), "0.50", "--memo", "clinic visit"],
    )
    .await;
    let paid = wjson(&payer, &["pay", &receiver_addr, "2.00", "--memo", "eggs"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap();
    let note = dir.path().join("note.txt");
    let note = note.to_str().unwrap();

    let written = wsaid(&payer, &["note", tx_id, "--out", note]).await;

    for never in ["voucher", "is paying"] {
        assert!(!written.contains(never), "{never:?} in: {written}");
    }
    let line = std::fs::read_to_string(note).unwrap();
    let envelope = paper::decode_payment_note(line.trim()).unwrap();
    let leaked = envelope.windows(12).any(|w| w == b"clinic visit");
    assert!(!leaked, "the note carries another payment");
    let refused = wfail(&receiver, Some(PASS), &["confirm", "--from", note]).await;
    assert!(
        refused.contains("You are paid only if the payer delivers this and has the credit"),
        "got: {refused}"
    );
    assert!(refused.contains("--unbacked"), "got: {refused}");
    assert_eq!(pending_rows(&receiver, &receiver_addr), 0, "nothing signed");

    let confirmed = wjson(&receiver, &["confirm", "--from", note, "--unbacked"]).await;
    assert_eq!(confirmed["tx_id"], tx_id);
    assert_eq!(confirmed["direction"], "you-receive");
    assert_eq!(confirmed["carried_proposal"], false);
    assert_eq!(pending_rows(&receiver, &receiver_addr), 1);

    wjson(&payer, &["submit"]).await;
    let submitted = wjson(&receiver, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    h.shutdown().await;
}

/// `paper show` checks a note's signature and never calls it good to accept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paper_show_never_passes_a_payment_note() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let (_, receiver_addr) = init_wallet(dir.path(), "c", &h.station_addr).await;
    let paid = wjson(&payer, &["pay", &receiver_addr, "1.00"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap();
    let note = note_from(&payer, tx_id, &dir.path().join("note.txt")).await;

    for (receiver, verdict) in [
        (&receiver_addr, "no-certificate"),
        (&payer_addr, "wrong-receiver"),
    ] {
        let shown = run_paper(
            "unused",
            &[
                "show",
                "--in",
                &note,
                "--station",
                &h.station_addr,
                "--receiver",
                receiver,
            ],
        );
        let payload = &shown["payloads"][0];
        assert_eq!(payload["kind"], "payment-note", "{shown}");
        assert_eq!(payload["proposal_verified"], true, "{shown}");
        assert_eq!(payload["verdict"], verdict, "{shown}");
        assert_eq!(payload["verified"], false, "{shown}");
    }
    h.shutdown().await;
}

/// A note that would make its reader pay, or that spends a certificate, is not
/// reported as one that pays them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paper_show_says_when_a_note_does_not_pay_its_reader() {
    let dir = tempfile::tempdir().unwrap();
    let (other, other_addr) = init_wallet(dir.path(), "b", &someone_else()).await;
    let reader = someone_else();
    let now = now_secs();
    let request = TransactionProposal::new(
        other_addr.parse().unwrap(),
        reader.parse().unwrap(),
        -500,
        None,
        0,
        now,
        now + 86_400,
    );
    let certified = TransactionProposal::new(
        other_addr.parse().unwrap(),
        reader.parse().unwrap(),
        500,
        None,
        0,
        now,
        now + 86_400,
    )
    .with_certificate(CertId(Hash::of(b"cert")));

    for (proposal, amount, verdict) in [
        (request, -500, "payment-request"),
        (certified, 500, "needs-voucher"),
    ] {
        let note = dir.path().join("note.txt");
        write_note(&SignedProposal::sign(proposal, &member_key(&other)), &note);
        let note = note.to_str().unwrap();
        let shown = run_paper("unused", &["show", "--in", note, "--receiver", &reader]);
        let payload = &shown["payloads"][0];
        assert_eq!(payload["verdict"], verdict, "{shown}");
        assert_eq!(payload["amount_centi"], amount, "{shown}");
        assert_eq!(payload["receiver_checked"], true, "{shown}");
        let unpinned = run_paper("unused", &["show", "--in", note]);
        assert_eq!(unpinned["payloads"][0]["receiver_checked"], false);
    }
}

/// Each kind of payment has its own paper, written only while it is pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_note_and_a_voucher_are_written_only_for_their_own_kind() {
    let o = Offline::new().await;
    let ordinary = wjson(&o.payer, &["pay", &o.receiver_addr, "1.00"]).await;
    let ordinary = ordinary["tx_id"].as_str().unwrap();
    let certified = wjson(
        &o.payer,
        &["pay", &o.receiver_addr, "2.00", "--cert", &o.cert_id],
    )
    .await;
    let certified = certified["tx_id"].as_str().unwrap();
    let file = o.dir.path().join("paper.txt");
    let file = file.to_str().unwrap();

    let refused = wfail(&o.payer, Some(PASS), &["note", certified, "--out", file]).await;
    assert!(refused.contains("rrn wallet voucher"), "got: {refused}");
    let refused = wfail(&o.payer, Some(PASS), &["voucher", ordinary, "--out", file]).await;
    assert!(refused.contains("rrn wallet note"), "got: {refused}");

    // The voucher of a payment signed without `--voucher-out`.
    wjson(&o.payer, &["voucher", certified, "--out", file]).await;
    assert_eq!(o.confirm(file).await["carried_proposal"], true);

    wjson(&o.payer, &["submit"]).await;
    let refused = wfail(&o.payer, Some(PASS), &["note", ordinary, "--out", file]).await;
    assert!(refused.contains("no pending payment"), "got: {refused}");
    o.h.shutdown().await;
}

/// A file may hold both a voucher and a note of one payment. The voucher is what
/// backs it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_voucher_wins_over_a_note_of_the_same_payment() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    let mut both = std::fs::read_to_string(&voucher).unwrap();
    let body = SpendVoucher::decode(&voucher_bytes(&voucher)).unwrap();
    for line in paper::encode_payment_note(&body.proposal).unwrap() {
        both.push_str(&line);
        both.push('\n');
    }
    let file = o.dir.path().join("both.txt");
    std::fs::write(&file, both).unwrap();
    let file = file.to_str().unwrap();

    let confirmed = wjson(&o.receiver, &["confirm", &tx_id, "--from", file]).await;

    assert_eq!(confirmed["carried_proposal"], true, "{confirmed}");
    o.h.shutdown().await;
}

/// A note carries no certificate, so a certificate payment is not taken from one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_payment_is_not_confirmed_from_a_note() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (receiver, receiver_addr) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (payer, payer_addr) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let now = now_secs();
    let spend = TransactionProposal::new(
        payer_addr.parse().unwrap(),
        receiver_addr.parse().unwrap(),
        200,
        None,
        0,
        now,
        now + 86_400,
    )
    .with_certificate(CertId(Hash::of(b"cert")));
    let note = dir.path().join("note.txt");
    write_note(&SignedProposal::sign(spend, &member_key(&payer)), &note);

    let args = ["confirm", "--from", note.to_str().unwrap(), "--unbacked"];
    let refused = wfail(&receiver, Some(PASS), &args).await;

    assert!(refused.contains("voucher"), "got: {refused}");
    assert_eq!(pending_rows(&receiver, &receiver_addr), 0, "nothing signed");
    h.shutdown().await;
}

/// A file under the size cap can still hold very many codes, which are read
/// without comparing each with every other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_reads_a_file_of_very_many_codes_quickly() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "a", &someone_else()).await;
    let file = dir.path().join("many.txt");
    let lines: Vec<String> = (0..200_000u32)
        .map(|i| paper::encode_payment_note(&i.to_be_bytes()).unwrap()[0].clone())
        .collect();
    std::fs::write(&file, lines.join("\n")).unwrap();

    let started = std::time::Instant::now();
    let args = ["confirm", "--from", file.to_str().unwrap()];
    let refused = wfail(&home, Some(PASS), &args).await;

    assert!(refused.contains("undecodable"), "got: {refused}");
    assert!(started.elapsed().as_secs() < 30, "{:?}", started.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_refuses_an_oversized_file() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "a", &someone_else()).await;
    let file = dir.path().join("huge.txt");
    std::fs::write(&file, vec![b'a'; MAX_DELIVERY_BYTES + 1]).unwrap();

    let args = ["confirm", "--from", file.to_str().unwrap()];
    let refused = wfail(&home, Some(PASS), &args).await;

    assert!(refused.contains("too large"), "got: {refused}");
}

/// What `rrn wallet export` leaves in a folder names neither the payee nor the
/// note, and its files carry the sheet's id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_export_shows_no_payee_and_no_note() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let payee = Keypair::generate().public_key();
    let payee_addr = Address::from_public_key(payee).to_string();
    let memo = "eggs for the neighbour";
    wjson(&home, &["pay", &payee_addr, "2.50", "--memo", memo]).await;

    let out = dir.path().join("out");
    let out_str = out.to_str().unwrap();
    wjson(&home, &["export", "qr", "--out", out_str]).await;
    wjson(&home, &["export", "bundle", "--out", out_str]).await;

    let mut sheets = Vec::new();
    for entry in std::fs::read_dir(&out).unwrap() {
        let path = entry.unwrap().path();
        let raw = std::fs::read(&path).unwrap();
        let mut carried = vec![raw.clone()];
        let mut pages = PaperReassembler::new();
        for line in String::from_utf8_lossy(&raw).lines() {
            if !line.starts_with("rrnp:") {
                continue;
            }
            if let Ok(Some((_, bytes))) = pages.accept(line.trim()) {
                let name = path.file_name().unwrap().to_str().unwrap();
                sheets.push((name.to_string(), paper::payload_id8(&bytes)));
                carried.push(bytes.to_vec());
            }
        }
        for bytes in carried {
            let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
            assert!(!has(memo.as_bytes()), "{path:?} shows the note");
            assert!(!has(&payee.to_bytes()), "{path:?} shows the payee");
            assert!(!has(payee_addr.as_bytes()), "{path:?} shows the payee");
        }
    }
    assert_eq!(sheets.len(), 1, "one sheet of codes");
    for (name, id) in sheets {
        assert!(name.contains(&id), "{name} does not name sheet {id}");
    }
    h.shutdown().await;
}

/// `export --to` seals to the reader it names, and says that nobody else can
/// open what it wrote.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn export_to_another_address_says_who_alone_can_open_it() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "a", &h.station_addr).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let other = some_address();
    let out = dir.path().join("out");
    let out = out.to_str().unwrap();

    let said = wsaid(&home, &["export", "bundle", "--out", out, "--to", &other]).await;
    for needed in [other.as_str(), "nobody can open it"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    let (_, delivery) = exported(&home, &dir.path().join("pinned")).await;
    assert_eq!(opened(&h, &delivery).entries.len(), 1);
    h.shutdown().await;
}

/// A whole bundle holds every pending payment of its author, so a receiver is
/// not handed one to confirm from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_refuses_a_whole_bundle() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (receiver, receiver_addr) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (payer, _) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let paid = wjson(&payer, &["pay", &receiver_addr, "2.50"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap();
    let out = dir.path().join("out");
    let out_str = out.to_str().unwrap();
    let sheets = wjson(&payer, &["export", "qr", "--out", out_str]).await;
    let file = wjson(&payer, &["export", "bundle", "--out", out_str]).await;

    for written in [sheets, file] {
        let file = PathBuf::from(written["path"].as_str().unwrap());
        let args = ["confirm", tx_id, "--from", file.to_str().unwrap()];
        let refused = wfail(&receiver, Some(PASS), &args).await;
        assert!(refused.contains("payment note"), "got: {refused}");
    }
    assert_eq!(pending_rows(&receiver, &receiver_addr), 0);
    h.shutdown().await;
}

/// A proposal as the `{signer, sig, body}` envelope a voucher or note carries.
fn proposal_envelope(signed: &SignedProposal) -> Vec<u8> {
    let mut envelope = dcbor::Map::new();
    envelope.insert("signer", CBOR::to_byte_string(signed.signer.to_bytes()));
    envelope.insert("sig", CBOR::to_byte_string(signed.signature.to_bytes()));
    envelope.insert(
        "body",
        CBOR::to_byte_string(to_canonical_bytes(signed.payload.clone())),
    );
    CBOR::from(envelope).to_cbor_data()
}

/// Writes `signed` to `path` as its payer's payment note.
fn write_note(signed: &SignedProposal, path: &Path) {
    let lines = paper::encode_payment_note(&proposal_envelope(signed)).unwrap();
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
}

/// The payer writes the payment note of `tx_id` to `file`; returns its path.
async fn note_from(payer: &Path, tx_id: &str, file: &Path) -> String {
    let file = file.to_str().unwrap().to_string();
    wjson(payer, &["note", tx_id, "--out", &file]).await;
    file
}

fn voucher_bytes(path: &str) -> Vec<u8> {
    let mut reassembler = paper::PaperReassembler::new();
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .find_map(|line| reassembler.accept(line).unwrap())
        .unwrap()
        .1
}

/// A voucher is handed to one seller, so it carries that seller's payment and
/// nothing the payer paid anyone else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_voucher_carries_only_its_own_payment() {
    let o = Offline::new().await;
    let earlier = o.dir.path().join("earlier.txt");
    wjson(
        &o.payer,
        &[
            "pay",
            &o.h.station_addr,
            "1.50",
            "--memo",
            "clinic visit",
            "--cert",
            &o.cert_id,
            "--voucher-out",
            earlier.to_str().unwrap(),
        ],
    )
    .await;
    let (tx_id, voucher, _) = o.pay("2.00").await;

    let bytes = voucher_bytes(&voucher);
    let leaked = bytes.windows(12).any(|w| w == b"clinic visit");
    assert!(!leaked, "the voucher carries an earlier payment's note");

    // Confirm from the same payment in the version 1 form, which held the
    // earlier one beside it.
    let current = SpendVoucher::decode(&bytes).unwrap();
    let other = SpendVoucher::decode(&voucher_bytes(earlier.to_str().unwrap())).unwrap();
    let mut v1 = dcbor::Map::new();
    v1.insert("v", 1u64);
    v1.insert("proposal", CBOR::to_byte_string(current.proposal));
    v1.insert("cert", CBOR::to_byte_string(current.cert));
    v1.insert("history", vec![CBOR::to_byte_string(other.proposal)]);
    let lines =
        paper::encode_chunks(PaperKind::SpendVoucher, &CBOR::from(v1).to_cbor_data()).unwrap();
    std::fs::write(&voucher, lines.join("\n")).unwrap();

    let said = wsaid(&o.receiver, &["confirm", "--from", &voucher]).await;
    for needed in [
        "limit is 5.00",
        "may have spent from it already",
        "no more than 5.00",
        "is recorded",
        "past the 15th",
        "nothing is recorded",
    ] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    for absent in ["remain", "clinic visit", "1.50"] {
        assert!(!said.contains(absent), "{absent:?} in: {said}");
    }
    wjson(&o.receiver, &["submit"]).await;
    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_from_voucher_runs_the_receiver_ritual() {
    // B holds a certificate and pays C offline with a voucher. A, handed the
    // voucher, is refused by the receiver's check; C confirms from it.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let (home_c, c) = init_wallet(dir.path(), "c", &h.station_addr).await;
    pair_and_confirm(&h, &home_b, &b).await;
    wjson(&home_b, &["sync"]).await;
    let issued = wjson(&home_b, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    let voucher = dir.path().join("voucher.txt");
    let paid = wjson(
        &home_b,
        &[
            "pay",
            &c,
            "2.00",
            "--cert",
            &cert_id,
            "--voucher-out",
            voucher.to_str().unwrap(),
        ],
    )
    .await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    let voucher = voucher.to_str().unwrap();

    let stderr = wfail(&home_a, Some(PASS), &["confirm", "--from", voucher]).await;
    assert!(stderr.contains("wrong-receiver"), "got: {stderr}");
    assert_eq!(pending_rows(&home_a, &a), 0);

    let confirmed = wjson(&home_c, &["confirm", "--from", voucher]).await;
    assert_eq!(confirmed["tx_id"], tx_id.as_str());
    assert_eq!(confirmed["direction"], "you-receive");
    assert_eq!(pending_rows(&home_c, &c), 2);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandon_refuses_a_proposal() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1"]).await;
    let shown = wjson(&home, &["show", "--pending"]).await;
    let record_hash = shown["rows"][0]["record_hash"]
        .as_str()
        .unwrap()
        .to_string();

    let stderr = wfail(&home, Some(PASS), &["abandon", &record_hash]).await;
    assert!(
        stderr.contains("a proposal cannot be abandoned"),
        "got: {stderr}"
    );
    let stderr = wfail(&home, Some(PASS), &["abandon", &record_hash[..6]]).await;
    assert!(stderr.contains("at least 8 hex"), "got: {stderr}");
    let stderr = wfail(&home, Some(PASS), &["abandon", "0123456789abcdef"]).await;
    assert!(stderr.contains("no outbox record matches"), "got: {stderr}");
    assert_eq!(
        pending_rows(&home, &member),
        1,
        "the proposal is still pending"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_into_gap_still_admits_and_warns() {
    // The station has seen an entry ahead of a gap (position 3, 0..2 absent). A
    // wallet restored onto that key re-anchors at the highest seen, warns about
    // the hole, resumes at position 4, and its next record still admits.
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();

    // A known member key, written into a backup wallet file we can restore.
    let m = Keypair::generate();
    let m_addr = Address::from_public_key(m.public_key());
    let mut metadata = BTreeMap::new();
    metadata.insert("role".to_string(), "member".to_string());
    metadata.insert("schema".to_string(), "1".to_string());
    let contents = WalletContents {
        secret_key: m.secret_key().clone(),
        address: m_addr,
        created_at: now_secs(),
        metadata,
    };
    let backup = dir.path().join("backup.rrnwallet");
    contents.save_to_file(&backup, PASS).unwrap();

    // Seed the station with the member's entry at position 3 (a gap below it).
    let now = now_secs();
    let prop = SignedProposal::sign(
        TransactionProposal::new(
            m_addr,
            h.station_addr.parse().unwrap(),
            100,
            None,
            0,
            now,
            now + 100_000,
        ),
        &m,
    );
    let entry = OutboxEntry::wrapping(m_addr, 3, Hash::from_bytes([9u8; 32]), &prop, now);
    let signed_entry = SignedPayload::sign(entry, &m);
    let bundle = Bundle::new(vec![EntryEnvelope::from_signed(&signed_entry)], now).encode();
    socket_call(
        &h.client(),
        "bundle_submit",
        serde_json::json!({ "bundle_hex": hex(&bundle) }),
    )
    .await;

    // Restore onto that key and sync: re-anchors at the highest seen (3), warns.
    let home = dir.path().join("w");
    wjson(
        &home,
        &[
            "init",
            "--station",
            &h.station_addr,
            "--restore",
            backup.to_str().unwrap(),
        ],
    )
    .await;
    pair_and_confirm(&h, &home, &m_addr.to_string()).await;
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored");
    assert!(
        synced["hole"].is_object(),
        "a hole below the head is reported"
    );

    // A pay resumes at position 4 and admits.
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paper_module_stays_keyless() {
    // The paper courier tools hold no key and open no database: the source must
    // not import the wallet module or rrn-storage. This pins the ADR-0028
    // one-directional contract cheaply.
    let src = include_str!("../../src/paper.rs");
    assert!(
        !src.contains("use crate::wallet"),
        "paper.rs must not import the wallet module"
    );
    assert!(
        !src.contains("rrn_storage"),
        "paper.rs must not use rrn-storage"
    );
}

// --- recovery ceremony ------------------------------------------------------

/// Drives `rrn wallet recover` end to end: spawns the process, captures the
/// `rrnrecover-req:` request line it prints (on stderr), asks `responder` for the
/// holder response lines to feed, writes them on stdin, and returns
/// `(success, stdout, stderr)`. `responder` runs on the parsed request so the
/// simulated holders seal to the process's own ephemeral key.
fn run_recover(
    home: &Path,
    pass: &str,
    station: &str,
    address: &str,
    force: bool,
    responder: impl FnOnce(&RecoveryRequest) -> Vec<String>,
) -> (bool, String, String) {
    use std::io::{BufRead, BufReader, Write};

    let mut args = vec![
        "--format",
        "json",
        "wallet",
        "--home",
        home.to_str().unwrap(),
        "recover",
        "--station",
        station,
        "--address",
        address,
    ];
    if force {
        args.push("--force");
    }
    let mut child = Command::new(RRN)
        .args(&args)
        .env("RRN_WALLET_PASSPHRASE", pass)
        .env(GUARD_DIR_ENV, guard_dir(home))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rrn wallet recover");

    // Drain stdout on its own thread so the child never blocks writing the QR.
    let mut stdout = child.stdout.take().unwrap();
    let stdout_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        std::io::Read::read_to_string(&mut stdout, &mut buf).ok();
        buf
    });

    // Drain stderr fully on its own thread (so the child never blocks writing
    // guidance), forwarding the first `rrnrecover-req:` line back over a channel.
    let stderr = child.stderr.take().unwrap();
    let (req_tx, req_rx) = std::sync::mpsc::channel::<String>();
    let stderr_thread = std::thread::spawn(move || {
        let mut buf = String::new();
        let mut sent = false;
        for line in BufReader::new(stderr).lines() {
            let line = line.unwrap_or_default();
            if !sent {
                if let Some(idx) = line.find(rrn_station::recovery::REQUEST_QR_PREFIX) {
                    req_tx.send(line[idx..].to_string()).ok();
                    sent = true;
                }
            }
            buf.push_str(&line);
            buf.push('\n');
        }
        buf
    });

    // Wait for the request line (or the channel to close if the process bailed
    // before printing one), then feed the holder responses on stdin.
    let mut stdin = child.stdin.take().unwrap();
    if let Ok(req_line) = req_rx.recv() {
        let bytes = rrn_station::recovery::decode_request_line(&req_line).unwrap();
        let request = RecoveryRequest::from_bytes(&bytes).unwrap();
        for resp in responder(&request) {
            writeln!(stdin, "{resp}").unwrap();
        }
        writeln!(stdin).unwrap(); // blank line ends input
        stdin.flush().ok();
    }
    drop(stdin); // EOF, in case the process never asked for input

    let status = child.wait().expect("wait recover");
    let stderr_buf = stderr_thread.join().unwrap();
    let stdout = stdout_thread.join().unwrap();
    (status.success(), stdout, stderr_buf)
}

/// The last JSON object printed on stdout (the emitted result), if any.
fn last_json_line(stdout: &str) -> Option<serde_json::Value> {
    stdout
        .lines()
        .rev()
        .find_map(|l| serde_json::from_str::<serde_json::Value>(l.trim()).ok())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_recover_from_circle() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();

    // The lost identity, split 2-of-3 across three holders (driven through
    // rrn-identity directly — the CLI wallet has no circle command).
    let lost = WalletContents::create_new();
    let lost_kp = Keypair::from_secret(lost.secret_key.clone());
    let lost_addr = lost.address.to_string();

    // Seed the station with one entry for this key (position 0) so a post-recovery
    // sync finds a record to re-anchor onto — the no-self-fork rule keeps a
    // never-seen key `unknown` forever (proven separately), which is not what we
    // are testing here.
    let now = now_secs();
    let prop = SignedProposal::sign(
        TransactionProposal::new(
            lost.address,
            h.station_addr.parse().unwrap(),
            100,
            None,
            0,
            now,
            now + 100_000,
        ),
        &lost_kp,
    );
    let entry = OutboxEntry::wrapping(lost.address, 0, Hash::from_bytes([1u8; 32]), &prop, now);
    let signed_entry = SignedPayload::sign(entry, &lost_kp);
    let bundle = Bundle::new(vec![EntryEnvelope::from_signed(&signed_entry)], now).encode();
    socket_call(
        &h.client(),
        "bundle_submit",
        serde_json::json!({ "bundle_hex": hex(&bundle) }),
    )
    .await;

    let holders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let holder_pubs: Vec<_> = holders.iter().map(|k| k.public_key()).collect();
    // An earlier split of the same key, whose piece one holder still has.
    let old_package = RecoveryPackage::create(&lost, &holder_pubs, 2).unwrap();
    let old_payload = old_package.shard_payload(1).unwrap();
    let package = RecoveryPackage::create(&lost, &holder_pubs, 2).unwrap();
    let payloads: Vec<Vec<u8>> = (0..3).map(|i| package.shard_payload(i).unwrap()).collect();

    // The responder seals to the process's own ephemeral request.
    let holders_for = holders;
    let payloads_for = payloads.clone();
    let home = dir.path().join("recovered");
    let station = h.station_addr.clone();
    let lost_for = lost_addr.clone();
    let (ok, stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_recover(&home, PASS, &station, &lost_for, false, |req| {
            [
                (&old_payload, 1usize),
                (&payloads_for[0], 0),
                (&payloads_for[2], 2),
            ]
            .iter()
            .map(|&(payload, i)| {
                let resp =
                    ceremony::build_response(payload, holders_for[i].secret_key(), req).unwrap();
                rrn_station::recovery::encode_response(&resp)
            })
            .collect()
        })
    })
    .await
    .unwrap();

    assert!(ok, "recover failed: {stderr}");
    assert!(stderr.contains("Response 1 was not used"), "got: {stderr}");
    let result = last_json_line(&stdout).expect("recover emits a JSON result");
    assert_eq!(result["address"].as_str().unwrap(), lost_addr);
    assert_eq!(result["chain_state"], "unknown");

    // The home now holds the recovered identity, reported as restored/unanchored.
    let home = dir.path().join("recovered");
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["address"].as_str().unwrap(), lost_addr);
    assert_eq!(status["chain_state"], "unknown");

    // Signing is refused until a sync re-anchors the recovered chain...
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1"]).await;
    assert!(stderr.contains("re-anchor"), "got: {stderr}");

    // ...and after pairing + sync (which re-anchors onto the seeded record), a
    // pay admits at the next position.
    pair_and_confirm(&h, &home, &lost_addr).await;
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored");
    assert!(synced["reanchored"].as_bool().unwrap());
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_recover_below_threshold_writes_nothing() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();

    let lost = WalletContents::create_new();
    let lost_addr = lost.address.to_string();
    let holders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let holder_pubs: Vec<_> = holders.iter().map(|k| k.public_key()).collect();
    let package = RecoveryPackage::create(&lost, &holder_pubs, 3).unwrap(); // K=3
    let payloads: Vec<Vec<u8>> = (0..3).map(|i| package.shard_payload(i).unwrap()).collect();

    // Only two responses for a 3-of-3 split.
    let home = dir.path().join("recovered");
    let home_check = home.clone();
    let station = h.station_addr.clone();
    let lost_for = lost_addr.clone();
    let holders_for = holders;
    let payloads_for = payloads;
    let (ok, _stdout, _stderr) = tokio::task::spawn_blocking(move || {
        run_recover(&home, PASS, &station, &lost_for, false, |req| {
            [0usize, 1]
                .iter()
                .map(|&i| {
                    let resp = ceremony::build_response(
                        &payloads_for[i],
                        holders_for[i].secret_key(),
                        req,
                    )
                    .unwrap();
                    rrn_station::recovery::encode_response(&resp)
                })
                .collect()
        })
    })
    .await
    .unwrap();

    assert!(!ok, "recover below threshold must fail");
    // No wallet was written.
    assert!(
        !home_check.join("member.rrnwallet").exists(),
        "a failed recover must not write a wallet"
    );
    assert!(
        !home_check.join("wallet.db").exists(),
        "a failed recover must not create the db"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_recover_refuses_existing_home_without_force() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    // A fully initialised home already exists.
    let (home, _member) = init_wallet(dir.path(), "existing", &h.station_addr).await;

    let target = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let home_for = home.clone();
    let station = h.station_addr.clone();
    let (ok, _stdout, stderr) = tokio::task::spawn_blocking(move || {
        // No request will ever be printed — the home check bails first — so the
        // responder is never called.
        run_recover(&home_for, PASS, &station, &target, false, |_req| Vec::new())
    })
    .await
    .unwrap();

    assert!(
        !ok,
        "recover into a non-empty home must refuse without --force"
    );
    assert!(stderr.contains("not empty"), "got: {stderr}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_recover_refuses_a_station_dir_even_with_force() {
    // --force overrides the member-file guard, but NOT the station-data-dir
    // refusal: recovering into a live station's dir must fail before any ceremony.
    let h = Harness::start(false).await;
    let station_dir = h.station_data_dir();
    let target = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let station = h.station_addr.clone();
    let (ok, _stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_recover(&station_dir, PASS, &station, &target, true, |_req| {
            Vec::new()
        })
    })
    .await
    .unwrap();

    assert!(
        !ok,
        "recover into a station data dir must refuse even with --force"
    );
    assert!(stderr.contains("station data directory"), "got: {stderr}");
    h.shutdown().await;
}

/// Copies a wallet home's files, not its lock, into a new directory.
fn copy_home(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap();
        if path.is_file() && name != "wallet.lock" {
            std::fs::copy(&path, to.join(name)).unwrap();
        }
    }
}

/// Replaces `home` with the files of `backup`, as restoring a whole-home
/// backup does. The copy is made beside the home before the home is removed,
/// so its `wallet.db` never takes the old one's inode: a filesystem that
/// reuses inode numbers (ext4 does) would otherwise make the binding match
/// by chance. Same-inode restores have their own tests.
fn restore_home(backup: &Path, home: &Path) {
    let staged = home.with_extension("restoring");
    copy_home(backup, &staged);
    std::fs::remove_dir_all(home).unwrap();
    std::fs::rename(&staged, home).unwrap();
}

fn set_wallet_meta(home: &Path, key: &str, value: &str) {
    let db = Database::open(&home.join("wallet.db")).unwrap();
    WalletMeta::new(&db).set(key, value).unwrap();
}

fn wallet_meta(home: &Path, key: &str) -> Option<String> {
    let db = Database::open(&home.join("wallet.db")).unwrap();
    WalletMeta::new(&db).get(key).unwrap()
}

/// A wallet file the way a phone exports one: no `role` or `schema` markers.
fn phone_export(dir: &Path, key: &Keypair) -> PathBuf {
    let contents = WalletContents {
        secret_key: key.secret_key().clone(),
        address: Address::from_public_key(key.public_key()),
        created_at: now_secs(),
        metadata: BTreeMap::new(),
    };
    let path = dir.join("phone.rrnwallet");
    contents.save_to_file(&path, PASS).unwrap();
    path
}

/// Puts `export` back as the home's key file, as a home restored before
/// restores filled in the `role`/`schema` markers holds it.
fn install_key_file_without_markers(home: &Path, export: &Path) {
    std::fs::copy(export, home.join("member.rrnwallet")).unwrap();
}

async fn restore_wallet(h: &Harness, home: &Path, backup: &Path) {
    wjson(
        home,
        &[
            "init",
            "--station",
            &h.station_addr,
            "--restore",
            backup.to_str().unwrap(),
        ],
    )
    .await;
}

/// Delivers one outbox entry for `key` at position 0 over the operator socket,
/// as a carried bundle would.
async fn seed_outbox_entry(h: &Harness, key: &Keypair) {
    seed_outbox_chain(h, key, 0..1).await;
}

/// Delivers outbox entries for `key` at `positions`, as another copy of the key
/// that signed there would.
async fn seed_outbox_chain(h: &Harness, key: &Keypair, positions: std::ops::Range<u64>) {
    let addr = Address::from_public_key(key.public_key());
    let now = now_secs();
    let mut prev_hash = Hash::from_bytes([0u8; 32]);
    let mut entries = Vec::new();
    for position in positions {
        let prop = SignedProposal::sign(
            TransactionProposal::new(
                addr,
                h.station_addr.parse().unwrap(),
                100,
                None,
                position,
                now,
                now + 100_000,
            ),
            key,
        );
        let entry = OutboxEntry::wrapping(addr, position, prev_hash, &prop, now);
        prev_hash = entry.entry_hash();
        entries.push(EntryEnvelope::from_signed(&SignedPayload::sign(entry, key)));
    }
    let bundle = Bundle::new(entries, now).encode();
    socket_call(
        &h.client(),
        "bundle_submit",
        serde_json::json!({ "bundle_hex": hex(&bundle) }),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whole_home_restore_is_caught_and_reanchors_without_a_fork() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;

    let backup = dir.path().join("backup");
    copy_home(&home, &backup);
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    restore_home(&backup, &home);

    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(
        stderr.contains("re-anchor") && stderr.contains("sync"),
        "got: {stderr}"
    );
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["chain_state"], "unknown");
    assert_eq!(status["unknown_reason"], "moved-or-restored");

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["reanchored"], true);
    assert!(synced["unknown_reason"].is_null());

    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1);
    assert!(
        !station_recorded_fork(&h.station_data_dir(), &member),
        "no outbox fork must be recorded"
    );
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["head_position"], 2);
    h.shutdown().await;
}

/// Two copies of one wallet, each on its own machine: the one left behind
/// re-anchors each time the other has signed, not only the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_that_falls_behind_again_catches_up() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(&dir.path().join("a"), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let copy = dir.path().join("b").join("w");
    copy_home(&home, &copy);
    let synced = wjson(&copy, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");

    // The copy signs nothing while the other signs twice: the first `sync`
    // after each sees the copy is behind, and the second catches it up.
    for round in 1..=3 {
        wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
        wjson(&home, &["submit"]).await;

        let behind = wjson(&copy, &["sync"]).await;
        assert_eq!(behind["chain_state"], "unknown", "round {round}: {behind}");
        let caught_up = wjson(&copy, &["sync"]).await;
        assert_eq!(caught_up["chain_state"], "anchored", "{caught_up}");
        assert_eq!(caught_up["reanchored"], true, "{caught_up}");
    }
    wjson(&copy, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&copy, &["submit"]).await;
    assert_eq!(submitted["applied"], 1, "{submitted}");
    assert!(!station_recorded_fork(&h.station_data_dir(), &member));
    h.shutdown().await;
}

/// A record signed before the copy fell behind stays queued, and is named, each
/// time the copy re-anchors above it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_pending_below_two_anchors_is_kept_and_named() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(&dir.path().join("a"), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let copy = dir.path().join("b").join("w");
    copy_home(&home, &copy);
    wjson(&copy, &["sync"]).await;
    wjson(&copy, &["pay", &h.station_addr, "2.00"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;

    // Both heads are at one position: this one cannot catch up yet.
    let level = wjson(&copy, &["sync"]).await;
    let blocked = level["blocked"].as_str().unwrap_or_default();
    assert!(blocked.contains("Do not `submit`"), "{level}");

    for round in 1..=2 {
        wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
        wjson(&home, &["submit"]).await;
        // Blocked already, the first `sync` re-anchors; otherwise the second.
        let mut synced = wjson(&copy, &["sync"]).await;
        if synced["reanchored"] != true {
            synced = wjson(&copy, &["sync"]).await;
        }
        assert_eq!(synced["reanchored"], true, "round {round}: {synced}");
        let below = synced["pending_below_anchor"].as_array().unwrap();
        assert_eq!(below.len(), 1, "round {round}: {synced}");
        assert_eq!(pending_rows(&copy, &member), 1, "round {round}");
    }
    h.shutdown().await;
}

/// A home that has never signed, and cannot be anchored on what another copy
/// signed, does not go on to sign from the start of the chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_home_that_cannot_be_anchored_does_not_sign() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(&dir.path().join("a"), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let copy = dir.path().join("b").join("w");
    copy_home(&home, &copy);
    wjson(&copy, &["sync"]).await;
    wjson(&copy, &["sync", "--start-new-chain"]).await;
    wjson(&copy, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&copy, &["submit"]).await;

    let db = rusqlite::Connection::open(home.join("wallet.db")).unwrap();
    db.execute_batch(
        "CREATE TRIGGER no_anchor BEFORE INSERT ON outbox_entries \
         WHEN NEW.record_kind = 'anchor' BEGIN SELECT RAISE(ABORT, 'injected'); END",
    )
    .unwrap();
    wfail(&home, Some(PASS), &["sync"]).await;

    let refused = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(refused.contains("re-anchor"), "got: {refused}");
    h.shutdown().await;
}

/// Two copies at one position, and the one left behind has nothing queued there:
/// there is nothing to warn it off delivering.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_with_nothing_queued_does_not_warn_of_delivery() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(&dir.path().join("a"), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let copy = dir.path().join("b").join("w");
    copy_home(&home, &copy);
    wjson(&copy, &["sync"]).await;
    let queued = wjson(&copy, &["vote", &"ab".repeat(32), "yes"]).await;
    let shown = wjson(&copy, &["show", "--pending"]).await;
    let hash = shown["rows"][0]["record_hash"].as_str();
    assert!(hash.is_some(), "{queued} {shown}");
    wjson(&copy, &["abandon", hash.unwrap()]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;

    let level = wjson(&copy, &["sync"]).await;
    let blocked = level["blocked"].as_str().unwrap_or_default();
    assert!(
        blocked.contains("do not sign") && !blocked.contains("`submit`"),
        "{level}"
    );
    h.shutdown().await;
}

/// The warning stays while anything is queued, though the record at the head
/// has been abandoned: one below it still conflicts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_over_an_abandoned_head_still_warns_of_what_is_queued() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(&dir.path().join("a"), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let copy = dir.path().join("b").join("w");
    copy_home(&home, &copy);
    wjson(&copy, &["sync"]).await;
    wjson(&copy, &["pay", &h.station_addr, "2.00"]).await;
    wjson(&copy, &["vote", &"ab".repeat(32), "yes"]).await;
    let shown = wjson(&copy, &["show", "--pending"]).await;
    let vote = shown["rows"][1]["record_hash"]
        .as_str()
        .unwrap()
        .to_string();
    wjson(&copy, &["abandon", &vote]).await;
    for _ in 0..2 {
        wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
        wjson(&home, &["submit"]).await;
    }

    let level = wjson(&copy, &["sync"]).await;
    let blocked = level["blocked"].as_str().unwrap_or_default();
    assert!(blocked.contains("Do not `submit`"), "{level}");
    h.shutdown().await;
}

/// The same warning where it is this machine's guard that holds the other
/// record: a copy brought over with one queued at a position already signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_brought_to_a_machine_that_signed_otherwise_is_warned_off_delivering() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(&dir.path().join("a"), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let away = dir.path().join("b").join("w");
    copy_home(&home, &away);
    wjson(&away, &["sync"]).await;
    wjson(&away, &["pay", &h.station_addr, "2.00"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;

    let brought = dir.path().join("a").join("w2");
    copy_home(&away, &brought);
    let synced = wjson(&brought, &["sync"]).await;
    let blocked = synced["blocked"].as_str().unwrap_or_default();
    assert!(
        blocked.contains("on this machine") && blocked.contains("Do not `submit`"),
        "{synced}"
    );
    h.shutdown().await;
}

/// A confirmation signed again in the same second as one given up is the same
/// record. It is queued again, not refused as a duplicate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirming_again_in_the_same_second_queues_it_again() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "payer", &h.station_addr).await;
    let (payee, payee_addr) = init_wallet(dir.path(), "payee", &h.station_addr).await;
    pair_and_confirm(&h, &payer, &payer_addr).await;
    pair_and_confirm(&h, &payee, &payee_addr).await;
    wjson(&payer, &["sync"]).await;
    wjson(&payee, &["sync"]).await;
    wjson(&payer, &["pay", &payee_addr, "1.00"]).await;
    let tx = pending_hashes(&payer).await.remove(0);
    wjson(&payer, &["submit"]).await;

    // Each command takes a fraction of a second, so an attempt started as a
    // second begins signs both times within it.
    let confirmations = || pending_rows(&payee, &payee_addr);
    let mut same_second = false;
    for _ in 0..20 {
        let into_second = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        std::thread::sleep(std::time::Duration::from_nanos(
            u64::from(1_000_000_000 - into_second) + 1_000_000,
        ));
        wjson(&payee, &["confirm", &tx]).await;
        let first = wjson(&payee, &["show", "--pending"]).await["rows"][0]["record_hash"]
            .as_str()
            .unwrap()
            .to_string();
        wjson(&payee, &["abandon", &first]).await;
        wjson(&payee, &["confirm", &tx]).await;
        assert_eq!(confirmations(), 1);
        let again = wjson(&payee, &["show", "--pending"]).await["rows"][0]["record_hash"].clone();
        wjson(&payee, &["abandon", again.as_str().unwrap()]).await;
        if again == first.as_str() {
            same_second = true;
            break;
        }
    }
    assert!(same_second, "no attempt signed twice within one second");

    // Any other record signed twice in a second is refused in words.
    let vote = ["vote", &"ab".repeat(32), "yes"];
    let mut refused = None;
    for _ in 0..20 {
        let into_second = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        std::thread::sleep(std::time::Duration::from_nanos(
            u64::from(1_000_000_000 - into_second) + 1_000_000,
        ));
        wjson(&payer, &vote).await;
        let (home, args) = (payer.clone(), vote.map(String::from));
        let (ok, _, stderr) = tokio::task::spawn_blocking(move || {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            run_wallet(&home, Some(PASS), &args)
        })
        .await
        .unwrap();
        if !ok {
            refused = Some(stderr);
            break;
        }
    }
    let refused = refused.expect("no attempt signed twice within one second");
    assert!(refused.contains("already in your outbox"), "got: {refused}");

    // What was queued again is admitted like any confirmation.
    wjson(&payee, &["confirm", &tx]).await;
    wjson(&payee, &["submit"]).await;
    assert!(matches!(
        payment_state(&h, &tx),
        TransactionState::Confirmed { .. }
    ));
    h.shutdown().await;
}

/// Changes the stored outbox entry holding `record_hash`, as a damaged
/// database would.
fn damage(
    home: &Path,
    record_hash: &str,
    change: impl FnOnce(&mut rrn_protocol::bundle::EntryEnvelope),
) {
    let wanted = rrn_station::core::unhex(record_hash).unwrap();
    let db = rusqlite::Connection::open(home.join("wallet.db")).unwrap();
    let stored: Vec<u8> = db
        .query_row(
            "SELECT envelope FROM outbox_entries WHERE record_hash = ?1",
            [&wanted],
            |row| row.get(0),
        )
        .unwrap();
    let mut envelope: rrn_protocol::bundle::EntryEnvelope =
        rrn_crypto::serialize::from_canonical_bytes(&stored).unwrap();
    change(&mut envelope);
    let damaged = rrn_crypto::serialize::to_canonical_bytes(envelope);
    db.execute(
        "UPDATE outbox_entries SET envelope = ?1 WHERE record_hash = ?2",
        rusqlite::params![damaged, wanted],
    )
    .unwrap();
}

/// Breaks the entry's signature, so that no station takes it.
fn damage_entry(home: &Path, record_hash: &str) {
    damage(home, record_hash, |envelope| {
        let mut signature = envelope.sig.to_bytes();
        signature[0] ^= 1;
        envelope.sig = rrn_crypto::keypair::Signature::from_bytes(signature).unwrap();
    });
}

/// A carried copy that no station would take is not sent, and confirming from
/// the voucher again delivers the payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carried_copy_no_station_will_take_is_given_up() {
    let o = Offline::new().await;
    let (tx, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    damage_entry(&o.receiver, &tx);

    let said = wsaid(&o.receiver, &["submit"]).await;
    assert!(said.contains("is not sent"), "got: {said}");
    // The payer may have delivered it: nothing here says it went unpaid.
    assert!(
        said.contains("rrn wallet transactions") && !said.contains("not been paid"),
        "got: {said}"
    );
    assert_eq!(o.pending(), 1, "the confirmation alone is still queued");

    o.confirm(&voucher).await;
    wjson(&o.receiver, &["submit"]).await;
    assert!(o.confirmed(&tx));
    o.h.shutdown().await;
}

/// Damage inside the record is no different: the station would name a record
/// this wallet does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carried_copy_with_a_damaged_record_is_replaced_from_the_voucher() {
    let o = Offline::new().await;
    let (tx, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    damage(&o.receiver, &tx, |envelope| {
        let mut entry: OutboxEntry =
            rrn_crypto::serialize::from_canonical_bytes(&envelope.body).unwrap();
        *entry.record_bytes.last_mut().unwrap() ^= 1;
        envelope.body = rrn_crypto::serialize::to_canonical_bytes(entry);
    });

    // Confirming again replaces it, before anything is sent.
    o.confirm(&voucher).await;
    wjson(&o.receiver, &["submit"]).await;
    assert!(o.confirmed(&tx));
    assert_eq!(o.pending(), 0);
    o.h.shutdown().await;
}

/// A confirmation refused as forked, signed again within the same second, goes
/// in a new entry: the station will not take the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_refused_as_forked_is_not_queued_again_in_its_old_entry() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "payer", &h.station_addr).await;
    let (payee, payee_addr) = init_wallet(dir.path(), "payee", &h.station_addr).await;
    pair_and_confirm(&h, &payer, &payer_addr).await;
    pair_and_confirm(&h, &payee, &payee_addr).await;
    wjson(&payer, &["sync"]).await;
    wjson(&payee, &["sync"]).await;
    wjson(&payer, &["pay", &payee_addr, "1.00"]).await;
    let tx = pending_hashes(&payer).await.remove(0);
    wjson(&payer, &["submit"]).await;

    let author = payee_addr
        .parse::<Address>()
        .unwrap()
        .public_key()
        .to_bytes();
    let newest = || {
        let db = Database::open(&payee.join("wallet.db")).unwrap();
        OutboxStore::new(&db).pending(&author, None).unwrap().pop()
    };
    let refuse = |record_hash: [u8; 32]| {
        let db = Database::open(&payee.join("wallet.db")).unwrap();
        OutboxStore::new(&db)
            .apply_ack(
                &author,
                &record_hash,
                rrn_storage::outbox::AckOutcome::Refused,
                None,
                Some("outbox-fork"),
            )
            .unwrap();
    };
    for _ in 0..20 {
        let into_second = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos();
        std::thread::sleep(std::time::Duration::from_nanos(
            u64::from(1_000_000_000 - into_second) + 1_000_000,
        ));
        wjson(&payee, &["confirm", &tx]).await;
        let first = newest().unwrap();
        refuse(first.record_hash);
        wjson(&payee, &["confirm", &tx]).await;
        let again = newest().unwrap();
        refuse(again.record_hash);
        if again.record_hash == first.record_hash {
            assert!(again.position > first.position, "{}", again.position);
            h.shutdown().await;
            return;
        }
    }
    panic!("no attempt signed twice within one second");
}

/// Names another key as the signer of the record in the entry.
fn damage_signer(home: &Path, record_hash: &str) {
    damage(home, record_hash, |envelope| {
        let mut entry: OutboxEntry =
            rrn_crypto::serialize::from_canonical_bytes(&envelope.body).unwrap();
        entry.record_signer = Keypair::generate().public_key();
        envelope.body = rrn_crypto::serialize::to_canonical_bytes(entry);
    });
}

/// A confirmation whose signer's name alone is damaged still says which request
/// it was for, so that request is named and stays guarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_with_a_damaged_signer_name_keeps_its_request_guarded() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    wjson(&home, &["confirm", &request, "--accept-debit"]).await;
    let rows = wjson(&home, &["show", "--pending"]).await;
    damage_signer(&home, rows["rows"][0]["record_hash"].as_str().unwrap());
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;

    let said = wsaid(&home, &["submit"]).await;
    assert!(said.contains(&request), "got: {said}");
    let refused = wfail(&home, Some(PASS), &["pay", &seller, "5.00"]).await;
    assert!(refused.contains("not signed"), "got: {refused}");
    h.shutdown().await;
}

/// Damage elsewhere in the record leaves the request it names guarded, though
/// the record can no longer be trusted enough to print that id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_damaged_beside_its_request_id_keeps_that_request_guarded() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    wjson(&home, &["confirm", &request, "--accept-debit"]).await;
    let rows = wjson(&home, &["show", "--pending"]).await;
    damage(
        &home,
        rows["rows"][0]["record_hash"].as_str().unwrap(),
        |envelope| {
            let mut entry: OutboxEntry =
                rrn_crypto::serialize::from_canonical_bytes(&envelope.body).unwrap();
            let mut confirmation: rrn_ledger::transaction::TransactionConfirmation =
                rrn_crypto::serialize::from_canonical_bytes(&entry.record_bytes).unwrap();
            confirmation.confirmed_at ^= 1;
            entry.record_bytes = rrn_crypto::serialize::to_canonical_bytes(confirmation);
            envelope.body = rrn_crypto::serialize::to_canonical_bytes(entry);
        },
    );
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;

    wjson(&home, &["submit"]).await;
    let refused = wfail(&home, Some(PASS), &["pay", &seller, "5.00"]).await;
    assert!(refused.contains("not signed"), "got: {refused}");
    h.shutdown().await;
}

/// A confirmation too damaged to say which payment it was for gets no advice
/// meant for the other side, and another damaged record is not taken for a
/// payment somebody else signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_entry_is_described_by_what_it_was() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    wjson(&home, &["confirm", &request, "--accept-debit"]).await;
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;
    let rows = wjson(&home, &["show", "--pending"]).await["rows"].clone();
    let hash = |row: usize| rows[row]["record_hash"].as_str().unwrap().to_string();
    damage(&home, &hash(0), |envelope| envelope.body = vec![0]);
    // A vote and a payment of the member's own, each naming another key as its
    // record's signer.
    damage_signer(&home, &hash(1));
    wjson(&home, &["pay", &someone_else(), "1.00"]).await;
    let own = pending_rows(&home, &member);
    let rows = wjson(&home, &["show", "--pending"]).await["rows"].clone();
    damage_signer(&home, rows[own - 1]["record_hash"].as_str().unwrap());
    wjson(&home, &["vote", &"cd".repeat(32), "yes"]).await;

    let said = wsaid(&home, &["submit"]).await;
    assert!(said.contains("do not pay"), "got: {said}");
    assert!(!said.contains("voucher"), "got: {said}");
    h.shutdown().await;
}

/// The same for the confirmation of a payment request, here leaving on paper.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_damaged_confirmation_of_a_request_is_not_exported() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    let confirm = ["confirm", &request, "--accept-debit"];
    wjson(&home, &confirm).await;
    let rows = wjson(&home, &["show", "--pending"]).await;
    damage_entry(&home, rows["rows"][0]["record_hash"].as_str().unwrap());
    // Something sound is queued too, so that there is a delivery to write.
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;

    by_paper(&h, &home).await;
    let left = wjson(&home, &["show", "--pending"]).await;
    assert!(
        left["rows"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["record_kind"] != "rrn.tx.confirmation"),
        "{left}"
    );
    // Another copy of the confirmation may be on its way, so the request is
    // still not to be paid by hand.
    let refused = wfail(&home, Some(PASS), &["pay", &seller, "5.00"]).await;
    // No station refused it: it was never sent.
    assert!(
        refused.contains("not signed") && !refused.contains("refused"),
        "got: {refused}"
    );

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(&home, &confirm).await;
    wjson(&home, &["submit"]).await;
    assert!(matches!(
        payment_state(&h, &request),
        TransactionState::Confirmed { .. }
    ));
    h.shutdown().await;
}

/// A receipt file for `home`, signed by `h`'s station as a later station might
/// sign one: it refuses `record_hash` for a reason this version does not know.
fn refused_for_a_later_reason(h: &Harness, home: &Path, record_hash: &str, at: i64) -> PathBuf {
    station_refusal(h, home, record_hash, "some-later-reason", at)
}

/// A receipt file for `home`, signed by `h`'s station, refusing `record_hash`
/// for `slug`.
fn station_refusal(h: &Harness, home: &Path, record_hash: &str, slug: &str, at: i64) -> PathBuf {
    let station = h._dir.path().join(rrn_station::station::WALLET_FILE);
    let station = WalletContents::load_from_file(&station, STATION_PASS).unwrap();
    let station = Keypair::from_secret(station.secret_key.clone());

    let mut outcome = dcbor::Map::new();
    let record_hash = rrn_station::core::unhex(record_hash).unwrap();
    outcome.insert("record_hash", dcbor::CBOR::to_byte_string(record_hash));
    outcome.insert("outcome", "refused");
    outcome.insert("reason", slug);
    let mut body = dcbor::Map::new();
    body.insert("kind", "rrn.dtn.receipt");
    body.insert("station", Address::from_public_key(station.public_key()));
    body.insert("outcomes", vec![dcbor::CBOR::from(outcome)]);
    body.insert("received_at", at);
    let body = dcbor::CBOR::from(body).to_cbor_data();

    let mut envelope = dcbor::Map::new();
    let signer = station.public_key().to_bytes();
    envelope.insert("signer", dcbor::CBOR::to_byte_string(signer));
    let signature = station.sign(&body).to_bytes();
    envelope.insert("sig", dcbor::CBOR::to_byte_string(signature));
    envelope.insert("body", dcbor::CBOR::to_byte_string(body));
    let envelope = dcbor::CBOR::from(envelope).to_cbor_data();

    let file = home.join(format!("later-{at}.txt"));
    std::fs::write(&file, sealed_to(home, &hex(&envelope))).unwrap();
    file
}

/// A payment refused for a reason the wallet does not know stays queued and
/// guarded, and keeps its number, however often the receipt is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reason_the_wallet_does_not_know_keeps_the_payment() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (_, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &seller, "1.00"]).await;
    let tx = pending_hashes(&home).await.remove(0);
    let receipt = refused_for_a_later_reason(&h, &home, &tx, now_secs());
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];

    for reading in 1..=2 {
        let said = wsaid(&home, &apply).await;
        assert!(said.contains("does not know"), "{reading}: {said}");
        assert_eq!(pending_rows(&home, &member), 1, "{reading}");
        assert_eq!(refused_on_record(&home).await, 1, "{reading}");
        let status = wjson(&home, &["status"]).await;
        assert_eq!(status["nonce_cursor"], 1, "{reading}: {status}");
        let again = wfail(&home, Some(PASS), &["pay", &seller, "1.00"]).await;
        assert!(again.contains("not signed"), "{reading}: {again}");
    }

    // The station takes it by another way, and `sync` hears of it from the
    // listing alone. The old answers, read after that, change nothing.
    let (_, delivery) = exported(&home, &dir.path().join("sheets")).await;
    courier_submits(&h, &delivery).await;
    wjson(&home, &["sync", "--no-receipts"]).await;
    let settled = wjson(&home, &["status"]).await;
    assert_eq!(
        settled["refused_payments"][0]["admitted"], true,
        "`sync` settles it: {settled}"
    );
    let later = refused_for_a_later_reason(&h, &home, &tx, now_secs() + 1);
    for file in [&receipt, &later] {
        let apply = ["receipts", "apply", "--in", file.to_str().unwrap()];
        wjson(&home, &apply).await;
        let status = wjson(&home, &["status"]).await;
        assert_eq!(status["nonce_cursor"], settled["nonce_cursor"], "{status}");
        assert_eq!(
            status["refused_payments"], settled["refused_payments"],
            "{status}"
        );
    }
    h.shutdown().await;
}

/// An expired payment kept for a reason the wallet does not know is ended by
/// `sync`, which leaves its number free, and reading the old answer again does
/// not bring it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_payment_that_expires_is_ended_for_good() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (_, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &seller, "1.00", "--expires-in=-650"]).await;
    let tx = pending_hashes(&home).await.remove(0);
    let receipt = refused_for_a_later_reason(&h, &home, &tx, now_secs());
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    wjson(&home, &apply).await;

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["nonce_cursor"], 0, "{synced}");
    wjson(&home, &apply).await;

    wjson(&home, &["pay", &seller, "1.00"]).await;
    let sent = wjson(&home, &["submit"]).await;
    assert_eq!(sent["applied"], 1, "{sent}");
    assert_eq!(refused_on_record(&home).await, 0);
    h.shutdown().await;
}

/// With a second payment still waiting, ending a kept one frees its number all
/// the same, and a payment refused for the gap behind a kept one is to be paid
/// again, not waited for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_payment_does_not_strand_the_ones_signed_after_it() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (_, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    let (_, other) = init_wallet(dir.path(), "o", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &seller, "1.00", "--expires-in=-650"]).await;
    wjson(&home, &["pay", &other, "1.00"]).await;
    let txs = pending_hashes(&home).await;
    let receipt = refused_for_a_later_reason(&h, &home, &txs[0], now_secs());
    wjson(
        &home,
        &["receipts", "apply", "--in", receipt.to_str().unwrap()],
    )
    .await;

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["nonce_cursor"], 0, "{synced}");

    // A kept payment, and the one behind it refused for the gap.
    wjson(&home, &["pay", &seller, "2.00"]).await;
    let kept = pending_hashes(&home).await;
    let kept = kept.iter().find(|tx| !txs.contains(tx)).unwrap();
    let receipt = refused_for_a_later_reason(&h, &home, kept, now_secs() + 1);
    wjson(
        &home,
        &["receipts", "apply", "--in", receipt.to_str().unwrap()],
    )
    .await;
    let gap = station_refusal(&h, &home, &txs[1], "nonce-gap", now_secs() + 2);
    let said = wsaid(&home, &["receipts", "apply", "--in", gap.to_str().unwrap()]).await;
    assert!(said.contains("pay them again"), "{said}");
    h.shutdown().await;
}

/// What the wallet says around a record kept for a reason it does not know
/// names the remedy, and the way out where there is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_record_is_described_with_what_to_do() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (_, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &seller, "1.00"]).await;
    let payment = pending_hashes(&home).await.remove(0);
    let receipt = refused_for_a_later_reason(&h, &home, &payment, now_secs());
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];

    let said = wsaid(&home, &apply).await;
    assert!(
        said.contains("signed after it") && said.contains("rrn wallet submit"),
        "{said}"
    );
    let kept = wfail(&home, Some(PASS), &["abandon", &payment]).await;
    assert!(kept.contains("update `rrn`"), "{kept}");
    let blocked = wfail(&home, Some(PASS), &["pay", &seller, "1.00"]).await;
    assert!(blocked.contains("Update `rrn`"), "{blocked}");

    // A request's confirmation can be abandoned, so the way out is not one
    // that needs it in the queue.
    let (seller_home, asking) = init_wallet(dir.path(), "a", &h.station_addr).await;
    pair_and_confirm(&h, &seller_home, &asking).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    wjson(&home, &["confirm", &request, "--accept-debit"]).await;
    let rows = wjson(&home, &["show", "--pending"]).await["rows"].clone();
    let confirmation = rows[1]["record_hash"].as_str().unwrap().to_string();
    let receipt = refused_for_a_later_reason(&h, &home, &confirmation, now_secs() + 3);
    wjson(
        &home,
        &["receipts", "apply", "--in", receipt.to_str().unwrap()],
    )
    .await;
    wjson(&home, &["abandon", &confirmation]).await;
    let blocked = wfail(&home, Some(PASS), &["pay", &asking, "5.00"]).await;
    assert!(
        blocked.contains("rrn wallet sync") && !blocked.contains("rrn wallet submit"),
        "{blocked}"
    );

    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;
    let rows = wjson(&home, &["show", "--pending"]).await["rows"].clone();
    let vote = rows[1]["record_hash"].as_str().unwrap().to_string();
    let receipt = refused_for_a_later_reason(&h, &home, &vote, now_secs() + 1);
    let said = wsaid(
        &home,
        &["receipts", "apply", "--in", receipt.to_str().unwrap()],
    )
    .await;
    assert!(
        said.contains("rrn wallet abandon") && !said.contains("pay"),
        "{said}"
    );
    h.shutdown().await;
}

/// A `sync` that cannot add the station's position to the outbox says so in the
/// member's words, changes nothing, and works once the fault is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sync_that_cannot_repair_the_chain_says_what_to_do() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(&dir.path().join("a"), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let copy = dir.path().join("b").join("w");
    copy_home(&home, &copy);
    wjson(&copy, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    wjson(&copy, &["sync"]).await;

    let sql = |statement: &str| {
        let db = rusqlite::Connection::open(copy.join("wallet.db")).unwrap();
        db.execute_batch(statement).unwrap();
    };
    sql("CREATE TRIGGER no_anchor BEFORE INSERT ON outbox_entries \
         WHEN NEW.record_kind = 'anchor' BEGIN SELECT RAISE(ABORT, 'injected'); END");
    let said = wfail(&copy, Some(PASS), &["sync"]).await;
    assert!(
        said.starts_with("error: `sync` could not move") && said.contains("Keep this wallet home"),
        "got: {said}"
    );
    assert_eq!(wjson(&copy, &["status"]).await["chain_state"], "unknown");

    sql("DROP TRIGGER no_anchor");
    assert_eq!(wjson(&copy, &["sync"]).await["chain_state"], "anchored");

    // The same holds for a database failure anywhere else.
    sql("CREATE TRIGGER no_entry BEFORE INSERT ON outbox_entries \
         BEGIN SELECT RAISE(ABORT, 'injected'); END");
    let said = wfail(&copy, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(
        said.starts_with("error: the wallet could not use its own database"),
        "got: {said}"
    );
    sql("DROP TRIGGER no_entry");

    // Written with the entry, and after it: the second leaves the payment queued.
    for (key, queued) in [("open_payments", 0), ("nonce_cursor", 1)] {
        sql(&format!(
            "CREATE TRIGGER no_meta BEFORE INSERT ON wallet_meta WHEN NEW.key = '{key}' \
             BEGIN SELECT RAISE(ABORT, 'injected'); END"
        ));
        let said = wfail(&copy, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
        assert!(
            said.starts_with("error: the wallet could not use its own database")
                && said.contains("show --pending"),
            "{key}: {said}"
        );
        assert_eq!(pending_rows(&copy, &member), queued, "{key}");
        sql("DROP TRIGGER no_meta");
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copied_home_at_a_new_path_is_unknown() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, _member) = init_wallet(dir.path(), "w", &station).await;
    let copy = dir.path().join("w-copy");
    copy_home(&home, &copy);

    let (ok, stdout, stderr) = run_wallet(&copy, Some(PASS), &["status"]);
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("copied, moved or restored from a backup"),
        "got: {stderr}"
    );
    let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["chain_state"], "unknown");
    assert_eq!(status["unknown_reason"], "moved-or-restored");
    let stderr = wfail(&copy, Some(PASS), &["pay", &station, "1.00"]).await;
    assert!(stderr.contains("re-anchor"), "got: {stderr}");

    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["chain_state"], "fresh");
    wjson(&home, &["pay", &station, "1.00"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_transport_nonce_is_reported_not_as_unpaired() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;

    let now_ms = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    let future_station_mark = now_ms + 1_000_000_000;
    set_wallet_meta(&home, "transport_nonce", &future_station_mark.to_string());
    wjson(&home, &["sync"]).await;

    set_wallet_meta(&home, "transport_nonce", "0");
    let stderr = wfail(&home, Some(PASS), &["sync"]).await;
    assert!(
        stderr.contains("older than your latest one"),
        "got: {stderr}"
    );
    assert!(
        !stderr.contains("paired"),
        "not reported as unpaired: {stderr}"
    );
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["chain_state"], "unknown");
    assert_eq!(status["unknown_reason"], "stale-transport-nonce");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn phone_export_restores_and_starts_a_chain_on_the_writer() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let key = Keypair::generate();
    let member = Address::from_public_key(key.public_key()).to_string();
    let export = phone_export(dir.path(), &key);
    let home = dir.path().join("w");
    restore_wallet(&h, &home, &export).await;

    install_key_file_without_markers(&home, &export);
    pair_and_confirm(&h, &home, &member).await;

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "unknown");
    assert!(
        synced["blocked"]
            .as_str()
            .is_some_and(|b| b.contains("--start-new-chain")),
        "{synced}"
    );

    let started = wjson(&home, &["sync", "--start-new-chain"]).await;
    assert_eq!(started["chain_state"], "fresh", "{started}");
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1);
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["head_position"], 0);
    assert!(!station_recorded_fork(&h.station_data_dir(), &member));

    let stderr = wfail(&home, Some(PASS), &["sync", "--start-new-chain"]).await;
    assert!(stderr.contains("applies only when"), "got: {stderr}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_new_chain_is_refused_on_a_replica() {
    let h = Harness::start(true).await;
    let dir = tempfile::tempdir().unwrap();
    let key = Keypair::generate();
    let member = Address::from_public_key(key.public_key()).to_string();
    let home = dir.path().join("w");
    restore_wallet(&h, &home, &phone_export(dir.path(), &key)).await;
    pair_and_confirm(&h, &home, &member).await;

    assert_replica_says_reach_the_writer(&home).await;
    let stderr = wfail(&home, Some(PASS), &["sync", "--start-new-chain"]).await;
    assert!(
        stderr.contains("applies only when the writer has no outbox record"),
        "got: {stderr}"
    );
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["chain_state"], "unknown");
    assert_eq!(status["unknown_reason"], "restored");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_home_with_only_abandoned_records_is_told_to_reach_the_writer_on_a_replica() {
    let h = Harness::start(true).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = abandoned_only_home(&h, dir.path()).await;
    let moved = dir.path().join("moved");
    std::fs::rename(&home, &moved).unwrap();

    assert_replica_says_reach_the_writer(&moved).await;
    let status = wjson(&moved, &["status"]).await;
    assert_eq!(status["chain_state"], "unknown");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_home_with_pending_records_is_told_to_reach_the_writer_on_a_replica() {
    let h = Harness::start(true).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;
    let moved = dir.path().join("moved");
    std::fs::rename(&home, &moved).unwrap();

    assert_replica_says_reach_the_writer(&moved).await;
    let stderr = wfail(&moved, Some(PASS), &["pay", &h.station_addr, "1"]).await;
    assert!(stderr.contains("re-anchor"), "got: {stderr}");
    h.shutdown().await;
}

async fn assert_replica_says_reach_the_writer(home: &Path) {
    let synced = wjson(home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "unknown", "{synced}");
    let blocked = synced["blocked"].as_str().unwrap_or_default();
    assert!(
        blocked.contains("read replica")
            && blocked.contains("reach the writer")
            && !blocked.contains("--start-new-chain"),
        "{synced}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_new_chain_is_refused_when_the_writer_has_seen_the_key() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let key = Keypair::generate();
    let member = Address::from_public_key(key.public_key()).to_string();
    seed_outbox_entry(&h, &key).await;
    let home = dir.path().join("w");
    restore_wallet(&h, &home, &phone_export(dir.path(), &key)).await;
    pair_and_confirm(&h, &home, &member).await;

    let stderr = wfail(&home, Some(PASS), &["sync", "--start-new-chain"]).await;
    assert!(stderr.contains("applies only when"), "got: {stderr}");
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["chain_state"], "unknown");

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restore_refuses_the_station_key() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let station_wallet = WalletContents::load_from_file(
        &h.station_data_dir().join(rrn_station::station::WALLET_FILE),
        STATION_PASS,
    )
    .unwrap();
    let export = phone_export(
        dir.path(),
        &Keypair::from_secret(station_wallet.secret_key.clone()),
    );
    let home = dir.path().join("w");
    let stderr = wfail(
        &home,
        Some(PASS),
        &[
            "init",
            "--station",
            &h.station_addr,
            "--restore",
            export.to_str().unwrap(),
        ],
    )
    .await;
    assert!(stderr.contains("station's own key"), "got: {stderr}");
    assert!(!home.join("member.rrnwallet").exists());
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_passphrase_is_refused_at_init() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let home = dir.path().join("w");
    for pass in ["", "1234567", "        "] {
        let stderr = wfail(&home, Some(pass), &["init", "--station", &station]).await;
        assert!(
            stderr.contains("at least 8 characters"),
            "{pass:?} got: {stderr}"
        );
        assert!(!home.join("member.rrnwallet").exists());
    }
    wjson(&home, &["init", "--station", &station]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recover_keeps_the_old_home_when_the_passphrase_is_refused() {
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, old_member) = init_wallet(dir.path(), "w", &station).await;
    let old_wallet = std::fs::read(home.join("member.rrnwallet")).unwrap();
    let old_db = std::fs::read(home.join("wallet.db")).unwrap();

    let lost = WalletContents::create_new();
    let lost_addr = lost.address.to_string();
    let holders: Arc<Vec<Keypair>> = Arc::new((0..3).map(|_| Keypair::generate()).collect());
    let holder_pubs: Vec<_> = holders.iter().map(|k| k.public_key()).collect();
    let package = RecoveryPackage::create(&lost, &holder_pubs, 2).unwrap();
    let payloads: Arc<Vec<Vec<u8>>> =
        Arc::new((0..3).map(|i| package.shard_payload(i).unwrap()).collect());
    let recover = |pass: &'static str| {
        let (home, station, lost_addr) = (home.clone(), station.clone(), lost_addr.clone());
        let (holders, payloads) = (holders.clone(), payloads.clone());
        tokio::task::spawn_blocking(move || {
            run_recover(&home, pass, &station, &lost_addr, true, |req| {
                [0usize, 1]
                    .iter()
                    .map(|&i| {
                        let resp =
                            ceremony::build_response(&payloads[i], holders[i].secret_key(), req)
                                .unwrap();
                        rrn_station::recovery::encode_response(&resp)
                    })
                    .collect()
            })
        })
    };
    let siblings = |tag: &str| -> Vec<PathBuf> {
        std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| {
                p.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(&format!("w.{tag}-"))
            })
            .collect()
    };

    let (ok, _stdout, stderr) = recover("").await.unwrap();
    assert!(!ok, "an empty passphrase must be refused");
    assert_eq!(
        std::fs::read(home.join("member.rrnwallet")).ok(),
        Some(old_wallet.clone()),
        "the old wallet file survives a refused recover"
    );
    assert_eq!(
        std::fs::read(home.join("wallet.db")).ok(),
        Some(old_db),
        "the old wallet.db survives a refused recover"
    );
    assert!(stderr.contains("at least 8 characters"), "got: {stderr}");
    assert!(siblings("recovering").is_empty() && siblings("pre-recover").is_empty());

    let (ok, stdout, stderr) = recover(PASS).await.unwrap();
    assert!(ok, "recover failed: {stderr}");
    assert!(
        stderr.contains("your previous wallet home was kept at"),
        "got: {stderr}"
    );
    assert_eq!(
        last_json_line(&stdout).unwrap()["address"]
            .as_str()
            .unwrap(),
        lost_addr
    );
    let kept = siblings("pre-recover");
    assert_eq!(kept.len(), 1, "{kept:?}");
    assert_eq!(
        std::fs::read(kept[0].join("member.rrnwallet")).unwrap(),
        old_wallet
    );
    assert_eq!(
        wallet_meta(&kept[0], "address").as_deref(),
        Some(old_member.as_str())
    );
    assert!(siblings("recovering").is_empty());

    let (ok, stdout, stderr) = run_wallet(&home, Some(PASS), &["status"]);
    assert!(ok && !stderr.contains("copied, moved"), "{stderr}");
    let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["address"].as_str().unwrap(), lost_addr);
    assert_eq!(status["unknown_reason"], "recovered");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificates_do_not_survive_a_restore() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();

    let backup = dir.path().join("backup");
    copy_home(&home, &backup);
    restore_home(&backup, &home);
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");

    let list = wjson(&home, &["cert", "list"]).await;
    let row = &list["certificates"][0];
    assert!(row["remaining_centi"].is_null(), "{list}");
    assert_eq!(row["history"], "unknown");
    let stderr = wfail(
        &home,
        Some(PASS),
        &["pay", &h.station_addr, "1.00", "--cert", &cert_id],
    )
    .await;
    assert!(
        stderr.contains("spend history is not known"),
        "got: {stderr}"
    );
    assert!(
        stderr.contains("declares the whole cap, so it frees no headroom"),
        "returning it frees nothing until the boundary (ADR-0040 §2): {stderr}"
    );
    assert!(
        stderr.contains("until its expiry plus the delivery grace and the clock-skew tolerance"),
        "the boundary is spend_admissible_until: {stderr}"
    );
    let returned = wjson(&home, &["cert", "return", &cert_id]).await;
    assert_eq!(returned["state"], "pending");
    h.shutdown().await;
}

/// A copy of the home restored from before a certificate spend cannot know
/// that spend, so its return declares the whole cap (ADR-0040 §7): the station
/// admits it over the other copy's spend and records nothing. A stale total
/// would declare 0 and be refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn returning_a_history_unknown_certificate_declares_the_cap() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();

    let backup = dir.path().join("backup");
    copy_home(&home, &backup);
    wjson(&home, &["pay", &h.station_addr, "2.00", "--cert", &cert_id]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");

    restore_home(&backup, &home);
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(
        wjson(&home, &["cert", "list"]).await["certificates"][0]["history"],
        "unknown"
    );

    let returned = wjson(&home, &["cert", "return", &cert_id]).await;
    assert_eq!(returned["spent_centi"], 500, "{returned}");
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");

    let db = Database::open(&h.station_data_dir().join("station.db")).unwrap();
    let station = *h.station_addr.parse::<Address>().unwrap().public_key();
    let snap =
        rrn_ledger::state::LedgerSnapshot::derive(&rrn_storage::log::AppendLog::new(&db), &station)
            .unwrap();
    let id = rrn_ledger::escrow::CertId(Hash::from_bytes(
        rrn_station::core::unhex(&cert_id)
            .unwrap()
            .try_into()
            .unwrap(),
    ));
    let state = snap.certificate(&id).unwrap();
    assert_eq!(state.consumed_centi, 200, "the other copy's spend admitted");
    match &state.status {
        rrn_ledger::escrow::CertificateStatus::Returned { record, .. } => {
            assert_eq!(record.payload.spent_centi, Some(500))
        }
        other => panic!("the return was not admitted: {other:?}"),
    }
    assert!(snap.equivocations().next().is_none());
    h.shutdown().await;
}

/// Once a return is signed, the wallet refuses to spend against the
/// certificate: a spend past the declaration would convict the member
/// (ADR-0040 §3).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paying_against_a_returned_certificate_is_refused() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    wjson(&home, &["pay", &h.station_addr, "1.00", "--cert", &cert_id]).await;
    let returned = wjson(&home, &["cert", "return", &cert_id]).await;
    assert_eq!(returned["spent_centi"], 100, "{returned}");

    let list = wjson(&home, &["cert", "list"]).await;
    let row = &list["certificates"][0];
    assert_eq!(row["state"], "returned", "{list}");
    assert_eq!(row["remaining_centi"], 0, "{list}");
    let stderr = wfail(
        &home,
        Some(PASS),
        &["pay", &h.station_addr, "1.00", "--cert", &cert_id],
    )
    .await;
    assert!(stderr.contains("was returned"), "got: {stderr}");
    let stderr = wfail(&home, Some(PASS), &["cert", "return", &cert_id]).await;
    assert!(stderr.contains("already returned"), "got: {stderr}");
    assert_eq!(pending_rows(&home, &member), 2, "spend and return only");

    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 2, "{submitted}");
    let db = Database::open(&h.station_data_dir().join("station.db")).unwrap();
    let station = *h.station_addr.parse::<Address>().unwrap().public_key();
    let snap =
        rrn_ledger::state::LedgerSnapshot::derive(&rrn_storage::log::AppendLog::new(&db), &station)
            .unwrap();
    assert!(snap.equivocations().next().is_none());
    h.shutdown().await;
}

/// The station admits at most `MAX_CERT_BACKED_SPENDS` spends against one
/// certificate and refuses the next with no record, so the wallet refuses to
/// sign it: a receiver handed it would be voided.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paying_past_the_certificate_spend_limit_is_refused() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    let max = rrn_ledger::escrow::MAX_CERT_BACKED_SPENDS;
    for _ in 0..max {
        wjson(&home, &["pay", &h.station_addr, "0.01", "--cert", &cert_id]).await;
    }

    let stderr = wfail(
        &home,
        Some(PASS),
        &["pay", &h.station_addr, "0.01", "--cert", &cert_id],
    )
    .await;
    assert!(stderr.contains("has no spends left"), "got: {stderr}");
    assert!(
        stderr.contains(&format!("rrn wallet cert return {cert_id}")),
        "got: {stderr}"
    );
    assert_eq!(pending_rows(&home, &member), max);
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), max as u64);
    h.shutdown().await;
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_spend_that_fails_to_append_leaves_the_certificate_history_unchanged() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();

    let guard = guard_dir(&home);
    std::fs::set_permissions(&guard, std::fs::Permissions::from_mode(0o500)).unwrap();
    let stderr = wfail(
        &home,
        Some(PASS),
        &["pay", &h.station_addr, "1.00", "--cert", &cert_id],
    )
    .await;
    std::fs::set_permissions(&guard, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(stderr.contains("append to outbox"), "got: {stderr}");
    assert_eq!(pending_rows(&home, &member), 0);
    let list = wjson(&home, &["cert", "list"]).await;
    assert_eq!(list["certificates"][0]["remaining_centi"], 500, "{list}");

    wjson(&home, &["pay", &h.station_addr, "1.00", "--cert", &cert_id]).await;
    let list = wjson(&home, &["cert", "list"]).await;
    assert_eq!(list["certificates"][0]["remaining_centi"], 400, "{list}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cert_import_is_history_unknown_and_must_be_ours() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    let cert_file = dir.path().join("cert.txt");
    std::fs::write(
        &cert_file,
        wallet_meta(&home, &format!("cert:{cert_id}")).unwrap(),
    )
    .unwrap();

    let (other, _) = init_wallet(dir.path(), "other", &h.station_addr).await;
    let stderr = wfail(
        &other,
        Some(PASS),
        &["cert", "import", "--in", cert_file.to_str().unwrap()],
    )
    .await;
    assert!(stderr.contains("another member"), "got: {stderr}");
    assert!(wjson(&other, &["cert", "list"]).await["certificates"]
        .as_array()
        .unwrap()
        .is_empty());

    let imported = wjson(
        &home,
        &["cert", "import", "--in", cert_file.to_str().unwrap()],
    )
    .await;
    assert_eq!(imported["history"], "unknown");
    let list = wjson(&home, &["cert", "list"]).await;
    assert_eq!(list["certificates"][0]["history"], "unknown");
    let stderr = wfail(
        &home,
        Some(PASS),
        &["pay", &h.station_addr, "1.00", "--cert", &cert_id],
    )
    .await;
    assert!(
        stderr.contains("spend history is not known"),
        "got: {stderr}"
    );
    h.shutdown().await;
}

/// Runs `recover --force` for a fresh 2-of-3 circle into `home`, feeding two
/// holders' responses. Returns `(success, stdout, stderr)` and the address.
async fn recover_fresh_circle(home: &Path, station: &str) -> ((bool, String, String), String) {
    let lost = WalletContents::create_new();
    let lost_addr = lost.address.to_string();
    let holders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let holder_pubs: Vec<_> = holders.iter().map(|k| k.public_key()).collect();
    let package = RecoveryPackage::create(&lost, &holder_pubs, 2).unwrap();
    let payloads: Vec<Vec<u8>> = (0..3).map(|i| package.shard_payload(i).unwrap()).collect();
    let (home, station, addr) = (home.to_path_buf(), station.to_string(), lost_addr.clone());
    let out = tokio::task::spawn_blocking(move || {
        run_recover(&home, PASS, &station, &addr, true, |req| {
            [0usize, 1]
                .iter()
                .map(|&i| {
                    let resp = ceremony::build_response(&payloads[i], holders[i].secret_key(), req)
                        .unwrap();
                    rrn_station::recovery::encode_response(&resp)
                })
                .collect()
        })
    })
    .await
    .unwrap();
    (out, lost_addr)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recover_creates_a_missing_home_parent() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let home = dir.path().join("not-yet").join("wallet");
    let ((ok, _stdout, stderr), lost_addr) = recover_fresh_circle(&home, &station).await;
    assert!(ok, "recover into a new machine's home failed: {stderr}");
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["address"].as_str().unwrap(), lost_addr);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recover_refuses_a_locked_home_before_the_ceremony() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, _) = init_wallet(dir.path(), "w", &station).await;
    std::fs::write(home.join("wallet.lock"), b"").unwrap();
    let target = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let home_for = home.clone();
    let (ok, _stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_recover(&home_for, PASS, &station, &target, true, |_req| {
            panic!("the ceremony must not start on a locked home")
        })
    })
    .await
    .unwrap();
    assert!(!ok);
    assert!(stderr.contains("wallet.lock"), "got: {stderr}");
    assert!(
        !stderr.contains("rrnrecover-req:"),
        "no request was published"
    );
    assert!(home.join("member.rrnwallet").exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recover_refuses_a_short_environment_passphrase_before_the_ceremony() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let home = dir.path().join("w");
    let target = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let home_for = home.clone();
    let (ok, _stdout, stderr) = tokio::task::spawn_blocking(move || {
        run_recover(&home_for, "short", &station, &target, false, |_req| {
            panic!("the ceremony must not start with a passphrase that will be refused")
        })
    })
    .await
    .unwrap();
    assert!(!ok);
    assert!(stderr.contains("at least 8 characters"), "got: {stderr}");
    assert!(
        !stderr.contains("rrnrecover-req:"),
        "no request was published"
    );
    assert!(!home.exists());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_place_overwrite_restore_is_caught_by_the_guard() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let backup = dir.path().join("backup");
    copy_home(&home, &backup);
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;

    for name in ["member.rrnwallet", "wallet.db"] {
        std::fs::write(home.join(name), std::fs::read(backup.join(name)).unwrap()).unwrap();
    }
    assert_restored_home_is_caught_by_the_guard(&h, &home, &member).await;
    h.shutdown().await;
}

/// A home restored over itself after further use: the guard, not the
/// binding, demotes it, and one sync re-anchors it with no fork.
async fn assert_restored_home_is_caught_by_the_guard(h: &Harness, home: &Path, member: &str) {
    let (ok, stdout, stderr) = run_wallet(home, Some(PASS), &["status"]);
    assert!(ok, "{stderr}");
    let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["chain_state"], "unknown", "{status}");
    assert_eq!(status["unknown_reason"], "guard-mismatch", "{status}");
    assert!(
        stderr.contains("not the one this machine last recorded"),
        "{stderr}"
    );
    let stderr = wfail(home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(stderr.contains("rrn wallet sync"), "got: {stderr}");

    let synced = wjson(home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["reanchored"], true, "{synced}");
    wjson(home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    assert!(
        !station_recorded_fork(&h.station_data_dir(), member),
        "no outbox fork must be recorded"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn home_written_before_the_binding_is_bound_or_demoted() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let forget_binding = |home: &Path| {
        let db = Database::open(&home.join("wallet.db")).unwrap();
        WalletMeta::new(&db).delete("instance_binding").unwrap();
    };

    let (unused, _) = init_wallet(dir.path(), "unused", &station).await;
    forget_binding(&unused);
    let status = wjson(&unused, &["status"]).await;
    assert_eq!(status["chain_state"], "fresh");
    assert!(wallet_meta(&unused, "instance_binding").is_some());
    wjson(&unused, &["pay", &station, "1.00"]).await;

    let (used, _) = init_wallet(dir.path(), "used", &station).await;
    wjson(&used, &["pay", &station, "1.00"]).await;
    forget_binding(&used);
    let status = wjson(&used, &["status"]).await;
    assert_eq!(status["chain_state"], "unknown");
    assert_eq!(status["unknown_reason"], "upgraded");
    let stderr = wfail(&used, Some(PASS), &["pay", &station, "1.00"]).await;
    assert!(stderr.contains("re-anchor"), "got: {stderr}");
}

async fn abandoned_only_home(h: &Harness, dir: &Path) -> (PathBuf, String, Vec<u8>) {
    let (home, member) = init_wallet(dir, "w", &h.station_addr).await;
    pair_and_confirm(h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;
    let (_, delivery) = exported(&home, &dir.join("carried")).await;
    let shown = wjson(&home, &["show", "--pending"]).await;
    let vote = shown["rows"][0]["record_hash"]
        .as_str()
        .unwrap()
        .to_string();
    wjson(&home, &["abandon", &vote]).await;
    (home, member, delivery)
}

async fn start_new_chain_above_abandoned_records(h: &Harness, home: &Path) {
    let synced = wjson(home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "unknown", "{synced}");
    assert!(
        synced["blocked"]
            .as_str()
            .is_some_and(|b| b.contains("--start-new-chain")),
        "{synced}"
    );
    let started = wjson(home, &["sync", "--start-new-chain"]).await;
    assert_eq!(started["chain_state"], "fresh", "{started}");
    wjson(home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    let status = wjson(home, &["status"]).await;
    assert_eq!(status["head_position"], 1, "above the abandoned vote");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upgraded_home_with_only_abandoned_records_can_start_a_new_chain() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member, _) = abandoned_only_home(&h, dir.path()).await;
    {
        let db = Database::open(&home.join("wallet.db")).unwrap();
        WalletMeta::new(&db).delete("instance_binding").unwrap();
    }
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["unknown_reason"], "upgraded");

    start_new_chain_above_abandoned_records(&h, &home).await;
    assert!(!station_recorded_fork(&h.station_data_dir(), &member));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_home_with_only_abandoned_records_can_start_a_new_chain() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member, carried) = abandoned_only_home(&h, dir.path()).await;
    let moved = dir.path().join("moved");
    std::fs::rename(&home, &moved).unwrap();
    let status = wjson(&moved, &["status"]).await;
    assert_eq!(status["unknown_reason"], "moved-or-restored");

    start_new_chain_above_abandoned_records(&h, &moved).await;
    courier_submits(&h, &carried).await;
    assert!(
        !station_recorded_fork(&h.station_data_dir(), &member),
        "the abandoned vote arriving late keeps its own position"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_demoted_home_with_pending_records_must_deliver_them_first() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;
    let moved = dir.path().join("moved");
    std::fs::rename(&home, &moved).unwrap();

    let stderr = wfail(&moved, Some(PASS), &["sync"]).await;
    assert!(
        stderr.contains("deliver its pending records"),
        "got: {stderr}"
    );
    let stderr = wfail(&moved, Some(PASS), &["sync", "--start-new-chain"]).await;
    assert!(
        stderr.contains("still has records to deliver"),
        "got: {stderr}"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restoring_only_the_key_on_this_machine_anchors_on_the_guard_and_never_forks() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member, carried) = abandoned_only_home(&h, dir.path()).await;
    let key = dir.path().join("key.rrnwallet");
    std::fs::copy(home.join("member.rrnwallet"), &key).unwrap();
    let fresh = dir.path().join("fresh");
    restore_wallet(&h, &fresh, &key).await;
    pair_and_confirm(&h, &fresh, &member).await;
    let synced = wjson(&fresh, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["reanchored"], true, "{synced}");
    wjson(&fresh, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&fresh, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    let status = wjson(&fresh, &["status"]).await;
    assert_eq!(status["head_position"], 1, "above the guarded vote");
    courier_submits(&h, &carried).await;
    assert!(
        !station_recorded_fork(&h.station_data_dir(), &member),
        "the guard keeps the abandoned position 0, so a late delivery does not fork"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restoring_only_the_key_on_another_machine_restarts_at_zero_and_forks_with_a_late_abandoned_record(
) {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member, carried) = abandoned_only_home(&h, dir.path()).await;
    let key = dir.path().join("key.rrnwallet");
    std::fs::copy(home.join("member.rrnwallet"), &key).unwrap();
    let fresh = dir.path().join("other-machine").join("fresh");
    restore_wallet(&h, &fresh, &key).await;
    pair_and_confirm(&h, &fresh, &member).await;
    let started = wjson(&fresh, &["sync", "--start-new-chain"]).await;
    assert_eq!(started["chain_state"], "fresh", "{started}");
    wjson(&fresh, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&fresh, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    courier_submits(&h, &carried).await;
    assert!(
        station_recorded_fork(&h.station_data_dir(), &member),
        "the key alone forgets the abandoned position 0, so a late delivery forks"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_new_chain_is_refused_while_the_guard_is_ahead_of_the_home() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member, _) = abandoned_only_home(&h, dir.path()).await;
    let key = dir.path().join("key.rrnwallet");
    std::fs::copy(home.join("member.rrnwallet"), &key).unwrap();

    let moved = dir.path().join("moved");
    std::fs::rename(&home, &moved).unwrap();
    let started = wjson(&moved, &["sync", "--start-new-chain"]).await;
    assert_eq!(
        started["chain_state"], "fresh",
        "a guard at the home's own head does not refuse: {started}"
    );

    let fresh = dir.path().join("fresh");
    restore_wallet(&h, &fresh, &key).await;
    pair_and_confirm(&h, &fresh, &member).await;
    let stderr = wfail(&fresh, Some(PASS), &["sync", "--start-new-chain"]).await;
    assert!(
        stderr.contains("signed up to position 0, above this wallet home's chain"),
        "got: {stderr}"
    );
    let status = wjson(&fresh, &["status"]).await;
    assert_eq!(
        status["unknown_reason"], "restored",
        "nothing changed: {status}"
    );
    let synced = wjson(&fresh, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_new_chain_is_refused_while_the_guard_is_unreadable() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member, _) = abandoned_only_home(&h, dir.path()).await;
    let key = dir.path().join("key.rrnwallet");
    std::fs::copy(home.join("member.rrnwallet"), &key).unwrap();
    let fresh = dir.path().join("fresh");
    restore_wallet(&h, &fresh, &key).await;
    pair_and_confirm(&h, &fresh, &member).await;
    let guard = guard_file(&fresh, &member);
    std::fs::write(&guard, "garbage").unwrap();
    let shown = std::fs::canonicalize(&guard).unwrap();

    let stderr = wfail(&fresh, Some(PASS), &["sync", "--start-new-chain"]).await;
    assert!(
        stderr.contains("cannot be read")
            && stderr.contains(&format!("Remove {}", shown.display())),
        "got: {stderr}"
    );
    assert_eq!(std::fs::read_to_string(&guard).unwrap(), "garbage");
    assert_eq!(
        wjson(&fresh, &["status"]).await["unknown_reason"],
        "restored",
        "nothing changed"
    );

    std::fs::remove_file(&guard).unwrap();
    let started = wjson(&fresh, &["sync", "--start-new-chain"]).await;
    assert_eq!(started["chain_state"], "fresh", "{started}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_homes_of_one_key_on_one_machine_never_fork() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (a, member) = init_wallet(dir.path(), "a", &h.station_addr).await;
    pair_and_confirm(&h, &a, &member).await;
    wjson(&a, &["sync"]).await;
    wjson(&a, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&a, &["submit"]).await;
    let b = dir.path().join("b");
    copy_home(&a, &b);
    let synced = wjson(&b, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");

    wjson(&a, &["pay", &h.station_addr, "1.00"]).await;
    let status = wjson(&b, &["status"]).await;
    assert_eq!(status["unknown_reason"], "guard-mismatch", "{status}");
    let synced = wjson(&b, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(
        synced["reanchored"], true,
        "anchored on the guard: {synced}"
    );
    wjson(&b, &["pay", &h.station_addr, "1.00"]).await;
    assert_eq!(wjson(&b, &["status"]).await["head_position"], 2);

    let status = wjson(&a, &["status"]).await;
    assert_eq!(status["unknown_reason"], "guard-mismatch", "{status}");
    let synced = wjson(&a, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(wjson(&a, &["status"]).await["head_position"], 2);

    wjson(&a, &["submit"]).await;
    wjson(&b, &["submit"]).await;
    assert!(
        !station_recorded_fork(&h.station_data_dir(), &member),
        "no outbox fork must be recorded"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_command_on_one_key_waits_for_the_first() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, member) = init_wallet(dir.path(), "w", &station).await;
    let copy = dir.path().join("w-copy");
    copy_home(&home, &copy);
    wjson(&home, &["status"]).await;

    let lock = guard_file(&home, &member).with_extension("lock");
    let held = std::fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock)
        .unwrap();
    held.lock().unwrap();
    for h in [&home, &copy] {
        let stderr = wfail(h, Some(PASS), &["status"]).await;
        assert!(
            stderr.contains("another `rrn wallet` command is using this member key"),
            "got: {stderr}"
        );
    }
    drop(held);
    wjson(&home, &["status"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_signed_home_without_a_guard_is_unknown_until_sync() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    std::fs::remove_file(guard_file(&home, &member)).unwrap();

    let (ok, stdout, stderr) = run_wallet(&home, Some(PASS), &["status"]);
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("this machine has no record of this wallet's chain"),
        "{stderr}"
    );
    let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["unknown_reason"], "guard-mismatch", "{status}");
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(stderr.contains("rrn wallet sync"), "got: {stderr}");
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert!(guard_file(&home, &member).exists());
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");

    let (unused, unused_member) = init_wallet(dir.path(), "unused", &h.station_addr).await;
    let (ok, stdout, stderr) = run_wallet(&unused, Some(PASS), &["status"]);
    assert!(
        ok && stderr.is_empty(),
        "a never-signed home is silent: {stderr}"
    );
    let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["chain_state"], "fresh");
    let guard: serde_json::Value =
        serde_json::from_slice(&std::fs::read(guard_file(&unused, &unused_member)).unwrap())
            .unwrap();
    assert_eq!(guard["position"], serde_json::Value::Null, "{guard}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guard_one_ahead_after_a_crash_reanchors_and_warns() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    write_guard(
        &home,
        &member,
        1,
        &Hash::of(&now_secs().to_le_bytes()).to_bytes(),
    );

    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["unknown_reason"], "guard-mismatch", "{status}");
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["reanchored"], true, "{synced}");
    assert_eq!(
        synced["hole"],
        serde_json::json!({ "from": 1, "to": 1 }),
        "{synced}"
    );
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    assert_eq!(wjson(&home, &["status"]).await["head_position"], 2);
    assert!(!station_recorded_fork(&h.station_data_dir(), &member));
    h.shutdown().await;
}

/// Overwrites `member`'s guard on the machine `home` is on, as another copy of
/// the home on this machine would have left it.
fn write_guard(home: &Path, member: &str, position: u64, entry_hash: &[u8; 32]) {
    std::fs::write(
        guard_file(home, member),
        serde_json::json!({
            "v": 1,
            "member": member,
            "position": position,
            "entry_hash": hex(entry_hash),
        })
        .to_string(),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guard_with_another_record_at_the_head_blocks_signing() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    write_guard(&home, &member, 0, &[7u8; 32]);
    let other_copy = std::fs::read(guard_file(&home, &member)).unwrap();

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "unknown", "{synced}");
    assert_eq!(synced["unknown_reason"], "guard-mismatch", "{synced}");
    assert!(
        synced["blocked"]
            .as_str()
            .unwrap_or_default()
            .contains("signed a different record at position 0"),
        "{synced}"
    );
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(stderr.contains("rrn wallet sync"), "got: {stderr}");
    assert_eq!(
        std::fs::read(guard_file(&home, &member)).unwrap(),
        other_copy,
        "the other copy's guard is kept"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guard_ahead_answered_by_a_replica_stays_unknown() {
    let h = Harness::start(true).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["vote", &"ab".repeat(32), "yes"]).await;
    write_guard(&home, &member, 3, &[9u8; 32]);
    let other_copy = std::fs::read(guard_file(&home, &member)).unwrap();

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "unknown", "{synced}");
    assert_eq!(synced["reanchored"], false, "{synced}");
    assert_eq!(
        synced["hole"],
        serde_json::Value::Null,
        "nothing was anchored on the guard: {synced}"
    );
    assert!(
        synced["blocked"]
            .as_str()
            .unwrap_or_default()
            .contains("read replica"),
        "{synced}"
    );
    assert_eq!(
        std::fs::read(guard_file(&home, &member)).unwrap(),
        other_copy,
        "the other copy's guard is kept"
    );
    assert_eq!(wjson(&home, &["status"]).await["head_position"], 0);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_backup_restores_as_unknown_restored() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    wjson(&home, &["cert", "request", "5"]).await;

    let backup = dir.path().join("backup");
    let (ok, stdout, stderr) = run_wallet(&home, None, &["backup", backup.to_str().unwrap()]);
    assert!(ok, "backup needs no passphrase: {stderr}");
    let written: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(written["chain_state"], "unknown", "{written}");
    assert_eq!(written["unknown_reason"], "restored", "{written}");
    let mut names: Vec<String> = std::fs::read_dir(&backup)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, ["member.rrnwallet", "wallet.db"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&backup), 0o700);
        assert_eq!(mode(&backup.join("member.rrnwallet")), 0o600);
        assert_eq!(mode(&backup.join("wallet.db")), 0o600);
    }
    assert!(wallet_meta(&backup, "instance_binding").is_none());

    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    restore_home(&backup, &home);

    let (ok, stdout, stderr) = run_wallet(&home, Some(PASS), &["status"]);
    assert!(ok, "{stderr}");
    assert!(
        stderr.is_empty(),
        "a restored backup is not demoted again: {stderr}"
    );
    let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["chain_state"], "unknown", "{status}");
    assert_eq!(status["unknown_reason"], "restored", "{status}");
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(stderr.contains("rrn wallet sync"), "got: {stderr}");

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["reanchored"], true, "{synced}");
    let list = wjson(&home, &["cert", "list"]).await;
    assert_eq!(list["certificates"][0]["history"], "unknown", "{list}");
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    assert!(!station_recorded_fork(&h.station_data_dir(), &member));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_refuses_a_non_empty_target_or_one_inside_the_home() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, _) = init_wallet(dir.path(), "w", &station).await;

    let full = dir.path().join("full");
    std::fs::create_dir(&full).unwrap();
    std::fs::write(full.join("keep.txt"), "mine").unwrap();
    let stderr = wfail(&home, None, &["backup", full.to_str().unwrap()]).await;
    assert!(stderr.contains("is not empty"), "got: {stderr}");
    assert_eq!(std::fs::read_dir(&full).unwrap().count(), 1);

    for inside in [home.clone(), home.join("backup")] {
        let stderr = wfail(&home, None, &["backup", inside.to_str().unwrap()]).await;
        assert!(
            stderr.contains("the backup folder must be outside the wallet home"),
            "got: {stderr}"
        );
    }
    assert!(!home.join("backup").exists());

    let in_guard = guard_dir(&home).join("backup");
    let stderr = wfail(&home, None, &["backup", in_guard.to_str().unwrap()]).await;
    assert!(
        stderr.contains("the backup folder must be outside the wallet guard dir"),
        "got: {stderr}"
    );
    assert!(!in_guard.exists());

    let empty = dir.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let (ok, _, stderr) = run_wallet(&home, None, &["backup", empty.to_str().unwrap()]);
    assert!(ok, "an existing empty folder is accepted: {stderr}");
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn backup_refuses_a_firmlink_spelling_of_the_home_or_the_guard_dir() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, _) = init_wallet(dir.path(), "w", &station).await;
    wjson(&home, &["status"]).await;
    let firmlink = |p: &Path| {
        let p = std::fs::canonicalize(p).unwrap();
        Path::new("/System/Volumes/Data").join(p.strip_prefix("/").unwrap())
    };
    if !firmlink(&home).is_dir() {
        return;
    }

    for (target, refusal) in [
        (firmlink(&home), "outside the wallet home"),
        (firmlink(&home).join("backup"), "outside the wallet home"),
        (
            firmlink(&guard_dir(&home)).join("backup"),
            "outside the wallet guard dir",
        ),
    ] {
        let stderr = wfail(&home, None, &["backup", target.to_str().unwrap()]).await;
        assert!(stderr.contains(refusal), "{}: {stderr}", target.display());
    }
    assert!(!home.join("backup").exists());
    assert!(!guard_dir(&home).join("backup").exists());
}

/// Time Machine reports every temp dir excluded by path, so this one lives
/// under `$HOME`, where only the guard's own attribute can exclude it.
#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn time_machine_reports_an_existing_guard_dir_excluded_after_a_command() {
    let tmutil = Path::new("/usr/bin/tmutil");
    if !tmutil.exists() {
        return;
    }
    let isexcluded = |dir: &Path| {
        let out = Command::new(tmutil)
            .arg("isexcluded")
            .arg(dir)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let dir = tempfile::Builder::new()
        .prefix(".rrn-wallet-e2e")
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, _) = init_wallet(dir.path(), "w", &station).await;
    let guard = guard_dir(&home);
    std::fs::create_dir(&guard).unwrap();
    let stdout = isexcluded(&guard);
    assert!(stdout.contains("[Included]"), "tmutil isexcluded: {stdout}");

    wjson(&home, &["status"]).await;
    let stdout = isexcluded(&guard);
    assert!(stdout.contains("[Excluded]"), "tmutil isexcluded: {stdout}");
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recreated_home_that_reuses_the_inode_is_caught() {
    use std::os::unix::fs::MetadataExt;
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    let inode = std::fs::metadata(home.join("wallet.db")).unwrap().ino();
    let backup = dir.path().join("backup");
    copy_home(&home, &backup);
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;

    let restore_files = || {
        for name in ["wallet.db", "member.rrnwallet"] {
            let _ = std::fs::remove_file(home.join(name));
            std::fs::copy(backup.join(name), home.join(name)).unwrap();
        }
        std::fs::metadata(home.join("wallet.db")).unwrap().ino() == inode
    };
    let mut via = "files deleted and copied back";
    let mut attempts = 1;
    let mut inode_reused = restore_files();
    while attempts < 32 && !inode_reused {
        via = "home deleted and re-created";
        attempts += 1;
        std::fs::remove_dir_all(&home).unwrap();
        std::fs::create_dir(&home).unwrap();
        inode_reused = restore_files();
    }
    let fs = Command::new("stat")
        .args(["-f", "-c", "%T"])
        .arg(&home)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    println!("fs={fs} inode_reused={inode_reused} attempts={attempts} via={via}");

    let (ok, stdout, stderr) = run_wallet(&home, Some(PASS), &["status"]);
    assert!(ok, "{stderr}");
    let status: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(status["chain_state"], "unknown", "{status}");
    if inode_reused {
        assert_eq!(status["unknown_reason"], "guard-mismatch", "{status}");
        assert!(
            !stderr.contains("copied, moved or restored"),
            "the binding missed the reused inode and the guard caught it: {stderr}"
        );
    } else {
        assert_eq!(status["unknown_reason"], "moved-or-restored", "{status}");
    }
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(stderr.contains("rrn wallet sync"), "got: {stderr}");
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["reanchored"], true, "{synced}");
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let submitted = wjson(&home, &["submit"]).await;
    assert_eq!(submitted["applied"].as_u64().unwrap(), 1, "{submitted}");
    assert!(!station_recorded_fork(&h.station_data_dir(), &member));
    h.shutdown().await;
}

/// A second device with the same key, on another machine: restored from
/// `home`'s key file, re-anchored, and synced. Returns its home.
async fn second_device(h: &Harness, dir: &Path, home: &Path, member: &str) -> PathBuf {
    let key_file = dir.join("key-backup.rrnwallet");
    std::fs::copy(home.join("member.rrnwallet"), &key_file).unwrap();
    let other = dir.join("other-machine").join("other-device");
    restore_wallet(h, &other, &key_file).await;
    pair_and_confirm(h, &other, member).await;
    let synced = wjson(&other, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    other
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_ahead_of_an_anchored_home_blocks_then_reanchors_naming_pending_records() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    wjson(&home, &["pay", &h.station_addr, "3.00"]).await;

    let other = second_device(&h, dir.path(), &home, &member).await;
    wjson(&other, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&other, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&other, &["submit"]).await;

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "unknown");
    assert_eq!(synced["unknown_reason"], "behind-station");
    assert!(
        synced["blocked"]
            .as_str()
            .is_some_and(|b| b.contains("again to re-anchor onto the station's head")),
        "{synced}"
    );
    let stderr = wfail(&home, Some(PASS), &["sync", "--start-new-chain"]).await;
    assert!(stderr.contains("applies only when"), "got: {stderr}");

    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["reanchored"], true);
    let below = synced["pending_below_anchor"].as_array().unwrap();
    assert_eq!(below.len(), 1, "{synced}");
    assert_eq!(below[0]["position"], 1);
    assert_eq!(below[0]["record_kind"], "rrn.tx.proposal");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_different_record_at_the_head_position_blocks_signing() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;

    let other = second_device(&h, dir.path(), &home, &member).await;
    wjson(&other, &["pay", &h.station_addr, "2.00"]).await;
    wjson(&other, &["submit"]).await;

    for _ in 0..2 {
        let synced = wjson(&home, &["sync"]).await;
        assert_eq!(synced["chain_state"], "unknown", "{synced}");
        assert!(
            synced["blocked"]
                .as_str()
                .is_some_and(|b| b.contains("different record at position 1")),
            "{synced}"
        );
    }
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1.00"]).await;
    assert!(stderr.contains("re-anchor"), "got: {stderr}");
    h.shutdown().await;
}

// --- helpers that reach into the station's on-disk state --------------------

impl Harness {
    fn station_data_dir(&self) -> PathBuf {
        // The socket lives in the data dir.
        self.socket.parent().unwrap().to_path_buf()
    }
}

/// Whether the station recorded an outbox fork for `member` at any position.
fn station_recorded_fork(station_dir: &Path, member: &str) -> bool {
    let db = Database::open(&station_dir.join("station.db")).unwrap();
    let author = member.parse::<Address>().unwrap().public_key().to_bytes();
    let dtn = rrn_storage::dtn::DtnStore::new(&db);
    // A fork, if any, sits at some position below the highest seen; scan a small
    // range (the tests never build long chains).
    (0..16).any(|pos| dtn.fork_at(&author, pos).unwrap().is_some())
}

/// Runs `rrn --socket S --format json paper <args>`.
fn run_paper(socket: &str, args: &[&str]) -> serde_json::Value {
    let out = Command::new(RRN)
        .arg("--socket")
        .arg(socket)
        .arg("--format")
        .arg("json")
        .arg("paper")
        .args(args)
        .output()
        .expect("spawn rrn paper");
    assert!(
        out.status.success(),
        "rrn paper {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_default()
}

async fn charter_with_founders(h: &Harness, founders: &[&Path]) {
    let secrets: Vec<String> = founders
        .iter()
        .map(|home| hex(&member_key(home).secret_key().to_bytes()))
        .collect();
    socket_call(
        &h.client(),
        "governance_init_charter",
        serde_json::json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
    )
    .await;
}

async fn record_outbox_fork(h: &Harness, at: i64) -> String {
    let subject = Keypair::generate();
    let addr = Address::from_public_key(subject.public_key());
    for amount in [100, 200] {
        let prop = SignedProposal::sign(
            TransactionProposal::new(
                addr,
                h.station_addr.parse().unwrap(),
                amount,
                None,
                0,
                at,
                at + 100_000,
            ),
            &subject,
        );
        let entry = OutboxEntry::wrapping(addr, 0, Hash::from_bytes([0u8; 32]), &prop, at);
        let bundle = Bundle::new(
            vec![EntryEnvelope::from_signed(&SignedPayload::sign(
                entry, &subject,
            ))],
            at,
        )
        .encode();
        socket_call(
            &h.client(),
            "bundle_submit",
            serde_json::json!({ "bundle_hex": hex(&bundle) }),
        )
        .await;
    }
    let cases = socket_call(&h.client(), "equivocation_cases", serde_json::json!({})).await;
    let cases = cases["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 1, "the fork opens one case: {cases:?}");
    cases[0]["case_id"].as_str().unwrap().to_string()
}

fn seat_of<'a>(case: &'a serde_json::Value, juror: &str) -> Option<&'a serde_json::Value> {
    case["panel"]
        .as_array()
        .unwrap()
        .iter()
        .find(|seat| seat["juror"] == juror)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_juror_is_shown_the_proof_and_nobody_without_a_part_is() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (juror, juror_addr) = init_wallet(dir.path(), "j1", &h.station_addr).await;
    let (other, _) = init_wallet(dir.path(), "j2", &h.station_addr).await;
    let (third, _) = init_wallet(dir.path(), "j3", &h.station_addr).await;
    let (outsider, outsider_addr) = init_wallet(dir.path(), "o", &h.station_addr).await;
    charter_with_founders(&h, &[&juror, &other, &third]).await;
    let case_id = record_outbox_fork(&h, now_secs()).await;
    pair_and_confirm(&h, &juror, &juror_addr).await;
    pair_and_confirm(&h, &outsider, &outsider_addr).await;

    let shown = wjson(&juror, &["equivocation", "show", &case_id]).await;
    let proof = &shown["proof"][0];
    assert_eq!(proof["status"], "checked", "{shown}");
    assert_eq!(proof["position"], 0);
    let amounts: Vec<_> = proof["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| (item["amount_centi"].clone(), item["receiver"].clone()))
        .collect();
    assert_eq!(
        amounts,
        [100, 200].map(|amount| (amount.into(), h.station_addr.clone().into()))
    );

    let hidden = wjson(&outsider, &["equivocation", "show", &case_id]).await;
    assert_eq!(hidden["proof"][0]["status"], "private", "{hidden}");
    assert_eq!(hidden["proof"][0].get("items"), None);
    let refused = wfail(
        &outsider,
        Some(PASS),
        &["equivocation", "rule", &case_id, "confirm"],
    )
    .await;
    assert!(refused.contains("private"), "got: {refused}");

    // The juror reads the two records before the ballot is sent.
    let said = wsaid(&juror, &["equivocation", "rule", &case_id, "overturn"]).await;
    for part in ["1.00", "2.00", "position 0", &h.station_addr] {
        assert!(said.contains(part), "no {part:?} in: {said}");
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_wallet_jurors_decide_an_equivocation_case_without_the_operator() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home1, juror1) = init_wallet(dir.path(), "j1", &h.station_addr).await;
    let (home2, juror2) = init_wallet(dir.path(), "j2", &h.station_addr).await;
    let (home3, _) = init_wallet(dir.path(), "j3", &h.station_addr).await;
    let (outsider, outsider_addr) = init_wallet(dir.path(), "o", &h.station_addr).await;

    let stderr = wfail(
        &home1,
        Some(PASS),
        &["equivocation", "rule", &"ab".repeat(32), "overturn"],
    )
    .await;
    assert!(stderr.contains("reachable"), "got: {stderr}");
    assert_eq!(
        pending_rows(&home1, &juror1),
        0,
        "a ballot never touches the outbox"
    );

    charter_with_founders(&h, &[&home1, &home2, &home3]).await;
    let case_id = record_outbox_fork(&h, now_secs()).await;
    for (home, addr) in [
        (&home1, &juror1),
        (&home2, &juror2),
        (&outsider, &outsider_addr),
    ] {
        pair_and_confirm(&h, home, addr).await;
    }

    let listed = wjson(&home1, &["equivocation", "list"]).await;
    assert_eq!(listed["cases"][0]["case_id"], case_id.as_str());
    let before = wjson(&home1, &["equivocation", "show", &case_id]).await;
    assert_eq!(seat_of(&before, &juror1).unwrap()["verdict"], "awaiting");

    let ruled = wjson(&home1, &["equivocation", "rule", &case_id, "overturn"]).await;
    assert_eq!(
        ruled,
        serde_json::json!({ "case_id": case_id, "round": 0, "decision": "overturn" }),
        "the operator's `rule` result shape"
    );
    let one_ballot = wjson(&home2, &["equivocation", "show", &case_id]).await;
    assert_eq!(seat_of(&one_ballot, &juror1), None, "{one_ballot}");
    assert_eq!(
        seat_of(&one_ballot, &juror2).unwrap()["verdict"],
        "awaiting"
    );
    assert_eq!(one_ballot["resolution"], "pending");
    assert_eq!(
        pending_rows(&home1, &juror1),
        0,
        "a ballot never touches the outbox"
    );

    // The station refuses the ballot of a member it did not call, whatever the
    // wallet was shown.
    let stderr = wfail(
        &outsider,
        Some(PASS),
        &[
            "equivocation",
            "rule",
            &case_id,
            "confirm",
            "--without-proof",
        ],
    )
    .await;
    assert!(
        stderr.contains("juror does not hold a live seat on the panel"),
        "got: {stderr}"
    );

    wjson(&home2, &["equivocation", "rule", &case_id, "overturn"]).await;
    let decided = wjson(&home1, &["equivocation", "show", &case_id]).await;
    assert_eq!(decided["resolution"], "overturned", "{decided}");

    let stderr = wfail(&home1, Some(PASS), &["equivocation", "reseat", &case_id]).await;
    assert!(
        stderr.contains("this equivocation case cannot be re-seated right now"),
        "got: {stderr}"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_reseats_a_lapsed_equivocation_case_in_its_next_round() {
    let window = rrn_dispute::DisputeParams::default().window_seconds;
    let opened = now_secs() - window - 3_600;
    let h = Harness::start_at(false, opened).await;
    let dir = tempfile::tempdir().unwrap();
    let (home1, juror1) = init_wallet(dir.path(), "j1", &h.station_addr).await;
    let (home2, juror2) = init_wallet(dir.path(), "j2", &h.station_addr).await;
    let (home3, _) = init_wallet(dir.path(), "j3", &h.station_addr).await;
    charter_with_founders(&h, &[&home1, &home2, &home3]).await;
    let case_id = record_outbox_fork(&h, opened).await;
    h.station.clock().set(now_secs());
    pair_and_confirm(&h, &home1, &juror1).await;
    pair_and_confirm(&h, &home2, &juror2).await;

    let lapsed = wjson(&home1, &["equivocation", "show", &case_id]).await;
    assert_eq!(
        (
            &lapsed["resolution"],
            &lapsed["round"],
            &lapsed["next_reseat_round"]
        ),
        (
            &serde_json::json!("lapsed"),
            &serde_json::json!(0),
            &serde_json::json!(1)
        ),
    );

    let stderr = wfail(
        &home1,
        Some(PASS),
        &["equivocation", "rule", &case_id, "confirm"],
    )
    .await;
    assert!(
        stderr.contains(&format!("rrn wallet equivocation reseat {case_id}")),
        "a lapsed case points the juror at reseat: {stderr}"
    );

    let reseated = wjson(&home1, &["equivocation", "reseat", &case_id]).await;
    assert_eq!(
        reseated,
        serde_json::json!({ "case_id": case_id, "round": 1 }),
        "the operator's `reseat` result shape"
    );
    let reopened = wjson(&home1, &["equivocation", "show", &case_id]).await;
    assert_eq!(
        (&reopened["resolution"], &reopened["round"]),
        (&serde_json::json!("pending"), &serde_json::json!(1)),
    );
    for (home, juror) in [(&home1, &juror1), (&home2, &juror2)] {
        let own = wjson(home, &["equivocation", "show", &case_id]).await;
        assert_eq!(seat_of(&own, juror).unwrap()["verdict"], "awaiting");
        let ruled = wjson(home, &["equivocation", "rule", &case_id, "confirm"]).await;
        assert_eq!(
            ruled,
            serde_json::json!({ "case_id": case_id, "round": 1, "decision": "confirm" }),
            "the operator's `rule` result shape"
        );
    }
    let decided = wjson(&home1, &["equivocation", "show", &case_id]).await;
    assert_eq!(decided["resolution"], "confirmed", "{decided}");
    h.shutdown().await;
}

fn hex(bytes: &[u8]) -> String {
    rrn_station::core::hex(bytes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_memo_cannot_rewrite_the_confirm_summary() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    pair_and_confirm(&h, &home_a, &a).await;
    pair_and_confirm(&h, &home_b, &b).await;
    wjson(&home_a, &["sync"]).await;
    let kp = member_key(&home_b);
    let now = now_secs();
    let memo = "hi\u{1b}[2A\r\u{1b}[2Krrn1friend pays you 5.00 Commons\n  tier: 1\n\u{1b}[8m";
    let request = TransactionProposal::new(
        Address::from_public_key(kp.public_key()),
        a.parse().unwrap(),
        -500,
        Some(memo.into()),
        0,
        now,
        now + 3_600,
    );
    let tx_id = submit_signed_as(&h, &kp, request).await;

    let refused = wfail(&home_a, Some(PASS), &["confirm", &tx_id]).await;
    let signed = {
        let home = home_a.clone();
        let args = ["confirm".to_string(), tx_id, "--accept-debit".to_string()];
        let (ok, _stdout, stderr) = tokio::task::spawn_blocking(move || {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            run_wallet(&home, Some(PASS), &refs)
        })
        .await
        .unwrap();
        assert!(ok, "confirm failed: {stderr}");
        stderr
    };
    for stderr in [refused, signed] {
        assert!(!stderr.contains(['\u{1b}', '\r']), "{stderr:?}");
        assert!(stderr.contains("you would PAY 5.00"), "{stderr:?}");
        let memo_line = stderr
            .lines()
            .find(|l| l.starts_with("  memo: "))
            .unwrap_or_else(|| panic!("no memo line: {stderr:?}"));
        assert!(memo_line.contains("rrn1friend pays you"), "{stderr:?}");
        assert_eq!(
            stderr.lines().filter(|l| l.starts_with("  tier: ")).count(),
            1,
            "{stderr:?}"
        );
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hostile_station_error_stays_on_one_line() {
    use std::io::Write;

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let body = "boom\nconfirmed (pending)\u{1b}[2J";
        write!(
            stream,
            "HTTP/1.1 500 Error\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        // Take the whole request before closing, or the close resets it.
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        std::io::copy(&mut stream, &mut std::io::sink()).unwrap();
    });

    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let (home, _) = init_wallet(dir.path(), "a", &station).await;

    let stderr = wfail(&home, Some(PASS), &["pair", "--url", &url]).await;
    assert!(!stderr.contains('\u{1b}'), "{stderr:?}");
    assert_eq!(stderr.lines().count(), 1, "{stderr:?}");
    assert!(stderr.contains("boom\\nconfirmed (pending)"), "{stderr:?}");
}

/// A payer's 3.00 payment to the station, refused while they were not
/// enrolled, then delivered by a courier and confirmed by the receiver before
/// the payer next syncs. Returns the home and the transaction id.
async fn refused_then_confirmed(h: &Harness, dir: &Path) -> (PathBuf, TransactionId) {
    let (home, member) = init_wallet(dir, "w", &h.station_addr).await;
    pair_and_confirm(h, &home, &member).await;
    let who = serde_json::json!({ "address": member });
    socket_call(&h.client(), "enroll_revoke_fake", who.clone()).await;
    wjson(&home, &["pay", &h.station_addr, "3.00"]).await;
    let copy = last_record(&home).await;
    wjson(&home, &["submit"]).await;
    let again = serde_json::json!({ "address": member, "enroll_again": true });
    socket_call(&h.client(), "enroll", again).await;
    courier_delivers(h, &copy).await;
    let id = *station_ledger(h).iter().next().unwrap().0;
    let params = serde_json::json!({ "tx_id": hex(&id.to_bytes()) });
    socket_call(&h.client(), "confirm", params).await;
    (home, id)
}

/// What `show` says of the first outbox row, in text and in JSON.
async fn first_row(home: &Path) -> (String, String) {
    let json = wjson(home, &["show"]).await["rows"][0]["disposition"]
        .as_str()
        .expect("a disposition")
        .to_string();
    let text_home = home.to_path_buf();
    let (ok, stdout, stderr) =
        tokio::task::spawn_blocking(move || finish(wallet_command(&text_home, "text", &["show"])))
            .await
            .unwrap();
    assert!(ok, "{stderr}");
    let text = stdout.lines().next().unwrap_or_default().to_string();
    (json, text)
}

/// A refused payment that a courier delivered and the seller confirmed before
/// the payer's next sync: the wallet must not go on showing it only as refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_payment_first_seen_confirmed_is_not_left_shown_as_refused() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = refused_then_confirmed(&h, dir.path()).await;
    wjson(&home, &["sync"]).await;

    let show = wjson(&home, &["show"]).await;
    assert_eq!(show["refused_payments"][0]["admitted"], true, "{show}");
    assert_eq!(show["refused_payments"][0]["confirmed"], true, "{show}");
    let (json, text) = first_row(&home).await;
    for said in [json, text] {
        assert!(said.contains("confirmed; do not pay it again"), "{said}");
        assert!(!said.contains("refused ("), "{said}");
        assert!(!said.contains("waiting"), "{said}");
    }

    // The listing ends when the row goes: a later payment's receipt prunes it.
    let station = &h.station_addr;
    wjson(&home, &["pay", station, "1.00"]).await;
    wjson(&home, &["submit"]).await;
    assert_eq!(
        wjson(&home, &["status"]).await["refused_payments"],
        serde_json::json!([])
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmed_refused_payment_later_cancelled_is_reported_as_unpaid() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, id) = refused_then_confirmed(&h, dir.path()).await;
    wjson(&home, &["sync"]).await;

    // A dispute upheld against it voids it, as a jury would.
    let station_wallet = WalletContents::load_from_file(
        &h.station_data_dir().join(rrn_station::station::WALLET_FILE),
        STATION_PASS,
    )
    .unwrap();
    let db = Database::open(&h.station_data_dir().join("station.db")).unwrap();
    let mut engine = Engine::new(&db, Keypair::from_secret(station_wallet.secret_key.clone()));
    let payer = member_key(&home);
    let now = h.station.clock().now();
    let dispute = DisputeRecord {
        proposal_id: id,
        raiser: Address::from_public_key(payer.public_key()),
        reason: "nothing arrived".to_string(),
        evidence_hash: None,
        opened_at: now,
    };
    engine
        .raise_dispute(
            SignedPayload::sign(dispute, &payer),
            &SettlementConfig::uniform(3_600),
            now,
        )
        .unwrap();
    engine.uphold_dispute(&id, now).unwrap();

    let synced = home.clone();
    let (ok, _, stderr) =
        tokio::task::spawn_blocking(move || run_wallet(&synced, Some(PASS), &["sync"]))
            .await
            .unwrap();
    assert!(ok, "{stderr}");
    assert!(
        stderr.contains("paid nothing; you can pay it again"),
        "got: {stderr}"
    );
    let (json, text) = first_row(&home).await;
    for said in [json, text] {
        assert!(
            said.contains("paid nothing; you can pay it again"),
            "{said}"
        );
    }
    wjson(&home, &["pay", &h.station_addr, "3.00"]).await;
    h.shutdown().await;
}

/// `sync` stores what the station said before it prints it, so a run stopped
/// between the two still tells the member at the next `show`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sync_cut_off_before_it_reports_still_leaves_the_news() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = refused_then_confirmed(&h, dir.path()).await;

    let cut = home.clone();
    let status = tokio::task::spawn_blocking(move || {
        let mut child = wallet_command(&cut, "json", &["sync"])
            .env("RRN_WALLET_PASSPHRASE", PASS)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Nothing reads it, so the first line the command prints there kills it.
        drop(child.stderr.take());
        child.wait().unwrap()
    })
    .await
    .unwrap();
    assert!(!status.success(), "the command was cut off");

    let (json, _) = first_row(&home).await;
    assert!(json.contains("confirmed; do not pay it again"), "{json}");
    h.shutdown().await;
}
// --- a receiver delivers the spend it confirms (ADR-0042) -------------------

/// A payer holding a 5-Common certificate, and the receiver they pay offline.
struct Offline {
    h: Harness,
    dir: tempfile::TempDir,
    payer: PathBuf,
    payer_addr: String,
    receiver: PathBuf,
    receiver_addr: String,
    cert_id: String,
}

impl Offline {
    async fn new() -> Self {
        let h = Harness::start(false).await;
        let dir = tempfile::tempdir().unwrap();
        let (payer, payer_addr) = init_wallet(dir.path(), "b", &h.station_addr).await;
        let (receiver, receiver_addr) = init_wallet(dir.path(), "c", &h.station_addr).await;
        pair_and_confirm(&h, &payer, &payer_addr).await;
        pair_and_confirm(&h, &receiver, &receiver_addr).await;
        wjson(&payer, &["sync"]).await;
        wjson(&receiver, &["sync"]).await;
        let issued = wjson(&payer, &["cert", "request", "5"]).await;
        let cert_id = issued["cert_id"].as_str().unwrap().to_string();
        Self {
            h,
            dir,
            payer,
            payer_addr,
            receiver,
            receiver_addr,
            cert_id,
        }
    }

    /// Pays the receiver offline; returns the transaction id, the voucher file
    /// and what the payer was told.
    async fn pay(&self, amount: &str) -> (String, String, String) {
        let voucher = self.dir.path().join(format!("voucher-{amount}.txt"));
        let voucher = voucher.to_str().unwrap().to_string();
        let said = wsaid(
            &self.payer,
            &[
                "pay",
                &self.receiver_addr,
                amount,
                "--cert",
                &self.cert_id,
                "--voucher-out",
                &voucher,
            ],
        )
        .await;
        let rows = wjson(&self.payer, &["show", "--pending"]).await;
        let last = rows["rows"].as_array().unwrap().last().unwrap().clone();
        // A proposal's record hash is its transaction id.
        let tx_id = last["record_hash"].as_str().unwrap().to_string();
        (tx_id, voucher, said)
    }

    async fn confirm(&self, voucher: &str) -> serde_json::Value {
        wjson(&self.receiver, &["confirm", "--from", voucher]).await
    }

    fn pending(&self) -> usize {
        pending_rows(&self.receiver, &self.receiver_addr)
    }

    /// The station has `tx_id` confirmed by its receiver.
    fn confirmed(&self, tx_id: &str) -> bool {
        let id = TransactionId(Hash::from_bytes(
            rrn_station::core::unhex(tx_id).unwrap().try_into().unwrap(),
        ));
        matches!(
            station_ledger(&self.h).get(&id),
            Some(TransactionState::Confirmed { .. } | TransactionState::Settled { .. })
        )
    }

    fn payments_on_the_station(&self) -> usize {
        station_ledger(&self.h).iter().count()
    }
}

/// The pending rows of an outbox, by record hash.
async fn pending_hashes(home: &Path) -> Vec<String> {
    wjson(home, &["show", "--pending"]).await["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["record_hash"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receiver_delivers_a_withheld_cert_spend() {
    let o = Offline::new().await;
    let (tx_id, voucher, said) = o.pay("2.00").await;
    for needed in ["is paying", "ask the receiver", "time to dispute"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }

    let confirmed = o.confirm(&voucher).await;
    assert_eq!(confirmed["carried_proposal"], true);
    assert_eq!(o.pending(), 2, "the payment, then its confirmation");
    by_paper(&o.h, &o.receiver).await;
    assert!(o.confirmed(&tx_id));
    assert_eq!(o.pending(), 0);

    wjson(&o.payer, &["submit"]).await;
    assert_eq!(pending_rows(&o.payer, &o.payer_addr), 0);
    assert_eq!(o.payments_on_the_station(), 1);
    assert_eq!(refused_on_record(&o.payer).await, 0);
    o.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_spend_its_payer_delivered_first_is_one_payment() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    by_paper(&o.h, &o.payer).await;

    o.confirm(&voucher).await;
    let said = wsaid(&o.receiver, &["submit"]).await;

    assert_eq!(said, "", "the station just knows it already");
    assert!(o.confirmed(&tx_id));
    assert_eq!(o.payments_on_the_station(), 1);
    assert_eq!(o.pending(), 0);
    o.h.shutdown().await;
}

/// A station whose clock is behind refuses the spend as future-dated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carried_payment_is_not_the_receivers_own() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    let cursor = wjson(&o.receiver, &["status"]).await["nonce_cursor"].clone();
    o.confirm(&voucher).await;
    let now = o.h.station.clock().now();
    o.h.station.clock().set(now - 1_200);
    let receipt = paper_receipt(&o.h, &o.receiver).await;
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];

    let said = wsaid(&o.receiver, &apply).await;

    assert!(said.contains("refused for now"), "got: {said}");
    for unwanted in ["abandon", "do not pay", "not been paid"] {
        assert!(!said.contains(unwanted), "{unwanted:?} in: {said}");
    }
    assert_eq!(o.pending(), 2, "both are carried again");
    assert_eq!(refused_on_record(&o.receiver).await, 0);
    assert_eq!(
        wjson(&o.receiver, &["status"]).await["nonce_cursor"],
        cursor
    );
    let rows = wjson(&o.receiver, &["show", "--pending"]).await;
    assert_eq!(rows["rows"][0]["carried"], true, "{rows}");
    assert_eq!(rows["rows"][1]["carried"], false, "{rows}");
    wjson(&o.receiver, &["pay", &o.payer_addr, "0.50"]).await;

    o.h.station.clock().set(now);
    wjson(&o.receiver, &["submit"]).await;
    assert!(o.confirmed(&tx_id));
    assert_eq!(o.pending(), 0);
    o.h.shutdown().await;
}

/// The payer hid an earlier spend from the receiver, and that one arrives
/// first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overspent_certificate_tells_the_receiver_they_are_not_paid() {
    let o = Offline::new().await;
    wjson(
        &o.payer,
        &["pay", &someone_else(), "4.00", "--cert", &o.cert_id],
    )
    .await;
    let hidden = last_record(&o.payer).await;
    set_wallet_meta(&o.payer, &format!("cert_history:{}", o.cert_id), "[]");
    let (_, voucher, _) = o.pay("3.00").await;
    o.confirm(&voucher).await;
    courier_delivers(&o.h, &hidden).await;

    let said = wsaid(&o.receiver, &["submit"]).await;

    assert!(said.contains("have not been paid"), "got: {said}");
    assert!(said.contains("cert-overspent"), "got: {said}");
    assert!(!said.contains("since"), "got: {said}");
    assert!(!said.contains("refused for now"), "got: {said}");
    assert_eq!(o.pending(), 0, "the confirmation is dropped");
    let ledger = station_ledger(&o.h);
    let blamed: Vec<String> = ledger
        .equivocations()
        .map(|e| e.payload.member.to_string())
        .collect();
    assert_eq!(blamed, std::slice::from_ref(&o.payer_addr));
    o.h.shutdown().await;
}

/// `cert-expired` after the station refused for now: the receiver was in time.
/// A station clock set right again admits the payment confirmed once more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expiry_after_earlier_refusals_says_since_when_and_can_be_confirmed_again() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    let now = o.h.station.clock().now();
    o.h.station.clock().set(now - 1_200);
    by_paper(&o.h, &o.receiver).await;
    o.h.station.clock().set(now + 60 * 86_400);
    let receipt = paper_receipt(&o.h, &o.receiver).await;
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];

    let said = wsaid(&o.receiver, &apply).await;

    for needed in [
        "have not been paid",
        "cert-expired",
        "since",
        "UTC",
        "operator",
    ] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    assert!(!said.contains("window closed"), "it was in time: {said}");
    assert_eq!(o.pending(), 0);

    o.h.station.clock().set(now);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    o.confirm(&voucher).await;
    assert_eq!(o.pending(), 2);
    by_paper(&o.h, &o.receiver).await;
    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirming_again_puts_abandoned_rows_back() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    for hash in &pending_hashes(&o.receiver).await {
        wjson(&o.receiver, &["abandon", hash]).await;
    }
    assert_eq!(o.pending(), 0);

    o.confirm(&voucher).await;

    assert_eq!(o.pending(), 2);
    let rows = wjson(&o.receiver, &["show", "--all"]).await;
    assert_eq!(rows["rows"].as_array().unwrap().len(), 2, "{rows}");
    wjson(&o.receiver, &["submit"]).await;
    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

/// A station can refuse a certificate the voucher check passes, one it never
/// logged. That refusal is final and says nothing of the three that end a payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_final_refusal_keeps_the_confirmation_pending() {
    let o = Offline::new().await;
    let now = now_secs();
    // Signed by the station, but never written to its log.
    let cert = HeadroomCertificate::new(
        o.payer_addr.parse().unwrap(),
        500,
        RequestId(Hash::of(b"never admitted")),
        now,
        now + 86_400,
    );
    let cert = SignedPayload::sign(cert, &station_key(&o.h));
    let spend = TransactionProposal::new(
        o.payer_addr.parse().unwrap(),
        o.receiver_addr.parse().unwrap(),
        200,
        None,
        0,
        now,
        now + 86_400,
    )
    .with_certificate(cert.payload.cert_id);
    let tx_id = hex(&spend.id.to_bytes());
    let voucher = SpendVoucher {
        proposal: proposal_envelope(&SignedProposal::sign(spend, &member_key(&o.payer))),
        cert: encode_certificate_envelope(&cert),
    };
    let lines = paper::encode_chunks(PaperKind::SpendVoucher, &voucher.encode()).unwrap();
    let carried = o.dir.path().join("voucher.txt");
    std::fs::write(&carried, lines.join("\n") + "\n").unwrap();
    wjson(
        &o.receiver,
        &["confirm", &tx_id, "--from", carried.to_str().unwrap()],
    )
    .await;

    let said = wsaid(&o.receiver, &["submit"]).await;

    assert!(said.contains("cert-unknown"), "got: {said}");
    assert!(said.contains("operator"), "got: {said}");
    assert!(!said.contains("not been paid"), "got: {said}");
    assert!(!said.contains("abandon"), "got: {said}");
    assert_eq!(o.pending(), 1, "the confirmation");

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(
        &o.receiver,
        &["confirm", &tx_id, "--from", carried.to_str().unwrap()],
    )
    .await;
    assert_eq!(o.pending(), 2, "the old confirmation is not kept in front");
    o.h.shutdown().await;
}

/// Entries another copy of `home`'s key signed at positions `0..count`, which
/// reach the station first.
async fn another_copy_signs(h: &Harness, home: &Path, count: u64) {
    let kp = member_key(home);
    let author = Address::from_public_key(kp.public_key());
    let mut prev = Hash::from_bytes([0u8; 32]);
    let mut entries = Vec::new();
    for position in 0..count {
        let now = now_secs();
        let payment = TransactionProposal::new(
            author,
            someone_else().parse().unwrap(),
            10,
            None,
            position,
            now,
            now + 86_400,
        );
        let signed = SignedProposal::sign(payment, &kp);
        let entry = OutboxEntry::wrapping(author, position, prev, &signed, now);
        prev = entry.entry_hash();
        entries.push(EntryEnvelope::from_signed(&SignedPayload::sign(entry, &kp)));
    }
    let bytes = Bundle::new(entries, now_secs()).encode();
    socket_call(
        &h.client(),
        "bundle_submit",
        serde_json::json!({ "bundle_hex": hex(&bytes) }),
    )
    .await;
}

fn equivocations(h: &Harness) -> usize {
    station_ledger(h).equivocations().count()
}

/// After a re-anchor, the old entries sit where the other copy signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirming_again_after_a_re_anchor_forks_nothing() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    another_copy_signs(&o.h, &o.receiver, 3).await;
    wjson(&o.receiver, &["sync"]).await;
    let synced = wjson(&o.receiver, &["sync"]).await;
    assert_eq!(synced["reanchored"], true, "{synced}");
    for hash in &pending_hashes(&o.receiver).await {
        wjson(&o.receiver, &["abandon", hash]).await;
    }

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    o.confirm(&voucher).await;
    wjson(&o.receiver, &["submit"]).await;

    assert_eq!(equivocations(&o.h), 0);
    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

/// Until `sync` re-anchors, a new entry could sit where the other copy signed
/// too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forked_payment_is_carried_anew_only_after_a_re_anchor() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    another_copy_signs(&o.h, &o.receiver, 6).await;
    o.confirm(&voucher).await;
    let said = wsaid(&o.receiver, &["submit"]).await;
    assert!(said.contains("rrn wallet sync"), "got: {said}");
    // The station has no payment to confirm by id: only the voucher works, and
    // only after a re-anchor.
    for needed in ["with `--from`", "refused again", "ask the payer"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    let recorded = equivocations(&o.h);

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    o.confirm(&voucher).await;
    let said = wsaid(&o.receiver, &["submit"]).await;
    assert!(said.contains("rrn wallet sync"), "said again: {said:?}");
    assert_eq!(equivocations(&o.h), recorded);

    wjson(&o.receiver, &["sync"]).await;
    wjson(&o.receiver, &["sync"]).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    o.confirm(&voucher).await;
    // The station's queued copy of the refusal is of the old entry.
    let said = wsaid(&o.receiver, &["sync"]).await;
    assert!(!said.contains("outbox-fork"), "got: {said}");
    wjson(&o.receiver, &["submit"]).await;

    assert!(o.confirmed(&tx_id));
    assert_eq!(equivocations(&o.h), recorded);
    o.h.shutdown().await;
}

/// One receipt can both kill a payment and refuse its confirmation as a fork.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forked_confirmation_of_a_dead_payment_is_not_said_to_confirm_again() {
    let o = Offline::new().await;
    // A confirmation still waiting for its payment keeps the later rows listed.
    let earlier = wjson(&o.payer, &["pay", &o.receiver_addr, "1.00"]).await;
    let earlier = earlier["tx_id"].as_str().unwrap();
    let note = note_from(&o.payer, earlier, &o.dir.path().join("note.txt")).await;
    wjson(&o.receiver, &["confirm", "--from", &note, "--unbacked"]).await;
    let (_, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    // Another copy signed at the confirmation's position, not the payment's.
    seed_outbox_chain(&o.h, &member_key(&o.receiver), 2..3).await;
    let now = o.h.station.clock().now();
    o.h.station.clock().set(now + 60 * 86_400);
    let receipt = paper_receipt(&o.h, &o.receiver).await;
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];

    let said = wsaid(&o.receiver, &apply).await;

    assert!(said.contains("have not been paid"), "got: {said}");
    assert!(!said.contains("rrn wallet confirm"), "got: {said}");

    // Confirming again puts both back, and the same receipt is read again.
    o.confirm(&voucher).await;
    let said = wsaid(&o.receiver, &apply).await;
    assert!(!said.contains("rrn wallet confirm"), "got: {said}");
    o.h.shutdown().await;
}

/// The station queues its receipt too, so a `sync` reads it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_already_read_does_not_undo_confirming_again() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    let now = o.h.station.clock().now();
    o.h.station.clock().set(now + 60 * 86_400);
    let receipt = paper_receipt(&o.h, &o.receiver).await;
    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    let said = wsaid(&o.receiver, &apply).await;
    assert!(said.contains("window closed"), "got: {said}");
    o.h.station.clock().set(now);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    o.confirm(&voucher).await;

    let said = wsaid(&o.receiver, &apply).await;

    assert_eq!(said, "");
    assert_eq!(o.pending(), 2);
    by_paper(&o.h, &o.receiver).await;
    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

/// Writes `home`'s pending records to a folder, as `export` does; returns the
/// sheet id and the sealed delivery.
async fn exported(home: &Path, folder: &Path) -> (String, Vec<u8>) {
    let out = folder.to_str().unwrap();
    let written = wjson(home, &["export", "bundle", "--out", out]).await;
    let bytes = std::fs::read(written["path"].as_str().unwrap()).unwrap();
    (written["sheet"].as_str().unwrap().to_string(), bytes)
}

async fn courier_submits(h: &Harness, delivery: &[u8]) -> serde_json::Value {
    let params = serde_json::json!({ "delivery_hex": hex(delivery) });
    socket_call(&h.client(), "delivery_submit", params).await
}

fn opened(h: &Harness, delivery: &[u8]) -> Bundle {
    let wallet = h._dir.path().join(WALLET_FILE);
    let station = WalletContents::load_from_file(&wallet, STATION_PASS).unwrap();
    let delivery = SealedDelivery::parse(delivery.to_vec()).unwrap();
    delivery.open(&station.secret_key).unwrap().bundle
}

/// The first sealed answer in a station's reply, written to `file`.
fn answer_file(reply: &serde_json::Value, file: &Path) -> String {
    std::fs::write(file, reply["answers_hex"][0].as_str().unwrap()).unwrap();
    file.to_str().unwrap().to_string()
}

/// A carried receipt names no record to whoever carries it, and only the member
/// it answers can apply it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carried_receipt_opens_only_for_its_member() {
    let o = Offline::new().await;
    let paid = wjson(&o.payer, &["pay", &o.receiver_addr, "1.00"]).await;
    let record = paid["tx_id"].as_str().unwrap().to_string();
    let (sheet, bundle) = exported(&o.payer, &o.dir.path().join("sheets")).await;
    let bundle_file = o.dir.path().join("sheets").join("scanned.txt");
    let lines = paper::encode_chunks(PaperKind::Bundle, &bundle).unwrap();
    std::fs::write(&bundle_file, lines.join("\n")).unwrap();
    let back = o.dir.path().join("back");
    let socket = o.h.socket.to_str().unwrap();
    run_paper(
        socket,
        &[
            "ingest",
            "--in",
            bundle_file.to_str().unwrap(),
            "--out",
            back.to_str().unwrap(),
        ],
    );
    let receipts = back.join("receipts.txt");
    let receipts = receipts.to_str().unwrap();

    let carried = voucher_bytes(receipts);
    let needle = rrn_station::core::unhex(&record).unwrap();
    assert!(!carried.windows(32).any(|w| w == needle));
    let shown = run_paper("unused", &["show", "--in", receipts]);
    assert_eq!(shown["payloads"][0]["kind"], "sealed-receipt", "{shown}");
    assert_eq!(shown["payloads"][0]["answers_sheet"], sheet, "{shown}");
    assert!(shown["payloads"][0].get("outcomes").is_none(), "{shown}");

    let apply = ["receipts", "apply", "--in", receipts];
    let said = wsaid(&o.receiver, &apply).await;
    assert!(said.contains("for another member"), "got: {said}");
    assert_eq!(wjson(&o.receiver, &apply).await["applied"], 0);
    assert_eq!(wjson(&o.payer, &apply).await["applied"], 1);
    o.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_stations_answer_does_not_hold_back_the_rest() {
    let o = Offline::new().await;
    wjson(&o.payer, &["pay", &o.receiver_addr, "1.00"]).await;
    let (_, delivery) = exported(&o.payer, &o.dir.path().join("sheets")).await;
    let reply = courier_submits(&o.h, &delivery).await;

    let elsewhere = Keypair::generate();
    let receipt = SignedReceipt::sign(
        DeliveryReceipt {
            station: Address::from_public_key(elsewhere.public_key()),
            outcomes: Vec::new(),
            received_at: now_secs(),
        },
        &elsewhere,
    );
    let member = member_key(&o.payer).public_key();
    let theirs = SealedAnswer::seal(&receipt, &member, None).unwrap();
    // And one for this member that holds no receipt at all.
    let mut junk = vec![ANSWER_FIRST_BYTE];
    junk.extend_from_slice(&[0; 32]);
    let boxed = rrn_identity::sealed::seal(&member, &[1, 0x80], ANSWER_CONTEXT).unwrap();
    junk.extend_from_slice(&boxed.to_bytes());
    let file = o.dir.path().join("all.txt");
    let mine = reply["answers_hex"][0].as_str().unwrap();
    let lines = [hex(&junk), hex(theirs.as_bytes()), mine.to_string()];
    std::fs::write(&file, lines.join("\n")).unwrap();

    let args = ["receipts", "apply", "--in", file.to_str().unwrap()];
    let said = wfail(&o.payer, Some(PASS), &args).await;
    assert!(said.contains("not signed by the pinned station"), "{said}");
    assert_eq!(pending_rows(&o.payer, &o.payer_addr), 0);
    o.h.shutdown().await;
}

/// A plain receipt is refused, and the record it answers stays pending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_receipt_is_not_applied() {
    let o = Offline::new().await;
    wjson(&o.payer, &["pay", &o.receiver_addr, "1.00"]).await;
    let (_, bundle) = exported(&o.payer, &o.dir.path().join("sheets")).await;
    let reply = courier_submits(&o.h, &bundle).await;
    let file = o.dir.path().join("plain.txt");
    std::fs::write(&file, reply["receipt_hex"].as_str().unwrap()).unwrap();

    let args = ["receipts", "apply", "--in", file.to_str().unwrap()];
    let refused = wfail(&o.payer, Some(PASS), &args).await;

    assert!(refused.contains("not sealed"), "got: {refused}");
    assert_eq!(pending_rows(&o.payer, &o.payer_addr), 1);
    o.h.shutdown().await;
}

/// A member whose sheets never arrived is told which have had no answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_lists_a_sheet_until_its_records_are_answered() {
    let o = Offline::new().await;
    wjson(&o.payer, &["pay", &o.receiver_addr, "1.00"]).await;
    let (sheet, bundle) = exported(&o.payer, &o.dir.path().join("sheets")).await;

    let listed = wjson(&o.payer, &["status"]).await["unanswered_sheets"].clone();
    assert_eq!(listed[0]["sheet"], sheet, "{listed}");
    assert_eq!(listed[0]["records"], 1, "{listed}");
    assert!(listed[0]["written_at"].as_i64().is_some(), "{listed}");

    let reply = courier_submits(&o.h, &bundle).await;
    let answer = answer_file(&reply, &o.dir.path().join("answer.txt"));
    wjson(&o.payer, &["receipts", "apply", "--in", &answer]).await;

    let listed = wjson(&o.payer, &["status"]).await["unanswered_sheets"].clone();
    assert_eq!(listed, serde_json::json!([]));
    o.h.shutdown().await;
}

/// A record the station has refused for now goes out again on a later sheet,
/// which is listed until an answer to that sheet is read. Reading the older
/// answer again changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_sheet_of_a_refused_record_is_listed_until_it_is_answered() {
    let o = Offline::new().await;
    let paid = wjson(&o.payer, &["pay", &o.receiver_addr, "1.00"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap();
    let note = note_from(&o.payer, tx_id, &o.dir.path().join("note.txt")).await;
    wjson(&o.receiver, &["confirm", "--from", &note, "--unbacked"]).await;
    let (first, bundle) = exported(&o.receiver, &o.dir.path().join("first")).await;
    // The payer has not delivered, so the confirmation is refused for now.
    let reply = courier_submits(&o.h, &bundle).await;
    let early = answer_file(&reply, &o.dir.path().join("early.txt"));
    let apply_early = ["receipts", "apply", "--in", &early];
    wjson(&o.receiver, &apply_early).await;
    let listed = || async {
        wjson(&o.receiver, &["status"]).await["unanswered_sheets"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["sheet"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(listed().await, Vec::<String>::new(), "{first} was answered");

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    let (second, bundle) = exported(&o.receiver, &o.dir.path().join("second")).await;
    // The same bytes if written within one second, listed once; else another.
    let (again, _) = exported(&o.receiver, &o.dir.path().join("second-again")).await;
    wjson(&o.receiver, &apply_early).await;
    let mut written = vec![second.clone(), again.clone()];
    written.dedup();
    assert_eq!(listed().await, written);

    let reply = courier_submits(&o.h, &bundle).await;
    let late = answer_file(&reply, &o.dir.path().join("late.txt"));
    wjson(&o.receiver, &["receipts", "apply", "--in", &late]).await;
    written.retain(|sheet| *sheet != second);
    assert_eq!(listed().await, written);
    o.h.shutdown().await;
}

/// A receipt is the same one however it arrives: sealed, sealed again, or over
/// the paired channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_read_sealed_twice_and_over_the_channel_is_read_once() {
    let o = Offline::new().await;
    let (_, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    let now = o.h.station.clock().now();
    o.h.station.clock().set(now + 60 * 86_400);
    let (_, bundle) = exported(&o.receiver, &o.dir.path().join("sheets")).await;
    let first = courier_submits(&o.h, &bundle).await;
    let second = courier_submits(&o.h, &bundle).await;
    assert_eq!(first["receipt_hex"], second["receipt_hex"]);
    assert_ne!(first["answers_hex"][0], second["answers_hex"][0]);
    let first = answer_file(&first, &o.dir.path().join("first.txt"));
    let second = answer_file(&second, &o.dir.path().join("second.txt"));
    let said = wsaid(&o.receiver, &["receipts", "apply", "--in", &first]).await;
    assert!(said.contains("window closed"), "got: {said}");
    o.h.station.clock().set(now);
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    o.confirm(&voucher).await;

    let said = wsaid(&o.receiver, &["receipts", "apply", "--in", &second]).await;
    assert_eq!(said, "");
    let said = wsaid(&o.receiver, &["sync"]).await;
    assert!(!said.contains("not been paid"), "got: {said}");
    assert_eq!(o.pending(), 2);
    o.h.shutdown().await;
}

/// An answer to a delivery this wallet did not write may be about another
/// copy's records. The wallet says so, and does with it what it always does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_answering_an_unknown_delivery_says_so() {
    let o = Offline::new().await;
    wjson(&o.payer, &["pay", &o.receiver_addr, "30.00"]).await;
    let (_, bundle) = exported(&o.payer, &o.dir.path().join("sheets")).await;
    let mut other = opened(&o.h, &bundle);
    other.assembled_at += 1;
    let own = courier_submits(&o.h, &bundle).await;
    let own = answer_file(&own, &o.dir.path().join("own.txt"));
    let params = serde_json::json!({ "bundle_hex": hex(&other.encode()) });
    let stray = socket_call(&o.h.client(), "bundle_submit", params).await;
    let stray = answer_file(&stray, &o.dir.path().join("stray.txt"));

    let said = wsaid(&o.payer, &["receipts", "apply", "--in", &stray]).await;
    assert!(said.contains("no record of writing"), "got: {said}");
    assert_eq!(pending_rows(&o.payer, &o.payer_addr), 0, "still applied");

    let said = wsaid(&o.payer, &["receipts", "apply", "--in", &own]).await;
    assert!(!said.contains("no record of writing"), "got: {said}");
    o.h.shutdown().await;
}

/// A refusal read after the station took the payment does not drop its
/// confirmation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_refusal_of_an_admitted_payment_says_nothing() {
    let o = Offline::new().await;
    // An older confirmation that stays pending, so the payment's row is kept.
    let unsent = wjson(&o.payer, &["pay", &o.receiver_addr, "0.10"]).await;
    let unsent = unsent["tx_id"].as_str().unwrap();
    let note = note_from(&o.payer, unsent, &o.dir.path().join("note.txt")).await;
    wjson(&o.receiver, &["confirm", "--from", &note, "--unbacked"]).await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    let now = o.h.station.clock().now();
    o.h.station.clock().set(now + 60 * 86_400);
    let receipt = paper_receipt(&o.h, &o.receiver).await;
    o.h.station.clock().set(now);
    wjson(&o.receiver, &["submit", "--max-entries", "2"]).await;
    let pending = o.pending();

    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    let said = wsaid(&o.receiver, &apply).await;

    assert!(!said.contains("not been paid"), "got: {said}");
    assert_eq!(o.pending(), pending);
    wjson(&o.receiver, &["submit"]).await;
    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

/// The station's signing key.
fn station_key(h: &Harness) -> Keypair {
    let path = h._dir.path().join("wallet.rrnwallet");
    let wallet = WalletContents::load_from_file(&path, STATION_PASS).unwrap();
    Keypair::from_secret(wallet.secret_key.clone())
}

/// A certificate-backed spend of `amount_centi` the payer signed in the
/// certificate's last hour, as the voucher file they would have handed over.
/// The certificate was issued at `issued`, on the station's clock.
fn voucher_from_the_past(
    h: &Harness,
    payer: &Keypair,
    receiver: &str,
    amount_centi: i64,
    issued: i64,
    path: &Path,
) -> String {
    let payer_addr = Address::from_public_key(payer.public_key());
    let db = Database::open(&h._dir.path().join("station.db")).unwrap();
    let station = station_key(h);
    let request = CertificateRequest::new(payer_addr, 500, 0, issued);
    let cert = Engine::new(&db, station)
        .submit_certificate_request(SignedCertificateRequest::sign(request, payer), issued)
        .unwrap();
    let spend = TransactionProposal::new(
        payer_addr,
        receiver.parse().unwrap(),
        amount_centi,
        None,
        1,
        cert.payload.expires_at - 3_600,
        cert.payload.expires_at,
    )
    .with_certificate(cert.payload.cert_id);
    let tx_id = hex(&spend.id.to_bytes());
    let signed = SignedProposal::sign(spend, payer);
    let voucher = SpendVoucher {
        proposal: proposal_envelope(&signed),
        cert: encode_certificate_envelope(&cert),
    };
    let lines = paper::encode_chunks(PaperKind::SpendVoucher, &voucher.encode()).unwrap();
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
    tx_id
}

/// The station takes a certificate-backed spend for a delivery grace past the
/// certificate's expiry, which no wallet holds, so the receiver can still
/// confirm a voucher they first see after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_voucher_first_seen_after_its_certificate_expired_is_confirmed_with_a_warning() {
    let now = now_secs();
    let issued = now - DEFAULT_CERT_VALIDITY_SECS - 86_400;
    let h = Harness::start_at(false, issued).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let (receiver, receiver_addr) = init_wallet(dir.path(), "c", &h.station_addr).await;
    socket_call(
        &h.client(),
        "enroll",
        serde_json::json!({ "address": payer_addr }),
    )
    .await;
    let voucher = dir.path().join("voucher.txt");
    let tx_id = voucher_from_the_past(
        &h,
        &member_key(&payer),
        &receiver_addr,
        200,
        issued,
        &voucher,
    );
    h.station.clock().set(now);
    pair_and_confirm(&h, &receiver, &receiver_addr).await;
    wjson(&receiver, &["sync"]).await;

    let said = wsaid(&receiver, &["confirm", "--from", voucher.to_str().unwrap()]).await;

    for needed in ["expired", "may refuse", "not paid until", "receipt"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    assert_eq!(pending_rows(&receiver, &receiver_addr), 2);
    wjson(&receiver, &["submit"]).await;
    let id = TransactionId(Hash::from_bytes(
        rrn_station::core::unhex(&tx_id)
            .unwrap()
            .try_into()
            .unwrap(),
    ));
    assert!(matches!(
        station_ledger(&h).get(&id),
        Some(TransactionState::Confirmed { .. } | TransactionState::Settled { .. })
    ));
    h.shutdown().await;
}

/// An expired certificate excuses the expiry only: the voucher's other checks
/// still run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_voucher_over_its_cap_is_still_refused() {
    let now = now_secs();
    let issued = now - DEFAULT_CERT_VALIDITY_SECS - 86_400;
    let h = Harness::start_at(false, issued).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "b", &h.station_addr).await;
    let (receiver, receiver_addr) = init_wallet(dir.path(), "c", &h.station_addr).await;
    socket_call(
        &h.client(),
        "enroll",
        serde_json::json!({ "address": payer_addr }),
    )
    .await;
    let voucher = dir.path().join("voucher.txt");
    voucher_from_the_past(
        &h,
        &member_key(&payer),
        &receiver_addr,
        600,
        issued,
        &voucher,
    );

    let stderr = wfail(
        &receiver,
        Some(PASS),
        &["confirm", "--from", voucher.to_str().unwrap()],
    )
    .await;

    assert!(stderr.contains("refused (overspent)"), "got: {stderr}");
    assert_eq!(pending_rows(&receiver, &receiver_addr), 0);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirmation_refused_as_a_fork_says_what_to_do() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home_a, a) = init_wallet(dir.path(), "a", &h.station_addr).await;
    let (home_b, b) = init_wallet(dir.path(), "b", &h.station_addr).await;
    pair_and_confirm(&h, &home_a, &a).await;
    pair_and_confirm(&h, &home_b, &b).await;
    wjson(&home_a, &["sync"]).await;
    wjson(&home_b, &["sync"]).await;
    let paid = wjson(&home_a, &["pay", &b, "1.00"]).await;
    let tx_id = paid["tx_id"].as_str().unwrap().to_string();
    wjson(&home_a, &["submit"]).await;
    wjson(&home_b, &["confirm", &tx_id]).await;
    // Another copy of B's key signed at the position that confirmation holds,
    // and once past it.
    seed_outbox_chain(&h, &member_key(&home_b), 0..2).await;

    let said = wsaid(&home_b, &["submit"]).await;

    let confirm_again = format!("rrn wallet confirm {tx_id}");
    for needed in [
        "outbox-fork",
        "another copy of your key",
        "rrn wallet sync",
        &confirm_again,
        "the other copy",
    ] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    assert_eq!(pending_rows(&home_b, &b), 0);

    wjson(&home_b, &["sync"]).await;
    let behind = wjson(&home_b, &["status"]).await;
    assert_eq!(behind["unknown_reason"], "behind-station", "{behind}");
    wjson(&home_b, &["sync"]).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(&home_b, &["confirm", &tx_id]).await;
    wjson(&home_b, &["submit"]).await;
    let id = TransactionId(Hash::from_bytes(
        rrn_station::core::unhex(&tx_id)
            .unwrap()
            .try_into()
            .unwrap(),
    ));
    assert!(matches!(
        station_ledger(&h).get(&id),
        Some(TransactionState::Confirmed { .. } | TransactionState::Settled { .. })
    ));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_confirmation_refused_as_a_fork_is_not_retried() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    let confirm = ["confirm", &request, "--accept-debit"];
    wjson(&home, &confirm).await;
    another_copy_signs(&h, &home, 2).await;

    let said = wsaid(&home, &["submit"]).await;

    let confirm_again = format!("rrn wallet confirm {request} --accept-debit");
    for needed in ["outbox-fork", "another copy of your key", &confirm_again] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    assert_eq!(pending_rows(&home, &member), 0, "nothing left to retry");
    let stderr = wfail(&home, Some(PASS), &["pay", &seller, "5.00"]).await;
    assert!(stderr.contains("not signed"), "got: {stderr}");

    wjson(&home, &["sync"]).await;
    wjson(&home, &["sync"]).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(&home, &confirm).await;
    wjson(&home, &["submit"]).await;
    let id = TransactionId(Hash::from_bytes(
        rrn_station::core::unhex(&request)
            .unwrap()
            .try_into()
            .unwrap(),
    ));
    assert!(matches!(
        station_ledger(&h).get(&id),
        Some(TransactionState::Confirmed { .. } | TransactionState::Settled { .. })
    ));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carried_entry_refused_as_a_fork_is_kept_and_not_sent_again() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    another_copy_signs(&o.h, &o.receiver, 1).await;
    o.confirm(&voucher).await;
    let said = wsaid(&o.receiver, &["submit"]).await;
    assert!(said.contains("not sent again"), "got: {said}");
    assert_eq!(o.pending(), 2, "the payment and its confirmation are kept");

    let said = wsaid(&o.receiver, &["submit"]).await;

    assert!(!said.contains("outbox-fork"), "got: {said}");
    let listed = wjson(&o.receiver, &["show", "--pending"]).await;
    assert!(listed.to_string().contains("outbox-fork"), "got: {listed}");
    wjson(&o.payer, &["submit"]).await;
    wjson(&o.receiver, &["submit"]).await;
    assert!(o.confirmed(&tx_id));
    let stderr = wfail(&o.receiver, Some(PASS), &["submit"]).await;
    assert!(stderr.contains("not sent again"), "got: {stderr}");
    o.h.shutdown().await;
}

/// A receipt names a record, not the entry it refused, so a slow courier's
/// answer can arrive after the record moved to a new entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_fork_refusal_of_an_old_entry_does_not_stop_the_new_one() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    another_copy_signs(&o.h, &o.receiver, 6).await;
    o.confirm(&voucher).await;
    // The payment alone, so its answer is a receipt of its own.
    let slow = o.dir.path().join("slow");
    let out = slow.to_str().unwrap();
    let args = ["export", "bundle", "--out", out, "--max-entries", "1"];
    let written = wjson(&o.receiver, &args).await;
    by_paper(&o.h, &o.receiver).await;
    wjson(&o.receiver, &["sync"]).await;
    wjson(&o.receiver, &["sync"]).await;
    o.confirm(&voucher).await;

    let bytes = std::fs::read(written["path"].as_str().unwrap()).unwrap();
    let late = courier_submits(&o.h, &bytes).await;
    let receipt = slow.join("receipt.txt");
    std::fs::write(&receipt, late["answers_hex"][0].as_str().unwrap()).unwrap();
    wjson(
        &o.receiver,
        &["receipts", "apply", "--in", receipt.to_str().unwrap()],
    )
    .await;
    wjson(&o.receiver, &["submit"]).await;

    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forked_confirmation_says_to_check_before_confirming_again() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let (seller_home, seller) = init_wallet(dir.path(), "s", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    pair_and_confirm(&h, &seller_home, &seller).await;
    wjson(&home, &["sync"]).await;
    let request = submit_hand_signed(&h, &seller_home, &member, -500).await;
    let confirm = ["confirm", &request, "--accept-debit"];
    wjson(&home, &confirm).await;
    another_copy_signs(&h, &home, 2).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["sync"]).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(&home, &confirm).await;

    let said = wsaid(&home, &["submit"]).await;

    // Only after checking that it is still unconfirmed.
    let check = said.find("do not confirm it again");
    let confirm_again = said.find("rrn wallet confirm");
    assert!(check.is_some() && check < confirm_again, "got: {said}");
    h.shutdown().await;
}

/// Two copies of a key that confirm one payment in the same second sign the
/// same record. A receipt names only the record, so the station's refusal of the
/// other copy's entry reads as a refusal of this one's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_refusal_of_an_identical_confirmation_does_not_stop_this_one() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    let kp = member_key(&o.receiver);
    let now = now_secs();
    // The other copy signed something else at position 5, then the same
    // confirmation there, which the station refuses.
    let mut same = last_record(&o.receiver).await;
    same.position = 5;
    let payment = TransactionProposal::new(
        same.author,
        someone_else().parse().unwrap(),
        10,
        None,
        0,
        now,
        now + 86_400,
    );
    let signed = SignedProposal::sign(payment, &kp);
    let first = OutboxEntry::wrapping(same.author, 5, same.prev_hash, &signed, now);
    let entries = [first, same]
        .map(|e| EntryEnvelope::from_signed(&SignedPayload::sign(e, &kp)))
        .to_vec();
    let answered = socket_call(
        &o.h.client(),
        "bundle_submit",
        serde_json::json!({ "bundle_hex": hex(&Bundle::new(entries, now).encode()) }),
    )
    .await;
    let receipt = o.dir.path().join("the-other-copys.txt");
    std::fs::write(&receipt, answered["answers_hex"][0].as_str().unwrap()).unwrap();
    wjson(
        &o.receiver,
        &["receipts", "apply", "--in", receipt.to_str().unwrap()],
    )
    .await;

    wjson(&o.receiver, &["submit"]).await;

    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

/// A receiver whose confirmation really did fork, against a copy that signed at
/// `positions` first, and who has just applied the courier's receipt saying so.
struct ForkedByCourier {
    o: Offline,
    tx_id: String,
    voucher: String,
    said: String,
}

impl ForkedByCourier {
    async fn new(positions: u64) -> Self {
        let o = Offline::new().await;
        let (tx_id, voucher, _) = o.pay("2.00").await;
        o.confirm(&voucher).await;
        another_copy_signs(&o.h, &o.receiver, positions).await;
        let (_, bytes) = exported(&o.receiver, &o.dir.path().join("courier")).await;
        let answered = courier_submits(&o.h, &bytes).await;
        let receipt = o.dir.path().join("carried-back.txt");
        std::fs::write(&receipt, answered["answers_hex"][0].as_str().unwrap()).unwrap();
        let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
        let said = wsaid(&o.receiver, &apply).await;
        Self {
            o,
            tx_id,
            voucher,
            said,
        }
    }

    fn confirmation(shown: &serde_json::Value) -> String {
        shown["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["record_kind"] == "rrn.tx.confirmation")
            .and_then(|r| r["record_hash"].as_str())
            .expect("the confirmation is pending")
            .to_string()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carried_fork_refusal_is_settled_by_one_more_submit() {
    let forked = ForkedByCourier::new(2).await;
    assert!(forked.said.contains("rrn wallet submit"), "{}", forked.said);
    let recorded = equivocations(&forked.o.h);

    let said = wsaid(&forked.o.receiver, &["submit"]).await;

    assert!(
        said.contains("did not take this confirmation"),
        "got: {said}"
    );
    assert_eq!(equivocations(&forked.o.h), recorded);
    forked.o.h.shutdown().await;
}

/// The message's way out where `sync` warns that this copy cannot sign: abandon
/// the confirmation and confirm from the other copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forked_confirmation_on_a_copy_that_cannot_sign_is_confirmed_from_the_other() {
    let forked = ForkedByCourier::new(2).await;
    let o = &forked.o;
    let recorded = equivocations(&o.h);
    let confirmation =
        ForkedByCourier::confirmation(&wjson(&o.receiver, &["show", "--pending"]).await);

    let synced = wjson(&o.receiver, &["sync"]).await;
    assert!(
        synced["blocked"].to_string().contains("another copy"),
        "{synced}"
    );
    wjson(&o.receiver, &["abandon", &confirmation]).await;
    let other = o.dir.path().join("other-machine").join("c");
    restore_wallet(&o.h, &other, &o.receiver.join("member.rrnwallet")).await;
    pair_and_confirm(&o.h, &other, &o.receiver_addr).await;
    wjson(&other, &["sync"]).await;
    wjson(&other, &["confirm", "--from", &forked.voucher]).await;
    wjson(&other, &["submit"]).await;

    assert!(o.confirmed(&forked.tx_id));
    assert_eq!(equivocations(&o.h), recorded);
    forked.o.h.shutdown().await;
}

/// The message's way out where `sync` re-anchors and lists the confirmation:
/// abandon it and confirm again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forked_confirmation_sync_lists_is_abandoned_and_confirmed_again() {
    let forked = ForkedByCourier::new(3).await;
    let receiver = &forked.o.receiver;
    let recorded = equivocations(&forked.o.h);
    let confirmation =
        ForkedByCourier::confirmation(&wjson(receiver, &["show", "--pending"]).await);

    // The first `sync` asks for a second, which re-anchors.
    wjson(receiver, &["sync"]).await;
    let synced = wjson(receiver, &["sync"]).await;
    let listed = synced["pending_below_anchor"].to_string();
    assert!(listed.contains(&confirmation), "{synced}");
    wjson(receiver, &["abandon", &confirmation]).await;
    forked.o.confirm(&forked.voucher).await;
    wjson(receiver, &["submit"]).await;

    assert!(forked.o.confirmed(&forked.tx_id));
    assert_eq!(equivocations(&forked.o.h), recorded);
    forked.o.h.shutdown().await;
}

/// Both copies of a wallet read the station's queued answers, so one reads the
/// other's refusal of a payment they both carry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_refusal_of_the_other_copys_entry_does_not_stop_this_one() {
    let o = Offline::new().await;
    let (tx_id, voucher, _) = o.pay("2.00").await;
    another_copy_signs(&o.h, &o.receiver, 2).await;
    let second = o.dir.path().join("other-machine").join("c");
    restore_wallet(&o.h, &second, &o.receiver.join("member.rrnwallet")).await;
    pair_and_confirm(&o.h, &second, &o.receiver_addr).await;
    wjson(&second, &["sync"]).await;
    o.confirm(&voucher).await;
    wjson(&o.receiver, &["submit"]).await;

    // Signed in a later second, so the two confirmations differ.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    wjson(&second, &["confirm", "--from", &voucher]).await;
    wjson(&second, &["sync"]).await;
    wjson(&second, &["submit"]).await;

    assert!(o.confirmed(&tx_id));
    o.h.shutdown().await;
}

/// Whether `said` warns of an open payment with `memo`.
fn warned_of(said: &str, amount: &str, memo: &str) -> bool {
    said.lines()
        .any(|line| line.starts_with("warning:") && line.contains(amount) && line.contains(memo))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paying_again_says_what_is_still_open_until_it_is_confirmed() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "p", &h.station_addr).await;
    let (receiver, receiver_addr) = init_wallet(dir.path(), "r", &h.station_addr).await;
    pair_and_confirm(&h, &payer, &payer_addr).await;
    pair_and_confirm(&h, &receiver, &receiver_addr).await;
    wjson(&payer, &["sync"]).await;
    wjson(&receiver, &["sync"]).await;
    let pay = |memo: &'static str| ["pay", &receiver_addr, "2.00", "--memo", memo];

    let said = wsaid(&payer, &pay("eggs")).await;
    assert!(!said.contains("warning:"), "nothing is open yet: {said}");
    let tx = pending_hashes(&payer).await.remove(0);

    // Held here, not delivered.
    let said = wsaid(&payer, &pay("bread")).await;
    assert!(warned_of(&said, "2.00 Commons", "eggs"), "{said}");
    let elsewhere = ["pay", &someone_else(), "1.00"];
    assert!(!wsaid(&payer, &elsewhere).await.contains("warning:"));

    // Delivered, not confirmed, and no sync since.
    wjson(&payer, &["submit"]).await;
    let said = wsaid(&payer, &pay("milk")).await;
    assert!(warned_of(&said, "2.00 Commons", "eggs"), "{said}");
    assert!(warned_of(&said, "2.00 Commons", "bread"), "{said}");
    wjson(&payer, &["submit"]).await;

    wjson(&receiver, &["confirm", &tx]).await;
    wjson(&receiver, &["submit"]).await;
    wjson(&payer, &["sync"]).await;
    let said = wsaid(&payer, &pay("honey")).await;
    assert!(!said.contains("eggs"), "it was confirmed: {said}");
    assert!(warned_of(&said, "2.00 Commons", "bread"), "{said}");
    h.shutdown().await;
}

/// A script that stopped reading standard error must not see a signed payment
/// fail: it would pay again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_warning_nobody_reads_does_not_fail_the_payment() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, _) = init_wallet(dir.path(), "p", &h.station_addr).await;
    let pay = ["pay", &someone_else(), "2.00"];
    wjson(&payer, &pay).await;

    let mut command = wallet_command(&payer, "json", &pay);
    command
        .env("RRN_WALLET_PASSPHRASE", PASS)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    drop(child.stderr.take());
    let out = child.wait_with_output().unwrap();

    assert!(out.status.success(), "{:?}", out.status);
    assert!(String::from_utf8_lossy(&out.stdout).contains("tx_id"));
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_list_stops_nothing_and_sync_rebuilds_it() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "p", &h.station_addr).await;
    pair_and_confirm(&h, &payer, &payer_addr).await;
    wjson(&payer, &["sync"]).await;
    let receiver = someone_else();
    wjson(&payer, &["pay", &receiver, "2.00", "--memo", "eggs"]).await;
    set_wallet_meta(&payer, "open_payments", "not json");

    // Not delivered, so only this home's own outbox can name it.
    wjson(&payer, &["sync"]).await;
    let said = wsaid(&payer, &["pay", &receiver, "3.00"]).await;

    assert!(warned_of(&said, "2.00 Commons", "eggs"), "{said}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_the_station_refused_for_good_is_not_named() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (payer, payer_addr) = init_wallet(dir.path(), "p", &h.station_addr).await;
    pair_and_confirm(&h, &payer, &payer_addr).await;
    wjson(&payer, &["sync"]).await;
    let receiver = someone_else();
    // Above the largest tier this station takes.
    wjson(&payer, &["pay", &receiver, "60.00"]).await;
    let said = wsaid(&payer, &["submit"]).await;
    let shown = wjson(&payer, &["show"]).await.to_string();
    assert!(shown.contains("tier-unsupported"), "{said} {shown}");

    let said = wsaid(&payer, &["pay", &receiver, "6.00"]).await;

    assert!(!said.contains("60.00"), "{said}");
    h.shutdown().await;
}

/// The refused row goes on saying refused after the station takes a carried
/// copy, and the refused-payment guard no longer blocks then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_payment_the_station_then_takes_is_named_before_any_sync() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    wjson(&home, &["pay", &h.station_addr, "1.00"]).await;
    let copy = last_record(&home).await;
    // Refused while the member is not enrolled.
    let refused = paper_receipt(&h, &home).await;
    wjson(
        &home,
        &["receipts", "apply", "--in", refused.to_str().unwrap()],
    )
    .await;
    assert_eq!(refused_on_record(&home).await, 1);

    pair_and_confirm(&h, &home, &member).await;
    let taken = dir.path().join("taken.txt");
    let answer = courier_delivers(&h, &copy).await;
    std::fs::write(&taken, sealed_to(&home, &answer)).unwrap();
    wjson(
        &home,
        &["receipts", "apply", "--in", taken.to_str().unwrap()],
    )
    .await;

    let said = wsaid(&home, &["pay", &h.station_addr, "2.00"]).await;

    assert!(warned_of(&said, "1.00 Commons", "warning"), "{said}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_another_copy_made_is_said_after_a_sync() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (first, payer_addr) = init_wallet(dir.path(), "p", &h.station_addr).await;
    let (_, receiver_addr) = init_wallet(dir.path(), "r", &h.station_addr).await;
    pair_and_confirm(&h, &first, &payer_addr).await;
    wjson(&first, &["sync"]).await;
    let pay = ["pay", &receiver_addr, "3.00", "--memo", "firewood"];
    wjson(&first, &pay).await;
    wjson(&first, &["submit"]).await;

    let second = dir.path().join("other-machine").join("p");
    restore_wallet(&h, &second, &first.join("member.rrnwallet")).await;
    pair_and_confirm(&h, &second, &payer_addr).await;
    wjson(&second, &["sync"]).await;
    let said = wsaid(&second, &["pay", &receiver_addr, "3.00"]).await;

    assert!(warned_of(&said, "3.00 Commons", "firewood"), "{said}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_voucher_path_that_cannot_be_written_signs_nothing() {
    let o = Offline::new().await;
    let folder = o.dir.path().join("vouchers");
    std::fs::create_dir(&folder).unwrap();
    let missing_parent = o.dir.path().join("nowhere").join("voucher.txt");

    for path in [&folder, &missing_parent] {
        let stderr = wfail(
            &o.payer,
            Some(PASS),
            &[
                "pay",
                &o.receiver_addr,
                "2.00",
                "--cert",
                &o.cert_id,
                "--voucher-out",
                path.to_str().unwrap(),
            ],
        )
        .await;

        assert!(stderr.contains("nothing was signed"), "got: {stderr}");
        assert_eq!(pending_rows(&o.payer, &o.payer_addr), 0);
    }
    o.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asking_for_a_voucher_without_a_certificate_signs_nothing() {
    let o = Offline::new().await;
    let voucher = o.dir.path().join("voucher.txt");

    let stderr = wfail(
        &o.payer,
        Some(PASS),
        &[
            "pay",
            &o.receiver_addr,
            "2.00",
            "--voucher-out",
            voucher.to_str().unwrap(),
        ],
    )
    .await;

    assert!(stderr.contains("--cert"), "got: {stderr}");
    assert_eq!(pending_rows(&o.payer, &o.payer_addr), 0);
    o.h.shutdown().await;
}

async fn change_station(home: &Path, address: &str, answer: &str) -> (bool, String, String) {
    let mut cmd = wallet_command(home, "json", &["station", address]);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let answer = format!("{answer}\n");
    tokio::task::spawn_blocking(move || {
        use std::io::Write;
        let mut child = cmd.spawn().expect("spawn rrn wallet");
        child
            .stdin
            .take()
            .unwrap()
            .write_all(answer.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    })
    .await
    .unwrap()
}

fn outbox_hashes(home: &Path, member_addr: &str) -> Vec<[u8; 32]> {
    let db = Database::open(&home.join("wallet.db")).unwrap();
    let author = member_addr.parse::<Address>().unwrap();
    OutboxStore::new(&db)
        .pending(&author.public_key().to_bytes(), None)
        .unwrap()
        .iter()
        .map(|row| row.record_hash)
        .collect()
}

fn some_address() -> String {
    Address::from_public_key(Keypair::generate().public_key()).to_string()
}

async fn export_said(home: &Path, out: &Path) -> String {
    let out = out.to_str().unwrap();
    wsaid(home, &["export", "bundle", "--out", out]).await
}

/// A wallet made with the wrong station address is corrected, and the payment
/// signed under the wrong one reaches the right station.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_station_address_is_corrected_without_losing_the_outbox() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let wrong = some_address();
    let (home, member) = init_wallet(dir.path(), "w", &wrong).await;
    wjson(&home, &["pay", &h.station_addr, "1"]).await;
    let queued = outbox_hashes(&home, &member);

    let said = export_said(&home, &dir.path().join("before")).await;
    for needed in [wrong.as_str(), "Nothing has shown", "rrn wallet station"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }

    let (ok, _, said) = change_station(&home, &h.station_addr, "no").await;
    assert!(!ok && said.contains("nothing changed"), "{said}");
    assert_eq!(wjson(&home, &["station"]).await["station_address"], wrong);

    let (ok, _, said) = change_station(&home, &h.station_addr, "yes").await;
    assert!(ok, "{said}");
    for needed in [wrong.as_str(), h.station_addr.as_str(), "1.00"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    assert_eq!(outbox_hashes(&home, &member), queued);
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["pinned_station"], h.station_addr);
    assert_eq!(status["paired"], "no");
    assert_eq!(status["url"], "(unset)");
    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1"]).await;
    assert!(stderr.contains("rrn wallet sync"), "{stderr}");
    export_said(&home, &dir.path().join("after")).await;

    pair_and_confirm(&h, &home, &member).await;
    assert_eq!(wjson(&home, &["station"]).await["proved_by"], "a pairing");
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "fresh", "{synced}");
    assert_eq!(wjson(&home, &["submit"]).await["applied"], 1);
    assert_eq!(station_ledger(&h).iter().count(), 1);
    wjson(&home, &["pay", &h.station_addr, "1"]).await;
    let said = export_said(&home, &dir.path().join("proved")).await;
    assert!(!said.contains("Nothing has shown"), "{said}");
    h.shutdown().await;
}

/// The community starts a new station with an empty ledger. The wallet keeps
/// what it had queued, takes the new station's numbering, and does not spend a
/// certificate the old one issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wallet_moves_to_a_new_station() {
    let old = Harness::start(false).await;
    let new = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &old.station_addr).await;
    pair_and_confirm(&old, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    wjson(&home, &["pay", &old.station_addr, "1"]).await;
    wjson(&home, &["submit"]).await;
    let (seller, other) = (some_address(), some_address());
    wjson(&home, &["pay", &seller, "2"]).await;
    let queued = outbox_hashes(&home, &member);

    let (ok, _, said) = change_station(&home, &new.station_addr, "yes").await;
    assert!(ok, "{said}");
    for needed in ["2.00", seller.as_str(), "may have admitted", &cert_id[..8]] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    assert_eq!(outbox_hashes(&home, &member), queued);

    pair_and_confirm(&new, &home, &member).await;
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "fresh", "{synced}");
    assert_eq!(synced["nonce_cursor"], 0, "{synced}");
    let stderr = wfail(&home, Some(PASS), &["pay", &other, "1", "--cert", &cert_id]).await;
    assert!(stderr.contains("another station"), "{stderr}");

    // The queued payment holds the old station's number, which the new one
    // refuses, so its receiver stays blocked and anyone else can be paid.
    wjson(&home, &["submit"]).await;
    let stderr = wfail(&home, Some(PASS), &["pay", &seller, "2"]).await;
    assert!(stderr.contains("could pay them twice"), "{stderr}");
    wjson(&home, &["pay", &other, "1"]).await;
    assert_eq!(wjson(&home, &["submit"]).await["applied"], 1);
    assert_eq!(station_ledger(&new).iter().count(), 1);
    // The new station never saw what went to the old one, which is no loss.
    let said = wsaid(&home, &["sync"]).await;
    let synced = wjson(&home, &["sync"]).await;
    assert!(synced["hole"].is_object(), "{synced} {said}");
    old.shutdown().await;
    new.shutdown().await;
}

/// A receipt the old station signed says nothing about the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_previous_stations_receipt_is_read_but_not_applied() {
    let old = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &old.station_addr).await;
    socket_call(
        &old.client(),
        "enroll",
        serde_json::json!({ "address": member }),
    )
    .await;
    wjson(&home, &["pay", &old.station_addr, "1"]).await;
    let receipt = paper_receipt(&old, &home).await;
    let queued = outbox_hashes(&home, &member);
    let new = some_address();
    let (ok, _, said) = change_station(&home, &new, "yes").await;
    assert!(ok, "{said}");

    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    let said = wsaid(&home, &apply).await;

    for needed in [old.station_addr.as_str(), "not applied", "admitted", "1.00"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    assert_eq!(outbox_hashes(&home, &member), queued);
    old.shutdown().await;
}

/// A home copied after the change is still an older copy: changing the station
/// does not make its chain trusted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_home_copied_after_a_station_change_is_still_a_copy() {
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "w", &some_address()).await;
    let (ok, _, said) = change_station(&home, &some_address(), "yes").await;
    assert!(ok, "{said}");
    let copy = dir.path().join("copy");
    std::fs::create_dir(&copy).unwrap();
    for name in ["wallet.db", "member.rrnwallet"] {
        std::fs::copy(home.join(name), copy.join(name)).unwrap();
    }

    let status = wjson(&copy, &["status"]).await;

    assert_eq!(status["unknown_reason"], "moved-or-restored", "{status}");
}

/// Enrolls `member` at `h` and moves the wallet there, ready to sign.
async fn move_to(h: &Harness, home: &Path, member: &str) {
    let (ok, _, said) = change_station(home, &h.station_addr, "yes").await;
    assert!(ok, "{said}");
    pair_and_confirm(h, home, member).await;
    wjson(home, &["sync"]).await;
}

/// What one station says about a payment settles nothing at another: going back
/// to the station that refused it blocks the receiver again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_blocks_again_at_the_station_that_gave_it() {
    let r = Refusal::new("86400").await;
    let b = Harness::start(false).await;
    let member = wjson(&r.home, &["status"]).await["address"]
        .as_str()
        .unwrap()
        .to_string();
    move_to(&b, &r.home, &member).await;
    // Two payments at the new station use up the refused payment's number there.
    wjson(&r.home, &["pay", &someone_else(), "1.00"]).await;
    wjson(&r.home, &["pay", &someone_else(), "1.00"]).await;
    wjson(&r.home, &["submit"]).await;
    wjson(&r.home, &["sync"]).await;
    assert_eq!(r.refused_on_record().await, 0, "dead at the new station");

    move_to(&r.h, &r.home, &member).await;

    assert_eq!(r.refused_on_record().await, 1);
    let stderr = r.pay_the_same_receiver_by_certificate_fails().await;
    assert!(stderr.contains("could pay them twice"), "got: {stderr}");
    b.shutdown().await;
    r.h.shutdown().await;
}

/// A station that never issued a certificate refuses what names it for good.
/// The wallet keeps the record for the station that did.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_return_survives_a_visit_to_another_station() {
    let (a, b) = (Harness::start(false).await, Harness::start(false).await);
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &a.station_addr).await;
    pair_and_confirm(&a, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    move_to(&b, &home, &member).await;
    wjson(&home, &["cert", "return", &cert_id]).await;

    let said = wsaid(&home, &["submit"]).await;

    assert!(said.contains("stays in your outbox"), "got: {said}");
    assert_eq!(pending_rows(&home, &member), 1);
    move_to(&a, &home, &member).await;
    assert_eq!(wjson(&home, &["submit"]).await["applied"], 1);
    a.shutdown().await;
    b.shutdown().await;
}

/// Another station's word on a payment it was never given stops nothing from
/// being carried to the station it was queued for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_stations_numbers_do_not_drop_an_unanswered_payment() {
    let (a, b) = (Harness::start(false).await, Harness::start(false).await);
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &a.station_addr).await;
    pair_and_confirm(&a, &home, &member).await;
    wjson(&home, &["sync"]).await;
    move_to(&b, &home, &member).await;
    wjson(&home, &["pay", &some_address(), "1.00"]).await;
    wjson(&home, &["submit"]).await;
    move_to(&a, &home, &member).await;
    wjson(&home, &["pay", &some_address(), "2.00"]).await;
    move_to(&b, &home, &member).await;
    move_to(&a, &home, &member).await;

    move_to(&b, &home, &member).await;

    assert_eq!(pending_rows(&home, &member), 1);
    a.shutdown().await;
    b.shutdown().await;
}

/// A payment the station had not answered when the wallet left it is still that
/// station's to settle, whatever another station says of it in between.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswered_payment_blocks_again_at_the_station_it_was_left_with() {
    let (a, b) = (Harness::start(false).await, Harness::start(false).await);
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &a.station_addr).await;
    pair_and_confirm(&a, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert_id = issued["cert_id"].as_str().unwrap().to_string();
    let seller = some_address();
    wjson(&home, &["pay", &seller, "18.00"]).await;
    move_to(&b, &home, &member).await;
    wjson(&home, &["submit"]).await;
    wjson(&home, &["pay", &some_address(), "1.00"]).await;
    wjson(&home, &["pay", &some_address(), "1.00"]).await;
    wjson(&home, &["submit"]).await;
    wjson(&home, &["sync"]).await;

    move_to(&a, &home, &member).await;

    let args = ["pay", &seller, "3.00", "--cert", &cert_id];
    let stderr = wfail(&home, Some(PASS), &args).await;
    assert!(stderr.contains("could pay them twice"), "got: {stderr}");
    assert!(stderr.contains("unanswered"), "got: {stderr}");
    a.shutdown().await;
    b.shutdown().await;
}

/// A relay to `url` that carries one request and hangs up on the rest.
fn one_request_relay(url: String) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let relay = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        drop(listener);
        let mut station = std::net::TcpStream::connect(url).unwrap();
        let mut up = (client.try_clone().unwrap(), station.try_clone().unwrap());
        std::thread::spawn(move || std::io::copy(&mut up.0, &mut up.1));
        std::io::copy(&mut station, &mut client).ok();
        client.shutdown(std::net::Shutdown::Both).ok();
    });
    relay
}

/// A relay to `url` that carries `requests` requests and drops the reply to the
/// last, which the station has by then acted on.
fn loses_last_reply(url: String, requests: usize) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let relay = listener.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        for nth in 1..=requests {
            let (mut client, _) = listener.accept().unwrap();
            let mut station = std::net::TcpStream::connect(&url).unwrap();
            let mut up = (client.try_clone().unwrap(), station.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut up.0, &mut up.1));
            if nth < requests {
                std::io::copy(&mut station, &mut client).ok();
            } else {
                std::io::copy(&mut station, &mut std::io::sink()).ok();
            }
            client.shutdown(std::net::Shutdown::Both).ok();
        }
    });
    relay
}

/// `sync` cut off before it has the station's next number leaves the wallet as
/// unable to sign as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sync_cut_off_after_a_station_change_signs_nothing() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &h.station_addr, "1"]).await;
    wjson(&home, &["submit"]).await;
    let (ok, _, said) = change_station(&home, &some_address(), "yes").await;
    assert!(ok, "{said}");
    move_to(&h, &home, &member).await;
    let (ok, _, said) = change_station(&home, &some_address(), "yes").await;
    assert!(ok, "{said}");
    let (ok, _, said) = change_station(&home, &h.station_addr, "yes").await;
    assert!(ok, "{said}");
    pair_and_confirm(&h, &home, &member).await;
    set_wallet_meta(&home, "station_url", &one_request_relay(h.url.clone()));

    wfail(&home, Some(PASS), &["sync"]).await;

    let stderr = wfail(&home, Some(PASS), &["pay", &h.station_addr, "1"]).await;
    assert!(stderr.contains("rrn wallet sync"), "got: {stderr}");
    h.shutdown().await;
}

/// A seller delivering a certificate payment hears what the station they named
/// before did with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_carried_payment_is_read_from_the_previous_stations_receipt() {
    let o = Offline::new().await;
    let (_, voucher, _) = o.pay("2.00").await;
    o.confirm(&voucher).await;
    let receipt = paper_receipt(&o.h, &o.receiver).await;
    let (ok, _, said) = change_station(&o.receiver, &some_address(), "yes").await;
    assert!(ok, "{said}");

    let apply = ["receipts", "apply", "--in", receipt.to_str().unwrap()];
    let said = wsaid(&o.receiver, &apply).await;

    for needed in ["2.00", o.payer_addr.as_str(), "admitted"] {
        assert!(said.contains(needed), "no {needed:?} in: {said}");
    }
    o.h.shutdown().await;
}

/// A backup restored after its station was left may have signed more than it
/// holds, which a new station cannot show: `sync` says where to look.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_home_is_told_about_the_stations_named_before() {
    let (a, b) = (Harness::start(false).await, Harness::start(false).await);
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &a.station_addr).await;
    pair_and_confirm(&a, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &a.station_addr, "1"]).await;
    wjson(&home, &["submit"]).await;
    let backup = dir.path().join("backup");
    wjson(&home, &["backup", backup.to_str().unwrap()]).await;
    restore_home(&backup, &home);
    let (ok, _, said) = change_station(&home, &b.station_addr, "yes").await;
    assert!(ok, "{said}");
    pair_and_confirm(&b, &home, &member).await;

    let synced = wjson(&home, &["sync"]).await;

    let blocked = synced["blocked"].as_str().expect("blocked");
    assert!(blocked.contains(&a.station_addr), "got: {blocked}");
    a.shutdown().await;
    b.shutdown().await;
}

/// A restored home that still holds a record is told of the earlier stations on
/// the way to signing again, as one with nothing left to deliver is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_home_with_a_queued_record_is_told_too() {
    let (a, b) = (Harness::start(false).await, Harness::start(false).await);
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &a.station_addr).await;
    pair_and_confirm(&a, &home, &member).await;
    wjson(&home, &["sync"]).await;
    wjson(&home, &["pay", &a.station_addr, "1"]).await;
    let backup = dir.path().join("backup");
    wjson(&home, &["backup", backup.to_str().unwrap()]).await;
    restore_home(&backup, &home);
    let (ok, _, said) = change_station(&home, &b.station_addr, "yes").await;
    assert!(ok, "{said}");
    pair_and_confirm(&b, &home, &member).await;

    let stderr = wfail(&home, Some(PASS), &["sync"]).await;
    assert!(stderr.contains(&a.station_addr), "got: {stderr}");
    wjson(&home, &["submit"]).await;
    let said = wsaid(&home, &["sync"]).await;

    assert!(said.contains(&a.station_addr), "got: {said}");
    a.shutdown().await;
    b.shutdown().await;
}

/// The state the station's log gives a payment.
fn payment_state(h: &Harness, tx: &str) -> TransactionState {
    let id = TransactionId(Hash::from_bytes(
        rrn_station::core::unhex(tx).unwrap().try_into().unwrap(),
    ));
    station_ledger(h)
        .get(&id)
        .cloned()
        .expect("a known payment")
}

/// The card `home` is sent for case `id`.
async fn card(home: &Path, id: &str) -> serde_json::Value {
    wjson(home, &["dispute", "list"]).await["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|card| card["case_id"] == id)
        .cloned()
        .unwrap_or(serde_json::Value::Null)
}

fn append_disputed_payment(
    log: &mut AppendLog,
    payer: &Keypair,
    payee: &Keypair,
    nonce: u64,
    at: i64,
) {
    let of = |kp: &Keypair| Address::from_public_key(kp.public_key());
    let proposal =
        TransactionProposal::new(of(payer), of(payee), 100, None, nonce, at, i64::MAX / 2);
    let id = proposal.id;
    log.append(SignedPayload::sign(proposal, payer), at)
        .unwrap();
    let confirmation = TransactionConfirmation {
        proposal_id: id,
        confirmer: of(payee),
        confirmed_at: at,
    };
    log.append(SignedPayload::sign(confirmation, payee), at)
        .unwrap();
    let dispute = DisputeRecord {
        proposal_id: id,
        raiser: of(payer),
        reason: "never arrived".into(),
        evidence_hash: None,
        opened_at: at,
    };
    log.append(SignedPayload::sign(dispute, payer), at).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_and_sync_read_past_the_fiftieth_case() {
    let cases = rrn_dispute::docket::MAX_CARDS + 1;
    let h = Harness::start_at(false, now_secs() - 3 * 86_400).await;
    let dir = tempfile::tempdir().unwrap();
    let (j1, j1_addr) = init_wallet(dir.path(), "j1", &h.station_addr).await;
    let (j2, _) = init_wallet(dir.path(), "j2", &h.station_addr).await;
    let (j3, _) = init_wallet(dir.path(), "j3", &h.station_addr).await;
    charter_with_founders(&h, &[&j1, &j2, &j3]).await;
    {
        let db = Database::open(&h._dir.path().join("station.db")).unwrap();
        let mut log = AppendLog::new(&db);
        let (payer, payee) = (Keypair::generate(), Keypair::generate());
        for nonce in 0..cases as u64 {
            append_disputed_payment(&mut log, &payer, &payee, nonce, h.station.clock().now());
        }
    }
    h.station.clock().set(now_secs());
    pair_and_confirm(&h, &j1, &j1_addr).await;

    let listed = wjson(&j1, &["dispute", "list"]).await;
    assert_eq!(listed["cases"].as_array().unwrap().len(), cases, "{listed}");
    assert_eq!(listed["not_shown"], 0);
    let synced = wjson(&j1, &["sync"]).await;
    assert_eq!(
        synced["waiting"].as_array().unwrap().len(),
        cases,
        "{synced}"
    );
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disputes_are_answered_judged_appealed_and_voted_from_wallets() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (j1, j1_addr) = init_wallet(dir.path(), "j1", &h.station_addr).await;
    let (j2, j2_addr) = init_wallet(dir.path(), "j2", &h.station_addr).await;
    let (j3, j3_addr) = init_wallet(dir.path(), "j3", &h.station_addr).await;
    let (payer, payer_addr) = init_wallet(dir.path(), "p", &h.station_addr).await;
    let (payee, payee_addr) = init_wallet(dir.path(), "s", &h.station_addr).await;
    charter_with_founders(&h, &[&j1, &j2, &j3]).await;
    for (home, addr) in [
        (&j1, &j1_addr),
        (&j2, &j2_addr),
        (&j3, &j3_addr),
        (&payer, &payer_addr),
        (&payee, &payee_addr),
    ] {
        pair_and_confirm(&h, home, addr).await;
        wjson(home, &["sync"]).await;
    }

    // Two confirmed payments, both contested by the payer.
    let mut txs = Vec::new();
    for (amount, memo) in [("2.00", "firewood"), ("3.00", "eggs")] {
        wjson(&payer, &["pay", &payee_addr, amount, "--memo", memo]).await;
        let tx = pending_hashes(&payer).await.remove(0);
        wjson(&payer, &["submit"]).await;
        wjson(&payee, &["confirm", &tx]).await;
        wjson(&payee, &["submit"]).await;
        txs.push(tx);
    }
    let [firewood, eggs] = <[String; 2]>::try_from(txs).unwrap();
    for (tx, reason) in [(&firewood, "never arrived"), (&eggs, "half were broken")] {
        wjson(&payer, &["dispute", "raise", tx, reason]).await;
    }
    wjson(&payer, &["submit"]).await;

    let synced = wjson(&payee, &["sync"]).await;
    let asked: Vec<_> = synced["waiting"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (w["case_id"].clone(), w["your_move"].clone()))
        .collect();
    for tx in [&firewood, &eggs] {
        assert!(
            asked.contains(&(tx.as_str().into(), "answer".into())),
            "{synced}"
        );
        let long = "x".repeat(3000);
        let refused = wfail(&payee, Some(PASS), &["dispute", "respond", tx, &long]).await;
        assert!(refused.contains("the limit is 2048"), "got: {refused}");
        wjson(&payee, &["dispute", "respond", tx, "it was delivered"]).await;
    }
    wjson(&payee, &["submit"]).await;

    assert_eq!(card(&j1, &firewood).await["your_move"], "rule");
    let shown = wjson(&j1, &["dispute", "show", &firewood]).await;
    assert_eq!(shown["payment"]["memo"], "firewood", "{shown}");
    assert_eq!(shown["payment"]["amount_centi"], 200, "{shown}");
    assert_eq!(shown["statements"][0]["text"], "never arrived", "{shown}");
    assert_eq!(
        shown["statements"][1]["text"], "it was delivered",
        "{shown}"
    );
    assert_eq!(shown["votes_hidden"], true, "{shown}");
    for other in [&j2_addr, &j3_addr] {
        assert!(!shown.to_string().contains(other.as_str()), "{shown}");
    }

    let said = wsaid(&j1, &["dispute", "rule", &firewood, "cancel"]).await;
    for part in [
        "2.00 Commons",
        "firewood",
        "never arrived",
        "it was delivered",
    ] {
        assert!(said.contains(part), "no {part:?} in: {said}");
    }
    let again = wfail(&j1, Some(PASS), &["dispute", "rule", &firewood, "cancel"]).await;
    assert!(again.contains("already ruled"), "got: {again}");
    let party = wfail(&payee, Some(PASS), &["dispute", "rule", &firewood, "stand"]).await;
    assert!(party.contains("not been called"), "got: {party}");
    // A ruling whose reply is lost is not reported as unsent. It reads the
    // dispute, the payment and the cases, then sends: the fourth reply is lost.
    // The protocol's word is taken too.
    set_wallet_meta(&j2, "station_url", &loses_last_reply(h.url.clone(), 4));
    let lost = wfail(&j2, Some(PASS), &["dispute", "rule", &firewood, "uphold"]).await;
    assert!(lost.contains("may or may not have arrived"), "got: {lost}");
    set_wallet_meta(&j2, "station_url", &h.url);
    let arrived = wjson(&j2, &["dispute", "show", &firewood]).await;
    assert_eq!(arrived["your_ruling"], "cancel", "{arrived}");
    wjson(&j1, &["dispute", "rule", &eggs, "cancel"]).await;
    wjson(&j2, &["dispute", "rule", &eggs, "cancel"]).await;

    // The jury ruled the payer's way, so their appeal could only lose them that.
    let won = wfail(&payer, Some(PASS), &["dispute", "appeal", &eggs]).await;
    assert!(won.contains("ruled your way"), "got: {won}");
    let early = wfail(&j3, Some(PASS), &["dispute", "vote", &eggs, "stand"]).await;
    assert!(early.contains("no community vote is open"), "got: {early}");

    // The payee appeals one ruling, and the community votes the appeal down.
    assert_eq!(card(&payee, &eggs).await["your_move"], "appeal");
    wjson(&payee, &["dispute", "appeal", &eggs]).await;
    for juror in [&j1, &j2] {
        assert_eq!(card(juror, &eggs).await["your_move"], "vote");
        wjson(juror, &["dispute", "vote", &eggs, "cancel"]).await;
    }
    let side = wfail(&payee, Some(PASS), &["dispute", "vote", &eggs, "stand"]).await;
    assert!(side.contains("does not vote"), "got: {side}");
    let voted = wjson(&j1, &["dispute", "show", &eggs]).await;
    assert_eq!(voted["your_ballot"], "cancel", "{voted}");

    let stranger = wfail(&j3, Some(PASS), &["dispute", "show", &"ab".repeat(32)]).await;
    assert!(stranger.contains("no dispute"), "got: {stranger}");

    let start = h.station.clock().now();
    h.station.clock().set(start + 8 * 86_400);
    socket_call(&h.client(), "dispute_resolve", serde_json::json!({})).await;
    h.station.clock().set(start);

    for tx in [&firewood, &eggs] {
        assert!(
            matches!(payment_state(&h, tx), TransactionState::Cancelled { .. }),
            "{:?}",
            payment_state(&h, tx)
        );
    }
    let closed = wjson(&payer, &["dispute", "show", &eggs]).await;
    assert_eq!(closed["outcome"], "cancelled", "{closed}");
    let late = wfail(&payee, Some(PASS), &["dispute", "appeal", &firewood]).await;
    assert!(late.contains("has closed"), "got: {late}");
    h.shutdown().await;

    for live in [["rule", "cancel"], ["vote", "cancel"]] {
        let said = wfail(&j1, Some(PASS), &["dispute", live[0], &eggs, live[1]]).await;
        assert!(said.contains("cannot be reached"), "got: {said}");
    }
    let said = wfail(&payee, Some(PASS), &["dispute", "appeal", &eggs]).await;
    assert!(said.contains("cannot be reached"), "got: {said}");
}
