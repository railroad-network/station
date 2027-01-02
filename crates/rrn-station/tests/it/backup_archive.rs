use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use dcbor::CBOR;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_crypto::signed::SignedPayload;
use rrn_station::backup::{BackupManifest, FileDigest, BACKUP_MANIFEST_KIND, RESTORE_MARKER_FILE};
use rrn_station::core::{hex, unhex};
use rrn_station::station::{
    Station, StationParams, DB_FILE, SOCKET_FILE, STARTUP_SIGNATURE_TAIL, WALLET_FILE,
};
use rrn_station::Clock;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use serde::{Deserialize, Serialize};

const PASSPHRASE: &str = "backup-archive-test";

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Fixture {
    #[serde(rename = "_comment")]
    comment: String,
    kind: String,
    signer_seed_hex: String,
    signer_public_hex: String,
    canonical_hex: String,
    signature_hex: String,
}

fn fixture_signer() -> Keypair {
    let seed = Hash::of(b"rrn-backup-manifest-fixture:v1:station").to_bytes();
    Keypair::from_secret(SecretKey::from_bytes(seed))
}

fn fixture_manifest() -> BackupManifest {
    let digest = |bytes: &[u8]| FileDigest {
        len: bytes.len() as u64,
        blake3: Hash::of(bytes),
    };
    BackupManifest {
        station: fixture_signer().public_key(),
        created_at: 1_790_000_000,
        log_seq: 4_211,
        log_head: Hash::of(b"rrn-backup-manifest-fixture:v1:log-head"),
        files: BTreeMap::from([
            ("station.db".to_string(), digest(b"ledger bytes")),
            ("wallet.rrnwallet".to_string(), digest(b"wallet bytes")),
            (
                "paired_mobiles.json".to_string(),
                digest(b"{\"mobiles\":[]}"),
            ),
            ("config.toml".to_string(), digest(b"")),
        ]),
    }
}

fn build_fixture() -> Fixture {
    let signer = fixture_signer();
    let signed = SignedPayload::sign(fixture_manifest(), &signer);
    Fixture {
        comment: "The station-signed backup manifest (ADR-0016, Clarification on authenticated \
            archives). `canonical_hex` is the manifest's canonical dCBOR (== From<BackupManifest> \
            for CBOR); `signature_hex` is the station's Ed25519 signature over those bytes. \
            Station-only: no member device signs or verifies this kind, so the mobile repo keeps \
            no copy. Deterministic (blake3-derived seed, RFC 8032); regenerate with RRN_REGEN=1."
            .to_string(),
        kind: BACKUP_MANIFEST_KIND.to_string(),
        signer_seed_hex: hex(&signer.secret_key().to_bytes()),
        signer_public_hex: hex(&signer.public_key().to_bytes()),
        canonical_hex: hex(&to_canonical_bytes(signed.payload)),
        signature_hex: hex(&signed.signature.to_bytes()),
    }
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/backup_manifest.json")
}

#[test]
fn backup_manifest_fixture() {
    let generated = serde_json::to_string_pretty(&build_fixture()).unwrap() + "\n";
    if std::env::var("RRN_REGEN").is_ok() {
        std::fs::write(fixture_path(), &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(fixture_path()).unwrap_or_default();
    assert_eq!(
        committed, generated,
        "fixture drift — regenerate with RRN_REGEN=1 cargo test -p rrn-station --test it \
         backup_archive"
    );

    let fixture: Fixture = serde_json::from_str(&committed).unwrap();
    let canonical = unhex(&fixture.canonical_hex).unwrap();
    let manifest: BackupManifest = from_canonical_bytes(&canonical).unwrap();
    assert_eq!(manifest, fixture_manifest());
    let signature: [u8; 64] = unhex(&fixture.signature_hex).unwrap().try_into().unwrap();
    fixture_signer()
        .public_key()
        .verify(
            &canonical,
            &rrn_crypto::keypair::Signature::from_bytes(signature).unwrap(),
        )
        .expect("the committed signature verifies over the committed bytes");
}

#[derive(Clone)]
struct Note(u64);

impl From<Note> for CBOR {
    fn from(n: Note) -> Self {
        n.0.into()
    }
}

fn append_notes(db: &Database, signer: &Keypair, count: u64) {
    let log = AppendLog::new(db);
    let mut batch = log.begin_batch().unwrap();
    for n in 0..count {
        batch
            .append(SignedPayload::sign(Note(n), signer), 1_000)
            .unwrap();
    }
    batch.commit().unwrap();
}

fn flip_stored_byte(db_path: &Path, seq: i64, index: impl FnOnce(&[u8]) -> usize) {
    let conn = rusqlite::Connection::open(db_path).unwrap();
    let mut blob: Vec<u8> = conn
        .query_row(
            "SELECT payload FROM log_entries WHERE seq = ?1",
            [seq],
            |row| row.get(0),
        )
        .unwrap();
    let at = index(&blob);
    blob[at] ^= 0x01;
    conn.execute(
        "UPDATE log_entries SET payload = ?1 WHERE seq = ?2",
        rusqlite::params![blob, seq],
    )
    .unwrap();
}

async fn open_error(dir: &Path) -> String {
    let result = Station::open(StationParams {
        data_dir: dir.to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await;
    match result {
        Ok(station) => {
            station.shutdown().await;
            panic!("the station opened");
        }
        Err(e) => format!("{e:#}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_open_refuses_a_broken_chain() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let db_path = dir.path().join(DB_FILE);
    append_notes(&Database::open(&db_path).unwrap(), &Keypair::generate(), 3);

    flip_stored_byte(&db_path, 2, |blob| blob.len() - 1);

    let err = open_error(dir.path()).await;
    assert!(err.contains("refusing to serve"), "{err}");
    assert!(err.contains("log chain broken at seq 2"), "{err}");
    assert!(!dir.path().join(SOCKET_FILE).exists(), "nothing is served");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_open_refuses_a_forged_signature_in_the_tail() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let db_path = dir.path().join(DB_FILE);
    append_notes(&Database::open(&db_path).unwrap(), &Keypair::generate(), 3);

    flip_stored_byte(&db_path, 3, |_| 32);

    let err = open_error(dir.path()).await;
    assert!(
        err.contains("log chain broken at seq 3: signature does not verify"),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_open_gives_recovery_advice_for_an_undecodable_row() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let db_path = dir.path().join(DB_FILE);
    append_notes(&Database::open(&db_path).unwrap(), &Keypair::generate(), 3);
    rusqlite::Connection::open(&db_path)
        .unwrap()
        .execute("UPDATE log_entries SET prev_hash = x'00' WHERE seq = 2", [])
        .unwrap();

    let err = open_error(dir.path()).await;
    assert!(err.contains("corrupt stored state"), "{err}");
    assert!(err.contains("restore from a backup or a replica"), "{err}");
    assert!(!dir.path().join(SOCKET_FILE).exists(), "nothing is served");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_open_refuses_an_interrupted_restore() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    std::fs::remove_file(dir.path().join(DB_FILE)).unwrap();
    std::fs::write(dir.path().join(RESTORE_MARKER_FILE), b"").unwrap();

    let err = open_error(dir.path()).await;
    assert!(err.contains("was interrupted"), "{err}");
    assert!(
        !dir.path().join(DB_FILE).exists(),
        "the database was not opened"
    );
    assert!(dir.path().join(WALLET_FILE).exists());
    assert!(!dir.path().join(SOCKET_FILE).exists(), "nothing is served");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn station_open_refuses_a_taken_mobile_port() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let listen = taken.local_addr().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        format!(
            "[network]\nlisten = \"127.0.0.1:0\"\n\n\
             [mobile]\nadvertise = false\nlisten = \"{listen}\"\n"
        ),
    )
    .unwrap();

    let err = open_error(dir.path()).await;
    let refusal = format!("bind mobile listener on {listen}");
    assert!(err.contains(&refusal), "{err}");
    assert!(!dir.path().join(SOCKET_FILE).exists(), "nothing is served");
}

#[test]
#[ignore = "seeds 100,000 signed entries; a measurement, not a check"]
fn startup_verification_cost_100k() {
    const ENTRIES: u64 = 100_000;
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join(DB_FILE);
    {
        let db = Database::open(&db_path).unwrap();
        rrn_storage::migrations::run(&db).unwrap();
        append_notes(&db, &Keypair::generate(), ENTRIES);
    }

    let db = Database::open(&db_path).unwrap();
    let log = AppendLog::new(&db);
    let started = Instant::now();
    assert_eq!(log.verify_chain().unwrap(), ENTRIES);
    let chain = started.elapsed();
    assert_eq!(
        log.verify_tail_signatures(STARTUP_SIGNATURE_TAIL).unwrap(),
        ENTRIES
    );
    let total = started.elapsed();
    println!(
        "startup verification over {ENTRIES} entries: {} ms (hash chain {} ms, signatures of \
         the last {STARTUP_SIGNATURE_TAIL} entries {} ms)",
        total.as_millis(),
        chain.as_millis(),
        (total - chain).as_millis()
    );
}

#[test]
fn a_restore_forgets_the_nightly_backup_record() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let archive = dir.path().join("station.rrnbak");
    rrn_station::backup::create_backup(dir.path(), PASSPHRASE, &archive, 1_790_000_000).unwrap();
    let record = dir.path().join("last-backup");
    std::fs::write(&record, "1790000000\n/mnt/stick\n").unwrap();

    let options = rrn_station::backup::RestoreOptions {
        force: true,
        adopt_config: true,
    };
    rrn_station::backup::restore_backup(&archive, dir.path(), PASSPHRASE, options).unwrap();

    assert!(
        !record.exists(),
        "status would report a backup of the ledger the restore replaced"
    );
}

fn with_a_stranded_snapshot() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let snapshot = dir.path().join(".rrn-snap-killed");
    std::fs::create_dir(&snapshot).unwrap();
    std::fs::write(snapshot.join("snapshot.db"), b"a copy of the ledger").unwrap();
    let staging = dir.path().join(".rrn-restore-half");
    std::fs::create_dir(&staging).unwrap();
    (dir, snapshot, staging)
}

fn back_up(dir: &Path) {
    let archive = dir.join("station.rrnbak");
    rrn_station::backup::create_backup(dir, PASSPHRASE, &archive, 1_790_000_000).unwrap();
}

#[test]
fn a_backup_clears_the_snapshot_a_killed_one_left() {
    let (dir, snapshot, staging) = with_a_stranded_snapshot();
    back_up(dir.path());
    assert!(!snapshot.exists(), "the stranded copy of the ledger stayed");
    assert!(staging.exists(), "a backup removes only its own kind");
}

#[test]
fn a_backup_leaves_the_snapshot_another_one_is_using() {
    let (dir, snapshot, _) = with_a_stranded_snapshot();
    let running_backup = std::fs::File::open(dir.path()).unwrap();
    running_backup.lock_shared().unwrap();
    back_up(dir.path());
    assert!(snapshot.exists(), "a snapshot in use was removed");

    running_backup.unlock().unwrap();
    back_up(dir.path());
    assert!(!snapshot.exists(), "the stranded copy of the ledger stayed");
}

/// A file a backup created would belong to whoever ran it, and one run with
/// `sudo` must not stop the nightly job.
#[test]
fn a_backup_leaves_no_file_of_its_own_behind() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let names = || -> std::collections::BTreeSet<_> {
        std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    };
    let before = names();
    let archive = elsewhere.path().join("station.rrnbak");
    rrn_station::backup::create_backup(dir.path(), PASSPHRASE, &archive, 1_790_000_000).unwrap();
    assert_eq!(names(), before);
}
