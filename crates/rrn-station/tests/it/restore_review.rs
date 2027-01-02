//! What a restore brings back (ADR-0016): an operator who has unpaired and
//! retired a key since the backup is told so, and no phone is let in until they
//! have confirmed the list.

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_identity::address::Address;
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

/// A station running in this process, with the operator socket and a phone's
/// view of it.
struct Running {
    station: Station,
    operator: UnixClient,
    phones: ChannelClient,
}

impl Running {
    async fn open(dir: &Path) -> Self {
        let station = Station::open(StationParams {
            data_dir: dir.to_path_buf(),
            passphrase: PASSPHRASE.into(),
            clock: Clock::system(),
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

    /// `phone` reads its own balance, as a sync does.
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

/// Runs the `station` binary to its end and returns what it wrote to stderr.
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
    Station::init(&dir, PASSPHRASE).unwrap();
    write_config(&dir, 0);

    let (member, stolen) = (Keypair::generate(), Keypair::generate());
    let running = Running::open(&dir).await;
    running.pair(&member).await;
    running.pair(&stolen).await;
    running.phone_is_answered(&stolen, 1).await.unwrap();
    run(&dir, &["backup", "--out", archive]);

    // After the backup the phone is stolen.
    let stolen_address = address(&stolen);
    for method in ["unpair", "enroll_retire"] {
        running
            .operator
            .call(method, json!({ "address": stolen_address }))
            .await
            .unwrap();
    }
    running.station.shutdown().await;

    // The restore says what it undid, before the station is started.
    let said = run(&dir, &["restore", archive, "--force"]);
    for expected in [
        "The newest record in it is from",
        &stolen_address,
        &address(&member),
        "was retired",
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

    // No phone is let in, and nothing carried is taken.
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

    // The list can be read again, with the station running.
    let again = run(&dir, &["restore-review"]);
    assert!(again.contains(&stolen_address), "{again}");

    // Saying no leaves the station as it was; the operator ends the key and
    // then lets the others in.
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
}
