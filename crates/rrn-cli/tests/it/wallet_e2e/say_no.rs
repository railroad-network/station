//! `rrn wallet decline` and `take-back` (ADR-0057), with two wallets.

use std::io::Write;

use rrn_station::backup::{create_backup, restore_backup, RestoreOptions};

use super::*;

/// Runs a wallet command that asks before it signs, and types `answer`.
/// Returns whether it succeeded and what it said on standard error.
async fn answer(home: &Path, args: &[&str], typed: &str) -> (bool, String) {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let typed = format!("{typed}\n");
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let mut cmd = wallet_command(&home, "json", &refs);
        cmd.env("RRN_WALLET_PASSPHRASE", PASS)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().expect("spawn rrn wallet");
        // A command refused before it asks may be gone by now.
        let _ = child.stdin.take().unwrap().write_all(typed.as_bytes());
        let out = child.wait_with_output().unwrap();
        (
            out.status.success(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    })
    .await
    .unwrap()
}

/// Both streams of a wallet command, whatever it exits with.
async fn everything_said(home: &Path, args: &[&str]) -> String {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (_, stdout, stderr) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let mut cmd = wallet_command(&home, "text", &refs);
        cmd.env("RRN_WALLET_PASSPHRASE", PASS);
        finish(cmd)
    })
    .await
    .unwrap();
    format!("{stdout}{stderr}")
}

/// What a wallet command prints for a person to read.
async fn read(home: &Path, args: &[&str]) -> String {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let (ok, stdout, stderr) = tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        let mut cmd = wallet_command(&home, "text", &refs);
        cmd.env("RRN_WALLET_PASSPHRASE", PASS);
        finish(cmd)
    })
    .await
    .unwrap();
    assert!(ok, "wallet {args:?} failed: {stderr}");
    stdout
}

pub(super) async fn member(h: &Harness, dir: &Path, name: &str) -> (PathBuf, String) {
    let (home, address) = init_wallet(dir, name, &h.station_addr).await;
    pair_and_confirm(h, &home, &address).await;
    wjson(&home, &["sync"]).await;
    (home, address)
}

pub(super) async fn pay(home: &Path, to: &str, amount: &str) -> String {
    let paid = wjson(home, &["pay", to, amount, "--memo", "eggs"]).await;
    paid["tx_id"].as_str().unwrap().to_string()
}

/// A request for `amount_centi` from the member of `home`, whose wallet cannot
/// sign one itself.
pub(super) async fn request(h: &Harness, home: &Path, from: &str, amount_centi: i64) -> String {
    let tx_id = submit_hand_signed(h, home, from, -amount_centi).await;
    // Signed as the member with a transport number a second ahead.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    tx_id
}

/// The record hash of the only pending row.
async fn pending_record(home: &Path) -> String {
    let shown = wjson(home, &["show", "--pending"]).await;
    let rows = shown["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{shown}");
    rows[0]["record_hash"].as_str().unwrap().to_string()
}

/// The payee works only by file: it never pairs, reads the payment from a note,
/// and its no is carried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_said_by_file_reaches_the_payer() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = init_wallet(dir.path(), "bob", &h.station_addr).await;
    let tx_id = pay(&alice, &bob_addr, "3.00").await;
    let note = note_from(&alice, &tx_id, &dir.path().join("note.txt")).await;
    wjson(&alice, &["submit"]).await;
    let decline = ["decline", "--from", note.as_str()];

    let (ok, said) = answer(&bob, &decline, "no thanks").await;
    assert!(!ok && said.contains("nothing was signed"), "{said}");
    assert_eq!(pending_rows(&bob, &bob_addr), 0);

    let (ok, said) = answer(&bob, &decline, "say no").await;
    assert!(ok, "{said}");
    assert!(said.contains("pays you 3.00 Commons"), "{said}");
    assert!(said.contains("eggs"), "{said}");
    assert!(said.contains("This is final"), "{said}");
    assert_eq!(pending_rows(&bob, &bob_addr), 1);

    let (_, delivery) = exported(&bob, &dir.path().join("out")).await;
    let reply = courier_submits(&h, &delivery).await;
    let receipt = answer_file(&reply, &dir.path().join("receipt.txt"));
    wjson(&bob, &["receipts", "apply", "--in", &receipt]).await;
    assert_eq!(pending_rows(&bob, &bob_addr), 0);

    let told = format!("{bob_addr} said no to your payment of 3.00 Commons");
    let synced = read(&alice, &["sync"]).await;
    assert!(synced.contains(&told), "{synced}");
    assert!(!read(&alice, &["sync"]).await.contains(&told), "told twice");
    let listed = read(&alice, &["transactions"]).await;
    assert!(listed.contains("said no"), "{listed}");
    assert!(listed.contains("by them"), "{listed}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_yes_stops_a_no_and_a_queued_no_stops_a_yes() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let first = pay(&alice, &bob_addr, "1.00").await;
    let second = pay(&alice, &bob_addr, "2.00").await;
    wjson(&alice, &["submit"]).await;

    let waiting = read(&bob, &["transactions"]).await;
    assert!(waiting.contains(&first), "{waiting}");
    assert!(
        waiting.contains("yours only once your station has your yes"),
        "{waiting}"
    );
    assert!(waiting.contains("`rrn wallet submit`"), "{waiting}");

    wjson(&bob, &["confirm", &first]).await;
    let yes = pending_record(&bob).await;
    let waiting = read(&bob, &["transactions"]).await;
    assert!(waiting.contains("your yes is queued"), "{waiting}");
    let (ok, said) = answer(&bob, &["decline", &first], "say no").await;
    assert!(!ok && said.contains("you already said yes"), "{said}");
    assert!(
        said.contains(&format!("rrn wallet abandon {}", &yes[..12])),
        "{said}"
    );
    assert_eq!(pending_record(&bob).await, yes);

    wjson(&bob, &["abandon", &yes]).await;
    let (ok, said) = answer(&bob, &["decline", &first], "say no").await;
    assert!(ok && said.contains("reaches the station first"), "{said}");
    wjson(&bob, &["submit"]).await;

    let (ok, said) = answer(&bob, &["decline", &second], "say no").await;
    assert!(ok, "{said}");
    let no = pending_record(&bob).await;
    let stderr = wfail(&bob, Some(PASS), &["confirm", &second]).await;
    assert!(stderr.contains("you said no"), "{stderr}");
    assert!(
        stderr.contains(&format!("rrn wallet abandon {}", &no[..12])),
        "{stderr}"
    );
    assert_eq!(pending_record(&bob).await, no);
    h.shutdown().await;
}

/// Says yes to `tx_id` with the key of `home` and nothing in its outbox, as the
/// member's phone does.
async fn yes_from_the_phone(h: &Harness, home: &Path, tx_id: &str) {
    let keypair = member_key(home);
    let yes = TransactionConfirmation {
        proposal_id: TransactionId(Hash::from_bytes(
            rrn_station::core::unhex(tx_id).unwrap().try_into().unwrap(),
        )),
        confirmer: Address::from_public_key(keypair.public_key()),
        confirmed_at: now_secs(),
    };
    let signed = SignedPayload::sign(yes, &keypair);
    let frame = rrn_station::rpc_envelope::frame_signed_record(
        &to_canonical_bytes(signed.payload.clone()),
        &signed.signer,
        &signed.signature,
    );
    let station = h.station_addr.parse::<Address>().unwrap();
    let client =
        rrn_station::channel_client::ChannelClient::new(h.url.clone(), *station.public_key());
    let nonce = (now_secs() as u64) * 1_000 + 1_000;
    let params = serde_json::json!({ "signed_confirmation": hex(&frame) });
    client
        .call(&keypair, "submit_confirmation", &params, nonce, now_secs())
        .await
        .expect("the station admits the phone's yes");
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
}

/// A yes the station has cannot be undone: the wallet stops where it signed the
/// yes itself, and says how the no went where it did not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_after_a_delivered_yes_is_not_taken() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let own = pay(&alice, &bob_addr, "1.00").await;
    let phones = pay(&alice, &bob_addr, "2.00").await;
    wjson(&alice, &["submit"]).await;

    wjson(&bob, &["confirm", &own]).await;
    wjson(&bob, &["submit"]).await;
    let (ok, said) = answer(&bob, &["decline", &own], "say no").await;
    assert!(!ok && said.contains("already been confirmed"), "{said}");

    // Once the row of a delivered yes is gone, and for a yes this home never
    // signed, the station is asked.
    yes_from_the_phone(&h, &bob, &phones).await;
    let (ok, said) = answer(&bob, &["decline", &phones], "say no").await;
    assert!(!ok && said.contains("already been confirmed"), "{said}");
    let (ok, said) = answer(&bob, &["decline", &own], "say no").await;
    assert!(!ok, "{said}");
    assert_eq!(pending_rows(&bob, &bob_addr), 0);

    // The phone's yes lands between a queued no and its submit.
    let late = pay(&alice, &bob_addr, "0.50").await;
    wjson(&alice, &["submit"]).await;
    let (ok, said) = answer(&bob, &["decline", &late], "say no").await;
    assert!(ok, "{said}");
    yes_from_the_phone(&h, &bob, &late).await;
    let submitted = everything_said(&bob, &["submit"]).await;

    let refused = format!("your no or take-back of {late}");
    assert!(submitted.contains(&refused), "{submitted}");
    assert!(submitted.contains("tx-confirmed"), "{submitted}");
    let words = "it had already been confirmed, and if that was a mistake";
    assert!(submitted.contains(words), "{submitted}");
    assert!(
        submitted.contains("`rrn wallet transactions` shows how it stands"),
        "{submitted}"
    );
    assert!(
        !submitted.contains("do not confirm it again"),
        "{submitted}"
    );
    assert_eq!(pending_rows(&bob, &bob_addr), 0);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_request_is_taken_back() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_addr) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let request = request(&h, &alice, &bob_addr, 500).await;
    wjson(&alice, &["sync"]).await;
    let payment = pay(&alice, &bob_addr, "3.00").await;
    wjson(&alice, &["submit"]).await;

    let (ok, said) = answer(&alice, &["take-back", &payment], "take back").await;
    assert!(!ok && said.contains("cannot be taken back"), "{said}");
    assert!(
        said.contains(&format!("rrn wallet decline {payment}")),
        "{said}"
    );
    let (ok, said) = answer(&alice, &["decline", &payment], "say no").await;
    assert!(!ok && said.contains("you sent this"), "{said}");
    let (ok, said) = answer(&bob, &["take-back", &payment], "take back").await;
    assert!(!ok && said.contains("not yours to take back"), "{said}");
    assert_eq!(pending_rows(&alice, &alice_addr), 0, "nothing was signed");
    assert_eq!(pending_rows(&bob, &bob_addr), 0, "nothing was signed");

    let (ok, said) = answer(&alice, &["take-back", &request], "take back").await;
    assert!(ok, "{said}");
    assert!(said.contains("5.00 Commons"), "{said}");
    wjson(&alice, &["submit"]).await;

    let synced = read(&bob, &["sync"]).await;
    let told = format!("{alice_addr} took back their request for 5.00 Commons");
    assert!(synced.contains(&told), "{synced}");
    let listed = read(&alice, &["transactions"]).await;
    assert!(listed.contains("withdrawn"), "{listed}");
    assert!(listed.contains("by you"), "{listed}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_is_declined() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_addr) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let request = request(&h, &alice, &bob_addr, 500).await;

    let (ok, said) = answer(&bob, &["decline", &request], "decline").await;
    assert!(ok, "{said}");
    let asked = format!("{alice_addr} asks you for 5.00 Commons");
    assert!(said.contains(&asked), "{said}");
    wjson(&bob, &["submit"]).await;
    let again = read(&bob, &["decline", &request]).await;
    assert!(again.contains("already said no"), "{again}");
    assert_eq!(pending_rows(&bob, &bob_addr), 0);

    let synced = read(&alice, &["sync"]).await;
    let told = format!("{bob_addr} said no to your request for 5.00 Commons");
    assert!(synced.contains(&told), "{synced}");
    h.shutdown().await;
}

/// The record hash of the pending row of `kind`.
async fn pending_of_kind(home: &Path, kind: &str) -> String {
    let shown = wjson(home, &["show", "--pending"]).await;
    let rows = shown["rows"].as_array().unwrap();
    let row = rows.iter().find(|row| row["record_kind"] == kind).unwrap();
    row["record_hash"].as_str().unwrap().to_string()
}

/// A payee who delivers a voucher's payment themselves, changing their mind
/// twice, still lands the no in one delivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_never_travels_ahead_of_the_payment_it_carries() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let issued = wjson(&alice, &["cert", "request", "5"]).await;
    let cert = issued["cert_id"].as_str().unwrap();
    let voucher = dir.path().join("voucher.txt");
    let voucher = voucher.to_str().unwrap();
    let paid = [
        "pay",
        &bob_addr,
        "2.00",
        "--cert",
        cert,
        "--voucher-out",
        voucher,
    ];
    wjson(&alice, &paid).await;
    let decline = ["decline", "--from", voucher];

    let (ok, said) = answer(&bob, &decline, "say no").await;
    assert!(ok, "{said}");
    let early = wsaid(&bob, &["submit"]).await;
    assert!(
        early.contains("has not received that payment yet"),
        "{early}"
    );
    let no = pending_of_kind(&bob, "rrn.tx.close").await;
    wjson(&bob, &["abandon", &no]).await;
    wjson(&bob, &["confirm", "--from", voucher]).await;
    let yes = pending_of_kind(&bob, "rrn.tx.confirmation").await;
    wjson(&bob, &["abandon", &yes]).await;
    let (ok, said) = answer(&bob, &decline, "say no").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;

    assert_eq!(pending_rows(&bob, &bob_addr), 0);
    let listed = read(&bob, &["transactions"]).await;
    assert!(listed.contains("said no"), "{listed}");
    h.shutdown().await;
}

/// The payer is told before signing, and after a no, what a certificate keeps.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_to_a_certificate_payment_says_what_stays_used() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let issued = wjson(&alice, &["cert", "request", "5"]).await;
    let cert = issued["cert_id"].as_str().unwrap();

    let warned = wsaid(&alice, &["pay", &bob_addr, "2.00", "--cert", cert]).await;
    assert!(warned.contains("stays used"), "{warned}");
    let paid = wjson(&alice, &["show", "--pending"]).await;
    let tx_id = paid["rows"][0]["record_hash"].as_str().unwrap().to_string();
    wjson(&alice, &["submit"]).await;

    let (ok, said) = answer(&bob, &["decline", &tx_id], "say no").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;

    let synced = read(&alice, &["sync"]).await;
    let kept = "2.00 Commons stays used on your certificate";
    assert!(synced.contains(kept), "{synced}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_from_a_wallet_paired_for_paying_out_says_to_have_it_carried() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let tx_id = pay(&alice, &bob_addr, "1.00").await;
    let note = note_from(&alice, &tx_id, &dir.path().join("note.txt")).await;
    wjson(&alice, &["submit"]).await;
    let named = serde_json::json!({ "address": bob_addr });
    for method in ["unpair", "enroll_retire"] {
        socket_call(&h.client(), method, named.clone()).await;
    }
    let code = wjson(&bob, &["pair", "--url", &h.url]).await["code"].clone();
    let mut confirm = named.clone();
    confirm["code"] = code;
    confirm["money_only"] = true.into();
    socket_call(&h.client(), "pair_confirm", confirm).await;
    let (ok, said) = answer(&bob, &["decline", "--from", &note], "say no").await;
    assert!(ok, "{said}");

    let submitted = everything_said(&bob, &["submit"]).await;

    assert!(submitted.contains("have it carried"), "{submitted}");
    assert!(!submitted.contains("ask your operator"), "{submitted}");
    h.shutdown().await;
}

fn back_up(h: &Harness, to: &Path) -> PathBuf {
    let out = to.join("station.rrnbak");
    create_backup(&h.station_data_dir(), STATION_PASS, &out, now_secs()).unwrap();
    out
}

async fn restored(h: Harness, archive: &Path, homes: &[&Path]) -> Harness {
    let Harness {
        station,
        socket: _,
        station_addr: _,
        url: _,
        _dir: dir,
    } = h;
    station.shutdown().await;
    let options = RestoreOptions {
        force: true,
        adopt_config: false,
    };
    restore_backup(archive, dir.path(), STATION_PASS, options).unwrap();
    rrn_station::restore_review::confirm(dir.path(), now_secs()).unwrap();
    let h = Harness::serve(dir, now_secs()).await;
    for home in homes {
        set_wallet_meta(home, "station_url", &h.url);
    }
    h
}

async fn listed_as(home: &Path, tx_id: &str) -> String {
    let listed = wjson(home, &["transactions"]).await;
    let rows = listed["transactions"].as_array().unwrap();
    let row = rows.iter().find(|row| row["id"] == tx_id);
    row.map_or_else(String::new, |row| {
        row["state"].as_str().unwrap().to_string()
    })
}

struct Unanswered {
    h: Harness,
    alice: PathBuf,
    bob: PathBuf,
    tx_id: String,
    archive: PathBuf,
}

async fn a_waiting_payment(dir: &Path) -> Unanswered {
    let h = Harness::start(false).await;
    let (alice, _) = member(&h, dir, "alice").await;
    let (bob, bob_addr) = member(&h, dir, "bob").await;
    let tx_id = pay(&alice, &bob_addr, "3.00").await;
    wjson(&alice, &["submit"]).await;
    let archive = back_up(&h, dir);
    Unanswered {
        h,
        alice,
        bob,
        tx_id,
        archive,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_is_sent_again_where_a_restored_station_waits() {
    let dir = tempfile::tempdir().unwrap();
    let Unanswered {
        h,
        bob,
        tx_id,
        archive,
        ..
    } = a_waiting_payment(dir.path()).await;
    let (ok, said) = answer(&bob, &["decline", &tx_id], "say no").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;
    let h = restored(h, &archive, &[&bob]).await;
    assert_eq!(listed_as(&bob, &tx_id).await, "pending");

    let (ok, said) = answer(&bob, &["decline", &tx_id], "say no").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;

    assert_eq!(listed_as(&bob, &tx_id).await, "cancelled");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_is_sent_again_where_a_restored_station_waits() {
    let dir = tempfile::tempdir().unwrap();
    let Unanswered {
        h,
        bob,
        tx_id,
        archive,
        ..
    } = a_waiting_payment(dir.path()).await;
    wjson(&bob, &["confirm", &tx_id]).await;
    wjson(&bob, &["submit"]).await;
    let h = restored(h, &archive, &[&bob]).await;
    assert_eq!(listed_as(&bob, &tx_id).await, "pending");

    let again = wjson(&bob, &["confirm", &tx_id]).await;
    assert_eq!(again["state"], "pending", "{again}");
    wjson(&bob, &["submit"]).await;

    assert_eq!(listed_as(&bob, &tx_id).await, "confirmed");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_take_back_is_sent_again_where_a_restored_station_waits() {
    let dir = tempfile::tempdir().unwrap();
    let h = Harness::start(false).await;
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (_, bob_addr) = member(&h, dir.path(), "bob").await;
    let tx_id = request(&h, &alice, &bob_addr, 500).await;
    wjson(&alice, &["sync"]).await;
    let archive = back_up(&h, dir.path());
    let (ok, said) = answer(&alice, &["take-back", &tx_id], "take back").await;
    assert!(ok, "{said}");
    wjson(&alice, &["submit"]).await;
    let h = restored(h, &archive, &[&alice]).await;
    assert_eq!(listed_as(&alice, &tx_id).await, "pending");

    let (ok, said) = answer(&alice, &["take-back", &tx_id], "take back").await;
    assert!(ok, "{said}");
    wjson(&alice, &["submit"]).await;

    assert_eq!(listed_as(&alice, &tx_id).await, "cancelled");
    h.shutdown().await;
}

async fn push_the_no_out_of_the_outbox(alice: &Path, bob: &Path) {
    let alice_addr = wjson(alice, &["status"]).await["address"].clone();
    pay(bob, alice_addr.as_str().unwrap(), "0.10").await;
    wjson(bob, &["submit"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_to_what_was_refused_asks_once_the_no_is_pruned() {
    let dir = tempfile::tempdir().unwrap();
    let Unanswered {
        h,
        alice,
        bob,
        tx_id,
        archive,
    } = a_waiting_payment(dir.path()).await;
    let (ok, said) = answer(&bob, &["decline", &tx_id], "say no").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;
    push_the_no_out_of_the_outbox(&alice, &bob).await;
    let h = restored(h, &archive, &[&bob]).await;

    let (ok, said) = answer(&bob, &["confirm", &tx_id], "").await;
    assert!(!ok && said.contains("You said no"), "{said}");
    assert!(said.contains("nothing was signed"), "{said}");

    let (ok, said) = answer(&bob, &["confirm", &tx_id], "say yes").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;
    assert_eq!(listed_as(&bob, &tx_id).await, "confirmed");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_yes_asks_after_an_abandoned_no_that_arrived() {
    let dir = tempfile::tempdir().unwrap();
    let Unanswered {
        h,
        alice,
        bob,
        tx_id,
        archive,
    } = a_waiting_payment(dir.path()).await;
    let (ok, said) = answer(&bob, &["decline", &tx_id], "say no").await;
    assert!(ok, "{said}");
    let (_, delivery) = exported(&bob, &dir.path().join("out")).await;
    let no = pending_record(&bob).await;
    wjson(&bob, &["abandon", &no]).await;
    // Its row is gone before the wallet hears that the no arrived.
    push_the_no_out_of_the_outbox(&alice, &bob).await;
    let reply = courier_submits(&h, &delivery).await;
    let receipt = answer_file(&reply, &dir.path().join("receipt.txt"));
    wjson(&bob, &["receipts", "apply", "--in", &receipt]).await;
    let h = restored(h, &archive, &[&bob]).await;

    let (ok, said) = answer(&bob, &["confirm", &tx_id], "").await;

    assert!(!ok && said.contains("You said no"), "{said}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_yes_after_a_no_is_not_asked_about_again() {
    let dir = tempfile::tempdir().unwrap();
    let Unanswered {
        h,
        bob,
        tx_id,
        archive,
        ..
    } = a_waiting_payment(dir.path()).await;
    let (ok, said) = answer(&bob, &["decline", &tx_id], "say no").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;
    let h = restored(h, &archive, &[&bob]).await;
    let (ok, said) = answer(&bob, &["confirm", &tx_id], "say yes").await;
    assert!(ok, "{said}");

    let (ok, said) = answer(&bob, &["confirm", &tx_id], "").await;
    assert!(ok && !said.contains("You said no"), "{said}");

    wjson(&bob, &["submit"]).await;
    let (ok, said) = answer(&bob, &["confirm", &tx_id], "").await;
    assert!(ok && !said.contains("You said no"), "{said}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_no_the_station_forgot_is_not_called_final_once_it_is_confirmed() {
    let dir = tempfile::tempdir().unwrap();
    let Unanswered {
        h,
        bob,
        tx_id,
        archive,
        ..
    } = a_waiting_payment(dir.path()).await;
    let (ok, said) = answer(&bob, &["decline", &tx_id], "say no").await;
    assert!(ok, "{said}");
    wjson(&bob, &["submit"]).await;
    let h = restored(h, &archive, &[&bob]).await;
    yes_from_the_phone(&h, &bob, &tx_id).await;

    let stderr = wfail(&bob, Some(PASS), &["confirm", &tx_id]).await;

    assert!(stderr.contains("already been confirmed"), "{stderr}");
    assert!(!stderr.contains("It is final"), "{stderr}");

    h.station.clock().advance(3 * 86_400);
    assert_eq!(h.station.sweep().await, 1);
    h.station.clock().set(now_secs());
    assert_eq!(listed_as(&bob, &tx_id).await, "settled");
    let stderr = wfail(&bob, Some(PASS), &["confirm", &tx_id]).await;
    assert!(stderr.contains("already been confirmed"), "{stderr}");
    assert!(!stderr.contains("before it settles"), "{stderr}");
    h.shutdown().await;
}
