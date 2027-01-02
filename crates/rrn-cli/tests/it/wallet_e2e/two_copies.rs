//! Two copies of one wallet (ADR-0052): each record is judged on its own, and
//! the member is told that another copy has signed.

use super::*;

/// Runs a command without expecting either outcome.
async fn ran(home: &Path, args: &[&str]) -> (bool, String, String) {
    let home = home.to_path_buf();
    let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = owned.iter().map(String::as_str).collect();
        run_wallet(&home, Some(PASS), &refs)
    })
    .await
    .unwrap()
}

/// One wallet with one delivered payment, and a copy of it on another machine.
async fn a_wallet_and_its_copy(h: &Harness, dir: &Path) -> (PathBuf, PathBuf, String) {
    let (home, member) = init_wallet(&dir.join("a"), "w", &h.station_addr).await;
    pair_and_confirm(h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    pay(h, &home, "1.00").await;
    wjson(&home, &["submit"]).await;
    let copy = dir.join("b").join("w");
    copy_home(&home, &copy);
    wjson(&copy, &["sync"]).await;
    (home, copy, member)
}

async fn pay(h: &Harness, home: &Path, amount: &str) {
    wjson(home, &["pay", &h.station_addr, amount]).await;
}

async fn vote(home: &Path, proposal: &str) {
    wjson(home, &["vote", &proposal.repeat(32), "yes"]).await;
}

/// The amounts of `member`'s payments the station's log holds, in log order.
fn admitted(h: &Harness, member: &str) -> Vec<i64> {
    let db = Database::open(&h._dir.path().join("station.db")).unwrap();
    let who: Address = member.parse().unwrap();
    AppendLog::new(&db)
        .iter_from(0)
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            rrn_crypto::serialize::from_canonical_bytes::<TransactionProposal>(&e.payload.bytes)
                .ok()
        })
        .filter(|p| p.sender == who)
        .map(|p| p.amount_centi)
        .collect()
}

/// Makes the wallet's next write of `key` fail, until [`heal`].
fn fail_writes_of(home: &Path, key: &str) {
    sql(
        home,
        &format!(
            "CREATE TRIGGER injected BEFORE INSERT ON wallet_meta WHEN NEW.key = '{key}' \
             BEGIN SELECT RAISE(ABORT, 'injected'); END"
        ),
    );
}

fn heal(home: &Path) {
    sql(home, "DROP TRIGGER injected");
}

fn sql(home: &Path, statement: &str) {
    rusqlite::Connection::open(home.join("wallet.db"))
        .unwrap()
        .execute_batch(statement)
        .unwrap();
}

/// What a `sync` reply warns of another copy, if anything.
fn warned(synced: &serde_json::Value) -> Option<&str> {
    synced["other_copy"].as_str()
}

/// A payment signed with the member's key that this wallet did not sign, sent
/// online as a phone sends one.
async fn pays_from_elsewhere(h: &Harness, home: &Path, number: u64) {
    let kp = member_key(home);
    let now = now_secs();
    let payment = TransactionProposal::new(
        Address::from_public_key(kp.public_key()),
        someone_else().parse().unwrap(),
        700,
        None,
        number,
        now,
        now + 86_400,
    );
    submit_signed_as(h, &kp, payment).await;
    // The helper's transport nonce runs a second ahead of the wallet's.
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_at_a_used_position_is_delivered_and_judged_on_its_own() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, member) = a_wallet_and_its_copy(&h, dir.path()).await;
    pay(&h, &copy, "2.00").await;
    vote(&home, "ab").await;
    wjson(&home, &["submit"]).await;

    let submitted = wjson(&copy, &["submit"]).await;

    assert_eq!(submitted["applied"], 1, "{submitted}");
    assert_eq!(admitted(&h, &member), [100, 200]);
    assert_eq!(equivocations(&h), 0);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_level_with_the_station_is_told_once_and_goes_on() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    vote(&home, "ab").await;
    vote(&copy, "cd").await;
    wjson(&copy, &["submit"]).await;

    let first = wjson(&home, &["sync"]).await;
    assert_eq!(first["chain_state"], "unknown", "{first}");
    assert!(
        first["blocked"]
            .as_str()
            .is_some_and(|b| b.contains("Another copy of your key has signed")),
        "{first}"
    );
    for _ in 0..2 {
        let synced = wjson(&home, &["sync"]).await;
        assert_eq!(synced["chain_state"], "anchored", "{synced}");
        assert_eq!(warned(&synced), None, "{synced}");
    }
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sync_that_fails_after_finding_another_copy_warns_again() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    vote(&home, "ab").await;
    vote(&copy, "cd").await;
    vote(&copy, "ef").await;
    wjson(&copy, &["submit"]).await;
    fail_writes_of(&home, "nonce_cursor");
    wfail(&home, Some(PASS), &["sync"]).await;
    heal(&home);

    let synced = wjson(&home, &["sync"]).await;

    assert_eq!(synced["chain_state"], "unknown", "{synced}");
    assert!(warned(&synced).is_some(), "{synced}");
    let synced = wjson(&home, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sync_cut_off_while_it_stops_leaves_no_certificate_spendable() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert = issued["cert_id"].as_str().unwrap().to_string();
    vote(&home, "ab").await;
    vote(&copy, "cd").await;
    wjson(&copy, &["submit"]).await;
    fail_writes_of(&home, "chain_state");
    wfail(&home, Some(PASS), &["sync"]).await;
    heal(&home);

    let station = h.station_addr.clone();
    wfail(
        &home,
        Some(PASS),
        &["pay", &station, "1.00", "--cert", &cert],
    )
    .await;

    let synced = wjson(&home, &["sync"]).await;
    assert!(warned(&synced).is_some(), "{synced}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_warning_is_owed_until_a_sync_has_printed_it() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    wjson(&home, &["sync"]).await;
    pays_from_elsewhere(&h, &home, 1).await;
    // After the cursor has moved to the station's number, before the reply.
    fail_writes_of(&home, "last_sync_at");
    wfail(&home, Some(PASS), &["sync"]).await;
    heal(&home);
    // Signing past the other copy's number does not settle the debt.
    pay(&h, &home, "1.00").await;

    let synced = wjson(&home, &["sync"]).await;

    assert!(warned(&synced).is_some(), "{synced}");
    assert_eq!(warned(&wjson(&home, &["sync"]).await), None);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_signed_elsewhere_is_reported_once_and_stops_nothing() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert = issued["cert_id"].as_str().unwrap().to_string();
    wjson(&home, &["sync"]).await;
    pays_from_elsewhere(&h, &home, 2).await;

    let synced = wjson(&home, &["sync"]).await;

    assert!(
        warned(&synced).is_some_and(|w| w.contains("Another copy of your key has signed")),
        "{synced}"
    );
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["blocked"], serde_json::Value::Null, "{synced}");
    assert_eq!(warned(&wjson(&home, &["sync"]).await), None);
    let station = h.station_addr.clone();
    wjson(&home, &["pay", &station, "1.00", "--cert", &cert]).await;
    h.shutdown().await;
}

/// A thief can put a payment at a position the wallet already used, where no
/// chain head shows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_hidden_at_a_used_position_is_reported() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, member) = a_wallet_and_its_copy(&h, dir.path()).await;
    wjson(&home, &["sync"]).await;
    seed_outbox_entry_numbered(&h, &member_key(&home), 0, 1).await;
    assert_eq!(admitted(&h, &member), [100, 100]);

    let synced = wjson(&home, &["sync"]).await;

    assert!(warned(&synced).is_some(), "{synced}");
    h.shutdown().await;
}

/// A payment of `number`, delivered at outbox `position`.
async fn seed_outbox_entry_numbered(h: &Harness, key: &Keypair, position: u64, number: u64) {
    let author = Address::from_public_key(key.public_key());
    let now = now_secs();
    let payment = TransactionProposal::new(
        author,
        h.station_addr.parse().unwrap(),
        100,
        None,
        number,
        now,
        now + 86_400,
    );
    let signed = SignedProposal::sign(payment, key);
    let entry = OutboxEntry::wrapping(author, position, Hash::from_bytes([0u8; 32]), &signed, now);
    let bundle = Bundle::new(
        vec![EntryEnvelope::from_signed(&SignedPayload::sign(entry, key))],
        now,
    );
    socket_call(
        &h.client(),
        "bundle_submit",
        serde_json::json!({ "bundle_hex": hex(&bundle.encode()) }),
    )
    .await;
}

/// The station's next number runs ahead of the wallet's cursor here, and every
/// payment it counts is this wallet's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_payment_that_lands_later_is_not_another_copys() {
    let r = Refusal::new("86400").await;
    wjson(&r.home, &["cert", "return", &r.cert_id]).await;
    wjson(&r.home, &["submit"]).await;
    let cursor = wjson(&r.home, &["status"]).await["nonce_cursor"].clone();
    assert_eq!(cursor, 1, "the refusal freed the number");
    courier_delivers(&r.h, &r.copy).await;

    let synced = wjson(&r.home, &["sync"]).await;

    assert_eq!(synced["nonce_cursor"], 2, "{synced}");
    assert_eq!(warned(&synced), None, "{synced}");
    r.h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn everyday_use_of_one_copy_never_warns() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let quiet = |synced: serde_json::Value| assert_eq!(warned(&synced), None, "{synced}");
    pair_and_confirm(&h, &home, &member).await;
    quiet(wjson(&home, &["sync"]).await);
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert = issued["cert_id"].as_str().unwrap().to_string();
    quiet(wjson(&home, &["sync"]).await);
    // A certificate spend takes no number.
    let station = h.station_addr.clone();
    wjson(&home, &["pay", &station, "1.00", "--cert", &cert]).await;
    // Delivered by courier, with the receipt never read.
    pay(&h, &home, "2.00").await;
    let (_, delivery) = exported(&home, &dir.path().join("carried")).await;
    courier_submits(&h, &delivery).await;
    quiet(wjson(&home, &["sync", "--no-receipts"]).await);
    quiet(wjson(&home, &["sync"]).await);
    // Refused at the debt floor, which frees the number.
    pay(&h, &home, "30.00").await;
    wjson(&home, &["submit"]).await;
    quiet(wjson(&home, &["sync"]).await);
    // Expired before it is delivered.
    pay(&h, &home, "3.00").await;
    let (_, late) = exported(&home, &dir.path().join("late")).await;
    let now = h.station.clock().now();
    h.station.clock().set(now + 2 * 86_400);
    courier_submits(&h, &late).await;
    h.station.clock().set(now);
    quiet(wjson(&home, &["sync"]).await);
    quiet(wjson(&home, &["sync"]).await);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_home_is_not_warned_of_what_it_signed_before() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    let backup = dir.path().join("backup");
    copy_home(&home, &backup);
    pay(&h, &home, "2.00").await;
    wjson(&home, &["submit"]).await;
    restore_home(&backup, &home);

    for _ in 0..2 {
        let synced = wjson(&home, &["sync"]).await;
        assert_eq!(synced["chain_state"], "anchored", "{synced}");
        assert_eq!(warned(&synced), None, "{synced}");
    }
    h.shutdown().await;
}

/// A restored home with payments still queued is told, since the copy it was
/// taken from may have made them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restored_home_with_queued_payments_is_told_what_waits() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    let bob = someone_else();
    wjson(&home, &["pay", &bob, "2.00"]).await;
    let restored = dir.path().join("c").join("w");
    copy_home(&home, &restored);
    vote(&copy, "ab").await;
    vote(&copy, "cd").await;
    wjson(&copy, &["submit"]).await;
    // The restore re-anchors in the sync that then fails to print.
    fail_writes_of(&restored, "last_sync_at");
    wfail(&restored, Some(PASS), &["sync"]).await;
    heal(&restored);

    let synced = wjson(&restored, &["sync"]).await;

    assert!(warned(&synced).is_some(), "{synced}");
    assert_eq!(synced["waiting_payments"][0]["receiver"], bob, "{synced}");
    assert_eq!(synced["waiting_payments"][0]["amount_centi"], 200);
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_payment_can_be_abandoned_once_another_copy_is_found() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, member) = a_wallet_and_its_copy(&h, dir.path()).await;
    let bob = someone_else();
    let issued = wjson(&home, &["cert", "request", "5"]).await;
    let cert = issued["cert_id"].as_str().unwrap().to_string();
    wjson(&home, &["pay", &bob, "0.50", "--cert", &cert]).await;
    // Signed at an earlier second: paid again in the same one, the payment
    // would be the dropped one over again.
    let (ok, _, stderr) = run_wallet_at(&home, now_secs() - 5, &["pay", &bob, "2.00"]).await;
    assert!(ok, "{stderr}");
    let hashes = pending_hashes(&home).await;
    let (by_certificate, ordinary) = (&hashes[0], &hashes[1]);
    let stderr = wfail(&home, Some(PASS), &["abandon", ordinary]).await;
    assert!(stderr.contains("in flight"), "got: {stderr}");
    vote(&copy, "ab").await;
    vote(&copy, "cd").await;
    wjson(&copy, &["submit"]).await;

    let synced = wjson(&home, &["sync"]).await;

    let text = warned(&synced).unwrap_or_default();
    for needed in [
        "0.50",
        "2.00",
        &bob,
        "rrn wallet abandon",
        "can still arrive",
    ] {
        assert!(text.contains(needed), "no {needed:?} in: {synced}");
    }
    let stderr = wfail(&home, Some(PASS), &["abandon", by_certificate]).await;
    assert!(stderr.contains("certificate"), "got: {stderr}");
    let (ok, said, _) = ran(&home, &["abandon", ordinary]).await;
    assert!(ok);
    assert!(said.contains(ordinary.as_str()), "{said}");
    assert_eq!(
        pending_hashes(&home).await,
        std::slice::from_ref(by_certificate)
    );

    // The dropped copy may still arrive, so until `sync` frees its number only
    // a payment that excludes it is signed to its receiver.
    assert_eq!(refused_on_record(&home).await, 1);
    assert_eq!(warned(&wjson(&home, &["sync"]).await), None);
    wjson(&home, &["pay", &bob, "2.00"]).await;
    wjson(&home, &["submit"]).await;
    assert_eq!(admitted(&h, &member), [100, 50, 200]);
    h.shutdown().await;
}

/// The same bill paid from both copies, for each thing the home signed first
/// and each order of delivery. Only a copy that used a payment number for
/// something else, delivered second, pays it twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_bill_paid_from_both_copies_in_six_orders() {
    for first in ["nothing", "vote", "payment"] {
        for copy_first in [false, true] {
            let h = Harness::start(false).await;
            let dir = tempfile::tempdir().unwrap();
            let (home, copy, member) = a_wallet_and_its_copy(&h, dir.path()).await;
            let bob = someone_else();
            wjson(&copy, &["pay", &bob, "2.00"]).await;
            match first {
                "vote" => vote(&home, "ab").await,
                "payment" => pay(&h, &home, "5.00").await,
                _ => {}
            }
            wjson(&home, &["pay", &bob, "2.01"]).await;

            let order = if copy_first {
                [&copy, &home]
            } else {
                [&home, &copy]
            };
            for wallet in order {
                wjson(wallet, &["submit"]).await;
            }

            let bills = admitted(&h, &member)
                .iter()
                .filter(|amount| [200, 201].contains(*amount))
                .count();
            let twice = first == "payment" && copy_first;
            assert_eq!(
                bills,
                if twice { 2 } else { 1 },
                "{first}, copy first: {copy_first}"
            );
            assert_eq!(equivocations(&h), 0);
            h.shutdown().await;
        }
    }
}

/// A seventh order: the position is used and the payment number is free, so
/// the station would take the second payment. `sync` names it, and the member
/// drops it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_seventh_order_is_stopped_by_dropping_the_second_payment() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, member) = a_wallet_and_its_copy(&h, dir.path()).await;
    let bob = someone_else();
    pay(&h, &copy, "5.00").await;
    wjson(&copy, &["pay", &bob, "2.00"]).await;
    let second_bill = pending_hashes(&copy).await[1].clone();
    wjson(&home, &["pay", &bob, "2.01"]).await;
    vote(&home, "ab").await;
    wjson(&home, &["submit"]).await;

    let synced = wjson(&copy, &["sync"]).await;
    let listed = synced["waiting_payments"].to_string();
    assert!(listed.contains(&second_bill), "{synced}");
    wjson(&copy, &["abandon", &second_bill]).await;
    wjson(&copy, &["sync"]).await;
    wjson(&copy, &["submit"]).await;

    assert_eq!(admitted(&h, &member), [100, 201]);
    assert_eq!(equivocations(&h), 0);
    h.shutdown().await;
}

/// The other copy's records are few enough that the station's highest sits
/// below this home's head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conflict_below_the_head_is_found() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    for amount in ["2.00", "2.10", "2.20"] {
        pay(&h, &copy, amount).await;
    }
    vote(&home, "ab").await;
    wjson(&home, &["submit"]).await;

    let synced = wjson(&copy, &["sync"]).await;

    assert!(warned(&synced).is_some(), "{synced}");
    assert_eq!(synced["chain_state"], "unknown", "{synced}");
    let synced = wjson(&copy, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    h.shutdown().await;
}

/// Two homes on one machine that signed the same position, neither delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn level_homes_on_one_machine_are_told_once_and_go_on() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, copy, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    vote(&copy, "ab").await;
    vote(&home, "cd").await;
    let brought = dir.path().join("a").join("w2");
    copy_home(&copy, &brought);

    let first = wjson(&brought, &["sync"]).await;
    assert_eq!(first["chain_state"], "unknown", "{first}");
    assert!(warned(&first).is_some(), "{first}");
    for _ in 0..2 {
        let synced = wjson(&brought, &["sync"]).await;
        assert_eq!(synced["chain_state"], "anchored", "{synced}");
        assert_eq!(warned(&synced), None, "{synced}");
    }
    wjson(&home, &["submit"]).await;
    wjson(&brought, &["submit"]).await;
    assert_eq!(equivocations(&h), 0);
    h.shutdown().await;
}

/// A crash mid-signing leaves the guard one entry ahead of the home, which no
/// other copy signed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guard_ahead_after_a_crash_warns_of_no_other_copy() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, member) = a_wallet_and_its_copy(&h, dir.path()).await;
    pay(&h, &home, "2.00").await;
    write_guard(&home, &member, 2, &[7u8; 32]);

    let synced = wjson(&home, &["sync"]).await;

    assert_eq!(synced["reanchored"], true, "{synced}");
    assert_eq!(warned(&synced), None, "{synced}");
    h.shutdown().await;
}

/// Dropping a queued payment whose number nothing has used leaves a hole that
/// the payments queued after it wait on, so `abandon` names them. A courier may
/// have delivered the dropped one since the last `sync`, and then the ones
/// still queued go through: paying one again would pay it twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn abandoning_under_later_payments_names_them() {
    for dropped_one_arrived in [false, true] {
        let h = Harness::start(false).await;
        let dir = tempfile::tempdir().unwrap();
        let (home, copy, member) = a_wallet_and_its_copy(&h, dir.path()).await;
        vote(&copy, "ab").await;
        wjson(&copy, &["submit"]).await;
        wjson(&home, &["sync"]).await;
        wjson(&home, &["sync"]).await;
        let (bob, carol) = (someone_else(), someone_else());
        wjson(&home, &["pay", &bob, "2.00"]).await;
        if dropped_one_arrived {
            let (_, sheet) = exported(&home, &dir.path().join("sheet")).await;
            courier_submits(&h, &sheet).await;
        }
        wjson(&home, &["pay", &carol, "3.00"]).await;
        let hashes = pending_hashes(&home).await;

        let said = wsaid(&home, &["abandon", &hashes[0]]).await;

        for needed in [
            &hashes[1][..12],
            "3.00",
            &carol,
            "`rrn wallet submit` still sends them",
            "Do not pay one again unless the station has refused it",
        ] {
            assert!(said.contains(needed), "no {needed:?} in: {said}");
        }
        wjson(&home, &["submit"]).await;
        let expected: &[i64] = if dropped_one_arrived {
            &[100, 200, 300]
        } else {
            &[100]
        };
        assert_eq!(admitted(&h, &member), expected);
        h.shutdown().await;
    }
}

/// The payment the backup holds as queued has reached the station, whether or
/// not the old home read its receipt first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_is_not_warned_of_a_payment_the_station_has() {
    for receipt_read_before in [false, true] {
        let h = Harness::start(false).await;
        let dir = tempfile::tempdir().unwrap();
        let (home, _, _) = a_wallet_and_its_copy(&h, dir.path()).await;
        pay(&h, &home, "2.00").await;
        let backup = dir.path().join("backup");
        copy_home(&home, &backup);
        wjson(&home, &["submit"]).await;
        vote(&home, "ab").await;
        wjson(&home, &["submit"]).await;
        if receipt_read_before {
            wjson(&home, &["sync"]).await;
        }
        restore_home(&backup, &home);

        let synced = wjson(&home, &["sync"]).await;

        assert_eq!(warned(&synced), None, "{receipt_read_before}: {synced}");
        h.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_transport_nonce_leaves_a_restored_home_known_to_be_old() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, _) = a_wallet_and_its_copy(&h, dir.path()).await;
    let backup = dir.path().join("backup");
    copy_home(&home, &backup);
    let this_machine_clock = now_secs();
    let old_machine_clock = this_machine_clock + 5;
    let past_the_old_machines = old_machine_clock + 5;
    pay(&h, &home, "2.00").await;
    let (ok, _, said) = run_wallet_at(&home, old_machine_clock, &["submit"]).await;
    assert!(ok, "{said}");
    restore_home(&backup, &home);
    let (ok, _, said) = run_wallet_at(&home, this_machine_clock, &["sync"]).await;
    assert!(!ok && said.contains("older than your latest one"), "{said}");
    let status = wjson(&home, &["status"]).await;
    assert_eq!(status["unknown_reason"], "moved-or-restored", "{status}");
    let (ok, out, said) = run_wallet_at(&home, past_the_old_machines, &["sync"]).await;
    assert!(ok, "{said}");
    let synced: serde_json::Value = serde_json::from_str(&out).unwrap();

    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(warned(&synced), None, "{synced}");
    h.shutdown().await;
}

/// A home from before the numbers it signed were kept counts them from its
/// cursor, which a change of station resets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changing_station_right_after_an_upgrade_warns_of_nothing() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _, member) = a_wallet_and_its_copy(&h, dir.path()).await;
    sql(
        &home,
        "DELETE FROM wallet_meta WHERE key = 'numbers_signed'",
    );
    for station in [some_address(), h.station_addr.clone()] {
        let (ok, _, said) = change_station(&home, &station, "yes").await;
        assert!(ok, "{said}");
    }
    pair_and_confirm(&h, &home, &member).await;

    let synced = wjson(&home, &["sync"]).await;

    assert_eq!(warned(&synced), None, "{synced}");
    h.shutdown().await;
}
