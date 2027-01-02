use rrn_station::clock::utc;

use super::say_no::{member, pay, request};
use super::*;

/// The day `secs` from now falls on, as the wallet prints it.
fn day_after(secs: i64) -> String {
    utc(now_secs() + secs)[..10].to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirm_says_until_when_a_payment_could_be_contested() {
    let h = Harness::start_with(
        "\n[settlement]\ntier1_window_seconds = 86400\ntier2_window_seconds = 172800\n",
    )
    .await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = member(&h, dir.path(), "bob").await;
    let small = pay(&alice, &bob_addr, "1.00").await;
    let large = pay(&alice, &bob_addr, "5.00").await;
    wjson(&alice, &["submit"]).await;
    let (carol, _) = member(&h, dir.path(), "carol").await;
    let asked = request(&h, &carol, &bob_addr, 200).await;

    for (tx_id, window) in [(&small, 86_400), (&large, 172_800)] {
        let said = wsaid(&bob, &["confirm", tx_id]).await;
        let until = format!("if you confirm now: yours on {}", day_after(window));
        assert!(said.contains(&until), "{said}");
        assert!(said.contains("UTC unless contested"), "{said}");
    }
    let said = wfail(&bob, Some(PASS), &["confirm", &asked]).await;
    let until = format!("if you confirm now: paid on {}", day_after(86_400));
    assert!(said.contains(&until), "{said}");
    assert!(said.contains("--accept-debit"), "{said}");
    h.shutdown().await;
}

/// A file says nothing of a station's windows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_confirm_from_a_note_without_the_station_names_no_time() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (alice, _) = member(&h, dir.path(), "alice").await;
    let (bob, bob_addr) = init_wallet(dir.path(), "bob", &h.station_addr).await;
    let tx_id = pay(&alice, &bob_addr, "1.00").await;
    let note = note_from(&alice, &tx_id, &dir.path().join("note.txt")).await;

    let said = wsaid(&bob, &["confirm", "--from", &note, "--unbacked"]).await;

    assert!(!said.contains("unless contested"), "{said}");
    h.shutdown().await;
}
