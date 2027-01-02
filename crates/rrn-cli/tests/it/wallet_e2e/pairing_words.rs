//! What `rrn wallet pair` says to the member and to their operator.

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wrong_clock_is_said_in_words_with_the_time_here() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "w", &h.station_addr).await;

    // 2001-09-09 01:46:40 UTC, far outside what any station allows.
    let (ok, _, stderr) = run_wallet_at(&home, 1_000_000_000, &["pair", "--url", &h.url]).await;

    assert!(!ok);
    assert!(stderr.contains("this computer's clock"), "{stderr}");
    assert!(stderr.contains("2001-09-09 01:46 UTC"), "{stderr}");
    assert!(!stderr.contains("requested_at"), "{stderr}");
    h.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_line_for_the_operator_says_what_a_retired_key_needs() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, _) = init_wallet(dir.path(), "w", &h.station_addr).await;
    let mut cmd = wallet_command(&home, "text", &["pair", "--url", &h.url]);
    cmd.env("RRN_WALLET_PASSPHRASE", PASS);

    let (ok, stdout, stderr) = tokio::task::spawn_blocking(move || finish(cmd))
        .await
        .unwrap();

    assert!(ok, "{stderr}");
    assert!(
        stdout.contains("have the operator run: station pair-mobile"),
        "{stdout}"
    );
    assert!(stdout.contains("--money-only"), "{stdout}");
    assert!(stdout.contains("retired"), "{stdout}");
    h.shutdown().await;
}
