//! Restoring a phone's export, and what a vouch that waits tells its giver.

use base64::Engine as _;

use super::*;

#[test]
fn the_text_a_phone_export_shows_restores_the_wallet() {
    let dir = tempfile::tempdir().unwrap();
    let key = Keypair::generate();
    let member = Address::from_public_key(key.public_key()).to_string();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let sealed = std::fs::read(phone_export(dir.path(), &key)).unwrap();
    // The app shows the sealed file as base64. A paste may wrap and pad it.
    let text = base64::engine::general_purpose::STANDARD.encode(sealed);
    let pasted: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).unwrap())
        .collect();
    let export = dir.path().join("export.txt");
    std::fs::write(&export, format!("  {}\r\n", pasted.join("\r\n "))).unwrap();
    let home = dir.path().join("w");
    let args = [
        "init",
        "--station",
        &station,
        "--restore",
        export.to_str().unwrap(),
    ];

    let (ok, _, stderr) = run_wallet(&home, Some("not the passphrase"), &args);
    assert!(!ok && stderr.contains("passphrase"), "got: {stderr}");

    let (ok, stdout, stderr) = run_wallet(&home, Some(PASS), &args);
    assert!(ok, "restore failed: {stderr}");
    assert!(stdout.contains(&member), "got: {stdout}");
    assert!(
        stderr.contains(&member) && stderr.contains("one device at a time"),
        "got: {stderr}"
    );
}

#[test]
fn a_file_that_is_neither_form_is_refused_as_such() {
    let dir = tempfile::tempdir().unwrap();
    let station = Address::from_public_key(Keypair::generate().public_key()).to_string();
    let export = dir.path().join("notes.txt");
    std::fs::write(&export, "shopping list").unwrap();
    let home = dir.path().join("w");
    let (ok, _, stderr) = run_wallet(
        &home,
        Some(PASS),
        &[
            "init",
            "--station",
            &station,
            "--restore",
            export.to_str().unwrap(),
        ],
    );
    assert!(
        !ok && stderr.contains("neither a wallet file nor the text of a phone export"),
        "got: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_vouch_does_not_send_a_founder_to_be_vouched_for() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (giver, giver_addr) = init_wallet(dir.path(), "giver", &h.station_addr).await;
    let (subject, subject_addr) = init_wallet(dir.path(), "subject", &h.station_addr).await;
    for (home, address) in [(&giver, &giver_addr), (&subject, &subject_addr)] {
        pair_and_confirm(&h, home, address).await;
        wjson(home, &["sync"]).await;
    }

    let mut vouch = wallet_command(
        &giver,
        "text",
        &["vouch", &subject_addr, "--statement", "I know them"],
    );
    vouch.env("RRN_WALLET_PASSPHRASE", PASS);
    let (ok, _, stderr) = tokio::task::spawn_blocking(move || finish(vouch))
        .await
        .unwrap();

    assert!(ok, "vouch failed: {stderr}");
    assert!(stderr.contains("does not count yet"), "got: {stderr}");
    assert!(stderr.contains("unless you are a founder"), "got: {stderr}");
    h.shutdown().await;
}
