use super::*;

async fn submit_text(home: &Path) -> (bool, String, String) {
    let mut cmd = wallet_command(home, "text", &["submit"]);
    cmd.env("RRN_WALLET_PASSPHRASE", PASS);
    tokio::task::spawn_blocking(move || finish(cmd))
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submit_says_what_became_of_each_record_and_fails_on_a_refusal() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (home, member) = init_wallet(dir.path(), "w", &h.station_addr).await;
    pair_and_confirm(&h, &home, &member).await;
    wjson(&home, &["sync"]).await;
    let (taken, refused) = (h.station_addr.clone(), someone_else());
    let paid = wjson(&home, &["pay", &taken, "1.00"]).await;
    wjson(&home, &["pay", &refused, "25.00"]).await;

    let (ok, stdout, stderr) = submit_text(&home).await;

    let line = |receiver: &str| {
        stdout
            .lines()
            .find(|l| l.contains(receiver))
            .unwrap_or_else(|| panic!("no line for {receiver}: {stdout:?} {stderr:?}"))
    };
    assert!(line(&taken).contains("1.00"), "{stdout}");
    assert!(line(&taken).contains("the station took it"), "{stdout}");
    assert!(line(&refused).contains("refused (debt-floor)"), "{stdout}");
    assert!(line(&refused).contains("owing more"), "{stdout}");
    assert!(!ok, "a refusal is a failure: {stdout:?}");
    assert!(stderr.contains("1 record"), "{stderr}");

    let tx_id = paid["tx_id"].as_str().unwrap();
    wjson(&home, &["dispute", "raise", tx_id, "not what we agreed"]).await;
    let (_, stdout, _) = submit_text(&home).await;
    assert!(stdout.contains("your dispute: refused for now"), "{stdout}");
    h.shutdown().await;
}
