use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rebuilt_wallet_of_a_retired_key_pays_out_what_it_holds() {
    let h = Harness::start(false).await;
    let dir = tempfile::tempdir().unwrap();
    let (old, old_addr) = init_wallet(dir.path(), "old", &h.station_addr).await;
    let (payer, payer_addr) = init_wallet(dir.path(), "payer", &h.station_addr).await;
    let (new, new_addr) = init_wallet(dir.path(), "new", &h.station_addr).await;
    for (home, addr) in [(&old, &old_addr), (&payer, &payer_addr), (&new, &new_addr)] {
        pair_and_confirm(&h, home, addr).await;
        wjson(home, &["sync"]).await;
    }
    let paid = wjson(&payer, &["pay", &old_addr, "3.00"]).await;
    wjson(&payer, &["submit"]).await;
    wjson(&old, &["confirm", paid["tx_id"].as_str().unwrap()]).await;
    wjson(&old, &["submit"]).await;
    h.station.clock().advance(2);
    assert_eq!(h.station.sweep().await, 1);
    let backup = dir.path().join("backup.rrnwallet");
    std::fs::copy(old.join("member.rrnwallet"), &backup).unwrap();

    let named = serde_json::json!({ "address": old_addr });
    socket_call(&h.client(), "unpair", named.clone()).await;
    socket_call(&h.client(), "enroll_retire", named.clone()).await;

    let rebuilt = dir.path().join("another-machine").join("rebuilt");
    let from = backup.to_str().unwrap();
    wjson(
        &rebuilt,
        &["init", "--station", &h.station_addr, "--restore", from],
    )
    .await;
    let code = wjson(&rebuilt, &["pair", "--url", &h.url]).await["code"].clone();
    let mut confirm = serde_json::json!({ "address": old_addr, "code": code });
    let enrolling = h.client().call("pair_confirm", confirm.clone()).await;
    assert!(enrolling.is_err(), "{enrolling:?}");
    confirm["money_only"] = true.into();
    socket_call(&h.client(), "pair_confirm", confirm).await;

    let synced = wjson(&rebuilt, &["sync"]).await;
    assert_eq!(synced["chain_state"], "anchored", "{synced}");
    assert_eq!(synced["money_only"], true);
    assert_eq!(synced["balance_centi"], 300, "{synced}");

    let out = wjson(&rebuilt, &["pay", &new_addr, "3.00"]).await;
    assert_eq!(wjson(&rebuilt, &["submit"]).await["applied"], 1);
    wjson(&new, &["confirm", out["tx_id"].as_str().unwrap()]).await;
    wjson(&new, &["submit"]).await;
    h.station.clock().advance(2);
    assert_eq!(h.station.sweep().await, 1);
    assert_eq!(wjson(&new, &["sync"]).await["balance_centi"], 300);
    assert_eq!(wjson(&rebuilt, &["sync"]).await["balance_centi"], 0);

    let more = wjson(&rebuilt, &["pay", &new_addr, "0.01"]).await;
    wjson(&rebuilt, &["submit"]).await;
    let refused = station_ledger(&h);
    let more = rrn_station::core::unhex(more["tx_id"].as_str().unwrap()).unwrap();
    let more = TransactionId(Hash::from_bytes(more.try_into().unwrap()));
    assert!(refused.get(&more).is_none());
    let vouched = wfail(
        &rebuilt,
        Some(PASS),
        &["vouch", &new_addr, "--statement", "me"],
    )
    .await;
    assert!(vouched.contains("paired for its money only"), "{vouched}");
    assert!(!station_ledger(&h).is_enrolled(&old_addr.parse::<Address>().unwrap()));

    let again = serde_json::json!({ "address": old_addr, "enroll_again": true });
    socket_call(&h.client(), "enroll", again).await;
    let stderr = wfail(&rebuilt, Some(PASS), &["sync"]).await;
    assert!(
        stderr.contains("not confirmed this device is paired"),
        "{stderr}"
    );
    h.shutdown().await;
}
