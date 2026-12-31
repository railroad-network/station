// ===== crates/rrn-station/tests/it/audit_repro.rs (integration; real station + HTTP) =====
//! Audit reproduction scratch (never committed).
use std::path::Path;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};

use rrn_crypto::keypair::Keypair;
use rrn_identity::address::Address;
use rrn_station::station::{Station, StationParams};
use rrn_station::Clock;

const PASSPHRASE: &str = "audit-repro";

async fn http_post_json(addr: &str, path: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Content-Length: {len}\r\nConnection: close\r\n\r\n{body}",
        len = body.len(),
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw)).await;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    (status, body.to_string())
}

async fn rpc(socket: &Path, method: &str, params: serde_json::Value) -> String {
    let line = serde_json::json!({ "id": "t", "method": method, "params": params }).to_string();
    let stream = UnixStream::connect(socket).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    write_half.write_all(line.as_bytes()).await.unwrap();
    write_half.write_all(b"\n").await.unwrap();
    write_half.flush().await.unwrap();
    let mut reader = BufReader::new(read_half);
    let mut buf = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut buf)).await;
    buf
}

/// An unpaired client's /pair request with a non-ASCII `token` — what happens
/// to the core afterwards?
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unauthenticated_pair_request_with_multibyte_hex() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    let text = "[peers]\nlist = []\n\n[network]\nlisten = \"127.0.0.1:7592\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:7591\"\n\n\
         [timers]\nsweep_interval_secs = 60\ngossip_interval_secs = 60\n";
    std::fs::write(dir.path().join("config.toml"), text).unwrap();
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();

    let before = rpc(&socket, "whoami", serde_json::json!({})).await;
    println!("whoami before: {before}");

    let outsider = Keypair::generate();
    let addr = Address::from_public_key(outsider.public_key()).to_string();
    // Even byte length (1 + 2 + 1), with a two-byte character at byte offset 1.
    let body = serde_json::json!({
        "mobile_address": addr,
        "token": "a\u{e9}b",
        "requested_at": 0,
        "signature": "00",
    })
    .to_string();
    let (status, resp) = http_post_json("127.0.0.1:7591", "/pair", &body).await;
    println!("malformed /pair -> {status} {resp:?}");

    let after = rpc(&socket, "whoami", serde_json::json!({})).await;
    println!("whoami after: {after}");
    let (status2, resp2) = http_post_json("127.0.0.1:7591", "/pair", &body).await;
    println!("second /pair -> {status2} {resp2:?}");
    println!("CORE_ALIVE_AFTER={}", after.contains("address"));
}

// ===== unit tests added inside crates/rrn-station/src/core.rs `mod tests` (use its helpers) =====
    #[test]
    fn audit_repro_negative_agreed_price_charges_the_provider() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let station_pk = core.station_keypair().public_key();
        let admit_all = |_: &Listing, _: &Address| true;
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());

        // A negotiable recurring services listing at +5.00 per week.
        let listing = Listing::new(
            provider_addr,
            VOUCH_COMMUNITY.into(),
            Surface::Services,
            "education".into(),
            "Weekly house clean".into(),
            "Every Tuesday.".into(),
            Pricing { amount_centi: CONTRACT_PRICE, model: PricingModel::Negotiable, negotiable: true },
            Availability { status: AvailabilityStatus::Available, capacity: None, next_slot: Some(NOW + WEEK_SECS) },
            Requirements { min_reputation: 0.0, community_member_only: false, federation_only: false },
            2,
            false,
            NOW,
            None,
        )
        .unwrap()
        .with_recurring(RecurringTerms {
            frequency: Frequency::Weekly,
            duration_periods: CONTRACT_PERIODS,
            notice_period_days: CONTRACT_NOTICE_DAYS,
            early_termination_penalty_centi: CONTRACT_PENALTY,
        });
        let mut log = AppendLog::new(&core.db);
        append_listing_created(&mut log, rrn_crypto::signed::SignedPayload::sign(listing.clone(), &provider), NOW).unwrap();

        // The buyer offers MINUS 20.00.
        let opened = InquiryOpened::new(listing.id, buyer_addr, "Sign me up.".into(), Some(-2000), NOW).unwrap();
        let inquiry_id = opened.inquiry_id;
        let r = append_inquiry_opened(&mut log, rrn_crypto::signed::SignedPayload::sign(opened, &buyer), &listing, 0.0, true, NOW);
        println!("open with -2000 offer: {:?}", r.as_ref().map(|_| "admitted"));
        r.unwrap();
        // The provider taps "Accept": agreed at the buyer's standing offer.
        let r = append_inquiry_closed(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(
                InquiryClosed { inquiry_id, outcome: InquiryOutcome::Agreed { final_price_centi: -2000 }, closed_at: NOW },
                &provider,
            ),
            &station_pk,
            &admit_all,
            NOW,
        );
        println!("agreed at -2000: {:?}", r.as_ref().map(|_| "admitted"));
        r.unwrap();
        // The buyer signs the contract at the agreed (negative) per-period price.
        let mut terms = seed_contract_terms();
        terms.commons_per_period_centi = -2000;
        let contract = ServiceContract::new(inquiry_id, listing.id, buyer_addr, provider_addr, terms, NOW).unwrap();
        let r = append_service_contract(&mut log, rrn_crypto::signed::SignedPayload::sign(contract, &buyer), &station_pk, &admit_all, NOW);
        println!("contract at -2000/period: {:?}", r.as_ref().map(|_| "admitted"));
        r.unwrap();

        core.clock.set(NOW + 3 * WEEK_SECS);
        let n = core.do_charge_contracts();
        let b = ledger_view::balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap();
        let p = ledger_view::balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap();
        println!("AUDIT charges={n} buyer_balance={b} provider_balance={p} debt_floor={}", core.credit.debt_floor_centi);
    }

    #[test]
    fn audit_repro_receipt_cache_poisoning() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let genuine = outbox_entry(&alice, 0, zero(), &proposal, 900);
        // A third party re-presents alice's record bytes under a junk outer signature.
        let mut forged = genuine.clone();
        forged.signature = rrn_crypto::keypair::Signature::from_bytes([0u8; 64]).unwrap();
        let first = submit_bundle(&mut core, &[forged], 1000);
        println!("AUDIT-C1 forged presentation -> {:?}", first.payload.outcomes[0].disposition);
        let second = submit_bundle(&mut core, &[genuine], 1000);
        println!("AUDIT-C1 genuine presentation -> {:?}", second.payload.outcomes[0].disposition);
        println!("AUDIT-C1 log tail after both = {}", core.tail_seq());
    }

    #[test]
    fn audit_repro_unpaired_keys_mint_credit_over_dtn() {
        let mut core = test_core();
        let station_pk = core.station_pubkey();
        let receiver = Keypair::generate();
        let recv_addr = Address::from_public_key(receiver.public_key());
        let mut recv_pos = 0u64;
        let mut recv_prev = zero();
        let mut throwaways = Vec::new();
        for _ in 0..3 {
            // A brand-new key nobody paired, vouched for, or has ever seen.
            let k = Keypair::generate();
            let p = member_proposal(&k, &receiver, 499, 0, 900, 900 + 1_000_000);
            let pe = outbox_entry(&k, 0, zero(), &p, 900);
            let c = member_confirmation(&receiver, &p, 950);
            let ce = outbox_entry(&receiver, recv_pos, recv_prev, &c, 950);
            recv_prev = ce.payload.entry_hash();
            recv_pos += 1;
            let r = submit_bundle(&mut core, &[pe, ce], 1000);
            println!("AUDIT-C2 outcomes: {:?} / {:?}", r.payload.outcomes[0].disposition, r.payload.outcomes[1].disposition);
            throwaways.push(Address::from_public_key(k.public_key()));
        }
        core.clock.set(1_000 + 3 * 86_400);
        let settled = core.do_sweep();
        let rb = ledger_view::balance_of(&core.db, &recv_addr, &station_pk).unwrap();
        let tb: Vec<i64> = throwaways.iter().map(|a| ledger_view::balance_of(&core.db, a, &station_pk).unwrap()).collect();
        println!("AUDIT-C2 settled={settled} receiver_balance={rb} throwaway_balances={tb:?}");
    }

    #[test]
    fn audit_repro_contract_sweep_is_unbounded() {
        let mut core = test_core();
        let me = Keypair::generate();
        let me_addr = Address::from_public_key(me.public_key());
        let station_pk = core.station_keypair().public_key();
        let admit_all = |_: &Listing, _: &Address| true;
        let listing = Listing::new(
            me_addr,
            VOUCH_COMMUNITY.into(),
            Surface::Services,
            "education".into(),
            "x".into(),
            "x".into(),
            Pricing { amount_centi: 1, model: PricingModel::Fixed, negotiable: false },
            Availability { status: AvailabilityStatus::Available, capacity: None, next_slot: None },
            Requirements { min_reputation: 0.0, community_member_only: false, federation_only: false },
            2,
            false,
            NOW,
            None,
        )
        .unwrap()
        .with_recurring(RecurringTerms {
            frequency: Frequency::Custom(1),
            duration_periods: 4_000_000_000,
            notice_period_days: 0,
            early_termination_penalty_centi: 0,
        });
        println!("AUDIT-G1 listing.validate = {:?}", listing.validate().map(|_| "ok"));
        let mut log = AppendLog::new(&core.db);
        append_listing_created(&mut log, rrn_crypto::signed::SignedPayload::sign(listing.clone(), &me), NOW).unwrap();
        // Buyer == provider: one identity on both sides.
        let opened = InquiryOpened::new(listing.id, me_addr, "x".into(), None, NOW).unwrap();
        let inquiry_id = opened.inquiry_id;
        let r = append_inquiry_opened(&mut log, rrn_crypto::signed::SignedPayload::sign(opened, &me), &listing, 0.0, true, NOW);
        println!("AUDIT-G1 self-inquiry: {:?}", r.as_ref().map(|_| "admitted"));
        r.unwrap();
        append_inquiry_closed(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(
                InquiryClosed { inquiry_id, outcome: InquiryOutcome::Agreed { final_price_centi: 1 }, closed_at: NOW },
                &me,
            ),
            &station_pk,
            &admit_all,
            NOW,
        )
        .unwrap();
        let terms = ContractTerms {
            frequency: Frequency::Custom(1),
            duration_periods: 4_000_000_000,
            commons_per_period_centi: 1,
            performance_metrics: std::collections::BTreeMap::new(),
            notice_period_days: 0,
            early_termination_penalty_centi: 0,
        };
        // started_at = 0: every second since the epoch is a due period.
        let contract = ServiceContract::new(inquiry_id, listing.id, me_addr, me_addr, terms, 0).unwrap();
        let r = append_service_contract(&mut log, rrn_crypto::signed::SignedPayload::sign(contract, &me), &station_pk, &admit_all, NOW);
        println!("AUDIT-G1 contract started_at=0: {:?}", r.as_ref().map(|_| "admitted"));
        r.unwrap();
        let before = core.tail_seq();
        let t = std::time::Instant::now();
        let n = core.do_charge_contracts();
        println!("AUDIT-G1 one sweep at clock={} appended {} charges in {:?} (log {} -> {})", core.clock.now(), n, t.elapsed(), before, core.tail_seq());
    }

    #[test]
    fn audit_repro_standing_manufactured_with_self_sends() {
        let mut core = test_core();
        let station_pk = core.station_pubkey();
        let m = Keypair::generate();
        let sybils: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        // Each identity pays itself 0.01 ten times and confirms — all carried in
        // bundles (no pairing involved for the three throwaway keys).
        for k in std::iter::once(&m).chain(sybils.iter()) {
            let mut entries = Vec::new();
            let mut prev = zero();
            let mut pos = 0u64;
            for nonce in 0..10u64 {
                let p = member_proposal(k, k, 1, nonce, 900, 900 + 1_000_000);
                let pe = outbox_entry(k, pos, prev, &p, 900);
                prev = pe.payload.entry_hash();
                pos += 1;
                let c = member_confirmation(k, &p, 950);
                let ce = outbox_entry(k, pos, prev, &c, 950);
                prev = ce.payload.entry_hash();
                pos += 1;
                entries.push(pe);
                entries.push(ce);
            }
            let r = submit_bundle(&mut core, &entries, 1000);
            let admitted = r.payload.outcomes.iter().filter(|o| matches!(o.disposition, Disposition::Admitted { .. })).count();
            println!("AUDIT-G2 bundle: {admitted}/{} admitted", r.payload.outcomes.len());
        }
        core.clock.set(1_000 + 2 * 86_400);
        let settled = core.do_sweep();
        let now = core.clock.now();
        // M vouches for the three throwaway keys (the channel's submit_vouch path
        // appends exactly this record for a paired member).
        for s in &sybils {
            // Same record `create_vouch` builds, stamped with the test's manual clock
            // (create_vouch reads the real system clock).
            let v = rrn_identity::attestation::Attestation {
                kind: rrn_identity::vouch::VouchKind,
                body: rrn_identity::vouch::VouchBody { community: VOUCH_COMMUNITY.to_string(), statement: "ok".to_string(), reputation_stake_centi: 0 },
                subject: Address::from_public_key(s.public_key()),
                issued_at: now,
                expires_at: None,
            }
            .sign(&m);
            let mut log = AppendLog::new(&core.db);
            append_vouch(&mut log, v, now).unwrap();
        }
        let est = rrn_reputation::staking::established_members(&core.db, now, &station_pk).unwrap();
        let grace = rrn_reputation::staking::in_grace(&core.db, now, &station_pk).unwrap();
        let sy: Vec<Address> = sybils.iter().map(|s| Address::from_public_key(s.public_key())).collect();
        let n_sybil = est.iter().filter(|a| sy.contains(a)).count();
        println!("AUDIT-G2 settled={settled} established={} (of which throwaway keys: {n_sybil}) in_grace={grace}", est.len());
        let ctx = rrn_reputation::context::ScoringContext::new(&core.db, &station_pk, u64::MAX).unwrap();
        let ma = Address::from_public_key(m.public_key());
        for (label, a) in std::iter::once(("M", ma)).chain(sy.iter().map(|a| ("sybil", *a))) {
            let raw = ctx.score_raw(&a, now);
            let eff = ctx.score(&a, now);
            println!("AUDIT-G2 {label}: raw={raw:?} raw_composite={} effective_composite={} anchored={}", raw.composite(), eff.composite(), ctx.is_anchored(&a, now));
        }
    }

