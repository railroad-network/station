use super::*;
use serde_json::{json, Value};

const DAY: i64 = 86_400;

fn founded(n: usize) -> (Core, Vec<Keypair>) {
    let mut core = test_core();
    let founders: Vec<Keypair> = (0..n).map(|_| Keypair::generate()).collect();
    let secrets: Vec<String> = founders
        .iter()
        .map(|k| hex(&k.secret_key().to_bytes()))
        .collect();
    call(
        &mut core,
        "governance_init_charter",
        json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
    );
    (core, founders)
}

fn address(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

fn declaration(core: &Core, by: &Keypair, reason: &str) -> EmergencyDeclaration {
    EmergencyDeclaration {
        community_id: "commons".into(),
        author: address(by),
        reason: reason.into(),
        scope: "water".into(),
        duration_secs: 72 * 3600,
        stated_renewal_index: 0,
        previous_declaration_hash: None,
        created_at: core.clock.now(),
    }
}

fn send<T: Clone + Into<dcbor::prelude::CBOR>>(
    core: &mut Core,
    by: &Keypair,
    method: &str,
    param: &str,
    record: T,
) -> Result<Value, Refusal> {
    let params = json!({ param: record_hex(record, by) });
    ask(core, by, method, params)
}

fn declare(core: &mut Core, by: &Keypair, record: EmergencyDeclaration) -> Result<Value, Refusal> {
    send(
        core,
        by,
        "governance_submit_emergency_declaration",
        "signed_declaration",
        record,
    )
}

fn sign(core: &mut Core, by: &Keypair, target: Hash) -> Result<Value, Refusal> {
    let cosign = EmergencyCosign {
        declaration_hash: target,
        signer: address(by),
    };
    send(
        core,
        by,
        "governance_submit_emergency_cosign",
        "signed_cosign",
        cosign,
    )
}

fn ask_to_end(core: &mut Core, by: &Keypair, declaration_hash: Hash) -> Result<Value, Refusal> {
    let lapse = EmergencyLapse {
        declaration_hash,
        author: address(by),
    };
    send(
        core,
        by,
        "governance_submit_emergency_lapse",
        "signed_lapse",
        lapse,
    )
}

fn declared_by(core: &mut Core, signers: &[Keypair], reason: &str) -> Hash {
    let record = declaration(core, &signers[0], reason);
    let hash = record.hash();
    let mut entries = vec![alone(&signers[0], record)];
    for signer in &signers[1..] {
        let cosign = EmergencyCosign {
            declaration_hash: hash,
            signer: address(signer),
        };
        entries.push(alone(signer, cosign));
    }
    for (slug, _) in carried(core, &entries) {
        assert_eq!(slug, "admitted", "{reason}");
    }
    hash
}

fn status(core: &mut Core, reader: &Keypair) -> Value {
    ask(core, reader, "governance_emergency_status", json!({})).unwrap()
}

fn proposal(core: &Core, by: &Keypair, title: &str, kind: ProposalKind) -> Proposal {
    Proposal::new(
        address(by),
        title.into(),
        "The text.".into(),
        kind,
        core.clock.now(),
    )
    .unwrap()
}

fn measure(core: &Core, by: &Keypair, title: &str, ends_in: i64) -> Proposal {
    let expires_at = core.clock.now() + ends_in;
    proposal(core, by, title, ProposalKind::Emergency { expires_at })
}

fn propose(core: &mut Core, by: &Keypair, record: Proposal) -> Result<Value, Refusal> {
    send(
        core,
        by,
        "governance_submit_proposal",
        "signed_proposal",
        record,
    )
}

fn read_proposal(core: &mut Core, reader: &Keypair, record: &Proposal) -> Value {
    ask(
        core,
        reader,
        "governance_proposal",
        json!({ "proposal_id": record.proposal_id.to_string() }),
    )
    .unwrap()
}

fn carried(core: &mut Core, entries: &[SignedOutboxEntry]) -> Vec<(&'static str, bool)> {
    let now = core.clock.now();
    submit_bundle(core, entries, now)
        .payload()
        .outcomes
        .iter()
        .map(|o| match o.disposition {
            Disposition::Admitted { .. } => ("admitted", true),
            Disposition::Known { .. } => ("known", true),
            Disposition::Refused { reason } => (reason.as_slug(), reason.is_final()),
        })
        .collect()
}

fn alone<T: Clone + Into<dcbor::prelude::CBOR>>(by: &Keypair, record: T) -> SignedOutboxEntry {
    outbox_entry(by, 0, zero(), &SignedPayload::sign(record, by), 900)
}

fn code(refused: Result<Value, Refusal>) -> (String, Value) {
    let refusal = refused.expect_err("refused");
    let reason = refusal
        .reason()
        .unwrap_or_else(|| panic!("no reason: {}", refusal.message()));
    (
        reason.slug().to_string(),
        Value::Object(reason.params().clone()),
    )
}

#[test]
fn a_member_declares_co_signs_and_ends_an_emergency_from_their_own_device() {
    let (mut core, f) = founded(5);
    let record = declaration(&core, &f[0], "The river is over the bridge");
    let hash = record.hash();

    let first = declare(&mut core, &f[0], record).unwrap();
    assert_eq!(
        first,
        json!({ "declaration_hash": hash.to_string(), "signed": 1, "needed": 4, "active": false })
    );
    sign(&mut core, &f[1], hash).unwrap();
    sign(&mut core, &f[2], hash).unwrap();
    let fourth = sign(&mut core, &f[3], hash).unwrap();
    assert_eq!(
        fourth,
        json!({ "declaration_hash": hash.to_string(), "signed": 4, "needed": 4, "active": true })
    );

    let asked = ask_to_end(&mut core, &f[4], hash).unwrap();
    let lapse = Hash::from_hex(asked["lapse_hash"].as_str().unwrap()).unwrap();
    assert_eq!(
        (&asked["signed"], &asked["needed"], &asked["active"]),
        (&json!(1), &json!(4), &json!(true))
    );
    sign(&mut core, &f[0], lapse).unwrap();
    sign(&mut core, &f[1], lapse).unwrap();
    let ended = sign(&mut core, &f[2], lapse).unwrap();
    assert_eq!(
        ended,
        json!({ "declaration_hash": hash.to_string(), "signed": 4, "needed": 4, "active": false })
    );
}

#[test]
fn a_request_that_waits_shows_how_many_have_signed_and_not_who() {
    let (mut core, f) = founded(5);
    let record = declaration(&core, &f[0], "The river is over the bridge");
    let hash = record.hash();
    declare(&mut core, &f[0], record).unwrap();
    sign(&mut core, &f[1], hash).unwrap();
    let admitted_at = core.clock.now();

    let seen = status(&mut core, &f[2]);
    assert_eq!(
        seen["waiting_declarations"],
        json!([{
            "declaration_hash": hash.to_string(),
            "author": address(&f[0]).to_string(),
            "admitted_at": admitted_at,
            "signs_until": admitted_at + 7 * DAY,
            "signed": 2,
            "needed": 4,
            "signed_by_me": false,
        }])
    );
    assert!(!seen.to_string().contains(&address(&f[1]).to_string()));
    assert!(!seen.to_string().contains("river"));
    assert_eq!(
        status(&mut core, &f[1])["waiting_declarations"][0]["signed_by_me"],
        json!(true)
    );
    let operator = call(&mut core, "governance_emergency_status", json!({}));
    assert_eq!(operator["waiting_declarations"][0]["signed"], json!(2));
    assert!(!operator.to_string().contains(&address(&f[1]).to_string()));
    let report = call(&mut core, "governance_emergency_report", json!({}));
    assert!(!report.to_string().contains(&address(&f[1]).to_string()));

    let served = ask(
        &mut core,
        &f[2],
        "signed_record",
        json!({ "id": hash.to_string() }),
    )
    .unwrap();
    assert_eq!(served["kind"], "rrn.gov.emergency_declaration");
    let cosign = EmergencyCosign {
        declaration_hash: hash,
        signer: address(&f[1]),
    };
    let guessed = Hash::of(&to_canonical_bytes(cosign));
    ask(
        &mut core,
        &f[2],
        "signed_record",
        json!({ "id": guessed.to_string() }),
    )
    .expect_err("a co-signature is not served");

    sign(&mut core, &f[2], hash).unwrap();
    sign(&mut core, &f[3], hash).unwrap();
    let seen = status(&mut core, &f[4]);
    assert_eq!(seen["waiting_declarations"], json!([]));
    let mut names: Vec<String> = f[..4].iter().map(|k| address(k).to_string()).collect();
    let mut signed_by: Vec<String> =
        serde_json::from_value(seen["in_force"][0]["signed_by"].clone()).unwrap();
    names.sort();
    signed_by.sort();
    assert_eq!(signed_by, names);
}

#[test]
fn a_request_to_end_that_waits_gives_away_no_second_asker() {
    let (mut core, f) = founded(5);
    let hash = declared_by(&mut core, &f[..4], "storm");
    let first = EmergencyLapse {
        declaration_hash: hash,
        author: address(&f[0]),
    };
    let second = EmergencyLapse {
        declaration_hash: hash,
        author: address(&f[1]),
    };
    ask_to_end(&mut core, &f[0], hash).unwrap();
    ask_to_end(&mut core, &f[1], hash).unwrap();

    let seen = status(&mut core, &f[2]);
    let waiting = &seen["waiting_endings"];
    assert_eq!(waiting.as_array().unwrap().len(), 1);
    assert_eq!(waiting[0]["lapse_hash"], first.hash().to_string());
    assert_eq!(waiting[0]["declaration_hash"], hash.to_string());
    assert_eq!(waiting[0]["author"], address(&f[0]).to_string());
    assert_eq!(waiting[0]["signed"], 2);
    assert_eq!(waiting[0]["needed"], 4);
    assert_eq!(waiting[0]["signed_by_me"], false);
    assert!(!waiting.to_string().contains(&address(&f[1]).to_string()));

    let fetch = |core: &mut Core, who: &Keypair, id: Hash| {
        ask(core, who, "signed_record", json!({ "id": id.to_string() }))
    };
    let served = fetch(&mut core, &f[2], first.hash()).unwrap();
    assert_eq!(served["kind"], "rrn.gov.emergency_lapse");
    fetch(&mut core, &f[2], second.hash()).expect_err("who else asked is not said");
    fetch(&mut core, &f[1], second.hash()).unwrap();
}

#[test]
fn every_emergency_in_force_is_listed() {
    let (mut core, f) = founded(5);
    let one = declared_by(&mut core, &f[..3], "flood");
    let two = {
        let record = declaration(&core, &f[1], "the same flood");
        let hash = record.hash();
        declare(&mut core, &f[1], record).unwrap();
        for signer in [&f[0], &f[2], &f[3]] {
            sign(&mut core, signer, hash).unwrap();
        }
        hash
    };
    sign(&mut core, &f[3], one).unwrap();
    let listed = |v: &Value| -> Vec<String> {
        v["in_force"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["declaration_hash"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(
        listed(&status(&mut core, &f[4])),
        [two.to_string(), one.to_string()]
    );

    let asked = ask_to_end(&mut core, &f[0], two).unwrap();
    let lapse = Hash::from_hex(asked["lapse_hash"].as_str().unwrap()).unwrap();
    for signer in &f[1..4] {
        sign(&mut core, signer, lapse).unwrap();
    }
    assert_eq!(listed(&status(&mut core, &f[4])), [one.to_string()]);
}

#[test]
fn a_measure_that_arrives_with_the_deciding_signature_gets_24_hours() {
    let (mut core, f) = founded(5);
    let hash = declared_by(&mut core, &f[..3], "storm");
    let cosign = EmergencyCosign {
        declaration_hash: hash,
        signer: address(&f[3]),
    };
    let first = alone(&f[3], cosign);
    let open_the_hall = measure(&core, &f[3], "Open the hall", 3 * DAY);
    let second = outbox_entry(
        &f[3],
        1,
        first.payload.entry_hash(),
        &SignedPayload::sign(open_the_hall.clone(), &f[3]),
        900,
    );
    assert_eq!(
        carried(&mut core, &[first, second]),
        [("admitted", true), ("admitted", true)]
    );
    let read = read_proposal(&mut core, &f[0], &open_the_hall);
    assert_eq!(read["voting_ends_at"], json!(core.clock.now() + DAY));
}

#[test]
fn a_measure_waits_for_an_emergency_and_the_same_sheet_is_taken_then() {
    let (mut core, f) = founded(5);
    let early = measure(&core, &f[4], "Open the hall", 3 * DAY);
    let sheet = alone(&f[4], early.clone());
    assert_eq!(
        carried(&mut core, std::slice::from_ref(&sheet)),
        [("no-emergency", false)]
    );
    assert_eq!(
        code(propose(&mut core, &f[4], early)),
        ("governance.proposal.no_emergency".into(), json!({}))
    );

    declared_by(&mut core, &f[..4], "storm");
    assert_eq!(
        carried(&mut core, std::slice::from_ref(&sheet)),
        [("admitted", true)]
    );
}

#[test]
fn a_measure_that_ends_before_its_vote_does_is_refused() {
    let (mut core, f) = founded(5);
    declared_by(&mut core, &f[..4], "storm");
    let tonight = measure(&core, &f[0], "Tonight only", DAY);
    assert_eq!(
        carried(&mut core, &[alone(&f[0], tonight.clone())]),
        [("rejected", false)]
    );
    assert_eq!(
        code(propose(&mut core, &f[0], tonight)),
        (
            "governance.proposal.measure_ends_before_vote".into(),
            json!({ "voting_ends_at": core.clock.now() + DAY })
        )
    );
    let a_second_longer = measure(&core, &f[0], "Just long enough", DAY + 1);
    propose(&mut core, &f[0], a_second_longer).unwrap();
}

#[test]
fn a_member_has_two_declarations_waiting_and_no_third() {
    let (mut core, f) = founded(5);
    declared_by(&mut core, &f[..1], "one");
    declared_by(&mut core, &f[..1], "two");
    let third = declaration(&core, &f[0], "three");
    assert_eq!(
        carried(&mut core, &[alone(&f[0], third.clone())]),
        [("rejected", false)]
    );
    assert_eq!(
        code(declare(&mut core, &f[0], third)),
        (
            "governance.emergency.too_many_waiting".into(),
            json!({ "open": 2, "max": 2 })
        )
    );
    let another_member = declaration(&core, &f[1], "mine");
    declare(&mut core, &f[1], another_member).unwrap();

    core.clock.advance(7 * DAY + 1);
    let later = declaration(&core, &f[0], "four");
    declare(&mut core, &f[0], later).unwrap();
}

#[test]
fn a_refused_proposal_says_why() {
    let (mut core, f) = founded(5);
    let stranger = Keypair::generate();
    let plain = proposal(&core, &stranger, "t", ProposalKind::Statute);
    assert_eq!(
        code(propose(&mut core, &stranger, plain.clone())).0,
        "governance.proposal.author_not_established"
    );
    assert_eq!(
        carried(&mut core, &[alone(&stranger, plain)]),
        [("not-a-proposer", false)]
    );

    let mine = proposal(&core, &f[0], "first", ProposalKind::Statute);
    propose(&mut core, &f[0], mine.clone()).unwrap();
    assert_eq!(
        code(propose(&mut core, &f[0], mine.clone())).0,
        "governance.proposal.already_proposed"
    );
    assert_eq!(
        code(send(
            &mut core,
            &f[0],
            "governance_submit_cosign",
            "signed_cosign",
            ProposalCosign {
                proposal_id: mine.proposal_id,
                cosigner: address(&f[0]),
                cosigned_at: 900,
            },
        ))
        .0,
        "governance.proposal.author_cannot_cosign"
    );

    for n in 1..5 {
        let next = proposal(&core, &f[0], &format!("p{n}"), ProposalKind::Statute);
        propose(&mut core, &f[0], next).unwrap();
    }
    let sixth = proposal(&core, &f[0], "sixth", ProposalKind::Statute);
    assert_eq!(
        code(propose(&mut core, &f[0], sixth.clone())),
        (
            "governance.proposal.too_many_open".into(),
            json!({ "open": 5, "max": 5 })
        )
    );
    assert_eq!(
        carried(&mut core, &[alone(&f[0], sixth)]),
        [("too-many-open", false)]
    );

    let mut long = proposal(&core, &f[1], "long", ProposalKind::Statute);
    long.title = "a".repeat(201);
    assert_eq!(
        code(propose(&mut core, &f[1], long.clone())),
        (
            "governance.proposal.title_too_long".into(),
            json!({ "bytes": 201, "max": 200 })
        )
    );
    long.title = "t".into();
    long.body = "a".repeat(16 * 1024 + 1);
    assert_eq!(
        code(propose(&mut core, &f[1], long.clone())),
        (
            "governance.proposal.body_too_long".into(),
            json!({ "bytes": 16385, "max": 16384 })
        )
    );
    long.body = "b".into();
    long.kind = ProposalKind::AdministrativeRule {
        scope: "a".repeat(201),
    };
    assert_eq!(
        code(propose(&mut core, &f[1], long)),
        (
            "governance.proposal.scope_too_long".into(),
            json!({ "bytes": 201, "max": 200 })
        )
    );
}

#[test]
fn a_refused_amendment_or_measure_says_why() {
    let (mut core, f) = founded(5);
    let base = effective_charter(&core.db, &core.station_pubkey())
        .unwrap()
        .unwrap();
    let amend = |version: u32, previous: Hash| {
        let mut next = base.clone();
        next.version = version;
        next.previous_hash = Some(previous);
        next.created_at = 900;
        ProposalKind::CharterAmendment { new_charter: next }
    };
    let replaced = Hash::of(b"an earlier charter");
    let stale = proposal(&core, &f[0], "stale", amend(base.version + 1, replaced));
    assert_eq!(
        code(propose(&mut core, &f[0], stale.clone())).0,
        "governance.proposal.amendment_out_of_date"
    );
    assert_eq!(
        carried(&mut core, &[alone(&f[0], stale)]),
        [("charter-changed", true)]
    );
    let ahead = proposal(&core, &f[0], "ahead", amend(base.version + 2, replaced));
    assert_eq!(
        carried(&mut core, &[alone(&f[0], ahead)]),
        [("rejected", false)]
    );

    declared_by(&mut core, &f[..4], "storm");
    let frozen = proposal(&core, &f[1], "frozen", amend(base.version + 1, base.hash()));
    assert_eq!(
        code(propose(&mut core, &f[1], frozen.clone())).0,
        "governance.proposal.charter_frozen"
    );
    assert_eq!(
        carried(&mut core, &[alone(&f[1], frozen)]),
        [("charter-frozen", false)]
    );
    let forever = measure(&core, &f[1], "forever", 90 * DAY);
    assert_eq!(
        code(propose(&mut core, &f[1], forever)),
        (
            "governance.proposal.measure_too_long".into(),
            json!({ "max_at": core.clock.now() + 3 * DAY + 7 * DAY })
        )
    );
}

#[test]
fn a_refused_emergency_signature_says_why() {
    let (mut core, f) = founded(5);
    let hash = declared_by(&mut core, &f[..2], "storm");
    assert_eq!(
        code(sign(&mut core, &f[1], hash)).0,
        "governance.emergency.already_cosigned"
    );
    sign(&mut core, &f[2], hash).unwrap();
    sign(&mut core, &f[3], hash).unwrap();
    assert_eq!(
        code(sign(&mut core, &f[4], hash)).0,
        "governance.emergency.already_activated"
    );
    let waiting = declared_by(&mut core, &f[..1], "another");
    core.clock.advance(7 * DAY + 1);
    assert_eq!(
        code(sign(&mut core, &f[1], waiting)).0,
        "governance.emergency.declaration_expired"
    );
}

#[test]
fn a_proposal_row_says_when_it_was_admitted_and_how_many_must_co_sign() {
    let (mut core, f) = founded(3);
    let dated = Proposal::new(
        address(&f[0]),
        "t".into(),
        "b".into(),
        ProposalKind::Statute,
        5,
    )
    .unwrap();
    propose(&mut core, &f[0], dated.clone()).unwrap();
    let list = ask(&mut core, &f[1], "governance_proposals", json!({})).unwrap();
    assert_eq!(list["proposals"][0]["admitted_at"], json!(core.clock.now()));
    assert_eq!(list["proposals"][0]["cosign_threshold"], json!(2));
    assert_eq!(
        read_proposal(&mut core, &f[1], &dated)["cosign_threshold"],
        json!(2)
    );
}

#[test]
fn only_the_signer_sends_a_live_emergency_record_and_a_replica_takes_none() {
    let (mut core, f) = founded(5);
    let record = declaration(&core, &f[0], "storm");
    let params = json!({ "signed_declaration": record_hex(record.clone(), &f[0]) });
    ask(
        &mut core,
        &f[1],
        "governance_submit_emergency_declaration",
        params,
    )
    .expect_err("another member's declaration is not relayed live");

    core.role = crate::config::StationRole::Replica;
    for method in [
        "governance_submit_emergency_declaration",
        "governance_submit_emergency_cosign",
        "governance_submit_emergency_lapse",
        "governance_emergency_status",
    ] {
        let refused = ask(&mut core, &f[0], method, json!({})).unwrap_err();
        assert_eq!(refused.code(), rpc::READ_REPLICA, "{method}");
    }
}

#[test]
fn a_co_signature_does_not_say_who_else_asked_to_end() {
    let (mut core, f) = founded(5);
    let hash = declared_by(&mut core, &f[..4], "storm");
    ask_to_end(&mut core, &f[0], hash).unwrap();
    ask_to_end(&mut core, &f[1], hash).unwrap();
    let request_of = |k: &Keypair| {
        EmergencyLapse {
            declaration_hash: hash,
            author: address(k),
        }
        .hash()
    };
    let newcomer = Keypair::generate();
    // f[1] did ask and f[2] did not; a probe cannot tell them apart.
    let probe = |core: &mut Core, who: &Keypair| {
        for asker in [&f[1], &f[2]] {
            let target = request_of(asker);
            let refused = sign(core, who, target).expect_err("not shown, not signed");
            assert_eq!(
                refused.message(),
                format!("no emergency declaration/lapse {target} on this log")
            );
        }
    };
    probe(&mut core, &newcomer);
    sign(&mut core, &f[2], request_of(&f[0])).unwrap();
    probe(&mut core, &f[2]);
    sign(&mut core, &f[3], request_of(&f[0])).unwrap();
    probe(&mut core, &newcomer);
    probe(&mut core, &f[4]);
}

#[test]
fn a_station_clock_behind_its_log_still_shows_what_is_in_force() {
    let (mut core, f) = founded(5);
    let hash = declared_by(&mut core, &f[..3], "storm");
    core.clock.set(core.clock.now() - 60);

    assert_eq!(sign(&mut core, &f[3], hash).unwrap()["active"], json!(true));
    let seen = status(&mut core, &f[4]);
    assert_eq!(seen["in_force"].as_array().unwrap().len(), 1);
    assert_eq!(seen["active"]["declaration_hash"], hash.to_string());
    let whoami = ask(&mut core, &f[4], "whoami", json!({})).unwrap();
    assert_eq!(whoami["emergency"]["active"], json!(true));
    let report = call(&mut core, "governance_emergency_report", json!({}));
    assert_eq!(report["activations"][0]["emergency"]["active"], json!(true));

    ask_to_end(&mut core, &f[4], hash).unwrap();
    let waiting = &status(&mut core, &f[0])["waiting_endings"];
    assert_eq!(waiting.as_array().unwrap().len(), 1);
}

fn decisions(core: &mut Core, reader: &Keypair) -> Value {
    ask(core, reader, "my_decisions", json!({})).unwrap()
}

fn cards(core: &mut Core, reader: &Keypair) -> Vec<(String, String, Value, i64)> {
    decisions(core, reader)["cards"]
        .as_array()
        .unwrap()
        .iter()
        .map(|card| {
            (
                card["kind"].as_str().unwrap().to_string(),
                card["id"].as_str().unwrap().to_string(),
                card["your_move"].clone(),
                card["move_by"].as_i64().unwrap(),
            )
        })
        .collect()
}

fn co_sign(core: &mut Core, by: &Keypair, record: &Proposal) -> Result<Value, Refusal> {
    let cosign = ProposalCosign {
        proposal_id: record.proposal_id,
        cosigner: address(by),
        cosigned_at: core.clock.now(),
    };
    send(
        core,
        by,
        "governance_submit_cosign",
        "signed_cosign",
        cosign,
    )
}

fn cast(core: &mut Core, by: &Keypair, record: &Proposal) -> Result<Value, Refusal> {
    let ballot = Vote {
        proposal_id: record.proposal_id,
        voter: address(by),
        choice: VoteChoice::Yes,
        cast_at: core.clock.now(),
    };
    send(core, by, "governance_submit_vote", "signed_vote", ballot)
}

#[test]
fn a_request_the_limits_stop_is_shown_to_everyone_for_seven_days() {
    let (mut core, f) = founded(5);
    for reason in ["first", "second", "third"] {
        declared_by(&mut core, &f[..4], reason);
        core.clock.advance(72 * 3600 + 1);
    }
    let record = declaration(&core, &f[0], "fourth");
    let hash = record.hash();
    let asked_at = core.clock.now();
    declare(&mut core, &f[0], record).unwrap();
    sign(&mut core, &f[1], hash).unwrap();
    sign(&mut core, &f[2], hash).unwrap();
    assert_eq!(status(&mut core, &f[4])["stopped_declarations"], json!([]));
    core.clock.advance(60);
    let last = sign(&mut core, &f[3], hash).unwrap();
    assert_eq!(
        (&last["signed"], &last["needed"], &last["active"]),
        (&json!(4), &json!(4), &json!(false))
    );

    let stopped = |signed_by_me: bool| {
        json!([{
            "declaration_hash": hash.to_string(),
            "author": address(&f[0]).to_string(),
            "admitted_at": asked_at,
            "stopped_at": asked_at + 60,
            "signed_by_me": signed_by_me,
        }])
    };
    for (member, signed) in [(&f[4], false), (&f[1], true)] {
        let seen = status(&mut core, member);
        assert_eq!(seen["waiting_declarations"], json!([]));
        assert_eq!(seen["stopped_declarations"], stopped(signed));
    }
    core.clock.advance(7 * DAY);
    assert_eq!(
        status(&mut core, &f[4])["stopped_declarations"],
        stopped(false)
    );
    core.clock.advance(1);
    assert_eq!(status(&mut core, &f[4])["stopped_declarations"], json!([]));
}

#[test]
fn the_report_says_how_each_measure_came_out() {
    let (mut core, f) = founded(3);
    declared_by(&mut core, &f[..2], "storm");
    let passed = measure(&core, &f[0], "Open the hall", 5 * DAY);
    let refused = measure(&core, &f[0], "Close the road", 5 * DAY);
    let unseen = measure(&core, &f[1], "Share the pump", 5 * DAY);
    for record in [&passed, &refused, &unseen] {
        let author = f.iter().find(|k| address(k) == record.author).unwrap();
        propose(&mut core, author, record.clone()).unwrap();
    }
    for record in [&passed, &refused] {
        co_sign(&mut core, &f[1], record).unwrap();
        co_sign(&mut core, &f[2], record).unwrap();
    }
    for member in &f {
        cast(&mut core, member, &passed).unwrap();
    }
    let results = |core: &mut Core| -> BTreeMap<String, String> {
        call(core, "governance_emergency_report", json!({}))["activations"][0]["measures"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                let text = |field: &str| m[field].as_str().unwrap().to_string();
                (text("title"), text("result"))
            })
            .collect()
    };
    let all = |pairs: [(&str, &str); 3]| -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(t, r)| (t.to_string(), r.to_string()))
            .collect()
    };

    assert_eq!(
        results(&mut core),
        all([
            ("Open the hall", "open"),
            ("Close the road", "open"),
            ("Share the pump", "open"),
        ])
    );
    core.clock.advance(DAY + 1);
    assert_eq!(
        results(&mut core),
        all([
            ("Open the hall", "passed"),
            ("Close the road", "failed"),
            ("Share the pump", "not_published"),
        ])
    );
}

fn newcomer(core: &Core) -> Keypair {
    let member = Keypair::generate();
    enroll(core, &member);
    member
}

#[test]
fn a_member_is_told_of_a_proposal_to_co_sign_and_then_to_vote_on() {
    let (mut core, f) = founded(3);
    let stranger = newcomer(&core);
    let rule = proposal(&core, &f[0], "Quiet hours", ProposalKind::Statute);
    propose(&mut core, &f[0], rule.clone()).unwrap();
    let closes = read_proposal(&mut core, &f[0], &rule)["voting_ends_at"]
        .as_i64()
        .unwrap();
    let card = |your_move: &str| {
        let id = rule.proposal_id.to_string();
        ("proposal".to_string(), id, json!(your_move), closes)
    };

    assert_eq!(cards(&mut core, &f[0]), []);
    assert_eq!(cards(&mut core, &f[1]), [card("cosign")]);
    assert_eq!(cards(&mut core, &stranger), []);
    co_sign(&mut core, &f[1], &rule).unwrap();
    assert_eq!(cards(&mut core, &f[1]), []);
    co_sign(&mut core, &f[2], &rule).unwrap();

    for member in &f {
        assert_eq!(cards(&mut core, member), [card("vote")]);
        cast(&mut core, member, &rule).unwrap();
        assert_eq!(cards(&mut core, member), []);
    }
    assert_eq!(cards(&mut core, &stranger), []);
}

#[test]
fn a_proposal_whose_window_has_closed_asks_nothing() {
    let (mut core, f) = founded(3);
    let rule = proposal(&core, &f[0], "Quiet hours", ProposalKind::Statute);
    propose(&mut core, &f[0], rule.clone()).unwrap();
    let closes = read_proposal(&mut core, &f[0], &rule)["voting_ends_at"]
        .as_i64()
        .unwrap();
    core.clock.set(closes);
    assert_eq!(cards(&mut core, &f[1]).len(), 1);
    co_sign(&mut core, &f[1], &rule).unwrap();
    core.clock.advance(1);
    assert_eq!(cards(&mut core, &f[2]), []);
}

#[test]
fn a_member_is_told_of_a_request_to_sign_and_of_an_emergency_in_force() {
    let (mut core, f) = founded(5);
    let stranger = newcomer(&core);
    let record = declaration(&core, &f[0], "storm");
    let hash = record.hash();
    declare(&mut core, &f[0], record).unwrap();
    let signs_until = core.clock.now() + 7 * DAY;
    let waiting = |your_move: &str| {
        let id = hash.to_string();
        ("emergency".to_string(), id, json!(your_move), signs_until)
    };

    assert_eq!(cards(&mut core, &f[0]), []);
    assert_eq!(cards(&mut core, &stranger), []);
    for member in &f[1..4] {
        assert_eq!(cards(&mut core, member), [waiting("cosign")]);
        sign(&mut core, member, hash).unwrap();
    }

    let ends = core.clock.now() + 72 * 3600;
    let in_force = (
        "emergency_in_force".to_string(),
        hash.to_string(),
        Value::Null,
        ends,
    );
    for reader in [&f[0], &f[4], &stranger] {
        assert_eq!(cards(&mut core, reader), std::slice::from_ref(&in_force));
    }

    let asked = ask_to_end(&mut core, &f[4], hash).unwrap();
    let lapse = asked["lapse_hash"].as_str().unwrap().to_string();
    let end = (
        "emergency_end".to_string(),
        lapse.clone(),
        json!("cosign"),
        ends,
    );
    assert_eq!(cards(&mut core, &f[0]), [end, in_force.clone()]);
    assert_eq!(cards(&mut core, &f[4]), std::slice::from_ref(&in_force));
    assert_eq!(cards(&mut core, &stranger), std::slice::from_ref(&in_force));
    sign(&mut core, &f[0], Hash::from_hex(&lapse).unwrap()).unwrap();
    assert_eq!(cards(&mut core, &f[0]), [in_force]);

    core.clock.set(ends + 1);
    assert_eq!(cards(&mut core, &f[1]), []);
}

#[test]
fn a_request_past_its_seven_days_asks_nothing() {
    let (mut core, f) = founded(5);
    declared_by(&mut core, &f[..1], "storm");
    core.clock.advance(7 * DAY);
    assert_eq!(cards(&mut core, &f[1]).len(), 1);
    core.clock.advance(1);
    assert_eq!(cards(&mut core, &f[1]), []);
}

#[test]
fn moves_come_soonest_first_and_none_is_out_of_reach() {
    let (mut core, f) = founded(13);
    for number in 0..55 {
        let title = format!("Rule {number:02}");
        let author = &f[number / rrn_governance::proposal::MAX_OPEN_PROPOSALS_PER_AUTHOR];
        let rule = proposal(&core, author, &title, ProposalKind::Statute);
        propose(&mut core, author, rule).unwrap();
        core.clock.advance(1);
    }
    declared_by(&mut core, &f[..1], "storm");

    let first = decisions(&mut core, &f[12]);
    assert_eq!(first["cards"].as_array().unwrap().len(), 50);
    assert_eq!(first["more"], 6);
    let rest = ask(&mut core, &f[12], "my_decisions", json!({ "skip": 50 })).unwrap();
    assert_eq!(rest["cards"].as_array().unwrap().len(), 6);
    assert_eq!(rest["more"], 0);

    let dates: Vec<i64> = [&first, &rest]
        .iter()
        .flat_map(|page| page["cards"].as_array().unwrap())
        .map(|card| card["move_by"].as_i64().unwrap())
        .collect();
    assert!(dates.is_sorted(), "{dates:?}");
}

#[test]
fn a_replica_says_it_cannot_tell_what_waits() {
    let (mut core, f) = founded(3);
    core.role = crate::config::StationRole::Replica;
    let refused = ask(&mut core, &f[0], "my_decisions", json!({})).unwrap_err();
    assert_eq!(refused.code(), rpc::READ_REPLICA);
}

#[test]
fn a_measure_under_an_emergency_asks_a_vote_and_a_second_request_to_end_asks_nothing() {
    let (mut core, f) = founded(5);
    let hash = declared_by(&mut core, &f[..4], "storm");
    let hall = measure(&core, &f[0], "Open the hall", 3 * DAY);
    propose(&mut core, &f[0], hall.clone()).unwrap();
    for member in &f[1..] {
        if cards(&mut core, member)[0].2 != json!("cosign") {
            break;
        }
        co_sign(&mut core, member, &hall).unwrap();
    }
    for member in &f {
        let first = cards(&mut core, member).remove(0);
        assert_eq!(
            (first.0.as_str(), first.2),
            ("proposal", json!("vote")),
            "{:?}",
            address(member)
        );
        cast(&mut core, member, &hall).unwrap();
    }

    let asked = ask_to_end(&mut core, &f[4], hash).unwrap();
    let first = asked["lapse_hash"].as_str().unwrap().to_string();
    ask_to_end(&mut core, &f[0], hash).unwrap();
    let ends = |core: &mut Core, who: &Keypair| -> Vec<String> {
        cards(core, who)
            .into_iter()
            .filter(|card| card.0 == "emergency_end")
            .map(|card| card.1)
            .collect()
    };
    assert_eq!(ends(&mut core, &f[1]), [first]);
    assert_eq!(ends(&mut core, &f[0]), Vec::<String>::new());
}

fn with_the_operator(others: usize) -> (Core, Vec<Keypair>) {
    let mut core = test_core();
    let members: Vec<Keypair> = (0..others).map(|_| Keypair::generate()).collect();
    let secrets: Vec<String> = std::iter::once(core.station_keypair())
        .chain(members.iter().cloned())
        .map(|k| hex(&k.secret_key().to_bytes()))
        .collect();
    call(
        &mut core,
        "governance_init_charter",
        json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
    );
    (core, members)
}

fn operator(core: &mut Core, command: &str, params: Value) -> (String, Value) {
    let reply = call(core, &format!("governance_emergency_{command}"), params);
    let hash = reply["declaration_hash"].as_str().unwrap().to_string();
    let said = json!([
        reply["outcome"],
        reply["signed"],
        reply["needed"],
        reply["limit"],
        reply["active"]
    ]);
    (hash, said)
}

fn operator_declares(core: &mut Core, reason: &str, days: i64) -> (String, Value) {
    core.clock.advance(1);
    let params = json!({ "reason": reason, "scope": "water", "duration_secs": days * DAY });
    operator(core, "declare", params)
}

fn on(core: &mut Core, command: &str, hash: &str) -> (String, Value) {
    operator(core, command, json!({ "declaration_hash": hash }))
}

fn parsed(hash: &str) -> Hash {
    Hash::from_hex(hash).unwrap()
}

#[test]
fn the_operator_is_told_what_a_declaration_came_to() {
    let (mut core, members) = with_the_operator(2);
    let (hash, said) = operator_declares(&mut core, "flood", 1);
    assert_eq!(said, json!(["waiting", 1, 2, null, false]));
    sign(&mut core, &members[0], parsed(&hash)).unwrap();

    let record = declaration(&core, &members[0], "fire");
    let hash = record.hash();
    declare(&mut core, &members[0], record).unwrap();
    let (_, said) = on(&mut core, "cosign", &hash.to_string());
    assert_eq!(said, json!(["in_force", 2, 2, null, true]));
}

#[test]
fn the_operator_is_told_which_limit_stopped_a_declaration() {
    let (mut core, _) = with_the_operator(0);
    for reason in ["flood", "fire", "frost"] {
        let (_, said) = operator_declares(&mut core, reason, 1);
        assert_eq!(said, json!(["in_force", 1, 1, null, true]), "{reason}");
    }
    let (_, said) = operator_declares(&mut core, "drought", 1);
    assert_eq!(said, json!(["stopped", 1, 1, "renewals", false]));

    let (mut core, _) = with_the_operator(0);
    operator_declares(&mut core, "flood", 7);
    operator_declares(&mut core, "fire", 7);
    let (_, said) = operator_declares(&mut core, "frost", 1);
    assert_eq!(said, json!(["stopped", 1, 1, "total_length", false]));

    let (mut core, members) = with_the_operator(2);
    let mut last = Value::Null;
    for reason in ["flood", "fire", "frost", "drought"] {
        core.clock.advance(1);
        let record = declaration(&core, &members[0], reason);
        let hash = record.hash();
        declare(&mut core, &members[0], record).unwrap();
        last = on(&mut core, "cosign", &hash.to_string()).1;
    }
    assert_eq!(last, json!(["stopped", 2, 2, "renewals", false]));
}

#[test]
fn the_operator_is_told_whether_an_emergency_ended() {
    let (mut core, _) = with_the_operator(0);
    let (hash, _) = operator_declares(&mut core, "flood", 1);
    let (_, said) = on(&mut core, "lapse", &hash);
    assert_eq!(said, json!(["ended", 1, 1, null, false]));

    let (mut core, members) = with_the_operator(3);
    let (hash, _) = operator_declares(&mut core, "flood", 1);
    for member in &members[..2] {
        sign(&mut core, member, parsed(&hash)).unwrap();
    }
    core.clock.advance(1);
    let asked = ask_to_end(&mut core, &members[0], parsed(&hash)).unwrap();
    let lapse = asked["lapse_hash"].as_str().unwrap();
    let (_, said) = on(&mut core, "cosign", lapse);
    assert_eq!(said, json!(["waiting", 2, 3, null, true]));

    sign(&mut core, &members[1], parsed(lapse)).unwrap();
    let (hash, _) = operator_declares(&mut core, "fire", 1);
    for member in &members[..2] {
        sign(&mut core, member, parsed(&hash)).unwrap();
    }
    let (lapse, said) = on(&mut core, "lapse", &hash);
    assert_eq!(said, json!(["waiting", 1, 3, null, true]));
    sign(&mut core, &members[0], parsed(&lapse)).unwrap();
    let asked = ask_to_end(&mut core, &members[1], parsed(&hash)).unwrap();
    assert_eq!(asked["active"], false, "{asked}");
}

#[test]
fn the_operator_completes_a_request_to_end() {
    let (mut core, members) = with_the_operator(2);
    let (hash, _) = operator_declares(&mut core, "flood", 1);
    sign(&mut core, &members[0], parsed(&hash)).unwrap();
    core.clock.advance(1);
    let asked = ask_to_end(&mut core, &members[0], parsed(&hash)).unwrap();
    let (_, said) = on(&mut core, "cosign", asked["lapse_hash"].as_str().unwrap());
    assert_eq!(said, json!(["ended", 2, 2, null, false]));
}
