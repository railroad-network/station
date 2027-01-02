use super::*;
use serde_json::{json, Value};

const LEGACY: &str = "rrn-phase0";
const NAME: &str = "Maple Street";

fn adopt_solo_charter(core: &mut Core, name: &str) {
    call(
        core,
        "governance_init_charter",
        json!({ "community_id": name }),
    );
}

fn members<const N: usize>(core: &Core) -> [Keypair; N] {
    std::array::from_fn(|_| {
        let member = Keypair::generate();
        enroll(core, &member);
        member
    })
}

fn vouch(core: &Core, by: &Keypair, for_whom: &Keypair, community: &str) -> Value {
    let signed = create_vouch_at(by, &addr_of(for_whom), community, "", core.clock.now());
    json!({ "signed_vouch": record_hex(signed.payload, by) })
}

fn send_vouch(core: &mut Core, by: &Keypair, params: Value) -> Result<Value, Refusal> {
    ask(core, by, "submit_vouch", params)
}

fn vouches(core: &mut Core, by: &Keypair, community: &str) -> Result<Value, Refusal> {
    let params = vouch(core, by, &Keypair::generate(), community);
    send_vouch(core, by, params)
}

fn listing_in(provider: &Keypair, community: &str, title: &str, members_only: bool) -> Listing {
    let base = recurring_listing(provider);
    let requirements = rrn_marketplace::listing::Requirements {
        community_member_only: members_only,
        ..base.requirements
    };
    Listing::new(
        base.provider,
        community.into(),
        base.surface,
        base.category,
        title.into(),
        base.description,
        base.pricing,
        base.availability,
        requirements,
        base.oracle_tier,
        false,
        NOW,
        None,
    )
    .unwrap()
}

fn publish(core: &mut Core, by: &Keypair, listing: &Listing) -> Result<Value, Refusal> {
    submit(
        core,
        by,
        "submit_listing",
        "signed_listing",
        listing.clone(),
    )
}

fn names(reply: &Value) -> (Value, Option<&Value>) {
    (reply["community"].clone(), reply.get("community_name"))
}

#[test]
fn a_community_has_no_name_until_its_charter_is_adopted() {
    let mut core = test_core();
    for method in ["whoami", "status"] {
        let reply = call(&mut core, method, Value::Null);
        assert_eq!(names(&reply), (json!(LEGACY), None), "{method}");
    }
    let founders: Vec<String> = (0..2)
        .map(|_| addr_of(&Keypair::generate()).to_string())
        .collect();
    call(
        &mut core,
        "governance_charter_begin",
        json!({ "community_id": NAME, "founders": founders }),
    );
    let pending = call(&mut core, "whoami", Value::Null);
    assert_eq!(names(&pending), (json!(LEGACY), None));

    let mut core = test_core();
    adopt_solo_charter(&mut core, NAME);
    for method in ["whoami", "status"] {
        let reply = call(&mut core, method, Value::Null);
        assert_eq!(names(&reply), (json!(NAME), Some(&json!(NAME))), "{method}");
    }
}

#[test]
fn the_live_doors_take_only_the_current_name() {
    let mut core = test_core();
    let [member] = members(&core);
    let early = vouch(&core, &member, &Keypair::generate(), LEGACY);
    send_vouch(&mut core, &member, early.clone()).unwrap();
    let early_listing = listing_in(&member, LEGACY, "Eggs", false);
    publish(&mut core, &member, &early_listing).unwrap();
    let not_yet = vouches(&mut core, &member, NAME).unwrap_err();
    assert_eq!(slug(not_yet), "station.community_mismatch");

    adopt_solo_charter(&mut core, NAME);
    core.clock.advance(1);
    let tail = log_len(&core);
    let refused = vouches(&mut core, &member, LEGACY).unwrap_err();
    assert_eq!(slug(refused), "station.community_mismatch");
    let stale = listing_in(&member, LEGACY, "Honey", false);
    let refused = publish(&mut core, &member, &stale).unwrap_err();
    assert_eq!(slug(refused), "station.community_mismatch");
    assert_eq!(log_len(&core), tail);

    vouches(&mut core, &member, NAME).unwrap();
    publish(
        &mut core,
        &member,
        &listing_in(&member, NAME, "Honey", false),
    )
    .unwrap();
    send_vouch(&mut core, &member, early).unwrap();
    let again = publish(&mut core, &member, &early_listing).unwrap_err();
    assert_eq!(slug(again), "marketplace.lifecycle.already_created");
}

#[test]
fn what_the_operator_signs_carries_the_adopted_name() {
    let mut core = test_core();
    adopt_solo_charter(&mut core, NAME);
    let subject = addr_of(&Keypair::generate()).to_string();
    call(
        &mut core,
        "vouch",
        json!({ "subject": subject, "statement": "" }),
    );
    let listed = call(
        &mut core,
        "marketplace_create_listing",
        json!({
            "surface": "goods", "category": "food", "title": "Eggs",
            "description": "From the yard.", "amount_centi": 100,
        }),
    );
    let id = listed["listing_id"].as_str().unwrap();
    let page = call(
        &mut core,
        "marketplace_listing",
        json!({ "listing_id": id }),
    );
    assert_eq!(page["community"], NAME);
    let vouched: Vec<String> = AppendLog::new(&core.db)
        .iter_kinds(1, &[rrn_identity::vouch::VOUCH_KIND_TAG])
        .map(|e| {
            let bytes = e.unwrap().payload.bytes;
            from_canonical_bytes::<rrn_identity::vouch::Vouch>(&bytes)
                .unwrap()
                .body
                .community
        })
        .collect();
    assert_eq!(vouched, [NAME]);
}

#[test]
fn records_signed_before_the_name_stand_after_it() {
    let mut core = test_core();
    let [seller, buyer, friend] = members(&core);
    for (by, whom) in [(&seller, &buyer), (&buyer, &friend), (&friend, &seller)] {
        let params = vouch(&core, by, whom, LEGACY);
        send_vouch(&mut core, by, params).unwrap();
    }
    let members_only = listing_in(&seller, LEGACY, "Lessons", true);
    publish(&mut core, &seller, &members_only).unwrap();
    publish(
        &mut core,
        &seller,
        &listing_in(&seller, LEGACY, "Eggs", false),
    )
    .unwrap();

    let read = |core: &mut Core| {
        let now = core.clock.now();
        let standing = ScoringContext::unbounded(&core.db, &core.station_pubkey()).unwrap();
        let scores: Vec<String> = [&seller, &buyer, &friend]
            .iter()
            .map(|k| {
                let who = addr_of(k);
                let anchored = standing.is_anchored(&who, now);
                format!("{anchored} {:?}", standing.score(&who, now))
            })
            .collect();
        let found = ask(core, &buyer, "marketplace_search", json!({})).unwrap();
        let id = json!({ "listing_id": hex(&members_only.id.to_bytes()) });
        let page = ask(core, &buyer, "marketplace_listing", id).unwrap();
        (scores, found["listings"].clone(), page)
    };
    let before = read(&mut core);
    assert_eq!(before.2["viewer_eligible"]["eligible"], true);
    adopt_solo_charter(&mut core, NAME);
    assert_eq!(read(&mut core), before);
    core.rebuild_listing_index();
    assert_eq!(read(&mut core), before);
    inquire(&mut core, &buyer, &members_only);
}

#[test]
fn a_name_is_measured_as_the_log_stores_it() {
    // A signed record holds text in NFC, where this letter is two.
    let letter = "\u{9df}";
    let mut core = test_core();
    let grows = json!({ "community_id": letter.repeat(11) });
    let refused = call_err(&mut core, "governance_init_charter", grows);
    assert!(
        refused.message.contains("longer than 64 bytes"),
        "{refused:?}"
    );

    adopt_solo_charter(&mut core, &letter.repeat(10));
    let [member] = members(&core);
    let named = call(&mut core, "whoami", Value::Null);
    vouches(&mut core, &member, named["community"].as_str().unwrap()).unwrap();
}

#[test]
fn a_name_is_checked_where_a_charter_is_founded() {
    let two_founders: Vec<String> = (0..2)
        .map(|_| addr_of(&Keypair::generate()).to_string())
        .collect();
    let long = "é".repeat(33);
    for name in [
        "\u{200b}\u{feff}",
        "\u{3164}",
        "\u{fe0f}",
        "",
        "   ",
        &long,
        "Maple\nStreet",
        "Maple\u{2028}Street",
        "Maple\u{7}",
        "rrn-phase0",
        " RRN-Phase0\u{200b} ",
    ] {
        let mut core = test_core();
        for (method, params) in [
            ("governance_init_charter", json!({ "community_id": name })),
            (
                "governance_charter_begin",
                json!({ "community_id": name, "founders": two_founders }),
            ),
        ] {
            let refused = call_err(&mut core, method, params);
            assert!(
                refused.message.contains("community name"),
                "{method} {name:?}: {refused:?}"
            );
        }
        assert_eq!(log_len(&core), 0, "{name:?}");
    }
    let mut core = test_core();
    adopt_solo_charter(&mut core, &"é".repeat(32));
}
