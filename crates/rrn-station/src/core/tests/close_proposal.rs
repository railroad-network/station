//! A party ends a proposal nobody has confirmed (ADR-0057).

use super::*;
use rrn_ledger::transaction::ProposalClose;
use serde_json::{json, Value};

fn close_of(by: &Keypair, of: &TransactionProposal) -> ProposalClose {
    ProposalClose {
        proposal_id: of.id,
        closer: addr_of(by),
    }
}

fn close(core: &mut Core, by: &Keypair, of: &TransactionProposal) -> Result<Value, Refusal> {
    submit(core, by, "submit_close", "signed_close", close_of(by, of))
}

fn unsent_payment(
    core: &Core,
    from: &Keypair,
    to: &Keypair,
    amount_centi: i64,
) -> TransactionProposal {
    let now = core.clock.now();
    let nonce = core
        .ledger()
        .unwrap()
        .next_nonce(&from.public_key().to_bytes());
    TransactionProposal::new(
        addr_of(from),
        addr_of(to),
        amount_centi,
        None,
        nonce,
        now,
        now + DAY,
    )
}

fn send(core: &mut Core, from: &Keypair, proposal: &TransactionProposal) -> Result<Value, Refusal> {
    submit(
        core,
        from,
        "submit_proposal",
        "signed_proposal",
        proposal.clone(),
    )
}

fn confirm(core: &mut Core, who: &Keypair, of: &TransactionProposal) -> Result<Value, Refusal> {
    let yes = TransactionConfirmation {
        proposal_id: of.id,
        confirmer: addr_of(who),
        confirmed_at: core.clock.now(),
    };
    submit(core, who, "submit_confirmation", "signed_confirmation", yes)
}

fn rows(core: &mut Core, who: &Keypair) -> Vec<Value> {
    ask(core, who, "transactions", json!({})).unwrap()["transactions"]
        .as_array()
        .unwrap()
        .clone()
}

fn row(core: &mut Core, who: &Keypair, of: &TransactionProposal) -> Value {
    let id = hex(&of.id.to_bytes());
    rows(core, who)
        .into_iter()
        .find(|row| row["id"] == id.as_str())
        .unwrap()
}

fn code(refused: Result<Value, Refusal>) -> &'static str {
    refused.unwrap_err().reason().unwrap().slug()
}

#[test]
fn a_receivers_no_frees_the_credit_and_tells_both_why() {
    let mut core = test_core();
    let [alice, bob, carol] = enrolled(&core);
    let first = propose(&mut core, &alice, &bob, 1_500, DAY);
    let second = unsent_payment(&core, &alice, &carol, 600);
    assert_eq!(
        code(send(&mut core, &alice, &second)),
        "ledger.debt_floor_exceeded"
    );
    core.clock.advance(60);
    let tail = core.tail_seq();

    let answer = close(&mut core, &bob, &first).unwrap();

    assert_eq!(
        answer,
        json!({ "state": "Cancelled", "cancel_reason": "rejected_by_receiver" })
    );
    for who in [&alice, &bob] {
        let row = row(&mut core, who, &first);
        assert_eq!(row["state"], "cancelled");
        assert_eq!(row["cancel_reason"], "rejected_by_receiver");
        assert_eq!(row["cancelled_at"], core.clock.now());
    }
    assert!(rows(&mut core, &carol).is_empty());
    let told = |who: &Keypair| {
        crate::events::events_since(
            &core.db,
            &addr_of(who),
            tail,
            u64::MAX,
            &core.station_pubkey(),
        )
        .events
        .len()
    };
    assert_eq!((told(&alice), told(&bob)), (1, 0));
    send(&mut core, &alice, &second).unwrap();
    AppendLog::new(&core.db).verify_chain_deep().unwrap();
}

#[test]
fn a_payment_is_not_taken_back_and_a_request_is() {
    let mut core = test_core();
    let [alice, bob, eve] = enrolled(&core);
    let pay = propose(&mut core, &alice, &bob, 100, DAY);
    let asked = propose(&mut core, &alice, &bob, -100, DAY);
    let declined = propose(&mut core, &alice, &bob, -100, DAY);
    let tail = core.tail_seq();

    assert_eq!(
        code(close(&mut core, &alice, &pay)),
        "ledger.payment_not_taken_back"
    );
    let unsent = unsent_payment(&core, &alice, &bob, 100);
    assert_eq!(
        wire(close(&mut core, &eve, &pay).unwrap_err()),
        wire(close(&mut core, &eve, &unsent).unwrap_err())
    );
    let bobs_close_sent_by_alice =
        json!({ "signed_close": record_hex(close_of(&bob, &pay), &bob) });
    assert!(ask(&mut core, &alice, "submit_close", bobs_close_sent_by_alice).is_err());
    let forged = close_of(&bob, &pay);
    assert!(submit(&mut core, &alice, "submit_close", "signed_close", forged).is_err());
    assert_eq!(core.tail_seq(), tail, "a refusal writes nothing");

    let answer = close(&mut core, &alice, &asked).unwrap();
    assert_eq!(answer["cancel_reason"], "withdrawn_by_sender");
    assert_eq!(
        code(confirm(&mut core, &bob, &asked)),
        "ledger.no_longer_open"
    );
    let answer = close(&mut core, &bob, &declined).unwrap();
    assert_eq!(answer["cancel_reason"], "rejected_by_receiver");
    assert_eq!(row(&mut core, &bob, &pay)["state"], "pending");
}

#[test]
fn the_first_of_a_yes_and_a_no_stands() {
    let mut core = test_core();
    let [alice, bob] = enrolled(&core);
    let accepted = propose(&mut core, &alice, &bob, 100, DAY);
    let refused = propose(&mut core, &alice, &bob, 100, DAY);

    confirm(&mut core, &bob, &accepted).unwrap();
    close(&mut core, &bob, &refused).unwrap();

    assert_eq!(
        code(close(&mut core, &bob, &accepted)),
        "ledger.already_confirmed"
    );
    assert_eq!(
        code(confirm(&mut core, &bob, &refused)),
        "ledger.no_longer_open"
    );
    assert_eq!(
        code(close(&mut core, &bob, &refused)),
        "ledger.no_longer_open"
    );
}

#[test]
fn a_carried_no() {
    let mut core = test_core();
    let [alice, bob] = enrolled(&core);
    let pay = member_proposal(&alice, &bob, 300, 0, NOW, NOW + DAY);
    let no = SignedPayload::sign(close_of(&bob, &pay.payload), &bob);

    let early = outbox_entry(&bob, 0, zero(), &no, NOW);
    let Disposition::Refused { reason } = carried_outcome(&mut core, early.clone()) else {
        panic!("the station has no such payment yet");
    };
    assert_eq!(
        (reason.as_slug(), reason.is_final()),
        ("not-proposed", false)
    );
    admit(&mut core, &alice, &pay);
    assert!(matches!(
        carried_outcome(&mut core, early),
        Disposition::Admitted { .. }
    ));
    assert_eq!(
        row(&mut core, &alice, &pay.payload)["cancel_reason"],
        "rejected_by_receiver"
    );

    let from_second_device = outbox_entry(&bob, 5, zero(), &no, NOW);
    assert!(matches!(
        carried_outcome(&mut core, from_second_device),
        Disposition::Known { .. }
    ));
    let yes = member_confirmation(&bob, &pay, NOW);
    assert_eq!(
        carried_outcome(&mut core, outbox_entry(&bob, 6, zero(), &yes, NOW)),
        Disposition::Refused {
            reason: RefusalReason::TransactionClosed
        }
    );

    let kept = member_proposal(&alice, &bob, 100, 1, NOW, NOW + DAY);
    admit(&mut core, &alice, &kept);
    let back = SignedPayload::sign(close_of(&alice, &kept.payload), &alice);
    assert_eq!(
        carried_outcome(&mut core, next_entry(&alice, &back)),
        Disposition::Refused {
            reason: RefusalReason::Rejected
        }
    );
}

#[test]
fn a_no_is_taken_when_other_writes_are_not() {
    let mut core = limited_core(64 * 1024);
    let [alice, bob] = enrolled(&core);
    let open = [(); 3].map(|()| propose(&mut core, &alice, &bob, 100, DAY));

    use_up_allowance(&mut core, &bob);
    assert!(!may_write(&mut core, &bob));
    close(&mut core, &bob, &open[0]).unwrap();

    core.clock.advance(DAY + CLOCK_SKEW_TOLERANCE_SECS + 1);
    close(&mut core, &bob, &open[1]).unwrap();

    call(&mut core, "enroll_retire", address_of(&bob));
    close(&mut core, &bob, &open[2]).unwrap();
}

#[test]
fn a_device_paired_for_its_money_only_cannot_say_no() {
    let dir = tempfile::tempdir().unwrap();
    let mut core = pairing_core(&dir);
    let (member, other) = retired_key_paired_for_money_only(&mut core);
    let pay = propose(&mut core, &other, &member, 100, DAY);

    assert_eq!(code(close(&mut core, &member, &pay)), "station.money_only");
}

#[test]
fn a_close_is_written_whole_or_not_at_all() {
    let (mut core, dir) = core_on_disk();
    let [alice, bob] = enrolled(&core);
    let pay = propose(&mut core, &alice, &bob, 100, DAY);
    let tail = core.tail_seq();
    let database = rusqlite::Connection::open(dir.path().join("station.db")).unwrap();
    let cancellation: String = rrn_ledger::state::CANCELLATION_KIND
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect();
    database
        .execute_batch(&format!(
            "CREATE TRIGGER no_room BEFORE INSERT ON log_entries \
             WHEN instr(NEW.payload, x'{cancellation}') > 0 \
             BEGIN SELECT RAISE(ABORT, 'no room'); END;"
        ))
        .unwrap();

    assert!(close(&mut core, &bob, &pay).is_err());

    assert_eq!(core.tail_seq(), tail);
    database.execute_batch("DROP TRIGGER no_room").unwrap();
    close(&mut core, &bob, &pay).unwrap();
}

#[test]
fn the_operators_history_names_the_payment_and_who_closed_it() {
    let mut core = test_core();
    let [alice, bob] = enrolled(&core);
    let pay = propose(&mut core, &alice, &bob, 100, DAY);
    close(&mut core, &bob, &pay).unwrap();

    let history = call(&mut core, "history", json!({ "limit": 2 }));

    let tx: String = pay.id.to_bytes()[..4]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let closer: String = addr_of(&bob).to_string().chars().take(12).collect();
    assert_eq!(history["entries"][1]["kind"], "close");
    assert_eq!(
        history["entries"][1]["summary"],
        format!("close tx {tx}… by {closer}…")
    );
    assert_eq!(history["entries"][0]["kind"], "cancellation");
}
