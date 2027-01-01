//! Properties of the called jury (ADR-0043): what the write gate accepts is
//! exactly what replay counts, and time never takes anything back.

use proptest::prelude::*;

use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_dispute::panel::{resolve_panel, Panel, Ruling, Start};
use rrn_dispute::DisputeParams;
use rrn_identity::address::Address;

const START: Start = Start {
    at: 100,
    after_seq: 0,
};
const UNTIL: i64 = 200;

fn params() -> DisputeParams {
    DisputeParams {
        juror_response_seconds: 10,
        ..DisputeParams::default()
    }
}

fn member(i: u8) -> Address {
    Address::from_public_key(Keypair::from_secret(SecretKey::from_bytes([i + 1; 32])).public_key())
}

/// A calling order and, in log order, attempts to rule: who, what, and how long
/// after the one before.
fn case() -> impl Strategy<Value = (Vec<Address>, Vec<Ruling>)> {
    let attempt = (0u8..10, any::<bool>(), 0i64..12);
    (0u8..10, proptest::collection::vec(attempt, 0..24)).prop_map(|(pool, attempts)| {
        let order: Vec<Address> = (0..pool).map(member).collect();
        let mut at = START.at - 5;
        let mut rulings: Vec<Ruling> = Vec::new();
        for (i, (who, uphold, gap)) in attempts.into_iter().enumerate() {
            at += gap;
            let juror = member(who);
            if rulings.iter().all(|r| r.juror != juror) {
                rulings.push(Ruling {
                    juror,
                    uphold,
                    seq: i as u64 + 1,
                    admitted_at: at,
                });
            }
        }
        (order, rulings)
    })
}

fn jury(order: &[Address], rulings: &[Ruling], now: i64) -> Panel {
    resolve_panel(order, rulings, START, UNTIL, &params(), now)
}

fn counted(panel: &Panel, juror: Address) -> Option<bool> {
    panel
        .called
        .iter()
        .find(|c| c.juror == juror)
        .and_then(|c| c.ruling)
}

proptest! {
    #[test]
    fn replay_counts_exactly_what_the_gate_accepts((order, rulings) in case()) {
        let replayed = jury(&order, &rulings, i64::MAX);
        for (i, ruling) in rulings.iter().enumerate() {
            let gate = jury(&order, &rulings[..i], ruling.admitted_at);
            let accepted =
                ruling.admitted_at <= UNTIL && gate.may_rule(&ruling.juror);
            prop_assert_eq!(counted(&replayed, ruling.juror).is_some(), accepted);
        }
        prop_assert!(replayed.count(true) + replayed.count(false) <= params().panel_size);
        let majority = replayed.count(true) >= 2 || replayed.count(false) >= 2;
        prop_assert_eq!(replayed.decision.is_some(), majority);
    }

    #[test]
    fn a_later_reading_keeps_every_call_ruling_and_decision(
        (order, rulings) in case(),
        earlier in 90i64..220,
        gap in 0i64..60,
    ) {
        let before = jury(&order, &rulings, earlier);
        let after = jury(&order, &rulings, earlier + gap);
        prop_assert!(before.called.len() <= after.called.len());
        for (then, now) in before.called.iter().zip(&after.called) {
            prop_assert_eq!((then.juror, then.called_at), (now.juror, now.called_at));
            if then.ruling.is_some() {
                prop_assert_eq!(then.ruling, now.ruling);
            }
        }
        if before.decision.is_some() {
            prop_assert_eq!(before.decision, after.decision);
        }
    }
}
