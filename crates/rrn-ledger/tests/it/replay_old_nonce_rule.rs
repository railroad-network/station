//! Logs written before ADR-0041 replay with nothing lost.
//!
//! Under the old rule a certificate-backed spend took a number in the sender's
//! sequence, so later records carry nonces the current engine would not ask
//! for. Replay must still hold everything such a log recorded, including the
//! payment requests the member confirmed alongside them.

use std::collections::BTreeMap;

use proptest::prelude::*;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::credit::{committed_debits_centi, CreditConfig};
use rrn_ledger::engine::Engine;
use rrn_ledger::escrow::{CertId, CertificateRequest, CertificateReturn, HeadroomCertificate};
use rrn_ledger::settlement::{SettlementConfig, Settler};
use rrn_ledger::state::{CancelReason, LedgerSnapshot, TransactionState};
use rrn_ledger::transaction::{
    SignedConfirmation, SignedProposal, TransactionConfirmation, TransactionId, TransactionProposal,
};
use rrn_ledger::Error;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use crate::support::{cases, enroll};

const NEVER_EXPIRES: i64 = 1_000_000_000;

#[derive(Clone, Debug)]
enum Op {
    Request(i64),
    CertSpend(usize, i64),
    Pay(i64),
    /// The payee asks the member for an amount.
    Bill(i64),
    Confirm(usize),
    Cancel(usize),
    Return(usize),
    Sweep,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => (1i64..=400).prop_map(Op::Request),
        4 => (0usize..4, 1i64..=150).prop_map(|(i, a)| Op::CertSpend(i, a)),
        3 => (1i64..=150).prop_map(Op::Pay),
        2 => (1i64..=150).prop_map(Op::Bill),
        2 => (0usize..12).prop_map(Op::Confirm),
        1 => (0usize..12).prop_map(Op::Cancel),
        1 => (0usize..4).prop_map(Op::Return),
        1 => Just(Op::Sweep),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Status {
    Proposed,
    Confirmed,
    Cancelled,
    Settled,
}

struct ExpectedCert {
    cap: i64,
    consumed: i64,
    returned: bool,
}

proptest! {
    #![proptest_config(cases(32))]

    #[test]
    fn a_log_numbered_under_the_old_rule_replays_with_only_the_next_nonce_lower(
        ops in prop::collection::vec(op_strategy(), 1..40),
    ) {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        let (station, alice, bob) = (Keypair::generate(), Keypair::generate(), Keypair::generate());
        let member = Address::from_public_key(alice.public_key());
        let payee = Address::from_public_key(bob.public_key());
        let cfg = CreditConfig::default();
        let settle_cfg = SettlementConfig::uniform(100);
        let mut engine = Engine::new(&db, station.clone()).with_credit_config(cfg);
        enroll(&db, &station, &alice);
        enroll(&db, &station, &bob);

        let mut now = 1_000i64;
        let (mut old_rule_next, mut new_rule_next) = (0u64, 0u64);
        let mut payee_next = 0u64;
        let mut txs: BTreeMap<TransactionId, (Status, i64)> = BTreeMap::new();
        let mut certs: BTreeMap<CertId, ExpectedCert> = BTreeMap::new();
        let nth = |len: usize, i: usize| (len > 0).then(|| i % len);

        for op in ops {
            now += 1;
            match op {
                Op::Request(cap) => {
                    let request = CertificateRequest::new(member, cap, old_rule_next, now);
                    let certificate =
                        HeadroomCertificate::new(member, cap, request.request_id, now, NEVER_EXPIRES);
                    let id = certificate.cert_id;
                    let mut log = AppendLog::new(&db);
                    log.append(SignedPayload::sign(request, &alice), now).unwrap();
                    log.append(SignedPayload::sign(certificate, &station), now).unwrap();
                    certs.insert(id, ExpectedCert { cap, consumed: 0, returned: false });
                    old_rule_next += 1;
                    new_rule_next = old_rule_next;
                }
                Op::CertSpend(i, amount) => {
                    let Some(n) = nth(certs.len(), i) else { continue };
                    let (&cert_id, cert) = certs.iter_mut().nth(n).unwrap();
                    let p = TransactionProposal::new(member, payee, amount, None, old_rule_next, now, NEVER_EXPIRES)
                        .with_certificate(cert_id);
                    let id = p.id;
                    if engine.submit_proposal(SignedProposal::sign(p, &alice), now).is_ok() {
                        txs.insert(id, (Status::Proposed, amount));
                        cert.consumed += amount;
                        old_rule_next += 1;
                    }
                }
                Op::Pay(amount) => {
                    let p = TransactionProposal::new(member, payee, amount, None, old_rule_next, now, NEVER_EXPIRES);
                    let id = p.id;
                    // Appended directly: the current engine would ask for `new_rule_next`.
                    AppendLog::new(&db).append(SignedProposal::sign(p, &alice), now).unwrap();
                    txs.insert(id, (Status::Proposed, amount));
                    old_rule_next += 1;
                    new_rule_next = old_rule_next;
                }
                Op::Bill(amount) => {
                    let p = TransactionProposal::new(payee, member, -amount, None, payee_next, now, NEVER_EXPIRES);
                    let id = p.id;
                    engine.submit_proposal(SignedProposal::sign(p, &bob), now).unwrap();
                    txs.insert(id, (Status::Proposed, -amount));
                    payee_next += 1;
                }
                Op::Confirm(i) | Op::Cancel(i) => {
                    let open: Vec<TransactionId> = txs
                        .iter()
                        .filter(|(_, (status, _))| *status == Status::Proposed)
                        .map(|(id, _)| *id)
                        .collect();
                    let Some(n) = nth(open.len(), i) else { continue };
                    let id = open[n];
                    let status = if matches!(op, Op::Confirm(_)) {
                        // A negative amount is a request, confirmed by the
                        // member, and only within the debt floor.
                        let request = txs[&id].1 < 0;
                        let (confirmer, key) =
                            if request { (member, &alice) } else { (payee, &bob) };
                        let c = TransactionConfirmation {
                            proposal_id: id,
                            confirmer,
                            confirmed_at: now,
                        };
                        match engine.submit_confirmation(SignedConfirmation::sign(c, key), now) {
                            Ok(()) => Status::Confirmed,
                            Err(Error::DebtFloorExceeded { .. }) if request => continue,
                            Err(other) => panic!("unexpected refusal: {other:?}"),
                        }
                    } else {
                        engine.cancel_proposal(&id, CancelReason::RejectedByReceiver, now).unwrap();
                        Status::Cancelled
                    };
                    txs.get_mut(&id).unwrap().0 = status;
                }
                Op::Return(i) => {
                    let Some(n) = nth(certs.len(), i) else { continue };
                    let (&cert_id, cert) = certs.iter_mut().nth(n).unwrap();
                    if cert.returned {
                        continue;
                    }
                    let ret = CertificateReturn {
                        member,
                        cert_id,
                        returned_at: now,
                        spent_centi: Some(cert.consumed),
                    };
                    engine
                        .submit_certificate_return(SignedPayload::sign(ret, &alice), now)
                        .unwrap();
                    cert.returned = true;
                }
                Op::Sweep => {
                    now += 200;
                    Settler::new(&db, station.clone(), settle_cfg).sweep(now).unwrap();
                    for (status, _) in txs.values_mut() {
                        if *status == Status::Confirmed {
                            *status = Status::Settled;
                        }
                    }
                }
            }
        }

        let snap = LedgerSnapshot::derive(&AppendLog::new(&db), &station.public_key()).unwrap();
        let replayed: BTreeMap<TransactionId, (Status, i64)> = snap
            .iter()
            .map(|(id, state)| {
                let (status, proposal) = match state {
                    TransactionState::Proposed { proposal } => (Status::Proposed, proposal),
                    TransactionState::Confirmed { proposal, .. } => (Status::Confirmed, proposal),
                    TransactionState::Cancelled { proposal, .. } => (Status::Cancelled, proposal),
                    TransactionState::Settled { proposal, .. } => (Status::Settled, proposal),
                    other => panic!("unexpected state {other:?}"),
                };
                (*id, (status, proposal.payload.amount_centi))
            })
            .collect();
        prop_assert_eq!(&replayed, &txs);

        for (id, cert) in &certs {
            let state = snap.certificate(id).unwrap();
            prop_assert_eq!(state.consumed_centi, cert.consumed);
        }

        // Either sort of record moves the amount from the member to the payee.
        let with = |wanted: &[Status]| -> i64 {
            txs.values()
                .filter(|(status, _)| wanted.contains(status))
                .map(|(_, amount)| amount.abs())
                .sum()
        };
        // A request nobody confirmed commits the member to nothing.
        let proposed_by_member: i64 = txs
            .values()
            .filter(|(status, amount)| *status == Status::Proposed && *amount > 0)
            .map(|(_, amount)| amount)
            .sum();
        let reserved: i64 = certs
            .values()
            .filter(|c| !c.returned)
            .map(|c| c.cap - c.consumed)
            .sum();
        prop_assert_eq!(
            committed_debits_centi(&snap, &member, now, &cfg),
            proposed_by_member + with(&[Status::Confirmed]) + reserved
        );
        prop_assert_eq!(snap.balance_of(&member), -with(&[Status::Settled]));
        prop_assert_eq!(snap.balance_of(&payee), with(&[Status::Settled]));

        prop_assert_eq!(snap.next_nonce(&alice.public_key().to_bytes()), new_rule_next);
        prop_assert!(new_rule_next <= old_rule_next);
    }
}
