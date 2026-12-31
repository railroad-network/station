//! Certificate-backed spends: admission against escrowed headroom
//! (ADR-0021 §3–§5).
//!
//! A cert-backed proposal draws against a headroom certificate whose full cap
//! was reserved at issuance, so it is admitted **without a fresh debt-floor
//! check** and its amount is consumed from the certificate monotonically. This
//! suite is the ticket's real deliverable: the admission checks, the
//! monotone-consumption asymmetry, and — the load-bearing one — the ADR-0021 §6
//! floor invariant under arbitrary op interleavings.

use proptest::prelude::*;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::credit::{committed_debits_centi, CreditConfig};
use rrn_ledger::engine::Engine;
use rrn_ledger::escrow::{
    spend_admissible_until, CertId, CertificateRequest, CertificateReturn, SignedCertificateReturn,
    MAX_CERT_BACKED_SPENDS,
};
use rrn_ledger::offline_spend::{verify_offline_spend, OfflineSpendVerdict};
use rrn_ledger::settlement::{BalanceView, SettlementConfig, Settler};
use rrn_ledger::state::{CancelReason, LedgerSnapshot};
use rrn_ledger::transaction::{
    SignedConfirmation, SignedProposal, TransactionConfirmation, TransactionId, TransactionProposal,
};
use rrn_ledger::Error;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use crate::support::{cases, enroll};

fn fresh_db() -> Database {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    db
}

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

fn snapshot(db: &Database, station: &Keypair) -> LedgerSnapshot {
    LedgerSnapshot::derive(&AppendLog::new(db), &station.public_key()).unwrap()
}

fn next_nonce(db: &Database, station: &Keypair, kp: &Keypair) -> u64 {
    snapshot(db, station).next_nonce(&kp.public_key().to_bytes())
}

/// Issues a certificate through the engine front door, returning its content id.
/// Takes the db explicitly for the shared-nonce lookup (the engine does not
/// expose its borrowed handle).
fn issue(
    engine: &mut Engine,
    db: &Database,
    station: &Keypair,
    member: &Keypair,
    cap_centi: i64,
    now: i64,
) -> CertId {
    let nonce = next_nonce(db, station, member);
    let req = CertificateRequest::new(addr(member), cap_centi, nonce, now);
    engine
        .submit_certificate_request(SignedPayload::sign(req, member), now)
        .unwrap()
        .payload
        .cert_id
}

/// A cert-backed proposal from `sender`, drawing `amount_centi` against `cert`.
/// Its nonce is the certificate's consumption so far, which differs between any
/// two admitted spends and so keeps their ids apart (ADR-0041).
fn cert_proposal(
    db: &Database,
    station: &Keypair,
    sender: &Keypair,
    receiver: &Keypair,
    amount_centi: i64,
    cert: CertId,
    now: i64,
) -> SignedProposal {
    let nonce = snapshot(db, station)
        .certificate(&cert)
        .map_or(0, |c| c.consumed_centi as u64);
    let p = TransactionProposal::new(
        addr(sender),
        addr(receiver),
        amount_centi,
        None,
        nonce,
        now,
        now + 1_000_000,
    )
    .with_certificate(cert);
    SignedProposal::sign(p, sender)
}

/// A plain (uncertificated) proposal from `sender`.
fn plain_proposal(
    db: &Database,
    station: &Keypair,
    sender: &Keypair,
    receiver: &Keypair,
    amount_centi: i64,
    now: i64,
) -> SignedProposal {
    let nonce = next_nonce(db, station, sender);
    let p = TransactionProposal::new(
        addr(sender),
        addr(receiver),
        amount_centi,
        None,
        nonce,
        now,
        now + 1_000_000,
    );
    SignedProposal::sign(p, sender)
}

fn signed_return(
    member: &Keypair,
    cert: CertId,
    spent_centi: Option<i64>,
    now: i64,
) -> SignedCertificateReturn {
    let ret = CertificateReturn {
        member: addr(member),
        cert_id: cert,
        returned_at: now,
        spent_centi,
    };
    SignedPayload::sign(ret, member)
}

fn confirm(receiver: &Keypair, id: TransactionId, now: i64) -> SignedConfirmation {
    let c = TransactionConfirmation {
        proposal_id: id,
        confirmer: addr(receiver),
        confirmed_at: now,
    };
    SignedConfirmation::sign(c, receiver)
}

// --- Named-scenario tests ---------------------------------------------------

#[test]
fn a_cert_backed_spend_admits_with_no_floor_headroom_remaining() {
    // Happy path (ticket): cap 500, balance 0, default floor −2000, with ordinary
    // committed debits engineered right up to the floor. A cert-backed 300 spend
    // still admits (the escrow honors it); a plain 1-centi spend refuses.
    let db = fresh_db();
    let (alice, bob, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let cfg = CreditConfig::default(); // floor -2000
    let mut engine = Engine::new(&db, station.clone()).with_credit_config(cfg);
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let now = 1_000;

    // Reserve a 500 certificate (committed rises to 500; headroom left 1500).
    let cert = issue(&mut engine, &db, &station, &alice, 500, now);

    // Add ordinary pending debits taking alice's committed position to the floor:
    // 500 (cert) + 1500 (plain) = 2000 = |floor|, so projected = −2000.
    let fill = plain_proposal(&db, &station, &alice, &bob, 1_500, now);
    engine.submit_proposal(fill, now).unwrap();
    assert_eq!(
        committed_debits_centi(&snapshot(&db, &station), &addr(&alice), now, &cfg),
        2_000
    );

    // A plain 1-centi spend now breaches the floor.
    let over = plain_proposal(&db, &station, &alice, &bob, 1, now);
    assert!(matches!(
        engine.submit_proposal(over, now),
        Err(Error::DebtFloorExceeded { .. })
    ));

    // The cert-backed 300 spend admits regardless — the headroom was paid for at
    // issuance (nonce reused, since the refused plain spend wrote nothing).
    let spend = cert_proposal(&db, &station, &alice, &bob, 300, cert, now);
    let spend_id = spend.payload.id;
    engine.submit_proposal(spend, now).unwrap();

    // Consumption is recorded against the certificate.
    let snap = snapshot(&db, &station);
    assert_eq!(snap.certificate(&cert).unwrap().consumed_centi, 300);

    // Confirm, run the window, settle; balances move by the spend.
    engine
        .submit_confirmation(confirm(&bob, spend_id, now), now)
        .unwrap();
    let mut settler = Settler::new(&db, station.clone(), SettlementConfig::uniform(10));
    settler.settle(&spend_id, now + 100).unwrap();
    let balances = BalanceView::new(&db, station.public_key());
    assert_eq!(balances.balance_of(&addr(&alice)).unwrap(), -300);
    assert_eq!(balances.balance_of(&addr(&bob)).unwrap(), 300);
}

#[test]
fn overspend_is_refused_with_the_three_amounts() {
    let db = fresh_db();
    let (alice, bob, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let mut engine = Engine::new(&db, station.clone()).with_credit_config(CreditConfig::default());
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let now = 1_000;
    let cert = issue(&mut engine, &db, &station, &alice, 500, now);

    engine
        .submit_proposal(
            cert_proposal(&db, &station, &alice, &bob, 300, cert, now),
            now,
        )
        .unwrap();
    // 300 already consumed; a 201 spend would reach 501 > 500.
    let over = cert_proposal(&db, &station, &alice, &bob, 201, cert, now);
    assert!(matches!(
        engine.submit_proposal(over, now),
        Err(Error::CertificateOverspent {
            cap_centi: 500,
            consumed_centi: 300,
            attempted_centi: 201,
        })
    ));
}

#[test]
fn spending_to_exactly_the_cap_admits() {
    let db = fresh_db();
    let (alice, bob, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let mut engine = Engine::new(&db, station.clone()).with_credit_config(CreditConfig::default());
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let now = 1_000;
    let cert = issue(&mut engine, &db, &station, &alice, 500, now);

    engine
        .submit_proposal(
            cert_proposal(&db, &station, &alice, &bob, 300, cert, now),
            now,
        )
        .unwrap();
    // consumed 300 + attempted 200 == cap 500: admits.
    engine
        .submit_proposal(
            cert_proposal(&db, &station, &alice, &bob, 200, cert, now),
            now,
        )
        .unwrap();
    assert_eq!(
        snapshot(&db, &station)
            .certificate(&cert)
            .unwrap()
            .consumed_centi,
        500
    );

    // One more centicommon is now an overspend.
    let over = cert_proposal(&db, &station, &alice, &bob, 1, cert, now);
    assert!(matches!(
        engine.submit_proposal(over, now),
        Err(Error::CertificateOverspent {
            cap_centi: 500,
            consumed_centi: 500,
            attempted_centi: 1,
        })
    ));
}

#[test]
fn expiry_boundary_is_the_shared_escrow_instant() {
    let db = fresh_db();
    let (alice, bob, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let cfg = CreditConfig::default();
    let mut engine = Engine::new(&db, station.clone()).with_credit_config(cfg);
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let issued_at = 1_000;
    let cert = issue(&mut engine, &db, &station, &alice, 500, issued_at);

    let cert_payload = snapshot(&db, &station)
        .certificate(&cert)
        .unwrap()
        .certificate
        .payload
        .clone();
    let bound = spend_admissible_until(&cert_payload, &cfg);

    // One second past the boundary: refused as expired (nothing written).
    let too_late = cert_proposal(&db, &station, &alice, &bob, 300, cert, bound + 1);
    assert!(matches!(
        engine.submit_proposal(too_late, bound + 1),
        Err(Error::CertificateExpired)
    ));

    // At exactly the boundary: admitted — the same instant the certificate's
    // reservation release is coupled to.
    let at_bound = cert_proposal(&db, &station, &alice, &bob, 300, cert, bound);
    engine.submit_proposal(at_bound, bound).unwrap();
    assert_eq!(
        snapshot(&db, &station)
            .certificate(&cert)
            .unwrap()
            .consumed_centi,
        300
    );
}

#[test]
fn wrong_member_returned_negative_and_unknown_are_each_refused() {
    let db = fresh_db();
    let (alice, bob, mallory, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let mut engine = Engine::new(&db, station.clone()).with_credit_config(CreditConfig::default());
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let now = 1_000;
    let cert = issue(&mut engine, &db, &station, &alice, 500, now);

    // Unknown certificate.
    let ghost = CertId(rrn_crypto::hash::Hash::of(b"ghost"));
    let unknown = cert_proposal(&db, &station, &alice, &bob, 100, ghost, now);
    assert!(matches!(
        engine.submit_proposal(unknown, now),
        Err(Error::UnknownCertificate)
    ));

    // Wrong member: mallory signs a spend against alice's certificate.
    let wrong = cert_proposal(&db, &station, &mallory, &bob, 100, cert, now);
    assert!(matches!(
        engine.submit_proposal(wrong, now),
        Err(Error::CertificateWrongMember)
    ));

    // Neither a negative amount (a payment request) nor a zero amount is a spend
    // that can ride an escrow — the holder must be the debtor.
    for bad_amount in [-100, 0] {
        let misuse = cert_proposal(&db, &station, &alice, &bob, bad_amount, cert, now);
        assert!(matches!(
            engine.submit_proposal(misuse, now),
            Err(Error::CertificateMisuse)
        ));
    }

    engine
        .submit_certificate_return(signed_return(&alice, cert, Some(0), now), now)
        .unwrap();
    let after_return = cert_proposal(&db, &station, &alice, &bob, 100, cert, now);
    assert!(matches!(
        engine.submit_proposal(after_return, now),
        Err(Error::CertificateReturnExceeded {
            declared_centi: 0,
            consumed_centi: 0,
            attempted_centi: 100,
        })
    ));
}

#[test]
fn consumption_is_monotone_across_cancellation() {
    // Admit a 300 cert-backed spend, cancel it (RejectedByReceiver), then attempt
    // another 300 → overspent (300 stays consumed, 300+300 > 500); a 200 admits.
    // The committed position drops by 300 on the cancel (pending debit gone)
    // while consumed stays 300 (ADR-0021 §5).
    let db = fresh_db();
    let (alice, bob, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let cfg = CreditConfig::default();
    let mut engine = Engine::new(&db, station.clone()).with_credit_config(cfg);
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let now = 1_000;
    let cert = issue(&mut engine, &db, &station, &alice, 500, now);

    let first = cert_proposal(&db, &station, &alice, &bob, 300, cert, now);
    let first_id = first.payload.id;
    engine.submit_proposal(first, now).unwrap();

    // Committed = pending 300 (the spend) + remaining cap 200 = 500.
    assert_eq!(
        committed_debits_centi(&snapshot(&db, &station), &addr(&alice), now, &cfg),
        500
    );

    // Cancel the spend. Consumed stays 300; the pending debit disappears.
    engine
        .cancel_proposal(&first_id, CancelReason::RejectedByReceiver, now)
        .unwrap();
    let snap = snapshot(&db, &station);
    assert_eq!(snap.certificate(&cert).unwrap().consumed_centi, 300);
    // Committed dropped by 300 → just the remaining cap 200.
    assert_eq!(committed_debits_centi(&snap, &addr(&alice), now, &cfg), 200);

    // Another 300 would reach 600 > cap 500: overspent.
    let again = cert_proposal(&db, &station, &alice, &bob, 300, cert, now);
    assert!(matches!(
        engine.submit_proposal(again, now),
        Err(Error::CertificateOverspent {
            cap_centi: 500,
            consumed_centi: 300,
            attempted_centi: 300,
        })
    ));

    // But 200 (to exactly the cap) admits.
    engine
        .submit_proposal(
            cert_proposal(&db, &station, &alice, &bob, 200, cert, now),
            now,
        )
        .unwrap();
    assert_eq!(
        snapshot(&db, &station)
            .certificate(&cert)
            .unwrap()
            .consumed_centi,
        500
    );
}

#[test]
fn a_cert_backed_spend_takes_no_number_in_the_senders_sequence() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    let queued = TransactionProposal::new(addr(&s.alice), addr(&s.bob), 50, None, 1, s.now, far);
    for (amount, nonce) in [(100, 1), (110, 7), (120, u64::MAX)] {
        engine
            .submit_proposal(s.spend(amount, nonce, s.now, far), s.now)
            .unwrap();
        assert_eq!(next_nonce(&s.db, &s.station, &s.alice), 1);
    }

    engine
        .submit_proposal(SignedProposal::sign(queued, &s.alice), s.now)
        .unwrap();
    assert_eq!(next_nonce(&s.db, &s.station, &s.alice), 2);
}

#[test]
fn a_replayed_cert_backed_spend_is_refused_by_its_id_in_every_state() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    let settled = s.spend(100, 0, s.now, far);
    let cancelled = s.spend(100, 1, s.now, far);
    let (settled_id, cancelled_id) = (settled.payload.id, cancelled.payload.id);
    let replay = |engine: &mut Engine, spend: &SignedProposal| {
        assert!(matches!(
            engine.submit_proposal(spend.clone(), s.now),
            Err(Error::DuplicateProposal)
        ));
    };

    engine.submit_proposal(settled.clone(), s.now).unwrap();
    engine.submit_proposal(cancelled.clone(), s.now).unwrap();
    replay(&mut engine, &settled);

    engine
        .cancel_proposal(&cancelled_id, CancelReason::RejectedByReceiver, s.now)
        .unwrap();
    replay(&mut engine, &cancelled);

    engine
        .submit_confirmation(confirm(&s.bob, settled_id, s.now), s.now)
        .unwrap();
    replay(&mut engine, &settled);

    Settler::new(&s.db, s.station.clone(), SettlementConfig::uniform(100))
        .sweep(s.now + 200)
        .unwrap();
    replay(&mut engine, &settled);

    let consumed = snapshot(&s.db, &s.station)
        .certificate(&s.cert)
        .unwrap()
        .consumed_centi;
    assert_eq!(consumed, 200);
}

#[test]
fn cert_backed_spends_sharing_a_nonce_are_still_bounded_by_the_cap() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    engine
        .submit_proposal(s.spend(300, 0, s.now, far), s.now)
        .unwrap();
    assert!(matches!(
        engine.submit_proposal(s.spend(201, 0, s.now, far), s.now),
        Err(Error::CertificateOverspent { .. })
    ));
}

#[test]
fn cert_backed_spends_sharing_a_nonce_are_still_bounded_by_the_spend_limit() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    for amount in 1..=MAX_CERT_BACKED_SPENDS as i64 {
        engine
            .submit_proposal(s.spend(amount, 0, s.now, far), s.now)
            .unwrap();
    }
    assert!(matches!(
        engine.submit_proposal(s.spend(100, 0, s.now, far), s.now),
        Err(Error::CertBackedSpendLimit { .. })
    ));
}

struct Scene {
    db: Database,
    station: Keypair,
    alice: Keypair,
    bob: Keypair,
    cfg: CreditConfig,
    cert: CertId,
    now: i64,
}

fn scene() -> Scene {
    let db = fresh_db();
    let (alice, bob, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let cfg = CreditConfig::default();
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let now = 1_000;
    let cert = {
        let mut engine = Engine::new(&db, station.clone()).with_credit_config(cfg);
        issue(&mut engine, &db, &station, &alice, 500, now)
    };
    Scene {
        db,
        station,
        alice,
        bob,
        cfg,
        cert,
        now,
    }
}

impl Scene {
    fn engine(&self) -> Engine<'_> {
        Engine::new(&self.db, self.station.clone()).with_credit_config(self.cfg)
    }

    fn spend(&self, amount: i64, nonce: u64, proposed_at: i64, expires_at: i64) -> SignedProposal {
        let p = TransactionProposal::new(
            addr(&self.alice),
            addr(&self.bob),
            amount,
            None,
            nonce,
            proposed_at,
            expires_at,
        )
        .with_certificate(self.cert);
        SignedProposal::sign(p, &self.alice)
    }

    fn committed(&self, now: i64) -> i64 {
        committed_debits_centi(
            &snapshot(&self.db, &self.station),
            &addr(&self.alice),
            now,
            &self.cfg,
        )
    }

    fn boundary(&self) -> i64 {
        let snap = snapshot(&self.db, &self.station);
        spend_admissible_until(
            &snap.certificate(&self.cert).unwrap().certificate.payload,
            &self.cfg,
        )
    }
}

#[test]
fn return_declares_spent_and_a_late_spend_within_it_is_admitted() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;

    engine
        .submit_proposal(s.spend(100, 1, s.now, far), s.now)
        .unwrap();
    let carried = s.spend(200, 2, s.now, far);
    assert_eq!(s.committed(s.now), 100 + 400, "pending 100 + cap 500 − 100");

    engine
        .submit_certificate_return(signed_return(&s.alice, s.cert, Some(300), s.now), s.now)
        .unwrap();
    assert_eq!(
        s.committed(s.now),
        100 + 200,
        "cap − declared (200) releases; declared − consumed (200) stays reserved"
    );

    engine.submit_proposal(carried, s.now + 10).unwrap();
    let snap = snapshot(&s.db, &s.station);
    assert_eq!(snap.certificate(&s.cert).unwrap().consumed_centi, 300);
    assert_eq!(
        s.committed(s.now + 10),
        100 + 200,
        "both spends pending, nothing reserved"
    );

    let boundary = s.boundary();
    assert_eq!(
        committed_debits_centi(&snap, &addr(&s.alice), boundary + 1, &s.cfg),
        0
    );
}

#[test]
fn a_spend_beyond_the_declared_return_is_refused_as_returned() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    engine
        .submit_proposal(s.spend(100, 1, s.now, far), s.now)
        .unwrap();
    engine
        .submit_certificate_return(signed_return(&s.alice, s.cert, Some(100), s.now), s.now)
        .unwrap();

    assert!(matches!(
        engine.submit_proposal(s.spend(50, 2, s.now, far), s.now),
        Err(Error::CertificateReturnExceeded {
            declared_centi: 100,
            consumed_centi: 100,
            attempted_centi: 50,
        })
    ));
    assert!(matches!(
        engine.submit_proposal(s.spend(401, 3, s.now, far), s.now),
        Err(Error::CertificateOverspent {
            cap_centi: 500,
            consumed_centi: 100,
            attempted_centi: 401,
        })
    ));
}

#[test]
fn a_return_declaring_less_than_consumed_or_more_than_the_cap_is_refused() {
    let s = scene();
    let mut engine = s.engine();
    engine
        .submit_proposal(s.spend(100, 1, s.now, s.now + 1_000_000), s.now)
        .unwrap();
    for declared in [99, 501, -1] {
        assert!(matches!(
            engine.submit_certificate_return(
                signed_return(&s.alice, s.cert, Some(declared), s.now),
                s.now
            ),
            Err(Error::ReturnDeclarationInvalid { .. })
        ));
    }
    let snap = snapshot(&s.db, &s.station);
    assert!(
        !snap.outstanding_certs_of(&addr(&s.alice)).is_empty(),
        "a refused return writes nothing"
    );
}

#[test]
fn a_return_without_spent_holds_the_whole_cap() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    engine
        .submit_proposal(s.spend(100, 1, s.now, far), s.now)
        .unwrap();
    let before = s.committed(s.now);

    engine
        .submit_certificate_return(signed_return(&s.alice, s.cert, None, s.now), s.now)
        .unwrap();
    let boundary = s.boundary();
    assert_eq!(s.committed(s.now), before, "nothing releases early");
    assert_eq!(
        s.committed(boundary),
        before,
        "held to the admissibility boundary"
    );

    engine
        .submit_proposal(s.spend(400, 2, s.now, far), s.now + 10)
        .unwrap();
    assert_eq!(
        snapshot(&s.db, &s.station)
            .certificate(&s.cert)
            .unwrap()
            .consumed_centi,
        500
    );
    assert!(snapshot(&s.db, &s.station).equivocations().next().is_none());

    let snap = snapshot(&s.db, &s.station);
    assert_eq!(
        committed_debits_centi(&snap, &addr(&s.alice), boundary + 1, &s.cfg),
        0,
        "both spends stay unconfirmed past the boundary, so neither counts"
    );
}

#[test]
fn a_burned_nonce_does_not_void_a_cert_backed_spend() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    let carried = s.spend(300, 1, s.now, far);

    let request = TransactionProposal::new(addr(&s.alice), addr(&s.bob), -50, None, 1, s.now, far);
    engine
        .submit_proposal(SignedProposal::sign(request, &s.alice), s.now)
        .unwrap();
    let cap = snapshot(&s.db, &s.station)
        .certificate(&s.cert)
        .unwrap()
        .certificate
        .payload
        .cap_centi;
    let to_the_floor = -s.cfg.debt_floor_centi - cap;
    let plain = TransactionProposal::new(
        addr(&s.alice),
        addr(&s.bob),
        to_the_floor,
        None,
        2,
        s.now,
        far,
    );
    engine
        .submit_proposal(SignedProposal::sign(plain, &s.alice), s.now)
        .unwrap();

    engine.submit_proposal(carried, s.now + 10).unwrap();
    assert_eq!(
        snapshot(&s.db, &s.station)
            .certificate(&s.cert)
            .unwrap()
            .consumed_centi,
        300
    );
    assert_eq!(next_nonce(&s.db, &s.station, &s.alice), 3);
    let stale = TransactionProposal::new(addr(&s.alice), addr(&s.bob), -10, None, 1, s.now, far);
    assert!(matches!(
        engine.submit_proposal(SignedProposal::sign(stale, &s.alice), s.now),
        Err(Error::BadNonce {
            expected: 3,
            got: 1
        })
    ));
}

#[test]
fn a_short_expires_at_does_not_void_a_cert_backed_spend() {
    let s = scene();
    let mut engine = s.engine();
    let skew = rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
    let short = s.now + 10;
    let late = short + skew + 1;
    let boundary = s.boundary();
    assert!(late < boundary);

    let spend = s.spend(200, 1, s.now, short);
    let spend_id = spend.payload.id;
    engine.submit_proposal(spend, late).unwrap();
    assert_eq!(
        s.committed(late + 100),
        500,
        "the unconfirmed spend still counts against the floor"
    );

    engine
        .submit_confirmation(confirm(&s.bob, spend_id, late + 100), late + 100)
        .unwrap();

    assert!(matches!(
        engine.submit_proposal(s.spend(100, 2, s.now, short), boundary + 1),
        Err(Error::CertificateExpired)
    ));

    let plain = TransactionProposal::new(addr(&s.alice), addr(&s.bob), 10, None, 2, s.now, short);
    assert!(matches!(
        engine.submit_proposal(SignedProposal::sign(plain, &s.alice), late),
        Err(Error::Expired)
    ));
}

#[test]
fn a_cert_backed_spend_unconfirmed_until_the_boundary_stops_counting() {
    let s = scene();
    let mut engine = s.engine();
    let spend = s.spend(200, 1, s.now, s.now + 10);
    let spend_id = spend.payload.id;
    engine.submit_proposal(spend, s.now).unwrap();
    let boundary = s.boundary();
    assert_eq!(s.committed(boundary), 500);
    assert_eq!(s.committed(boundary + 1), 0);
    assert!(matches!(
        engine.submit_confirmation(confirm(&s.bob, spend_id, boundary + 1), boundary + 1),
        Err(Error::Expired)
    ));
}

#[test]
fn a_receiver_with_the_full_history_refuses_a_spend_past_the_count_limit() {
    let s = scene();
    let mut engine = s.engine();
    let far = s.now + 1_000_000;
    let mut history = Vec::new();
    for n in 0..MAX_CERT_BACKED_SPENDS as u64 {
        let spend = s.spend(1, 1 + n, s.now, far);
        history.push(Some(spend.clone()));
        engine.submit_proposal(spend, s.now).unwrap();
    }
    let next = s.spend(100, 1 + MAX_CERT_BACKED_SPENDS as u64, s.now, far);
    let snap = snapshot(&s.db, &s.station);
    let cert = &snap.certificate(&s.cert).unwrap().certificate;
    assert_eq!(
        verify_offline_spend(
            cert,
            &next,
            &history,
            &addr(&s.bob),
            &s.station.public_key(),
            s.now
        ),
        OfflineSpendVerdict::SpendLimitReached
    );
    assert!(matches!(
        engine.submit_proposal(next, s.now),
        Err(Error::CertBackedSpendLimit { .. })
    ));
}

/// A returned certificate that still reserves headroom can still be spent
/// against, so it counts toward the issuance limit (ADR-0021 §1) until its
/// reservation releases.
#[test]
fn a_returned_certificate_still_reserving_headroom_counts_toward_the_issuance_limit() {
    let db = fresh_db();
    let (alice, bob, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let cfg = CreditConfig::default();
    enroll(&db, &station, &alice);
    enroll(&db, &station, &bob);
    let now = 1_000;
    let mut engine = Engine::new(&db, station.clone()).with_credit_config(cfg);
    let certs: Vec<CertId> = (0..cfg.cert_max_outstanding)
        .map(|_| {
            let cert = issue(&mut engine, &db, &station, &alice, 10, now);
            engine
                .submit_certificate_return(signed_return(&alice, cert, None, now), now)
                .unwrap();
            cert
        })
        .collect();
    let request = |nonce| {
        SignedPayload::sign(
            CertificateRequest::new(addr(&alice), 10, nonce, now),
            &alice,
        )
    };
    assert!(matches!(
        engine.submit_certificate_request(request(next_nonce(&db, &station, &alice)), now),
        Err(Error::TooManyCertificates { .. })
    ));
    let spend = cert_proposal(&db, &station, &alice, &bob, 10, certs[0], now);
    engine.submit_proposal(spend, now).unwrap();
    engine
        .submit_certificate_request(request(next_nonce(&db, &station, &alice)), now)
        .unwrap();
}

/// The station half of ADR-0041 decision 3: a payment refused at the floor and
/// its replacement at the same number are never both admitted, whichever
/// arrives first and whenever the headroom returns.
#[test]
fn at_most_one_ordinary_payment_per_number_in_every_order() {
    fn orders(left: &[(char, usize)], so_far: String, all: &mut Vec<String>) {
        if left.iter().all(|(_, n)| *n == 0) {
            all.push(so_far);
            return;
        }
        for (i, (event, n)) in left.iter().enumerate() {
            if *n > 0 {
                let mut rest = left.to_vec();
                rest[i].1 -= 1;
                orders(&rest, format!("{so_far}{event}"), all);
            }
        }
    }
    let mut all = Vec::new();
    orders(&[('x', 2), ('r', 2), ('t', 1)], String::new(), &mut all);
    assert_eq!(all.len(), 30);

    let mut one_admitted = 0;
    for order in all {
        // The 5.00 certificate reserves headroom, and a pending 14.00 holds
        // more of it until it lapses.
        let s = scene();
        let mut engine = s.engine();
        let pay = |amount: i64, nonce: u64, expires_at: i64| {
            let p = TransactionProposal::new(
                addr(&s.alice),
                addr(&s.bob),
                amount,
                None,
                nonce,
                s.now,
                expires_at,
            );
            SignedProposal::sign(p, &s.alice)
        };
        engine
            .submit_proposal(pay(1_400, 1, s.now + 1_000), s.now)
            .unwrap();
        let refused = pay(300, 2, s.now + 100_000);
        assert!(matches!(
            engine.submit_proposal(refused.clone(), s.now),
            Err(Error::DebtFloorExceeded { .. })
        ));
        let replacement = pay(300, 2, s.now + 200_000);

        let mut now = s.now;
        for event in order.chars() {
            let _ = match event {
                'x' => engine.submit_proposal(refused.clone(), now),
                'r' => engine.submit_proposal(replacement.clone(), now),
                _ => {
                    now = s.now + 2_000;
                    Ok(())
                }
            };
        }
        let snap = snapshot(&s.db, &s.station);
        let admitted = [&refused, &replacement]
            .iter()
            .filter(|p| snap.get(&p.payload.id).is_some())
            .count();
        assert!(admitted <= 1, "both admitted in order {order}");
        one_admitted += admitted;
    }
    assert!(one_admitted > 0);
}

// --- The ADR-0021 §6 floor invariant proptest --------------------------------

/// One generated operation against the ledger. The generator proposes each; the
/// engine accepts or refuses, and the property is asserted only after acceptances
/// (a refusal is fine — the property is about what admission *allows*).
#[derive(Clone, Debug)]
enum Op {
    /// alice requests a certificate with the given cap.
    IssueCert(i64),
    /// alice signs a plain positive-amount spend to bob.
    PlainSpend(i64),
    /// alice signs a cert-backed spend to bob against her `idx`-th issued cert,
    /// at any `nonce` and expiring `ttl` seconds out — a cert-backed spend is
    /// held to neither (ADR-0040 §6, ADR-0041).
    CertSpend(usize, i64, u64, i64),
    /// bob confirms the `idx`-th still-open alice→bob proposal.
    Confirm(usize),
    /// the `idx`-th still-open alice→bob proposal is cancelled.
    Cancel(usize),
    ReturnCert(usize, Declare),
    /// time advances by `secs` and the settler sweeps eligible transactions.
    Sweep(i64),
}

#[derive(Clone, Copy, Debug)]
enum Declare {
    Absent,
    Consumed,
    Above(i64),
    Arbitrary(i64),
}

fn declare_strategy() -> impl Strategy<Value = Declare> {
    prop_oneof![
        Just(Declare::Absent),
        Just(Declare::Consumed),
        (0i64..=1_000).prop_map(Declare::Above),
        (-10i64..=1_100).prop_map(Declare::Arbitrary),
    ]
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        (1i64..=1_000).prop_map(Op::IssueCert),
        (1i64..=800).prop_map(Op::PlainSpend),
        (
            0usize..6,
            1i64..=1_000,
            prop_oneof![9 => 0u64..40, 1 => Just(u64::MAX)],
            prop_oneof![1 => 1i64..60, 3 => Just(1_000_000i64)]
        )
            .prop_map(|(i, a, nonce, ttl)| Op::CertSpend(i, a, nonce, ttl)),
        (0usize..12).prop_map(Op::Confirm),
        (0usize..12).prop_map(Op::Cancel),
        (0usize..6, declare_strategy()).prop_map(|(i, d)| Op::ReturnCert(i, d)),
        // Mostly small advances (the run stays inside every certificate's
        // validity, so reservations remain held and meaningful); occasionally a
        // multi-week jump that crosses `spend_admissible_until`, so the property
        // also exercises certificate expiry / reservation release mid-sequence.
        prop_oneof![9 => 0i64..300, 1 => 1_000_000i64..2_500_000].prop_map(Op::Sweep),
    ]
}

proptest! {
    // Default run: 32 cases, chosen so the property stays under ~2 s in a debug
    // run (each case drives up to 40 ledger ops, each a full replay). `cases`
    // reads the `PROPTEST_CASES` env var first, so the deep lane
    // (`PROPTEST_CASES=1024 cargo nextest run -p rrn-ledger --test
    // cert_backed_spends`, run by `scripts/test-deep.sh`) still exercises the
    // full 1024-case acceptance budget. The case count is moved, never lowered:
    // `PROPTEST_CASES=N` overrides this default for every property test.
    #![proptest_config(cases(32))]

    /// After every admitted operation, in any interleaving, every member's
    /// committed position stays at or above the debt floor:
    /// `settled_balance − committed_debits >= floor`. Because `committed_debits`
    /// is non-negative, this also pins `settled_balance >= floor` at every step —
    /// so no admitted sequence can ever land a member below the floor, which is
    /// the exit criterion ADR-0021 §6 closes by construction. Refused operations
    /// are skipped (the generator tries them; refusal is fine).
    #[test]
    fn the_floor_is_never_breached_by_admitted_operations(ops in prop::collection::vec(op_strategy(), 1..40)) {
        let db = fresh_db();
        let alice = Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes(
            rrn_crypto::hash::Hash::of(b"proptest-alice").to_bytes(),
        ));
        let bob = Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes(
            rrn_crypto::hash::Hash::of(b"proptest-bob").to_bytes(),
        ));
        let station = Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes(
            rrn_crypto::hash::Hash::of(b"proptest-station").to_bytes(),
        ));
        let cfg = CreditConfig::default();
        let settle_cfg = SettlementConfig::uniform(100);
        let mut engine = Engine::new(&db, station.clone()).with_credit_config(cfg);
        enroll(&db, &station, &alice);
        enroll(&db, &station, &bob);

        let mut now: i64 = 1_000;
        let mut certs: Vec<CertId> = Vec::new();

        let members = [addr(&alice), addr(&bob)];
        // The loop derives one snapshot per op (after the submit) and threads it
        // to every reader: `assert_floor` for the post-op check, and — on the next
        // iteration — the nonce lookups and `open_proposals` as the pre-op view.
        // So each op costs the engine's own internal derive plus this one, not a
        // fresh derive inside every helper.
        let assert_floor = |snap: &LedgerSnapshot, _db: &Database, now: i64| {
            for m in &members {
                let settled = snap.balance_of(m);
                let committed = committed_debits_centi(snap, m, now, &cfg);
                prop_assert!(
                    settled - committed >= cfg.debt_floor_centi,
                    "committed position {} below floor {} for member (settled {}, committed {})",
                    settled - committed,
                    cfg.debt_floor_centi,
                    settled,
                    committed,
                );
                prop_assert!(settled >= cfg.debt_floor_centi, "settled {} below floor", settled);
            }
            Ok(())
        };

        // The open alice→bob proposals available to confirm / cancel, read from
        // the pre-op snapshot.
        let open_proposals = |snap: &LedgerSnapshot| -> Vec<TransactionId> {
            snap.iter()
                .filter_map(|(id, st)| {
                    matches!(st, rrn_ledger::state::TransactionState::Proposed { .. }).then_some(*id)
                })
                .collect()
        };

        // Plain / cert-backed alice→bob proposals whose nonce is sourced from the
        // pre-op snapshot instead of a fresh derive (mirror the top-level helpers).
        let plain = |snap: &LedgerSnapshot, amount: i64, now: i64| {
            let nonce = snap.next_nonce(&alice.public_key().to_bytes());
            let p = TransactionProposal::new(
                addr(&alice),
                addr(&bob),
                amount,
                None,
                nonce,
                now,
                now + 1_000_000,
            );
            SignedProposal::sign(p, &alice)
        };
        let cert_backed = |amount: i64, cert: CertId, nonce: u64, ttl: i64, now: i64| {
            let p = TransactionProposal::new(
                addr(&alice),
                addr(&bob),
                amount,
                None,
                nonce,
                now,
                now + ttl,
            )
            .with_certificate(cert);
            SignedProposal::sign(p, &alice)
        };

        // The pre-op view for the first iteration; refreshed after every op below.
        let mut snap = snapshot(&db, &station);

        for op in ops {
            match op {
                Op::IssueCert(cap) => {
                    let nonce = snap.next_nonce(&alice.public_key().to_bytes());
                    let req = CertificateRequest::new(addr(&alice), cap, nonce, now);
                    if let Ok(signed) =
                        engine.submit_certificate_request(SignedPayload::sign(req, &alice), now)
                    {
                        certs.push(signed.payload.cert_id);
                    }
                }
                Op::PlainSpend(amount) => {
                    let p = plain(&snap, amount, now);
                    let _ = engine.submit_proposal(p, now);
                }
                Op::CertSpend(idx, amount, nonce, ttl) => {
                    if !certs.is_empty() {
                        let cert = certs[idx % certs.len()];
                        let p = cert_backed(amount, cert, nonce, ttl, now);
                        let next = snap.next_nonce(&alice.public_key().to_bytes());
                        let _ = engine.submit_proposal(p, now);
                        prop_assert_eq!(next_nonce(&db, &station, &alice), next);
                    }
                }
                Op::Confirm(idx) => {
                    let open = open_proposals(&snap);
                    if !open.is_empty() {
                        let id = open[idx % open.len()];
                        let _ = engine.submit_confirmation(confirm(&bob, id, now), now);
                    }
                }
                Op::Cancel(idx) => {
                    let open = open_proposals(&snap);
                    if !open.is_empty() {
                        let id = open[idx % open.len()];
                        let _ = engine.cancel_proposal(&id, CancelReason::RejectedByReceiver, now);
                    }
                }
                Op::ReturnCert(idx, declare) => {
                    if !certs.is_empty() {
                        let cert = certs[idx % certs.len()];
                        let state = snap.certificate(&cert).unwrap();
                        let spent_centi = match declare {
                            Declare::Absent => None,
                            Declare::Consumed => Some(state.consumed_centi),
                            Declare::Above(extra) => Some(state.consumed_centi + extra),
                            Declare::Arbitrary(d) => Some(d),
                        };
                        let cap = state.certificate.payload.cap_centi;
                        let held_before = state.reserved_centi(now, &cfg);
                        let committed_before = committed_debits_centi(&snap, &addr(&alice), now, &cfg);
                        let admitted = engine
                            .submit_certificate_return(signed_return(&alice, cert, spent_centi, now), now)
                            .is_ok();
                        if admitted && held_before > 0 {
                            let after = snapshot(&db, &station);
                            let state = after.certificate(&cert).unwrap();
                            let declared = spent_centi.unwrap_or(cap);
                            let released = cap - declared;
                            let residual = state.reserved_centi(now, &cfg);
                            prop_assert_eq!(residual, declared - state.consumed_centi);
                            prop_assert_eq!(released + residual, held_before);
                            prop_assert_eq!(
                                committed_before - committed_debits_centi(&after, &addr(&alice), now, &cfg),
                                released
                            );
                        }
                    }
                }
                Op::Sweep(secs) => {
                    now = now.saturating_add(secs.max(1));
                    let mut settler = Settler::new(&db, station.clone(), settle_cfg);
                    settler.sweep(now).unwrap();
                }
            }
            // One derive per op: the post-op view for `assert_floor`, and the
            // pre-op view the next iteration reads for nonces / open proposals.
            snap = snapshot(&db, &station);
            assert_floor(&snap, &db, now)?;
            for cert in &certs {
                let state = snap.certificate(cert).unwrap();
                prop_assert!(state.consumed_centi <= state.spend_limit_centi());
            }
        }

        // Finally, fast-forward well past every settlement window and sweep: any
        // remaining confirmed transaction settles. The invariant must still hold
        // on the fully-swept ledger (a stronger statement than any mid-run step,
        // since more debt has moved from pending to settled).
        now = now.saturating_add(10_000);
        let mut settler = Settler::new(&db, station.clone(), settle_cfg);
        settler.sweep(now).unwrap();
        snap = snapshot(&db, &station);
        assert_floor(&snap, &db, now)?;
    }
}
