//! Replay believes a member's record only when that member signed it.
//!
//! The writer's doors check the signer before they append, so its own log holds
//! none of these. A replica, or a log someone edited, can.

use proptest::prelude::*;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::dispute::{DisputeRecord, SignedDispute};
use rrn_ledger::engine::Engine;
use rrn_ledger::escrow::{CertId, CertificateRequest, CertificateReturn};
use rrn_ledger::settlement::{SettlementConfig, Settler};
use rrn_ledger::state::{LedgerSnapshot, TransactionState};
use rrn_ledger::transaction::{
    ProposalClose, SignedConfirmation, SignedProposal, TransactionConfirmation, TransactionId,
    TransactionProposal,
};
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, StoredPayload};
use rrn_storage::migrations;

use crate::support::{cases, enroll};

const NEVER_EXPIRES: i64 = 1_000_000_000;
const WINDOW: u64 = 100;

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

fn open() -> Database {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    db
}

struct Community {
    db: Database,
    station: Keypair,
    alice: Keypair,
    bob: Keypair,
    now: i64,
}

impl Community {
    fn new() -> Self {
        let community = Self {
            db: open(),
            station: Keypair::generate(),
            alice: Keypair::generate(),
            bob: Keypair::generate(),
            now: 1_000,
        };
        enroll(&community.db, &community.station, &community.alice);
        enroll(&community.db, &community.station, &community.bob);
        community
    }

    fn engine(&self) -> Engine<'_> {
        Engine::new(&self.db, self.station.clone())
    }

    fn snapshot(&self) -> LedgerSnapshot {
        derive(&self.db, &self.station)
    }

    fn next_nonce(&self, who: &Keypair) -> u64 {
        self.snapshot().next_nonce(&who.public_key().to_bytes())
    }

    fn try_pay(&mut self, amount: i64, cert: Option<CertId>) -> Option<TransactionProposal> {
        self.now += 1;
        let mut proposal = TransactionProposal::new(
            addr(&self.alice),
            addr(&self.bob),
            amount,
            None,
            self.next_nonce(&self.alice),
            self.now,
            NEVER_EXPIRES,
        );
        if let Some(cert) = cert {
            proposal = proposal.with_certificate(cert);
        }
        let signed = SignedProposal::sign(proposal.clone(), &self.alice);
        let admitted = self.engine().submit_proposal(signed, self.now);
        admitted.ok().map(|_| proposal)
    }

    fn confirm(&mut self, tx: TransactionId) {
        self.now += 1;
        let confirmation = confirmation(tx, &self.bob, self.now);
        let signed = SignedConfirmation::sign(confirmation, &self.bob);
        self.engine().submit_confirmation(signed, self.now).unwrap();
    }

    fn certificate(&mut self, cap: i64) -> Option<CertId> {
        self.now += 1;
        let request = CertificateRequest::new(
            addr(&self.alice),
            cap,
            self.next_nonce(&self.alice),
            self.now,
        );
        let signed = SignedPayload::sign(request, &self.alice);
        let issued = self.engine().submit_certificate_request(signed, self.now);
        issued.ok().map(|c| c.payload.cert_id)
    }

    fn sweep(&mut self) {
        self.now += WINDOW as i64 + 1;
        let config = SettlementConfig::uniform(WINDOW);
        Settler::new(&self.db, self.station.clone(), config)
            .sweep(self.now)
            .unwrap();
    }
}

fn derive(db: &Database, station: &Keypair) -> LedgerSnapshot {
    LedgerSnapshot::derive(&AppendLog::new(db), &station.public_key()).unwrap()
}

fn confirmation(tx: TransactionId, by: &Keypair, at: i64) -> TransactionConfirmation {
    TransactionConfirmation {
        proposal_id: tx,
        confirmer: addr(by),
        confirmed_at: at,
    }
}

struct Fixture {
    community: Community,
    settled: TransactionProposal,
    proposed: TransactionProposal,
    confirmed: TransactionProposal,
    certificate: CertId,
}

fn fixture() -> Fixture {
    let mut community = Community::new();
    let settled = community.try_pay(100, None).unwrap();
    community.confirm(settled.id);
    community.sweep();
    let certificate = community.certificate(300).unwrap();
    let proposed = community.try_pay(200, None).unwrap();
    let confirmed = community.try_pay(300, None).unwrap();
    community.confirm(confirmed.id);
    Fixture {
        community,
        settled,
        proposed,
        confirmed,
        certificate,
    }
}

fn assert_ignored<T: Clone + Into<dcbor::CBOR>>(fixture: &Fixture, record: T, signer: &Keypair) {
    let community = &fixture.community;
    let before = community.snapshot();
    AppendLog::new(&community.db)
        .append(SignedPayload::sign(record, signer), community.now)
        .unwrap();
    let after = community.snapshot();
    assert!(before == after, "{before:#?}\n!=\n{after:#?}");
}

#[test]
fn a_strangers_copy_of_a_settled_payment_does_not_reopen_it() {
    let fixture = fixture();
    let state = fixture.community.snapshot();
    assert!(matches!(
        state.get(&fixture.settled.id),
        Some(TransactionState::Settled { .. })
    ));
    assert_ignored(&fixture, fixture.settled.clone(), &Keypair::generate());
}

#[test]
fn a_proposal_its_sender_did_not_sign_opens_nothing_and_takes_no_number() {
    let fixture = fixture();
    let proposal = TransactionProposal::new(
        addr(&fixture.community.alice),
        addr(&fixture.community.bob),
        50,
        None,
        500,
        1,
        NEVER_EXPIRES,
    );
    assert_ignored(&fixture, proposal, &Keypair::generate());
}

#[test]
fn a_strangers_copy_of_a_confirmation_confirms_nothing() {
    let fixture = fixture();
    let copy = confirmation(
        fixture.proposed.id,
        &fixture.community.bob,
        fixture.community.now,
    );
    assert_ignored(&fixture, copy, &Keypair::generate());
}

#[test]
fn only_the_receiver_confirms() {
    let fixture = fixture();
    let stranger = Keypair::generate();
    let own = confirmation(fixture.proposed.id, &stranger, fixture.community.now);
    assert_ignored(&fixture, own, &stranger);
}

#[test]
fn a_dispute_its_raiser_did_not_sign_freezes_nothing() {
    let fixture = fixture();
    let dispute = DisputeRecord {
        proposal_id: fixture.confirmed.id,
        raiser: addr(&fixture.community.alice),
        reason: "never arrived".into(),
        evidence_hash: None,
        opened_at: fixture.community.now,
    };
    assert_ignored(&fixture, dispute, &Keypair::generate());
}

#[test]
fn a_certificate_request_its_member_did_not_sign_takes_no_number() {
    let fixture = fixture();
    let request = CertificateRequest::new(addr(&fixture.community.alice), 100, 500, 1);
    assert_ignored(&fixture, request, &Keypair::generate());
}

#[test]
fn a_certificate_return_its_member_did_not_sign_releases_nothing() {
    let fixture = fixture();
    let record = CertificateReturn {
        member: addr(&fixture.community.alice),
        cert_id: fixture.certificate,
        returned_at: fixture.community.now,
        spent_centi: Some(0),
    };
    assert_ignored(&fixture, record, &Keypair::generate());
}

#[derive(Clone, Debug)]
enum Op {
    Pay(i64),
    CertPay(usize, i64),
    Certificate(i64),
    Confirm(usize),
    Reject(usize),
    Dispute(usize),
    Return(usize),
    Sweep,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (1i64..=300).prop_map(Op::Pay),
        2 => (0usize..3, 1i64..=100).prop_map(|(i, a)| Op::CertPay(i, a)),
        2 => (1i64..=300).prop_map(Op::Certificate),
        4 => (0usize..8).prop_map(Op::Confirm),
        1 => (0usize..8).prop_map(Op::Reject),
        1 => (0usize..8).prop_map(Op::Dispute),
        1 => (0usize..3).prop_map(Op::Return),
        2 => Just(Op::Sweep),
    ]
}

fn run(community: &mut Community, ops: Vec<Op>) {
    let mut certificates: Vec<CertId> = Vec::new();
    for op in ops {
        let snapshot = community.snapshot();
        let in_stage = |confirmed: bool, i: usize| {
            let ids: Vec<TransactionId> = snapshot
                .iter()
                .filter(|(_, state)| match state {
                    TransactionState::Proposed { .. } => !confirmed,
                    TransactionState::Confirmed { .. } => confirmed,
                    _ => false,
                })
                .map(|(id, _)| *id)
                .collect();
            (!ids.is_empty()).then(|| ids[i % ids.len()])
        };
        let nth =
            |i: usize| (!certificates.is_empty()).then(|| certificates[i % certificates.len()]);
        match op {
            Op::Pay(amount) => {
                community.try_pay(amount, None);
            }
            Op::CertPay(i, amount) => {
                if let Some(cert) = nth(i) {
                    community.try_pay(amount, Some(cert));
                }
            }
            Op::Certificate(cap) => certificates.extend(community.certificate(cap)),
            Op::Confirm(i) => {
                if let Some(tx) = in_stage(false, i) {
                    community.confirm(tx);
                }
            }
            Op::Reject(i) => {
                if let Some(tx) = in_stage(false, i) {
                    community.now += 1;
                    let close = ProposalClose {
                        proposal_id: tx,
                        closer: addr(&community.bob),
                    };
                    let signed = SignedPayload::sign(close, &community.bob);
                    community
                        .engine()
                        .close_proposal(signed, community.now)
                        .unwrap();
                }
            }
            Op::Dispute(i) => {
                if let Some(tx) = in_stage(true, i) {
                    community.now += 1;
                    let dispute = DisputeRecord {
                        proposal_id: tx,
                        raiser: addr(&community.alice),
                        reason: "never arrived".into(),
                        evidence_hash: None,
                        opened_at: community.now,
                    };
                    let signed = SignedDispute::sign(dispute, &community.alice);
                    community
                        .engine()
                        .raise_dispute(signed, &SettlementConfig::uniform(WINDOW), community.now)
                        .unwrap();
                }
            }
            Op::Return(i) => {
                let open: Vec<CertId> = snapshot
                    .outstanding_certs_of(&addr(&community.alice))
                    .iter()
                    .map(|c| c.certificate.payload.cert_id)
                    .collect();
                if !open.is_empty() {
                    let cert = open[i % open.len()];
                    community.now += 1;
                    let spent = snapshot.certificate(&cert).map(|c| c.consumed_centi);
                    let record = CertificateReturn {
                        member: addr(&community.alice),
                        cert_id: cert,
                        returned_at: community.now,
                        spent_centi: spent,
                    };
                    let signed = SignedPayload::sign(record, &community.alice);
                    community
                        .engine()
                        .submit_certificate_return(signed, community.now)
                        .unwrap();
                }
            }
            Op::Sweep => community.sweep(),
        }
    }
}

fn conclusions(community: &Community, db: &Database) -> impl PartialEq + std::fmt::Debug {
    let snapshot = derive(db, &community.station);
    let states: Vec<(TransactionId, TransactionState)> = snapshot
        .iter()
        .map(|(id, state)| (*id, state.clone()))
        .collect();
    let members = [&community.alice, &community.bob].map(|member| {
        let address = addr(member);
        let certificates: Vec<(CertId, bool, i64)> = snapshot
            .certs_of(&address)
            .map(|c| {
                let outstanding = snapshot
                    .outstanding_certs_of(&address)
                    .iter()
                    .any(|o| o.certificate.payload.cert_id == c.certificate.payload.cert_id);
                (c.certificate.payload.cert_id, outstanding, c.consumed_centi)
            })
            .collect();
        (
            snapshot.balance_of(&address),
            snapshot.next_nonce(&member.public_key().to_bytes()),
            snapshot.is_enrolled(&address),
            certificates,
        )
    });
    (states, members)
}

proptest! {
    #![proptest_config(cases(32))]

    #[test]
    fn planted_copies_change_nothing_a_replica_concludes(
        ops in prop::collection::vec(op_strategy(), 1..24),
        plant in prop::collection::vec(any::<bool>(), 1..16),
    ) {
        let mut community = Community::new();
        run(&mut community, ops);

        let replica = open();
        let mut log = AppendLog::new(&replica);
        let stranger = Keypair::generate();
        for (entry, plant) in AppendLog::new(&community.db)
            .iter_from(1)
            .zip(plant.iter().cycle())
        {
            let genuine = entry.unwrap().payload;
            if *plant {
                let copy = StoredPayload {
                    bytes: genuine.bytes.clone(),
                    signer: stranger.public_key(),
                    signature: stranger.sign(&genuine.bytes),
                };
                log.append_raw(copy, 0).unwrap();
            }
            log.append_raw(genuine, 0).unwrap();
        }

        prop_assert_eq!(
            conclusions(&community, &replica),
            conclusions(&community, &community.db)
        );
    }
}
