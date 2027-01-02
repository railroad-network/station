//! Standing, dispute, governance, marketplace, vouch and event reads on a
//! database handle that keeps caches, against the same reads on one that
//! derives everything afresh.
//!
//! One random script runs on two stores: the same records, through the same
//! admission doors, at the same instants. After every step each reader must
//! answer alike, at the tail and at earlier positions, and at the end the two
//! logs must hold the same bytes.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;
use proptest::test_runner::TestRunner;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_dispute::docket::Docket;
use rrn_dispute::equivocation::{
    append_equivocation_ballot, append_equivocation_reseat, equivocation_cases,
    resolve_equivocation, EquivocationBallot, EquivocationReseat,
};
use rrn_dispute::escalation::{
    escalation_ballots, escalation_of, EscalationBallot, EscalationReason, EscalationRecord,
};
use rrn_dispute::resolution::{
    append_escalation_ballot, append_verdict, find_disputed, jury, open_escalation, resolve,
};
use rrn_dispute::sortition::{calling_order, closed_dispute, disputed_info, eligible_pool};
use rrn_dispute::verdict::{verdicts, JurorVerdict};
use rrn_dispute::DisputeParams;
use rrn_governance::charter::{
    create_charter, founder_charter, latest_charter, root_founder_charter, store_charter,
    CharterParams,
};
use rrn_governance::emergency::{self, EmergencyCosign, EmergencyDeclaration, EmergencyLapse};
use rrn_governance::lifecycle::enact_due;
use rrn_governance::proposal::{
    append_cosign, append_proposal, Proposal, ProposalCosign, ProposalId, ProposalKind,
};
use rrn_governance::tally::effective_charter;
use rrn_governance::vote::{append_vote, Vote, VoteChoice};
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::contract::{ContractCharge, ContractRef};
use rrn_ledger::dispute::{dispute_responses, DisputeRecord, DisputeResponse};
use rrn_ledger::engine::Engine;
use rrn_ledger::enrollment::{
    append_enrollment, sign_fake_revocation, EnrollmentAction, EnrollmentBasis,
};
use rrn_ledger::escrow::{
    CertificateRequest, EquivocationBasis, EquivocationRecord, EvidenceItem, VerdictDecision,
};
use rrn_ledger::settlement::{SettlementConfig, SettlementRecord};
use rrn_ledger::state::{CancelReason, TransactionState};
use rrn_ledger::transaction::{TransactionConfirmation, TransactionId, TransactionProposal};
use rrn_marketplace::contract::{
    all_contract_records, append_contract_termination, append_service_contract, contract_records,
    ContractId, ContractTermination, ContractTerms, ServiceContract, TerminatedBy,
};
use rrn_marketplace::inquiry::{
    all_inquiry_records, append_inquiry_closed, append_inquiry_message, append_inquiry_opened,
    inquiry_records, InquiryClosed, InquiryId, InquiryMessage, InquiryOpened, InquiryOutcome,
    InquiryRecords,
};
use rrn_marketplace::lifecycle::{
    append_listing_closed, append_listing_created, append_listing_updated, append_stock_consumed,
    compute_all, compute_state, listing_records, CloseReason, ListingClosed, ListingPatch,
    ListingUpdated, StockConsumed,
};
use rrn_marketplace::listing::{
    Availability, AvailabilityStatus, Frequency, Listing, ListingId, Pricing, PricingModel,
    RecurringTerms, Requirements, Surface,
};
use rrn_marketplace::need::{announced_needs, append_need_announced, Need};
use rrn_reputation::context::ScoringContext;
use rrn_reputation::testutil::{establish, WEEK};
use rrn_station::events::events_since;
use rrn_station::{dispute_view, governance_view, marketplace_view, vouch_view};
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, StoredPayload};
use rrn_storage::migrations;

const START: i64 = 40 * WEEK;
/// Members 0..3 are the charter's founders, and 0..5 start established.
const FOUNDERS: usize = 3;
const ESTABLISHED: usize = 5;
const MEMBERS: usize = 6;

struct Cast {
    station: Keypair,
    members: Vec<Keypair>,
    stranger: Keypair,
}

impl Cast {
    fn new() -> Self {
        Self {
            station: Keypair::generate(),
            members: (0..MEMBERS).map(|_| Keypair::generate()).collect(),
            stranger: Keypair::generate(),
        }
    }

    fn member(&self, i: u8) -> &Keypair {
        &self.members[i as usize % MEMBERS]
    }

    fn founder(&self, i: u8) -> &Keypair {
        &self.members[i as usize % FOUNDERS]
    }

    fn founders(&self) -> Vec<Address> {
        self.members[..FOUNDERS].iter().map(addr).collect()
    }
}

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

/// What the script remembers between steps, the same on both stores.
#[derive(Clone)]
struct Script {
    now: i64,
    nonce: u64,
    proposals: Vec<ProposalId>,
    declarations: Vec<Hash>,
    lapses: Vec<Hash>,
    market: Market,
}

/// What one step of the script does. An action listed twice in
/// [`step`] comes up twice as often.
#[derive(Clone, Copy, Debug)]
enum Op {
    Enrollment,
    Propose,
    Confirm,
    Settle,
    RaiseDispute,
    Respond,
    Verdict,
    Escalate,
    EscalationBallot,
    Resolve,
    Vouch,
    Equivocate,
    EquivocationBallot,
    SeatedEquivocationBallot,
    Reseat,
    ProposeRule,
    Cosign,
    Vote,
    Enact,
    Declare,
    DeclareWithAll,
    EmergencyCosign,
    Lapse,
    /// A confirmed payment, disputed by its sender.
    DisputeNewPayment,
    /// A new dispute, answered, two called jurors agreeing, a party's appeal and
    /// the electorate's ballots.
    AppealNewDispute,
    /// A new payment, disputed by either party and upheld by its jury.
    UpholdNewDispute,
    /// A rule proposed, co-signed and voted through.
    PassRule,
}

#[derive(Clone, Debug)]
struct Step {
    op: Op,
    a: u8,
    b: u8,
    c: u8,
    flag: bool,
    gap: u8,
}

fn step() -> impl Strategy<Value = Step> {
    use Op::*;
    let ops = vec![
        Enrollment,
        Propose,
        Confirm,
        Confirm,
        Settle,
        RaiseDispute,
        RaiseDispute,
        Respond,
        Verdict,
        Verdict,
        Verdict,
        Escalate,
        EscalationBallot,
        Resolve,
        Vouch,
        Equivocate,
        EquivocationBallot,
        SeatedEquivocationBallot,
        SeatedEquivocationBallot,
        Reseat,
        ProposeRule,
        Cosign,
        Cosign,
        Vote,
        Enact,
        Declare,
        EmergencyCosign,
        EmergencyCosign,
        Lapse,
        DisputeNewPayment,
        AppealNewDispute,
        UpholdNewDispute,
        PassRule,
        DeclareWithAll,
    ];
    (
        proptest::sample::select(ops),
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
        any::<bool>(),
        0u8..8,
    )
        .prop_map(|(op, a, b, c, flag, gap)| Step {
            op,
            a,
            b,
            c,
            flag,
            gap,
        })
}

fn pick<T>(items: &[T], i: u8) -> Option<&T> {
    items.get(i as usize % items.len().max(1))
}

fn transactions(
    db: &Database,
    cast: &Cast,
    keep: impl Fn(&TransactionState) -> bool,
) -> Vec<TransactionId> {
    ledger(db, &cast.station.public_key())
        .unwrap()
        .iter()
        .filter(|(_, state)| keep(state))
        .map(|(id, _)| *id)
        .collect()
}

fn parties(db: &Database, cast: &Cast, id: &TransactionId) -> (Address, Address, i64) {
    let snapshot = ledger(db, &cast.station.public_key()).unwrap();
    let p = &snapshot.get(id).unwrap().proposal().payload;
    (p.sender, p.receiver, p.amount_centi)
}

fn key_of<'a>(cast: &'a Cast, who: &Address) -> &'a Keypair {
    cast.members.iter().find(|k| addr(k) == *who).unwrap()
}

/// A called juror of the dispute `id`, or now and then any member.
fn juror<'a>(
    db: &Database,
    cast: &'a Cast,
    id: &TransactionId,
    now: i64,
    step: &Step,
) -> &'a Keypair {
    let station = cast.station.public_key();
    let seats = dispute_view::dispute_view(
        db,
        &cast.founders(),
        id,
        &DisputeParams::default(),
        &[],
        now,
        &station,
    )
    .unwrap()
    .map(|view| view.panel)
    .unwrap_or_default();
    match pick(&seats, step.a) {
        Some(seat) if !step.b.is_multiple_of(5) => cast
            .members
            .iter()
            .find(|k| addr(k).to_string() == seat.juror)
            .unwrap(),
        _ => cast.member(step.a),
    }
}

/// A fresh payment from `from` to `to`, proposed and confirmed.
fn confirmed_payment(
    db: &Database,
    script: &mut Script,
    from: &Keypair,
    to: &Keypair,
) -> TransactionId {
    let now = script.now;
    script.nonce += 1;
    let p = TransactionProposal::new(
        addr(from),
        addr(to),
        100,
        None,
        script.nonce,
        now,
        i64::MAX / 2,
    );
    let id = p.id;
    let c = TransactionConfirmation {
        proposal_id: id,
        confirmer: addr(to),
        confirmed_at: now,
    };
    let mut log = AppendLog::new(db);
    log.append(SignedPayload::sign(p, from), now).unwrap();
    log.append(SignedPayload::sign(c, to), now).unwrap();
    id
}

/// A statute proposed by one founder, co-signed by every established member and
/// voted on by the founders.
fn put_statute(db: &Database, cast: &Cast, script: &mut Script, step: &Step) -> String {
    let now = script.now;
    let station = &cast.station;
    let Some(charter) = effective_charter(db, &station.public_key()).unwrap() else {
        return "no charter".into();
    };
    let author = cast.founder(step.a);
    let proposal = Proposal::new(
        addr(author),
        format!("rule {}", script.proposals.len()),
        "text".into(),
        ProposalKind::Statute,
        now,
    )
    .unwrap();
    let id = proposal.proposal_id;
    let mut log = AppendLog::new(db);
    let mut out = vec![format!(
        "{:?}",
        append_proposal(
            &mut log,
            SignedPayload::sign(proposal, author),
            db,
            station,
            &charter,
            now,
        )
        .map(|_| ())
    )];
    script.proposals.push(id);
    for member in &cast.members[..ESTABLISHED] {
        let cosign = ProposalCosign {
            proposal_id: id,
            cosigner: addr(member),
            cosigned_at: now,
        };
        out.push(format!(
            "{:?}",
            append_cosign(
                &mut log,
                SignedPayload::sign(cosign, member),
                db,
                &station.public_key(),
                now,
            )
            .map(|_| ())
        ));
    }
    for member in &cast.members[..FOUNDERS] {
        let vote = Vote {
            proposal_id: id,
            voter: addr(member),
            choice: VoteChoice::Yes,
            cast_at: now,
        };
        out.push(format!(
            "{:?}",
            append_vote(
                &mut log,
                SignedPayload::sign(vote, member),
                db,
                &station.public_key(),
                now,
            )
            .map(|_| ())
        ));
    }
    out.join(",")
}

/// An emergency declared by one member and co-signed by `signers` others.
fn declare(
    db: &Database,
    cast: &Cast,
    script: &mut Script,
    author: &Keypair,
    signers: usize,
) -> String {
    let now = script.now;
    let station = &cast.station;
    let declaration = EmergencyDeclaration {
        community_id: "commons".into(),
        author: addr(author),
        reason: "flood".into(),
        scope: "water".into(),
        duration_secs: 7 * 86_400,
        stated_renewal_index: 0,
        previous_declaration_hash: None,
        created_at: now,
    };
    let hash = declaration.hash();
    let mut log = AppendLog::new(db);
    let declared = emergency::append_declaration(
        &mut log,
        SignedPayload::sign(declaration, author),
        db,
        station,
        now,
    );
    if declared.is_ok() {
        script.declarations.push(hash);
    }
    let mut out = vec![format!("{:?}", declared.map(|_| ()))];
    for member in cast.members[..ESTABLISHED]
        .iter()
        .filter(|m| addr(m) != addr(author))
        .take(signers)
    {
        let cosign = EmergencyCosign {
            declaration_hash: hash,
            signer: addr(member),
        };
        out.push(format!(
            "{:?}",
            emergency::append_cosign(
                &mut log,
                SignedPayload::sign(cosign, member),
                db,
                station,
                now,
            )
            .map(|_| ())
        ));
    }
    out.join(",")
}

/// Raises a fresh equivocation case against `member`: a certificate, and the
/// station's record of two spends against it that pass its cap.
fn equivocate(db: &Database, cast: &Cast, script: &Script, member: &Keypair) -> String {
    let now = script.now;
    let nonce = ledger(db, &cast.station.public_key())
        .unwrap()
        .next_nonce(&member.public_key().to_bytes());
    let request = CertificateRequest::new(addr(member), 500, nonce, now);
    let certificate = match Engine::new(db, cast.station.clone())
        .submit_certificate_request(SignedPayload::sign(request, member), now)
    {
        Ok(certificate) => certificate.payload.cert_id,
        Err(e) => return format!("{e:?}"),
    };
    let evidence = [1, 2]
        .into_iter()
        .map(|n| {
            let spend = TransactionProposal::new(
                addr(member),
                addr(&cast.stranger),
                300,
                None,
                nonce + n,
                now,
                now + 1_000_000,
            )
            .with_certificate(certificate);
            EvidenceItem::from_signed(&SignedPayload::sign(spend, member))
        })
        .collect();
    let record = EquivocationRecord::new(
        addr(member),
        EquivocationBasis::CertOverspend,
        Some(certificate),
        evidence,
        now,
    );
    AppendLog::new(db)
        .append(SignedPayload::sign(record, &cast.station), now)
        .unwrap();
    "equivocated".into()
}

/// One step of the script on one store. The return value is what the step was
/// answered.
fn apply(db: &Database, cast: &Cast, script: &mut Script, step: &Step) -> String {
    let station = &cast.station;
    let station_pk = station.public_key();
    let founders = cast.founders();
    let params = DisputeParams::default();
    let now = script.now;
    let member = cast.member(step.a);
    let other = cast.member(step.a.wrapping_add(1 + step.b % (MEMBERS as u8 - 1)));
    let mut log = AppendLog::new(db);
    let disputed = || find_disputed(db, &station_pk).unwrap();
    // A party of the disputed transaction, for the doors only a party may use.
    let party = |id: &TransactionId| {
        let (sender, receiver, _) = parties(db, cast, id);
        key_of(cast, if step.flag { &sender } else { &receiver })
    };

    match step.op {
        Op::Enrollment => {
            let signer = if step.c.is_multiple_of(5) {
                member
            } else {
                station
            };
            if !step.flag && step.b % 3 == 2 {
                let out = sign_fake_revocation(signer, addr(member), now).unwrap();
                log.append(out, now).unwrap();
                return "revoked as a fake".into();
            }
            let (action, basis) = match (step.flag, step.b % 3) {
                (true, 0) => (EnrollmentAction::Enroll, EnrollmentBasis::Founder),
                (true, _) => (EnrollmentAction::Enroll, EnrollmentBasis::Pairing),
                (false, 0) => (EnrollmentAction::Revoke, EnrollmentBasis::Operator),
                (false, _) => (EnrollmentAction::Retire, EnrollmentBasis::Operator),
            };
            let out = append_enrollment(&mut log, signer, addr(member), action, basis, now);
            format!("{:?}", out.map(|_| ()))
        }
        Op::Propose => {
            script.nonce += 1;
            let p = TransactionProposal::new(
                addr(member),
                addr(other),
                100,
                None,
                script.nonce,
                now,
                i64::MAX / 2,
            );
            log.append(SignedPayload::sign(p, member), now).unwrap();
            "proposed".into()
        }
        Op::Confirm => {
            let open = transactions(db, cast, |s| matches!(s, TransactionState::Proposed { .. }));
            let Some(&id) = pick(&open, step.c) else {
                return "nothing open".into();
            };
            let (_, receiver, _) = parties(db, cast, &id);
            let Some(key) = cast.members.iter().find(|k| addr(k) == receiver) else {
                return "not a member".into();
            };
            let c = TransactionConfirmation {
                proposal_id: id,
                confirmer: receiver,
                confirmed_at: now,
            };
            log.append(SignedPayload::sign(c, key), now).unwrap();
            "confirmed".into()
        }
        Op::Settle => {
            let confirmed = transactions(db, cast, |s| {
                matches!(s, TransactionState::Confirmed { .. })
            });
            let Some(&id) = pick(&confirmed, step.c) else {
                return "nothing confirmed".into();
            };
            let (sender, receiver, amount_centi) = parties(db, cast, &id);
            let record = SettlementRecord {
                proposal_id: id,
                sender,
                receiver,
                amount_centi,
                settled_at: now,
            };
            let signer = if step.a.is_multiple_of(7) {
                member
            } else {
                station
            };
            log.append(SignedPayload::sign(record, signer), now)
                .unwrap();
            "settled".into()
        }
        Op::RaiseDispute => {
            let confirmed = transactions(db, cast, |s| {
                matches!(s, TransactionState::Confirmed { .. })
            });
            let Some(&id) = pick(&confirmed, step.c) else {
                return "nothing confirmed".into();
            };
            let raiser = party(&id);
            let record = DisputeRecord {
                proposal_id: id,
                raiser: addr(raiser),
                reason: "never delivered".into(),
                evidence_hash: None,
                opened_at: now,
            };
            let out = Engine::new(db, station.clone()).raise_dispute(
                SignedPayload::sign(record, raiser),
                &SettlementConfig::uniform(1_000_000_000),
                now,
            );
            format!("{out:?}")
        }
        Op::Respond => {
            let Some(&id) = pick(&disputed(), step.c) else {
                return "nothing disputed".into();
            };
            let responder = party(&id);
            let record = DisputeResponse {
                proposal_id: id,
                responder: addr(responder),
                statement: "it was".into(),
                evidence_hash: None,
                responded_at: now,
            };
            let out = Engine::new(db, station.clone())
                .respond_to_dispute(SignedPayload::sign(record, responder), now);
            format!("{out:?}")
        }
        Op::Verdict => {
            let Some(&id) = pick(&disputed(), step.c) else {
                return "nothing disputed".into();
            };
            let member = juror(db, cast, &id, now, step);
            let verdict = JurorVerdict {
                proposal_id: id,
                juror: addr(member),
                uphold: step.flag,
                cast_at: now,
            };
            let out = append_verdict(
                db,
                &founders,
                &params,
                &[],
                SignedPayload::sign(verdict, member),
                now,
                &station_pk,
            );
            format!("{out:?}")
        }
        Op::Escalate => {
            let Some(&id) = pick(&disputed(), step.c) else {
                return "nothing disputed".into();
            };
            let initiator = party(&id);
            let record = EscalationRecord {
                proposal_id: id,
                initiator: addr(initiator),
                reason: if step.a.is_multiple_of(2) {
                    EscalationReason::Appeal
                } else {
                    EscalationReason::CannotSeat
                },
                opened_at: now,
            };
            let out = open_escalation(
                db,
                &founders,
                &params,
                &[],
                SignedPayload::sign(record, initiator),
                now,
                &station_pk,
            );
            format!("{out:?}")
        }
        Op::EscalationBallot => {
            let Some(&id) = pick(&disputed(), step.c) else {
                return "nothing disputed".into();
            };
            let ballot = EscalationBallot {
                proposal_id: id,
                voter: addr(member),
                uphold: step.flag,
                cast_at: now,
            };
            let out = append_escalation_ballot(
                db,
                &founders,
                &params,
                SignedPayload::sign(ballot, member),
                now,
                &station_pk,
            );
            format!("{out:?}")
        }
        Op::Resolve => {
            let Some(&id) = pick(&disputed(), step.c) else {
                return "nothing disputed".into();
            };
            format!(
                "{:?}",
                resolve(db, &founders, station, &id, &params, &[], now)
            )
        }
        Op::Vouch => {
            let out = rrn_identity::vouch::create_vouch_at(
                member,
                &addr(other),
                "commons",
                "known in person",
                now,
            );
            log.append(out, now).unwrap();
            "vouched".into()
        }
        Op::Equivocate => equivocate(db, cast, script, member),
        Op::EquivocationBallot => {
            let cases = equivocation_cases(db, &station_pk).unwrap();
            let Some(case) = pick(&cases, step.c) else {
                return "no case".into();
            };
            let ballot = EquivocationBallot {
                equivocation_id: case.case_id,
                juror: addr(member),
                round: u64::from(step.b % 2),
                decision: if step.flag {
                    VerdictDecision::Overturn
                } else {
                    VerdictDecision::Confirm
                },
                cast_at: now,
            };
            let out = append_equivocation_ballot(
                db,
                &founders,
                &params,
                &[],
                SignedPayload::sign(ballot, member),
                now,
                &station_pk,
            );
            format!("{out:?}")
        }
        Op::Reseat => {
            let cases = equivocation_cases(db, &station_pk).unwrap();
            let Some(case) = pick(&cases, step.c) else {
                return "no case".into();
            };
            let reseat = EquivocationReseat {
                equivocation_id: case.case_id,
                requester: addr(member),
                round: 1 + u64::from(step.b % 2),
                requested_at: now,
            };
            let out = append_equivocation_reseat(
                db,
                &founders,
                &params,
                &[],
                SignedPayload::sign(reseat, member),
                now,
                &station_pk,
            );
            let ruled = resolve_equivocation(db, &founders, station, case, &params, &[], now);
            format!("{out:?} {ruled:?}")
        }
        Op::ProposeRule => {
            let Some(charter) = effective_charter(db, &station_pk).unwrap() else {
                return "no charter".into();
            };
            let proposal = Proposal::new(
                addr(member),
                format!("rule {}", script.proposals.len()),
                "text".into(),
                ProposalKind::Statute,
                now,
            )
            .unwrap();
            let id = proposal.proposal_id;
            let out = append_proposal(
                &mut log,
                SignedPayload::sign(proposal, member),
                db,
                station,
                &charter,
                now,
            );
            if out.is_ok() {
                script.proposals.push(id);
            }
            format!("{:?}", out.map(|_| ()))
        }
        Op::Cosign => {
            let Some(&proposal_id) = pick(&script.proposals, step.c) else {
                return "no proposal".into();
            };
            let cosign = ProposalCosign {
                proposal_id,
                cosigner: addr(member),
                cosigned_at: now,
            };
            let out = append_cosign(
                &mut log,
                SignedPayload::sign(cosign, member),
                db,
                &station_pk,
                now,
            );
            format!("{:?}", out.map(|_| ()))
        }
        Op::Vote => {
            let Some(&proposal_id) = pick(&script.proposals, step.c) else {
                return "no proposal".into();
            };
            let vote = Vote {
                proposal_id,
                voter: addr(member),
                choice: if step.flag {
                    VoteChoice::Yes
                } else {
                    VoteChoice::No
                },
                cast_at: now,
            };
            let out = append_vote(
                &mut log,
                SignedPayload::sign(vote, member),
                db,
                &station_pk,
                now,
            );
            format!("{:?}", out.map(|_| ()))
        }
        Op::Enact => format!("{:?}", enact_due(db, station, now)),
        Op::Declare => declare(db, cast, script, cast.founder(step.a), step.b as usize % 5),
        Op::EmergencyCosign => {
            let targets: Vec<Hash> = script
                .declarations
                .iter()
                .chain(&script.lapses)
                .copied()
                .collect();
            let Some(&declaration_hash) = pick(&targets, step.c) else {
                return "no declaration".into();
            };
            let cosign = EmergencyCosign {
                declaration_hash,
                signer: addr(member),
            };
            let out = emergency::append_cosign(
                &mut log,
                SignedPayload::sign(cosign, member),
                db,
                station,
                now,
            );
            format!("{:?}", out.map(|_| ()))
        }
        Op::Lapse => {
            let Some(&declaration_hash) = pick(&script.declarations, step.c) else {
                return "no declaration".into();
            };
            let lapse = EmergencyLapse {
                declaration_hash,
                author: addr(member),
            };
            let hash = lapse.hash();
            let out = emergency::append_lapse(
                &mut log,
                SignedPayload::sign(lapse, member),
                db,
                &station_pk,
                now,
            );
            if out.is_ok() {
                script.lapses.push(hash);
            }
            format!("{:?}", out.map(|_| ()))
        }
        Op::DisputeNewPayment => {
            let (from, to) = (cast.member(step.a), other);
            let id = confirmed_payment(db, script, from, to);
            let raiser = if step.flag { from } else { to };
            let record = DisputeRecord {
                proposal_id: id,
                raiser: addr(raiser),
                reason: "never delivered".into(),
                evidence_hash: None,
                opened_at: now,
            };
            let out = Engine::new(db, station.clone()).raise_dispute(
                SignedPayload::sign(record, raiser),
                &SettlementConfig::uniform(1_000_000_000),
                now,
            );
            format!("{out:?}")
        }
        Op::AppealNewDispute | Op::UpholdNewDispute => {
            let upholding = matches!(step.op, Op::UpholdNewDispute);
            let (from, to) = (cast.member(step.a), other);
            let id = confirmed_payment(db, script, from, to);
            let (raiser, answering) = if upholding && !step.flag {
                (to, from)
            } else {
                (from, to)
            };
            let record = DisputeRecord {
                proposal_id: id,
                raiser: addr(raiser),
                reason: "never delivered".into(),
                evidence_hash: None,
                opened_at: now,
            };
            let raised = Engine::new(db, station.clone()).raise_dispute(
                SignedPayload::sign(record, raiser),
                &SettlementConfig::uniform(1_000_000_000),
                now,
            );
            // The other side answers, so the jury is called at once.
            let answer = DisputeResponse {
                proposal_id: id,
                responder: addr(answering),
                statement: "it was".into(),
                evidence_hash: None,
                responded_at: now,
            };
            let answered = Engine::new(db, station.clone())
                .respond_to_dispute(SignedPayload::sign(answer, answering), now);
            let mut out = vec![format!("{raised:?} {answered:?}")];
            for seat in 0..2 {
                let step = Step {
                    a: seat,
                    b: 1,
                    ..step.clone()
                };
                let member = juror(db, cast, &id, now, &step);
                let verdict = JurorVerdict {
                    proposal_id: id,
                    juror: addr(member),
                    uphold: upholding || step.flag,
                    cast_at: now,
                };
                out.push(format!(
                    "{:?}",
                    append_verdict(
                        db,
                        &founders,
                        &params,
                        &[],
                        SignedPayload::sign(verdict, member),
                        now,
                        &station_pk,
                    )
                ));
            }
            if upholding {
                script.now += params.appeal_window_seconds + 1;
                let resolved = resolve(db, &founders, station, &id, &params, &[], script.now);
                out.push(format!("{resolved:?}"));
                return out.join(",");
            }
            let initiator = party(&id);
            let record = EscalationRecord {
                proposal_id: id,
                initiator: addr(initiator),
                reason: EscalationReason::Appeal,
                opened_at: now,
            };
            out.push(format!(
                "{:?}",
                open_escalation(
                    db,
                    &founders,
                    &params,
                    &[],
                    SignedPayload::sign(record, initiator),
                    now,
                    &station_pk,
                )
            ));
            let with_ruling = step.c.is_multiple_of(2);
            for member in &cast.members[..ESTABLISHED] {
                let ballot = EscalationBallot {
                    proposal_id: id,
                    voter: addr(member),
                    uphold: step.flag == with_ruling,
                    cast_at: now,
                };
                out.push(format!(
                    "{:?}",
                    append_escalation_ballot(
                        db,
                        &founders,
                        &params,
                        SignedPayload::sign(ballot, member),
                        now,
                        &station_pk,
                    )
                ));
            }
            out.join(",")
        }
        Op::PassRule => put_statute(db, cast, script, step),
        Op::DeclareWithAll => declare(db, cast, script, cast.founder(step.a), ESTABLISHED),
        Op::SeatedEquivocationBallot => {
            let cases = equivocation_cases(db, &station_pk).unwrap();
            let Some(case) = pick(&cases, step.c) else {
                return "no case".into();
            };
            let seated = dispute_view::equivocation_case_view_for_record(
                db,
                &founders,
                &case.case_id,
                &params,
                &[],
                now,
                &station_pk,
            )
            .unwrap()
            .unwrap();
            let Some(seat) = pick(&seated.panel, step.a) else {
                return "nobody seated".into();
            };
            let member = cast
                .members
                .iter()
                .find(|k| addr(k).to_string() == seat.juror)
                .unwrap();
            let ballot = EquivocationBallot {
                equivocation_id: case.case_id,
                juror: addr(member),
                round: seated.round,
                decision: if step.flag {
                    VerdictDecision::Overturn
                } else {
                    VerdictDecision::Confirm
                },
                cast_at: now,
            };
            let out = append_equivocation_ballot(
                db,
                &founders,
                &params,
                &[],
                SignedPayload::sign(ballot, member),
                now,
                &station_pk,
            );
            let ruled = resolve_equivocation(db, &founders, station, case, &params, &[], now);
            format!("{out:?} {ruled:?}")
        }
    }
}

// The marketplace half of the script: listing, inquiry, contract and need
// actions beside its steps, and the reads of what those actions leave.

/// The marketplace records the script has written, the same on both stores.
#[derive(Clone, Default)]
struct Market {
    listings: Vec<ListingId>,
    inquiries: Vec<InquiryId>,
    contracts: Vec<ContractId>,
}

/// A weekly service, or with `stock` a countable good.
fn listing_of(provider: &Keypair, title: String, stock: Option<u32>, now: i64) -> Listing {
    let listing = Listing::new(
        addr(provider),
        "commons".into(),
        if stock.is_some() {
            Surface::Goods
        } else {
            Surface::Services
        },
        if stock.is_some() { "food" } else { "education" }.into(),
        title,
        "text".into(),
        Pricing {
            amount_centi: 100,
            model: PricingModel::Fixed,
            negotiable: false,
        },
        Availability {
            status: if stock.is_some() {
                AvailabilityStatus::LimitedStock
            } else {
                AvailabilityStatus::Available
            },
            capacity: stock,
            next_slot: stock.is_none().then_some(1_900_000_000),
        },
        Requirements {
            min_reputation: 0.0,
            community_member_only: false,
            federation_only: false,
        },
        if stock.is_some() { 1 } else { 2 },
        false,
        now,
        None,
    )
    .unwrap();
    match stock {
        Some(_) => listing,
        None => listing.with_recurring(RecurringTerms {
            frequency: Frequency::Weekly,
            duration_periods: 4,
            notice_period_days: 7,
            early_termination_penalty_centi: 100,
        }),
    }
}

fn answered<T, E: std::fmt::Debug>(out: Result<T, E>) -> String {
    format!("{:?}", out.map(|_| ()))
}

fn publish(
    db: &Database,
    script: &mut Script,
    provider: &Keypair,
    stock: Option<u32>,
) -> (Listing, String) {
    let listing = listing_of(
        provider,
        format!("offer {}", script.market.listings.len()),
        stock,
        script.now,
    );
    let out = append_listing_created(
        &mut AppendLog::new(db),
        SignedPayload::sign(listing.clone(), provider),
        script.now,
    );
    script.market.listings.push(listing.id);
    (listing, answered(out))
}

/// A service published, agreed at its price and signed as a contract.
fn trade(db: &Database, cast: &Cast, script: &mut Script, from: u8) -> String {
    let (listing, published) = publish(db, script, cast.member(from), None);
    let buyer = cast.member(from.wrapping_add(1));
    format!("{published},{}", deal(db, cast, script, &listing, buyer))
}

fn listing_now(db: &Database, cast: &Cast, id: &ListingId) -> Option<Listing> {
    listing_records(&AppendLog::new(db), id, &cast.station.public_key())
        .unwrap()
        .current()
}

fn trade_on(db: &Database, cast: &Cast, script: &mut Script, pick_of: u8, buyer: u8) -> String {
    let Some(&listing_id) = pick(&script.market.listings, pick_of) else {
        return "no listing".into();
    };
    match listing_now(db, cast, &listing_id) {
        Some(listing) => deal(db, cast, script, &listing, cast.member(buyer)),
        None => "unpublished".into(),
    }
}

fn deal(
    db: &Database,
    cast: &Cast,
    script: &mut Script,
    listing: &Listing,
    buyer: &Keypair,
) -> String {
    let now = script.now;
    let station = cast.station.public_key();
    let provider = key_of(cast, &listing.provider);
    let price = listing.pricing.amount_centi;
    let mut log = AppendLog::new(db);

    let note = format!("yes {}", script.market.inquiries.len());
    let opened = InquiryOpened::new(listing.id, addr(buyer), note, None, now).unwrap();
    let inquiry = opened.inquiry_id;
    let signed = SignedPayload::sign(opened, buyer);
    let mut out = Vec::new();
    // Twice: the second is refused as already opened.
    for _ in 0..2 {
        out.push(answered(append_inquiry_opened(
            &mut log,
            signed.clone(),
            listing,
            3.0,
            true,
            now,
        )));
    }
    script.market.inquiries.push(inquiry);

    let message = InquiryMessage {
        inquiry_id: inquiry,
        sender: addr(provider),
        body: "when".into(),
        counter_offer_centi: None,
        sent_at: now,
    };
    out.push(answered(append_inquiry_message(
        &mut log,
        SignedPayload::sign(message, provider),
        &station,
        now,
    )));
    let agreed = InquiryClosed {
        inquiry_id: inquiry,
        outcome: InquiryOutcome::Agreed {
            final_price_centi: price,
        },
        closed_at: now,
    };
    out.push(answered(append_inquiry_closed(
        &mut log,
        SignedPayload::sign(agreed, provider),
        &station,
        now,
    )));

    let contract = ServiceContract::new(
        inquiry,
        listing.id,
        addr(buyer),
        addr(provider),
        ContractTerms {
            frequency: Frequency::Weekly,
            duration_periods: 4,
            commons_per_period_centi: price,
            performance_metrics: Default::default(),
            notice_period_days: 7,
            early_termination_penalty_centi: 100,
        },
        now,
    )
    .unwrap();
    script.market.contracts.push(contract.contract_id);
    out.push(answered(append_service_contract(
        &mut log,
        SignedPayload::sign(contract, buyer),
        &station,
        now,
    )));
    out.join(",")
}

fn update_listing(db: &Database, cast: &Cast, script: &Script, pick_of: u8, by: u8) -> String {
    let Some(&listing_id) = pick(&script.market.listings, pick_of) else {
        return "no listing".into();
    };
    let member = cast.member(by);
    let update = ListingUpdated {
        listing_id,
        patch: ListingPatch {
            description: Some(format!("as of {}", script.now)),
            ..ListingPatch::empty()
        },
        signed_by: addr(member),
    };
    answered(append_listing_updated(
        &mut AppendLog::new(db),
        SignedPayload::sign(update, member),
        &cast.station.public_key(),
        script.now,
    ))
}

fn reprice(db: &Database, cast: &Cast, script: &Script, pick_of: u8) -> String {
    let Some(&listing_id) = pick(&script.market.listings, pick_of) else {
        return "no listing".into();
    };
    let Some(listing) = listing_now(db, cast, &listing_id) else {
        return "unpublished".into();
    };
    let provider = key_of(cast, &listing.provider);
    let update = ListingUpdated {
        listing_id,
        patch: ListingPatch {
            pricing: Some(Pricing {
                amount_centi: if listing.pricing.amount_centi == 100 {
                    200
                } else {
                    100
                },
                ..listing.pricing
            }),
            ..ListingPatch::empty()
        },
        signed_by: listing.provider,
    };
    answered(append_listing_updated(
        &mut AppendLog::new(db),
        SignedPayload::sign(update, provider),
        &cast.station.public_key(),
        script.now,
    ))
}

/// The station's attestation of a sale.
fn sell(db: &Database, cast: &Cast, script: &Script, pick_of: u8) -> String {
    let Some(&listing_id) = pick(&script.market.listings, pick_of) else {
        return "no listing".into();
    };
    let now = script.now;
    let station = &cast.station;
    let consumed = StockConsumed {
        listing_id,
        tx_id: TransactionProposal::new(
            addr(cast.member(pick_of)),
            addr(&cast.stranger),
            1,
            None,
            0,
            now,
            now,
        )
        .id,
        consumed_at: now,
    };
    answered(append_stock_consumed(
        &mut AppendLog::new(db),
        SignedPayload::sign(consumed, station),
        &station.public_key(),
        now,
    ))
}

/// The station's close of an expired listing.
fn close_listing(db: &Database, cast: &Cast, script: &Script, pick_of: u8) -> String {
    let Some(&listing_id) = pick(&script.market.listings, pick_of) else {
        return "no listing".into();
    };
    let station = &cast.station;
    let close = ListingClosed {
        listing_id,
        reason: CloseReason::ExpirationReached,
        closed_at: script.now,
    };
    answered(append_listing_closed(
        &mut AppendLog::new(db),
        SignedPayload::sign(close, station),
        &station.public_key(),
        script.now,
    ))
}

fn terminate(db: &Database, cast: &Cast, script: &Script, pick_of: u8, by_buyer: bool) -> String {
    let Some(&contract_id) = pick(&script.market.contracts, pick_of) else {
        return "no contract".into();
    };
    let station = cast.station.public_key();
    let mut log = AppendLog::new(db);
    let Some(records) = contract_records(&log, &contract_id, &station).unwrap() else {
        return "refused contract".into();
    };
    let (who, terminated_by) = if by_buyer {
        (records.buyer(), TerminatedBy::Buyer)
    } else {
        (records.provider(), TerminatedBy::Provider)
    };
    let key = key_of(cast, &who);
    let termination = ContractTermination {
        contract_id,
        terminated_by,
        requested_at: script.now,
    };
    answered(append_contract_termination(
        &mut log,
        SignedPayload::sign(termination, key),
        &station,
        script.now,
    ))
}

/// A need announced, and the station's charge for a contract's first period.
fn need_and_charge(db: &Database, cast: &Cast, script: &Script, who: u8) -> String {
    let now = script.now;
    let mut log = AppendLog::new(db);
    let member = cast.member(who);
    let need = Need::new(addr(member), "food".into(), 1, None, now + 1_000).unwrap();
    let announced = answered(append_need_announced(
        &mut log,
        SignedPayload::sign(need, member),
        now,
    ));
    let Some(&contract_id) = pick(&script.market.contracts, who) else {
        return announced;
    };
    let charge = ContractCharge {
        contract_ref: ContractRef(contract_id.to_bytes()),
        buyer: addr(member),
        provider: addr(cast.member(who.wrapping_add(1))),
        amount_centi: 100,
        period_index: 0,
        charged_at: now,
    };
    log.append(SignedPayload::sign(charge, &cast.station), now)
        .unwrap();
    announced
}

/// One of each marketplace record, so every reader has something to find from
/// the first step.
fn open_market(db: &Database, cast: &Cast, script: &mut Script) -> String {
    let traded = [trade(db, cast, script, 0), trade(db, cast, script, 2)];
    let (_, stocked) = publish(db, script, cast.member(1), Some(5));
    let shared = [(0, 2), (0, 3), (1, 0), (1, 4), (2, 0), (2, 3)]
        .map(|(listing, buyer)| trade_on(db, cast, script, listing, buyer));
    [
        traded.join(","),
        stocked,
        shared.join(","),
        update_listing(db, cast, script, 2, 1),
        sell(db, cast, script, 2),
        close_listing(db, cast, script, 2),
        terminate(db, cast, script, 0, true),
        need_and_charge(db, cast, script, 1),
    ]
    .join(";")
}

fn market_step(db: &Database, cast: &Cast, script: &mut Script, step: &Step) -> String {
    match (step.b / 8 + step.gap) % 11 {
        0 => publish(db, script, cast.member(step.a), Some(2)).1,
        1 => update_listing(db, cast, script, step.c, step.a),
        2 => sell(db, cast, script, step.c),
        3 => close_listing(db, cast, script, step.c),
        4 => trade(db, cast, script, step.a),
        5 => terminate(db, cast, script, step.c, step.flag),
        6 => need_and_charge(db, cast, script, step.a),
        7 | 8 => trade_on(db, cast, script, step.c, step.a),
        9 => reprice(db, cast, script, step.c),
        _ => "nothing".into(),
    }
}

fn signed_by_buyer_and_still_agreed(
    contract: &ServiceContract,
    signer: Address,
    cited: Option<InquiryRecords>,
) -> bool {
    let agreed = InquiryOutcome::Agreed {
        final_price_centi: contract.terms.commons_per_period_centi,
    };
    signer == contract.buyer
        && cited.is_some_and(|cited| {
            cited.listing.recurring.is_some()
                && cited.closed.is_some_and(|closed| closed.outcome == agreed)
        })
}

/// The listing an inquiry is about as it read at the open's own log position,
/// worked out here from the records themselves.
fn listing_when_opened(db: &Database, cast: &Cast, id: &InquiryId) -> Option<Listing> {
    use rrn_marketplace::lifecycle::ListingUpdated;
    let station = addr(&cast.station);
    let log = AppendLog::new(db);
    let opened = log.iter_from(1).find_map(|entry| {
        from_canonical_bytes::<InquiryOpened>(&entry.unwrap().payload.bytes)
            .ok()
            .filter(|opened| opened.inquiry_id == *id)
    })?;
    let (mut listing, mut closed) = (None::<Listing>, false);
    for entry in log.iter_from(1) {
        let payload = entry.unwrap().payload;
        let signer = Address::from_public_key(payload.signer);
        if let Ok(created) = from_canonical_bytes::<Listing>(&payload.bytes) {
            if created.id == opened.listing_id && signer == created.provider && listing.is_none() {
                listing = Some(created);
            }
        } else if let Ok(update) = from_canonical_bytes::<ListingUpdated>(&payload.bytes) {
            if update.listing_id == opened.listing_id && !closed {
                listing = listing.map(|l| {
                    if signer == l.provider && update.signed_by == l.provider {
                        update.patch.apply_to(&l)
                    } else {
                        l
                    }
                });
            }
        } else if let Ok(close) = from_canonical_bytes::<ListingClosed>(&payload.bytes) {
            let withdrawn = close.reason == CloseReason::ProviderClosed;
            closed |= close.listing_id == opened.listing_id
                && listing.as_ref().is_some_and(|l| {
                    (withdrawn && signer == l.provider) || (!withdrawn && signer == station)
                });
        } else if from_canonical_bytes::<InquiryOpened>(&payload.bytes)
            .is_ok_and(|o| o.inquiry_id == *id)
        {
            return listing;
        }
    }
    None
}

/// What each inquiry agreed and each contract committed to, as read now.
fn agreements(db: &Database, cast: &Cast) -> BTreeMap<String, String> {
    let station = cast.station.public_key();
    let log = AppendLog::new(db);
    let inquiries = all_inquiry_records(&log, &station).unwrap();
    let contracts = all_contract_records(&log, &station).unwrap();
    let agreed = inquiries.into_iter().filter_map(|(id, records)| {
        let closed = records.closed?;
        matches!(closed.outcome, InquiryOutcome::Agreed { .. }).then(|| {
            (
                format!("inquiry {id}"),
                format!("{:?}", (closed, records.listing)),
            )
        })
    });
    let committed = contracts.into_iter().map(|(id, records)| {
        let said = (records.contract, records.listing);
        (format!("contract {id:?}"), format!("{said:?}"))
    });
    agreed.chain(committed).collect()
}

fn lists_agree_with_single_reads(
    db: &Database,
    cast: &Cast,
    script: &Script,
) -> Result<(), TestCaseError> {
    let station = cast.station.public_key();
    let log = AppendLog::new(db);

    let inquiries = all_inquiry_records(&log, &station).unwrap();
    for id in &script.market.inquiries {
        let one = inquiry_records(&log, id, &station).unwrap();
        prop_assert_eq!(
            format!("{:?}", inquiries.get(id)),
            format!("{:?}", one.as_ref())
        );
        if let Some(one) = one {
            let then = listing_when_opened(db, cast, id);
            prop_assert_eq!(Some(one.listing), then);
        }
    }

    let contracts = all_contract_records(&log, &station).unwrap();
    let mut should_be_listed = BTreeSet::new();
    for entry in log.iter_from(1) {
        let payload = entry.unwrap().payload;
        let Ok(contract) = from_canonical_bytes::<ServiceContract>(&payload.bytes) else {
            continue;
        };
        let cited = inquiry_records(&log, &contract.inquiry_id, &station).unwrap();
        let signer = Address::from_public_key(payload.signer);
        if signed_by_buyer_and_still_agreed(&contract, signer, cited) {
            should_be_listed.insert(contract.contract_id);
        }
    }
    prop_assert_eq!(
        contracts.keys().copied().collect::<BTreeSet<_>>(),
        should_be_listed
    );
    for id in &script.market.contracts {
        let one = contract_records(&log, id, &station).unwrap();
        prop_assert_eq!(
            format!("{:?}", contracts.get(id)),
            format!("{:?}", one.as_ref())
        );
        if let Some(one) = one {
            let then = listing_when_opened(db, cast, &one.contract.inquiry_id);
            prop_assert_eq!(Some(one.listing), then);
        }
    }
    Ok(())
}

fn market_answers(db: &Database, cast: &Cast, script: &Script) -> Vec<(String, String)> {
    let station = cast.station.public_key();
    let now = script.now;
    let log = AppendLog::new(db);
    let mut out: Vec<(String, String)> = Vec::new();
    let mut say = |label: String, value: String| out.push((label, value));

    say(
        "listings".into(),
        format!("{:?}", compute_all(&log, &station, now)),
    );
    for id in script.market.listings.iter().rev().take(3) {
        say(
            format!("listing {id}"),
            format!("{:?}", compute_state(&log, id, &station, now)),
        );
    }
    say(
        "inquiries".into(),
        format!("{:?}", all_inquiry_records(&log, &station)),
    );
    for id in script.market.inquiries.iter().rev().take(2) {
        say(
            format!("inquiry {id}"),
            format!("{:?}", inquiry_records(&log, id, &station)),
        );
    }
    say(
        "contracts".into(),
        format!("{:?}", all_contract_records(&log, &station)),
    );
    for id in script.market.contracts.iter().rev().take(2) {
        say(
            format!("contract {id}"),
            format!("{:?}", contract_records(&log, id, &station)),
        );
    }

    let end = tail(db);
    for (i, key) in cast.members.iter().enumerate() {
        let who = addr(key);
        say(
            format!("needs of {i}"),
            format!("{:?}", announced_needs(&log, &who)),
        );
        say(
            format!("listings of {i}"),
            format!(
                "{:?}",
                marketplace_view::my_listings(
                    db,
                    &who,
                    &station,
                    now,
                    3_600,
                    rrn_ledger::cache::ledger(db, &station)
                        .unwrap()
                        .enrollments(),
                )
            ),
        );
        say(
            format!("vouch counts of {i}"),
            format!("{:?}", vouch_view::member_vouch_counts(db, &who)),
        );
        say(
            format!("vouches of {i}"),
            format!(
                "{:?} {:?}",
                vouch_view::member_vouches(db, &who, None, 0),
                vouch_view::member_vouches(db, &who, Some(1), 1)
            ),
        );
        for after in [0, end / 2, end.saturating_sub(5), end + 3] {
            say(
                format!("events of {i} after {after}"),
                format!("{:?}", events_since(db, &who, after, end, &station)),
            );
        }
    }
    out
}

/// A stranger's signature over the bytes of an earlier entry.
fn wrong_signer_copy(db: &Database, cast: &Cast, pick: u8, now: i64) {
    let entries: Vec<_> = AppendLog::new(db)
        .iter_from(1)
        .map(Result::unwrap)
        .collect();
    let bytes = entries[entries.len() - 1 - pick as usize % entries.len().min(40)]
        .payload
        .bytes
        .clone();
    let copy = StoredPayload {
        signature: cast.stranger.sign(&bytes),
        signer: cast.stranger.public_key(),
        bytes,
    };
    AppendLog::new(db).append_raw(copy, now).unwrap();
}

/// Every changed reader's answer, labelled.
fn answers(db: &Database, cast: &Cast, script: &Script, probes: &[u64]) -> Vec<(String, String)> {
    let station = cast.station.public_key();
    let founders = cast.founders();
    let params = DisputeParams::default();
    let now = script.now;
    let mut out: Vec<(String, String)> = Vec::new();
    let mut say = |label: String, value: String| out.push((label, value));
    let sorted = |mut of: Vec<Address>| {
        of.sort_by_key(|a| a.public_key().to_bytes());
        format!("{of:?}")
    };

    for &max_seq in probes {
        let context = ScoringContext::new(db, &station, max_seq).unwrap();
        say(
            format!("known@{max_seq}"),
            sorted(context.known_addresses().to_vec()),
        );
        say(
            format!("established@{max_seq}"),
            sorted(context.established_members(now)),
        );
        say(
            format!("electorate@{max_seq}"),
            sorted(context.grace_electorate(&founders, now)),
        );
        for (i, key) in cast.members.iter().enumerate() {
            let who = addr(key);
            say(
                format!("standing of {i}@{max_seq}"),
                format!(
                    "{:?} {:?} {} {} {:?} {} {} {}",
                    context.score(&who, now),
                    context.score_raw(&who, now),
                    context.is_enrolled(&who),
                    context.is_anchored(&who, now),
                    context.anchoring_voucher(&who, now),
                    sorted(context.anchor_chain(&who, now)),
                    context.was_established_before(&who, now, max_seq / 2),
                    context.has_standing_equivocation(&who, now),
                ),
            );
        }
    }

    let books = ledger(db, &station).unwrap();
    for (id, state) in books.iter() {
        if matches!(
            state,
            TransactionState::Cancelled {
                reason: CancelReason::DisputeUpheld,
                ..
            }
        ) {
            say(
                format!("upheld {id:?}"),
                format!("{:?}", books.admission(id)),
            );
        }
    }

    let disputed = find_disputed(db, &station).unwrap();
    say("find_disputed".into(), format!("{disputed:?}"));
    // Now, and once any appeal or vote that is open now has closed.
    let all_closed = now + params.appeal_window_seconds + params.escalation_window_seconds + 1;
    for at in [now, all_closed] {
        say(
            format!("disputes at {at}"),
            format!(
                "{:?}",
                dispute_view::disputes_view(db, &founders, &params, &[], at, &station)
            ),
        );
    }
    if let Some(id) = disputed.first() {
        let info = disputed_info(db, id, &station).unwrap();
        say(
            format!("calling order {id:?}, other inputs"),
            format!(
                "{:?}",
                calling_order(db, &[], id, &info, b"elsewhere", &station)
            ),
        );
    }
    for id in disputed.iter().take(3) {
        let info = disputed_info(db, id, &station).unwrap();
        say(format!("info {id:?}"), format!("{info:?}"));
        say(
            format!("dispute {id:?}"),
            format!(
                "{:?}",
                dispute_view::dispute_view(db, &founders, id, &params, &[], now, &station)
            ),
        );
        say(
            format!("responses {id:?}"),
            format!("{:?}", dispute_responses(db, id)),
        );
        let cast_verdicts = verdicts(db, id, info.opened_seq).unwrap();
        say(format!("verdicts {id:?}"), format!("{cast_verdicts:?}"));
        say(
            format!("calling order {id:?}"),
            format!(
                "{:?}",
                calling_order(db, &founders, id, &info, &[], &station)
            ),
        );
        let sitting = jury(db, &founders, id, &info, &params, &[], now, &station).unwrap();
        say(format!("jury {id:?}"), format!("{sitting:?}"));
        // The three groups as of each probed position, whose ties and standing
        // are judged there and not at the tail.
        for &max_seq in probes {
            let mut pool =
                eligible_pool(db, &founders, &info, info.opened_at, max_seq, &station).unwrap();
            for group in [&mut pool.untied, &mut pool.tied, &mut pool.founders] {
                group.sort_by_key(|(a, _)| a.public_key().to_bytes());
            }
            say(
                format!("pool of {id:?}@{max_seq}"),
                format!(
                    "{pool:?} {}",
                    AppendLog::new(db).digest_through(max_seq).unwrap()
                ),
            );
        }
        let escalation = escalation_of(db, id, info.opened_seq).unwrap();
        say(format!("escalation {id:?}"), format!("{escalation:?}"));
        if let Some((_, _, seq)) = escalation {
            let mut ballots: Vec<_> = escalation_ballots(db, id, seq)
                .unwrap()
                .into_iter()
                .collect();
            ballots.sort_by_key(|(a, _)| a.public_key().to_bytes());
            say(format!("ballots {id:?}"), format!("{ballots:?}"));
        }
    }

    let docket = Docket::kept(db, &params, &[], &station)
        .unwrap()
        .unwrap_or_else(|| Docket::fold(db, &founders, &params, &[], &station).unwrap());
    for (i, key) in cast.members.iter().chain([&cast.stranger]).enumerate() {
        for at in [now, all_closed] {
            let skip = usize::from(i == 0);
            say(
                format!("cases of {i} at {at} after {skip}"),
                format!("{:?}", docket.cases_for(db, &station, &addr(key), at, skip)),
            );
        }
    }
    let closed = books
        .iter()
        .filter_map(|(id, _)| Some((*id, closed_dispute(&books, id)?)))
        .take(3);
    for (id, dispute) in closed {
        let party = dispute.info.sender;
        say(
            format!("closed dispute {id:?}"),
            format!(
                "{:?}",
                dispute_view::member_dispute_view(
                    db,
                    &founders,
                    &id,
                    &party,
                    &params,
                    &[],
                    now,
                    &station
                )
            ),
        );
    }

    say(
        "equivocation cases".into(),
        format!(
            "{:?}",
            dispute_view::equivocation_cases_view(db, &founders, &params, &[], now, &station)
        ),
    );

    say(
        "charter".into(),
        format!("{:?}", governance_view::charter_view(db, &station)),
    );
    say(
        "charters".into(),
        format!(
            "{:?} {:?} {:?}",
            founder_charter(db),
            latest_charter(db),
            root_founder_charter(db)
        ),
    );
    say(
        "proposals".into(),
        format!(
            "{:?}",
            governance_view::proposals_view(db, now, &station, None)
        ),
    );
    for id in script.proposals.iter().rev().take(3) {
        say(
            format!("proposal {id}"),
            format!(
                "{:?}",
                governance_view::proposal_view(db, id, now, &station, None)
            ),
        );
    }
    say(
        "statutes".into(),
        format!(
            "{:?}",
            governance_view::statutes_view(db, now, &station, None)
        ),
    );
    say(
        "emergencies".into(),
        format!("{:?}", emergency::emergency_timeline(db, &station)),
    );
    say(
        "emergency report".into(),
        format!("{:?}", emergency::emergency_report(db, &station)),
    );
    say(
        "inert declarations".into(),
        format!("{:?}", emergency::inert_declarations(db, now, &station)),
    );
    for hash in script.declarations.iter().rev().take(2) {
        say(
            format!("cosigners {hash}"),
            format!("{:?}", emergency::declaration_cosigners(db, hash)),
        );
    }
    out.extend(market_answers(db, cast, script));
    out
}

/// Five established members, the founders among them under a charter, and one
/// newcomer; each has vouched for the next, and two confirmed payments wait to
/// be disputed.
fn open_community(db: &Database, cast: &Cast) -> Script {
    let station = &cast.station;
    establish(db, station, &cast.members[..ESTABLISHED], START);
    for member in &cast.members[ESTABLISHED..] {
        append_enrollment(
            &mut AppendLog::new(db),
            station,
            addr(member),
            EnrollmentAction::Enroll,
            EnrollmentBasis::Pairing,
            START,
        )
        .unwrap();
    }
    let charter = create_charter(
        CharterParams {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec![],
            rights_floor: vec![],
            governance_structure: Default::default(),
            amendment_rules: Default::default(),
            founders: cast.founders(),
            created_at: START,
            previous_hash: None,
        },
        &cast.members[..FOUNDERS],
    )
    .unwrap();
    store_charter(&mut AppendLog::new(db), db, station, charter, START).unwrap();

    for (i, voucher) in cast.members.iter().enumerate() {
        let subject = addr(&cast.members[(i + 1) % MEMBERS]);
        let vouch = rrn_identity::vouch::create_vouch_at(
            voucher,
            &subject,
            "commons",
            "known in person",
            START,
        );
        AppendLog::new(db).append(vouch, START).unwrap();
    }

    let script = Script {
        now: START,
        nonce: 100,
        proposals: Vec::new(),
        declarations: Vec::new(),
        lapses: Vec::new(),
        market: Market::default(),
    };
    for (from, to) in [(0, 3), (4, 1)] {
        let (from, to) = (&cast.members[from], &cast.members[to]);
        let p = TransactionProposal::new(addr(from), addr(to), 100, None, 50, START, i64::MAX / 2);
        let c = TransactionConfirmation {
            proposal_id: p.id,
            confirmer: addr(to),
            confirmed_at: START,
        };
        let mut log = AppendLog::new(db);
        log.append(SignedPayload::sign(p, from), START).unwrap();
        log.append(SignedPayload::sign(c, to), START).unwrap();
    }
    script
}

fn tail(db: &Database) -> u64 {
    AppendLog::new(db).tail().unwrap().unwrap().seq
}

/// One of the two stores derives everything afresh after every step, so a case
/// takes up to a minute and a half on CI's runner, and the deep lane's 1,024
/// would outlast its job many times over.
const MAX_CASES: u32 = 32;

fn cases(default: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(default, |asked: u32| asked.min(MAX_CASES));
    ProptestConfig {
        cases,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// What happens to both stores between a step and the reads after it.
#[derive(Clone, Copy, Debug)]
enum Between {
    Nothing,
    WrongSignerCopy,
    /// The same record lands on one store through another connection, which the
    /// caching handle has to notice.
    ForeignCommit,
    /// Reads inside a batch that rolls back, which see it and keep nothing.
    RolledBackBatch,
}

fn between() -> impl Strategy<Value = Between> {
    prop_oneof![
        9 => Just(Between::Nothing),
        1 => Just(Between::WrongSignerCopy),
        1 => Just(Between::ForeignCommit),
        1 => Just(Between::RolledBackBatch),
    ]
}

/// The random script seldom reaches an upheld dispute, so one raised by each
/// party is upheld here.
#[test]
fn cached_reads_equal_fresh_reads_of_upheld_disputes() {
    let mut cached = Database::open_in_memory().unwrap();
    cached.keep_caches();
    migrations::run(&cached).unwrap();
    let plain = Database::open_in_memory().unwrap();
    migrations::run(&plain).unwrap();
    let cast = Cast::new();
    let mut script = open_community(&cached, &cast);
    let mut same = open_community(&plain, &cast);
    let probes = [u64::MAX, tail(&plain)];
    assert_eq!(
        answers(&cached, &cast, &script, &probes),
        answers(&plain, &cast, &same, &probes)
    );

    for flag in [true, false] {
        let step = Step {
            op: Op::UpholdNewDispute,
            a: 0,
            b: 0,
            c: 0,
            flag,
            gap: 0,
        };
        let answered = apply(&cached, &cast, &mut script, &step);
        assert_eq!(answered, apply(&plain, &cast, &mut same, &step));
        assert!(answered.ends_with("Ok(Upheld)"), "{answered}");
        assert_eq!(
            answers(&cached, &cast, &script, &probes),
            answers(&plain, &cast, &same, &probes)
        );
    }
}

/// The random script seldom ends an enrollment in a given way, so a founder who
/// has vouched is retired here, revoked, enrolled again and revoked as a fake
/// (ADR-0049, ADR-0051).
#[test]
fn cached_reads_equal_fresh_reads_as_an_enrollment_ends() {
    let mut cached = Database::open_in_memory().unwrap();
    cached.keep_caches();
    migrations::run(&cached).unwrap();
    let plain = Database::open_in_memory().unwrap();
    migrations::run(&plain).unwrap();
    let cast = Cast::new();
    let mut script = open_community(&cached, &cast);
    let mut same = open_community(&plain, &cast);
    let opening = tail(&plain);
    assert_eq!(
        answers(&cached, &cast, &script, &[u64::MAX, opening]),
        answers(&plain, &cast, &same, &[u64::MAX, opening])
    );

    const RETIRE: (u8, bool) = (1, false);
    const REVOKE: (u8, bool) = (0, false);
    const ENROLL: (u8, bool) = (1, true);
    const REVOKE_FAKE: (u8, bool) = (2, false);
    for (b, flag) in [RETIRE, REVOKE, ENROLL, REVOKE_FAKE] {
        let step = Step {
            op: Op::Enrollment,
            a: 0,
            b,
            c: 1,
            flag,
            gap: 0,
        };
        let answered = apply(&cached, &cast, &mut script, &step);
        assert_eq!(answered, apply(&plain, &cast, &mut same, &step));
        let probes = [u64::MAX, opening, tail(&plain) - 1];
        assert_eq!(
            answers(&cached, &cast, &script, &probes),
            answers(&plain, &cast, &same, &probes)
        );
    }
    let books = ledger(&plain, &cast.station.public_key()).unwrap();
    let events = books.enrollment_events(&addr(&cast.members[0]));
    assert_eq!(events.len(), 5, "all four applied: {events:?}");
    assert!(events[4].fake);
}

#[test]
fn cached_reads_equal_fresh_reads_at_every_prefix() {
    // Not `proptest!`, which lays `PROPTEST_CASES` back over the capped count.
    let mut runner = TestRunner::new(ProptestConfig {
        test_name: Some(concat!(
            module_path!(),
            "::cached_reads_equal_fresh_reads_at_every_prefix"
        )),
        ..cases(4)
    });
    let script = proptest::collection::vec((step(), between()), 20..40);
    let outcome = runner.run(&script, |steps| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("station.db");
        let mut cached = Database::open(&path).unwrap();
        cached.keep_caches();
        migrations::run(&cached).unwrap();
        let plain = Database::open_in_memory().unwrap();
        migrations::run(&plain).unwrap();
        let cast = Cast::new();

        let mut script = open_community(&cached, &cast);
        let mut same = open_community(&plain, &cast);
        prop_assert_eq!(
            open_market(&cached, &cast, &mut script),
            open_market(&plain, &cast, &mut same)
        );
        let opening = tail(&plain);
        let mut agreed = agreements(&plain, &cast);

        for (i, (step, between)) in steps.iter().enumerate() {
            script.now +=
                [60, 60, 60, 600, 3_600, 86_400, 3 * 86_400, 8 * 86_400][step.gap as usize];
            let mut on_plain = script.clone();
            let answered = apply(&cached, &cast, &mut script, step);
            let expected = apply(&plain, &cast, &mut on_plain, step);
            prop_assert_eq!(&answered, &expected, "step {} {:?}", i, step);
            let traded = market_step(&cached, &cast, &mut script, step);
            let expected = market_step(&plain, &cast, &mut on_plain, step);
            prop_assert_eq!(&traded, &expected, "market after step {} {:?}", i, step);

            match between {
                Between::WrongSignerCopy => {
                    wrong_signer_copy(&cached, &cast, step.b, script.now);
                    wrong_signer_copy(&plain, &cast, step.b, script.now);
                }
                Between::ForeignCommit => {
                    let other = Database::open(&path).unwrap();
                    wrong_signer_copy(&other, &cast, step.c, script.now);
                    wrong_signer_copy(&plain, &cast, step.c, script.now);
                }
                Between::Nothing | Between::RolledBackBatch => {}
            }

            let end = tail(&plain);
            prop_assert_eq!(tail(&cached), end);
            lists_agree_with_single_reads(&cached, &cast, &script)?;
            let still = agreements(&plain, &cast);
            for (id, said) in &agreed {
                prop_assert_eq!(still.get(id), Some(said), "after step {} {:?}", i, step);
            }
            agreed = still;
            // One position that recurs, so a kept answer is read again, and two
            // that move.
            let probes = [
                u64::MAX,
                opening - 5,
                end - u64::from(step.c % 6),
                u64::from(step.a) % end,
            ];

            if matches!(between, Between::RolledBackBatch) {
                let ghost = Keypair::generate();
                let inside: Vec<_> = [&cached, &plain]
                    .into_iter()
                    .map(|db| {
                        let log = AppendLog::new(db);
                        let mut batch = log.begin_batch().unwrap();
                        let vouch = rrn_identity::vouch::create_vouch_at(
                            cast.member(step.a),
                            &addr(&ghost),
                            "commons",
                            "never happened",
                            script.now,
                        );
                        batch.append(vouch, script.now).unwrap();
                        answers(db, &cast, &script, &probes)
                    })
                    .collect();
                for (got, want) in inside[0].iter().zip(&inside[1]) {
                    prop_assert_eq!(got, want, "inside a batch after step {}", i);
                }
            }

            let got = answers(&cached, &cast, &script, &probes);
            let want = answers(&plain, &cast, &script, &probes);
            prop_assert_eq!(got.len(), want.len());
            for (got, want) in got.iter().zip(&want) {
                prop_assert_eq!(got, want, "after step {} {:?}", i, step);
            }
        }

        let payloads = |db: &Database| -> Vec<StoredPayload> {
            AppendLog::new(db)
                .iter_from(1)
                .map(|entry| entry.unwrap().payload)
                .collect()
        };
        prop_assert_eq!(payloads(&cached), payloads(&plain));
        Ok(())
    });
    if let Err(failure) = outcome {
        panic!("{failure}\n{runner}");
    }
}
