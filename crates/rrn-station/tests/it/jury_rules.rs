//! Who is called to judge a case, when, and which rulings count (ADR-0043), seen
//! the way a member sees it: the jury in the dispute read, and what the write
//! gates accept.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::signed::SignedPayload;
use rrn_dispute::docket::Docket;
use rrn_dispute::equivocation::{append_equivocation_ballot, EquivocationBallot};
use rrn_dispute::escalation::{
    EscalationBallot, EscalationReason, EscalationRecord, SignedEscalation,
};
use rrn_dispute::resolution::{
    append_escalation_ballot, append_verdict, open_escalation, resolve, Resolution,
};
use rrn_dispute::verdict::JurorVerdict;
use rrn_dispute::DisputeParams;
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::dispute::{DisputeRecord, DisputeResponse};
use rrn_ledger::engine::Engine;
use rrn_ledger::enrollment::EnrollmentBasis;
use rrn_ledger::escrow::{
    CertificateRequest, EquivocationBasis, EquivocationId, EquivocationRecord, EvidenceItem,
    VerdictDecision,
};
use rrn_ledger::state::TransactionState;
use rrn_ledger::transaction::{TransactionConfirmation, TransactionId, TransactionProposal};
use rrn_reputation::context::ScoringContext;
use rrn_reputation::testutil::{earn_standing, enroll, establish, retire, revoke, vouch, WEEK};
use rrn_station::dispute_view::{self, DisputeDetail};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

const T: i64 = 20 * WEEK;
const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;

fn key(label: &str) -> Keypair {
    Keypair::from_secret(SecretKey::from_bytes(Hash::of(label.as_bytes()).to_bytes()))
}

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

/// A community of `members` established members, and the two parties to one
/// payment, who are not among them unless a test says so.
struct Community {
    db: Database,
    station: Keypair,
    members: Vec<Keypair>,
    founders: Vec<Address>,
    buyer: Keypair,
    seller: Keypair,
}

impl Community {
    fn new(members: usize) -> Self {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        let station = key("station");
        let members: Vec<Keypair> = (0..members).map(|i| key(&format!("member {i}"))).collect();
        if !members.is_empty() {
            establish(&db, &station, &members, T);
        }
        Self {
            db,
            station,
            members,
            founders: Vec::new(),
            buyer: key("buyer"),
            seller: key("seller"),
        }
    }

    /// A payment from the buyer to the seller, confirmed and then disputed by
    /// `raiser` at `T`.
    fn dispute_by(&self, raiser: &Keypair) -> TransactionId {
        self.disputed(&self.buyer, &self.seller, 300, raiser)
    }

    /// `sender`'s proposal of `amount_centi`, confirmed by `receiver` and then
    /// disputed by `raiser` at `T`.
    fn disputed(
        &self,
        sender: &Keypair,
        receiver: &Keypair,
        amount_centi: i64,
        raiser: &Keypair,
    ) -> TransactionId {
        let proposal = TransactionProposal::new(
            addr(sender),
            addr(receiver),
            amount_centi,
            None,
            0,
            1,
            i64::MAX / 2,
        );
        let id = proposal.id;
        let mut log = AppendLog::new(&self.db);
        log.append(SignedPayload::sign(proposal, sender), T)
            .unwrap();
        let confirmation = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(receiver),
            confirmed_at: T,
        };
        log.append(SignedPayload::sign(confirmation, receiver), T)
            .unwrap();
        let dispute = DisputeRecord {
            proposal_id: id,
            raiser: addr(raiser),
            reason: "never delivered".into(),
            evidence_hash: None,
            opened_at: T,
        };
        log.append(SignedPayload::sign(dispute, raiser), T).unwrap();
        id
    }

    fn dispute(&self) -> TransactionId {
        self.dispute_by(&self.buyer)
    }

    fn respond(&self, tx: &TransactionId, responder: &Keypair, now: i64) {
        let response = DisputeResponse {
            proposal_id: *tx,
            responder: addr(responder),
            statement: "it was".into(),
            evidence_hash: None,
            responded_at: now,
        };
        Engine::new(&self.db, self.station.clone())
            .respond_to_dispute(SignedPayload::sign(response, responder), now)
            .unwrap();
    }

    fn view(&self, tx: &TransactionId, now: i64) -> DisputeDetail {
        dispute_view::dispute_view(
            &self.db,
            &self.founders,
            tx,
            &DisputeParams::default(),
            &[],
            now,
            &self.station.public_key(),
        )
        .unwrap()
        .expect("a live dispute")
    }

    fn member_view(&self, tx: &TransactionId, who: &Keypair, now: i64) -> Option<DisputeDetail> {
        dispute_view::member_dispute_view(
            &self.db,
            &self.founders,
            tx,
            &addr(who),
            &DisputeParams::default(),
            &[],
            now,
            &self.station.public_key(),
        )
        .unwrap()
    }

    /// The jurors listed at `now`, in the order they were called.
    fn jury(&self, tx: &TransactionId, now: i64) -> Vec<String> {
        self.view(tx, now)
            .panel
            .into_iter()
            .map(|seat| seat.juror)
            .collect()
    }

    fn member(&self, juror: &str) -> &Keypair {
        self.members
            .iter()
            .find(|m| addr(m).to_string() == juror)
            .expect("the juror is a member")
    }

    fn verdict(
        &self,
        tx: &TransactionId,
        juror: &str,
        uphold: bool,
        now: i64,
    ) -> SignedPayload<JurorVerdict> {
        let juror = self.member(juror);
        SignedPayload::sign(
            JurorVerdict {
                proposal_id: *tx,
                juror: addr(juror),
                uphold,
                cast_at: now,
            },
            juror,
        )
    }

    fn rule(
        &self,
        tx: &TransactionId,
        juror: &str,
        uphold: bool,
        now: i64,
    ) -> rrn_dispute::Result<()> {
        append_verdict(
            &self.db,
            &self.founders,
            &DisputeParams::default(),
            &[],
            self.verdict(tx, juror, uphold, now),
            now,
            &self.station.public_key(),
        )
    }

    /// Puts a ruling on the log past the write gate, as a log copy might.
    fn append_ruling(&self, tx: &TransactionId, juror: &str, uphold: bool, now: i64) {
        AppendLog::new(&self.db)
            .append(self.verdict(tx, juror, uphold, now), now)
            .unwrap();
    }

    fn resolve(&self, tx: &TransactionId, now: i64) -> Resolution {
        resolve(
            &self.db,
            &self.founders,
            &self.station,
            tx,
            &DisputeParams::default(),
            &[],
            now,
        )
        .unwrap()
    }

    fn escalate(
        &self,
        tx: &TransactionId,
        reason: EscalationReason,
        now: i64,
    ) -> rrn_dispute::Result<()> {
        self.escalate_by(&self.buyer, tx, reason, now)
    }

    /// Puts an appeal on the log past the write gate, as an earlier station did.
    fn append_appeal(&self, party: &Keypair, tx: &TransactionId, now: i64) {
        let appeal: SignedEscalation = SignedPayload::sign(
            EscalationRecord {
                proposal_id: *tx,
                initiator: addr(party),
                reason: EscalationReason::Appeal,
                opened_at: now,
            },
            party,
        );
        AppendLog::new(&self.db).append(appeal, now).unwrap();
    }

    fn escalate_by(
        &self,
        party: &Keypair,
        tx: &TransactionId,
        reason: EscalationReason,
        now: i64,
    ) -> rrn_dispute::Result<()> {
        let record: SignedEscalation = SignedPayload::sign(
            EscalationRecord {
                proposal_id: *tx,
                initiator: addr(party),
                reason,
                opened_at: now,
            },
            party,
        );
        open_escalation(
            &self.db,
            &self.founders,
            &DisputeParams::default(),
            &[],
            record,
            now,
            &self.station.public_key(),
        )
    }

    fn vote(&self, tx: &TransactionId, voter: &Keypair, uphold: bool, now: i64) {
        self.try_vote(tx, voter, uphold, now).unwrap();
    }

    fn try_vote(
        &self,
        tx: &TransactionId,
        voter: &Keypair,
        uphold: bool,
        now: i64,
    ) -> rrn_dispute::Result<()> {
        let ballot = EscalationBallot {
            proposal_id: *tx,
            voter: addr(voter),
            uphold,
            cast_at: now,
        };
        append_escalation_ballot(
            &self.db,
            &self.founders,
            &DisputeParams::default(),
            SignedPayload::sign(ballot, voter),
            now,
            &self.station.public_key(),
        )
    }

    /// Whether the dispute, resolved at `now`, voided the payment. Panics if it
    /// is still frozen.
    fn cancelled_after_resolving(&self, tx: &TransactionId, now: i64) -> bool {
        self.resolve(tx, now);
        match self.state(tx) {
            TransactionState::Cancelled { .. } => true,
            TransactionState::Settled { .. } => false,
            other => panic!("still frozen: {other:?}"),
        }
    }

    fn frozen(&self, tx: &TransactionId) -> bool {
        matches!(self.state(tx), TransactionState::Disputed { .. })
    }

    fn state(&self, tx: &TransactionId) -> TransactionState {
        ledger(&self.db, &self.station.public_key())
            .unwrap()
            .get(tx)
            .unwrap()
            .clone()
    }

    /// A proven overspend by `member`, which opens a case against them at `T`.
    fn equivocate(&self, member: &Keypair) -> EquivocationId {
        let nonce = ledger(&self.db, &self.station.public_key())
            .unwrap()
            .next_nonce(&member.public_key().to_bytes());
        let request = CertificateRequest::new(addr(member), 500, nonce, T);
        let certificate = Engine::new(&self.db, self.station.clone())
            .submit_certificate_request(SignedPayload::sign(request, member), T)
            .unwrap()
            .payload
            .cert_id;
        let evidence = [nonce + 1, nonce + 2]
            .into_iter()
            .map(|nonce| {
                let spend = TransactionProposal::new(
                    addr(member),
                    addr(&self.seller),
                    300,
                    None,
                    nonce,
                    T,
                    T + 1_000_000,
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
            T,
        );
        let id = record.equivocation_id;
        AppendLog::new(&self.db)
            .append(SignedPayload::sign(record, &self.station), T)
            .unwrap();
        id
    }

    fn case_view(&self, id: &EquivocationId, now: i64) -> dispute_view::EquivocationCaseView {
        dispute_view::equivocation_case_view_for_record(
            &self.db,
            &self.founders,
            id,
            &DisputeParams::default(),
            &[],
            now,
            &self.station.public_key(),
        )
        .unwrap()
        .unwrap()
    }
}

fn not_seated(result: rrn_dispute::Result<()>) -> bool {
    matches!(result, Err(rrn_dispute::Error::NotSeated))
}

// --- The draw -------------------------------------------------------------------

#[test]
fn an_unrelated_record_before_the_dispute_changes_who_is_called() {
    let order = |with_record: bool| {
        let c = Community::new(8);
        if with_record {
            vouch(&c.db, &key("stranger"), &addr(&key("other")), T);
        }
        let tx = c.dispute();
        c.jury(&tx, T + 13 * DAY)
    };
    assert_eq!(order(false), order(false), "one log, one calling order");
    assert_ne!(order(false), order(true));
}

#[test]
fn a_party_cannot_vouch_an_established_member_out() {
    let c = Community::new(8);
    for m in &c.members[..5] {
        vouch(&c.db, &c.buyer, &addr(m), T);
    }
    let tx = c.dispute();
    assert_eq!(c.view(&tx, T + 2 * DAY).eligible_pool_size, 8);
    // Had the vouches counted, the first three called would be the other three.
    let first = c.jury(&tx, T + 2 * DAY);
    let vouched: Vec<String> = c.members[..5].iter().map(|m| addr(m).to_string()).collect();
    assert!(first.iter().any(|juror| vouched.contains(juror)));
}

#[test]
fn a_party_cannot_vouch_a_founder_out() {
    // Fewer than three established, so the charter's founders sit.
    let mut c = Community::new(0);
    let founders: Vec<Keypair> = (0..5).map(|i| key(&format!("founder {i}"))).collect();
    c.founders = founders.iter().map(addr).collect();
    for f in &founders[..2] {
        vouch(&c.db, &c.buyer, &addr(f), T);
    }
    let tx = c.dispute();
    assert_eq!(c.view(&tx, T + 2 * DAY).eligible_pool_size, 5);
    let first = c.jury(&tx, T + 2 * DAY);
    assert!(founders[..2]
        .iter()
        .any(|f| first.contains(&addr(f).to_string())));
}

#[test]
fn a_member_who_vouched_for_a_party_is_called_last() {
    let c = Community::new(5);
    vouch(&c.db, &c.members[1], &addr(&c.buyer), T);
    let tx = c.dispute();
    let jury = c.jury(&tx, T + 13 * DAY);
    assert_eq!(jury.len(), 5);
    assert_eq!(jury[4], addr(&c.members[1]).to_string());
}

#[test]
fn a_member_a_party_brought_in_is_called_last() {
    // The buyer is an established member whose vouch makes the newcomer one.
    let mut c = Community::new(5);
    c.buyer = c.members[0].clone();
    let newcomer = key("newcomer");
    earn_standing(&c.db, &c.station, &newcomer, &key("partner"), T);
    vouch(&c.db, &c.buyer, &addr(&newcomer), T);
    let tx = c.dispute();
    let jury = c.jury(&tx, T + 13 * DAY);
    assert_eq!(jury.len(), 5);
    assert_eq!(jury[4], addr(&newcomer).to_string());
}

#[test]
fn a_member_a_retired_party_brought_in_is_still_called_last() {
    let mut c = Community::new(5);
    c.buyer = c.members[0].clone();
    let newcomer = key("newcomer");
    earn_standing(&c.db, &c.station, &newcomer, &key("partner"), T);
    vouch(&c.db, &c.buyer, &addr(&newcomer), T);
    retire(&c.db, &c.station, &addr(&c.buyer), T);
    let tx = c.dispute();
    let jury = c.jury(&tx, T + 13 * DAY);
    assert_eq!(jury.len(), 5);
    assert_eq!(jury[4], addr(&newcomer).to_string());
}

#[test]
fn a_founder_is_a_last_reserve_once_grace_is_over() {
    let mut c = Community::new(3);
    let founder = key("quiet founder");
    enroll(
        &c.db,
        &c.station,
        &addr(&founder),
        EnrollmentBasis::Founder,
        T,
    );
    c.founders = vec![addr(&founder)];
    let tx = c.dispute();
    let jury = c.jury(&tx, T + 13 * DAY);
    assert_eq!(jury.len(), 4);
    assert_eq!(jury[3], addr(&founder).to_string());
}

#[test]
fn the_station_identity_is_not_a_reserve_after_grace() {
    let mut c = Community::new(3);
    c.founders = vec![addr(&c.station)];
    let tx = c.dispute();
    assert_eq!(c.view(&tx, T + 2 * DAY).eligible_pool_size, 3);
}

#[test]
fn a_founder_who_is_revoked_or_equivocated_is_not_a_reserve() {
    let mut c = Community::new(3);
    let revoked = key("revoked founder");
    let forked = key("forked founder");
    for f in [&revoked, &forked] {
        enroll(&c.db, &c.station, &addr(f), EnrollmentBasis::Founder, T);
    }
    revoke(&c.db, &c.station, &addr(&revoked), T);
    c.founders = vec![addr(&revoked), addr(&forked)];
    c.equivocate(&forked);
    let tx = c.dispute();
    assert_eq!(c.view(&tx, T + 2 * DAY).eligible_pool_size, 3);
}

// --- When the jury starts -------------------------------------------------------

#[test]
fn nobody_is_called_until_the_other_side_answers() {
    let c = Community::new(6);
    let tx = c.dispute();
    assert!(c.jury(&tx, T + HOUR).is_empty());
    let anyone = addr(&c.members[0]).to_string();
    assert!(not_seated(c.rule(&tx, &anyone, true, T + HOUR)));

    // The raiser's own reply is not the other side's answer.
    c.respond(&tx, &c.buyer, T + HOUR);
    assert!(c.jury(&tx, T + 2 * HOUR).is_empty());

    c.respond(&tx, &c.seller, T + 2 * HOUR);
    assert_eq!(c.jury(&tx, T + 2 * HOUR).len(), 3);
}

#[test]
fn a_silent_other_side_delays_the_jury_by_two_days() {
    let c = Community::new(6);
    let tx = c.dispute();
    assert!(c.jury(&tx, T + 2 * DAY - 1).is_empty());
    assert_eq!(c.jury(&tx, T + 2 * DAY).len(), 3);
}

// --- Who is called, and whose rulings count -------------------------------------

#[test]
fn a_juror_who_is_late_can_still_rule() {
    let c = Community::new(8);
    let tx = c.dispute();
    let first = c.jury(&tx, T + 2 * DAY);
    c.rule(&tx, &first[0], true, T + 7 * DAY).unwrap();
}

#[test]
fn one_more_is_called_for_each_juror_overdue_after_three_days() {
    let c = Community::new(8);
    let tx = c.dispute();
    let first = c.jury(&tx, T + 2 * DAY);
    c.rule(&tx, &first[0], true, T + 3 * DAY).unwrap();
    // The other two are overdue once three days have passed, not before.
    assert_eq!(c.jury(&tx, T + 5 * DAY).len(), 3);
    let jury = c.jury(&tx, T + 5 * DAY + 1);
    assert_eq!(jury.len(), 5);
    assert_eq!(jury[..3], first[..]);
}

#[test]
fn the_first_three_rulings_from_anyone_called_are_the_jury() {
    let c = Community::new(8);
    let tx = c.dispute();
    let first = c.jury(&tx, T + 2 * DAY);
    let all = c.jury(&tx, T + 5 * DAY + 1);
    let now = T + 6 * DAY;
    c.rule(&tx, &all[3], true, now).unwrap();
    c.rule(&tx, &first[0], false, now).unwrap();
    assert_eq!(c.view(&tx, now).summary.resolution, "pending");
    c.rule(&tx, &all[4], true, now).unwrap();

    let view = c.view(&tx, now);
    assert_eq!(view.summary.resolution, "awaiting_appeal");
    assert_eq!(view.panel.len(), 3, "the jury is the three who ruled");
    assert_eq!(view.summary.tally.uphold, 2);
    assert_eq!(view.summary.tally.reject, 1);
    assert_eq!(view.summary.tally.awaiting, 0);
    assert!(not_seated(c.rule(&tx, &first[1], false, now)));
}

#[test]
fn rulings_in_one_second_are_taken_in_log_order() {
    let c = Community::new(8);
    let tx = c.dispute();
    let all = c.jury(&tx, T + 5 * DAY + 1);
    let now = T + 6 * DAY;
    for (juror, uphold) in [(3, false), (1, true), (5, true), (0, false)] {
        c.append_ruling(&tx, &all[juror], uphold, now);
    }
    let tally = c.view(&tx, now).summary.tally;
    assert_eq!((tally.uphold, tally.reject), (2, 1));
    assert_eq!(c.resolve(&tx, now + 3 * DAY), Resolution::Upheld);
}

#[test]
fn a_reserve_cannot_rule_before_they_are_called() {
    let c = Community::new(8);
    let tx = c.dispute();
    let reserve = c.jury(&tx, T + 5 * DAY + 1)[3].clone();
    let called = T + 5 * DAY;
    assert!(not_seated(c.rule(&tx, &reserve, true, called)));
    c.rule(&tx, &reserve, true, called + 1).unwrap();
}

#[test]
fn a_reserve_called_late_can_still_decide_on_day_thirteen() {
    let c = Community::new(6);
    let tx = c.dispute();
    let all = c.jury(&tx, T + 13 * DAY);
    c.rule(&tx, &all[5], true, T + 13 * DAY).unwrap();
    c.rule(&tx, &all[0], true, T + 13 * DAY).unwrap();
    assert_eq!(
        c.view(&tx, T + 13 * DAY).summary.resolution,
        "awaiting_appeal"
    );
}

#[test]
fn a_silent_jury_lapses_on_day_fourteen_and_no_vote_can_be_called() {
    let c = Community::new(6);
    let tx = c.dispute();
    let late = T + 13 * DAY;
    for reason in [EscalationReason::CannotSeat, EscalationReason::Appeal] {
        assert!(matches!(
            c.escalate(&tx, reason, late),
            Err(rrn_dispute::Error::NotEscalatable)
        ));
    }
    assert_eq!(c.resolve(&tx, T + 14 * DAY), Resolution::Pending);
    assert_eq!(c.resolve(&tx, T + 14 * DAY + 1), Resolution::Lapsed);
    assert!(matches!(c.state(&tx), TransactionState::Settled { .. }));
}

// --- Appeals (ADR-0045) ---------------------------------------------------------

/// A community of `voters` whose jury has ruled on the buyer's dispute on day 2,
/// `uphold` cancelling the payment, and the losing side's appeal of the ruling.
fn appealed(voters: usize, uphold: bool) -> (Community, TransactionId) {
    let c = Community::new(voters);
    let tx = c.dispute();
    let now = T + 2 * DAY;
    let jury = c.jury(&tx, now);
    c.rule(&tx, &jury[0], uphold, now).unwrap();
    c.rule(&tx, &jury[1], uphold, now).unwrap();
    let loser = if uphold { &c.seller } else { &c.buyer };
    c.escalate_by(loser, &tx, EscalationReason::Appeal, now)
        .unwrap();
    (c, tx)
}

/// Whether the payment ends up cancelled when `agree` members vote for a ruling
/// of `uphold` and `against` others vote against it.
fn appeal_cancels(voters: usize, uphold: bool, agree: usize, against: usize) -> bool {
    let (c, tx) = appealed(voters, uphold);
    let ballots = std::iter::repeat_n(uphold, agree).chain(std::iter::repeat_n(!uphold, against));
    for (member, ballot) in c.members.iter().zip(ballots) {
        c.vote(&tx, member, ballot, T + 3 * DAY);
    }
    c.cancelled_after_resolving(&tx, T + 8 * DAY)
}

/// Checks `(agree, against, overturned)` rows for a ruling either way.
fn check_appeals(voters: usize, rows: &[(usize, usize, bool)]) {
    for uphold in [true, false] {
        for &(agree, against, overturned) in rows {
            assert_eq!(
                appeal_cancels(voters, uphold, agree, against),
                uphold != overturned,
                "{voters} voters, ruling uphold={uphold}, {agree} for and {against} against"
            );
        }
    }
}

#[test]
fn an_appeal_nobody_votes_in_leaves_the_ruling() {
    // The cheated buyer wins 3-0, the seller appeals, and nobody votes.
    let c = Community::new(8);
    let tx = c.dispute();
    let now = T + 2 * DAY;
    for juror in &c.jury(&tx, now) {
        c.rule(&tx, juror, true, now).unwrap();
    }
    c.escalate_by(&c.seller, &tx, EscalationReason::Appeal, now)
        .unwrap();

    assert!(
        c.cancelled_after_resolving(&tx, T + 8 * DAY),
        "the seller is not paid"
    );
}

#[test]
fn two_voters_must_both_vote_against_a_ruling() {
    check_appeals(2, &[(0, 1, false), (1, 1, false), (0, 2, true)]);
}

#[test]
fn three_voters_need_two_against() {
    check_appeals(
        3,
        &[(0, 1, false), (0, 2, true), (1, 2, true), (2, 1, false)],
    );
}

#[test]
fn four_voters_need_two_against_and_more_than_for() {
    check_appeals(4, &[(0, 1, false), (1, 2, true), (2, 2, false)]);
}

#[test]
fn five_voters_need_three_against() {
    check_appeals(
        5,
        &[(0, 2, false), (0, 3, true), (2, 3, true), (1, 2, false)],
    );
}

#[test]
fn ten_voters_need_three_against_and_more_than_for() {
    check_appeals(
        10,
        &[(0, 2, false), (0, 3, true), (3, 3, false), (3, 4, true)],
    );
}

#[test]
fn a_ruling_waits_two_days_when_nobody_appeals() {
    let c = Community::new(6);
    let tx = c.dispute();
    let ruled = T + 3 * DAY;
    let jury = c.jury(&tx, ruled);
    c.rule(&tx, &jury[0], true, ruled).unwrap();
    c.rule(&tx, &jury[1], true, ruled).unwrap();

    assert_eq!(c.resolve(&tx, ruled + 2 * DAY), Resolution::AwaitingAppeal);
    assert!(c.frozen(&tx));
    assert_eq!(c.resolve(&tx, ruled + 2 * DAY + 1), Resolution::Upheld);
}

#[test]
fn nothing_settles_while_an_appeal_can_be_opened_or_a_vote_is_open() {
    for ruled in [T + 2 * DAY, T + 13 * DAY, T + 14 * DAY] {
        let c = Community::new(7);
        let tx = c.dispute();
        let jury = c.jury(&tx, ruled);
        c.rule(&tx, &jury[0], false, ruled).unwrap();
        c.rule(&tx, &jury[1], false, ruled).unwrap();

        let appealed = ruled + 2 * DAY;
        assert_eq!(c.resolve(&tx, appealed), Resolution::AwaitingAppeal);
        assert!(c.frozen(&tx), "ruled on day {}", (ruled - T) / DAY);
        c.escalate(&tx, EscalationReason::Appeal, appealed).unwrap();

        let closes = appealed + 5 * DAY;
        assert_eq!(c.resolve(&tx, closes), Resolution::EscalationPending);
        assert!(c.frozen(&tx));
        for member in &c.members[..3] {
            c.vote(&tx, member, true, closes);
        }
        assert!(matches!(
            c.try_vote(&tx, &c.members[3], true, closes + 1),
            Err(rrn_dispute::Error::WindowClosed)
        ));
        assert!(
            c.cancelled_after_resolving(&tx, closes + 1),
            "three votes overturned it"
        );
        // A ruling on day 14 holds the payment until day 21, no longer.
        assert!(closes <= T + 21 * DAY);
    }
}

#[test]
fn a_voter_reads_the_dispute_until_a_late_vote_closes() {
    let c = Community::new(6);
    let tx = c.dispute();
    // Established after the dispute, so a voter who was never in the jury pool.
    let voters = [key("late 0"), key("late 1")];
    establish(&c.db, &c.station, &voters, T);
    let ruled = T + 14 * DAY;
    let jury = c.jury(&tx, ruled);
    c.rule(&tx, &jury[0], true, ruled).unwrap();
    c.rule(&tx, &jury[1], true, ruled).unwrap();
    let appealed = ruled + 2 * DAY;
    c.escalate_by(&c.seller, &tx, EscalationReason::Appeal, appealed)
        .unwrap();

    let closes = appealed + 5 * DAY;
    let read = |now| c.member_view(&tx, &voters[0], now);
    assert!(read(closes).is_some());
    c.vote(&tx, &voters[0], false, closes);
    assert!(read(closes + 1).is_none());
}

/// A dispute escalates once, so the winner must not use up the loser's appeal.
#[test]
fn only_the_side_the_ruling_went_against_may_appeal() {
    for uphold in [true, false] {
        let c = Community::new(6);
        let tx = c.dispute();
        let now = T + 2 * DAY;
        let jury = c.jury(&tx, now);
        c.rule(&tx, &jury[0], uphold, now).unwrap();
        c.rule(&tx, &jury[1], uphold, now).unwrap();
        let (winner, loser) = if uphold {
            (&c.buyer, &c.seller)
        } else {
            (&c.seller, &c.buyer)
        };

        assert!(matches!(
            c.escalate_by(winner, &tx, EscalationReason::Appeal, now),
            Err(rrn_dispute::Error::RuledForYou)
        ));
        c.escalate_by(loser, &tx, EscalationReason::Appeal, now)
            .unwrap();
    }
}

/// Two members are parties and one is left to vote, while two founders called
/// as reserves can still give a ruling.
#[test]
fn no_appeal_is_opened_while_fewer_than_two_can_vote_on_it() {
    let mut c = Community::new(0);
    let other = key("other");
    let founders = [key("founder 0"), key("founder 1")];
    for founder in &founders {
        enroll(
            &c.db,
            &c.station,
            &addr(founder),
            EnrollmentBasis::Founder,
            T,
        );
    }
    c.founders = founders.iter().map(addr).collect();
    establish(
        &c.db,
        &c.station,
        &[other.clone(), c.buyer.clone(), c.seller.clone()],
        T,
    );
    c.members = [other, founders[0].clone(), founders[1].clone()].into();
    let tx = c.dispute();
    let now = T + 2 * DAY;
    for founder in &founders {
        c.rule(&tx, &addr(founder).to_string(), true, now).unwrap();
    }

    assert!(matches!(
        c.escalate_by(&c.seller, &tx, EscalationReason::Appeal, now),
        Err(rrn_dispute::Error::TooFewVoters { .. })
    ));
    assert_eq!(c.resolve(&tx, now + 2 * DAY + 1), Resolution::Upheld);
}

#[test]
fn a_winners_appeal_already_on_the_log_is_judged_as_before() {
    let c = Community::new(6);
    let tx = c.dispute();
    let now = T + 2 * DAY;
    let jury = c.jury(&tx, now);
    c.rule(&tx, &jury[0], true, now).unwrap();
    c.rule(&tx, &jury[1], true, now).unwrap();
    c.append_appeal(&c.buyer, &tx, now);
    for member in &c.members[..3] {
        c.vote(&tx, member, false, now);
    }

    assert_eq!(
        c.resolve(&tx, now + 5 * DAY + 1),
        Resolution::EscalationRejected
    );
}

#[test]
fn an_appeal_after_two_days_is_too_late() {
    let c = Community::new(6);
    let tx = c.dispute();
    let ruled = T + 13 * DAY;
    let jury = c.jury(&tx, ruled);
    c.rule(&tx, &jury[0], true, ruled).unwrap();
    c.rule(&tx, &jury[1], true, ruled).unwrap();
    assert!(matches!(
        c.escalate(&tx, EscalationReason::Appeal, ruled + 2 * DAY + 1),
        Err(rrn_dispute::Error::WindowClosed)
    ));
}

#[test]
fn a_vote_no_one_could_win_is_not_opened_and_can_be_asked_for_later() {
    let c = Community::new(0);
    let early = key("early");
    let late = key("late");
    establish(&c.db, &c.station, &[early.clone(), c.buyer.clone()], T);
    let tx = c.dispute();

    // One member can vote, and two must vote against the payment.
    assert!(matches!(
        c.escalate(&tx, EscalationReason::CannotSeat, T + DAY),
        Err(rrn_dispute::Error::TooFewVoters { .. })
    ));
    // Nor can it be asked after the jury's limit.
    assert!(matches!(
        c.escalate(&tx, EscalationReason::CannotSeat, T + 14 * DAY + 1),
        Err(rrn_dispute::Error::WindowClosed)
    ));

    // The refusal used nothing up.
    establish(&c.db, &c.station, &[late.clone(), key("other")], T);
    c.escalate(&tx, EscalationReason::CannotSeat, T + 2 * DAY)
        .unwrap();
    c.vote(&tx, &early, true, T + 2 * DAY);
    c.vote(&tx, &late, true, T + 2 * DAY);
    assert!(c.cancelled_after_resolving(&tx, T + 8 * DAY));
}

#[test]
fn a_founder_counts_as_a_voter_while_the_community_is_bootstrapping() {
    let mut c = Community::new(0);
    let founder = key("founder");
    let other = key("other");
    c.founders = vec![addr(&founder)];
    let tx = c.dispute();
    assert!(matches!(
        c.escalate(&tx, EscalationReason::CannotSeat, T + DAY),
        Err(rrn_dispute::Error::TooFewVoters { .. })
    ));

    establish(&c.db, &c.station, &[other.clone(), c.buyer.clone()], T);
    c.escalate(&tx, EscalationReason::CannotSeat, T + DAY)
        .unwrap();
    c.vote(&tx, &founder, true, T + DAY);
    c.vote(&tx, &other, true, T + DAY);
    assert!(c.cancelled_after_resolving(&tx, T + 7 * DAY));
}

#[test]
fn a_tied_vote_no_jury_could_hear_leaves_the_payment() {
    // Only one member could be called when the dispute was raised, and two more
    // are established by the time the buyer asks the community.
    let c = Community::new(0);
    let early = key("early");
    let late = [key("late 0"), key("late 1")];
    establish(&c.db, &c.station, &[early.clone(), c.buyer.clone()], T);
    let tx = c.dispute();
    establish(&c.db, &c.station, &late, T);

    c.escalate(&tx, EscalationReason::CannotSeat, T + DAY)
        .unwrap();
    c.vote(&tx, &early, true, T + DAY);
    c.vote(&tx, &late[0], false, T + DAY);

    assert!(!c.cancelled_after_resolving(&tx, T + 7 * DAY));
}

// --- The penalty ----------------------------------------------------------------

fn parties_with_standing() -> Community {
    let mut c = Community::new(7);
    c.buyer = c.members[5].clone();
    c.seller = c.members[6].clone();
    c
}

fn accuracy(c: &Community, of: &Keypair) -> f32 {
    ScoringContext::unbounded(&c.db, &c.station.public_key())
        .unwrap()
        .score_raw(&addr(of), T + 10 * DAY)
        .attestation_accuracy
}

fn uphold(c: &Community, tx: &TransactionId) {
    let now = T + 2 * DAY;
    let jury = c.jury(tx, now);
    c.rule(tx, &jury[0], true, now).unwrap();
    c.rule(tx, &jury[1], true, now).unwrap();
    assert_eq!(c.resolve(tx, T + 5 * DAY), Resolution::Upheld);
}

#[test]
fn a_cheated_payment_request_buyer_who_wins_keeps_their_standing() {
    let c = parties_with_standing();
    let before = (accuracy(&c, &c.buyer), accuracy(&c, &c.seller));

    // The seller asks for the money and the buyer, confirming, pays.
    let tx = c.disputed(&c.seller, &c.buyer, -300, &c.buyer);
    uphold(&c, &tx);

    assert_eq!((accuracy(&c, &c.buyer), accuracy(&c, &c.seller)), before);
}

#[test]
fn a_false_confirmation_still_costs_the_confirmer() {
    let c = parties_with_standing();
    let (buyer, seller) = (accuracy(&c, &c.buyer), accuracy(&c, &c.seller));

    let tx = c.dispute_by(&c.buyer);
    uphold(&c, &tx);

    assert!(accuracy(&c, &c.seller) < seller);
    assert_eq!(accuracy(&c, &c.buyer), buyer);
}

// --- Equivocation cases ---------------------------------------------------------

#[test]
fn the_accused_cannot_vouch_an_established_member_off_their_jury() {
    let mut c = Community::new(9);
    let accused = c.members.pop().unwrap();
    for m in &c.members[..5] {
        vouch(&c.db, &accused, &addr(m), T);
    }
    let case = c.equivocate(&accused);
    assert_eq!(c.case_view(&case, T).eligible_pool_size, 8);
}

#[test]
fn a_later_proof_that_pays_a_juror_takes_them_off_the_jury() {
    let mut c = Community::new(9);
    c.db.keep_caches();
    let accused = c.members.pop().unwrap();
    let case = c.equivocate(&accused);
    let juror = c.member(&c.case_view(&case, T).panel[0].juror);
    let listed = |c: &Community| {
        let pk = c.station.public_key();
        let docket = Docket::fold(&c.db, &c.founders, &DisputeParams::default(), &[], &pk).unwrap();
        docket
            .cases_for(&c.db, &pk, &addr(juror), T, 0)
            .unwrap()
            .cards
            .len()
    };
    assert_eq!(listed(&c), 1);

    let certificate = ledger(&c.db, &c.station.public_key())
        .unwrap()
        .equivocations()
        .next()
        .and_then(|r| r.payload.cert_id)
        .expect("a certificate case");
    let evidence = [11, 12]
        .into_iter()
        .map(|nonce| {
            let spend = TransactionProposal::new(
                addr(&accused),
                addr(juror),
                300,
                None,
                nonce,
                T,
                T + 1_000_000,
            )
            .with_certificate(certificate);
            EvidenceItem::from_signed(&SignedPayload::sign(spend, &accused))
        })
        .collect();
    let record = EquivocationRecord::new(
        addr(&accused),
        EquivocationBasis::CertOverspend,
        Some(certificate),
        evidence,
        T,
    );
    AppendLog::new(&c.db)
        .append(SignedPayload::sign(record, &c.station), T)
        .unwrap();

    assert_eq!(listed(&c), 0, "a payee does not judge the case");
    let jurors = c.case_view(&case, T).panel;
    assert!(jurors
        .iter()
        .all(|seat| seat.juror != addr(juror).to_string()));
}

#[test]
fn a_late_juror_can_still_rule_an_equivocation_case() {
    let mut c = Community::new(9);
    let accused = c.members.pop().unwrap();
    let case = c.equivocate(&accused);
    let first = c.case_view(&case, T).panel;
    assert_eq!(first.len(), 3, "a case has no answer to wait for");

    let late = T + 4 * DAY;
    assert_eq!(c.case_view(&case, late).panel.len(), 6);
    let juror = c.member(&first[0].juror);
    let ballot = EquivocationBallot {
        equivocation_id: case,
        juror: addr(juror),
        round: 0,
        decision: VerdictDecision::Confirm,
        cast_at: late,
    };
    append_equivocation_ballot(
        &c.db,
        &c.founders,
        &DisputeParams::default(),
        &[],
        SignedPayload::sign(ballot, juror),
        late,
        &c.station.public_key(),
    )
    .unwrap();
}
