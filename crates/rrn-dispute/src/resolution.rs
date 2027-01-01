//! Appending a juror's verdict, opening an escalation, casting an escalation
//! ballot, and enacting (or lapsing) a dispute.
//!
//! [`append_verdict`] is the jury write gate: it accepts a signed verdict only from
//! a juror who has been called as of the verdict's admission, while the jury has
//! room (ADR-0043 §4). [`open_escalation`]
//! and [`append_escalation_ballot`] are the escalation write gates (ADR-0014 §5): a
//! party opens an escalation when the jury cannot seat a panel or to appeal its
//! ruling, and established members vote on it. [`resolve`] is the read-then-enact
//! sweep: it recomputes the [`jury`] and, layered on top, any escalation, and on
//! a terminal outcome calls the ledger primitive that closes the freeze —
//! [`Engine::uphold_dispute`](rrn_ledger::engine::Engine::uphold_dispute) to void the
//! transfer, or [`Settler::settle`](rrn_ledger::settlement::Settler::settle) to let
//! it settle. Every path is bounded: a jury with no ruling by its last instant
//! **lapses** and the transaction settles as confirmed (ADR-0014 §5), and the
//! appeal and vote windows each have a fixed length (ADR-0045).

use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::dispute::responses_admitted;
use rrn_ledger::engine::{Engine, CLOCK_SKEW_TOLERANCE_SECS};
use rrn_ledger::settlement::{SettlementConfig, Settler};
use rrn_ledger::state::TransactionState;
use rrn_ledger::transaction::TransactionId;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::escalation::{
    count_escalation, enough_voters, escalation_ballots, escalation_close, escalation_electorate,
    escalation_of, standing, EscalationReason, EscalationRecord, SignedEscalation,
    SignedEscalationBallot,
};
use crate::panel::{can_decide, resolve_panel, Decision, DisputeOutcome, Panel, Ruling, Start};
use crate::sortition::{calling_order, disputed_info, DisputedInfo};
use crate::verdict::{verdicts, verdicts_by_dispute, SignedVerdict};
use crate::{admission_instant, DisputeParams, Error, Result};

/// The state of a dispute after a [`resolve`] pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// No majority yet and the window is still open — the jury is still sitting.
    Pending,
    /// A majority upheld the dispute; the transfer was voided this pass.
    Upheld,
    /// A majority rejected the dispute; the transaction was settled this pass.
    Rejected,
    /// The jury's window closed with no majority; the dispute lapsed and the
    /// transaction was settled as confirmed (fail open).
    Lapsed,
    /// The jury reached a ruling, but its appeal window is still open — enactment is
    /// suspended in case a party escalates it to the electorate.
    AwaitingAppeal,
    /// An escalation vote is open; the electorate has not yet been tallied.
    EscalationPending,
    /// A vote ended with the dispute upheld; the transfer was voided this pass.
    EscalationUpheld,
    /// An appeal vote ended with the dispute rejected; the transaction was
    /// settled this pass.
    EscalationRejected,
    /// A vote with no jury ruling behind it did not cancel the payment; the
    /// transaction was settled as confirmed (fail open).
    EscalationLapsed,
}

/// Every transaction currently in the `Disputed` state — the set a resolution
/// sweep iterates.
///
/// Listed in the order the disputes were raised, so that a caller drawing their
/// juries in turn only reads the log forward.
pub fn find_disputed(db: &Database, station: &PublicKey) -> Result<Vec<TransactionId>> {
    let snapshot = ledger(db, station)?;
    let mut disputed: Vec<(Option<u64>, TransactionId)> = snapshot
        .iter()
        .filter(|(_, state)| matches!(state, TransactionState::Disputed { .. }))
        .map(|(id, _)| (snapshot.admission(id).and_then(|a| a.dispute_seq), *id))
        .collect();
    disputed.sort();
    Ok(disputed.into_iter().map(|(_, id)| id).collect())
}

/// A dispute's jury as of an instant.
#[derive(Clone, Debug)]
pub struct Jury {
    /// The members called so far and the ruling, if one has formed.
    pub panel: Panel,
    /// How many members can be called.
    pub pool_size: usize,
}

#[derive(Clone, Debug)]
pub(crate) struct JuryRecord {
    order: Vec<Address>,
    answer: Option<(u64, i64)>,
    rulings: Vec<Ruling>,
}

impl JuryRecord {
    pub(crate) fn read_all(
        db: &Database,
        disputes: Vec<(TransactionId, DisputedInfo, Vec<Address>)>,
    ) -> Result<Vec<Self>> {
        let positions = disputes
            .iter()
            .map(|(tx_id, info, _)| (*tx_id, info.opened_seq))
            .collect();
        let others = disputes
            .iter()
            .map(|(tx_id, info, _)| (*tx_id, (info.other_side(), info.opened_seq)))
            .collect();
        let mut rulings = verdicts_by_dispute(db, &positions)?;
        let mut answers = responses_admitted(db, &others)?;
        Ok(disputes
            .into_iter()
            .map(|(tx_id, _, order)| Self {
                order,
                answer: answers.remove(&tx_id),
                rulings: rulings.remove(&tx_id).unwrap_or_default(),
            })
            .collect())
    }

    pub(crate) fn answered(&self) -> bool {
        self.answer.is_some()
    }

    pub(crate) fn start(&self, info: &DisputedInfo, params: &DisputeParams) -> Start {
        let unanswered = info.opened_at.saturating_add(params.answer_seconds);
        match self.answer {
            Some((seq, at)) if at < unanswered => Start { at, after_seq: seq },
            _ => Start {
                at: unanswered,
                after_seq: info.opened_seq,
            },
        }
    }

    pub(crate) fn at(&self, info: &DisputedInfo, params: &DisputeParams, now: i64) -> Jury {
        let panel = resolve_panel(
            &self.order,
            &self.rulings,
            self.start(info, params),
            info.closes_at(params),
            params,
            now,
        );
        Jury {
            panel,
            pool_size: self.order.len(),
        }
    }
}

/// The [`Jury`] of a dispute as of `now`.
///
/// The jury is first called when the other party's answer is admitted, or
/// [`answer_seconds`](DisputeParams::answer_seconds) after the dispute, whichever
/// is first (ADR-0043 §3).
#[allow(clippy::too_many_arguments)]
pub fn jury(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    info: &DisputedInfo,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<Jury> {
    let order = calling_order(db, founders, tx_id, info, anchor, station)?;
    let record = JuryRecord::read_all(db, vec![(*tx_id, *info, order)])?
        .pop()
        .expect("one record for one dispute");
    Ok(record.at(info, params, now))
}

/// Records a juror's signed verdict, after checking they have been called.
///
/// Calls and windows are judged at the verdict's **admission** instant — the time
/// the log will stamp it with — never the juror-signed `cast_at`, which is
/// testimony (ADR-0022 §1, §3, §5). An old `cast_at` is legal (a verdict may be
/// carried late); a late *admission* is not.
///
/// Errors — without writing — on a bad signature or signer/juror mismatch, a
/// transaction that is not disputed, a second verdict from the same juror, a
/// verdict admitted after the resolution window closed, a `cast_at` dated into the
/// future beyond the clock-skew tolerance, or a juror who cannot rule as of the
/// admission (not called yet, or the jury already has its rulings).
pub fn append_verdict(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    verdict: SignedVerdict,
    now: i64,
    station: &PublicKey,
) -> Result<()> {
    verdict.verify().map_err(|_| Error::BadVerdict)?;
    // These are all `Copy`; take them out so the verdict can be moved into the log
    // at the end without holding a borrow.
    let (proposal_id, juror, uphold, cast_at) = (
        verdict.payload.proposal_id,
        verdict.payload.juror,
        verdict.payload.uphold,
        verdict.payload.cast_at,
    );
    if &verdict.signer != juror.public_key() {
        return Err(Error::BadVerdict);
    }

    let info = disputed_info(db, &proposal_id, station)?;
    let admitted_at = admission_instant(db, now)?;
    if admitted_at > info.opened_at.saturating_add(params.window_seconds) {
        return Err(Error::WindowClosed);
    }
    if cast_at > admitted_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
        return Err(Error::FutureDated);
    }

    if verdicts(db, &proposal_id, info.opened_seq)?
        .iter()
        .any(|ruling| ruling.juror == juror)
    {
        return Err(Error::AlreadyVoted);
    }

    // Re-derive the jury as of the verdict's admission. Replay reads the same
    // admission time from the log entry, so a verdict this gate admits counts
    // identically on replay.
    let jury = jury(
        db,
        founders,
        &proposal_id,
        &info,
        params,
        anchor,
        admitted_at,
        station,
    )?;
    if !jury.panel.may_rule(&juror) {
        return Err(Error::NotSeated);
    }

    AppendLog::new(db).append(verdict, now)?;
    tracing::info!(tx = ?proposal_id, ?juror, uphold, "verdict recorded");
    Ok(())
}

/// Opens an escalation: a party puts the dispute to the established-member
/// electorate because the jury cannot seat a panel, or to appeal its ruling
/// (ADR-0014 §5).
///
/// Errors — without writing — on a bad signature or a signer who is not the named
/// initiator ([`Error::BadEscalation`]); an initiator who is not a party
/// ([`Error::NotAParty`]); a transaction that is not disputed
/// ([`Error::NotDisputed`]); a dispute already escalated
/// ([`Error::AlreadyEscalated`]); an `opened_at` dated into the future beyond the
/// clock-skew tolerance ([`Error::FutureDated`]); an appeal past its appeal
/// window, or a cannot-seat escalation past the dispute's window
/// ([`Error::WindowClosed`]); a reason that does not
/// match the dispute's state — an appeal without a jury ruling, or a cannot-seat
/// escalation when the pool can in fact seat a panel ([`Error::NotEscalatable`]);
/// a cannot-seat escalation while too few can vote for it to change anything
/// ([`Error::TooFewVoters`]), which may be asked again; an appeal by the side the
/// ruling went for ([`Error::RuledForYou`]); or an appeal too few can vote on
/// ([`Error::TooFewVoters`]) (ADR-0045).
pub fn open_escalation(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    escalation: SignedEscalation,
    now: i64,
    station: &PublicKey,
) -> Result<()> {
    escalation.verify().map_err(|_| Error::BadEscalation)?;
    let record = escalation.payload.clone();
    if &escalation.signer != record.initiator.public_key() {
        return Err(Error::BadEscalation);
    }

    let info = disputed_info(db, &record.proposal_id, station)?;
    if record.initiator != info.sender && record.initiator != info.receiver {
        return Err(Error::NotAParty);
    }
    if escalation_of(db, &record.proposal_id, info.opened_seq)?.is_some() {
        return Err(Error::AlreadyEscalated);
    }
    let admitted_at = admission_instant(db, now)?;
    if record.opened_at > admitted_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
        return Err(Error::FutureDated);
    }

    let jury = jury(
        db,
        founders,
        &record.proposal_id,
        &info,
        params,
        anchor,
        admitted_at,
        station,
    )?;
    if !escalation_applies(&record, admitted_at, &info, &jury, params) {
        let deadline = match (record.reason, jury.panel.decision) {
            (EscalationReason::Appeal, Some(ruling)) => appeal_deadline(ruling.at, params),
            _ => info.closes_at(params),
        };
        return Err(if admitted_at > deadline {
            Error::WindowClosed
        } else {
            Error::NotEscalatable
        });
    }

    // A dispute escalates once, so a vote nobody could win is not opened. The
    // voters are fixed at the log position the record would take.
    let voters = || -> Result<usize> {
        let position = AppendLog::new(db).tail()?.map_or(0, |tail| tail.seq);
        let voters = escalation_electorate(db, founders, &info, admitted_at, position, station)?;
        Ok(voters.len())
    };
    let refusal = match (record.reason, jury.panel.decision) {
        (EscalationReason::Appeal, Some(ruling)) => {
            appeal_refusal(&info, ruling.outcome, &record.initiator, voters)?
        }
        _ => (!enough_voters(voters()?)).then_some(Error::TooFewVoters {
            asked: record.reason,
        }),
    };
    if let Some(refusal) = refusal {
        return Err(refusal);
    }

    AppendLog::new(db).append(escalation, now)?;
    tracing::info!(tx = ?record.proposal_id, reason = ?record.reason, "escalation opened");
    Ok(())
}

pub(crate) fn appeal_refusal(
    info: &DisputedInfo,
    ruling: DisputeOutcome,
    who: &Address,
    voters: impl FnOnce() -> Result<usize>,
) -> Result<Option<Error>> {
    if *who != info.losing_side(ruling) {
        return Ok(Some(Error::RuledForYou));
    }
    Ok((!enough_voters(voters()?)).then_some(Error::TooFewVoters {
        asked: EscalationReason::Appeal,
    }))
}

/// Records an established member's signed ballot in an open escalation.
///
/// Errors — without writing — on a bad signature or signer/voter mismatch
/// ([`Error::BadBallot`]); a transaction that is not disputed
/// ([`Error::NotDisputed`]); no open escalation ([`Error::NotEscalated`]); a ballot
/// admitted outside the escalation window ([`Error::WindowClosed`]); a `cast_at`
/// dated into the future beyond the clock-skew tolerance ([`Error::FutureDated`]);
/// a voter who is a party ([`Error::PartyCannotVote`]) or otherwise not in the
/// escalation electorate ([`Error::VoterNotEstablished`]); or a second ballot from
/// the same voter ([`Error::AlreadyVoted`]).
///
/// The window is judged at the ballot's **admission** instant, never the
/// voter-signed `cast_at`, which is testimony (ADR-0022 §1, §3, §5).
pub fn append_escalation_ballot(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    ballot: SignedEscalationBallot,
    now: i64,
    station: &PublicKey,
) -> Result<()> {
    ballot.verify().map_err(|_| Error::BadBallot)?;
    let (proposal_id, voter, cast_at) = (
        ballot.payload.proposal_id,
        ballot.payload.voter,
        ballot.payload.cast_at,
    );
    if &ballot.signer != voter.public_key() {
        return Err(Error::BadBallot);
    }

    let info = disputed_info(db, &proposal_id, station)?;
    let (_escalation, esc_admitted_at, esc_seq) =
        escalation_of(db, &proposal_id, info.opened_seq)?.ok_or(Error::NotEscalated)?;
    let close = escalation_close(esc_admitted_at, params);

    let electorate = escalation_electorate(db, founders, &info, esc_admitted_at, esc_seq, station)?;
    let admitted_at = admission_instant(db, now)?;
    if admitted_at < esc_admitted_at || admitted_at > close {
        return Err(Error::WindowClosed);
    }
    if cast_at > admitted_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
        return Err(Error::FutureDated);
    }
    if voter == info.sender || voter == info.receiver {
        return Err(Error::PartyCannotVote);
    }
    if !electorate.contains(&voter) {
        return Err(Error::VoterNotEstablished);
    }

    if escalation_ballots(db, &proposal_id, esc_seq)?.contains_key(&voter) {
        return Err(Error::AlreadyVoted);
    }

    AppendLog::new(db).append(ballot, now)?;
    tracing::info!(tx = ?proposal_id, ?voter, "escalation ballot recorded");
    Ok(())
}

/// Recomputes a dispute's jury panel and any escalation, and enacts a terminal
/// outcome, holds a ruling in its appeal window, or lets a dispute with no ruling
/// lapse once its window has closed. Idempotent in effect: enacting an outcome moves the
/// transaction out of `Disputed`, so a later call finds it no longer disputed.
///
/// `station` signs the settlement or void record; `anchor` is the community value
/// mixed into the sortition seed (see [`sortition_seed`](crate::sortition::sortition_seed)).
pub fn resolve(
    db: &Database,
    founders: &[Address],
    station: &Keypair,
    tx_id: &TransactionId,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
) -> Result<Resolution> {
    let outcome = decide(
        db,
        founders,
        tx_id,
        params,
        anchor,
        now,
        &station.public_key(),
    )?;
    enact_resolution(db, station, tx_id, outcome, now)?;
    Ok(outcome)
}

/// What a [`resolve`] pass *would* return right now, without touching the ledger —
/// the read-only twin the dispute views render. Same derivation, no enactment.
pub fn preview(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<Resolution> {
    decide(db, founders, tx_id, params, anchor, now, station)
}

/// The pure decision: derives the jury and any escalation and reduces them to the
/// [`Resolution`] a pass would produce. Writes nothing — [`resolve`] enacts the
/// terminal ones, [`preview`] just reports them.
fn decide(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<Resolution> {
    let info = disputed_info(db, tx_id, station)?;
    let jury = jury(db, founders, tx_id, &info, params, anchor, now, station)?;

    // A validly-opened escalation governs the outcome; a bogus or inapplicable one
    // is ignored, and the jury path resumes.
    if let Some((escalation, esc_admitted_at, esc_seq)) = escalation_of(db, tx_id, info.opened_seq)?
    {
        let by_party = escalation.initiator == info.sender || escalation.initiator == info.receiver;
        if by_party && escalation_applies(&escalation, esc_admitted_at, &info, &jury, params) {
            return decide_escalation(
                db,
                founders,
                tx_id,
                &info,
                jury.panel.decision.map(|ruling| ruling.outcome),
                esc_admitted_at,
                esc_seq,
                params,
                now,
                station,
            );
        }
    }

    match jury.panel.decision {
        Some(Decision { outcome, at }) => {
            // A ruling is not enacted until its appeal window closes, giving a party
            // the chance to escalate it.
            if now <= appeal_deadline(at, params) {
                Ok(Resolution::AwaitingAppeal)
            } else {
                Ok(match outcome {
                    DisputeOutcome::Upheld => Resolution::Upheld,
                    DisputeOutcome::Rejected => Resolution::Rejected,
                })
            }
        }
        None if now > info.closes_at(params) => Ok(Resolution::Lapsed),
        None => Ok(Resolution::Pending),
    }
}

/// Whether an escalation record is applicable given the dispute's state, judged at
/// the escalation's **admission time** (`admitted_at`), never the initiator's signed
/// `opened_at` (ADR-0022 §5). On the sole-writer station (ADR-0020) the admission
/// time is fixed in the log entry, so this stays deterministic on local replay.
fn escalation_applies(
    escalation: &EscalationRecord,
    admitted_at: i64,
    info: &DisputedInfo,
    jury: &Jury,
    params: &DisputeParams,
) -> bool {
    match escalation.reason {
        // An appeal is valid only against a live jury ruling, and only inside that
        // ruling's appeal window.
        EscalationReason::Appeal => jury.panel.decision.is_some_and(|ruling| {
            admitted_at >= ruling.at && admitted_at <= appeal_deadline(ruling.at, params)
        }),
        // A cannot-seat escalation is valid only while the pool genuinely cannot
        // reach a majority, inside the overall window.
        EscalationReason::CannotSeat => {
            !can_decide(jury.pool_size, params)
                && admitted_at >= info.opened_at
                && admitted_at <= info.closes_at(params)
        }
    }
}

/// Tallies an open escalation's electorate into the [`Resolution`] it implies:
/// pending while its window is open, then the jury's `ruling` unless enough voted
/// against it (see [`standing`]). Writes nothing.
///
/// Takes the escalation's admission `(admitted_at, admitted_seq)` pair — the time
/// anchors the window, the seq bounds the electorate (ADR-0022 §5).
#[allow(clippy::too_many_arguments)]
fn decide_escalation(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    info: &DisputedInfo,
    ruling: Option<DisputeOutcome>,
    admitted_at: i64,
    admitted_seq: u64,
    params: &DisputeParams,
    now: i64,
    station: &PublicKey,
) -> Result<Resolution> {
    let close = escalation_close(admitted_at, params);
    if now <= close {
        return Ok(Resolution::EscalationPending);
    }
    let electorate = escalation_electorate(db, founders, info, admitted_at, admitted_seq, station)?;
    let ballots = escalation_ballots(db, tx_id, admitted_seq)?;
    let tally = count_escalation(&ballots, &electorate, admitted_at, close);
    let overturned = tally.overturns(standing(ruling));
    Ok(match (ruling, overturned) {
        (None, false) => Resolution::EscalationLapsed,
        (Some(DisputeOutcome::Upheld), false) | (None | Some(DisputeOutcome::Rejected), true) => {
            Resolution::EscalationUpheld
        }
        (Some(DisputeOutcome::Rejected), false) | (Some(DisputeOutcome::Upheld), true) => {
            Resolution::EscalationRejected
        }
    })
}

/// The last instant a party may appeal a ruling made at `ruled_at`.
pub fn appeal_deadline(ruled_at: i64, params: &DisputeParams) -> i64 {
    ruled_at.saturating_add(params.appeal_window_seconds)
}

/// Enacts a terminal [`Resolution`] through the ledger primitive that closes the
/// freeze — voiding the transfer (upheld) or settling it as confirmed
/// (rejected/lapsed). The non-terminal states (pending, awaiting appeal, escalation
/// pending) write nothing.
fn enact_resolution(
    db: &Database,
    station: &Keypair,
    tx_id: &TransactionId,
    outcome: Resolution,
    now: i64,
) -> Result<()> {
    match outcome {
        Resolution::Upheld | Resolution::EscalationUpheld => {
            Engine::new(db, station.clone()).uphold_dispute(tx_id, now)?;
            tracing::info!(tx = ?tx_id, ?outcome, "dispute upheld; transfer voided");
        }
        Resolution::Rejected
        | Resolution::Lapsed
        | Resolution::EscalationRejected
        | Resolution::EscalationLapsed => {
            settle_confirmed(db, station, tx_id, now)?;
            tracing::info!(tx = ?tx_id, ?outcome, "dispute closed; transaction settled");
        }
        Resolution::Pending | Resolution::AwaitingAppeal | Resolution::EscalationPending => {}
    }
    Ok(())
}

/// Settles a frozen (disputed) transaction as originally confirmed — the shared
/// enactment for a rejected or lapsed dispute. The settlement window config is
/// irrelevant here (the freeze already elapsed it), so a default suffices.
fn settle_confirmed(
    db: &Database,
    station: &Keypair,
    tx_id: &TransactionId,
    now: i64,
) -> Result<()> {
    Settler::new(db, station.clone(), SettlementConfig::default()).settle(tx_id, now)?;
    Ok(())
}
