//! Member- and operator-facing dispute reads.
//!
//! The dispute engine — the frozen `Disputed` state in
//! [`rrn_ledger`], and the sortition jury in [`rrn_dispute`] — was built, but
//! exposed none of it to a reader. This module is that read path: it turns the log-derived dispute
//! state into the flat, JSON-shaped views the `rrn dispute` CLI prints and the
//! mobile renders: a dispute's grievance and responses, who has been called, the
//! verdicts so far, and where the dispute stands.
//!
//! These views are whole, as the operator reads them. A member with a part in a
//! dispute reads [`member_dispute_view`], and any member reads of an
//! equivocation case what [`EquivocationCaseView::redact_for`] leaves
//! (ADR-0044). A dispute's two parties still read it once it has closed
//! (ADR-0048).
//!
//! Everything here is derived from the log on demand — the eligible pool, the
//! calling order, the called jury, and the tally are all *recomputed*, exactly
//! as [`rrn_dispute::resolution::resolve`] recomputes them before it enacts. A
//! view is therefore a read-only snapshot at the `now` it is asked for: its
//! `resolution` field says what a resolve pass *would* do at that instant
//! (`upheld`/`rejected` once a majority lands, `lapsed` once the window closes),
//! not a stored outcome. A closed dispute reports the outcome the ledger holds.

use serde::{Deserialize, Serialize};

use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_dispute::case::Case;
use rrn_dispute::equivocation::{
    case_for_record, equivocation_case_status, equivocation_case_statuses, EquivCase,
    EquivCaseStatus, EquivResolution,
};
use rrn_dispute::escalation::{count_escalation, escalation_ballots, standing, EscalationReason};
use rrn_dispute::panel::{CalledJuror, Decision};
use rrn_dispute::resolution::{appeal_deadline, preview, Resolution};
use rrn_dispute::sortition::closed_dispute;
use rrn_dispute::DisputeParams;
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::dispute::{dispute_response_entries, DisputeRecord};
use rrn_ledger::escrow::{EquivocationBasis, EquivocationId};
use rrn_ledger::state::TransactionState;
use rrn_ledger::transaction::TransactionId;
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry};

use crate::core::hex;

/// A dispute as a browse row: the contested transaction, its parties, the
/// grievance, the window it is frozen for, and where it stands.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DisputeSummary {
    /// The disputed transaction's id, hex-encoded.
    pub tx_id: String,
    /// The transaction's sender `rrn1…` address.
    pub sender: String,
    /// The transaction's receiver (also the confirmer under contest).
    pub receiver: String,
    /// The party who raised the dispute.
    pub raiser: String,
    /// The grievance, free text (bounded).
    pub reason: String,
    /// The opening evidence hash, hex — present when the raiser attached one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_hash: Option<String>,
    /// Unix seconds the dispute was opened — the start of its window.
    pub opened_at: i64,
    /// Unix seconds the jury's window closes; past it, a dispute with no ruling
    /// and no vote lapses to the confirmed status quo. An appeal and a vote can
    /// run past it.
    pub window_ends_at: i64,
    /// The jury's counts so far.
    pub tally: DisputeTallyView,
    /// The outcome a resolve pass would enact right now: `pending` (jury out, window
    /// open), `awaiting_appeal` (jury ruled, appeal window open), `upheld`,
    /// `rejected`, `lapsed` (window closed, no majority), or the `escalation_*`
    /// variants once a party has put the dispute to the electorate.
    pub resolution: String,
}

/// One dispute in full: the summary, the parties' responses, and the jury.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DisputeDetail {
    /// The browse-row fields.
    #[serde(flatten)]
    pub summary: DisputeSummary,
    /// The responses each party filed, in the order they were made.
    pub responses: Vec<ResponseView>,
    /// The jurors who have ruled and, while the jury has room, those called and
    /// still awaited, in the order they were called.
    pub panel: Vec<PanelSeatView>,
    /// How many members can be called. A pool short of the panel size is why a
    /// jury may sit unfilled.
    pub eligible_pool_size: u32,
    /// The escalation to the electorate, if a party has opened one (ADR-0014 §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation: Option<EscalationView>,
    /// Each side's signed record: the dispute, then the responses in the order
    /// they were made. A client checks them itself instead of trusting `reason`
    /// and `responses`.
    #[serde(default)]
    pub statements: Vec<SignedStatementView>,
    /// Unix seconds: the last instant a party may appeal the jury's ruling,
    /// while there is one and no vote has been opened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appeal_closes_at: Option<i64>,
    /// Unix seconds the station settled or cancelled the payment. Absent while
    /// the dispute is open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<i64>,
}

/// A dispute or dispute response as its author signed it, byte for byte.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedStatementView {
    /// The canonical body the signature covers.
    pub body_hex: String,
    /// Who signed it.
    pub signer_hex: String,
    /// The signature.
    pub signature_hex: String,
}

impl From<&LogEntry> for SignedStatementView {
    fn from(entry: &LogEntry) -> Self {
        Self {
            body_hex: hex(&entry.payload.bytes),
            signer_hex: hex(&entry.payload.signer.to_bytes()),
            signature_hex: hex(&entry.payload.signature.to_bytes()),
        }
    }
}

impl DisputeDetail {
    fn redact_for(&mut self, member: &Address, ruled: bool) {
        let member = member.to_string();
        self.panel.retain(|seat| seat.juror == member);
        if !ruled {
            let tally = &mut self.summary.tally;
            (tally.uphold, tally.reject, tally.awaiting) = (0, 0, 0);
            tally.votes_hidden = true;
        }
    }
}

/// An open escalation vote: why it was opened, its window, and the electorate's
/// ballots so far.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EscalationView {
    /// Why it was opened: `appeal` (of a jury ruling) or `cannot_seat` (the jury
    /// could not seat a panel).
    pub reason: String,
    /// The party who opened it, `rrn1…`.
    pub initiator: String,
    /// Unix seconds it was opened — the electorate is snapshotted here.
    pub opened_at: i64,
    /// Unix seconds its window closes; past it, the vote is counted.
    pub closes_at: i64,
    /// Ballots to uphold the dispute from eligible voters inside the window.
    pub uphold: u32,
    /// Ballots to reject the dispute from eligible voters inside the window.
    pub reject: u32,
    /// Established, non-party members eligible to vote.
    pub eligible: u32,
    /// Whether enough have voted against what stands (the jury's ruling, or with
    /// none the payment) to overturn it: the least number and share of voters
    /// (ADR-0045). They must also outnumber the votes for it.
    pub quorum_met: bool,
    /// Whether more have voted to uphold the dispute than to reject it.
    pub approval_met: bool,
    /// The reading member's own ballot, `uphold` or `reject`, once cast.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub your_ballot: Option<String>,
}

/// A party's filed response to the dispute.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResponseView {
    /// The responding party's `rrn1…` address.
    pub responder: String,
    /// Their statement, free text (bounded).
    pub statement: String,
    /// Their evidence hash, hex — present when they attached one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_hash: Option<String>,
    /// Unix seconds the response was made.
    pub responded_at: i64,
}

/// One juror on the jury as of the view's `now`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PanelSeatView {
    /// The juror, `rrn1…`.
    pub juror: String,
    /// Unix seconds they were called: when the jury started, or when the time of
    /// an earlier juror ran out.
    pub seated_at: i64,
    /// Their verdict: `uphold`, `reject`, or `awaiting` (no valid verdict yet).
    pub verdict: String,
}

/// The jury's verdict counts, flattened for the wire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DisputeTallyView {
    /// Jurors who have voted to uphold.
    pub uphold: u32,
    /// Jurors who have voted to reject.
    pub reject: u32,
    /// How many more rulings the jury can take from those called.
    pub awaiting: u32,
    /// The panel size a majority is measured against (3 in Phase 1).
    pub panel_size: u32,
    /// The counts are withheld, not zero: the jury has not ruled yet.
    #[serde(default)]
    pub votes_hidden: bool,
}

/// Every disputed transaction as browse rows, most-recent-first (log order,
/// reversed), each with its live jury and the outcome a resolve pass would enact.
pub fn disputes_view(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> rrn_dispute::Result<Vec<DisputeSummary>> {
    let snapshot = ledger(db, station)?;
    let mut rows = Vec::new();
    for (id, state) in snapshot.iter() {
        if let TransactionState::Disputed { .. } = state {
            if let Some(case) = Case::load(db, founders, id, params, anchor, now, station)? {
                let resolution = preview(db, founders, id, params, anchor, case.now, station)?;
                rows.push(summarize(db, id, &case, params, resolution)?);
            }
        }
    }
    // Newest first, by open time.
    rows.sort_by_key(|r| std::cmp::Reverse(r.opened_at));
    Ok(rows)
}

/// One dispute in full, or `None` if the transaction is not currently disputed.
pub fn dispute_view(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> rrn_dispute::Result<Option<DisputeDetail>> {
    Case::load(db, founders, tx_id, params, anchor, now, station)?
        .map(|case| open_detail(db, founders, tx_id, &case, params, anchor, station))
        .transpose()
}

/// [`dispute_view`] as `member` may read it, or `None` if they have no part in a
/// dispute over `tx_id`, whether or not there is one. A party also reads one
/// that has closed.
#[allow(clippy::too_many_arguments)]
pub fn member_dispute_view(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    member: &Address,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> rrn_dispute::Result<Option<DisputeDetail>> {
    let Some(case) = Case::load(db, founders, tx_id, params, anchor, now, station)? else {
        return closed_dispute_view(db, founders, tx_id, member, params, anchor, station);
    };
    if case.role_of(member).is_none() {
        return Ok(None);
    }
    let mut view = open_detail(db, founders, tx_id, &case, params, anchor, station)?;
    view.redact_for(member, case.jury.panel.decision.is_some());
    if let (Some(escalation), Some(view)) = (&case.escalation, &mut view.escalation) {
        view.your_ballot = escalation_ballots(db, tx_id, escalation.seq)?
            .get(member)
            .map(|(uphold, _)| if *uphold { "uphold" } else { "reject" }.to_string());
    }
    Ok(Some(view))
}

fn closed_dispute_view(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    member: &Address,
    params: &DisputeParams,
    anchor: &[u8],
    station: &PublicKey,
) -> rrn_dispute::Result<Option<DisputeDetail>> {
    let snapshot = ledger(db, station)?;
    let Some(closed) = closed_dispute(&snapshot, tx_id)
        .filter(|c| *member == c.info.sender || *member == c.info.receiver)
    else {
        return Ok(None);
    };
    let case = Case::derive(
        db,
        founders,
        tx_id,
        closed.info,
        params,
        anchor,
        closed.closed_at,
        station,
    )?;
    let ruling = case.jury.panel.decision;
    let resolution = closed_resolution(closed.cancelled, case.escalation.is_some(), ruling);
    let mut view = detail(db, tx_id, &case, params, resolution)?;
    view.redact_for(member, ruling.is_some());
    view.appeal_closes_at = None;
    view.closed_at = Some(closed.closed_at);
    Ok(Some(view))
}

/// How a closed dispute ended. Whether the payment was cancelled is what the
/// station wrote to the ledger; the vote and the jury's ruling only say how it
/// got there.
fn closed_resolution(cancelled: bool, voted: bool, ruling: Option<Decision>) -> Resolution {
    match (cancelled, voted, ruling) {
        (true, true, _) => Resolution::EscalationUpheld,
        (true, false, _) => Resolution::Upheld,
        (false, true, Some(_)) => Resolution::EscalationRejected,
        (false, true, None) => Resolution::EscalationLapsed,
        (false, false, Some(_)) => Resolution::Rejected,
        (false, false, None) => Resolution::Lapsed,
    }
}

fn open_detail(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    case: &Case,
    params: &DisputeParams,
    anchor: &[u8],
    station: &PublicKey,
) -> rrn_dispute::Result<DisputeDetail> {
    let resolution = preview(db, founders, tx_id, params, anchor, case.now, station)?;
    detail(db, tx_id, case, params, resolution)
}

fn detail(
    db: &Database,
    tx_id: &TransactionId,
    case: &Case,
    params: &DisputeParams,
    resolution: Resolution,
) -> rrn_dispute::Result<DisputeDetail> {
    let summary = summarize(db, tx_id, case, params, resolution)?;

    let grievance = AppendLog::new(db).get(case.info.opened_seq)?;
    let mut statements: Vec<SignedStatementView> = grievance.iter().map(Into::into).collect();
    let mut responses = Vec::new();
    for (entry, r) in dispute_response_entries(db, tx_id)? {
        statements.push((&entry).into());
        responses.push(ResponseView {
            responder: r.responder.to_string(),
            statement: r.statement,
            evidence_hash: r.evidence_hash.map(|h| h.to_string()),
            responded_at: r.responded_at,
        });
    }

    let panel = case.jury.panel.sitting().map(dispute_seat).collect();

    // An open, applicable escalation, with its live electorate tally. Keyed on the
    // escalation's admission time, never the initiator's signed `opened_at`
    // (ADR-0022 §5), so this view matches the resolution path exactly.
    let escalation = case
        .escalation
        .as_ref()
        .map(|esc| -> rrn_dispute::Result<EscalationView> {
            let ballots = escalation_ballots(db, tx_id, esc.seq)?;
            let t = count_escalation(&ballots, &esc.electorate, esc.admitted_at, esc.closes_at);
            let standing = standing(case.jury.panel.decision.map(|ruling| ruling.outcome));
            Ok(EscalationView {
                reason: match esc.record.reason {
                    EscalationReason::Appeal => "appeal",
                    EscalationReason::CannotSeat => "cannot_seat",
                }
                .to_string(),
                initiator: esc.record.initiator.to_string(),
                opened_at: esc.admitted_at,
                closes_at: esc.closes_at,
                uphold: t.uphold,
                reject: t.reject,
                eligible: t.eligible,
                quorum_met: t.enough_against(standing),
                approval_met: t.uphold > t.reject,
                your_ballot: None,
            })
        })
        .transpose()?;

    let appeal_closes_at = case
        .jury
        .panel
        .decision
        .filter(|_| case.escalation.is_none())
        .map(|ruling| appeal_deadline(ruling.at, params));

    Ok(DisputeDetail {
        summary,
        responses,
        panel,
        eligible_pool_size: case.jury.pool_size as u32,
        escalation,
        statements,
        appeal_closes_at,
        closed_at: None,
    })
}

fn summarize(
    db: &Database,
    tx_id: &TransactionId,
    case: &Case,
    params: &DisputeParams,
    resolution: Resolution,
) -> rrn_dispute::Result<DisputeSummary> {
    let record: DisputeRecord = AppendLog::new(db)
        .get(case.info.opened_seq)?
        .and_then(|entry| from_canonical_bytes(&entry.payload.bytes).ok())
        .ok_or(rrn_dispute::Error::NotDisputed)?;
    let panel = &case.jury.panel;

    Ok(DisputeSummary {
        tx_id: tx_id.0.to_string(),
        sender: case.info.sender.to_string(),
        receiver: case.info.receiver.to_string(),
        raiser: record.raiser.to_string(),
        reason: record.reason,
        evidence_hash: record.evidence_hash.map(|h| h.to_string()),
        opened_at: case.info.opened_at,
        window_ends_at: case.info.closes_at(params),
        tally: DisputeTallyView {
            uphold: panel.count(true) as u32,
            reject: panel.count(false) as u32,
            awaiting: panel.awaiting() as u32,
            panel_size: params.panel_size as u32,
            votes_hidden: false,
        },
        resolution: resolution_str(resolution).to_string(),
    })
}

/// The wire string for a [`Resolution`] — the outcome a resolve pass would enact.
fn resolution_str(r: Resolution) -> &'static str {
    match r {
        Resolution::Pending => "pending",
        Resolution::AwaitingAppeal => "awaiting_appeal",
        Resolution::Upheld => "upheld",
        Resolution::Rejected => "rejected",
        Resolution::Lapsed => "lapsed",
        Resolution::EscalationPending => "escalation_pending",
        Resolution::EscalationUpheld => "escalation_upheld",
        Resolution::EscalationRejected => "escalation_rejected",
        Resolution::EscalationLapsed => "escalation_lapsed",
    }
}

/// What proved an equivocation case, as its wire string.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EquivocationBasisView {
    /// Spends against one certificate past its cap.
    CertOverspend,
    /// Spends against one certificate past what its return declared spent.
    CertReturn,
    /// Two entries at one outbox chain position.
    OutboxFork,
}

impl From<EquivocationBasis> for EquivocationBasisView {
    fn from(b: EquivocationBasis) -> Self {
        match b {
            EquivocationBasis::CertOverspend => Self::CertOverspend,
            EquivocationBasis::CertReturn => Self::CertReturn,
            EquivocationBasis::OutboxFork => Self::OutboxFork,
        }
    }
}

/// Where an equivocation case stands, as its wire string.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EquivocationResolutionView {
    /// The current round's jury is sitting and its window is open.
    Pending,
    /// The current round's window closed with no majority; the penalty stands
    /// and the case can be re-seated.
    Lapsed,
    /// A jury affirmed the evidence (terminal).
    Confirmed,
    /// A jury invalidated the evidence and the penalty is lifted (terminal).
    Overturned,
}

impl From<EquivResolution> for EquivocationResolutionView {
    fn from(r: EquivResolution) -> Self {
        match r {
            EquivResolution::Pending => Self::Pending,
            EquivResolution::Lapsed => Self::Lapsed,
            EquivResolution::Confirmed => Self::Confirmed,
            EquivResolution::Overturned => Self::Overturned,
        }
    }
}

/// One equivocation case (ADR-0025): the offence, every record that proves it,
/// and its current round — what a juror or re-seat requester needs to sign a
/// ballot or re-seat with the right `round`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EquivocationCaseView {
    /// The case handle: the opening record's id, hex.
    pub case_id: String,
    /// The member accused of equivocating, `rrn1…`.
    pub subject: String,
    /// What proved the equivocation.
    pub basis: EquivocationBasisView,
    /// The certificate concerned, hex, for a certificate basis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_id: Option<String>,
    /// The forked chain position, for an outbox-fork case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub position: Option<u64>,
    /// Every equivocation record id attached to the case, hex. A ballot or
    /// re-seat may name any of them.
    pub attached: Vec<String>,
    /// The current round.
    pub round: u64,
    /// Unix seconds the current round opened (its admission anchor).
    pub round_opened_at: i64,
    /// Unix seconds the current round's window closes.
    pub round_closes_at: i64,
    /// The current round's jurors, as in [`DisputeDetail::panel`]. A verdict
    /// is `overturn`,
    /// `confirm`, or `awaiting`.
    pub panel: Vec<PanelSeatView>,
    /// How many members were eligible for the current round's draw.
    pub eligible_pool_size: u32,
    /// Where the case stands now.
    pub resolution: EquivocationResolutionView,
    /// The round a re-seat must name: `round + 1` while the case is lapsed,
    /// otherwise `None`.
    pub next_reseat_round: Option<u64>,
    /// `panel` holds only the reader's own seat: how the others ruled is
    /// withheld.
    #[serde(default)]
    pub votes_hidden: bool,
}

impl EquivocationCaseView {
    /// Leaves what any member may read of a case — who, on what basis, and where
    /// it stands — and `member`'s own seat. No other juror is named.
    pub fn redact_for(&mut self, member: &Address) {
        let member = member.to_string();
        self.panel.retain(|seat| seat.juror == member);
        self.votes_hidden = true;
    }
}

/// Every equivocation case on the log, terminal ones included, in the order
/// [`equivocation_cases`] derives them.
pub fn equivocation_cases_view(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> rrn_dispute::Result<Vec<EquivocationCaseView>> {
    Ok(
        equivocation_case_statuses(db, founders, params, anchor, now, station)?
            .into_iter()
            .map(|(case, status)| equivocation_case_view(&case, status))
            .collect(),
    )
}

/// The case that equivocation record `id` is attached to, or `None` if no case
/// carries it.
pub fn equivocation_case_view_for_record(
    db: &Database,
    founders: &[Address],
    id: &EquivocationId,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> rrn_dispute::Result<Option<EquivocationCaseView>> {
    case_for_record(db, id, station)?
        .map(|case| {
            let status =
                equivocation_case_status(db, founders, &case, params, anchor, now, station)?;
            Ok(equivocation_case_view(&case, status))
        })
        .transpose()
}

fn equivocation_case_view(case: &EquivCase, status: EquivCaseStatus) -> EquivocationCaseView {
    EquivocationCaseView {
        case_id: case.case_id.0.to_string(),
        subject: case.subject.to_string(),
        basis: case.basis.into(),
        cert_id: case.cert_id.map(|c| c.0.to_string()),
        position: case.position,
        attached: case.attached.iter().map(|id| id.0.to_string()).collect(),
        round: status.round,
        round_opened_at: status.round_opened_at,
        round_closes_at: status.round_closes_at,
        panel: status.panel.sitting().map(equivocation_seat).collect(),
        eligible_pool_size: status.eligible_pool_size as u32,
        resolution: status.resolution.into(),
        next_reseat_round: (status.resolution == EquivResolution::Lapsed)
            .then_some(status.round + 1),
        votes_hidden: false,
    }
}

fn dispute_seat(called: &CalledJuror) -> PanelSeatView {
    seat_view(called, ["uphold", "reject"])
}

fn equivocation_seat(called: &CalledJuror) -> PanelSeatView {
    seat_view(called, ["overturn", "confirm"])
}

/// A called juror on the wire, `ruled` naming the two verdicts.
fn seat_view(called: &CalledJuror, ruled: [&str; 2]) -> PanelSeatView {
    PanelSeatView {
        juror: called.juror.to_string(),
        seated_at: called.called_at,
        verdict: match called.ruling {
            Some(true) => ruled[0],
            Some(false) => ruled[1],
            None => "awaiting",
        }
        .to_string(),
    }
}
