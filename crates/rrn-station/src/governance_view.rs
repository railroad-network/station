//! Member- and operator-facing governance reads.
//!
//! The governance engine ([`rrn_governance`]) — the Charter, proposals,
//! voting, tallying, and enactment — was built, but exposed none of it to a reader. This
//! module is that read path: it turns the log-derived governance state into the
//! flat, JSON-shaped views the `rrn governance` CLI prints and the mobile renders,
//! so a member can see the current Charter, browse proposals with their live tally
//! and phase, read one in full, and list the statutes in force.
//!
//! Everything here is derived from the log on demand (the governance engine keeps
//! no stored state), so a view is a snapshot at the `now` it is asked for. The
//! wire shapes are owned here, not by the engine's enums, so the CLI/mobile
//! contract does not move when an internal spelling changes.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use rrn_crypto::keypair::PublicKey;
use rrn_governance::charter::Charter;
use rrn_governance::compare::{charter_changes, ChangeEffect, CharterValue};
use rrn_governance::derive::{ConcludedMemo, GovernanceState, ProposalMove};
use rrn_governance::emergency::{emergency_timeline, requests_to_sign};
use rrn_governance::proposal::{
    check_amendment_chains, Proposal, ProposalId, ProposalKind, ProposalPhase,
    DEFAULT_COSIGN_THRESHOLD,
};
use rrn_governance::tally::{charter_in_force, effective_charter, ProposalOutcome, VoteTally};
use rrn_identity::address::Address;
use rrn_storage::db::Database;

use crate::refusal::is_station_fault;
use crate::rpc::MeasureResult;

/// The community's constitution as a reader sees it: the effective Charter
/// (founder root plus any enacted amendment) and its governing thresholds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CharterView {
    /// Whether any Charter has been published. `false` means the community is
    /// still bootstrapping — every other field is a default and means nothing yet.
    pub published: bool,
    /// The effective Charter version: 1 at genesis, +1 per enacted amendment.
    pub version: u32,
    /// The effective `charter_hash`, hex-encoded — the content address that
    /// reflects any enacted amendment.
    pub charter_hash: Option<String>,
    /// A stable identifier for the community.
    pub community_id: String,
    /// The founding principles, free text.
    pub founding_principles: Vec<String>,
    /// Rights guaranteed above the federation floor.
    pub rights_floor: Vec<String>,
    /// The genesis founders' `rrn1…` addresses (historical; retained across
    /// amendment).
    pub founders: Vec<String>,
    /// Statute-vote quorum, as a percentage of the electorate.
    pub statute_quorum_pct: u8,
    /// Statute-vote approval, as a percentage of decisive votes.
    pub statute_approval_pct: u8,
    /// Days a statute deliberates and votes before its window closes.
    pub deliberation_window_days: u8,
    /// Days between a non-emergency proposal passing and taking effect.
    pub implementation_delay_days: u8,
    /// The higher approval bar an emergency must clear.
    pub emergency_threshold_pct: u8,
    /// Charter-amendment quorum percentage.
    pub charter_quorum_pct: u8,
    /// Charter-amendment approval percentage.
    pub charter_approval_pct: u8,
    /// Days a charter-amendment deliberates and votes.
    pub charter_deliberation_window_days: u8,
    /// Distinct established co-signers a proposal needs to publish.
    pub cosign_threshold: u32,
}

/// A proposal as a browse row: identity, what it would do, where it is in its
/// lifecycle, and a summary of the vote so far.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProposalSummary {
    /// The proposal's content address, hex-encoded.
    pub proposal_id: String,
    /// The author's `rrn1…` address.
    pub author: String,
    /// The short title.
    pub title: String,
    /// `statute`, `administrative_rule`, `charter_amendment`, or `emergency`.
    pub kind: String,
    /// The admin-rule scope, when the kind is `administrative_rule`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Unix seconds the proposal was created, by its author's clock. Display
    /// only; the window runs from [`admitted_at`](Self::admitted_at).
    pub created_at: i64,
    /// Unix seconds the station admitted the proposal: the start of its window.
    #[serde(default)]
    pub admitted_at: i64,
    /// Unix seconds the combined deliberation/voting window closes.
    pub voting_ends_at: i64,
    /// Unix seconds a passed proposal takes effect.
    pub implementation_at: i64,
    /// `deliberation`, `voting`, or `concluded`.
    pub phase: String,
    /// Whether the proposal reached the co-sign threshold and opened for voting.
    pub published: bool,
    /// Distinct established co-signers gathered so far.
    pub cosigner_count: u32,
    /// How many this proposal needs to publish (ADR-0039).
    #[serde(default)]
    pub cosign_threshold: u32,
    /// The tally so far (live while open, settled once closed).
    pub tally: TallyView,
    /// Whether the proposal has been enacted (in force).
    pub enacted: bool,
    /// The hash of the Charter in force at the proposal's open position, whose
    /// thresholds it answers to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub governing_charter_hash: Option<String>,
    /// For a charter amendment, the hash of the replacement Charter.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_charter_hash: Option<String>,
}

/// One proposal in full: the summary plus its body and the addresses that have
/// co-signed it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProposalDetail {
    /// The browse-row fields.
    #[serde(flatten)]
    pub summary: ProposalSummary,
    /// The full proposal text (markdown).
    pub body: String,
    /// The `rrn1…` addresses that have validly co-signed.
    pub cosigners: Vec<String>,
    /// For a charter amendment, the replacement Charter it would put in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_charter: Option<CharterView>,
    /// For a charter amendment, the hash of the Charter it amends: the one in
    /// force at its open position.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amends_charter_hash: Option<String>,
    /// For a charter amendment, whether the replacement chains onto the Charter
    /// it amends and keeps its founders and community id. One that does not can
    /// never take effect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amendment_chains: Option<bool>,
    /// For a charter amendment, what the replacement changes, in a fixed order:
    /// `version`, then [`charter_changes`]' rows, then `previous_hash`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub charter_changes: Vec<CharterChange>,
    /// Whether the two Charters differ in nothing that can be listed, so that
    /// `charter_changes` must not be read as the whole difference.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub charter_changes_unshown: bool,
}

/// One field a charter amendment changes, with its value before and after.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CharterChange {
    /// The Charter field's name.
    pub field: String,
    /// Its value in the Charter being amended.
    pub from: serde_json::Value,
    /// Its value in the replacement.
    pub to: serde_json::Value,
    /// Absent when members get `to` in place of `from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effect: Option<CharterEffect>,
}

/// Why a written change is not simply the change members get; see
/// [`ChangeEffect`].
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CharterEffect {
    /// The software's limit changes what is in force from `from` to `to`.
    InForce {
        /// In force now.
        from: i64,
        /// In force after the amendment.
        to: i64,
    },
    /// The software's limit keeps `in_force`.
    NoEffect {
        /// In force before and after.
        in_force: i64,
    },
    /// No amendment can change it: the founding Charter's value stands.
    FixedAtFounding,
    /// The same entries in another order.
    Reordered,
}

/// A proposal's counted ballots, flattened for the wire.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TallyView {
    /// Ballots in favour.
    pub yes: u32,
    /// Ballots against.
    pub no: u32,
    /// Ballots explicitly abstaining.
    pub abstain: u32,
    /// Established members eligible to vote, as of the proposal's close.
    pub eligible_voters: u32,
    /// Whether participation reached the Charter's quorum.
    pub quorum_met: bool,
    /// Whether the yes share reached the Charter's approval bar.
    pub approval_met: bool,
    /// `passed`, `failed`, or `null` while voting is still open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

/// A statute in force: the proposal that carried, and when it took effect.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatuteSummary {
    /// The proposal's content address, hex-encoded.
    pub proposal_id: String,
    /// The title.
    pub title: String,
    /// The proposal kind.
    pub kind: String,
    /// Unix seconds it was enacted.
    pub implemented_at: i64,
}

/// The effective Charter as a view, or an unpublished placeholder while the
/// community is still bootstrapping.
pub fn charter_view(
    db: &Database,
    station: &PublicKey,
) -> Result<CharterView, rrn_governance::tally::TallyError> {
    let Some(charter) = effective_charter(db, station)? else {
        return Ok(CharterView {
            published: false,
            version: 0,
            charter_hash: None,
            community_id: String::new(),
            founding_principles: vec![],
            rights_floor: vec![],
            founders: vec![],
            statute_quorum_pct: 0,
            statute_approval_pct: 0,
            deliberation_window_days: 0,
            implementation_delay_days: 0,
            emergency_threshold_pct: 0,
            charter_quorum_pct: 0,
            charter_approval_pct: 0,
            charter_deliberation_window_days: 0,
            cosign_threshold: DEFAULT_COSIGN_THRESHOLD,
        });
    };
    Ok(charter_view_of(&charter))
}

pub(crate) fn charter_view_of(charter: &Charter) -> CharterView {
    let gs = &charter.governance_structure;
    let ar = &charter.amendment_rules;
    CharterView {
        published: true,
        version: charter.version,
        charter_hash: Some(charter.hash().to_string()),
        community_id: charter.community_id.clone(),
        founding_principles: charter.founding_principles.clone(),
        rights_floor: charter.rights_floor.clone(),
        founders: charter.founders.iter().map(|a| a.to_string()).collect(),
        statute_quorum_pct: gs.statute_quorum_pct,
        statute_approval_pct: gs.statute_approval_pct,
        deliberation_window_days: gs.deliberation_window_days,
        implementation_delay_days: gs.implementation_delay_days,
        emergency_threshold_pct: gs.emergency_threshold_pct,
        charter_quorum_pct: ar.charter_quorum_pct,
        charter_approval_pct: ar.charter_approval_pct,
        charter_deliberation_window_days: ar.charter_deliberation_window_days,
        cosign_threshold: DEFAULT_COSIGN_THRESHOLD,
    }
}

/// The proposal view's change list for `to` replacing `from`, and whether it
/// leaves a difference unshown.
fn change_rows(from: &Charter, to: &Charter) -> (Vec<CharterChange>, bool) {
    let row = |field: &str, from, to, effect| CharterChange {
        field: field.to_string(),
        from,
        to,
        effect,
    };
    let mut rows = Vec::new();
    if from.version != to.version {
        rows.push(row("version", from.version.into(), to.version.into(), None));
    }
    let listed = charter_changes(from, to);
    let unshown = listed.is_err();
    rows.extend(listed.into_iter().flatten().map(|c| {
        row(
            c.field,
            json_value(c.from),
            json_value(c.to),
            effect_view(c.effect),
        )
    }));
    if from.previous_hash != to.previous_hash {
        let hash = |c: &Charter| serde_json::json!(c.previous_hash.map(|h| h.to_string()));
        rows.push(row("previous_hash", hash(from), hash(to), None));
    }
    (rows, unshown)
}

fn json_value(value: CharterValue) -> serde_json::Value {
    match value {
        CharterValue::Number(n) => n.into(),
        CharterValue::Text(text) => text.into(),
        CharterValue::List(list) => list.into(),
    }
}

fn effect_view(effect: ChangeEffect) -> Option<CharterEffect> {
    match effect {
        ChangeEffect::AsWritten => None,
        ChangeEffect::InForce { from, to } => Some(CharterEffect::InForce { from, to }),
        ChangeEffect::NoEffect { in_force } => Some(CharterEffect::NoEffect { in_force }),
        ChangeEffect::FixedAtFounding => Some(CharterEffect::FixedAtFounding),
        ChangeEffect::Reordered => Some(CharterEffect::Reordered),
    }
}

fn derive<'a>(
    db: &'a Database,
    station: &PublicKey,
    now: i64,
    memo: Option<&'a mut ConcludedMemo>,
) -> Result<GovernanceState<'a>, GovernanceViewError> {
    Ok(match memo {
        Some(memo) => GovernanceState::derive_with(db, station, now, memo)?,
        None => GovernanceState::derive(db, station)?,
    })
}

/// How the vote on `id` came out at `now`, for the emergency report.
pub fn measure_result(
    state: &GovernanceState,
    id: &ProposalId,
    now: i64,
) -> Result<MeasureResult, GovernanceViewError> {
    Ok(match state.phase(id, now)? {
        Some(ProposalPhase::Concluded { published: false }) => MeasureResult::NotPublished,
        Some(ProposalPhase::Concluded { published: true }) => match state.tally(id, now)?.outcome {
            Some(ProposalOutcome::Passed) => MeasureResult::Passed,
            _ => MeasureResult::Failed,
        },
        _ => MeasureResult::Open,
    })
}

/// How many cards one `my_decisions` reply carries, as `my_cases` does
/// (ADR-0048).
pub const MAX_DECISIONS: usize = 50;

/// What a decision card is about.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionKind {
    /// A proposal: the id is its own.
    Proposal,
    /// A request for an emergency: the id is the declaration to co-sign.
    Emergency,
    /// A request to end one: the id is that request, to co-sign.
    EmergencyEnd,
    /// An emergency in force: the id is its declaration.
    EmergencyInForce,
}

/// One thing that waits for the reader, or an emergency they are under. It
/// holds no text and no name: a client reads the record itself and checks it.
#[derive(Debug, Clone, Serialize)]
pub struct DecisionCard {
    /// What it is about.
    pub kind: DecisionKind,
    /// The record's id.
    pub id: String,
    /// `cosign`, `vote`, or `None` where nothing is asked.
    pub your_move: Option<&'static str>,
    /// Until when the move counts, or when the emergency in force ends.
    pub move_by: i64,
}

/// One page of `my_decisions`.
#[derive(Debug, Clone, Serialize)]
pub struct DecisionsPage {
    /// At most [`MAX_DECISIONS`]: moves first, soonest first.
    pub cards: Vec<DecisionCard>,
    /// How many follow them.
    pub more: usize,
}

/// What waits for `reader` at `now`, past the first `skip` cards.
pub fn decisions_view(
    db: &Database,
    reader: &Address,
    now: i64,
    station: &PublicKey,
    memo: Option<&mut ConcludedMemo>,
    skip: usize,
) -> Result<DecisionsPage, GovernanceViewError> {
    let card = |kind, id: String, your_move, move_by| DecisionCard {
        kind,
        id,
        your_move,
        move_by,
    };
    let mut cards = Vec::new();
    for (proposal, asked) in derive(db, station, now, memo)?.moves_for(reader, now)? {
        let your_move = match asked {
            ProposalMove::Cosign => "cosign",
            ProposalMove::Vote => "vote",
        };
        cards.push(card(
            DecisionKind::Proposal,
            proposal.proposal_id.to_string(),
            Some(your_move),
            proposal.voting_ends_at,
        ));
    }
    let waiting = requests_to_sign(db, reader, now, station)?;
    let declarations = waiting
        .declarations
        .iter()
        .map(|w| (DecisionKind::Emergency, w));
    let endings = waiting
        .endings
        .iter()
        .map(|w| (DecisionKind::EmergencyEnd, w));
    for (kind, w) in declarations.chain(endings) {
        cards.push(card(
            kind,
            w.target.to_string(),
            Some("cosign"),
            w.signs_until,
        ));
    }
    for e in emergency_timeline(db, station)? {
        if e.is_active_at(now) {
            cards.push(card(
                DecisionKind::EmergencyInForce,
                e.declaration_hash.to_string(),
                None,
                e.scheduled_expiry,
            ));
        }
    }

    cards.sort_by(|a, b| {
        (a.your_move.is_none(), a.move_by, &a.id).cmp(&(b.your_move.is_none(), b.move_by, &b.id))
    });
    let mut cards: Vec<_> = cards.into_iter().skip(skip).collect();
    let more = cards.len().saturating_sub(MAX_DECISIONS);
    cards.truncate(MAX_DECISIONS);
    Ok(DecisionsPage { cards, more })
}

/// Every proposal on the log as browse rows, each with its phase and live tally,
/// in log order (the order [`GovernanceState::proposals`] returns).
pub fn proposals_view(
    db: &Database,
    now: i64,
    station: &PublicKey,
    memo: Option<&mut ConcludedMemo>,
) -> Result<Vec<ProposalSummary>, GovernanceViewError> {
    let state = derive(db, station, now, memo)?;
    let enacted = enacted_ids(&state, now)?;
    state
        .proposals()?
        .iter()
        .map(|proposal| summarize(&state, proposal, now, &enacted))
        .collect()
}

/// One proposal in full, or `None` if the log has no authorized record of it.
pub fn proposal_view(
    db: &Database,
    proposal_id: &ProposalId,
    now: i64,
    station: &PublicKey,
    memo: Option<&mut ConcludedMemo>,
) -> Result<Option<ProposalDetail>, GovernanceViewError> {
    let state = derive(db, station, now, memo)?;
    let records = state.records(proposal_id)?;
    let Some(proposal) = records.proposal.as_ref() else {
        return Ok(None);
    };
    let summary = summarize(&state, proposal, now, &enacted_ids(&state, now)?)?;
    let mut cosigners: Vec<String> = records.cosigners.iter().map(|a| a.to_string()).collect();
    cosigners.sort();
    let mut detail = ProposalDetail {
        summary,
        body: proposal.body.clone(),
        cosigners,
        new_charter: None,
        amends_charter_hash: None,
        amendment_chains: None,
        charter_changes: Vec::new(),
        charter_changes_unshown: false,
    };
    if let ProposalKind::CharterAmendment { new_charter } = &proposal.kind {
        detail.new_charter = Some(charter_view_of(new_charter));
        if let Some(amends) = charter_in_force(state.charter_timeline()?, records.open_seq) {
            detail.amends_charter_hash = Some(amends.hash().to_string());
            detail.amendment_chains = Some(check_amendment_chains(new_charter, amends).is_ok());
            (detail.charter_changes, detail.charter_changes_unshown) =
                change_rows(amends, new_charter);
        }
    }
    Ok(Some(detail))
}

/// The statutes in force, derived from the log.
pub fn statutes_view(
    db: &Database,
    now: i64,
    station: &PublicKey,
    memo: Option<&mut ConcludedMemo>,
) -> Result<Vec<StatuteSummary>, GovernanceViewError> {
    Ok(derive(db, station, now, memo)?
        .enacted_statutes(now)?
        .into_iter()
        .map(|s| StatuteSummary {
            proposal_id: s.proposal.proposal_id.to_string(),
            title: s.proposal.title.clone(),
            kind: kind_name(&s.proposal.kind).to_string(),
            implemented_at: s.implemented_at,
        })
        .collect())
}

fn enacted_ids(
    state: &GovernanceState<'_>,
    now: i64,
) -> Result<HashSet<ProposalId>, GovernanceViewError> {
    Ok(state
        .enacted_statutes(now)?
        .into_iter()
        .map(|s| s.proposal.proposal_id)
        .collect())
}

fn summarize(
    state: &GovernanceState<'_>,
    proposal: &Proposal,
    now: i64,
    enacted: &HashSet<ProposalId>,
) -> Result<ProposalSummary, GovernanceViewError> {
    let id = &proposal.proposal_id;
    let records = state.records(id)?;
    let governing = charter_in_force(state.charter_timeline()?, records.open_seq);
    let cosign_threshold = state.cosign_threshold(id)?;
    let published = cosign_threshold.is_some_and(|threshold| records.is_published(threshold));
    let phase = state
        .phase(id, now)?
        .map(phase_name)
        .unwrap_or("concluded")
        .to_string();
    // A tally needs a published Charter; before one exists (bootstrapping) there is
    // nothing to count against, so show an empty tally rather than failing the row.
    let tally_view = match state.tally(id, now) {
        Ok(t) => tally_view(&t),
        Err(e) => {
            if is_station_fault(&e) {
                tracing::error!(cause = %e, "could not tally a proposal");
            }
            TallyView {
                yes: 0,
                no: 0,
                abstain: 0,
                eligible_voters: 0,
                quorum_met: false,
                approval_met: false,
                outcome: None,
            }
        }
    };
    let enacted = enacted.contains(id);
    let scope = match &proposal.kind {
        ProposalKind::AdministrativeRule { scope } => Some(scope.clone()),
        _ => None,
    };
    let new_charter_hash = match &proposal.kind {
        ProposalKind::CharterAmendment { new_charter } => Some(new_charter.hash().to_string()),
        _ => None,
    };
    Ok(ProposalSummary {
        proposal_id: id.to_string(),
        author: proposal.author.to_string(),
        title: proposal.title.clone(),
        kind: kind_name(&proposal.kind).to_string(),
        scope,
        created_at: proposal.created_at,
        admitted_at: records.open_time,
        voting_ends_at: proposal.voting_ends_at,
        implementation_at: proposal.implementation_at,
        phase,
        published,
        cosigner_count: records.cosigner_count(),
        cosign_threshold: cosign_threshold.unwrap_or_default(),
        tally: tally_view,
        enacted,
        governing_charter_hash: governing.map(|c| c.hash().to_string()),
        new_charter_hash,
    })
}

fn tally_view(t: &VoteTally) -> TallyView {
    TallyView {
        yes: t.yes_count,
        no: t.no_count,
        abstain: t.abstain_count,
        eligible_voters: t.eligible_voters,
        quorum_met: t.quorum_met,
        approval_met: t.approval_met,
        outcome: t.outcome.map(|o| {
            match o {
                ProposalOutcome::Passed => "passed",
                ProposalOutcome::Failed => "failed",
            }
            .to_string()
        }),
    }
}

/// The wire name for a proposal kind. A stable string owned here, not a serde
/// derive on the engine's enum.
pub(crate) fn kind_name(kind: &ProposalKind) -> &'static str {
    match kind {
        ProposalKind::Statute => "statute",
        ProposalKind::AdministrativeRule { .. } => "administrative_rule",
        ProposalKind::CharterAmendment { .. } => "charter_amendment",
        ProposalKind::Emergency { .. } => "emergency",
    }
}

fn phase_name(p: ProposalPhase) -> &'static str {
    match p {
        ProposalPhase::Deliberation => "deliberation",
        ProposalPhase::Voting => "voting",
        ProposalPhase::Concluded { .. } => "concluded",
    }
}

/// A failure building a governance view. Wraps the engine's read errors so a
/// handler can turn any of them into one internal error.
#[derive(thiserror::Error, Debug)]
pub enum GovernanceViewError {
    /// A proposal-record read failed.
    #[error("proposal: {0}")]
    Proposal(#[from] rrn_governance::proposal::ProposalError),
    /// A tally read failed.
    #[error("tally: {0}")]
    Tally(#[from] rrn_governance::tally::TallyError),
    /// A statutes read failed.
    #[error("statute: {0}")]
    Statute(#[from] rrn_governance::statute::StatuteError),
    /// An emergency read failed.
    #[error("emergency: {0}")]
    Emergency(#[from] rrn_governance::emergency::EmergencyError),
}
