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
use rrn_governance::charter::{AmendmentRules, Charter, GovernanceStructure, VotingMechanism};
use rrn_governance::derive::{ConcludedMemo, GovernanceState};
use rrn_governance::proposal::{
    check_amendment_chains, Proposal, ProposalId, ProposalKind, ProposalPhase,
    DEFAULT_COSIGN_THRESHOLD,
};
use rrn_governance::tally::{charter_in_force, effective_charter, ProposalOutcome, VoteTally};
use rrn_storage::db::Database;

use crate::refusal::is_station_fault;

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
    /// For a charter amendment, every field the replacement changes that an
    /// amendment can change ([`charter_changes`]), in a fixed field order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub charter_changes: Vec<CharterChange>,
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

/// ADR-0023 Clarification 2026-09-09 (ii).
const FOUNDER_GOVERNED: [&str; 2] = ["emergency_declaration_pct", "max_consecutive_renewals"];

/// Every field `to` changes from `from` that an amendment can change, one entry
/// per differing field, in a fixed order: the identity and text fields, the
/// governance structure and the amendment rules in declaration order, then the
/// founders and the lineage link.
pub fn charter_changes(from: &Charter, to: &Charter) -> Vec<CharterChange> {
    charter_fields(from)
        .into_iter()
        .zip(charter_fields(to))
        .filter(|((field, _), _)| !FOUNDER_GOVERNED.contains(field))
        .filter(|((_, before), (_, after))| before != after)
        .map(|((field, from), (_, to))| CharterChange {
            field: field.to_string(),
            from,
            to,
        })
        .collect()
}

fn charter_fields(c: &Charter) -> [(&'static str, serde_json::Value); 19] {
    use serde_json::json;
    let Charter {
        version,
        community_id,
        founding_principles,
        rights_floor,
        governance_structure,
        amendment_rules,
        created_at: _,
        founders,
        previous_hash,
    } = c;
    let GovernanceStructure {
        voting_mechanism,
        statute_quorum_pct,
        statute_approval_pct,
        deliberation_window_days,
        implementation_delay_days,
        emergency_threshold_pct,
        emergency_window_secs,
        emergency_declaration_pct,
        emergency_quorum_pct,
        max_consecutive_renewals,
    } = governance_structure;
    let AmendmentRules {
        charter_quorum_pct,
        charter_approval_pct,
        charter_deliberation_window_days,
    } = amendment_rules;
    let voting_mechanism = match voting_mechanism {
        VotingMechanism::Direct => "direct",
    };
    let founders: Vec<String> = founders.iter().map(|a| a.to_string()).collect();
    [
        ("version", json!(version)),
        ("community_id", json!(community_id)),
        ("founding_principles", json!(founding_principles)),
        ("rights_floor", json!(rights_floor)),
        ("voting_mechanism", json!(voting_mechanism)),
        ("statute_quorum_pct", json!(statute_quorum_pct)),
        ("statute_approval_pct", json!(statute_approval_pct)),
        ("deliberation_window_days", json!(deliberation_window_days)),
        (
            "implementation_delay_days",
            json!(implementation_delay_days),
        ),
        ("emergency_threshold_pct", json!(emergency_threshold_pct)),
        ("emergency_window_secs", json!(emergency_window_secs)),
        (
            "emergency_declaration_pct",
            json!(emergency_declaration_pct),
        ),
        ("emergency_quorum_pct", json!(emergency_quorum_pct)),
        ("max_consecutive_renewals", json!(max_consecutive_renewals)),
        ("charter_quorum_pct", json!(charter_quorum_pct)),
        ("charter_approval_pct", json!(charter_approval_pct)),
        (
            "charter_deliberation_window_days",
            json!(charter_deliberation_window_days),
        ),
        ("founders", json!(founders)),
        ("previous_hash", json!(previous_hash.map(|h| h.to_string()))),
    ]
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
    };
    if let ProposalKind::CharterAmendment { new_charter } = &proposal.kind {
        detail.new_charter = Some(charter_view_of(new_charter));
        if let Some(amends) = charter_in_force(state.charter_timeline()?, records.open_seq) {
            detail.amends_charter_hash = Some(amends.hash().to_string());
            detail.amendment_chains = Some(check_amendment_chains(new_charter, amends).is_ok());
            detail.charter_changes = charter_changes(amends, new_charter);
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
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charter_changes_omit_the_founder_governed_emergency_bars() {
        let from = Charter {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec![],
            rights_floor: vec![],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            created_at: 0,
            founders: vec![],
            previous_hash: None,
        };
        let mut to = from.clone();
        to.governance_structure.emergency_declaration_pct = 90;
        to.governance_structure.max_consecutive_renewals = 0;
        to.governance_structure.emergency_quorum_pct = 80;

        let fields: Vec<String> = charter_changes(&from, &to)
            .into_iter()
            .map(|c| c.field)
            .collect();
        assert_eq!(fields, ["emergency_quorum_pct"]);
    }
}
