//! Tally — reducing the cast ballots on a proposal to a verifiable outcome.
//!
//! # What a tally is
//!
//! A [`VoteTally`] is a *derived* view, never stored: [`tally`] replays the log
//! into the valid ballots ([`votes`](crate::vote::votes)), counts them by choice,
//! measures them against the Charter's thresholds for the proposal's kind, and —
//! once voting has closed — reduces the result to a [`ProposalOutcome`]. Because it
//! is recomputed from the log, anyone can re-derive the same numbers: a result is
//! auditable, not announced.
//!
//! # Quorum and approval
//!
//! Two independent bars, both taken from the Charter and both keyed to the
//! proposal's kind (a statute and a Charter amendment answer to different numbers):
//!
//! - **Quorum** — enough of the electorate turned out: participation
//!   (yes + no + abstain) is at least `quorum_pct` of the eligible voters. An
//!   explicit [`Abstain`](crate::vote::VoteChoice::Abstain) counts toward turnout;
//!   *silence* — never casting — does not, which is exactly why abstain is a
//!   distinct choice.
//! - **Approval** — enough of the decisive votes said yes: `yes` is at least
//!   `approval_pct` of `yes + no`. Abstentions are not decisive and are excluded
//!   from this ratio. With no decisive votes at all, nothing was approved, so
//!   approval fails rather than dividing by zero.
//!
//! Both are compared in integer arithmetic (`count * 100` against `pct * base`), so
//! there is no floating-point rounding to disagree over between replicas.
//!
//! # Who is eligible, and why the count is pinned
//!
//! The eligible electorate is the community's **established members** — the same
//! effective-composite ≥ Member-band set that authors, co-signs, and votes —
//! plus, while the community is in bootstrap grace, its genesis founders
//! (ADR-0015). It is pinned at the proposal's **open log position** — the seq at
//! which the station admitted the proposal (ADR-0022 §5) — not at a
//! wall-clock instant. Pinning to the open *position* is what makes a concluded
//! outcome **stable and replica-deterministic**: nothing admitted after the
//! proposal opened can join its electorate, so back-dated reputation evidence
//! cannot silently grow a settled quorum on replay, and two replicas replaying the
//! same log agree on the denominator.
//!
//! # Outcome timing
//!
//! [`VoteTally::outcome`] is `None` while voting is open — a caller may still read
//! the live counts — and becomes `Some` only once `now` passes `voting_ends_at`,
//! when the ballots and the electorate are both frozen. A proposal that never
//! published has no counting ballots and concludes [`Failed`](ProposalOutcome::Failed).

use std::collections::HashMap;

use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_reputation::staking::grace_electorate_asof;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::charter::{Charter, CharterError};
use crate::proposal::{
    all_proposals, check_amendment_chains, proposal_records, Proposal, ProposalError, ProposalId,
    ProposalKind, ProposalRecords,
};
use crate::statute::ProposalImplemented;
use crate::vote::{votes, VoteChoice, VoteError};

/// Whether a concluded proposal carried or fell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalOutcome {
    /// Quorum was met and approval cleared its bar.
    Passed,
    /// Quorum or approval fell short.
    Failed,
}

/// The counted result of a proposal's vote — a computed view of the log, not a
/// stored record. Re-derivable by anyone from the same log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteTally {
    /// The proposal tallied.
    pub proposal_id: ProposalId,
    /// Ballots cast in favour.
    pub yes_count: u32,
    /// Ballots cast against.
    pub no_count: u32,
    /// Ballots explicitly abstaining — turnout, but not decisive.
    pub abstain_count: u32,
    /// Established members eligible to vote, pinned at the proposal's open log
    /// position.
    pub eligible_voters: u32,
    /// Whether participation reached the Charter's quorum for this kind.
    pub quorum_met: bool,
    /// Whether the yes share of decisive votes reached the Charter's approval bar.
    pub approval_met: bool,
    /// The settled result once voting has closed; `None` while it is still open.
    pub outcome: Option<ProposalOutcome>,
}

/// Tallies a proposal's ballots as of `now`, against the Charter in force at the
/// proposal's open position.
///
/// The thresholds come from the Charter in force at the proposal's open seq
/// ([`charter_at`]), so an amendment enacted after the proposal opened neither
/// raises nor lowers its bars, and a concluded outcome stays fixed (ADR-0012
/// Clarification). Returns
/// [`TallyError::NoCharter`] if no Charter has been published to supply the
/// thresholds, and [`TallyError::UnknownProposal`] if the log has no authorized
/// record of the proposal.
pub fn tally(
    db: &Database,
    proposal_id: &ProposalId,
    now: i64,
    station: &PublicKey,
) -> Result<VoteTally, TallyError> {
    let timeline = charter_timeline(db, station)?;
    if timeline.is_empty() {
        return Err(TallyError::NoCharter);
    }
    let records = proposal_records(&AppendLog::new(db), proposal_id, db, station)?;
    let Some(proposal) = records.proposal.as_ref() else {
        return Err(TallyError::UnknownProposal(*proposal_id));
    };
    let governing = charter_in_force(&timeline, records.open_seq).ok_or(TallyError::NoCharter)?;
    count_against(db, proposal, &records, now, governing, station)
}

/// One Charter's span on the log: it is in force for every position after
/// `from_seq`, until the next epoch begins.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharterEpoch {
    /// The seq of the record that put this Charter in force: `0` for the founder
    /// root, which governs the whole log, and the station-signed enactment
    /// record's seq for an amendment.
    pub from_seq: u64,
    /// The Charter in force from that position.
    pub charter: Charter,
}

/// The community's Charters in the order they took force, or empty if no Charter
/// has been published yet.
///
/// Epoch 0 is the [founder root](crate::charter::founder_charter). Then each
/// station-signed [`ProposalImplemented`] record is read in log order, and the
/// amendment it names folds in at that record's seq when all of these hold: the
/// amendment is authorized and was enacted at or after its `implementation_at`;
/// its concluded outcome under the Charter in force at its own open position is
/// [`Passed`](ProposalOutcome::Passed); its replacement passes
/// [`Charter::validate`]; and the replacement chains
/// ([`check_amendment_chains`]) onto both that Charter and the latest epoch. So
/// the first amendment enacted for a version wins, and a later one for the same
/// version no longer chains.
///
/// The open position precedes the enactment, so the Charter an amendment answers
/// to is always among the epochs already built: no call re-enters this function.
pub fn charter_timeline(
    db: &Database,
    station: &PublicKey,
) -> Result<Vec<CharterEpoch>, TallyError> {
    let Some(root) = crate::charter::founder_charter(db)? else {
        return Ok(Vec::new());
    };
    let mut epochs = vec![CharterEpoch {
        from_seq: 0,
        charter: root.charter().clone(),
    }];

    let log = AppendLog::new(db);
    let amendments: HashMap<ProposalId, Proposal> = all_proposals(&log, db, station)?
        .into_iter()
        .filter(|p| matches!(p.kind, ProposalKind::CharterAmendment { .. }))
        .map(|p| (p.proposal_id, p))
        .collect();
    if amendments.is_empty() {
        return Ok(epochs);
    }

    for entry in log.iter_from(1) {
        let entry = entry?;
        let Ok(record) = from_canonical_bytes::<ProposalImplemented>(&entry.payload.bytes) else {
            continue;
        };
        if entry.payload.signer != *station {
            continue;
        }
        let Some(p) = amendments.get(&record.proposal_id) else {
            continue;
        };
        let ProposalKind::CharterAmendment { new_charter } = &p.kind else {
            continue;
        };
        if record.implemented_at < p.implementation_at {
            continue;
        }
        let records = proposal_records(&log, &p.proposal_id, db, station)?;
        if records.open_seq >= entry.seq {
            continue;
        }
        let Some(governing) = charter_in_force(&epochs, records.open_seq).cloned() else {
            continue;
        };
        if concluded_outcome(db, &records, &governing, station)? != Some(ProposalOutcome::Passed) {
            continue;
        }
        let current = &epochs[epochs.len() - 1].charter;
        if new_charter.validate().is_err()
            || check_amendment_chains(new_charter, &governing).is_err()
            || check_amendment_chains(new_charter, current).is_err()
        {
            continue;
        }
        epochs.push(CharterEpoch {
            from_seq: entry.seq,
            charter: new_charter.clone(),
        });
    }
    Ok(epochs)
}

/// The Charter in force at log position `seq` in `timeline`: the last epoch that
/// began before it.
pub fn charter_in_force(timeline: &[CharterEpoch], seq: u64) -> Option<&Charter> {
    timeline
        .iter()
        .rev()
        .find(|epoch| epoch.from_seq < seq)
        .map(|epoch| &epoch.charter)
}

/// The Charter in force at log position `seq`, or `None` if no Charter has been
/// published. See [`charter_timeline`].
pub fn charter_at(
    db: &Database,
    seq: u64,
    station: &PublicKey,
) -> Result<Option<Charter>, TallyError> {
    Ok(charter_in_force(&charter_timeline(db, station)?, seq).cloned())
}

/// The community's effective Charter: the last epoch of the
/// [timeline](charter_timeline), or `None` if no Charter has been published yet.
pub fn effective_charter(
    db: &Database,
    station: &PublicKey,
) -> Result<Option<Charter>, TallyError> {
    Ok(charter_timeline(db, station)?
        .pop()
        .map(|epoch| epoch.charter))
}

/// The `charter_hash` of the [effective Charter](effective_charter), or `None` if
/// none is published. The content address the community profile and treaty
/// partners pin, reflecting any enacted amendment.
pub fn effective_charter_hash(
    db: &Database,
    station: &PublicKey,
) -> Result<Option<rrn_crypto::hash::Hash>, TallyError> {
    Ok(effective_charter(db, station)?.map(|c| c.hash()))
}

/// The outcome a proposal concluded with under `governing`: its count the instant
/// after its window closed. Ballots and the electorate are frozen by then, so the
/// answer never changes with the instant it is asked at.
pub(crate) fn concluded_outcome(
    db: &Database,
    records: &ProposalRecords,
    governing: &Charter,
    station: &PublicKey,
) -> Result<Option<ProposalOutcome>, TallyError> {
    let Some(proposal) = records.proposal.as_ref() else {
        return Ok(None);
    };
    let closed = proposal.voting_ends_at.saturating_add(1);
    Ok(count_against(db, proposal, records, closed, governing, station)?.outcome)
}

/// Counts a proposal's ballots as of `now` against an explicit `governing`
/// Charter, without resolving which Charter governs.
///
/// The counting core behind [`tally`]; kept separate so [`charter_timeline`] can
/// judge an amendment against the Charter in force at its open without
/// re-entering charter resolution.
fn count_against(
    db: &Database,
    proposal: &Proposal,
    records: &ProposalRecords,
    now: i64,
    governing: &Charter,
    station: &PublicKey,
) -> Result<VoteTally, TallyError> {
    let log = AppendLog::new(db);
    let proposal_id = &proposal.proposal_id;

    // A compressed-path proposal (an `Emergency` kind admitted under an active
    // declaration) answers to the raised emergency quorum and pins its electorate at
    // the emergency's activation position (ADR-0023 §3, §3c). Every other proposal
    // keeps its ordinary thresholds and its own open position.
    let emergency = if proposal.kind.is_emergency() {
        crate::emergency::emergency_for_proposal(db, records.open_time, records.open_seq, station)
            .map_err(|e| TallyError::Emergency(Box::new(e)))?
    } else {
        None
    };
    let (quorum_pct, approval_pct) = thresholds(&proposal.kind, governing, emergency.is_some());
    let (pin_time, pin_seq) = match &emergency {
        Some(e) => (e.activation_instant, e.activation_seq),
        None => (records.open_time, records.open_seq),
    };

    let (mut yes, mut no, mut abstain) = (0u32, 0u32, 0u32);
    for choice in votes(&log, proposal_id, db, station)?.into_values() {
        match choice {
            VoteChoice::Yes => yes += 1,
            VoteChoice::No => no += 1,
            VoteChoice::Abstain => abstain += 1,
        }
    }

    // The electorate: established members, plus the genesis founders while the
    // community is in bootstrap grace (ADR-0015). Pinned at the proposal's *open*
    // log position, so it is replica-deterministic and cannot be packed
    // by standing manufactured — even with a back-dated timestamp — after the
    // proposal opens. A concluded quorum stays stable on replay.
    let eligible =
        grace_electorate_asof(db, &governing.founders, pin_time, pin_seq, station)?.len() as u32;
    let participation = yes + no + abstain;
    let decisive = yes + no;

    // Integer comparisons, no floats: participation/eligible ≥ quorum_pct/100 and
    // yes/decisive ≥ approval_pct/100, cross-multiplied.
    let quorum_met = u64::from(participation) * 100 >= u64::from(quorum_pct) * u64::from(eligible);
    // An emergency measure's approval bar is an *exact* two-thirds at its floor (a
    // `u8` percent cannot spell 2/3), matching the declaration bar so the same
    // co-present two-thirds can both declare and carry a measure over a lone dissent
    // (ADR-0023 §3). `approval_pct` here is already floored by `thresholds`. Every
    // other proposal kind keeps the literal cross-multiplied percent.
    let approval_met = if proposal.kind.is_emergency() {
        crate::emergency::emergency_measure_approved(yes, decisive, approval_pct)
    } else {
        decisive > 0 && u64::from(yes) * 100 >= u64::from(approval_pct) * u64::from(decisive)
    };

    let settled = if quorum_met && approval_met {
        ProposalOutcome::Passed
    } else {
        ProposalOutcome::Failed
    };
    let outcome = (now > proposal.voting_ends_at).then_some(settled);

    Ok(VoteTally {
        proposal_id: *proposal_id,
        yes_count: yes,
        no_count: no,
        abstain_count: abstain,
        eligible_voters: eligible,
        quorum_met,
        approval_met,
        outcome,
    })
}

/// The `(quorum_pct, approval_pct)` the Charter sets for a proposal of this kind.
///
/// A statute and an administrative rule answer to the ordinary statute bars; a
/// Charter amendment to the higher amendment bars; an emergency to the raised
/// emergency approval bar. On the **compressed path** (`under_emergency`) the
/// emergency's quorum rises to a majority of the pinned electorate
/// (`emergency_quorum_pct`, floored), so speed does not shrink the deciding body
/// (ADR-0023 §3, "measure quorum"); an `Emergency` proposal raised with no active
/// declaration keeps the ordinary statute quorum (its Phase-1 behaviour).
fn thresholds(kind: &ProposalKind, charter: &Charter, under_emergency: bool) -> (u8, u8) {
    let gs = &charter.governance_structure;
    match kind {
        ProposalKind::Statute | ProposalKind::AdministrativeRule { .. } => {
            (gs.statute_quorum_pct, gs.statute_approval_pct)
        }
        ProposalKind::CharterAmendment { .. } => {
            let ar = &charter.amendment_rules;
            (ar.charter_quorum_pct, ar.charter_approval_pct)
        }
        ProposalKind::Emergency { .. } => {
            let quorum = if under_emergency {
                gs.effective_emergency_quorum_pct()
            } else {
                gs.statute_quorum_pct
            };
            // The approval bar is floored to two-thirds and, at that floor, read as
            // an *exact* two-thirds of the decisive votes by `count_against` (via
            // `emergency_measure_approved`) — never a literal 67 % (ADR-0023 §3,
            // aligned with the declaration bar).
            (quorum, gs.effective_emergency_threshold_pct())
        }
    }
}

/// A reason a tally could not be produced.
#[derive(thiserror::Error, Debug)]
pub enum TallyError {
    /// The log has no authorized record of this proposal.
    #[error("no proposal {0} on this log")]
    UnknownProposal(ProposalId),
    /// No Charter has been published, so there are no thresholds to tally against.
    #[error("no Charter has been published; cannot determine voting thresholds")]
    NoCharter,
    /// An error reading ballots or proposal records from the log.
    #[error("vote: {0}")]
    Vote(#[from] VoteError),
    /// An error reading the proposal record from the log.
    #[error("proposal: {0}")]
    Proposal(#[from] ProposalError),
    /// An error reading the current Charter.
    #[error("charter: {0}")]
    Charter(#[from] CharterError),
    /// An error scoring the electorate for the eligible-voter count.
    #[error("reputation: {0}")]
    Reputation(#[from] rrn_reputation::Error),
    /// An error deriving emergency-governance state (ADR-0023).
    #[error("emergency: {0}")]
    Emergency(#[from] Box<crate::emergency::EmergencyError>),
    /// A storage/log error while reading the enactment records.
    #[error("storage: {0}")]
    Storage(#[from] rrn_storage::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charter::{create_charter, AmendmentRules, CharterParams, GovernanceStructure};
    use crate::proposal::{append_proposal, Proposal, ProposalCosign, ProposalKind};
    use crate::vote::{SignedVote, Vote};
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::signed::SignedPayload;
    use rrn_identity::address::Address;
    use rrn_reputation::testutil::{establish_members, establish_newcomer};
    use rrn_storage::log::AppendLog;
    use rrn_storage::migrations;

    const MONTH: i64 = 30 * 86_400;
    const NOW: i64 = 10 * MONTH;

    fn addr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    fn fresh_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    fn test_charter_body() -> Charter {
        Charter {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec![],
            rights_floor: vec![],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            created_at: 0,
            founders: vec![],
            previous_hash: None,
        }
    }

    /// Publishes a genuine founder-signed Charter to the log so `current_charter`
    /// finds thresholds. `founders` are its authorizing signers.
    fn publish_charter(db: &Database, founders: &[Keypair]) {
        let body = test_charter_body();
        let params = CharterParams {
            version: body.version,
            community_id: body.community_id,
            founding_principles: body.founding_principles,
            rights_floor: body.rights_floor,
            governance_structure: body.governance_structure,
            amendment_rules: body.amendment_rules,
            founders: founders.iter().map(addr).collect(),
            created_at: body.created_at,
            previous_hash: body.previous_hash,
        };
        let signed = create_charter(params, founders).unwrap();
        // The log stores single-signer entries; wrap in a publisher envelope.
        let mut log = AppendLog::new(db);
        log.append(SignedPayload::sign(signed, &founders[0]), 0)
            .unwrap();
    }

    fn statute(author: &Keypair, at: i64) -> Proposal {
        with_window(
            Proposal::new(
                addr(author),
                "Quiet hours in the workshop".into(),
                "No power tools after 9pm.".into(),
                ProposalKind::Statute,
                at,
            )
            .unwrap(),
            at,
        )
    }

    /// Populates a built proposal's window cache to match the station attestation
    /// (tests append at `at`, so admitted_at == at).
    fn with_window(mut p: Proposal, at: i64) -> Proposal {
        let (v, i) = crate::window::window_for(&test_charter_body(), &p.kind, at);
        p.voting_ends_at = v;
        p.implementation_at = i;
        p
    }

    /// The fixed station key the tests' window attestations are signed by — so the
    /// reader wrappers below can pin against it. A deterministic key, not a
    /// throwaway, precisely because replay now pins the window signer.
    fn test_station() -> Keypair {
        Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes([0x5a; 32]))
    }

    /// Drop-in for the old `append_proposal(log, signed, db, at)`: supplies the fixed
    /// [`test_station`] keypair and the test charter body for the window attestation.
    fn propose(
        log: &mut AppendLog,
        signed: crate::proposal::SignedProposal,
        db: &Database,
        at: i64,
    ) -> Result<rrn_storage::log::LogEntry, crate::proposal::ProposalError> {
        append_proposal(log, signed, db, &test_station(), &test_charter_body(), at)
    }

    // Reader/writer wrappers that inject the fixed test-station pin, so the
    // test bodies keep their pre-pin call shape.
    fn append_cosign(
        log: &mut AppendLog,
        signed: SignedPayload<ProposalCosign>,
        db: &Database,
        at: i64,
    ) -> Result<rrn_storage::log::LogEntry, ProposalError> {
        crate::proposal::append_cosign(log, signed, db, &test_station().public_key(), at)
    }
    fn append_vote(
        log: &mut AppendLog,
        signed: SignedVote,
        db: &Database,
        at: i64,
    ) -> Result<rrn_storage::log::LogEntry, VoteError> {
        crate::vote::append_vote(log, signed, db, &test_station().public_key(), at)
    }
    fn tally(db: &Database, id: &ProposalId, now: i64) -> Result<VoteTally, TallyError> {
        super::tally(db, id, now, &test_station().public_key())
    }

    fn cosign(cosigner: &Keypair, proposal: &Proposal, at: i64) -> SignedPayload<ProposalCosign> {
        SignedPayload::sign(
            ProposalCosign {
                proposal_id: proposal.proposal_id,
                cosigner: addr(cosigner),
                cosigned_at: at,
            },
            cosigner,
        )
    }

    fn vote(voter: &Keypair, proposal: &Proposal, choice: VoteChoice, at: i64) -> SignedVote {
        SignedPayload::sign(
            Vote {
                proposal_id: proposal.proposal_id,
                voter: addr(voter),
                choice,
                cast_at: at,
            },
            voter,
        )
    }

    /// A published statute with `member_count` established members (member `[0]`
    /// authored it, `[1..=3]` co-signed it) and a real Charter on the log.
    /// Returns `(members, proposal)`.
    fn published_statute(db: &Database, member_count: usize) -> (Vec<Keypair>, Proposal) {
        let members = establish_members(db, &test_station(), member_count, NOW);
        publish_charter(db, &members);
        let author = members[0].clone();
        let mut log = AppendLog::new(db);
        let proposal = statute(&author, NOW);
        propose(
            &mut log,
            SignedPayload::sign(proposal.clone(), &author),
            db,
            NOW,
        )
        .unwrap();
        for c in &members[1..4] {
            append_cosign(&mut log, cosign(c, &proposal, NOW), db, NOW).unwrap();
        }
        (members, proposal)
    }

    // --- Counting ------------------------------------------------------------

    #[test]
    fn known_votes_produce_a_known_tally() {
        let db = fresh_db();
        // Ten established members; author + 3 co-signers, then a spread of ballots.
        let (members, proposal) = published_statute(&db, 10);
        let mut log = AppendLog::new(&db);

        // 5 yes, 2 no, 1 abstain — 8 of 10 participate.
        for m in &members[0..5] {
            append_vote(&mut log, vote(m, &proposal, VoteChoice::Yes, NOW), &db, NOW).unwrap();
        }
        for m in &members[5..7] {
            append_vote(&mut log, vote(m, &proposal, VoteChoice::No, NOW), &db, NOW).unwrap();
        }
        append_vote(
            &mut log,
            vote(&members[7], &proposal, VoteChoice::Abstain, NOW),
            &db,
            NOW,
        )
        .unwrap();

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert_eq!(t.yes_count, 5);
        assert_eq!(t.no_count, 2);
        assert_eq!(t.abstain_count, 1);
        assert_eq!(t.eligible_voters, 10);
        // Turnout 8/10 = 80% ≥ 30% quorum; approval 5/7 ≈ 71% ≥ 50%.
        assert!(t.quorum_met);
        assert!(t.approval_met);
        assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
    }

    #[test]
    fn a_back_dated_member_admitted_after_open_does_not_join_the_electorate() {
        // The concluded-tally back-dating regression: a member
        // established by evidence admitted *after* a proposal opens must not enter
        // that proposal's electorate, even when the evidence's own timestamps are
        // back-dated to on/before the open (legal under ADR-0022 §3). Before the
        // position pin, `grace_electorate(db, founders, voting_ends_at)` read the
        // electorate by wall-clock time and would silently grow a concluded quorum.
        let db = fresh_db();
        // Four established members (past bootstrap grace); the minimum a published
        // statute needs (author + three co-signers). Kept small: the reputation
        // anchoring check is costly, so a bigger electorate only slows the test.
        let (members, proposal) = published_statute(&db, 4);

        let close = proposal.voting_ends_at;
        let before = tally(&db, &proposal.proposal_id, close + 1)
            .unwrap()
            .eligible_voters;
        assert_eq!(before, 4);

        // After the proposal opened, seed a fifth established member — real
        // standing plus an anchoring vouch — all admitted now, timestamped at or
        // before the open instant (a time-pin at the open would have counted them).
        let newcomer = Keypair::generate();
        establish_newcomer(&db, &test_station(), &newcomer, &members[0], NOW);

        // Time-based, the community now has a fifth established member...
        assert_eq!(
            rrn_reputation::staking::established_member_count(
                &db,
                close + 1,
                &test_station().public_key()
            )
            .unwrap(),
            5
        );
        // ...but the proposal's electorate, pinned at its OPEN log position, is
        // unchanged: nothing admitted after the proposal opened can pack it.
        let after = tally(&db, &proposal.proposal_id, close + 1)
            .unwrap()
            .eligible_voters;
        assert_eq!(
            after, 4,
            "back-dated evidence admitted after open must not change a concluded electorate"
        );
    }

    #[test]
    fn quorum_shortfall_fails_even_with_unanimous_yes() {
        let db = fresh_db();
        // Ten members but only two vote — 20% turnout, under the 30% quorum.
        let (members, proposal) = published_statute(&db, 10);
        let mut log = AppendLog::new(&db);

        append_vote(
            &mut log,
            vote(&members[0], &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap();
        append_vote(
            &mut log,
            vote(&members[1], &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap();

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert_eq!(t.eligible_voters, 10);
        assert!(!t.quorum_met);
        assert!(t.approval_met); // 2/2 yes clears approval on its own
        assert_eq!(t.outcome, Some(ProposalOutcome::Failed));
    }

    #[test]
    fn approval_shortfall_fails_even_with_quorum() {
        let db = fresh_db();
        // Four members, all vote: 1 yes, 3 no. Full turnout, approval 25% < 50%.
        let (members, proposal) = published_statute(&db, 4);
        let mut log = AppendLog::new(&db);

        append_vote(
            &mut log,
            vote(&members[0], &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap();
        for m in &members[1..4] {
            append_vote(&mut log, vote(m, &proposal, VoteChoice::No, NOW), &db, NOW).unwrap();
        }

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert!(t.quorum_met);
        assert!(!t.approval_met);
        assert_eq!(t.outcome, Some(ProposalOutcome::Failed));
    }

    #[test]
    fn abstentions_count_toward_quorum_but_not_approval() {
        let db = fresh_db();
        // Four members: 2 yes, 0 no, 2 abstain. Approval 2/2 = 100%; abstain lifts
        // turnout to 100% but is excluded from the yes/no ratio.
        let (members, proposal) = published_statute(&db, 4);
        let mut log = AppendLog::new(&db);

        append_vote(
            &mut log,
            vote(&members[0], &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap();
        append_vote(
            &mut log,
            vote(&members[1], &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap();
        append_vote(
            &mut log,
            vote(&members[2], &proposal, VoteChoice::Abstain, NOW),
            &db,
            NOW,
        )
        .unwrap();
        append_vote(
            &mut log,
            vote(&members[3], &proposal, VoteChoice::Abstain, NOW),
            &db,
            NOW,
        )
        .unwrap();

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert_eq!(t.abstain_count, 2);
        assert!(t.quorum_met);
        assert!(t.approval_met);
        assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
    }

    #[test]
    fn a_vote_of_only_abstentions_approves_nothing() {
        let db = fresh_db();
        let (members, proposal) = published_statute(&db, 4);
        let mut log = AppendLog::new(&db);

        for m in &members[0..4] {
            append_vote(
                &mut log,
                vote(m, &proposal, VoteChoice::Abstain, NOW),
                &db,
                NOW,
            )
            .unwrap();
        }

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert!(t.quorum_met); // full turnout
        assert!(!t.approval_met); // no decisive votes → not approved
        assert_eq!(t.outcome, Some(ProposalOutcome::Failed));
    }

    // --- Outcome timing ------------------------------------------------------

    #[test]
    fn outcome_is_none_while_voting_is_open_but_counts_are_live() {
        let db = fresh_db();
        let (members, proposal) = published_statute(&db, 4);
        let mut log = AppendLog::new(&db);

        append_vote(
            &mut log,
            vote(&members[0], &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap();

        // Mid-window: live counts, no settled outcome yet.
        let t = tally(&db, &proposal.proposal_id, NOW + 1).unwrap();
        assert_eq!(t.yes_count, 1);
        assert_eq!(t.outcome, None);
    }

    #[test]
    fn outcome_is_stable_after_the_close_even_as_the_community_grows() {
        let db = fresh_db();
        let (members, proposal) = published_statute(&db, 4);
        let mut log = AppendLog::new(&db);

        for m in &members[0..3] {
            append_vote(&mut log, vote(m, &proposal, VoteChoice::Yes, NOW), &db, NOW).unwrap();
        }

        let closed = proposal.voting_ends_at + 1;
        let before = tally(&db, &proposal.proposal_id, closed).unwrap();
        assert_eq!(before.eligible_voters, 4);
        assert_eq!(before.outcome, Some(ProposalOutcome::Passed));

        // New members join *after* the close. They must not dilute the settled
        // quorum: eligibility is pinned at voting_ends_at, so the count stays 4
        // rather than growing to 8.
        let later = proposal.voting_ends_at + MONTH;
        establish_members(&db, &test_station(), 4, later);

        let after = tally(&db, &proposal.proposal_id, later + 1).unwrap();
        assert_eq!(after.eligible_voters, before.eligible_voters);
        assert_eq!(after.outcome, before.outcome);
    }

    #[test]
    fn two_replicas_replaying_the_same_log_agree_on_outcome_and_electorate() {
        // Replica agreement: a replica that admits the whole chain *late* — every
        // entry re-stamped with a `created_at` well past the voting close — must
        // reach the same window, outcome, and electorate as the station that
        // admitted them in real time. Before windows/eligibility were read from the
        // station attestation (its `admitted_at`) and pinned by log *position*, the
        // late replica re-stamped `created_at` past the close, so `votes()` dropped
        // every ballot and `find_proposal` mis-pinned the electorate — two replicas
        // of one chain disagreed on the result. This is the regression that a
        // one-replica test cannot see.
        let db1 = fresh_db();
        let (members, proposal) = published_statute(&db1, 4);
        let mut log1 = AppendLog::new(&db1);
        for m in &members[0..3] {
            append_vote(
                &mut log1,
                vote(m, &proposal, VoteChoice::Yes, NOW),
                &db1,
                NOW,
            )
            .unwrap();
        }
        append_vote(
            &mut log1,
            vote(&members[3], &proposal, VoteChoice::No, NOW),
            &db1,
            NOW,
        )
        .unwrap();

        let close = proposal.voting_ends_at;
        let t1 = tally(&db1, &proposal.proposal_id, close + 1).unwrap();
        assert_eq!(t1.outcome, Some(ProposalOutcome::Passed));
        assert_eq!(t1.eligible_voters, 4);

        // Second replica: replay every payload verbatim, but admit them all long
        // after the window closed (a partition that healed 100 months late). Each
        // entry's `created_at` is re-stamped to `late`; only the signed payloads —
        // including the station's window attestation and its `admitted_at` — carry
        // over unchanged.
        let late = close + 100 * MONTH;
        let db2 = fresh_db();
        {
            let src = AppendLog::new(&db1);
            let mut dst = AppendLog::new(&db2);
            for entry in src.iter_from(1) {
                dst.append_raw(entry.unwrap().payload, late).unwrap();
            }
        }

        let t2 = tally(&db2, &proposal.proposal_id, late + 1).unwrap();
        assert_eq!(
            t2.outcome, t1.outcome,
            "a late-syncing replica must agree on the outcome"
        );
        assert_eq!(
            t2.eligible_voters, t1.eligible_voters,
            "and on the pinned electorate"
        );
        assert_eq!(
            (t2.yes_count, t2.no_count, t2.abstain_count),
            (t1.yes_count, t1.no_count, t1.abstain_count),
            "and on every counted ballot"
        );
    }

    // --- Kind-specific thresholds --------------------------------------------

    #[test]
    fn a_charter_amendment_answers_to_the_higher_amendment_bars() {
        let db = fresh_db();
        let members = establish_members(&db, &test_station(), 4, NOW);
        publish_charter(&db, &members);
        let author = members[0].clone();
        let mut log = AppendLog::new(&db);

        let genesis = Charter {
            founders: members.iter().map(addr).collect(),
            ..test_charter_body()
        };
        let mut next = genesis.clone();
        next.version = 2;
        next.previous_hash = Some(genesis.hash());
        let amendment = with_window(
            Proposal::new(
                addr(&author),
                "Amend the charter".into(),
                "Raise the workshop budget.".into(),
                ProposalKind::CharterAmendment { new_charter: next },
                NOW,
            )
            .unwrap(),
            NOW,
        );
        append_proposal(
            &mut log,
            SignedPayload::sign(amendment.clone(), &author),
            &db,
            &test_station(),
            &genesis,
            NOW,
        )
        .unwrap();
        for c in &members[1..4] {
            append_cosign(&mut log, cosign(c, &amendment, NOW), &db, NOW).unwrap();
        }

        // 3 yes, 1 no = 75% approval. The 50% statute bar would pass this; the 75%
        // charter bar it must meet exactly does too, and quorum (100%) clears 50%.
        for m in &members[0..3] {
            append_vote(
                &mut log,
                vote(m, &amendment, VoteChoice::Yes, NOW),
                &db,
                NOW,
            )
            .unwrap();
        }
        append_vote(
            &mut log,
            vote(&members[3], &amendment, VoteChoice::No, NOW),
            &db,
            NOW,
        )
        .unwrap();

        let t = tally(&db, &amendment.proposal_id, amendment.voting_ends_at + 1).unwrap();
        assert!(t.approval_met); // 3/4 = 75% ≥ 75%
        assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
    }

    // --- Bootstrap grace (ADR-0015) ------------------------------------------

    #[test]
    fn grace_lets_founders_govern_before_anyone_is_established() {
        let db = fresh_db();
        // Four founders, none with any earned standing — a brand-new community
        // squarely in bootstrap grace.
        let founders: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
        let station = Keypair::generate();
        publish_charter(&db, &founders);
        assert_eq!(
            rrn_reputation::staking::established_member_count(&db, NOW, &station.public_key())
                .unwrap(),
            0
        );

        // A founder authors a statute and three others co-sign it to publication —
        // all below the Member band, allowed only because grace seats the founders.
        let author = founders[0].clone();
        let mut log = AppendLog::new(&db);
        let proposal = statute(&author, NOW);
        propose(
            &mut log,
            SignedPayload::sign(proposal.clone(), &author),
            &db,
            NOW,
        )
        .unwrap();
        for c in &founders[1..4] {
            append_cosign(&mut log, cosign(c, &proposal, NOW), &db, NOW).unwrap();
        }

        // The founders vote: 3 yes, 1 no.
        for m in &founders[0..3] {
            append_vote(&mut log, vote(m, &proposal, VoteChoice::Yes, NOW), &db, NOW).unwrap();
        }
        append_vote(
            &mut log,
            vote(&founders[3], &proposal, VoteChoice::No, NOW),
            &db,
            NOW,
        )
        .unwrap();

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        // The electorate is the four founders, and the statute carries.
        assert_eq!(t.eligible_voters, 4);
        assert!(t.quorum_met);
        assert!(t.approval_met); // 3/4 = 75% ≥ 50%
        assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
    }

    #[test]
    fn grace_does_not_seat_a_non_founder_below_the_band() {
        let db = fresh_db();
        let founders: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
        publish_charter(&db, &founders);

        let author = founders[0].clone();
        let mut log = AppendLog::new(&db);
        let proposal = statute(&author, NOW);
        propose(
            &mut log,
            SignedPayload::sign(proposal.clone(), &author),
            &db,
            NOW,
        )
        .unwrap();
        for c in &founders[1..4] {
            append_cosign(&mut log, cosign(c, &proposal, NOW), &db, NOW).unwrap();
        }

        // An outsider — paired, perhaps, but neither established nor a founder —
        // is refused even during grace: pairing is not membership.
        let outsider = Keypair::generate();
        let err = append_vote(
            &mut log,
            vote(&outsider, &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(err, VoteError::VoterNotEstablished { .. }));

        // Their ballot is not believed on replay either.
        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert_eq!(t.yes_count, 0);
    }

    #[test]
    fn grace_clamps_the_cosign_bar_for_a_two_founder_community() {
        let db = fresh_db();
        // Two founders — short of the default three co-signers, so without the
        // clamp a proposal could never publish.
        let founders: Vec<Keypair> = (0..2).map(|_| Keypair::generate()).collect();
        publish_charter(&db, &founders);

        let author = founders[0].clone();
        let mut log = AppendLog::new(&db);
        let proposal = statute(&author, NOW);
        propose(
            &mut log,
            SignedPayload::sign(proposal.clone(), &author),
            &db,
            NOW,
        )
        .unwrap();

        // Before any co-sign, the clamped bar is min(3, 2−1) = 1, so a ballot does
        // not yet count — the proposal has not published.
        append_vote(
            &mut log,
            vote(&author, &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap_err();

        // The one other founder co-signs, meeting the clamped bar.
        append_cosign(&mut log, cosign(&founders[1], &proposal, NOW), &db, NOW).unwrap();
        for m in &founders {
            append_vote(&mut log, vote(m, &proposal, VoteChoice::Yes, NOW), &db, NOW).unwrap();
        }

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert_eq!(t.eligible_voters, 2);
        assert!(t.quorum_met);
        assert!(t.approval_met);
        assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
    }

    #[test]
    fn grace_lets_a_solo_founder_publish_without_cosigners() {
        let db = fresh_db();
        let founder = Keypair::generate();
        publish_charter(&db, std::slice::from_ref(&founder));

        let mut log = AppendLog::new(&db);
        let proposal = statute(&founder, NOW);
        propose(
            &mut log,
            SignedPayload::sign(proposal.clone(), &founder),
            &db,
            NOW,
        )
        .unwrap();

        // The clamp is min(3, 1−1) = 0: a lone founder publishes with no co-signers
        // and can carry a statute alone.
        append_vote(
            &mut log,
            vote(&founder, &proposal, VoteChoice::Yes, NOW),
            &db,
            NOW,
        )
        .unwrap();

        let t = tally(&db, &proposal.proposal_id, proposal.voting_ends_at + 1).unwrap();
        assert_eq!(t.eligible_voters, 1);
        assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
    }

    // --- Errors --------------------------------------------------------------

    #[test]
    fn tallying_an_unknown_proposal_is_an_error() {
        let db = fresh_db();
        let members = establish_members(&db, &test_station(), 2, NOW);
        publish_charter(&db, &members);
        let phantom = statute(&members[0], NOW);

        let err = tally(&db, &phantom.proposal_id, NOW).unwrap_err();
        assert!(matches!(err, TallyError::UnknownProposal(_)));
    }

    #[test]
    fn tallying_without_a_published_charter_is_an_error() {
        let db = fresh_db();
        // Members and a proposal, but no Charter on the log.
        let members = establish_members(&db, &test_station(), 4, NOW);
        let author = members[0].clone();
        let mut log = AppendLog::new(&db);
        let proposal = statute(&author, NOW);
        propose(
            &mut log,
            SignedPayload::sign(proposal.clone(), &author),
            &db,
            NOW,
        )
        .unwrap();
        for c in &members[1..4] {
            append_cosign(&mut log, cosign(c, &proposal, NOW), &db, NOW).unwrap();
        }

        let err = tally(&db, &proposal.proposal_id, NOW).unwrap_err();
        assert!(matches!(err, TallyError::NoCharter));
    }
}
