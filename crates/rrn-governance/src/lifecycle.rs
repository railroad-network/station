//! Lifecycle — carrying a passed proposal the last step, from decided to in force.
//!
//! Deliberation, voting, and the tally are read models over the log: they *observe*
//! where a proposal stands. Enactment is the one step that *writes* — the community
//! having decided, the station records that the decision now takes effect. A
//! non-emergency measure waits out its implementation delay first; an emergency
//! takes effect the moment it passes (its higher approval bar, not a shorter delay,
//! is what guarded the haste).
//!
//! [`enact_due`] is the sweep behind that step — the governance analogue of the
//! settlement sweep. Run periodically by the station, it finds every passed
//! proposal whose implementation time has arrived and is not yet enacted, and
//! appends a station-signed [`ProposalImplemented`](crate::statute::ProposalImplemented)
//! for each (via the guarded [`record_implementation`]). It is idempotent: a
//! proposal already enacted is skipped, so re-running after downtime catches up
//! what came due without re-enacting what did not.

use rrn_crypto::keypair::Keypair;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::derive::{ConcludedMemo, GovernanceState};
use crate::proposal::{Proposal, ProposalError, ProposalId};
use crate::statute::record_implementation;

/// Enacts every proposal that has passed and come due as of `now`, appending a
/// station-signed enactment record for each. Returns the ids enacted this pass.
///
/// The sweep visits only [`GovernanceState::due_for_enactment`]: concluded,
/// passed, `now >= implementation_at`, and not yet enacted. Each goes through the
/// guarded [`record_implementation`]; one it refuses (a lost race, a frozen
/// charter) is left for a later tick. With no Charter published nothing is due.
pub fn enact_due(
    db: &Database,
    station: &Keypair,
    now: i64,
) -> Result<Vec<ProposalId>, LifecycleError> {
    let due = GovernanceState::derive(db, &station.public_key())?.due_for_enactment(now)?;
    Ok(enact(db, station, now, due))
}

/// [`enact_due`] on a writer that keeps a [`ConcludedMemo`] across sweeps, so a
/// sweep derives only the proposals still open.
pub fn enact_due_with(
    db: &Database,
    station: &Keypair,
    now: i64,
    memo: &mut ConcludedMemo,
) -> Result<Vec<ProposalId>, LifecycleError> {
    let due = GovernanceState::derive_with(db, &station.public_key(), now, memo)?
        .due_for_enactment(now)?;
    Ok(enact(db, station, now, due))
}

fn enact(db: &Database, station: &Keypair, now: i64, due: Vec<Proposal>) -> Vec<ProposalId> {
    let mut log = AppendLog::new(db);
    due.into_iter()
        .filter(|p| record_implementation(&mut log, db, station, p, now).is_ok())
        .map(|p| p.proposal_id)
        .collect()
}

/// A reason the enactment sweep could not run to completion.
#[derive(thiserror::Error, Debug)]
pub enum LifecycleError {
    /// The set of authorized proposals could not be read from the log.
    #[error("proposal: {0}")]
    Proposal(#[from] ProposalError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charter::{
        create_charter, AmendmentRules, Charter, CharterParams, GovernanceStructure,
    };
    use crate::proposal::{append_proposal, Proposal, ProposalCosign, ProposalKind};
    use crate::statute::{record_implementation, StatuteError};
    use crate::tally::ProposalOutcome;
    use crate::vote::{SignedVote, Vote, VoteChoice};
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::signed::SignedPayload;
    use rrn_identity::address::Address;
    use rrn_reputation::testutil::establish_members;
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

    fn charter_body(version: u32, previous_hash: Option<rrn_crypto::hash::Hash>) -> Charter {
        Charter {
            version,
            community_id: "commons".into(),
            founding_principles: vec![],
            rights_floor: vec![],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            created_at: 0,
            founders: vec![],
            previous_hash,
        }
    }

    /// Publishes the founder-signed genesis (v1) Charter and returns its hash.
    fn publish_genesis(db: &Database, founders: &[Keypair]) -> rrn_crypto::hash::Hash {
        let body = charter_body(1, None);
        let params = CharterParams {
            version: body.version,
            community_id: body.community_id.clone(),
            founding_principles: body.founding_principles.clone(),
            rights_floor: body.rights_floor.clone(),
            governance_structure: body.governance_structure.clone(),
            amendment_rules: body.amendment_rules.clone(),
            founders: founders.iter().map(addr).collect(),
            created_at: body.created_at,
            previous_hash: body.previous_hash,
        };
        let signed = create_charter(params, founders).unwrap();
        let hash = signed.charter_hash();
        let mut log = AppendLog::new(db);
        log.append(SignedPayload::sign(signed, &founders[0]), 0)
            .unwrap();
        hash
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

    fn declare_emergency(db: &Database, members: &[Keypair], at: i64) {
        use crate::emergency::{
            append_cosign, append_declaration, EmergencyCosign, EmergencyDeclaration,
        };
        let declaration = EmergencyDeclaration {
            community_id: "commons".into(),
            author: addr(&members[0]),
            reason: "flood".into(),
            scope: "workshop".into(),
            duration_secs: 72 * 3600,
            stated_renewal_index: 0,
            previous_declaration_hash: None,
            created_at: at,
        };
        let hash = declaration.hash();
        let mut log = AppendLog::new(db);
        let station = test_station();
        append_declaration(
            &mut log,
            SignedPayload::sign(declaration, &members[0]),
            db,
            &station,
            at,
        )
        .unwrap();
        for member in &members[1..3] {
            let cosign = EmergencyCosign {
                declaration_hash: hash,
                signer: addr(member),
            };
            append_cosign(
                &mut log,
                SignedPayload::sign(cosign, member),
                db,
                &station,
                at,
            )
            .unwrap();
        }
    }

    /// Files `proposal` (author = members[0], co-signed by members[1..4]) and has
    /// every member cast `choice`. Leaves it published with ballots in.
    fn file_and_vote(db: &Database, members: &[Keypair], proposal: &Proposal, choice: VoteChoice) {
        let mut log = AppendLog::new(db);
        propose(
            &mut log,
            SignedPayload::sign(proposal.clone(), &members[0]),
            db,
            NOW,
        )
        .unwrap();
        for c in &members[1..4] {
            append_cosign(&mut log, cosign(c, proposal, NOW), db, NOW).unwrap();
        }
        for m in members {
            append_vote(&mut log, vote(m, proposal, choice, NOW), db, NOW).unwrap();
        }
    }

    fn statute(author: &Keypair, charter: &Charter) -> Proposal {
        let p = Proposal::new(
            addr(author),
            "Quiet hours in the workshop".into(),
            "No power tools after 9pm.".into(),
            ProposalKind::Statute,
            NOW,
        )
        .unwrap();
        with_window(p, charter, NOW)
    }

    /// Populates a built proposal's window cache to match the station attestation
    /// (tests append at `at`, so admitted_at == at).
    fn with_window(mut p: Proposal, charter: &Charter, at: i64) -> Proposal {
        let (v, i) = crate::window::window_for(charter, &p.kind, at);
        p.voting_ends_at = v;
        p.implementation_at = i;
        p
    }

    fn propose(
        log: &mut AppendLog,
        signed: crate::proposal::SignedProposal,
        db: &Database,
        at: i64,
    ) -> Result<rrn_storage::log::LogEntry, crate::proposal::ProposalError> {
        let charter = effective_charter(db).unwrap().expect("a published charter");
        append_proposal(log, signed, db, &test_station(), &charter, at)
    }

    /// The fixed station key the tests' window/enactment attestations are signed by,
    /// so the reader wrappers pin against it.
    fn test_station() -> Keypair {
        Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes([0x5a; 32]))
    }

    // Wrappers injecting the fixed test-station pin, so test bodies keep
    // their pre-pin call shape.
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
    ) -> Result<rrn_storage::log::LogEntry, crate::vote::VoteError> {
        crate::vote::append_vote(log, signed, db, &test_station().public_key(), at)
    }
    fn effective_charter(db: &Database) -> Result<Option<Charter>, crate::tally::TallyError> {
        crate::tally::effective_charter(db, &test_station().public_key())
    }
    fn effective_charter_hash(
        db: &Database,
    ) -> Result<Option<rrn_crypto::hash::Hash>, crate::tally::TallyError> {
        crate::tally::effective_charter_hash(db, &test_station().public_key())
    }
    fn enacted_statutes(
        db: &Database,
        now: i64,
    ) -> Result<Vec<crate::statute::EnactedStatute>, StatuteError> {
        crate::statute::enacted_statutes(db, now, &test_station().public_key())
    }

    // --- The sweep -----------------------------------------------------------

    #[test]
    fn a_passed_statute_is_deferred_until_its_time_then_enacted() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &test_station(), 4, NOW);
        publish_genesis(&db, &members);
        let charter = charter_body(1, None);
        let proposal = statute(&members[0], &charter);
        file_and_vote(&db, &members, &proposal, VoteChoice::Yes);

        // Voting has closed and it passed, but the implementation delay has not run:
        // the sweep enacts nothing yet.
        assert!(enact_due(&db, &station, proposal.voting_ends_at + 1)
            .unwrap()
            .is_empty());
        assert!(enacted_statutes(&db, proposal.voting_ends_at + 1)
            .unwrap()
            .is_empty());

        // At implementation_at the sweep puts it into force.
        let enacted = enact_due(&db, &station, proposal.implementation_at).unwrap();
        assert_eq!(enacted, vec![proposal.proposal_id]);
        let in_force = enacted_statutes(&db, proposal.implementation_at).unwrap();
        assert_eq!(in_force.len(), 1);
        assert_eq!(in_force[0].proposal.proposal_id, proposal.proposal_id);
        assert_eq!(in_force[0].implemented_at, proposal.implementation_at);

        // Re-running is idempotent: nothing new is enacted.
        assert!(enact_due(&db, &station, proposal.implementation_at + MONTH)
            .unwrap()
            .is_empty());
        assert_eq!(
            enacted_statutes(&db, proposal.implementation_at + MONTH)
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn an_emergency_is_enacted_the_moment_it_passes() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &test_station(), 4, NOW);
        publish_genesis(&db, &members);
        declare_emergency(&db, &members, NOW);
        let measure = Proposal::new(
            addr(&members[0]),
            "Close the workshop after the flood".into(),
            "No entry until the electrics are checked.".into(),
            ProposalKind::Emergency {
                expires_at: NOW + 3 * DAY,
            },
            NOW,
        )
        .unwrap();
        file_and_vote(&db, &members, &measure, VoteChoice::Yes);
        let emergency = crate::proposal::proposal_records(
            &AppendLog::new(&db),
            &measure.proposal_id,
            &db,
            &station.public_key(),
        )
        .unwrap()
        .proposal
        .unwrap();
        // An emergency takes effect the instant it passes — no implementation delay.
        assert_eq!(emergency.implementation_at, emergency.voting_ends_at);

        // The first sweep after the window closes enacts it immediately.
        let enacted = enact_due(&db, &station, emergency.voting_ends_at + 1).unwrap();
        assert_eq!(enacted, vec![emergency.proposal_id]);
    }

    #[test]
    fn a_failed_proposal_is_never_enacted() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &test_station(), 4, NOW);
        publish_genesis(&db, &members);
        let charter = charter_body(1, None);
        let proposal = statute(&members[0], &charter);
        // Everyone votes No: it fails approval.
        file_and_vote(&db, &members, &proposal, VoteChoice::No);

        assert!(enact_due(&db, &station, proposal.implementation_at + MONTH)
            .unwrap()
            .is_empty());
        assert!(enacted_statutes(&db, proposal.implementation_at + MONTH)
            .unwrap()
            .is_empty());

        // And the guard refuses a direct attempt.
        let mut log = AppendLog::new(&db);
        let err = record_implementation(
            &mut log,
            &db,
            &station,
            &proposal,
            proposal.implementation_at,
        )
        .unwrap_err();
        assert!(matches!(err, StatuteError::NotPassed(_)));
    }

    #[test]
    fn the_guard_refuses_an_early_enactment() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &test_station(), 4, NOW);
        publish_genesis(&db, &members);
        let charter = charter_body(1, None);
        let proposal = statute(&members[0], &charter);
        file_and_vote(&db, &members, &proposal, VoteChoice::Yes);

        let mut log = AppendLog::new(&db);
        let err = record_implementation(
            &mut log,
            &db,
            &station,
            &proposal,
            proposal.voting_ends_at + 1,
        )
        .unwrap_err();
        assert!(matches!(err, StatuteError::NotYetDue { .. }));
    }

    // --- Charter amendment supersession (ADR-0012 § 4) -----------------------

    #[test]
    fn an_enacted_amendment_supersedes_the_charter() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &test_station(), 4, NOW);
        let v1_hash = publish_genesis(&db, &members);
        let v1 = charter_body(1, None);

        // A v2 that chains to v1.
        let v2 = Charter {
            founders: members.iter().map(addr).collect(),
            ..charter_body(2, Some(v1_hash))
        };
        let v2_hash = v2.hash();
        let amendment = with_window(
            Proposal::new(
                addr(&members[0]),
                "Raise the workshop budget".into(),
                "Version 2 of the charter.".into(),
                ProposalKind::CharterAmendment {
                    new_charter: v2.clone(),
                },
                NOW,
            )
            .unwrap(),
            &v1,
            NOW,
        );
        // Unanimous yes clears the 75% charter-amendment approval bar.
        file_and_vote(&db, &members, &amendment, VoteChoice::Yes);

        // Before enactment the effective charter is still v1.
        assert_eq!(effective_charter(&db).unwrap().unwrap().version, 1);
        assert_eq!(effective_charter_hash(&db).unwrap(), Some(v1_hash));

        // The sweep enacts it once its implementation time arrives...
        let enacted = enact_due(&db, &station, amendment.implementation_at).unwrap();
        assert_eq!(enacted, vec![amendment.proposal_id]);

        // ...and now the effective charter is v2.
        let effective = effective_charter(&db).unwrap().unwrap();
        assert_eq!(effective.version, 2);
        assert_eq!(effective_charter_hash(&db).unwrap(), Some(v2_hash));
    }

    #[test]
    fn a_failed_amendment_does_not_supersede_even_if_a_record_is_forged() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &test_station(), 4, NOW);
        let v1_hash = publish_genesis(&db, &members);
        let v1 = charter_body(1, None);

        let v2 = Charter {
            founders: members.iter().map(addr).collect(),
            ..charter_body(2, Some(v1_hash))
        };
        let amendment = with_window(
            Proposal::new(
                addr(&members[0]),
                "A rejected amendment".into(),
                "Version 2 nobody wanted.".into(),
                ProposalKind::CharterAmendment { new_charter: v2 },
                NOW,
            )
            .unwrap(),
            &v1,
            NOW,
        );
        // It fails: everyone votes No.
        file_and_vote(&db, &members, &amendment, VoteChoice::No);

        // Forge an enactment record for the failed amendment, exactly as a
        // gossiped entry could carry one — bypassing the guard.
        {
            let mut log = AppendLog::new(&db);
            log.append(
                SignedPayload::sign(
                    crate::statute::ProposalImplemented {
                        proposal_id: amendment.proposal_id,
                        implemented_at: amendment.implementation_at,
                    },
                    &station,
                ),
                0,
            )
            .unwrap();
        }

        // The effective charter re-derives passage and refuses to advance.
        assert_eq!(effective_charter(&db).unwrap().unwrap().version, 1);
        // And the statutes view drops the illegitimate record.
        assert!(enacted_statutes(&db, amendment.implementation_at)
            .unwrap()
            .is_empty());
    }

    const DAY: i64 = 86_400;
    use VoteChoice::{No, Yes};
    const SIXTY_PERCENT_YES: [VoteChoice; 5] = [Yes, Yes, Yes, No, No];

    fn genesis_body(founders: &[Keypair], governance_structure: GovernanceStructure) -> Charter {
        Charter {
            governance_structure,
            founders: founders.iter().map(addr).collect(),
            ..charter_body(1, None)
        }
    }

    fn publish(db: &Database, founders: &[Keypair], body: &Charter) {
        let params = CharterParams {
            version: body.version,
            community_id: body.community_id.clone(),
            founding_principles: body.founding_principles.clone(),
            rights_floor: body.rights_floor.clone(),
            governance_structure: body.governance_structure.clone(),
            amendment_rules: body.amendment_rules.clone(),
            founders: body.founders.clone(),
            created_at: body.created_at,
            previous_hash: body.previous_hash,
        };
        let signed = create_charter(params, founders).unwrap();
        assert_eq!(signed.charter_hash(), body.hash());
        AppendLog::new(db)
            .append(SignedPayload::sign(signed, &founders[0]), 0)
            .unwrap();
    }

    fn amend(prior: &Charter, edit: impl FnOnce(&mut Charter)) -> Charter {
        let mut next = prior.clone();
        next.version = prior.version + 1;
        next.previous_hash = Some(prior.hash());
        edit(&mut next);
        next
    }

    fn proposal_at(
        author: &Keypair,
        title: &str,
        kind: ProposalKind,
        governing: &Charter,
        at: i64,
    ) -> Proposal {
        let p = Proposal::new(addr(author), title.into(), "Details.".into(), kind, at).unwrap();
        with_window(p, governing, at)
    }

    /// Appends a measure and its ordinary window with no admission guard, as a
    /// log holds one from before a measure needed an emergency (ADR-0056).
    fn append_as_an_old_log_holds_it(
        db: &Database,
        author: &Keypair,
        measure: &Proposal,
        governing: &Charter,
    ) {
        let mut log = AppendLog::new(db);
        let entry = log
            .append(SignedPayload::sign(measure.clone(), author), NOW)
            .unwrap();
        let window = crate::window::build_window(
            &test_station(),
            measure.proposal_id,
            &measure.kind,
            governing,
            entry.created_at,
            None,
        );
        log.append(window, NOW).unwrap();
    }

    fn cosign_and_vote(
        db: &Database,
        members: &[Keypair],
        proposal: &Proposal,
        at: i64,
        choices: &[VoteChoice],
    ) {
        let mut log = AppendLog::new(db);
        for c in &members[1..4] {
            append_cosign(&mut log, cosign(c, proposal, at), db, at).unwrap();
        }
        for (m, choice) in members.iter().zip(choices) {
            append_vote(&mut log, vote(m, proposal, *choice, at), db, at).unwrap();
        }
    }

    fn file_at(
        db: &Database,
        members: &[Keypair],
        proposal: &Proposal,
        governing: &Charter,
        at: i64,
        choices: &[VoteChoice],
    ) {
        append_proposal(
            &mut AppendLog::new(db),
            SignedPayload::sign(proposal.clone(), &members[0]),
            db,
            &test_station(),
            governing,
            at,
        )
        .unwrap();
        cosign_and_vote(db, members, proposal, at, choices);
    }

    fn tally_at(db: &Database, proposal: &Proposal, now: i64) -> crate::tally::VoteTally {
        crate::tally::tally(db, &proposal.proposal_id, now, &test_station().public_key()).unwrap()
    }

    fn enacted_ids(db: &Database, now: i64) -> Vec<ProposalId> {
        enacted_statutes(db, now)
            .unwrap()
            .into_iter()
            .map(|s| s.proposal.proposal_id)
            .collect()
    }

    #[test]
    fn a_failed_statute_is_not_enacted_after_the_bar_is_lowered() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(
            &members,
            GovernanceStructure {
                statute_approval_pct: 75,
                ..GovernanceStructure::default()
            },
        );
        publish(&db, &members, &v1);

        let statute = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        file_at(&db, &members, &statute, &v1, NOW, &SIXTY_PERCENT_YES);
        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 50);
        let amendment = proposal_at(
            &members[0],
            "Lower the statute bar",
            ProposalKind::CharterAmendment { new_charter: v2 },
            &v1,
            NOW,
        );
        file_at(&db, &members, &amendment, &v1, NOW, &[Yes; 5]);

        assert_eq!(
            enact_due(&db, &station, amendment.implementation_at).unwrap(),
            vec![amendment.proposal_id]
        );
        assert_eq!(
            effective_charter(&db)
                .unwrap()
                .unwrap()
                .governance_structure
                .statute_approval_pct,
            50
        );

        let later = amendment.implementation_at + MONTH;
        assert!(
            !enact_due(&db, &station, later)
                .unwrap()
                .contains(&statute.proposal_id),
            "a lowered bar must not enact a statute that already failed"
        );
        assert!(!enacted_ids(&db, later).contains(&statute.proposal_id));
        assert_eq!(
            tally_at(&db, &statute, later).outcome,
            Some(ProposalOutcome::Failed)
        );
    }

    #[test]
    fn raising_the_bar_does_not_remove_an_enacted_statute() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let statute = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        file_at(&db, &members, &statute, &v1, NOW, &SIXTY_PERCENT_YES);
        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let amendment = proposal_at(
            &members[0],
            "Raise the statute bar",
            ProposalKind::CharterAmendment { new_charter: v2 },
            &v1,
            NOW,
        );
        file_at(&db, &members, &amendment, &v1, NOW, &[Yes; 5]);

        assert_eq!(
            enact_due(&db, &station, statute.implementation_at).unwrap(),
            vec![statute.proposal_id]
        );
        assert_eq!(
            enact_due(&db, &station, amendment.implementation_at).unwrap(),
            vec![amendment.proposal_id]
        );
        assert_eq!(
            effective_charter(&db)
                .unwrap()
                .unwrap()
                .governance_structure
                .statute_approval_pct,
            75
        );
        assert!(
            enacted_ids(&db, amendment.implementation_at + MONTH).contains(&statute.proposal_id),
            "a raised bar must not remove a statute enacted under the old one"
        );
    }

    #[test]
    fn a_statute_open_across_an_amendment_is_judged_under_the_charter_at_its_open() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let amendment = proposal_at(
            &members[0],
            "Raise the statute bar",
            ProposalKind::CharterAmendment { new_charter: v2 },
            &v1,
            NOW,
        );
        file_at(&db, &members, &amendment, &v1, NOW, &[Yes; 5]);

        let opened = amendment.implementation_at - 4 * DAY;
        let statute = proposal_at(
            &members[0],
            "Quiet hours",
            ProposalKind::Statute,
            &v1,
            opened,
        );
        file_at(&db, &members, &statute, &v1, opened, &SIXTY_PERCENT_YES);
        assert!(statute.voting_ends_at > amendment.implementation_at);
        assert_eq!(
            enact_due(&db, &station, amendment.implementation_at).unwrap(),
            vec![amendment.proposal_id]
        );

        assert_eq!(
            tally_at(&db, &statute, statute.voting_ends_at + 1).outcome,
            Some(ProposalOutcome::Passed),
            "60% clears the 50% bar in force when the statute opened"
        );
        let open_seq = crate::proposal::proposal_records(
            &AppendLog::new(&db),
            &statute.proposal_id,
            &db,
            &station.public_key(),
        )
        .unwrap()
        .open_seq;
        assert_eq!(
            crate::tally::charter_at(&db, open_seq, &station.public_key()).unwrap(),
            Some(v1)
        );
    }

    #[test]
    fn an_amendment_under_a_zero_delay_charter_takes_effect() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let v2 = amend(&v1, |c| {
            c.governance_structure.implementation_delay_days = 0
        });
        let to_v2 = proposal_at(
            &members[0],
            "No implementation delay",
            ProposalKind::CharterAmendment {
                new_charter: v2.clone(),
            },
            &v1,
            NOW,
        );
        file_at(&db, &members, &to_v2, &v1, NOW, &[Yes; 5]);
        assert_eq!(
            enact_due(&db, &station, to_v2.implementation_at).unwrap(),
            vec![to_v2.proposal_id]
        );
        assert_eq!(effective_charter(&db).unwrap().unwrap(), v2);

        let v3 = amend(&v2, |c| c.rights_floor = vec!["exit".into()]);
        let opened = to_v2.implementation_at + DAY;
        let to_v3 = proposal_at(
            &members[0],
            "Guarantee exit",
            ProposalKind::CharterAmendment {
                new_charter: v3.clone(),
            },
            &v2,
            opened,
        );
        assert_eq!(to_v3.implementation_at, to_v3.voting_ends_at);
        file_at(&db, &members, &to_v3, &v2, opened, &[Yes; 5]);
        assert_eq!(
            enact_due(&db, &station, to_v3.voting_ends_at + 1).unwrap(),
            vec![to_v3.proposal_id]
        );

        assert_eq!(
            effective_charter(&db).unwrap().unwrap(),
            v3,
            "an amendment enacted under a zero-delay charter takes effect"
        );
    }

    #[test]
    fn an_amendment_that_changes_the_founders_never_takes_effect() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let v2 = amend(&v1, |c| c.founders.truncate(4));
        let amendment = proposal_at(
            &members[0],
            "Drop a founder",
            ProposalKind::CharterAmendment { new_charter: v2 },
            &v1,
            NOW,
        );
        log_raw(&db, &members[0], &amendment, &v1, NOW);
        cosign_and_vote(&db, &members, &amendment, NOW, &[Yes; 5]);
        assert_eq!(
            tally_at(&db, &amendment, amendment.voting_ends_at + 1).outcome,
            Some(ProposalOutcome::Passed)
        );

        assert!(
            enact_due(&db, &station, amendment.implementation_at)
                .unwrap()
                .is_empty(),
            "an amendment that changes the founders is never enacted"
        );
        let err = record_implementation(
            &mut AppendLog::new(&db),
            &db,
            &station,
            &amendment,
            amendment.implementation_at,
        )
        .unwrap_err();
        assert!(matches!(err, StatuteError::AmendmentDoesNotChain(_)));

        AppendLog::new(&db)
            .append(
                SignedPayload::sign(
                    crate::statute::ProposalImplemented {
                        proposal_id: amendment.proposal_id,
                        implemented_at: amendment.implementation_at,
                    },
                    &station,
                ),
                amendment.implementation_at,
            )
            .unwrap();
        assert_eq!(
            effective_charter(&db).unwrap().unwrap(),
            v1,
            "a station-signed enactment of it does not move the charter either"
        );
    }

    fn unvalidated(author: &Keypair, kind: ProposalKind, governing: &Charter, at: i64) -> Proposal {
        let mut p = Proposal {
            proposal_id: ProposalId(rrn_crypto::hash::Hash::from_bytes([0; 32])),
            author: addr(author),
            title: "Amend the charter".into(),
            body: "Details.".into(),
            kind,
            created_at: at,
            voting_ends_at: 0,
            implementation_at: 0,
        };
        p.proposal_id = p.compute_id();
        with_window(p, governing, at)
    }

    fn log_raw(db: &Database, author: &Keypair, proposal: &Proposal, governing: &Charter, at: i64) {
        let mut log = AppendLog::new(db);
        let entry = log
            .append(SignedPayload::sign(proposal.clone(), author), at)
            .unwrap();
        let window = crate::window::build_window(
            &test_station(),
            proposal.proposal_id,
            &proposal.kind,
            governing,
            entry.created_at,
            None,
        );
        log.append(window, at).unwrap();
    }

    #[test]
    fn append_proposal_refuses_a_bad_replacement_charter() {
        let db = fresh_db();
        let members = establish_members(&db, &test_station(), 4, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let refusal = |new_charter: Charter| {
            let p = unvalidated(
                &members[0],
                ProposalKind::CharterAmendment { new_charter },
                &v1,
                NOW,
            );
            append_proposal(
                &mut AppendLog::new(&db),
                SignedPayload::sign(p, &members[0]),
                &db,
                &test_station(),
                &v1,
                NOW,
            )
            .unwrap_err()
        };

        for bad in [0, 101] {
            let err = refusal(amend(&v1, |c| {
                c.governance_structure.statute_approval_pct = bad
            }));
            assert!(
                matches!(
                    err,
                    ProposalError::InvalidReplacementCharter(
                        crate::charter::CharterError::ParameterOutOfRange {
                            field: "statute_approval_pct",
                            ..
                        }
                    )
                ),
                "approval {bad}: {err:?}"
            );
        }
        let err = refusal(amend(&v1, |c| c.previous_hash = Some(c.hash())));
        assert!(
            matches!(err, ProposalError::AmendmentDoesNotChain { expected_version: 2, expected_previous } if expected_previous == v1.hash()),
            "{err:?}"
        );
        let err = refusal(amend(&v1, |c| c.version = 3));
        assert!(
            matches!(err, ProposalError::AmendmentDoesNotChain { .. }),
            "{err:?}"
        );
        let err = refusal(amend(&v1, |c| c.founders.reverse()));
        assert!(
            matches!(err, ProposalError::AmendmentChangesFounders),
            "{err:?}"
        );
        let err = refusal(amend(&v1, |c| c.community_id = "elsewhere".into()));
        assert!(
            matches!(err, ProposalError::AmendmentChangesCommunity),
            "{err:?}"
        );

        assert!(crate::proposal::all_proposals(
            &AppendLog::new(&db),
            &db,
            &test_station().public_key()
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn a_logged_amendment_with_an_invalid_replacement_is_skipped_on_replay() {
        let db = fresh_db();
        let members = establish_members(&db, &test_station(), 4, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let zero_bar = amend(&v1, |c| c.governance_structure.statute_approval_pct = 0);
        let p = unvalidated(
            &members[0],
            ProposalKind::CharterAmendment {
                new_charter: zero_bar,
            },
            &v1,
            NOW,
        );
        log_raw(&db, &members[0], &p, &v1, NOW);

        assert!(crate::window::window_of(
            &AppendLog::new(&db),
            &p.proposal_id,
            &test_station().public_key()
        )
        .is_some());
        assert!(crate::proposal::all_proposals(
            &AppendLog::new(&db),
            &db,
            &test_station().public_key()
        )
        .unwrap()
        .is_empty());
    }

    #[test]
    fn two_amendments_to_one_version_first_enacted_wins() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &station, 4, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let filed_first = amend(&v1, |c| c.rights_floor = vec!["exit".into()]);
        let enacted_first = amend(&v1, |c| c.rights_floor = vec!["voice".into()]);
        let a = proposal_at(
            &members[0],
            "Guarantee exit",
            ProposalKind::CharterAmendment {
                new_charter: filed_first,
            },
            &v1,
            NOW,
        );
        let b = proposal_at(
            &members[0],
            "Guarantee voice",
            ProposalKind::CharterAmendment {
                new_charter: enacted_first.clone(),
            },
            &v1,
            NOW,
        );
        file_at(&db, &members, &a, &v1, NOW, &[Yes; 4]);
        file_at(&db, &members, &b, &v1, NOW, &[Yes; 4]);
        assert_eq!(a.implementation_at, b.implementation_at);

        let due = b.implementation_at;
        record_implementation(&mut AppendLog::new(&db), &db, &station, &b, due).unwrap();
        let err =
            record_implementation(&mut AppendLog::new(&db), &db, &station, &a, due).unwrap_err();
        assert!(
            matches!(err, StatuteError::AmendmentDoesNotChain(_)),
            "{err:?}"
        );
        assert!(enact_due(&db, &station, due + MONTH).unwrap().is_empty());

        AppendLog::new(&db)
            .append(
                SignedPayload::sign(
                    crate::statute::ProposalImplemented {
                        proposal_id: a.proposal_id,
                        implemented_at: due,
                    },
                    &station,
                ),
                due,
            )
            .unwrap();
        assert_eq!(effective_charter(&db).unwrap().unwrap(), enacted_first);
        assert_eq!(enacted_ids(&db, due + MONTH), vec![b.proposal_id]);
    }

    #[test]
    fn an_enactment_logged_before_the_ballots_does_not_backdate_the_epoch() {
        let db = fresh_db();
        let station = test_station();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let amendment = proposal_at(
            &members[0],
            "Raise the statute bar",
            ProposalKind::CharterAmendment { new_charter: v2 },
            &v1,
            NOW,
        );
        append_proposal(
            &mut AppendLog::new(&db),
            SignedPayload::sign(amendment.clone(), &members[0]),
            &db,
            &station,
            &v1,
            NOW,
        )
        .unwrap();
        AppendLog::new(&db)
            .append(
                SignedPayload::sign(
                    crate::statute::ProposalImplemented {
                        proposal_id: amendment.proposal_id,
                        implemented_at: amendment.implementation_at,
                    },
                    &station,
                ),
                NOW,
            )
            .unwrap();
        let statute = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        file_at(&db, &members, &statute, &v1, NOW, &SIXTY_PERCENT_YES);
        let open_seq = crate::proposal::proposal_records(
            &AppendLog::new(&db),
            &statute.proposal_id,
            &db,
            &station.public_key(),
        )
        .unwrap()
        .open_seq;

        cosign_and_vote(&db, &members, &amendment, NOW, &[Yes; 5]);

        assert_eq!(
            crate::tally::charter_at(&db, open_seq, &station.public_key()).unwrap(),
            Some(v1.clone()),
            "ballots logged after the enactment record cannot move the epoch back"
        );
        assert_eq!(effective_charter(&db).unwrap().unwrap(), v1);
        assert_eq!(
            tally_at(&db, &statute, statute.voting_ends_at + 1).outcome,
            Some(ProposalOutcome::Passed)
        );
    }

    #[test]
    fn cosigns_logged_after_the_enactment_record_do_not_backdate_the_epoch() {
        use crate::derive::{ConcludedMemo, GovernanceState};

        let db = fresh_db();
        let station = test_station();
        let st = station.public_key();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let amendment = proposal_at(
            &members[0],
            "Raise the statute bar",
            ProposalKind::CharterAmendment { new_charter: v2 },
            &v1,
            NOW,
        );
        append_proposal(
            &mut AppendLog::new(&db),
            SignedPayload::sign(amendment.clone(), &members[0]),
            &db,
            &station,
            &v1,
            NOW,
        )
        .unwrap();
        let mut log = AppendLog::new(&db);
        for m in &members {
            log.append(vote(m, &amendment, Yes, NOW), NOW).unwrap();
        }
        log.append(
            SignedPayload::sign(
                crate::statute::ProposalImplemented {
                    proposal_id: amendment.proposal_id,
                    implemented_at: amendment.implementation_at,
                },
                &station,
            ),
            NOW,
        )
        .unwrap();
        let statute = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        file_at(&db, &members, &statute, &v1, NOW, &SIXTY_PERCENT_YES);

        let concluded = statute.voting_ends_at + 1;
        let mut memo = ConcludedMemo::default();
        GovernanceState::derive_with(&db, &st, concluded, &mut memo)
            .unwrap()
            .tally(&statute.proposal_id, concluded)
            .unwrap();
        assert_eq!(memo.len(), 1, "the concluded statute is memoized");

        let mut log = AppendLog::new(&db);
        for c in &members[1..4] {
            append_cosign(&mut log, cosign(c, &amendment, concluded), &db, concluded).unwrap();
        }

        let fresh = GovernanceState::derive(&db, &st).unwrap();
        assert_eq!(
            fresh.effective_charter().unwrap(),
            Some(v1),
            "co-signatures logged after the enactment record cannot move the epoch back"
        );
        assert_eq!(
            fresh
                .tally(&statute.proposal_id, concluded)
                .unwrap()
                .outcome,
            Some(ProposalOutcome::Passed)
        );
        let memoized = GovernanceState::derive_with(&db, &st, concluded, &mut memo).unwrap();
        assert_eq!(
            memoized.charter_timeline().unwrap(),
            fresh.charter_timeline().unwrap()
        );
        assert_eq!(
            memoized.tally(&statute.proposal_id, concluded).unwrap(),
            fresh.tally(&statute.proposal_id, concluded).unwrap(),
            "a memo derive answers as a fresh derive does"
        );
    }

    #[test]
    fn a_proposal_record_logged_after_the_enactment_record_does_not_backdate_the_epoch() {
        use crate::derive::{ConcludedMemo, GovernanceState};

        let db = fresh_db();
        let station = test_station();
        let st = station.public_key();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let amendment = proposal_at(
            &members[0],
            "Raise the statute bar",
            ProposalKind::CharterAmendment { new_charter: v2 },
            &v1,
            NOW,
        );
        let mut log = AppendLog::new(&db);
        let window = crate::window::build_window(
            &station,
            amendment.proposal_id,
            &amendment.kind,
            &v1,
            NOW,
            None,
        );
        log.append(window, NOW).unwrap();
        for c in &members[1..4] {
            log.append(cosign(c, &amendment, NOW), NOW).unwrap();
        }
        for m in &members {
            log.append(vote(m, &amendment, Yes, NOW), NOW).unwrap();
        }
        log.append(
            SignedPayload::sign(
                crate::statute::ProposalImplemented {
                    proposal_id: amendment.proposal_id,
                    implemented_at: amendment.implementation_at,
                },
                &station,
            ),
            NOW,
        )
        .unwrap();
        let statute = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        file_at(&db, &members, &statute, &v1, NOW, &SIXTY_PERCENT_YES);

        let concluded = statute.voting_ends_at + 1;
        let mut memo = ConcludedMemo::default();
        GovernanceState::derive_with(&db, &st, concluded, &mut memo)
            .unwrap()
            .tally(&statute.proposal_id, concluded)
            .unwrap();
        assert_eq!(memo.len(), 1, "the concluded statute is memoized");

        AppendLog::new(&db)
            .append(SignedPayload::sign(amendment, &members[0]), concluded)
            .unwrap();

        let fresh = GovernanceState::derive(&db, &st).unwrap();
        assert_eq!(
            fresh.effective_charter().unwrap(),
            Some(v1),
            "a proposal record logged after the enactment record cannot move the epoch back"
        );
        assert_eq!(
            fresh
                .tally(&statute.proposal_id, concluded)
                .unwrap()
                .outcome,
            Some(ProposalOutcome::Passed)
        );
        let memoized = GovernanceState::derive_with(&db, &st, concluded, &mut memo).unwrap();
        assert_eq!(
            memoized.charter_timeline().unwrap(),
            fresh.charter_timeline().unwrap()
        );
        assert_eq!(
            memoized.tally(&statute.proposal_id, concluded).unwrap(),
            fresh.tally(&statute.proposal_id, concluded).unwrap(),
            "a memo derive answers as a fresh derive does"
        );
    }

    #[test]
    fn a_declaration_logged_after_its_activation_marker_does_not_leave_the_memo_stale() {
        use crate::derive::{ConcludedMemo, GovernanceState};
        use crate::emergency::{
            EmergencyActivated, EmergencyCosign, EmergencyDeclaration, EmergencyDeclarationAdmitted,
        };

        let db = fresh_db();
        let station = test_station();
        let st = station.public_key();
        let members = establish_members(&db, &station, 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);

        let declaration = EmergencyDeclaration {
            community_id: "commons".into(),
            author: addr(&members[0]),
            reason: "storm".into(),
            scope: "flood".into(),
            duration_secs: 7 * DAY,
            stated_renewal_index: 0,
            previous_declaration_hash: None,
            created_at: NOW - 10,
        };
        let hash = declaration.hash();
        let mut log = AppendLog::new(&db);
        log.append(
            SignedPayload::sign(
                EmergencyDeclarationAdmitted {
                    declaration_hash: hash,
                    admitted_at: NOW - 10,
                },
                &station,
            ),
            NOW - 10,
        )
        .unwrap();
        for m in &members[1..] {
            log.append(
                SignedPayload::sign(
                    EmergencyCosign {
                        declaration_hash: hash,
                        signer: addr(m),
                    },
                    m,
                ),
                NOW - 5,
            )
            .unwrap();
        }
        log.append(
            SignedPayload::sign(
                EmergencyActivated {
                    declaration_hash: hash,
                    activation_instant: NOW - 1,
                    scheduled_expiry: NOW - 1 + 7 * DAY,
                    renewal_count: 0,
                },
                &station,
            ),
            NOW - 1,
        )
        .unwrap();

        let measure = proposal_at(
            &members[0],
            "Ration water",
            ProposalKind::Emergency {
                expires_at: NOW + 3 * DAY,
            },
            &v1,
            NOW,
        );
        append_as_an_old_log_holds_it(&db, &members[0], &measure, &v1);
        cosign_and_vote(&db, &members, &measure, NOW, &[Yes, Yes]);

        let concluded = measure.voting_ends_at + 1;
        let mut memo = ConcludedMemo::default();
        GovernanceState::derive_with(&db, &st, concluded, &mut memo)
            .unwrap()
            .tally(&measure.proposal_id, concluded)
            .unwrap();
        assert_eq!(memo.len(), 1, "the concluded measure is memoized");

        AppendLog::new(&db)
            .append(SignedPayload::sign(declaration, &members[0]), concluded)
            .unwrap();

        let fresh = GovernanceState::derive(&db, &st).unwrap();
        let fresh_tally = fresh.tally(&measure.proposal_id, concluded).unwrap();
        let memoized = GovernanceState::derive_with(&db, &st, concluded, &mut memo).unwrap();
        assert_eq!(
            memoized.tally(&measure.proposal_id, concluded).unwrap(),
            fresh_tally,
            "a memo derive answers as a fresh derive does"
        );
    }
}
