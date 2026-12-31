// Review probes for PR #103. Included into lifecycle.rs `mod tests` on the branch.
mod review_probes {
    use super::*;

    fn pk() -> rrn_crypto::keypair::PublicKey {
        test_station().public_key()
    }
    fn forge_enactment(db: &Database, id: ProposalId, implemented_at: i64, at: i64) -> u64 {
        AppendLog::new(db)
            .append(
                SignedPayload::sign(
                    crate::statute::ProposalImplemented { proposal_id: id, implemented_at },
                    &test_station(),
                ),
                at,
            )
            .unwrap()
            .seq
    }
    fn open_seq(db: &Database, p: &Proposal) -> u64 {
        crate::proposal::proposal_records(&AppendLog::new(db), &p.proposal_id, db, &pk())
            .unwrap()
            .open_seq
    }
    fn amendment(author: &Keypair, title: &str, new: &Charter, governing: &Charter, at: i64) -> Proposal {
        proposal_at(author, title, ProposalKind::CharterAmendment { new_charter: new.clone() }, governing, at)
    }
    fn setup(n: usize) -> (Database, Vec<Keypair>, Charter) {
        let db = fresh_db();
        let members = establish_members(&db, &test_station(), n, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);
        (db, members, v1)
    }

    #[test]
    fn p1_enactment_record_before_the_open_position_never_folds() {
        let (db, members, v1) = setup(5);
        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let a = amendment(&members[0], "Raise", &v2, &v1, NOW);
        forge_enactment(&db, a.proposal_id, a.implementation_at, NOW);
        file_at(&db, &members, &a, &v1, NOW, &[Yes; 5]);
        assert_eq!(tally_at(&db, &a, a.voting_ends_at + 1).outcome, Some(ProposalOutcome::Passed));
        assert_eq!(effective_charter(&db).unwrap().unwrap(), v1);
        assert!(enact_due(&db, &test_station(), a.implementation_at + MONTH).unwrap().is_empty());
        assert_eq!(effective_charter(&db).unwrap().unwrap(), v1);
    }

    #[test]
    fn p2_enactment_stamped_before_implementation_at_never_folds() {
        let (db, members, v1) = setup(5);
        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let a = amendment(&members[0], "Raise", &v2, &v1, NOW);
        file_at(&db, &members, &a, &v1, NOW, &[Yes; 5]);
        forge_enactment(&db, a.proposal_id, a.implementation_at - 1, a.voting_ends_at + 1);
        assert_eq!(effective_charter(&db).unwrap().unwrap(), v1);
    }

    // A station-signed enactment logged after the amendment opens but before any ballot:
    // when the ballots later arrive, the epoch is back-dated to the record's seq.
    #[test]
    fn p3_an_early_logged_enactment_backdates_the_epoch_once_votes_arrive() {
        let (db, members, v1) = setup(5);
        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let a = amendment(&members[0], "Raise", &v2, &v1, NOW);
        append_proposal(&mut AppendLog::new(&db), SignedPayload::sign(a.clone(), &members[0]), &db, &test_station(), &v1, NOW).unwrap();
        forge_enactment(&db, a.proposal_id, a.implementation_at, NOW);
        let s = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        file_at(&db, &members, &s, &v1, NOW, &SIXTY_PERCENT_YES);
        let seq = open_seq(&db, &s);
        assert_eq!(crate::tally::charter_at(&db, seq, &pk()).unwrap(), Some(v1.clone()), "before the amendment's ballots");
        assert_eq!(tally_at(&db, &s, s.voting_ends_at + 1).outcome, Some(ProposalOutcome::Passed));
        cosign_and_vote(&db, &members, &a, NOW, &[Yes; 5]);
        let after = crate::tally::charter_at(&db, seq, &pk()).unwrap().unwrap();
        println!("P3 statute governing version after amendment ballots: v{}", after.version);
        println!("P3 statute outcome after: {:?}", tally_at(&db, &s, s.voting_ends_at + 1).outcome);
    }

    // C is written against A's replacement before A is enacted (possible on main, where
    // admission checked no lineage). After A is enacted, C can never fold.
    #[test]
    fn p4_an_amendment_stacked_on_an_unenacted_predecessor_never_folds() {
        let (db, members, v1) = setup(5);
        let v2 = amend(&v1, |c| c.rights_floor = vec!["exit".into()]);
        let v3 = amend(&v2, |c| c.rights_floor = vec!["exit".into(), "voice".into()]);
        let a = amendment(&members[0], "exit", &v2, &v1, NOW);
        file_at(&db, &members, &a, &v1, NOW, &[Yes; 5]);
        let c = unvalidated(&members[0], ProposalKind::CharterAmendment { new_charter: v3.clone() }, &v1, NOW);
        let err = append_proposal(&mut AppendLog::new(&db), SignedPayload::sign(c.clone(), &members[0]), &db, &test_station(), &v1, NOW).unwrap_err();
        println!("P4 admission: {err:?}");
        log_raw(&db, &members[0], &c, &v1, NOW);
        cosign_and_vote(&db, &members, &c, NOW, &[Yes; 5]);
        let due = a.implementation_at;
        assert_eq!(enact_due(&db, &test_station(), due).unwrap(), vec![a.proposal_id]);
        assert_eq!(effective_charter(&db).unwrap().unwrap(), v2);
        forge_enactment(&db, c.proposal_id, due, due);
        let eff = effective_charter(&db).unwrap().unwrap();
        println!("P4 effective after C's station-signed enactment: v{}", eff.version);
        println!("P4 enacted_statutes lists C: {}", enacted_ids(&db, due).contains(&c.proposal_id));
        assert_eq!(eff, v2);
    }

    #[test]
    fn p5_the_epoch_boundary_is_the_enactment_seq() {
        let (db, members, v1) = setup(5);
        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let a = amendment(&members[0], "Raise", &v2, &v1, NOW);
        file_at(&db, &members, &a, &v1, NOW, &[Yes; 5]);
        let due = a.implementation_at;
        assert_eq!(enact_due(&db, &test_station(), due).unwrap(), vec![a.proposal_id]);
        let timeline = crate::tally::charter_timeline(&db, &pk()).unwrap();
        assert_eq!(timeline.len(), 2);
        let at = timeline[1].from_seq;
        assert_eq!(crate::tally::charter_in_force(&timeline, at), Some(&v1));
        assert_eq!(crate::tally::charter_in_force(&timeline, at + 1), Some(&v2));
        let s = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v2, due);
        file_at(&db, &members, &s, &v2, due, &SIXTY_PERCENT_YES);
        assert_eq!(open_seq(&db, &s), at + 2);
        assert_eq!(tally_at(&db, &s, s.voting_ends_at + 1).outcome, Some(ProposalOutcome::Failed));
    }

    // The losing competitor carries a station-signed enactment (main's sweep wrote one for
    // every passed amendment). It is not in force, yet the statutes surface lists it.
    #[test]
    fn p6_a_non_folding_amendment_is_still_listed_as_enacted() {
        let (db, members, v1) = setup(4);
        let va = amend(&v1, |c| c.rights_floor = vec!["exit".into()]);
        let vb = amend(&v1, |c| c.rights_floor = vec!["voice".into()]);
        let a = amendment(&members[0], "exit", &va, &v1, NOW);
        let b = amendment(&members[0], "voice", &vb, &v1, NOW);
        file_at(&db, &members, &a, &v1, NOW, &[Yes; 4]);
        file_at(&db, &members, &b, &v1, NOW, &[Yes; 4]);
        let due = b.implementation_at;
        record_implementation(&mut AppendLog::new(&db), &db, &test_station(), &b, due).unwrap();
        forge_enactment(&db, a.proposal_id, due, due);
        assert_eq!(effective_charter(&db).unwrap().unwrap(), vb);
        let ids = enacted_ids(&db, due);
        println!("P6 enacted_statutes lists the loser: {}", ids.contains(&a.proposal_id));
    }

    #[test]
    fn p7_cosign_close_uses_the_clamped_admission_clock() {
        let (db, members, v1) = setup(5);
        let s = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        let mut log = AppendLog::new(&db);
        append_proposal(&mut log, SignedPayload::sign(s.clone(), &members[0]), &db, &test_station(), &v1, NOW).unwrap();
        append_cosign(&mut log, cosign(&members[1], &s, NOW), &db, s.voting_ends_at).unwrap();
        forge_enactment(&db, s.proposal_id, 0, s.voting_ends_at + 5);
        let err = append_cosign(&mut log, cosign(&members[2], &s, NOW), &db, NOW).unwrap_err();
        assert!(matches!(err, ProposalError::WindowClosed { .. }), "{err:?}");
    }

    #[test]
    fn p8_adversarial_amendments_never_halt_replay() {
        let (db, members, v1) = setup(5);
        let mut bad = amend(&v1, |c| c.governance_structure.statute_approval_pct = 0);
        bad.version = 9;
        let x = unvalidated(&members[0], ProposalKind::CharterAmendment { new_charter: bad }, &v1, NOW);
        log_raw(&db, &members[0], &x, &v1, NOW);
        forge_enactment(&db, x.proposal_id, x.implementation_at, NOW);
        let s = proposal_at(&members[0], "Quiet hours", ProposalKind::Statute, &v1, NOW);
        file_at(&db, &members, &s, &v1, NOW, &SIXTY_PERCENT_YES);
        assert_eq!(effective_charter(&db).unwrap().unwrap(), v1);
        assert_eq!(enact_due(&db, &test_station(), s.implementation_at).unwrap(), vec![s.proposal_id]);
        assert_eq!(enacted_ids(&db, s.implementation_at), vec![s.proposal_id]);
    }
}

// Same log as main probe m2: on the branch the year-old statute is enacted by the next sweep.
mod review_probes_upgrade {
    use super::*;
    #[test]
    fn p9_a_statute_main_left_failed_is_enacted_by_the_first_sweep_after_upgrade() {
        let db = fresh_db();
        let members = establish_members(&db, &test_station(), 5, NOW);
        let v1 = genesis_body(&members, GovernanceStructure::default());
        publish(&db, &members, &v1);
        let v2 = amend(&v1, |c| c.governance_structure.statute_approval_pct = 75);
        let a = proposal_at(&members[0], "raise", ProposalKind::CharterAmendment { new_charter: v2 }, &v1, NOW);
        file_at(&db, &members, &a, &v1, NOW, &[Yes; 5]);
        let opened = a.implementation_at - 4 * DAY;
        let s = proposal_at(&members[0], "quiet", ProposalKind::Statute, &v1, opened);
        file_at(&db, &members, &s, &v1, opened, &SIXTY_PERCENT_YES);
        assert_eq!(enact_due(&db, &test_station(), a.implementation_at).unwrap(), vec![a.proposal_id]);
        let later = enact_due(&db, &test_station(), s.implementation_at + 12 * MONTH).unwrap();
        println!("P9 branch: statute enacted a year later? {}", later.contains(&s.proposal_id));
    }
}
