use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use dcbor::prelude::*;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey, SecretKey};
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_reputation::testutil::{earn_standing, establish, establish_newcomer, revoke};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use rrn_governance::charter::{
    create_charter, store_charter, AmendmentRules, Charter, CharterParams, GovernanceStructure,
};
use rrn_governance::derive::{ConcludedMemo, GovernanceState};
use rrn_governance::emergency::{self, EmergencyCosign, EmergencyDeclaration};
use rrn_governance::proposal::{
    Proposal, ProposalCosign, ProposalId, ProposalKind, ProposalRecords,
};
use rrn_governance::statute::ProposalImplemented;
use rrn_governance::tally::TallyError;
use rrn_governance::vote::{Vote, VoteChoice};
use rrn_governance::window::{build_window, window_of, ProposalWindow};

const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;
const WEEK: i64 = 7 * DAY;
const T0: i64 = 20 * WEEK;

/// A case takes 2 to 4 seconds on CI's runner, so at the deep lane's 1,024 one
/// test here can run for over an hour by itself.
const MAX_CASES: u32 = 512;

fn cases(default_cases: u32) -> ProptestConfig {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(default_cases, |asked: u32| asked.min(MAX_CASES));
    ProptestConfig {
        cases,
        source_file: Some(file!()),
        ..ProptestConfig::default()
    }
}

/// Not `proptest!`, which lays `PROPTEST_CASES` back over the capped count.
fn check<S: Strategy>(name: &'static str, plans: S, test: impl Fn(S::Value)) {
    let mut runner = TestRunner::new(ProptestConfig {
        test_name: Some(name),
        ..cases(32)
    });
    let outcome = runner.run(&plans, |plan| {
        test(plan);
        Ok(())
    });
    if let Err(failure) = outcome {
        panic!("{failure}\n{runner}");
    }
}

mod reference {
    use super::*;
    use rrn_governance::charter::{founder_charter, VotingMechanism};
    use rrn_governance::emergency::{
        electorate_pin, emergency_for_proposal, emergency_measure_approved,
    };
    use rrn_governance::proposal::{
        check_amendment_chains, ProposalPhase, DEFAULT_COSIGN_THRESHOLD, MAX_BODY_BYTES,
        MAX_TITLE_BYTES,
    };
    use rrn_governance::statute::{record_implementation, EnactedStatute};
    use rrn_governance::tally::{charter_in_force, CharterEpoch, ProposalOutcome, VoteTally};
    use rrn_governance::window::window_and_seq_of;
    use rrn_reputation::model::BAND_MEMBER_MIN;
    use rrn_reputation::scoring::ReputationScorer;
    use rrn_reputation::staking;

    type GraceKey = (Vec<Address>, i64, u64);

    thread_local! {
        static COMPOSITE: RefCell<HashMap<(Address, i64, u64), f32>> = RefCell::default();
        static IN_GRACE: RefCell<HashMap<(i64, u64), bool>> = RefCell::default();
        static GRACE: RefCell<HashMap<GraceKey, usize>> = RefCell::default();
    }

    pub fn reset() {
        COMPOSITE.with(|c| c.borrow_mut().clear());
        IN_GRACE.with(|c| c.borrow_mut().clear());
        GRACE.with(|c| c.borrow_mut().clear());
    }

    fn in_grace_asof(db: &Database, t: i64, seq: u64, st: &PublicKey) -> bool {
        IN_GRACE.with(|c| {
            *c.borrow_mut()
                .entry((t, seq))
                .or_insert_with(|| staking::in_grace_asof(db, t, seq, st).unwrap())
        })
    }

    fn grace_electorate_len(
        db: &Database,
        founders: &[Address],
        t: i64,
        seq: u64,
        st: &PublicKey,
    ) -> usize {
        GRACE.with(|c| {
            *c.borrow_mut()
                .entry((founders.to_vec(), t, seq))
                .or_insert_with(|| {
                    staking::grace_electorate_asof(db, founders, t, seq, st)
                        .unwrap()
                        .len()
                })
        })
    }

    fn composite(db: &Database, a: &Address, t: i64, seq: u64, st: &PublicKey) -> f32 {
        COMPOSITE.with(|c| {
            *c.borrow_mut().entry((*a, t, seq)).or_insert_with(|| {
                ReputationScorer::new(db, st)
                    .score_at_position(a, t, seq)
                    .unwrap()
                    .composite()
            })
        })
    }

    fn entries(db: &Database) -> Vec<rrn_storage::log::LogEntry> {
        AppendLog::new(db)
            .iter_from(1)
            .map(Result::unwrap)
            .collect()
    }

    pub fn founders(db: &Database) -> Vec<Address> {
        founder_charter(db)
            .unwrap()
            .map(|c| c.charter().founders.clone())
            .unwrap_or_default()
    }

    fn eligible(
        db: &Database,
        founders: &[Address],
        a: &Address,
        t: i64,
        seq: u64,
        st: &PublicKey,
    ) -> bool {
        composite(db, a, t, seq, st) >= BAND_MEMBER_MIN
            || (in_grace_asof(db, t, seq, st) && founders.contains(a))
    }

    fn valid(p: &Proposal) -> bool {
        if p.title.trim().is_empty()
            || p.title.len() > MAX_TITLE_BYTES
            || p.body.trim().is_empty()
            || p.body.len() > MAX_BODY_BYTES
        {
            return false;
        }
        match &p.kind {
            ProposalKind::CharterAmendment { new_charter } => {
                new_charter.governance_structure.voting_mechanism == VotingMechanism::Direct
                    && new_charter.validate().is_ok()
            }
            _ => true,
        }
    }

    fn authorized(
        db: &Database,
        p: &Proposal,
        signer: &PublicKey,
        st: &PublicKey,
    ) -> Option<(Proposal, u64, i64)> {
        if Address::from_public_key(*signer) != p.author || !valid(p) {
            return None;
        }
        let (w, open_seq) = window_and_seq_of(&AppendLog::new(db), &p.proposal_id, st)?;
        let mut p = p.clone();
        p.voting_ends_at = w.voting_ends_at;
        p.implementation_at = w.implementation_at;
        let open_time = w.admitted_at;
        eligible(db, &founders(db), &p.author, open_time, open_seq, st)
            .then_some((p, open_seq, open_time))
    }

    fn find_proposal(
        db: &Database,
        id: &ProposalId,
        st: &PublicKey,
    ) -> Option<(Proposal, u64, i64)> {
        for entry in entries(db) {
            let Ok(p) = from_canonical_bytes::<Proposal>(&entry.payload.bytes) else {
                continue;
            };
            if p.proposal_id != *id {
                continue;
            }
            if let Some(found) = authorized(db, &p, &entry.payload.signer, st) {
                return Some(found);
            }
        }
        None
    }

    fn proposal_seq(db: &Database, id: &ProposalId, st: &PublicKey) -> Option<u64> {
        entries(db)
            .into_iter()
            .find(|entry| {
                from_canonical_bytes::<Proposal>(&entry.payload.bytes).is_ok_and(|p| {
                    p.proposal_id == *id && authorized(db, &p, &entry.payload.signer, st).is_some()
                })
            })
            .map(|entry| entry.seq)
    }

    pub fn proposal_records(db: &Database, id: &ProposalId, st: &PublicKey) -> ProposalRecords {
        records_with_cosigns_before(db, id, st, u64::MAX)
    }

    fn records_with_cosigns_before(
        db: &Database,
        id: &ProposalId,
        st: &PublicKey,
        before: u64,
    ) -> ProposalRecords {
        let Some((proposal, open_seq, open_time)) = find_proposal(db, id, st) else {
            return ProposalRecords::default();
        };
        let founders = founders(db);
        let mut cosigners = HashSet::new();
        for entry in entries(db) {
            let Ok(c) = from_canonical_bytes::<ProposalCosign>(&entry.payload.bytes) else {
                continue;
            };
            if c.proposal_id != *id
                || Address::from_public_key(entry.payload.signer) != c.cosigner
                || c.cosigner == proposal.author
                || entry.seq >= before
            {
                continue;
            }
            if eligible(db, &founders, &c.cosigner, open_time, open_seq, st) {
                cosigners.insert(c.cosigner);
            }
        }
        ProposalRecords {
            proposal: Some(proposal),
            cosigners,
            open_seq,
            open_time,
        }
    }

    pub fn all_proposals(db: &Database, st: &PublicKey) -> Vec<Proposal> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for entry in entries(db) {
            let Ok(p) = from_canonical_bytes::<Proposal>(&entry.payload.bytes) else {
                continue;
            };
            if let Some((p, ..)) = authorized(db, &p, &entry.payload.signer, st) {
                if seen.insert(p.proposal_id) {
                    out.push(p);
                }
            }
        }
        out
    }

    pub fn cosign_threshold(db: &Database, t: i64, seq: u64, st: &PublicKey) -> u32 {
        let n = grace_electorate_len(db, &founders(db), t, seq, st) as u32;
        DEFAULT_COSIGN_THRESHOLD.min(n.saturating_sub(1))
    }

    pub fn phase(records: &ProposalRecords, threshold: u32, now: i64) -> Option<ProposalPhase> {
        let p = records.proposal.as_ref()?;
        let published = records.cosigners.len() as u32 >= threshold;
        Some(if now > p.voting_ends_at {
            ProposalPhase::Concluded { published }
        } else if published {
            ProposalPhase::Voting
        } else {
            ProposalPhase::Deliberation
        })
    }

    fn votes_before(
        db: &Database,
        id: &ProposalId,
        st: &PublicKey,
        before: u64,
    ) -> HashMap<Address, VoteChoice> {
        let records = records_with_cosigns_before(db, id, st, before);
        let Some(proposal) = records.proposal.as_ref() else {
            return HashMap::new();
        };
        let (open_seq, open_time) = (records.open_seq, records.open_time);
        if (records.cosigners.len() as u32) < cosign_threshold(db, open_time, open_seq, st) {
            return HashMap::new();
        }
        let (pin_time, pin_seq) =
            electorate_pin(db, proposal.kind.is_emergency(), open_time, open_seq, st).unwrap();
        let founders = founders(db);
        let mut ballots = HashMap::new();
        for entry in entries(db) {
            let Ok(v) = from_canonical_bytes::<Vote>(&entry.payload.bytes) else {
                continue;
            };
            if v.proposal_id != *id
                || Address::from_public_key(entry.payload.signer) != v.voter
                || entry.seq <= open_seq
                || entry.seq >= before
            {
                continue;
            }
            if eligible(db, &founders, &v.voter, pin_time, pin_seq, st) {
                ballots.entry(v.voter).or_insert(v.choice);
            }
        }
        ballots
    }

    pub fn votes(db: &Database, id: &ProposalId, st: &PublicKey) -> HashMap<Address, VoteChoice> {
        votes_before(db, id, st, u64::MAX)
    }

    fn thresholds(kind: &ProposalKind, charter: &Charter, under_emergency: bool) -> (u8, u8) {
        let gs = &charter.governance_structure;
        match kind {
            ProposalKind::Statute | ProposalKind::AdministrativeRule { .. } => {
                (gs.statute_quorum_pct, gs.statute_approval_pct)
            }
            ProposalKind::CharterAmendment { .. } => (
                charter.amendment_rules.charter_quorum_pct,
                charter.amendment_rules.charter_approval_pct,
            ),
            ProposalKind::Emergency { .. } => {
                let quorum = if under_emergency {
                    gs.effective_emergency_quorum_pct()
                } else {
                    gs.statute_quorum_pct
                };
                (quorum, gs.effective_emergency_threshold_pct())
            }
        }
    }

    fn count_against(
        db: &Database,
        records: &ProposalRecords,
        now: i64,
        governing: &Charter,
        before: u64,
        st: &PublicKey,
    ) -> VoteTally {
        let proposal = records.proposal.as_ref().unwrap();
        let emergency = if proposal.kind.is_emergency() {
            emergency_for_proposal(db, records.open_time, records.open_seq, st).unwrap()
        } else {
            None
        };
        let (quorum_pct, approval_pct) = thresholds(&proposal.kind, governing, emergency.is_some());
        let (pin_time, pin_seq) = match &emergency {
            Some(e) => (e.activation_instant, e.activation_seq),
            None => (records.open_time, records.open_seq),
        };
        let (mut yes, mut no, mut abstain) = (0u32, 0u32, 0u32);
        for choice in votes_before(db, &proposal.proposal_id, st, before).into_values() {
            match choice {
                VoteChoice::Yes => yes += 1,
                VoteChoice::No => no += 1,
                VoteChoice::Abstain => abstain += 1,
            }
        }
        let eligible = grace_electorate_len(db, &governing.founders, pin_time, pin_seq, st) as u32;
        let decisive = yes + no;
        let quorum_met =
            u64::from(yes + no + abstain) * 100 >= u64::from(quorum_pct) * u64::from(eligible);
        let approval_met = if proposal.kind.is_emergency() {
            emergency_measure_approved(yes, decisive, approval_pct)
        } else {
            decisive > 0 && u64::from(yes) * 100 >= u64::from(approval_pct) * u64::from(decisive)
        };
        let settled = if quorum_met && approval_met {
            ProposalOutcome::Passed
        } else {
            ProposalOutcome::Failed
        };
        VoteTally {
            proposal_id: proposal.proposal_id,
            yes_count: yes,
            no_count: no,
            abstain_count: abstain,
            eligible_voters: eligible,
            quorum_met,
            approval_met,
            outcome: (now > proposal.voting_ends_at).then_some(settled),
        }
    }

    fn concluded_outcome(
        db: &Database,
        records: &ProposalRecords,
        governing: &Charter,
        before: u64,
        st: &PublicKey,
    ) -> Option<ProposalOutcome> {
        let closed = records.proposal.as_ref()?.voting_ends_at.saturating_add(1);
        count_against(db, records, closed, governing, before, st).outcome
    }

    pub fn tally(
        db: &Database,
        id: &ProposalId,
        now: i64,
        st: &PublicKey,
    ) -> Result<VoteTally, &'static str> {
        let timeline = charter_timeline(db, st);
        if timeline.is_empty() {
            return Err("no charter");
        }
        let records = proposal_records(db, id, st);
        if records.proposal.is_none() {
            return Err("unknown proposal");
        }
        let governing = charter_in_force(&timeline, records.open_seq).ok_or("no charter")?;
        Ok(count_against(db, &records, now, governing, u64::MAX, st))
    }

    fn implementations(db: &Database, st: &PublicKey) -> Vec<(u64, ProposalImplemented)> {
        entries(db)
            .into_iter()
            .filter(|e| e.payload.signer == *st)
            .filter_map(|e| {
                from_canonical_bytes::<ProposalImplemented>(&e.payload.bytes)
                    .ok()
                    .map(|r| (e.seq, r))
            })
            .collect()
    }

    pub fn charter_timeline(db: &Database, st: &PublicKey) -> Vec<CharterEpoch> {
        let Some(root) = founder_charter(db).unwrap() else {
            return Vec::new();
        };
        let mut epochs = vec![CharterEpoch {
            from_seq: 0,
            charter: root.charter().clone(),
        }];
        let amendments: HashMap<ProposalId, Proposal> = all_proposals(db, st)
            .into_iter()
            .filter(|p| matches!(p.kind, ProposalKind::CharterAmendment { .. }))
            .map(|p| (p.proposal_id, p))
            .collect();
        for (seq, record) in implementations(db, st) {
            let Some(p) = amendments.get(&record.proposal_id) else {
                continue;
            };
            let ProposalKind::CharterAmendment { new_charter } = &p.kind else {
                continue;
            };
            if record.implemented_at < p.implementation_at {
                continue;
            }
            let records = proposal_records(db, &p.proposal_id, st);
            if proposal_seq(db, &p.proposal_id, st).is_none_or(|s| s >= seq)
                || records.open_seq >= seq
            {
                continue;
            }
            let Some(governing) = charter_in_force(&epochs, records.open_seq).cloned() else {
                continue;
            };
            if concluded_outcome(db, &records, &governing, seq, st) != Some(ProposalOutcome::Passed)
            {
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
                from_seq: seq,
                charter: new_charter.clone(),
            });
        }
        epochs
    }

    pub fn effective_charter(db: &Database, st: &PublicKey) -> Option<Charter> {
        charter_timeline(db, st).pop().map(|e| e.charter)
    }

    pub fn enacted_statutes(db: &Database, now: i64, st: &PublicKey) -> Vec<EnactedStatute> {
        let timeline = charter_timeline(db, st);
        let mut out: Vec<EnactedStatute> = Vec::new();
        for (seq, record) in implementations(db, st) {
            let records = proposal_records(db, &record.proposal_id, st);
            let Some(proposal) = records.proposal.clone() else {
                continue;
            };
            if record.implemented_at < proposal.implementation_at {
                continue;
            }
            if let ProposalKind::Emergency { expires_at } = proposal.kind {
                if now > expires_at {
                    continue;
                }
            }
            let Some(governing) = charter_in_force(&timeline, records.open_seq) else {
                continue;
            };
            if concluded_outcome(db, &records, governing, u64::MAX, st)
                != Some(ProposalOutcome::Passed)
            {
                continue;
            }
            if matches!(proposal.kind, ProposalKind::CharterAmendment { .. })
                && !timeline.iter().any(|e| e.from_seq == seq)
            {
                continue;
            }
            if out
                .iter()
                .any(|s| s.proposal.proposal_id == proposal.proposal_id)
            {
                continue;
            }
            out.push(EnactedStatute {
                proposal,
                implemented_at: record.implemented_at,
            });
        }
        out
    }

    pub fn due_for_enactment(db: &Database, now: i64, st: &PublicKey) -> Vec<Proposal> {
        let implemented: HashSet<ProposalId> = implementations(db, st)
            .into_iter()
            .map(|(_, r)| r.proposal_id)
            .collect();
        all_proposals(db, st)
            .into_iter()
            .filter(|p| {
                !implemented.contains(&p.proposal_id)
                    && now >= p.implementation_at
                    && tally(db, &p.proposal_id, now, st)
                        .is_ok_and(|t| t.outcome == Some(ProposalOutcome::Passed))
            })
            .collect()
    }

    pub fn enact_due(db: &Database, station: &Keypair, now: i64) {
        for p in due_for_enactment(db, now, &station.public_key()) {
            let _ = record_implementation(&mut AppendLog::new(db), db, station, &p, now);
        }
    }
}

fn station() -> Keypair {
    Keypair::from_secret(SecretKey::from_bytes([0x5a; 32]))
}

fn key(seed: u8) -> Keypair {
    Keypair::from_secret(SecretKey::from_bytes([seed; 32]))
}

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

#[derive(Clone, Copy, Debug)]
enum Amend {
    LowerBar,
    RaiseBar,
    ZeroDelay,
    BadLineage,
    ChangeFounders,
}

#[derive(Clone, Copy, Debug)]
enum Kind {
    Statute,
    Admin,
    Emergency,
    Amendment(Amend),
}

#[derive(Clone, Debug)]
enum Op {
    Propose {
        author: usize,
        kind: Kind,
        raw: bool,
        pre_open: bool,
    },
    Cosign {
        target: usize,
        signer: usize,
        raw: bool,
    },
    Vote {
        target: usize,
        voter: usize,
        choice: u8,
        raw: bool,
    },
    Campaign {
        author: usize,
        kind: Kind,
        raw: bool,
        yes_mask: u8,
    },
    Rally {
        target: usize,
        cosigners: usize,
        yes_mask: u8,
        raw: bool,
    },
    Enact,
    Wait(i64),
    ForgeWindow {
        target: usize,
        signer: usize,
    },
    ForgeEnactment {
        target: usize,
        by_station: bool,
    },
    Junk(u8),
    Declare,
    Newcomer {
        voucher: usize,
    },
    Revoke {
        member: usize,
    },
}

#[derive(Clone, Debug)]
struct Plan {
    members: usize,
    established: Vec<bool>,
    standing_only: Vec<bool>,
    founders: usize,
    window_days: u8,
    delay_days: u8,
    approval_pct: u8,
    ops: Vec<Op>,
    settle: bool,
}

fn kind_strategy() -> impl Strategy<Value = Kind> {
    prop_oneof![
        3 => Just(Kind::Statute),
        1 => Just(Kind::Admin),
        2 => Just(Kind::Emergency),
        1 => Just(Kind::Amendment(Amend::LowerBar)),
        1 => Just(Kind::Amendment(Amend::RaiseBar)),
        1 => Just(Kind::Amendment(Amend::ZeroDelay)),
        1 => Just(Kind::Amendment(Amend::BadLineage)),
        1 => Just(Kind::Amendment(Amend::ChangeFounders)),
    ]
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let ix = 0usize..16;
    prop_oneof![
        8 => (ix.clone(), kind_strategy(), prop::bool::weighted(0.1), prop::bool::weighted(0.8))
            .prop_map(|(author, kind, raw, yes)| Op::Campaign { author, kind, raw, yes_mask: if yes { 0xff } else { 0x55 } }),
        2 => (ix.clone(), kind_strategy(), prop::bool::weighted(0.2), prop::bool::weighted(0.15))
            .prop_map(|(author, kind, raw, pre_open)| Op::Propose { author, kind, raw, pre_open }),
        1 => (ix.clone(), ix.clone(), prop::bool::weighted(0.2))
            .prop_map(|(target, signer, raw)| Op::Cosign { target, signer, raw }),
        2 => (ix.clone(), ix.clone(), 0u8..3, prop::bool::weighted(0.2))
            .prop_map(|(target, voter, choice, raw)| Op::Vote { target, voter, choice, raw }),
        2 => (ix.clone(), 2usize..9, any::<u8>(), prop::bool::weighted(0.1))
            .prop_map(|(target, cosigners, yes_mask, raw)| Op::Rally { target, cosigners, yes_mask, raw }),
        4 => Just(Op::Enact),
        4 => prop_oneof![Just(0), Just(HOUR), Just(DAY), Just(2 * DAY), Just(3 * DAY)].prop_map(Op::Wait),
        1 => (ix.clone(), ix.clone()).prop_map(|(target, signer)| Op::ForgeWindow { target, signer }),
        1 => (ix.clone(), any::<bool>()).prop_map(|(target, by_station)| Op::ForgeEnactment { target, by_station }),
        1 => (0u8..3).prop_map(Op::Junk),
        1 => Just(Op::Declare),
        1 => ix.clone().prop_map(|voucher| Op::Newcomer { voucher }),
        1 => ix.prop_map(|member| Op::Revoke { member }),
    ]
}

fn plan_strategy(ops: std::ops::Range<usize>) -> impl Strategy<Value = Plan> {
    (4usize..=8).prop_flat_map(move |members| {
        (
            prop::collection::vec(prop::bool::weighted(0.7), members),
            prop::collection::vec(prop::bool::weighted(0.3), members),
            1usize..=3,
            1u8..=2,
            0u8..=1,
            prop_oneof![Just(50u8), Just(60), Just(75)],
            prop::collection::vec(op_strategy(), ops.clone()),
            prop::bool::weighted(0.7),
        )
            .prop_map(
                move |(
                    established,
                    standing_only,
                    founders,
                    window_days,
                    delay_days,
                    approval_pct,
                    ops,
                    settle,
                )| Plan {
                    members,
                    established,
                    standing_only,
                    founders,
                    window_days,
                    delay_days,
                    approval_pct,
                    ops,
                    settle,
                },
            )
    })
}

struct World {
    db: Database,
    station: Keypair,
    members: Vec<Keypair>,
    filed: Vec<Proposal>,
    now: i64,
    next_seed: u8,
}

impl World {
    fn new(plan: &Plan) -> Self {
        reference::reset();
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        let station = station();
        let members: Vec<Keypair> = (0..plan.members).map(|i| key(i as u8 + 1)).collect();

        let mut established: Vec<Keypair> = members
            .iter()
            .zip(&plan.established)
            .filter(|(_, e)| **e)
            .map(|(m, _)| m.clone())
            .collect();
        if established.len() < 2 {
            established = members[..2].to_vec();
        }
        establish(&db, &station, &established, T0);
        for (i, m) in members.iter().enumerate() {
            if plan.standing_only[i] && !established.iter().any(|e| addr(e) == addr(m)) {
                earn_standing(&db, &station, m, &key(200 + i as u8), T0);
            }
        }

        let founders = &members[..plan.founders];
        let params = CharterParams {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec![],
            rights_floor: vec![],
            governance_structure: GovernanceStructure {
                deliberation_window_days: plan.window_days,
                implementation_delay_days: plan.delay_days,
                statute_approval_pct: plan.approval_pct,
                ..GovernanceStructure::default()
            },
            amendment_rules: AmendmentRules {
                charter_deliberation_window_days: plan.window_days,
                ..AmendmentRules::default()
            },
            founders: founders.iter().map(addr).collect(),
            created_at: T0,
            previous_hash: None,
        };
        let signed = create_charter(params, founders).unwrap();
        store_charter(&mut AppendLog::new(&db), &db, &station, signed, T0).unwrap();

        World {
            db,
            station,
            members,
            filed: Vec::new(),
            now: T0 + HOUR,
            next_seed: 100,
        }
    }

    fn finish(&mut self, plan: &Plan) {
        if plan.settle {
            self.now += 4 * DAY;
            self.apply(&Op::Enact);
        }
    }

    fn st(&self) -> PublicKey {
        self.station.public_key()
    }

    fn member(&self, i: usize) -> &Keypair {
        &self.members[i % self.members.len()]
    }

    fn target(&self, i: usize) -> Option<Proposal> {
        (!self.filed.is_empty()).then(|| self.filed[i % self.filed.len()].clone())
    }

    fn log(&self) -> AppendLog<'_> {
        AppendLog::new(&self.db)
    }

    fn apply(&mut self, op: &Op) {
        let now = self.now;
        let st = self.st();
        match *op {
            Op::Propose {
                author,
                kind,
                raw,
                pre_open,
            } => self.propose(author, kind, raw, pre_open),
            Op::Campaign {
                author,
                kind,
                raw,
                yes_mask,
            } => {
                let target = self.filed.len();
                self.propose(author, kind, raw, false);
                if self.filed.len() > target {
                    self.apply(&Op::Rally {
                        target,
                        cosigners: self.members.len(),
                        yes_mask,
                        raw: false,
                    });
                }
            }
            Op::Rally {
                target,
                cosigners,
                yes_mask,
                raw,
            } => {
                let Some(p) = self.target(target) else { return };
                let first = self
                    .members
                    .iter()
                    .position(|m| addr(m) == p.author)
                    .map_or(0, |i| i + 1);
                for i in 0..cosigners {
                    self.apply(&Op::Cosign {
                        target,
                        signer: first + i,
                        raw,
                    });
                }
                for voter in 0..self.members.len() {
                    let choice = if yes_mask & (1 << (voter % 8)) != 0 {
                        0
                    } else {
                        1
                    };
                    self.apply(&Op::Vote {
                        target,
                        voter,
                        choice,
                        raw,
                    });
                }
            }
            Op::Cosign {
                target,
                signer,
                raw,
            } => {
                let Some(p) = self.target(target) else { return };
                let signer = self.member(signer).clone();
                let signed = SignedPayload::sign(
                    ProposalCosign {
                        proposal_id: p.proposal_id,
                        cosigner: addr(&signer),
                        cosigned_at: now,
                    },
                    &signer,
                );
                if raw {
                    self.log().append(signed, now).unwrap();
                } else {
                    let _ = rrn_governance::proposal::append_cosign(
                        &mut self.log(),
                        signed,
                        &self.db,
                        &st,
                        now,
                    );
                }
            }
            Op::Vote {
                target,
                voter,
                choice,
                raw,
            } => {
                let Some(p) = self.target(target) else { return };
                let voter = self.member(voter).clone();
                let choice =
                    [VoteChoice::Yes, VoteChoice::No, VoteChoice::Abstain][choice as usize];
                let signed = SignedPayload::sign(
                    Vote {
                        proposal_id: p.proposal_id,
                        voter: addr(&voter),
                        choice,
                        cast_at: now,
                    },
                    &voter,
                );
                if raw {
                    self.log().append(signed, now).unwrap();
                } else {
                    let _ = rrn_governance::vote::append_vote(
                        &mut self.log(),
                        signed,
                        &self.db,
                        &st,
                        now,
                    );
                }
            }
            Op::Enact => reference::enact_due(&self.db, &self.station, now),
            Op::Wait(secs) => self.now += secs,
            Op::ForgeWindow { target, signer } => {
                let Some(p) = self.target(target) else { return };
                let forged = SignedPayload::sign(
                    ProposalWindow {
                        proposal_id: p.proposal_id,
                        admitted_at: now - 30 * DAY,
                        voting_ends_at: now - 29 * DAY,
                        implementation_at: now - 29 * DAY,
                        charter_hash: Hash::of(b"forged"),
                    },
                    self.member(signer),
                );
                self.log().append(forged, now).unwrap();
            }
            Op::ForgeEnactment { target, by_station } => {
                let Some(p) = self.target(target) else { return };
                let implemented_at = window_of(&self.log(), &p.proposal_id, &st)
                    .map_or(now, |w| w.implementation_at);
                let record = ProposalImplemented {
                    proposal_id: p.proposal_id,
                    implemented_at,
                };
                let signer = if by_station {
                    self.station.clone()
                } else {
                    self.member(0).clone()
                };
                self.log()
                    .append(SignedPayload::sign(record, &signer), now)
                    .unwrap();
            }
            Op::Junk(n) => {
                let junk: CBOR = match n {
                    0 => {
                        let mut m = Map::new();
                        m.insert("kind", "rrn.gov.proposal");
                        m.insert("title", 7);
                        m.into()
                    }
                    1 => {
                        let mut m = Map::new();
                        m.insert("kind", "rrn.gov.vote");
                        m.into()
                    }
                    _ => "junk".into(),
                };
                let signer = self.member(1).clone();
                self.log()
                    .append(SignedPayload::sign(junk, &signer), now)
                    .unwrap();
            }
            Op::Declare => self.declare(),
            Op::Newcomer { voucher } => {
                let newcomer = key(self.next_seed);
                self.next_seed += 1;
                let voucher = self.member(voucher).clone();
                establish_newcomer(&self.db, &self.station, &newcomer, &voucher, now);
                self.members.push(newcomer);
            }
            Op::Revoke { member } => {
                let member = addr(self.member(member));
                revoke(&self.db, &self.station, &member, now);
            }
        }
    }

    fn propose(&mut self, author: usize, kind: Kind, raw: bool, pre_open: bool) {
        let now = self.now;
        let st = self.st();
        let Some(current) = reference::effective_charter(&self.db, &st) else {
            return;
        };
        let next = |edit: &dyn Fn(&mut Charter)| {
            let mut c = current.clone();
            c.version += 1;
            c.previous_hash = Some(current.hash());
            edit(&mut c);
            c
        };
        let (kind, raw) = match kind {
            Kind::Statute => (ProposalKind::Statute, raw),
            Kind::Admin => (
                ProposalKind::AdministrativeRule {
                    scope: "workshop".into(),
                },
                raw,
            ),
            Kind::Emergency => (
                ProposalKind::Emergency {
                    expires_at: now + 2 * DAY,
                },
                raw,
            ),
            Kind::Amendment(a) => {
                let new_charter = match a {
                    Amend::LowerBar => next(&|c| c.governance_structure.statute_approval_pct = 50),
                    Amend::RaiseBar => next(&|c| c.governance_structure.statute_approval_pct = 90),
                    Amend::ZeroDelay => {
                        next(&|c| c.governance_structure.implementation_delay_days = 0)
                    }
                    Amend::BadLineage => next(&|c| c.previous_hash = Some(Hash::of(b"elsewhere"))),
                    Amend::ChangeFounders => next(&|c| c.founders.reverse()),
                };
                let bad = matches!(a, Amend::BadLineage | Amend::ChangeFounders);
                (ProposalKind::CharterAmendment { new_charter }, raw || bad)
            }
        };
        let author = self.member(author).clone();
        let Ok(p) = Proposal::new(
            addr(&author),
            format!("Motion {}", self.filed.len()),
            "Details.".into(),
            kind,
            now,
        ) else {
            return;
        };
        if pre_open {
            let cosigner = self.member(self.filed.len() + 1).clone();
            let voter = self.member(self.filed.len() + 2).clone();
            self.log()
                .append(
                    SignedPayload::sign(
                        ProposalCosign {
                            proposal_id: p.proposal_id,
                            cosigner: addr(&cosigner),
                            cosigned_at: now,
                        },
                        &cosigner,
                    ),
                    now,
                )
                .unwrap();
            self.log()
                .append(
                    SignedPayload::sign(
                        Vote {
                            proposal_id: p.proposal_id,
                            voter: addr(&voter),
                            choice: VoteChoice::Yes,
                            cast_at: now,
                        },
                        &voter,
                    ),
                    now,
                )
                .unwrap();
        }
        let signed = SignedPayload::sign(p.clone(), &author);
        if raw {
            let entry = self.log().append(signed, now).unwrap();
            let window = build_window(
                &self.station,
                p.proposal_id,
                &p.kind,
                &current,
                entry.created_at,
                None,
            );
            self.log().append(window, now).unwrap();
        } else if rrn_governance::proposal::append_proposal(
            &mut self.log(),
            signed,
            &self.db,
            &self.station,
            &current,
            now,
        )
        .is_err()
        {
            return;
        }
        self.filed.push(p);
    }

    fn declare(&mut self) {
        let now = self.now;
        let members = self.members.clone();
        let Some((hash, author)) = members.iter().find_map(|author| {
            let decl = EmergencyDeclaration {
                community_id: "commons".into(),
                author: addr(author),
                reason: "storm".into(),
                scope: "flood".into(),
                duration_secs: 72 * HOUR,
                stated_renewal_index: 0,
                previous_declaration_hash: None,
                created_at: now,
            };
            let hash = decl.hash();
            emergency::append_declaration(
                &mut self.log(),
                SignedPayload::sign(decl, author),
                &self.db,
                &self.station,
                now,
            )
            .ok()
            .map(|_| (hash, addr(author)))
        }) else {
            return;
        };
        for m in members.iter().filter(|m| addr(m) != author) {
            let c = EmergencyCosign {
                declaration_hash: hash,
                signer: addr(m),
            };
            let _ = emergency::append_cosign(
                &mut self.log(),
                SignedPayload::sign(c, m),
                &self.db,
                &self.station,
                now,
            );
        }
    }

    fn proposal_ids(&self) -> Vec<ProposalId> {
        let mut seen = HashSet::new();
        self.log()
            .iter_from(1)
            .filter_map(|e| from_canonical_bytes::<Proposal>(&e.unwrap().payload.bytes).ok())
            .map(|p| p.proposal_id)
            .filter(|id| seen.insert(*id))
            .collect()
    }
}

fn tally_label(
    r: Result<rrn_governance::tally::VoteTally, TallyError>,
) -> Result<rrn_governance::tally::VoteTally, &'static str> {
    r.map_err(|e| match e {
        TallyError::NoCharter => "no charter",
        TallyError::UnknownProposal(_) => "unknown proposal",
        other => panic!("unexpected tally error: {other}"),
    })
}

fn assert_records_eq(got: &ProposalRecords, want: &ProposalRecords, id: &ProposalId) {
    assert_eq!(got.proposal, want.proposal, "proposal {id}");
    assert_eq!(got.cosigners, want.cosigners, "cosigners {id}");
    assert_eq!(got.open_seq, want.open_seq, "open_seq {id}");
    assert_eq!(got.open_time, want.open_time, "open_time {id}");
}

fn assert_matches_reference(world: &World, state: &GovernanceState<'_>, nows: &[i64]) {
    let db = &world.db;
    let st = world.st();
    assert_eq!(
        state.proposals().unwrap(),
        reference::all_proposals(db, &st),
        "all_proposals"
    );
    assert_eq!(
        state.charter_timeline().unwrap(),
        reference::charter_timeline(db, &st).as_slice(),
        "charter_timeline"
    );
    assert_eq!(
        state.effective_charter().unwrap(),
        reference::effective_charter(db, &st)
    );
    for id in world.proposal_ids() {
        let want = reference::proposal_records(db, &id, &st);
        assert_records_eq(&state.records(&id).unwrap(), &want, &id);
        assert_eq!(
            state.votes(&id).unwrap(),
            reference::votes(db, &id, &st),
            "votes {id}"
        );
        let threshold = want
            .proposal
            .as_ref()
            .map(|_| reference::cosign_threshold(db, want.open_time, want.open_seq, &st));
        assert_eq!(
            state.cosign_threshold(&id).unwrap(),
            threshold,
            "threshold {id}"
        );
        for &now in nows {
            assert_eq!(
                state.phase(&id, now).unwrap(),
                threshold.and_then(|t| reference::phase(&want, t, now)),
                "phase {id} at {now}"
            );
            assert_eq!(
                tally_label(state.tally(&id, now)),
                reference::tally(db, &id, now, &st),
                "tally {id} at {now}"
            );
        }
    }
    for &now in nows {
        assert_eq!(
            state.enacted_statutes(now).unwrap(),
            reference::enacted_statutes(db, now, &st),
            "enacted_statutes at {now}"
        );
        assert_eq!(
            state.due_for_enactment(now).unwrap(),
            reference::due_for_enactment(db, now, &st),
            "due_for_enactment at {now}"
        );
    }
}

fn probe_instants(world: &World) -> Vec<i64> {
    let mut nows = vec![world.now, world.now + 3 * DAY, world.now + 60 * DAY];
    nows.extend(
        reference::all_proposals(&world.db, &world.st())
            .iter()
            .filter(|p| p.implementation_at > p.voting_ends_at + 1)
            .map(|p| p.voting_ends_at + 1),
    );
    nows.sort_unstable();
    nows.dedup();
    nows
}

#[test]
fn state_matches_reference() {
    let name = concat!(module_path!(), "::state_matches_reference");
    check(name, plan_strategy(6..16), |plan| {
        let mut world = World::new(&plan);
        for op in &plan.ops {
            world.apply(op);
        }
        world.finish(&plan);
        let state = GovernanceState::derive(&world.db, &world.st()).unwrap();
        assert_matches_reference(&world, &state, &probe_instants(&world));
    });
}

#[test]
fn memo_reuse_matches_a_fresh_derivation() {
    let name = concat!(module_path!(), "::memo_reuse_matches_a_fresh_derivation");
    check(name, plan_strategy(8..20), |plan| {
        let mut world = World::new(&plan);
        let (first, second) = plan.ops.split_at(plan.ops.len() / 2);
        for op in first {
            world.apply(op);
        }
        let mut memo = ConcludedMemo::default();
        let st = world.st();
        let warm = world.now + 10 * DAY;
        {
            let state = GovernanceState::derive_with(&world.db, &st, warm, &mut memo).unwrap();
            touch(&state, warm);
        }
        world.now = warm;
        for op in second {
            world.apply(op);
        }
        world.finish(&plan);
        let later = world.now + 10 * DAY;
        let fresh = GovernanceState::derive(&world.db, &st).unwrap();
        let memoized = GovernanceState::derive_with(&world.db, &st, later, &mut memo).unwrap();
        assert_same(&world, &memoized, &fresh, &[world.now, later]);
    });
}

fn touch(state: &GovernanceState<'_>, now: i64) {
    for p in state.proposals().unwrap() {
        let _ = state.tally(&p.proposal_id, now);
        state.records(&p.proposal_id).unwrap();
    }
    state.enacted_statutes(now).unwrap();
    state.due_for_enactment(now).unwrap();
}

fn assert_same(world: &World, got: &GovernanceState<'_>, want: &GovernanceState<'_>, nows: &[i64]) {
    assert_eq!(got.proposals().unwrap(), want.proposals().unwrap());
    assert_eq!(
        got.charter_timeline().unwrap(),
        want.charter_timeline().unwrap()
    );
    for id in world.proposal_ids() {
        assert_records_eq(&got.records(&id).unwrap(), &want.records(&id).unwrap(), &id);
        assert_eq!(
            got.cosign_threshold(&id).unwrap(),
            want.cosign_threshold(&id).unwrap()
        );
        for &now in nows {
            assert_eq!(got.phase(&id, now).unwrap(), want.phase(&id, now).unwrap());
            assert_eq!(
                tally_label(got.tally(&id, now)),
                tally_label(want.tally(&id, now))
            );
        }
    }
    for &now in nows {
        assert_eq!(
            got.enacted_statutes(now).unwrap(),
            want.enacted_statutes(now).unwrap()
        );
        assert_eq!(
            got.due_for_enactment(now).unwrap(),
            want.due_for_enactment(now).unwrap()
        );
    }
}
