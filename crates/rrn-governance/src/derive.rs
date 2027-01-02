//! Governance state derived from one pass over the log.
//!
//! Every governance read (a tally, the proposal list, the charter timeline, the
//! statutes in force, the enactment sweep) is a function of the log.
//! [`GovernanceState::derive`] reads the log once, collects every governance
//! record, and answers each of those questions from memory. A question that needs
//! an electorate (an author's, co-signer's or voter's eligibility, a co-sign
//! threshold, a quorum denominator) builds one [`ScoringContext`] per distinct pin
//! position, lazily, keeps the electorate it yields, and drops the context. A
//! request therefore costs one log pass plus one scoring context per pin it
//! touches, linear in proposals.
//!
//! A state is a stack value, like a [`ScoringContext`]: built, used and dropped on
//! one thread within one request. Its memos are `RefCell`s, so it is `!Sync`.
//!
//! A writer can also keep a [`ConcludedMemo`] across requests, so a sweep or a
//! view derives only the proposals still open.

use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::{decode_kinded, KindedCbor};
use rrn_identity::address::Address;
use rrn_reputation::context::ScoringContext;
use rrn_reputation::model::BAND_MEMBER_MIN;
use rrn_reputation::staking::BOOTSTRAP_GRACE_THRESHOLD;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::charter::{Charter, SignedCharter, CHARTER_KIND};
use crate::emergency::{emergency_measure_approved, emergency_timeline, ActiveEmergency};
use crate::proposal::{
    check_amendment_chains, Proposal, ProposalCosign, ProposalError, ProposalId, ProposalKind,
    ProposalPhase, ProposalRecords, COSIGN_KIND, DEFAULT_COSIGN_THRESHOLD, PROPOSAL_KIND,
};
use crate::statute::{EnactedStatute, ProposalImplemented, IMPLEMENTED_KIND};
use crate::tally::{
    charter_in_force, thresholds, CharterEpoch, ProposalOutcome, TallyError, VoteTally,
};
use crate::vote::{Vote, VoteChoice, VOTE_KIND};
use crate::window::{ProposalWindow, WINDOW_KIND};

struct Electorate {
    electorate_size: u32,
    /// Wider than the grace electorate, which also requires enrollment.
    eligible: HashSet<Address>,
}

impl Electorate {
    fn build(
        db: &Database,
        station: &PublicKey,
        founders: &[Address],
        at_time: i64,
        max_seq: u64,
    ) -> Result<Self, ProposalError> {
        let ctx = ScoringContext::new(db, station, max_seq)?;
        let in_grace = ctx.established_member_count(at_time) < BOOTSTRAP_GRACE_THRESHOLD;
        let electorate_size = ctx.grace_electorate(founders, at_time).len() as u32;
        let mut eligible: HashSet<Address> = ctx
            .known_addresses()
            .iter()
            .filter(|a| ctx.score(a, at_time).composite() >= BAND_MEMBER_MIN)
            .copied()
            .collect();
        if in_grace {
            eligible.extend(founders.iter().copied());
        }
        Ok(Electorate {
            electorate_size,
            eligible,
        })
    }

    /// ADR-0039.
    fn cosign_threshold(&self) -> u32 {
        DEFAULT_COSIGN_THRESHOLD.min(self.electorate_size.saturating_sub(1))
    }
}

pub(crate) fn cosign_threshold_at(
    db: &Database,
    founders: &[Address],
    open_time: i64,
    open_seq: u64,
    station: &PublicKey,
) -> Result<u32, ProposalError> {
    Ok(Electorate::build(db, station, founders, open_time, open_seq)?.cosign_threshold())
}

struct Candidate {
    proposal: Proposal,
    proposal_seq: u64,
    open_seq: u64,
    open_time: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Standing {
    cosign_threshold: u32,
    cosigners: HashSet<Address>,
}

impl Standing {
    fn published(&self) -> bool {
        self.cosigners.len() as u32 >= self.cosign_threshold
    }
}

enum Concluded {
    Unauthorized {
        as_of_seq: u64,
    },
    Settled {
        as_of_seq: u64,
        standing: Arc<Standing>,
        tally: VoteTally,
    },
}

impl Concluded {
    fn as_of_seq(&self) -> u64 {
        match self {
            Concluded::Unauthorized { as_of_seq } | Concluded::Settled { as_of_seq, .. } => {
                *as_of_seq
            }
        }
    }
}

/// The settled facts of every proposal whose window has closed, kept by a writer
/// across requests so a sweep or a view derives only the proposals still open.
///
/// A cache: held in memory, never persisted, empty after a
/// restart, and rebuilt by the next derivation. An entry is written only once the
/// writer's admission instant has passed the proposal's `voting_ends_at`; from
/// then on the writer admits no co-signature or ballot for it, its pins sit below
/// the log tail, and the charter that governs it is fixed. The memo is cleared if
/// the founder charter or the emergency timeline changes, or if the log shows a
/// co-signature or ballot for a memoized proposal that arrived after it was
/// memoized. A replica pulls ballots late, so it never keeps one; append guards
/// never read one.
#[derive(Default)]
pub struct ConcludedMemo {
    root: Option<Hash>,
    emergencies: Vec<ActiveEmergency>,
    entries: HashMap<ProposalId, Concluded>,
}

impl ConcludedMemo {
    /// How many concluded proposals are memoized.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is memoized.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn revalidate(
        &mut self,
        root: Option<Hash>,
        emergencies: &[ActiveEmergency],
        cosigns: &HashMap<ProposalId, Vec<(u64, Address)>>,
        ballots: &HashMap<ProposalId, Vec<(u64, Address, VoteChoice)>>,
    ) {
        let moved = self.entries.iter().any(|(id, entry)| {
            let as_of = entry.as_of_seq();
            cosigns
                .get(id)
                .is_some_and(|c| c.iter().any(|(seq, _)| *seq > as_of))
                || ballots
                    .get(id)
                    .is_some_and(|b| b.iter().any(|(seq, ..)| *seq > as_of))
        });
        if self.root != root || self.emergencies != emergencies || moved {
            self.entries.clear();
            self.root = root;
            self.emergencies = emergencies.to_vec();
        }
    }
}

struct MemoUse<'a> {
    memo: RefCell<&'a mut ConcludedMemo>,
    admission: i64,
    tail_seq: u64,
}

/// The electorate a co-signature on `c` is judged in: where it opened.
fn cosign_pin(c: &Candidate) -> (i64, u64) {
    (c.open_time, c.open_seq)
}

/// What an open proposal asks of a member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProposalMove {
    /// A co-signature, while the proposal is not yet published.
    Cosign,
    /// A ballot, once it is.
    Vote,
}

/// Governance state derived from one pass over the log. See the module docs.
pub struct GovernanceState<'a> {
    db: &'a Database,
    station: PublicKey,
    founders: Vec<Address>,
    root: Option<Charter>,
    candidates: Vec<Candidate>,
    index: HashMap<ProposalId, usize>,
    cosigns: HashMap<ProposalId, Vec<(u64, Address)>>,
    ballots: HashMap<ProposalId, Vec<(u64, Address, VoteChoice)>>,
    enactments: Vec<(u64, ProposalImplemented)>,
    emergencies: Vec<ActiveEmergency>,
    memo: Option<MemoUse<'a>>,
    pins: RefCell<HashMap<(u64, i64), Rc<Electorate>>>,
    standings: RefCell<HashMap<ProposalId, Option<Arc<Standing>>>>,
    tallies: RefCell<HashMap<ProposalId, VoteTally>>,
    timeline: OnceCell<Vec<CharterEpoch>>,
}

impl<'a> GovernanceState<'a> {
    /// Derives the governance state of `db`'s log, pinning station-signed records
    /// to `station`.
    pub fn derive(db: &'a Database, station: &PublicKey) -> Result<Self, ProposalError> {
        let (state, _) = Self::read(db, station)?;
        Ok(state)
    }

    /// [`derive`](Self::derive), answering concluded proposals from `memo` and
    /// adding each proposal it settles whose window closed before the admission
    /// instant `now.max(tail.created_at)`. For a writer only; see
    /// [`ConcludedMemo`].
    pub fn derive_with(
        db: &'a Database,
        station: &PublicKey,
        now: i64,
        memo: &'a mut ConcludedMemo,
    ) -> Result<Self, ProposalError> {
        let (mut state, tail) = Self::read(db, station)?;
        memo.revalidate(
            state.root.as_ref().map(Charter::hash),
            &state.emergencies,
            &state.cosigns,
            &state.ballots,
        );
        let (tail_seq, admission) = match tail {
            Some((seq, created_at)) => (seq, now.max(created_at)),
            None => (0, now),
        };
        state.memo = Some(MemoUse {
            memo: RefCell::new(memo),
            admission,
            tail_seq,
        });
        Ok(state)
    }

    fn read(
        db: &'a Database,
        station: &PublicKey,
    ) -> Result<(Self, Option<(u64, i64)>), ProposalError> {
        let mut proposals: Vec<(Proposal, u64)> = Vec::new();
        let mut seen: HashSet<ProposalId> = HashSet::new();
        let mut windows: HashMap<ProposalId, (ProposalWindow, u64)> = HashMap::new();
        let mut cosigns: HashMap<ProposalId, Vec<(u64, Address)>> = HashMap::new();
        let mut ballots: HashMap<ProposalId, Vec<(u64, Address, VoteChoice)>> = HashMap::new();
        let mut enactments = Vec::new();
        let mut root: Option<(u32, u64, Charter)> = None;
        let log = AppendLog::new(db);
        // Read before the records, so a memo entry never claims to cover more
        // of the log than was read.
        let tail = log.tail()?.map(|entry| (entry.seq, entry.created_at));

        let kinds = [
            PROPOSAL_KIND,
            COSIGN_KIND,
            VOTE_KIND,
            WINDOW_KIND,
            IMPLEMENTED_KIND,
            CHARTER_KIND,
        ];
        for entry in log.iter_kinds(1, &kinds) {
            let entry = entry?;
            let Ok(KindedCbor {
                kind: Some(kind),
                cbor,
            }) = decode_kinded(&entry.payload.bytes)
            else {
                continue;
            };
            let signer = &entry.payload.signer;
            match kind.as_str() {
                PROPOSAL_KIND => {
                    let Ok(p) = Proposal::try_from(cbor) else {
                        continue;
                    };
                    if Address::from_public_key(*signer) == p.author
                        && p.validate().is_ok()
                        && seen.insert(p.proposal_id)
                    {
                        proposals.push((p, entry.seq));
                    }
                }
                COSIGN_KIND => {
                    let Ok(c) = ProposalCosign::try_from(cbor) else {
                        continue;
                    };
                    if Address::from_public_key(*signer) == c.cosigner {
                        cosigns
                            .entry(c.proposal_id)
                            .or_default()
                            .push((entry.seq, c.cosigner));
                    }
                }
                VOTE_KIND => {
                    let Ok(v) = Vote::try_from(cbor) else {
                        continue;
                    };
                    if Address::from_public_key(*signer) == v.voter {
                        ballots
                            .entry(v.proposal_id)
                            .or_default()
                            .push((entry.seq, v.voter, v.choice));
                    }
                }
                WINDOW_KIND => {
                    let Ok(w) = ProposalWindow::try_from(cbor) else {
                        continue;
                    };
                    if signer == station {
                        windows.entry(w.proposal_id).or_insert((w, entry.seq));
                    }
                }
                IMPLEMENTED_KIND => {
                    let Ok(record) = ProposalImplemented::try_from(cbor) else {
                        continue;
                    };
                    if signer == station {
                        enactments.push((entry.seq, record));
                    }
                }
                CHARTER_KIND => {
                    let Ok(signed) = SignedCharter::try_from(cbor) else {
                        continue;
                    };
                    if signed.verify_founders().is_err() {
                        continue;
                    }
                    let version = signed.charter().version;
                    if root.as_ref().is_none_or(|(v, seq, _)| {
                        version > *v || (version == *v && entry.seq > *seq)
                    }) {
                        root = Some((version, entry.seq, signed.charter().clone()));
                    }
                }
                _ => {}
            }
        }

        let candidates: Vec<Candidate> = proposals
            .into_iter()
            .filter_map(|(mut proposal, proposal_seq)| {
                let (w, open_seq) = windows.get(&proposal.proposal_id)?;
                proposal.voting_ends_at = w.voting_ends_at;
                proposal.implementation_at = w.implementation_at;
                Some(Candidate {
                    proposal,
                    proposal_seq,
                    open_seq: *open_seq,
                    open_time: w.admitted_at,
                })
            })
            .collect();
        let index = candidates
            .iter()
            .enumerate()
            .map(|(i, c)| (c.proposal.proposal_id, i))
            .collect();
        let root = root.map(|(_, _, charter)| charter);
        let founders = root
            .as_ref()
            .map(|c| c.founders.clone())
            .unwrap_or_default();
        let emergencies = emergency_timeline(db, station).map_err(Box::new)?;

        let state = GovernanceState {
            db,
            station: *station,
            founders,
            root,
            candidates,
            index,
            cosigns,
            ballots,
            enactments,
            emergencies,
            memo: None,
            pins: RefCell::new(HashMap::new()),
            standings: RefCell::new(HashMap::new()),
            tallies: RefCell::new(HashMap::new()),
            timeline: OnceCell::new(),
        };
        Ok((state, tail))
    }

    /// How many distinct electorate pins this state has built a scoring context
    /// for.
    pub fn pins_built(&self) -> usize {
        self.pins.borrow().len()
    }

    /// Every authorized proposal, in log order of its first author-signed entry.
    pub fn proposals(&self) -> Result<Vec<Proposal>, ProposalError> {
        let mut out = Vec::new();
        for c in &self.candidates {
            if self.standing(c)?.is_some() {
                out.push(c.proposal.clone());
            }
        }
        Ok(out)
    }

    /// The proposal and its counted co-signers, or empty records when the log has
    /// no authorized record of it.
    pub fn records(&self, id: &ProposalId) -> Result<ProposalRecords, ProposalError> {
        let Some((c, standing)) = self.authorized(id)? else {
            return Ok(ProposalRecords::default());
        };
        Ok(ProposalRecords {
            proposal: Some(c.proposal.clone()),
            cosigners: standing.cosigners.clone(),
            open_seq: c.open_seq,
            open_time: c.open_time,
        })
    }

    /// The co-sign threshold of an authorized proposal.
    pub fn cosign_threshold(&self, id: &ProposalId) -> Result<Option<u32>, ProposalError> {
        Ok(self.authorized(id)?.map(|(_, s)| s.cosign_threshold))
    }

    /// The phase of an authorized proposal at `now`.
    pub fn phase(&self, id: &ProposalId, now: i64) -> Result<Option<ProposalPhase>, ProposalError> {
        let Some((c, standing)) = self.authorized(id)? else {
            return Ok(None);
        };
        let published = standing.published();
        Ok(Some(if now > c.proposal.voting_ends_at {
            ProposalPhase::Concluded { published }
        } else if published {
            ProposalPhase::Voting
        } else {
            ProposalPhase::Deliberation
        }))
    }

    /// The counted ballots on a proposal: empty unless it is authorized and
    /// published.
    pub fn votes(&self, id: &ProposalId) -> Result<HashMap<Address, VoteChoice>, ProposalError> {
        match self.authorized(id)? {
            Some((c, standing)) => self.counted(c, &standing, u64::MAX),
            None => Ok(HashMap::new()),
        }
    }

    /// A proposal's tally at `now`, against the charter in force at its open
    /// position.
    pub fn tally(&self, id: &ProposalId, now: i64) -> Result<VoteTally, TallyError> {
        let timeline = self.charter_timeline()?;
        if timeline.is_empty() {
            return Err(TallyError::NoCharter);
        }
        let Some((c, standing)) = self.authorized(id)? else {
            return Err(TallyError::UnknownProposal(*id));
        };
        let governing = charter_in_force(timeline, c.open_seq).ok_or(TallyError::NoCharter)?;
        let mut tally = self.settled(c, &standing, governing)?;
        tally.outcome = tally.outcome.filter(|_| now > c.proposal.voting_ends_at);
        Ok(tally)
    }

    /// The community's Charters in the order they took force; see
    /// [`crate::tally::charter_timeline`].
    pub fn charter_timeline(&self) -> Result<&[CharterEpoch], ProposalError> {
        if let Some(timeline) = self.timeline.get() {
            return Ok(timeline);
        }
        let timeline = self.fold()?;
        Ok(self.timeline.get_or_init(|| timeline))
    }

    /// The Charter in force at log position `seq`.
    pub fn charter_at(&self, seq: u64) -> Result<Option<Charter>, ProposalError> {
        Ok(charter_in_force(self.charter_timeline()?, seq).cloned())
    }

    /// The Charter of the timeline's last epoch.
    pub fn effective_charter(&self) -> Result<Option<Charter>, ProposalError> {
        Ok(self.charter_timeline()?.last().map(|e| e.charter.clone()))
    }

    /// Every proposal in force at `now`; see [`crate::statute::enacted_statutes`].
    pub fn enacted_statutes(&self, now: i64) -> Result<Vec<EnactedStatute>, ProposalError> {
        let timeline = self.charter_timeline()?;
        let mut out: Vec<EnactedStatute> = Vec::new();
        for (seq, record) in &self.enactments {
            let Some((c, standing)) = self.authorized(&record.proposal_id)? else {
                continue;
            };
            let proposal = &c.proposal;
            if record.implemented_at < proposal.implementation_at {
                continue;
            }
            if let ProposalKind::Emergency { expires_at } = proposal.kind {
                if now > expires_at {
                    continue;
                }
            }
            let Some(governing) = charter_in_force(timeline, c.open_seq) else {
                continue;
            };
            if self.settled(c, &standing, governing)?.outcome != Some(ProposalOutcome::Passed) {
                continue;
            }
            if matches!(proposal.kind, ProposalKind::CharterAmendment { .. })
                && !timeline.iter().any(|epoch| epoch.from_seq == *seq)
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
                proposal: proposal.clone(),
                implemented_at: record.implemented_at,
            });
        }
        Ok(out)
    }

    /// The proposals the enactment sweep should enact at `now`: concluded,
    /// passed, due (`now >= implementation_at`), and with no station-signed
    /// enactment record yet. In log order.
    pub fn due_for_enactment(&self, now: i64) -> Result<Vec<Proposal>, ProposalError> {
        let timeline = self.charter_timeline()?;
        if timeline.is_empty() {
            return Ok(Vec::new());
        }
        let implemented: HashSet<ProposalId> =
            self.enactments.iter().map(|(_, r)| r.proposal_id).collect();
        let mut due = Vec::new();
        for c in &self.candidates {
            let proposal = &c.proposal;
            if now <= proposal.voting_ends_at {
                continue;
            }
            let Some(standing) = self.standing(c)? else {
                continue;
            };
            let Some(governing) = charter_in_force(timeline, c.open_seq) else {
                continue;
            };
            // Settled even when already enacted, so a writer's memo covers it.
            let passed =
                self.settled(c, &standing, governing)?.outcome == Some(ProposalOutcome::Passed);
            if passed
                && now >= proposal.implementation_at
                && !implemented.contains(&proposal.proposal_id)
            {
                due.push(proposal.clone());
            }
        }
        Ok(due)
    }

    /// The authorized proposals still open at `now` whose electorate holds
    /// `member`, in log order, each with whether its ballot is already counted.
    pub fn open_to(
        &self,
        member: &Address,
        now: i64,
    ) -> Result<Vec<(Proposal, bool)>, ProposalError> {
        let mut open = Vec::new();
        for c in &self.candidates {
            if now > c.proposal.voting_ends_at {
                continue;
            }
            let Some(standing) = self.standing(c)? else {
                continue;
            };
            let (pin_time, pin_seq) = self.ballot_pin(c);
            if self
                .electorate(pin_time, pin_seq)?
                .eligible
                .contains(member)
            {
                let voted = self.counted(c, &standing, u64::MAX)?.contains_key(member);
                open.push((c.proposal.clone(), voted));
            }
        }
        Ok(open)
    }

    /// The move each proposal open at `now` asks of `member`, in log order:
    /// only one the write door would take from them.
    pub fn moves_for(
        &self,
        member: &Address,
        now: i64,
    ) -> Result<Vec<(Proposal, ProposalMove)>, ProposalError> {
        let mut moves = Vec::new();
        for c in &self.candidates {
            if now > c.proposal.voting_ends_at {
                continue;
            }
            let Some(standing) = self.standing(c)? else {
                continue;
            };
            let ((pin_time, pin_seq), asked) = if standing.published() {
                if self.counted(c, &standing, u64::MAX)?.contains_key(member) {
                    continue;
                }
                (self.ballot_pin(c), ProposalMove::Vote)
            } else {
                if c.proposal.author == *member || standing.cosigners.contains(member) {
                    continue;
                }
                (cosign_pin(c), ProposalMove::Cosign)
            };
            if self
                .electorate(pin_time, pin_seq)?
                .eligible
                .contains(member)
            {
                moves.push((c.proposal.clone(), asked));
            }
        }
        Ok(moves)
    }

    /// Whether any emergency in force at `now` holds `member` in the electorate
    /// it pinned at its activation (ADR-0023 §3c).
    pub fn holds_emergency_vote(&self, member: &Address, now: i64) -> Result<bool, ProposalError> {
        for emergency in self.emergencies.iter().filter(|e| e.is_active_at(now)) {
            let pinned = self.electorate(emergency.activation_instant, emergency.activation_seq)?;
            if pinned.eligible.contains(member) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn authorized(
        &self,
        id: &ProposalId,
    ) -> Result<Option<(&Candidate, Arc<Standing>)>, ProposalError> {
        let Some(c) = self.index.get(id).map(|&i| &self.candidates[i]) else {
            return Ok(None);
        };
        Ok(self.standing(c)?.map(|s| (c, s)))
    }

    fn memoizable(&self, c: &Candidate) -> bool {
        self.memo
            .as_ref()
            .is_some_and(|m| m.admission > c.proposal.voting_ends_at)
    }

    fn memoized(&self, id: &ProposalId) -> Option<(Option<Arc<Standing>>, Option<VoteTally>)> {
        let m = self.memo.as_ref()?.memo.borrow();
        Some(match m.entries.get(id)? {
            Concluded::Unauthorized { .. } => (None, None),
            Concluded::Settled {
                standing, tally, ..
            } => (Some(Arc::clone(standing)), Some(*tally)),
        })
    }

    fn memoize(&self, id: ProposalId, entry: impl FnOnce(u64) -> Concluded) {
        if let Some(m) = &self.memo {
            m.memo
                .borrow_mut()
                .entries
                .entry(id)
                .or_insert_with(|| entry(m.tail_seq));
        }
    }

    fn electorate(&self, at_time: i64, seq: u64) -> Result<Rc<Electorate>, ProposalError> {
        if let Some(e) = self.pins.borrow().get(&(seq, at_time)) {
            return Ok(Rc::clone(e));
        }
        let e = Rc::new(Electorate::build(
            self.db,
            &self.station,
            &self.founders,
            at_time,
            seq,
        )?);
        self.pins.borrow_mut().insert((seq, at_time), Rc::clone(&e));
        Ok(e)
    }

    fn standing(&self, c: &Candidate) -> Result<Option<Arc<Standing>>, ProposalError> {
        let id = c.proposal.proposal_id;
        if let Some(s) = self.standings.borrow().get(&id) {
            return Ok(s.clone());
        }
        let standing = match self.memoized(&id) {
            Some((standing, _)) => standing,
            None => {
                let open = self.electorate(c.open_time, c.open_seq)?;
                if open.eligible.contains(&c.proposal.author) {
                    let cosigners = self
                        .cosigns
                        .get(&id)
                        .into_iter()
                        .flatten()
                        .map(|(_, a)| *a)
                        .filter(|a| *a != c.proposal.author && open.eligible.contains(a))
                        .collect();
                    Some(Arc::new(Standing {
                        cosign_threshold: open.cosign_threshold(),
                        cosigners,
                    }))
                } else {
                    if self.memoizable(c) {
                        self.memoize(id, |as_of_seq| Concluded::Unauthorized { as_of_seq });
                    }
                    None
                }
            }
        };
        self.standings.borrow_mut().insert(id, standing.clone());
        Ok(standing)
    }

    /// ADR-0023 §3c.
    fn ballot_pin(&self, c: &Candidate) -> (i64, u64) {
        match self.governing_emergency(c) {
            Some(e) => (e.activation_instant, e.activation_seq),
            None => (c.open_time, c.open_seq),
        }
    }

    fn governing_emergency(&self, c: &Candidate) -> Option<&ActiveEmergency> {
        if !c.proposal.kind.is_emergency() {
            return None;
        }
        self.emergencies
            .iter()
            .find(|e| e.governs(c.open_time, c.open_seq))
    }

    fn counted(
        &self,
        c: &Candidate,
        standing: &Standing,
        before: u64,
    ) -> Result<HashMap<Address, VoteChoice>, ProposalError> {
        let mut counted = HashMap::new();
        if !standing.published() {
            return Ok(counted);
        }
        let (pin_time, pin_seq) = self.ballot_pin(c);
        let electorate = self.electorate(pin_time, pin_seq)?;
        for (seq, voter, choice) in self
            .ballots
            .get(&c.proposal.proposal_id)
            .into_iter()
            .flatten()
        {
            if *seq <= c.open_seq || *seq >= before || !electorate.eligible.contains(voter) {
                continue;
            }
            counted.entry(*voter).or_insert(*choice);
        }
        Ok(counted)
    }

    fn count(
        &self,
        c: &Candidate,
        standing: &Standing,
        governing: &Charter,
        before: u64,
    ) -> Result<VoteTally, ProposalError> {
        let kind = &c.proposal.kind;
        let (quorum_pct, approval_pct) =
            thresholds(kind, governing, self.governing_emergency(c).is_some());
        let (mut yes, mut no, mut abstain) = (0u32, 0u32, 0u32);
        for choice in self.counted(c, standing, before)?.into_values() {
            match choice {
                VoteChoice::Yes => yes += 1,
                VoteChoice::No => no += 1,
                VoteChoice::Abstain => abstain += 1,
            }
        }
        let (pin_time, pin_seq) = self.ballot_pin(c);
        let eligible = self.electorate(pin_time, pin_seq)?.electorate_size;
        let participation = yes + no + abstain;
        let decisive = yes + no;
        let quorum_met =
            u64::from(participation) * 100 >= u64::from(quorum_pct) * u64::from(eligible);
        let approval_met = if kind.is_emergency() {
            emergency_measure_approved(yes, decisive, approval_pct)
        } else {
            decisive > 0 && u64::from(yes) * 100 >= u64::from(approval_pct) * u64::from(decisive)
        };
        let outcome = if quorum_met && approval_met {
            ProposalOutcome::Passed
        } else {
            ProposalOutcome::Failed
        };
        Ok(VoteTally {
            proposal_id: c.proposal.proposal_id,
            yes_count: yes,
            no_count: no,
            abstain_count: abstain,
            eligible_voters: eligible,
            quorum_met,
            approval_met,
            outcome: Some(outcome),
        })
    }

    /// `governing` must be the charter in force at `c`'s open position.
    fn settled(
        &self,
        c: &Candidate,
        standing: &Arc<Standing>,
        governing: &Charter,
    ) -> Result<VoteTally, ProposalError> {
        let id = c.proposal.proposal_id;
        if let Some(t) = self.tallies.borrow().get(&id) {
            return Ok(*t);
        }
        let tally = match self.memoized(&id) {
            Some((_, Some(tally))) => tally,
            _ => {
                let tally = self.count(c, standing, governing, u64::MAX)?;
                if self.memoizable(c) {
                    self.memoize(id, |as_of_seq| Concluded::Settled {
                        as_of_seq,
                        standing: Arc::clone(standing),
                        tally,
                    });
                }
                tally
            }
        };
        self.tallies.borrow_mut().insert(id, tally);
        Ok(tally)
    }

    fn fold(&self) -> Result<Vec<CharterEpoch>, ProposalError> {
        let Some(root) = &self.root else {
            return Ok(Vec::new());
        };
        let mut epochs = vec![CharterEpoch {
            from_seq: 0,
            charter: root.clone(),
        }];
        for (seq, record) in &self.enactments {
            let Some(c) = self
                .index
                .get(&record.proposal_id)
                .map(|&i| &self.candidates[i])
            else {
                continue;
            };
            let ProposalKind::CharterAmendment { new_charter } = &c.proposal.kind else {
                continue;
            };
            if record.implemented_at < c.proposal.implementation_at
                || c.proposal_seq >= *seq
                || c.open_seq >= *seq
            {
                continue;
            }
            let Some(standing) = self.standing(c)? else {
                continue;
            };
            let Some(governing) = charter_in_force(&epochs, c.open_seq).cloned() else {
                continue;
            };
            let cosigns = self.cosigns.get(&record.proposal_id).into_iter().flatten();
            let late_cosign = cosigns.clone().any(|(s, _)| s >= seq);
            let late_ballot = self
                .ballots
                .get(&record.proposal_id)
                .is_some_and(|b| b.iter().any(|(s, ..)| s >= seq));
            let tally = if late_cosign || late_ballot {
                let before_enactment = Standing {
                    cosign_threshold: standing.cosign_threshold,
                    cosigners: cosigns
                        .filter(|(s, a)| s < seq && standing.cosigners.contains(a))
                        .map(|(_, a)| *a)
                        .collect(),
                };
                self.count(c, &before_enactment, &governing, *seq)?
            } else {
                self.settled(c, &standing, &governing)?
            };
            if tally.outcome != Some(ProposalOutcome::Passed) {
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
                from_seq: *seq,
                charter: new_charter.clone(),
            });
        }
        Ok(epochs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::charter::{
        create_charter, store_charter, AmendmentRules, CharterParams, GovernanceStructure,
    };
    use crate::proposal::{append_cosign, append_proposal};
    use rrn_crypto::keypair::{Keypair, SecretKey};
    use rrn_crypto::signed::SignedPayload;
    use rrn_reputation::testutil::establish_members;
    use rrn_storage::migrations;

    const DAY: i64 = 86_400;
    const NOW: i64 = 20 * 7 * DAY;

    fn addr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    fn read_all(state: &GovernanceState<'_>, now: i64) -> Vec<(i64, u64)> {
        let mut pins = Vec::new();
        for p in state.proposals().unwrap() {
            let records = state.records(&p.proposal_id).unwrap();
            pins.push((records.open_time, records.open_seq));
            state.phase(&p.proposal_id, now).unwrap();
            state.tally(&p.proposal_id, now).unwrap();
        }
        state.enacted_statutes(now).unwrap();
        state.due_for_enactment(now).unwrap();
        pins
    }

    #[test]
    fn one_pin_per_open_position() {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        let station = Keypair::from_secret(SecretKey::from_bytes([0x5a; 32]));
        let st = station.public_key();
        let members = establish_members(&db, &station, 8, NOW);
        let params = CharterParams {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec![],
            rights_floor: vec![],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            founders: members[..3].iter().map(addr).collect(),
            created_at: NOW,
            previous_hash: None,
        };
        let signed = create_charter(params, &members[..3]).unwrap();
        store_charter(&mut AppendLog::new(&db), &db, &station, signed, NOW).unwrap();
        let charter = crate::tally::effective_charter(&db, &st).unwrap().unwrap();

        let mut log = AppendLog::new(&db);
        for round in 0..5 {
            for (i, author) in members.iter().enumerate() {
                let at = NOW + (round * 8 + i) as i64 * 60;
                let p = Proposal::new(
                    addr(author),
                    format!("Motion {round}-{i}"),
                    "Details.".into(),
                    ProposalKind::Statute,
                    at,
                )
                .unwrap();
                append_proposal(
                    &mut log,
                    SignedPayload::sign(p.clone(), author),
                    &db,
                    &station,
                    &charter,
                    at,
                )
                .unwrap();
                for k in 1..=3 {
                    let c = &members[(i + k) % members.len()];
                    let cosign = ProposalCosign {
                        proposal_id: p.proposal_id,
                        cosigner: addr(c),
                        cosigned_at: at,
                    };
                    append_cosign(&mut log, SignedPayload::sign(cosign, c), &db, &st, at).unwrap();
                }
            }
        }

        let open = NOW + DAY;
        let state = GovernanceState::derive(&db, &st).unwrap();
        let pins: HashSet<(i64, u64)> = read_all(&state, open).into_iter().collect();
        assert_eq!(
            pins.len(),
            40,
            "8 authors × 5 statutes, each at its own open"
        );
        assert!(
            state.pins_built() <= pins.len(),
            "{} pins built",
            state.pins_built()
        );

        let closed = NOW + 30 * DAY;
        let mut memo = ConcludedMemo::default();
        read_all(
            &GovernanceState::derive_with(&db, &st, closed, &mut memo).unwrap(),
            closed,
        );
        assert_eq!(memo.len(), 40, "one entry per concluded proposal");
        let warm = GovernanceState::derive_with(&db, &st, closed, &mut memo).unwrap();
        read_all(&warm, closed);
        assert_eq!(
            warm.pins_built(),
            0,
            "a warm memo answers every concluded proposal"
        );
    }
}
