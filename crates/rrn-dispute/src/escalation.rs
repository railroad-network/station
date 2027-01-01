//! The optional governance escalation and appeal path (ADR-0014 §5, ADR-0045).
//!
//! A sortition jury is the primary adjudicator, but two contested cases have no
//! jury answer: the eligible pool is too small to seat a panel at all
//! ([`EscalationReason::CannotSeat`]), or a party contests the jury's ruling
//! ([`EscalationReason::Appeal`]). For those, a party may put the question to the
//! whole established-member electorate — the same "one member, one vote" body
//! `rrn-governance` uses — on a **bounded vote that changes nothing unless
//! enough of them vote against what already stands**.
//!
//! This is a *dispute-native* vote, not a governance proposal: a single aggrieved
//! party opens it (no co-sign gate), and it runs on the dispute's own short window
//! (not the Charter's multi-week deliberation window). It reuses governance's
//! electorate and its integer arithmetic, not its `Proposal` lifecycle.
//!
//! Two signed records drive it, mirroring [`crate::verdict`]:
//!
//! - an [`EscalationRecord`] a party appends to open the vote, and
//! - an [`EscalationBallot`] each established member appends to vote.
//!
//! Everything else — the electorate, the tally, the outcome — is *derived* from the
//! log on demand, exactly like the jury.

use std::collections::{HashMap, HashSet};

use dcbor::prelude::*;
use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::transaction::TransactionId;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::kept;
use crate::panel::DisputeOutcome;
use crate::sortition::DisputedInfo;
use crate::{DisputeParams, Result};

/// Discriminant string carried in an escalation record's canonical CBOR.
pub(crate) const ESCALATION_KIND: &str = "rrn.dispute.escalation";
/// Discriminant string carried in an escalation ballot's canonical CBOR.
pub(crate) const ESCALATION_BALLOT_KIND: &str = "rrn.dispute.escalation_ballot";

/// The share of the voters who must vote against what stands before a vote can
/// overturn it, in percent, rounded up to a whole voter (ADR-0045).
pub const OVERTURN_SHARE_PCT: u32 = 30;

/// Why an escalation was opened — which decides what the vote is *for* and how it
/// is validated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EscalationReason {
    /// A party contests a jury ruling; the electorate can overturn it. Valid only
    /// while a terminal jury ruling exists and the appeal window is open.
    Appeal,
    /// The jury pool was too small to ever reach a majority; the electorate rules
    /// where the jury could not. Valid only while the pool cannot seat a panel.
    CannotSeat,
}

impl EscalationReason {
    fn as_str(self) -> &'static str {
        match self {
            EscalationReason::Appeal => "appeal",
            EscalationReason::CannotSeat => "cannot_seat",
        }
    }
}

/// A party's signed request to put a dispute to the established-member electorate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationRecord {
    /// The disputed transaction this escalation concerns.
    pub proposal_id: TransactionId,
    /// The party opening the escalation (must be the sender or receiver).
    pub initiator: Address,
    /// Why the escalation is warranted.
    pub reason: EscalationReason,
    /// Unix seconds when the initiator says they opened the escalation — testimony
    /// only (ADR-0022 §3). The electorate snapshot and the escalation sub-window run
    /// from the record's admission time and position (see [`escalation_of`]).
    pub opened_at: i64,
}

/// An [`EscalationRecord`] signed by the party who opened it.
pub type SignedEscalation = SignedPayload<EscalationRecord>;

/// An established member's signed ballot in an escalation vote.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EscalationBallot {
    /// The disputed transaction this ballot rules on.
    pub proposal_id: TransactionId,
    /// The member casting the ballot (must be an established, non-party voter).
    pub voter: Address,
    /// `true` to uphold the dispute (void the transfer), `false` to reject it —
    /// identical semantics to a [`JurorVerdict`](crate::verdict::JurorVerdict), so a
    /// terminal escalation maps onto the same ledger primitive.
    pub uphold: bool,
    /// Unix seconds when the voter says they cast the ballot — testimony only
    /// (ADR-0022 §3). The ballot is windowed and tallied by its admission time; this
    /// value is refused only when dated into the future beyond the clock-skew
    /// tolerance.
    pub cast_at: i64,
}

/// An [`EscalationBallot`] signed by the voter who cast it.
pub type SignedEscalationBallot = SignedPayload<EscalationBallot>;

impl From<EscalationRecord> for CBOR {
    fn from(e: EscalationRecord) -> Self {
        let mut m = Map::new();
        m.insert("kind", ESCALATION_KIND);
        m.insert("proposal_id", e.proposal_id);
        m.insert("initiator", e.initiator);
        m.insert("reason", e.reason.as_str());
        m.insert("opened_at", e.opened_at);
        m.into()
    }
}

impl TryFrom<CBOR> for EscalationRecord {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != ESCALATION_KIND {
            return Err(dcbor::Error::WrongType);
        }
        let reason = match map.extract::<&str, String>("reason")?.as_str() {
            "appeal" => EscalationReason::Appeal,
            "cannot_seat" => EscalationReason::CannotSeat,
            _ => return Err(dcbor::Error::WrongType),
        };
        Ok(EscalationRecord {
            proposal_id: map.extract::<&str, TransactionId>("proposal_id")?,
            initiator: map.extract::<&str, Address>("initiator")?,
            reason,
            opened_at: map.extract::<&str, i64>("opened_at")?,
        })
    }
}

impl From<EscalationBallot> for CBOR {
    fn from(b: EscalationBallot) -> Self {
        let mut m = Map::new();
        m.insert("kind", ESCALATION_BALLOT_KIND);
        m.insert("proposal_id", b.proposal_id);
        m.insert("voter", b.voter);
        // A binary ruling as a text discriminant, matching the juror verdict's
        // `ruling` field rather than a bare CBOR bool.
        m.insert("ruling", if b.uphold { "uphold" } else { "reject" });
        m.insert("cast_at", b.cast_at);
        m.into()
    }
}

impl TryFrom<CBOR> for EscalationBallot {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != ESCALATION_BALLOT_KIND {
            return Err(dcbor::Error::WrongType);
        }
        let uphold = match map.extract::<&str, String>("ruling")?.as_str() {
            "uphold" => true,
            "reject" => false,
            _ => return Err(dcbor::Error::WrongType),
        };
        Ok(EscalationBallot {
            proposal_id: map.extract::<&str, TransactionId>("proposal_id")?,
            voter: map.extract::<&str, Address>("voter")?,
            uphold,
            cast_at: map.extract::<&str, i64>("cast_at")?,
        })
    }
}

/// The open escalation on `tx_id`, if any — the **first** one admitted after the
/// dispute and signed by its named initiator (a dispute escalates at most once; the
/// append gate refuses a second, and replay keeps the first regardless) — paired
/// with its **admission time** (the log entry's `created_at`) and its **admission
/// position** (the entry's `seq`). Scans the log after `after_seq` (pass
/// [`DisputedInfo::opened_seq`]; an escalation cannot precede the dispute it
/// escalates).
///
/// The admission time, not the initiator's signed `opened_at`, is what applicability
/// and the sub-window key on; the admission *position* (`seq`) is what the electorate
/// snapshot is bounded to (ADR-0022 §5), so a member established by evidence admitted
/// after the escalation opened cannot join its electorate whatever timestamp that
/// evidence claims. A party's asserted timestamp is testimony and never enters
/// window, ordering, or eligibility arithmetic; the signed `opened_at` rides along on
/// the returned record for display only.
pub fn escalation_of(
    db: &Database,
    tx_id: &TransactionId,
    after_seq: u64,
) -> Result<Option<(EscalationRecord, i64, u64)>> {
    let wanted = HashMap::from([(*tx_id, after_seq)]);
    Ok(escalations_by_dispute(db, &wanted)?.remove(tx_id))
}

pub(crate) fn escalations_by_dispute(
    db: &Database,
    wanted: &HashMap<TransactionId, u64>,
) -> Result<HashMap<TransactionId, (EscalationRecord, i64, u64)>> {
    let mut out = HashMap::new();
    let Some(after) = wanted.values().copied().min() else {
        return Ok(out);
    };
    let log = AppendLog::new(db);
    for entry in log.iter_kinds(after.saturating_add(1), &[ESCALATION_KIND]) {
        let entry = entry?;
        let Ok(esc) = from_canonical_bytes::<EscalationRecord>(&entry.payload.bytes) else {
            continue;
        };
        let asked = wanted.get(&esc.proposal_id);
        if asked.is_none_or(|after_seq| entry.seq <= *after_seq) {
            continue;
        }
        if Address::from_public_key(entry.payload.signer) != esc.initiator {
            continue;
        }
        out.entry(esc.proposal_id)
            .or_insert((esc, entry.created_at, entry.seq));
    }
    Ok(out)
}

/// Every ballot cast on `tx_id`'s escalation, keyed by voter, as
/// `(uphold, admitted_at)`.
///
/// The time is the ballot's **admission** time (its log entry's `created_at`), never
/// the voter-signed [`cast_at`](EscalationBallot::cast_at) (ADR-0022 §1, §5), so a
/// late voter cannot date a ballot back inside a closed window. Scans the log after
/// `after_seq` (pass the escalation's admission `seq` from [`escalation_of`]; a
/// ballot cannot precede the escalation it votes in), keeps only ballots whose
/// signer is the voter they name, and keeps the **first** admitted per voter (a
/// ballot is final). Whether a ballot *counts* is decided by [`count_escalation`],
/// which credits only established, non-party voters inside the sub-window.
pub fn escalation_ballots(
    db: &Database,
    tx_id: &TransactionId,
    after_seq: u64,
) -> Result<HashMap<Address, (bool, i64)>> {
    let wanted = HashMap::from([(*tx_id, after_seq)]);
    Ok(ballots_by_dispute(db, &wanted)?
        .remove(tx_id)
        .unwrap_or_default())
}

type Ballots = HashMap<TransactionId, HashMap<Address, (bool, i64)>>;

pub(crate) fn ballots_by_dispute(
    db: &Database,
    wanted: &HashMap<TransactionId, u64>,
) -> Result<Ballots> {
    let mut out = Ballots::new();
    let Some(after) = wanted.values().copied().min() else {
        return Ok(out);
    };
    let log = AppendLog::new(db);
    for entry in log.iter_kinds(after.saturating_add(1), &[ESCALATION_BALLOT_KIND]) {
        let entry = entry?;
        let Ok(ballot) = from_canonical_bytes::<EscalationBallot>(&entry.payload.bytes) else {
            continue;
        };
        let asked = wanted.get(&ballot.proposal_id);
        if asked.is_none_or(|after_seq| entry.seq <= *after_seq) {
            continue;
        }
        // The signer must be the named voter (defends a hostile log copy).
        if Address::from_public_key(entry.payload.signer) != ballot.voter {
            continue;
        }
        out.entry(ballot.proposal_id)
            .or_default()
            .entry(ballot.voter)
            .or_insert((ballot.uphold, entry.created_at));
    }
    Ok(out)
}

/// The electorate eligible to vote in an escalation, snapshotted as of `at` (the
/// escalation's **admission** time) over the log prefix `[1, max_seq]` (the
/// escalation's **admission position**, never the initiator's signed `opened_at`;
/// ADR-0022 §5) — the governance electorate (established members, plus
/// the genesis `founders` while the community is in bootstrap grace, per
/// ADR-0015) minus the two parties, who never vote on their own dispute. Vouchers
/// are *not* recused: unlike the jury, this is the whole community ruling.
///
/// Bounding the established set at `max_seq` closes the back-dated-evidence packing
/// vector: a member lifted over the band by a vouch or settlement admitted after the
/// escalation opened is not counted, however old that evidence claims to be. Pass the
/// escalation's `seq` from [`escalation_of`].
pub fn escalation_electorate(
    db: &Database,
    founders: &[Address],
    info: &DisputedInfo,
    at: i64,
    max_seq: u64,
    station: &PublicKey,
) -> Result<HashSet<Address>> {
    let parties: HashSet<Address> = [info.sender, info.receiver].into_iter().collect();
    Ok(kept::electorate(db, founders, at, max_seq, station)?
        .into_iter()
        .filter(|a| !parties.contains(a))
        .collect())
}

/// The counted state of an escalation vote — a derived view, never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EscalationTally {
    /// Ballots to uphold the dispute, from eligible voters inside the window.
    pub uphold: u32,
    /// Ballots to reject the dispute, from eligible voters inside the window.
    pub reject: u32,
    /// Established, non-party members eligible to vote.
    pub eligible: u32,
}

/// Counts an escalation's ballots against its electorate. `ballots` is the map
/// [`escalation_ballots`] returns, whose times are admission times; only ballots
/// from an eligible voter admitted within `[admitted_at, close]` — `admitted_at`
/// being the escalation's own admission time — are credited.
pub fn count_escalation(
    ballots: &HashMap<Address, (bool, i64)>,
    electorate: &HashSet<Address>,
    admitted_at: i64,
    close: i64,
) -> EscalationTally {
    let mut uphold = 0u32;
    let mut reject = 0u32;
    for (voter, (up, ballot_admitted_at)) in ballots {
        if !electorate.contains(voter)
            || *ballot_admitted_at < admitted_at
            || *ballot_admitted_at > close
        {
            continue;
        }
        if *up {
            uphold += 1;
        } else {
            reject += 1;
        }
    }
    EscalationTally {
        uphold,
        reject,
        eligible: electorate.len() as u32,
    }
}

/// The fewest votes against that overturn anything among `eligible` voters: at
/// least three, or two where fewer than five can vote, and at least
/// [`OVERTURN_SHARE_PCT`] of those who can.
fn least_against(eligible: u32) -> u64 {
    let floor = if eligible < 5 { 2 } else { 3 };
    let share = (u64::from(eligible) * u64::from(OVERTURN_SHARE_PCT)).div_ceil(100);
    share.max(floor)
}

/// Whether `eligible` voters are enough for a vote to change anything.
pub fn enough_voters(eligible: usize) -> bool {
    let eligible = u32::try_from(eligible).unwrap_or(u32::MAX);
    u64::from(eligible) >= least_against(eligible)
}

/// What a vote must overturn: the jury's `ruling`, or with none the payment,
/// which stands as confirmed (ADR-0045).
pub fn standing(ruling: Option<DisputeOutcome>) -> DisputeOutcome {
    ruling.unwrap_or(DisputeOutcome::Rejected)
}

/// An escalation's last instant: its own full window from its admission time
/// (ADR-0022 §5), however late in the dispute it was opened (ADR-0045).
pub fn escalation_close(admitted_at: i64, params: &DisputeParams) -> i64 {
    admitted_at.saturating_add(params.escalation_window_seconds)
}

impl EscalationTally {
    /// Whether enough voted against `standing` to overturn it: at least three,
    /// or two where fewer than five can vote, and at least
    /// [`OVERTURN_SHARE_PCT`] of those who can.
    pub fn enough_against(&self, standing: DisputeOutcome) -> bool {
        let (_, against) = self.split(standing);
        u64::from(against) >= least_against(self.eligible)
    }

    /// Whether the vote overturns `standing`: enough voted against it, and more
    /// than voted for it. A tie changes nothing.
    pub fn overturns(&self, standing: DisputeOutcome) -> bool {
        let (agree, against) = self.split(standing);
        against > agree && self.enough_against(standing)
    }

    /// The ballots `(for, against)` an outcome.
    fn split(&self, outcome: DisputeOutcome) -> (u32, u32) {
        match outcome {
            DisputeOutcome::Upheld => (self.uphold, self.reject),
            DisputeOutcome::Rejected => (self.reject, self.uphold),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const OUTCOMES: [DisputeOutcome; 2] = [DisputeOutcome::Upheld, DisputeOutcome::Rejected];

    /// A tally of `agree` votes for `standing` and `against` votes against it.
    fn tally(standing: DisputeOutcome, agree: u32, against: u32, eligible: u32) -> EscalationTally {
        let (uphold, reject) = match standing {
            DisputeOutcome::Upheld => (agree, against),
            DisputeOutcome::Rejected => (against, agree),
        };
        EscalationTally {
            uphold,
            reject,
            eligible,
        }
    }

    #[test]
    fn the_share_of_voters_rounds_up_to_a_whole_voter() {
        // 30 % of 20 is exactly 6; of 21 it is 6.3, so 7.
        for (eligible, least) in [(10, 3), (11, 4), (20, 6), (21, 7), (100, 30)] {
            for standing in OUTCOMES {
                assert!(!tally(standing, 0, least - 1, eligible).overturns(standing));
                assert!(tally(standing, 0, least, eligible).overturns(standing));
            }
        }
    }

    #[test]
    fn a_vote_needs_two_voters_to_change_anything() {
        assert!(!enough_voters(0));
        assert!(!enough_voters(1));
        assert!((2..1000).all(enough_voters));
    }

    #[test]
    fn nobody_can_overturn_alone_or_with_nobody_to_vote() {
        for standing in OUTCOMES {
            assert!(!tally(standing, 0, 0, 0).overturns(standing));
            assert!(!tally(standing, 0, 1, 1).overturns(standing));
        }
    }

    proptest! {
        #[test]
        fn another_vote_for_what_stands_never_overturns_it(
            agree in 0u32..60,
            against in 0u32..60,
            absent in 0u32..60,
            upheld in any::<bool>(),
        ) {
            let standing = OUTCOMES[usize::from(upheld)];
            let eligible = agree + against + absent + 1;
            if !tally(standing, agree, against, eligible).overturns(standing) {
                prop_assert!(!tally(standing, agree + 1, against, eligible).overturns(standing));
            }
        }

        #[test]
        fn a_vote_nobody_casts_leaves_things_as_they_stand(eligible in 0u32..1000) {
            for standing in OUTCOMES {
                prop_assert!(!tally(standing, 0, 0, eligible).overturns(standing));
            }
        }
    }
}
