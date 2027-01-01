//! The sortition draw: who may be called, and the deterministic weighted order
//! they are called in.
//!
//! The draw is a **pure function of the log**, not a call to a random-number
//! generator (ADR-0014 §2). A seed derived from the disputed transaction, a
//! digest of the log through the case's opening and a community anchor drives an
//! integer, float-free, weighted selection (ADR-0043 §1). Whoever holds the
//! station's database or its backup recomputes the identical order. Within a
//! group, a member's chance is proportional to their raw standing, so a
//! heavier-staked member is more likely to be called early, but never certain to
//! be.
//!
//! The digest keeps the order unknown to anyone who cannot read the log. It does
//! not bind the operator, or someone hosting a read-replica, who can try
//! wordings of a dispute before sending one.

use std::collections::HashSet;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_identity::address::Address;
use rrn_identity::vouch::{Vouch, VOUCH_KIND_TAG};
use rrn_ledger::cache::ledger;
use rrn_ledger::state::{CancelReason, LedgerSnapshot, TransactionState};
use rrn_ledger::transaction::TransactionId;
use rrn_reputation::context::ScoringContext;
use rrn_reputation::staking::composite_to_centi;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::kept;
use crate::panel::DisputeOutcome;
use crate::{DisputeParams, Error, Result};

/// Domain-separation tag mixed into the sortition seed so a dispute seed can never
/// collide with any other Blake3 hash in the protocol.
const SORTITION_DOMAIN: &[u8] = b"rrn.dispute.sortition.v2";

/// The parties to a disputed transaction and when the dispute opened — the inputs
/// the draw and the resolution both need.
#[derive(Clone, Copy, Debug)]
pub struct DisputedInfo {
    /// The transaction's sender.
    pub sender: Address,
    /// The transaction's receiver (also the confirmer under contest).
    pub receiver: Address,
    /// The party who raised the dispute.
    pub raiser: Address,
    /// The admission-clock reading (`created_at`) of the dispute record — the
    /// instant standing is judged at, and the start of the resolution window.
    ///
    /// This is the station's admission time for the dispute entry, **not** the
    /// `opened_at` the raiser signs into their [`DisputeRecord`]. A party's
    /// asserted timestamp is testimony and must never enter window, ordering, or
    /// eligibility arithmetic (ADR-0022); the sortition draw and the resolution
    /// window both key on this admitted value so a lying party cannot shift the
    /// jury or the ballot window.
    ///
    /// [`DisputeRecord`]: rrn_ledger::dispute::DisputeRecord
    pub opened_at: i64,
    /// The **admission log position** (`seq`) of the dispute entry — the prefix the
    /// jury pool, its ties, and every draw weight are bounded to (ADR-0022
    /// §5). Nothing admitted after this seq may enter the pool or shift a weight,
    /// whatever timestamp it claims, so a vouch or settlement back-dated past the
    /// dispute's open cannot pack the jury. Paired with [`opened_at`](Self::opened_at)
    /// exactly as governance pairs `(pin_time, pin_seq)`; sourced from the same
    /// dispute-entry admission metadata as `opened_at`
    /// ([`AdmissionTimes::dispute_seq`](rrn_ledger::state::AdmissionTimes::dispute_seq)).
    pub opened_seq: u64,
}

impl DisputedInfo {
    /// The party the dispute was raised against.
    pub fn other_side(&self) -> Address {
        if self.raiser == self.sender {
            self.receiver
        } else {
            self.sender
        }
    }

    /// The side a ruling of `outcome` goes against. A dispute asks to cancel the
    /// payment, so an upheld one goes against the side that did not raise it.
    pub fn losing_side(&self, outcome: DisputeOutcome) -> Address {
        match outcome {
            DisputeOutcome::Upheld => self.other_side(),
            DisputeOutcome::Rejected => self.raiser,
        }
    }

    /// The last instant of the resolution window.
    pub fn closes_at(&self, params: &DisputeParams) -> i64 {
        self.opened_at.saturating_add(params.window_seconds)
    }
}

/// Reads the parties and admitted open time of a transaction that must currently
/// be in the `Disputed` state.
///
/// `opened_at` is taken from the station's admission metadata for the dispute
/// entry (ADR-0022), never from the `opened_at` the raiser signed — see
/// [`DisputedInfo::opened_at`]. A `Disputed` state exists only because a dispute
/// entry was admitted, which records `dispute_admitted_at`; its absence means a
/// corrupt or partially-replayed log and is a hard error rather than a fall-back
/// to the party's value.
pub fn disputed_info(
    db: &Database,
    tx_id: &TransactionId,
    station: &PublicKey,
) -> Result<DisputedInfo> {
    let snapshot = ledger(db, station)?;
    disputed_info_from_snapshot(&snapshot, tx_id)
}

/// [`disputed_info`] against a snapshot the caller already holds, so a caller in a
/// loop (or one that has just derived a snapshot for other reasons) does not pay for
/// a second full-log replay. The anchoring rule is identical — `opened_at` comes from
/// the dispute entry's admission time, never the party's signed value.
pub fn disputed_info_from_snapshot(
    snapshot: &LedgerSnapshot,
    tx_id: &TransactionId,
) -> Result<DisputedInfo> {
    match snapshot.get(tx_id) {
        Some(TransactionState::Disputed {
            proposal, dispute, ..
        }) => {
            // Both the admitted open time and the admitted open *position* come from
            // the same dispute-entry metadata (ADR-0022). A `Disputed` state exists
            // only because a dispute entry was admitted, which records both, so a
            // missing value means a corrupt or partially-replayed log — a hard error,
            // never a fall-back to a party's signed value.
            let admission = snapshot.admission(tx_id).ok_or(Error::MissingAdmission)?;
            let opened_at = admission
                .dispute_admitted_at
                .ok_or(Error::MissingAdmission)?;
            let opened_seq = admission.dispute_seq.ok_or(Error::MissingAdmission)?;
            Ok(DisputedInfo {
                sender: proposal.payload.sender,
                receiver: proposal.payload.receiver,
                raiser: dispute.payload.raiser,
                opened_at,
                opened_seq,
            })
        }
        _ => Err(Error::NotDisputed),
    }
}

/// A dispute the ledger has closed, and how.
#[derive(Clone, Copy, Debug)]
pub struct ClosedDispute {
    /// The payment's parties and when the dispute opened.
    pub info: DisputedInfo,
    /// The admission-clock instant the station settled or cancelled it.
    pub closed_at: i64,
    /// Whether the payment was cancelled. Otherwise it stood.
    pub cancelled: bool,
}

/// The closed dispute over `tx_id`, or `None` for a transaction that was never
/// disputed or still is.
pub fn closed_dispute(snapshot: &LedgerSnapshot, tx_id: &TransactionId) -> Option<ClosedDispute> {
    let (proposal, closed_at, cancelled) = match snapshot.get(tx_id)? {
        TransactionState::Settled {
            proposal,
            settled_at,
            ..
        } => (proposal, *settled_at, false),
        TransactionState::Cancelled {
            proposal,
            cancelled_at,
            reason: CancelReason::DisputeUpheld,
        } => (proposal, *cancelled_at, true),
        _ => return None,
    };
    let admission = snapshot.admission(tx_id)?;
    Some(ClosedDispute {
        info: DisputedInfo {
            sender: proposal.payload.sender,
            receiver: proposal.payload.receiver,
            raiser: admission.dispute_raiser?,
            opened_at: admission.dispute_admitted_at?,
            opened_seq: admission.dispute_seq?,
        },
        closed_at,
        cancelled,
    })
}

/// The seed that drives a dispute's draw:
/// `Blake3(domain ‖ tx_id ‖ log_digest ‖ anchor)` (ADR-0043 §1). `log_digest` is
/// [`AppendLog::digest_through`] the dispute's own entry. The `anchor` is a
/// stable community value (e.g. its genesis Charter hash) supplied by the
/// caller; an empty anchor is fine for a single community.
pub fn sortition_seed(tx_id: &TransactionId, log_digest: &Hash, anchor: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(SORTITION_DOMAIN.len() + 64 + anchor.len());
    buf.extend_from_slice(SORTITION_DOMAIN);
    buf.extend_from_slice(&tx_id.to_bytes());
    buf.extend_from_slice(&log_digest.to_bytes());
    buf.extend_from_slice(anchor);
    Hash::of(&buf).to_bytes()
}

/// The members a case may call, in three groups called one after another
/// (ADR-0043 §2), each member with their draw weight.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pool {
    /// The electorate's members with no tie to a principal: a party, or an
    /// equivocation case's subject.
    pub untied: Vec<(Address, u64)>,
    /// The electorate's members with a tie to a principal.
    pub tied: Vec<(Address, u64)>,
    /// Enrolled founders outside the electorate against whom no proven
    /// equivocation stands, other than the station's own identity.
    pub founders: Vec<(Address, u64)>,
}

impl Pool {
    /// The three groups, in the order they are called.
    fn groups(&self) -> [&[(Address, u64)]; 3] {
        [&self.untied, &self.tied, &self.founders]
    }

    /// Every member of the pool with their weight, group by group.
    pub fn iter(&self) -> impl Iterator<Item = &(Address, u64)> {
        self.groups().into_iter().flatten()
    }

    /// The order the members are called in: each group drawn from `seed` in
    /// turn.
    pub fn calling_order(&self, seed: [u8; 32]) -> Vec<Address> {
        self.groups()
            .into_iter()
            .flat_map(|group| draw_sequence(group, seed))
            .collect()
    }
}

/// The members with a tie to any of `principals`, over the log prefix `context`
/// was built for (ADR-0043 §2): everyone who vouched for a principal, and
/// everyone a principal vouched for who was then neither a founder nor
/// established. A principal's vouch cannot move an established member or a
/// founder down the order.
fn tied_to(
    db: &Database,
    context: &ScoringContext,
    founders: &[Address],
    principals: &HashSet<Address>,
) -> Result<HashSet<Address>> {
    let mut tied = HashSet::new();
    for entry in AppendLog::new(db).iter_kinds(1, &[VOUCH_KIND_TAG]) {
        let entry = entry?;
        if entry.seq > context.max_seq() {
            break;
        }
        let Ok(vouch) = from_canonical_bytes::<Vouch>(&entry.payload.bytes) else {
            continue;
        };
        let voucher = Address::from_public_key(entry.payload.signer);
        if principals.contains(&vouch.subject) {
            tied.insert(voucher);
        }
        if principals.contains(&voucher)
            && !founders.contains(&vouch.subject)
            && !context.was_established_before(&vouch.subject, entry.created_at, entry.seq)
        {
            tied.insert(vouch.subject);
        }
    }
    Ok(tied)
}

/// The jury pool for a dispute as of `at_time` (the dispute's open time) and the
/// log prefix `[1, max_seq]` (the dispute's admission position — pass
/// [`DisputedInfo::opened_seq`]). Both parties are excluded, and a tie to either
/// puts a member in the later group.
///
/// `founders` is supplied by the caller (from the effective Charter). While the
/// community is bootstrapping they are part of the electorate (ADR-0015); after
/// that, the ones who are not are the last reserves.
pub fn eligible_pool(
    db: &Database,
    founders: &[Address],
    info: &DisputedInfo,
    at_time: i64,
    max_seq: u64,
    station: &PublicKey,
) -> Result<Pool> {
    let parties: HashSet<Address> = [info.sender, info.receiver].into_iter().collect();
    eligible_pool_excluding(db, founders, at_time, max_seq, &parties, &parties, station)
}

/// The one pool rule both the transaction-dispute jury and the equivocation jury
/// (ADR-0025) draw from, so pool and draw stay identical across case kinds and
/// only who is `excluded` and whose ties count vary.
///
/// `excluded` are never eligible (the parties, or an equivocation's subject and
/// injured payees). A tie to one of the `principals` (the parties, or the
/// subject) moves a member into a later group. Weights are raw standing as of
/// `at_time`, floored at 1 so a zero-standing founder stays selectable. The pool
/// may be smaller than a panel.
///
/// The electorate, the ties and the weights are all computed over only the log
/// prefix `[1, max_seq]` (ADR-0022 §5), so nothing admitted after the case opened
/// — whatever timestamp it back-dates to — can enter the pool, move a member
/// between groups, or change a weight.
pub fn eligible_pool_excluding(
    db: &Database,
    founders: &[Address],
    at_time: i64,
    max_seq: u64,
    excluded: &HashSet<Address>,
    principals: &HashSet<Address>,
    station: &PublicKey,
) -> Result<Pool> {
    // One replay of the prefix answers the electorate, the ties and every weight.
    let ctx = ScoringContext::new(db, station, max_seq)?;
    let electorate = ctx.grace_electorate(founders, at_time);
    let tied = tied_to(db, &ctx, founders, principals)?;

    // Established members hold composite ≥ the Member band, so their raw
    // standing is positive; a founder may have none, so the `max(1)` floor is
    // what keeps such a founder selectable. The weight is the Tier-2 stake over
    // the same prefix as the electorate, so a back-dated settlement cannot shift
    // a draw weight.
    let weigh = |addr: &Address| {
        let stake = composite_to_centi(ctx.score_raw(addr, at_time).composite());
        (*addr, stake.max(1))
    };

    // The station's own identity keeps the grace seat its charter gives it and
    // has none afterwards (ADR-0038 §1), so it is never a reserve.
    let station_address = Address::from_public_key(*station);
    let mut pool = Pool::default();
    for member in electorate.iter().filter(|a| !excluded.contains(a)) {
        let group = if tied.contains(member) {
            &mut pool.tied
        } else {
            &mut pool.untied
        };
        group.push(weigh(member));
    }
    pool.founders = founders
        .iter()
        .filter(|f| {
            **f != station_address
                && !electorate.contains(f)
                && !excluded.contains(f)
                && ctx.is_enrolled(f)
                && !ctx.has_standing_equivocation(f, at_time)
        })
        .map(weigh)
        .collect();
    Ok(pool)
}

/// The order a dispute's jury is called in: drawn over the pool as of the
/// dispute's own entry, with the `anchor` and `founders` the caller supplies.
pub fn calling_order(
    db: &Database,
    founders: &[Address],
    tx_id: &TransactionId,
    info: &DisputedInfo,
    anchor: &[u8],
    station: &PublicKey,
) -> Result<Vec<Address>> {
    let mut inputs = kept::inputs(b"jury", station, founders);
    inputs.extend_from_slice(&tx_id.to_bytes());
    inputs.extend_from_slice(&info.sender.public_key().to_bytes());
    inputs.extend_from_slice(&info.receiver.public_key().to_bytes());
    inputs.extend_from_slice(anchor);
    kept::members(db, &inputs, info.opened_at, info.opened_seq, || {
        let pool = eligible_pool(db, founders, info, info.opened_at, info.opened_seq, station)?;
        let digest = AppendLog::new(db).digest_through(info.opened_seq)?;
        Ok(pool.calling_order(sortition_seed(tx_id, &digest, anchor)))
    })
}

/// Orders a group by a deterministic, standing-weighted draw: repeatedly selects
/// a candidate with probability proportional to its weight, without replacement,
/// until the group is exhausted.
///
/// Integer arithmetic only (no floats), so every replica computes the identical
/// order.
pub fn draw_sequence(pool: &[(Address, u64)], seed: [u8; 32]) -> Vec<Address> {
    // Sort by public-key bytes for a stable starting order independent of how the
    // pool was assembled, so the draw depends only on the seed and the weights.
    let mut remaining: Vec<(Address, u64)> = pool.to_vec();
    remaining.sort_by(|a, b| {
        a.0.public_key()
            .to_bytes()
            .cmp(&b.0.public_key().to_bytes())
    });

    let mut order = Vec::with_capacity(remaining.len());
    let mut round: u64 = 0;
    while !remaining.is_empty() {
        let total: u128 = remaining.iter().map(|(_, w)| *w as u128).sum();
        // total is always ≥ remaining.len() ≥ 1 (weights are floored at 1).
        let r = (draw_u64(&seed, round) as u128) % total;
        let mut acc: u128 = 0;
        let mut chosen = 0;
        for (i, (_, w)) in remaining.iter().enumerate() {
            acc += *w as u128;
            if r < acc {
                chosen = i;
                break;
            }
        }
        order.push(remaining.remove(chosen).0);
        round += 1;
    }
    order
}

/// A 64-bit draw for `round`, `Blake3(seed ‖ round)` truncated. Distinct rounds
/// give independent draws, and the whole thing is a pure function of the seed.
fn draw_u64(seed: &[u8; 32], round: u64) -> u64 {
    let mut buf = [0u8; 40];
    buf[..32].copy_from_slice(seed);
    buf[32..].copy_from_slice(&round.to_le_bytes());
    let digest = Hash::of(&buf).to_bytes();
    u64::from_le_bytes(digest[..8].try_into().expect("32-byte digest has 8 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_reputation::testutil::{establish_members, vouch, WEEK};
    use rrn_storage::migrations;

    fn addr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    #[test]
    fn a_partys_later_vouch_ties_nobody() {
        let t = 20 * WEEK;
        let station = Keypair::generate();
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        let m = establish_members(&db, &station, 3, t);
        let subject = Keypair::generate();
        vouch(&db, &m[0], &addr(&subject), t);
        let bound = AppendLog::new(&db).tail().unwrap().unwrap().seq;
        // A later vouch, and a vouch by someone else, do not count.
        let later = Keypair::generate();
        vouch(&db, &m[0], &addr(&later), t);
        vouch(&db, &m[1], &addr(&m[2]), t);

        let context = ScoringContext::new(&db, &station.public_key(), bound).unwrap();
        let principals = HashSet::from([addr(&m[0])]);
        assert_eq!(
            tied_to(&db, &context, &[], &principals).unwrap(),
            HashSet::from([addr(&subject)])
        );
    }
}
