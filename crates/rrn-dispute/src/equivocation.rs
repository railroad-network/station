//! Equivocation cases: a distinct sortition-jury case kind (ADR-0025).
//!
//! A proven equivocation — a certificate overspend or an outbox-chain fork
//! (ADR-0021 §5) — is *not* "a dispute like any other". It has one subject (the
//! equivocator), not two parties; its evidence is cryptographic proof, not a
//! contested statement; it voids no transfer; and it must fail to a different
//! default than a transaction dispute. So per ADR-0025 it is adjudicated by the
//! **same** ADR-0014 sortition primitives — [`eligible_pool_excluding`],
//! [`Pool::calling_order`](crate::sortition::Pool::calling_order) and
//! [`resolve_panel`] — reused verbatim, but with its own case derivation, seed,
//! excluded set, ballot record, and enactment.
//!
//! # What differs from the transaction jury
//!
//! - **Case identity, not content address.** A case is keyed by the *offence*
//!   `(subject, basis, cert_id | fork position)`, so two proofs of one overspend
//!   are one case with one penalty, never two (ADR-0025 §1).
//! - **Admission-anchored seed.** The accused authors the evidence, so the draw is
//!   seeded from the log through the round's opening record (ADR-0043 §1), never
//!   from accused-authored content alone — closing a panel-grinding vector
//!   (ADR-0025 §2).
//! - **Exclusion of subject and injured payees.** Neither is ever called; members
//!   with a tie to the subject are called after the rest (ADR-0025 §3,
//!   ADR-0043 §2).
//! - **No answer to wait for.** The accused files no response, so a round's jury
//!   is called when the round opens.
//! - **Jurors sign [`EquivocationBallot`]s** (a new kind); on a majority the
//!   *station* appends the terminal, station-signed
//!   [`EquivocationVerdictRecord`](rrn_ledger::escrow::EquivocationVerdictRecord)
//!   that reputation reads (ADR-0025 §4, and see the crate layering note below).
//! - **Three terminal states, and a lapse is [`Lapsed`](EquivResolution::Lapsed),
//!   never a synthesized confirm** (ADR-0025 §5). The reputation penalty applies at
//!   record verification, so a lapse leaving it standing *is* ADR-0014's
//!   fail-open. A `Lapsed` case is **re-seatable** by any established member via an
//!   [`EquivocationReseat`] record, which opens a fresh round anchored to its own
//!   admission position.
//! - **Neutralize-only enactment.** `Overturn` lifts the reputation penalty (and
//!   the certificate-issuance gate); `Confirmed`/`Lapsed` touch no balances.
//!
//! # Why the station, not the jurors, writes the terminal record
//!
//! `rrn-reputation` sits *below* `rrn-dispute` in the dependency graph, so it
//! cannot re-derive a jury panel to learn a case's outcome. It reads one
//! authoritative, station-signed terminal `EquivocationVerdictRecord` instead —
//! which is exactly why the reputation `Overturn`-neutralization is gated on the
//! station signer. Juror ballots are a *separate* record kind
//! (`rrn.dispute.equivocation_ballot`) that reputation never decodes, so a juror's
//! ballot can never be mistaken for the terminal ruling.

use std::collections::{BTreeMap, HashSet};

use dcbor::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
use rrn_ledger::escrow::{
    CertId, EquivocationBasis, EquivocationId, EquivocationVerdictRecord, VerdictDecision,
};
use rrn_ledger::state::LedgerSnapshot;
use rrn_ledger::transaction::TransactionProposal;
use rrn_protocol::outbox::OutboxEntry;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::kept;
use crate::panel::{resolve_panel, DisputeOutcome, Panel, Ruling, Start};
use crate::sortition::eligible_pool_excluding;
use crate::{admission_instant, DisputeParams, Error, Result};

/// Domain-separation tag mixed into an equivocation case's sortition seed, kept
/// distinct from the transaction-dispute tag so the two case kinds can never draw
/// a colliding seed.
const EQUIV_SORTITION_DOMAIN: &[u8] = b"rrn.dispute.equivocation.sortition.v2";

/// Discriminant string carried in an [`EquivocationBallot`]'s canonical CBOR.
pub(crate) const EQUIV_BALLOT_KIND: &str = "rrn.dispute.equivocation_ballot";
/// Discriminant string carried in an [`EquivocationReseat`]'s canonical CBOR.
pub(crate) const EQUIV_RESEAT_KIND: &str = "rrn.dispute.equivocation_reseat";

/// A seated juror's signed ballot on an equivocation case (ADR-0025 §4).
///
/// Distinct from the transaction jury's [`JurorVerdict`](crate::verdict::JurorVerdict)
/// (keyed by `TransactionId`) and from the station's terminal
/// [`EquivocationVerdictRecord`](rrn_ledger::escrow::EquivocationVerdictRecord): a
/// ballot carries its `juror` and its `round`, so same-round ballots by different
/// jurors never collide on content-address dedup, and a ballot is never mistaken
/// for the terminal ruling reputation reads.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationBallot {
    /// A record id attached to the case being ruled on (any of the case's attached
    /// records; the derivation resolves it to the case identity).
    pub equivocation_id: EquivocationId,
    /// The juror casting the ballot (must have been called in `round`).
    pub juror: Address,
    /// Which round of the case this ballot is cast in — a `Lapsed` case re-opens in
    /// a later round, and a ballot counts only in the round it names.
    pub round: u64,
    /// The juror's ruling: [`Confirm`](VerdictDecision::Confirm) affirms the
    /// evidence, [`Overturn`](VerdictDecision::Overturn) invalidates it.
    pub decision: VerdictDecision,
    /// Unix seconds when the juror says they cast the ballot. **Testimony only**
    /// (ADR-0022): the seat-window and tally arithmetic key on the ballot's
    /// admission time, never this value, so a late juror cannot backdate a ballot
    /// into their window.
    pub cast_at: i64,
}

/// An [`EquivocationBallot`] signed by the juror who cast it.
pub type SignedEquivocationBallot = SignedPayload<EquivocationBallot>;

/// An established member's signed request to re-seat a `Lapsed` equivocation case
/// (ADR-0025 §5).
///
/// A lapse leaves the reputation penalty standing (fail-open), but a small
/// community in bootstrap grace (ADR-0015) may lapse routinely and must be able to
/// try again. A re-seat opens a fresh round whose sortition seed and window are
/// anchored to *this record's own admission log position*, so the requester cannot
/// grind the seed by choosing when to ask (they do not choose their admission seq).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EquivocationReseat {
    /// A record id attached to the case to re-seat.
    pub equivocation_id: EquivocationId,
    /// The established member requesting the re-seat (must be the signer, and not
    /// the subject).
    pub requester: Address,
    /// The round this request opens — must be exactly one past the current
    /// (lapsed) round.
    pub round: u64,
    /// Unix seconds when the request was made (testimony/display only; the round's
    /// window runs from admission, not this value — ADR-0022).
    pub requested_at: i64,
}

/// An [`EquivocationReseat`] signed by the member who requested it.
pub type SignedEquivocationReseat = SignedPayload<EquivocationReseat>;

impl From<EquivocationBallot> for CBOR {
    fn from(b: EquivocationBallot) -> Self {
        let mut m = Map::new();
        m.insert("kind", EQUIV_BALLOT_KIND);
        m.insert("equivocation_id", b.equivocation_id);
        m.insert("juror", b.juror);
        m.insert("round", b.round);
        m.insert("decision", b.decision.as_str());
        m.insert("cast_at", b.cast_at);
        m.into()
    }
}

impl TryFrom<CBOR> for EquivocationBallot {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != EQUIV_BALLOT_KIND {
            return Err(dcbor::Error::WrongType);
        }
        let decision = decision_from_str(&map.extract::<&str, String>("decision")?)
            .ok_or(dcbor::Error::WrongType)?;
        Ok(EquivocationBallot {
            equivocation_id: map.extract::<&str, EquivocationId>("equivocation_id")?,
            juror: map.extract::<&str, Address>("juror")?,
            round: map.extract::<&str, u64>("round")?,
            decision,
            cast_at: map.extract::<&str, i64>("cast_at")?,
        })
    }
}

impl From<EquivocationReseat> for CBOR {
    fn from(r: EquivocationReseat) -> Self {
        let mut m = Map::new();
        m.insert("kind", EQUIV_RESEAT_KIND);
        m.insert("equivocation_id", r.equivocation_id);
        m.insert("requester", r.requester);
        m.insert("round", r.round);
        m.insert("requested_at", r.requested_at);
        m.into()
    }
}

impl TryFrom<CBOR> for EquivocationReseat {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != EQUIV_RESEAT_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(EquivocationReseat {
            equivocation_id: map.extract::<&str, EquivocationId>("equivocation_id")?,
            requester: map.extract::<&str, Address>("requester")?,
            round: map.extract::<&str, u64>("round")?,
            requested_at: map.extract::<&str, i64>("requested_at")?,
        })
    }
}

/// `Confirm`/`Overturn` string, shared with the terminal verdict's own encoding.
fn decision_from_str(s: &str) -> Option<VerdictDecision> {
    match s {
        "confirm" => Some(VerdictDecision::Confirm),
        "overturn" => Some(VerdictDecision::Overturn),
        _ => None,
    }
}

/// The terminal (or in-progress) state of an equivocation case after a resolution
/// pass — the equivocation analogue of [`Resolution`](crate::resolution::Resolution).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EquivResolution {
    /// The current round's jury is still sitting and its window is open.
    Pending,
    /// A jury affirmed the evidence; the penalty stands (terminal, final).
    Confirmed,
    /// A jury invalidated the evidence; the penalty was lifted this pass
    /// (neutralize-only enactment — a station `Overturn` verdict was appended).
    Overturned,
    /// The current round's window closed with no majority; the already-applied
    /// penalty stands (fail-open), and the case is re-seatable.
    Lapsed,
}

/// The offence an equivocation case is about, independent of how many records
/// prove it — the case's identity key (ADR-0025 §1).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct IdentityKey {
    subject: [u8; 32],
    basis: u8,
    cert: Option<[u8; 32]>,
    position: Option<u64>,
}

/// One derived equivocation case: an offence identity, every record that proves
/// it, the injured payees, and round 0's admission anchor.
pub struct EquivCase {
    /// The case handle: the opening (earliest-admitted) record's content address.
    /// Ballots and re-seats may name any attached record; this is the canonical id.
    pub case_id: EquivocationId,
    /// The equivocator.
    pub subject: Address,
    /// What proved the equivocation.
    pub basis: EquivocationBasis,
    /// The certificate overspent, for a cert-overspend case.
    pub cert_id: Option<CertId>,
    /// The forked chain position, for an outbox-fork case.
    pub position: Option<u64>,
    /// Every verified record id attached to this offence (one on an honest
    /// station; more only on a hostile log copy). A terminal `Overturn` must
    /// neutralize *all* of them (ADR-0025 §4).
    pub attached: Vec<EquivocationId>,
    /// The counterparties about to eat the loss — recused as injured parties
    /// (ADR-0025 §3).
    pub payees: HashSet<Address>,
    /// Round 0's admission anchor: the opening record's `(seq, created_at)`.
    anchor_seq0: u64,
    opened_at0: i64,
}

impl EquivCase {
    /// The log position the case opened at.
    pub fn opened_seq(&self) -> u64 {
        self.anchor_seq0
    }

    /// The subject and the injured payees, who are never eligible to judge this
    /// case (ADR-0025 §3).
    fn excluded(&self) -> HashSet<Address> {
        let mut set = self.payees.clone();
        set.insert(self.subject);
        set
    }

    /// The sortition seed for a round in community `anchor` (ADR-0025 §2,
    /// ADR-0043 §1): `Blake3(domain ‖ subject ‖ basis ‖ cert|position ‖
    /// log_digest ‖ community)`, where `log_digest` covers the log through the
    /// record that opened the round.
    fn seed(&self, log_digest: &Hash, anchor: &[u8]) -> [u8; 32] {
        let mut buf =
            Vec::with_capacity(EQUIV_SORTITION_DOMAIN.len() + 32 + 1 + 32 + 32 + anchor.len());
        buf.extend_from_slice(EQUIV_SORTITION_DOMAIN);
        buf.extend_from_slice(&self.subject.public_key().to_bytes());
        buf.push(basis_byte(self.basis));
        match self.basis {
            EquivocationBasis::CertOverspend | EquivocationBasis::CertReturn => {
                if let Some(cert) = self.cert_id {
                    buf.extend_from_slice(&cert.to_bytes());
                }
            }
            EquivocationBasis::OutboxFork => {
                buf.extend_from_slice(&self.position.unwrap_or(0).to_le_bytes());
            }
        }
        buf.extend_from_slice(&log_digest.to_bytes());
        buf.extend_from_slice(anchor);
        Hash::of(&buf).to_bytes()
    }
}

/// The stable wire byte for a basis, used in the identity key and the seed.
fn basis_byte(basis: EquivocationBasis) -> u8 {
    match basis {
        EquivocationBasis::CertOverspend => 0,
        EquivocationBasis::OutboxFork => 1,
        EquivocationBasis::CertReturn => 2,
    }
}

/// The payees (loss-bearing counterparties) named in an equivocation's evidence —
/// the receivers of the conflicting commitments, recused as injured parties
/// (ADR-0025 §3). A cert-overspend item is a bare [`TransactionProposal`]; an
/// outbox-fork item is an [`OutboxEntry`] whose payee sits inside its wrapped
/// `record_bytes`. Evidence that wraps a non-payment record contributes no payee.
fn payees_of(evidence_bytes: &[Vec<u8>]) -> HashSet<Address> {
    let mut payees = HashSet::new();
    for b in evidence_bytes {
        if let Ok(p) = from_canonical_bytes::<TransactionProposal>(b) {
            payees.insert(p.receiver);
        } else if let Ok(entry) = from_canonical_bytes::<OutboxEntry>(b) {
            if let Ok(p) = from_canonical_bytes::<TransactionProposal>(&entry.record_bytes) {
                payees.insert(p.receiver);
            }
        }
    }
    payees
}

/// Derives every equivocation case on the log, keyed by offence identity
/// (ADR-0025 §1) — the set a resolution sweep iterates.
///
/// Records that did not verify at replay are already absent from
/// [`LedgerSnapshot::equivocations`], so every case here rests on proven evidence.
pub fn equivocation_cases(db: &Database, station: &PublicKey) -> Result<Vec<EquivCase>> {
    let snapshot = ledger(db, station)?;
    cases_in(&AppendLog::new(db), &snapshot)
}

fn cases_in(log: &AppendLog, snapshot: &LedgerSnapshot) -> Result<Vec<EquivCase>> {
    // Gather each verified record with its admission position, grouped by identity.
    struct Attached {
        id: EquivocationId,
        seq: u64,
        opened_at: i64,
        payees: HashSet<Address>,
    }
    let mut groups: BTreeMap<IdentityKey, Vec<Attached>> = BTreeMap::new();
    for rec in snapshot.equivocations() {
        let r = &rec.payload;
        // A verified record was admitted, so its admission position exists.
        let Some(admitted) = log.entry_signed_by(&r.equivocation_id.0, &rec.signer)? else {
            continue;
        };
        let evidence: Vec<Vec<u8>> = r.evidence.iter().map(|e| e.bytes.clone()).collect();
        let key = IdentityKey {
            subject: r.member.public_key().to_bytes(),
            basis: basis_byte(r.basis),
            cert: r.cert_id.map(|c| c.to_bytes()),
            position: r.fork_position(),
        };
        groups.entry(key).or_default().push(Attached {
            id: r.equivocation_id,
            seq: admitted.seq,
            opened_at: admitted.created_at,
            payees: payees_of(&evidence),
        });
    }

    let mut cases = Vec::with_capacity(groups.len());
    for (_key, mut attached) in groups {
        // Deterministic: the opener is the earliest-admitted record (min seq); ties
        // (impossible on one writer) break by content id.
        attached.sort_by(|a, b| {
            a.seq
                .cmp(&b.seq)
                .then(a.id.0.to_bytes().cmp(&b.id.0.to_bytes()))
        });
        let opener = &attached[0];
        // Recover the typed subject/basis/cert/position from the opening record.
        let rec = snapshot
            .equivocations()
            .find(|r| r.payload.equivocation_id == opener.id)
            .expect("opener came from this snapshot");
        let r = &rec.payload;
        let mut payees = HashSet::new();
        for a in &attached {
            payees.extend(a.payees.iter().copied());
        }
        cases.push(EquivCase {
            case_id: opener.id,
            subject: r.member,
            basis: r.basis,
            cert_id: r.cert_id,
            position: r.fork_position(),
            attached: attached.iter().map(|a| a.id).collect(),
            payees,
            anchor_seq0: opener.seq,
            opened_at0: opener.opened_at,
        });
    }
    Ok(cases)
}

/// The equivocation case a ballot or re-seat's `equivocation_id` belongs to, if
/// any — resolves any attached record id to its case identity (ADR-0025 §1).
pub fn case_for_record(
    db: &Database,
    id: &EquivocationId,
    station: &PublicKey,
) -> Result<Option<EquivCase>> {
    Ok(equivocation_cases(db, station)?
        .into_iter()
        .find(|c| c.attached.contains(id)))
}

/// One round of a case: its index and its admission anchor.
#[derive(Clone, Copy)]
struct Round {
    index: u64,
    anchor_seq: u64,
    opened_at: i64,
}

impl Round {
    fn closes_at(&self, params: &DisputeParams) -> i64 {
        self.opened_at.saturating_add(params.window_seconds)
    }

    /// A ballot counts only before the round closes.
    fn last_ballot_at(&self, params: &DisputeParams) -> i64 {
        self.closes_at(params).saturating_sub(1)
    }
}

/// A record as the log admitted it: who signed it, and its admission position
/// and time (ADR-0022).
struct Admitted<T> {
    record: T,
    signer: Address,
    seq: u64,
    created_at: i64,
}

/// Every equivocation re-seat and ballot on the log, in log order — read in one
/// scan, however many cases are then derived from it.
struct CaseRecords {
    reseats: Vec<Admitted<EquivocationReseat>>,
    ballots: Vec<Admitted<EquivocationBallot>>,
}

impl CaseRecords {
    fn read(db: &Database) -> Result<Self> {
        let mut out = Self {
            reseats: Vec::new(),
            ballots: Vec::new(),
        };
        let kinds = [EQUIV_RESEAT_KIND, EQUIV_BALLOT_KIND];
        for entry in AppendLog::new(db).iter_kinds(1, &kinds) {
            let entry = entry?;
            let bytes = &entry.payload.bytes;
            let signer = Address::from_public_key(entry.payload.signer);
            let (seq, created_at) = (entry.seq, entry.created_at);
            if let Ok(record) = from_canonical_bytes::<EquivocationReseat>(bytes) {
                out.reseats.push(Admitted {
                    record,
                    signer,
                    seq,
                    created_at,
                });
            } else if let Ok(record) = from_canonical_bytes::<EquivocationBallot>(bytes) {
                out.ballots.push(Admitted {
                    record,
                    signer,
                    seq,
                    created_at,
                });
            }
        }
        Ok(out)
    }
}

/// A round's calling order. Fixed once the round opens, and the costly part of a
/// panel: the pool is a scoring replay of the log prefix the round anchors at.
type Draw = Vec<Address>;

/// The rounds a case has opened, in order, as of `now`, each with its draw —
/// round 0 at the opening record, then one per *valid* [`EquivocationReseat`]
/// (ADR-0025 §5). A re-seat is valid only if it opens the round after the
/// current one, its previous round has lapsed (window closed with no majority),
/// and its requester was an established non-subject member at its admission.
#[allow(clippy::too_many_arguments)]
fn rounds(
    db: &Database,
    founders: &[Address],
    case: &EquivCase,
    records: &CaseRecords,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<Vec<(Round, Draw)>> {
    let round0 = Round {
        index: 0,
        anchor_seq: case.anchor_seq0,
        opened_at: case.opened_at0,
    };
    let mut rounds = vec![(round0, draw(db, founders, case, &round0, anchor, station)?)];

    for admitted in &records.reseats {
        let reseat = &admitted.record;
        if !case.attached.contains(&reseat.equivocation_id) {
            continue;
        }
        // Admission time is the log entry's own `created_at` (ADR-0022); a re-seat
        // not yet admitted as of `now` does not open a round in this view.
        if admitted.created_at > now {
            continue;
        }
        // The signer must be the requester (also enforced at append; re-checked so a
        // hostile log copy cannot smuggle a mismatched record into a round).
        if admitted.signer != reseat.requester {
            continue;
        }
        let (cur, cur_draw) = rounds.last().expect("round 0 is always present");
        if reseat.round != cur.index + 1 {
            continue;
        }
        // The previous round must have lapsed: its window closed with no majority.
        if admitted.created_at < cur.closes_at(params) {
            continue;
        }
        let panel = panel_at(case, records, cur, cur_draw, params, admitted.created_at);
        if decision(&panel).is_some() {
            continue;
        }
        // The requester must be an established, non-subject member at admission,
        // judged over the prefix ending at this re-seat's own admission position —
        // the seq the new round anchors at — so standing back-dated past it does not
        // qualify a requester (ADR-0022 §5).
        if !reseat_eligible(
            db,
            founders,
            case,
            &reseat.requester,
            admitted.created_at,
            admitted.seq,
            station,
        )? {
            continue;
        }
        let round = Round {
            index: reseat.round,
            anchor_seq: admitted.seq,
            opened_at: admitted.created_at,
        };
        let drawn = draw(db, founders, case, &round, anchor, station)?;
        rounds.push((round, drawn));
    }
    Ok(rounds)
}

/// Whether `requester` is an established, non-subject member of the case's
/// electorate as of `at_time` and the log prefix `[1, max_seq]` (ADR-0025 §5, using
/// the grace electorate per ADR-0015).
///
/// `max_seq` is the round's anchoring admission position: the re-seat record's own
/// seq (ADR-0022 §5), so a requester whose standing was manufactured after that
/// position — by evidence back-dated past it — is not eligible whatever timestamp
/// that evidence claims.
fn reseat_eligible(
    db: &Database,
    founders: &[Address],
    case: &EquivCase,
    requester: &Address,
    at_time: i64,
    max_seq: u64,
    station: &PublicKey,
) -> Result<bool> {
    if *requester == case.subject {
        return Ok(false);
    }
    Ok(kept::electorate(db, founders, at_time, max_seq, station)?.contains(requester))
}

/// Draws one round's jury: the eligible pool and its standing-weighted calling
/// order (ADR-0025 §2).
fn draw(
    db: &Database,
    founders: &[Address],
    case: &EquivCase,
    round: &Round,
    anchor: &[u8],
    station: &PublicKey,
) -> Result<Draw> {
    // The pool's electorate, ties and weights are bounded to the round's own
    // anchoring admission position (ADR-0022 §5 / ADR-0025 §2), so a juror
    // established, or a weight lifted, by evidence admitted after this round
    // opened cannot enter the round's panel, whatever timestamp that evidence
    // back-dates to.
    let excluded = case.excluded();
    let mut inputs = kept::inputs(b"equivocation jury", station, founders);
    inputs.extend_from_slice(&case.seed(&Hash::of(&[]), anchor));
    let mut out: Vec<[u8; 32]> = excluded.iter().map(|a| a.public_key().to_bytes()).collect();
    out.sort_unstable();
    inputs.extend(out.into_iter().flatten());
    kept::members(db, &inputs, round.opened_at, round.anchor_seq, || {
        let pool = eligible_pool_excluding(
            db,
            founders,
            round.opened_at,
            round.anchor_seq,
            &excluded,
            &HashSet::from([case.subject]),
            station,
        )?;
        let digest = AppendLog::new(db).digest_through(round.anchor_seq)?;
        Ok(pool.calling_order(case.seed(&digest, anchor)))
    })
}

/// The panel called for `round` as of `now`: its draw, with every ballot
/// admitted in that round — the derivation the ballot gate and every view key
/// off.
fn panel_at(
    case: &EquivCase,
    records: &CaseRecords,
    round: &Round,
    draw: &Draw,
    params: &DisputeParams,
    now: i64,
) -> Panel {
    let ballots = round_ballots(case, records, round, params);
    panel_of(draw, &ballots, round, params, now)
}

fn panel_of(
    draw: &Draw,
    ballots: &[Ruling],
    round: &Round,
    params: &DisputeParams,
    now: i64,
) -> Panel {
    let start = Start {
        at: round.opened_at,
        after_seq: round.anchor_seq,
    };
    let until = round.last_ballot_at(params);
    resolve_panel(draw, ballots, start, until, params, now)
}

/// The decision a panel has reached, if a majority has formed — mapping the
/// shared outcome onto the equivocation verdict space (`Upheld` ⇒ `Overturn`,
/// `Rejected` ⇒ `Confirm`). `None` while the jury is short of a majority.
fn decision(panel: &Panel) -> Option<VerdictDecision> {
    panel.decision.map(|ruling| match ruling.outcome {
        DisputeOutcome::Upheld => VerdictDecision::Overturn,
        DisputeOutcome::Rejected => VerdictDecision::Confirm,
    })
}

/// Every juror's ballot in `round` of the case, in log order, as the rulings
/// [`resolve_panel`] consumes (`uphold` meaning overturn). The time is the
/// ballot's **admission** `created_at`, never the juror-asserted `cast_at`
/// (ADR-0022): a party-signed timestamp must not enter window or ordering
/// arithmetic. Keeps the first ballot each juror was *admitted* with (a ballot is
/// final), and only from a signer who is the juror they name. A ballot admitted
/// at or after the round's close is skipped: it stays on the log and counts
/// nowhere.
fn round_ballots(
    case: &EquivCase,
    records: &CaseRecords,
    round: &Round,
    params: &DisputeParams,
) -> Vec<Ruling> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for admitted in &records.ballots {
        let ballot = &admitted.record;
        if ballot.round != round.index || !case.attached.contains(&ballot.equivocation_id) {
            continue;
        }
        if admitted.created_at >= round.closes_at(params) {
            continue;
        }
        // The signer must be the named juror (defends a hostile log copy).
        if admitted.signer != ballot.juror {
            continue;
        }
        if seen.insert(ballot.juror) {
            out.push(Ruling {
                juror: ballot.juror,
                uphold: ballot.decision == VerdictDecision::Overturn,
                seq: admitted.seq,
                admitted_at: admitted.created_at,
            });
        }
    }
    out
}

/// Where a case stands as of `now`: its current round and that round's window,
/// the panel called for it, the eligible pool it was drawn from, and what a
/// resolution pass would return. Read-only; what a client reads to sign a ballot
/// or re-seat with the right `round`.
#[derive(Clone, Debug)]
pub struct EquivCaseStatus {
    /// The current round: 0, or the round the latest valid re-seat opened.
    pub round: u64,
    /// The current round's admission anchor time (ADR-0022).
    pub round_opened_at: i64,
    /// When the current round's window closes: `round_opened_at` plus the case
    /// window.
    pub round_closes_at: i64,
    /// The current round's called jury. A `Some(true)` ruling is an overturn
    /// ballot, `Some(false)` a confirm.
    pub panel: Panel,
    /// How many members were eligible for the current round's draw.
    pub eligible_pool_size: usize,
    /// What a resolution pass would return now.
    pub resolution: EquivResolution,
}

pub(crate) struct CurrentRound {
    pub(crate) case_id: EquivocationId,
    pub(crate) subject: Address,
    round: Round,
    draw: Draw,
    ballots: Vec<Ruling>,
    terminal: Option<VerdictDecision>,
}

impl CurrentRound {
    pub(crate) fn closes_at(&self, params: &DisputeParams) -> i64 {
        self.round.closes_at(params)
    }

    pub(crate) fn pool_size(&self) -> usize {
        self.draw.len()
    }

    pub(crate) fn last_ballot_at(&self, params: &DisputeParams) -> i64 {
        self.round.last_ballot_at(params)
    }

    /// The round's jury and the case's ruling, as of `now`.
    pub(crate) fn at(&self, params: &DisputeParams, now: i64) -> (Panel, Option<VerdictDecision>) {
        let panel = panel_of(&self.draw, &self.ballots, &self.round, params, now);
        let ruling = self.terminal.or_else(|| decision(&panel));
        (panel, ruling)
    }
}

pub(crate) fn current_rounds(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    station: &PublicKey,
) -> Result<Vec<CurrentRound>> {
    let snapshot = ledger(db, station)?;
    let records = CaseRecords::read(db)?;
    let mut cases = cases_in(&AppendLog::new(db), &snapshot)?;
    cases.sort_by_key(EquivCase::opened_seq);
    cases
        .into_iter()
        .map(|case| {
            let (round, draw) = rounds(
                db,
                founders,
                &case,
                &records,
                params,
                anchor,
                i64::MAX,
                station,
            )?
            .pop()
            .expect("round 0 is always present");
            Ok(CurrentRound {
                case_id: case.case_id,
                subject: case.subject,
                ballots: round_ballots(&case, &records, &round, params),
                terminal: terminal_of(&snapshot, &case),
                round,
                draw,
            })
        })
        .collect()
}

/// The [`EquivCaseStatus`] of `case` as of `now`, derived exactly as the ballot
/// and re-seat gates derive it.
pub fn equivocation_case_status(
    db: &Database,
    founders: &[Address],
    case: &EquivCase,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<EquivCaseStatus> {
    let snapshot = ledger(db, station)?;
    let records = CaseRecords::read(db)?;
    status_of(
        db, founders, case, &snapshot, &records, params, anchor, now, station,
    )
}

/// Every equivocation case with its [`EquivCaseStatus`] as of `now`, in the
/// order [`equivocation_cases`] returns them. Derives the ledger and reads the
/// log's re-seats and ballots once for all cases; each round still draws its
/// own jury.
pub fn equivocation_case_statuses(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<Vec<(EquivCase, EquivCaseStatus)>> {
    let log = AppendLog::new(db);
    let snapshot = ledger(db, station)?;
    let records = CaseRecords::read(db)?;
    cases_in(&log, &snapshot)?
        .into_iter()
        .map(|case| {
            let status = status_of(
                db, founders, &case, &snapshot, &records, params, anchor, now, station,
            )?;
            Ok((case, status))
        })
        .collect()
}

/// A case's status from a derived ledger and the log's re-seats and ballots. A
/// station-signed terminal ruling, if one is on the log, is final; otherwise the
/// current round's tally governs, and a window that has closed with no majority
/// is a lapse.
#[allow(clippy::too_many_arguments)]
fn status_of(
    db: &Database,
    founders: &[Address],
    case: &EquivCase,
    snapshot: &LedgerSnapshot,
    records: &CaseRecords,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<EquivCaseStatus> {
    let (cur, draw) = rounds(db, founders, case, records, params, anchor, now, station)?
        .pop()
        .expect("round 0 is always present");
    let panel = panel_at(case, records, &cur, &draw, params, now);
    let round_closes_at = cur.closes_at(params);
    let resolution = match terminal_of(snapshot, case).or_else(|| decision(&panel)) {
        Some(VerdictDecision::Overturn) => EquivResolution::Overturned,
        Some(VerdictDecision::Confirm) => EquivResolution::Confirmed,
        None if now >= round_closes_at => EquivResolution::Lapsed,
        None => EquivResolution::Pending,
    };
    Ok(EquivCaseStatus {
        round: cur.index,
        round_opened_at: cur.opened_at,
        round_closes_at,
        panel,
        eligible_pool_size: draw.len(),
        resolution,
    })
}

/// What a resolution pass *would* return for a case as of `now`, without touching
/// the log — the read-only twin views render.
pub fn preview_equivocation(
    db: &Database,
    founders: &[Address],
    case: &EquivCase,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
    station: &PublicKey,
) -> Result<EquivResolution> {
    Ok(equivocation_case_status(db, founders, case, params, anchor, now, station)?.resolution)
}

/// The station-signed terminal ruling recorded for any of a case's attached
/// records, if one exists (ADR-0025 §4: one terminal per attached record).
fn terminal_of(snapshot: &LedgerSnapshot, case: &EquivCase) -> Option<VerdictDecision> {
    case.attached
        .iter()
        .find_map(|id| snapshot.equivocation_terminal(id))
}

/// Resolves a case as of `now`: recomputes its current round and, on a terminal
/// decision, appends the station-signed terminal ruling — one
/// [`EquivocationVerdictRecord`] per attached record (ADR-0025 §4), so reputation's
/// per-record neutralization applies to every proof of the offence. Enactment is
/// **neutralize-only**: `Overturn` lifts the penalty and the issuance gate;
/// `Confirmed` records finality; neither touches a balance. Idempotent — once a
/// terminal ruling is on the log a later pass appends nothing.
pub fn resolve_equivocation(
    db: &Database,
    founders: &[Address],
    station: &Keypair,
    case: &EquivCase,
    params: &DisputeParams,
    anchor: &[u8],
    now: i64,
) -> Result<EquivResolution> {
    let station_pub = station.public_key();
    let outcome =
        equivocation_case_status(db, founders, case, params, anchor, now, &station_pub)?.resolution;
    let decision = match outcome {
        EquivResolution::Overturned => VerdictDecision::Overturn,
        EquivResolution::Confirmed => VerdictDecision::Confirm,
        EquivResolution::Pending | EquivResolution::Lapsed => return Ok(outcome),
    };

    let snapshot = ledger(db, &station_pub)?;
    for id in &case.attached {
        // Idempotent: never append a second terminal for a record already ruled on.
        if snapshot.equivocation_terminal(id).is_some() {
            continue;
        }
        let record = EquivocationVerdictRecord {
            equivocation_id: *id,
            decision,
            decided_at: now,
        };
        let signed = SignedPayload::sign(record, station);
        AppendLog::new(db).append(signed, now)?;
    }
    tracing::info!(case = ?case.case_id, subject = %case.subject, ?decision, "equivocation case ruled");
    Ok(outcome)
}

/// Records a juror's signed [`EquivocationBallot`], after checking they have been
/// called in the named round (ADR-0025 §4, ADR-0043 §4).
///
/// Errors — without writing — on a bad signature or signer/juror mismatch
/// ([`Error::BadEquivocationBallot`]); no case for the named record
/// ([`Error::NoEquivocationCase`]); a ballot in an unknown round, or from a juror
/// who cannot rule at its admission ([`Error::NotSeated`]); one
/// admitted at or after its round's close ([`Error::WindowClosed`]); a `cast_at`
/// dated into the future beyond the clock-skew tolerance
/// ([`Error::FutureDated`]); or a second ballot from the same juror in that round
/// ([`Error::AlreadyVoted`]).
pub fn append_equivocation_ballot(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    ballot: SignedEquivocationBallot,
    now: i64,
    station: &PublicKey,
) -> Result<()> {
    ballot.verify().map_err(|_| Error::BadEquivocationBallot)?;
    let (equivocation_id, juror, round, cast_at) = (
        ballot.payload.equivocation_id,
        ballot.payload.juror,
        ballot.payload.round,
        ballot.payload.cast_at,
    );
    if &ballot.signer != juror.public_key() {
        return Err(Error::BadEquivocationBallot);
    }

    let case = case_for_record(db, &equivocation_id, station)?.ok_or(Error::NoEquivocationCase)?;
    let admitted_at = admission_instant(db, now)?;
    let records = CaseRecords::read(db)?;
    let rounds = rounds(
        db,
        founders,
        &case,
        &records,
        params,
        anchor,
        admitted_at,
        station,
    )?;
    let (round_anchor, draw) = rounds
        .iter()
        .find(|(r, _)| r.index == round)
        .ok_or(Error::NotSeated)?;
    if admitted_at >= round_anchor.closes_at(params) {
        return Err(Error::WindowClosed);
    }
    if cast_at > admitted_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
        return Err(Error::FutureDated);
    }

    if round_ballots(&case, &records, round_anchor, params)
        .iter()
        .any(|ruling| ruling.juror == juror)
    {
        return Err(Error::AlreadyVoted);
    }

    // Call the jury as of the ballot's **admission** instant (`admitted_at`), never
    // its asserted `cast_at` (ADR-0022), which is retained on the record as
    // testimony: beyond the future-dating bound above it enters no arithmetic.
    let panel = panel_at(&case, &records, round_anchor, draw, params, admitted_at);
    if !panel.may_rule(&juror) {
        return Err(Error::NotSeated);
    }

    AppendLog::new(db).append(ballot, now)?;
    tracing::info!(case = ?case.case_id, ?juror, round, "equivocation ballot recorded");
    Ok(())
}

/// Records an established member's signed [`EquivocationReseat`], re-opening a
/// `Lapsed` case in a fresh round (ADR-0025 §5).
///
/// Errors — without writing — on a bad signature or signer/requester mismatch
/// ([`Error::BadReseat`]); no case for the named record
/// ([`Error::NoEquivocationCase`]); a request that does not open the round after
/// a genuinely lapsed current round ([`Error::NotReseatable`]); or a requester who
/// is the case's subject ([`Error::SubjectCannotReseat`]) or not an established
/// member ([`Error::RequesterNotEstablished`]).
pub fn append_equivocation_reseat(
    db: &Database,
    founders: &[Address],
    params: &DisputeParams,
    anchor: &[u8],
    reseat: SignedEquivocationReseat,
    now: i64,
    station: &PublicKey,
) -> Result<()> {
    reseat.verify().map_err(|_| Error::BadReseat)?;
    let (equivocation_id, requester, round) = (
        reseat.payload.equivocation_id,
        reseat.payload.requester,
        reseat.payload.round,
    );
    if &reseat.signer != requester.public_key() {
        return Err(Error::BadReseat);
    }

    let case = case_for_record(db, &equivocation_id, station)?.ok_or(Error::NoEquivocationCase)?;
    // Judged at the instant the log will stamp this request with (ADR-0022 §6), so
    // the gate and replay agree even after a backwards clock step.
    let admitted_at = admission_instant(db, now)?;

    // The case must currently be lapsed, and this request must open the very next
    // round. A terminal (confirmed/overturned) or still-pending case is not
    // re-seatable, and a round that does not follow the current one is refused.
    let status =
        equivocation_case_status(db, founders, &case, params, anchor, admitted_at, station)?;
    if status.resolution != EquivResolution::Lapsed || round != status.round + 1 {
        return Err(Error::NotReseatable);
    }
    // The live front door has no admitted position yet, so eligibility is judged
    // over the prefix ending at the seq this re-seat will occupy — the tail seq plus
    // one — matching the anchor `rounds()` re-derives the round with on replay
    // (ADR-0022 §5). Never `u64::MAX`: standing manufactured concurrently must not
    // qualify a requester the replayed bound would reject.
    let will_be_seq = AppendLog::new(db).tail()?.map_or(1, |t| t.seq + 1);
    if !reseat_eligible(
        db,
        founders,
        &case,
        &requester,
        admitted_at,
        will_be_seq,
        station,
    )? {
        return Err(if requester == case.subject {
            Error::SubjectCannotReseat
        } else {
            Error::RequesterNotEstablished
        });
    }

    AppendLog::new(db).append(reseat, now)?;
    tracing::info!(case = ?case.case_id, %requester, round, "equivocation case re-seated");
    Ok(())
}
