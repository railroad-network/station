//! Raising a dispute, and the window a dispute freezes settlement for.
//!
//! A confirmed transaction normally waits out its settlement window and then the
//! [`Settler`](crate::settlement::Settler) moves it to `Settled`. That same
//! window is the Phase-1 **dispute window**: while it runs, either party may
//! contest the confirmation. Raising a dispute appends a signed [`DisputeRecord`]
//! that drives the transaction across the `Confirmed → Disputed` edge and
//! **freezes** it — the sweep skips a `Disputed` transaction so no balance moves
//! while the dispute is adjudicated (ADR-0014).
//!
//! The freeze is *bounded*, not indefinite. Opening a dispute starts a fixed
//! **dispute-resolution window** ([`DisputeConfig`], default 14 days). If that
//! window closes with no ruling and no vote open the dispute lapses and the
//! transaction settles as originally confirmed — a non-ruling is a rejection. An
//! appeal of a late ruling, and its vote, run past the window (ADR-0045). The orchestration
//! that draws a jury, tallies verdicts, and enacts the outcome lives in the
//! `rrn-dispute` crate; this module supplies only the ledger-level record, the
//! window constant, and the frozen state it produces, keeping `rrn-ledger` free of
//! any reputation or governance dependency.

use std::collections::HashMap;

use dcbor::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::serialize::{from_canonical_bytes, from_canonical_bytes_if_kind};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry};
use serde::{Deserialize, Serialize};

use crate::transaction::TransactionId;

/// Discriminant string carried in a dispute record's canonical CBOR.
pub const DISPUTE_KIND: &str = "rrn.tx.dispute";

/// The default dispute-resolution window: 14 days. If no ruling lands in it the
/// freeze lifts and the confirmed transaction settles (ADR-0014 §5). An appeal
/// or a vote can hold the freeze longer (ADR-0045).
pub const DEFAULT_DISPUTE_WINDOW_SECONDS: i64 = 14 * 24 * 3600;

/// Maximum length, in bytes, of a dispute's free-text `reason`. The evidence
/// channel is deliberately thin in Phase 1 — a bounded statement plus an optional
/// content hash — with the rich artifact channel deferred to Tier 3 (ADR-0014 §1).
pub const MAX_DISPUTE_REASON_BYTES: usize = 2048;

/// Tunable dispute parameters. Kept alongside the settlement windows so a
/// demo/test can collapse the freeze the same way it collapses settlement.
#[derive(Clone, Copy, Debug)]
pub struct DisputeConfig {
    /// How long after a dispute opens it lapses, absent a ruling or a vote, and
    /// the transaction settles as confirmed. Defaults to
    /// [`DEFAULT_DISPUTE_WINDOW_SECONDS`].
    pub window_seconds: i64,
}

impl Default for DisputeConfig {
    fn default() -> Self {
        Self {
            window_seconds: DEFAULT_DISPUTE_WINDOW_SECONDS,
        }
    }
}

impl DisputeConfig {
    /// Whether a dispute opened at `opened_at` has passed its resolution window as
    /// of `now` — the point at which an unresolved dispute lapses to the confirmed
    /// status quo (ADR-0014 §5).
    pub fn has_lapsed(&self, opened_at: i64, now: i64) -> bool {
        opened_at.saturating_add(self.window_seconds) <= now
    }
}

/// A party's signed record that they contest a confirmed transaction.
///
/// Appended by the sender or receiver while the transaction is `Confirmed` and
/// inside its settlement window; it references the disputed transaction, carries a
/// bounded statement of the grievance, and optionally a content hash for evidence
/// exchanged out of band. Derives serde like [`TransactionProposal`] so it can be
/// embedded, verifiable, in the derived [`Disputed`](crate::state::TransactionState::Disputed)
/// state, and carries manual CBOR for its canonical log bytes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DisputeRecord {
    /// The confirmed transaction being contested.
    pub proposal_id: TransactionId,
    /// The party raising the dispute (must be the transaction's sender or
    /// receiver).
    pub raiser: Address,
    /// A bounded free-text statement of the grievance
    /// (≤ [`MAX_DISPUTE_REASON_BYTES`]).
    pub reason: String,
    /// Optional content hash of out-of-band evidence. `None` for a
    /// statement-only dispute.
    pub evidence_hash: Option<Hash>,
    /// Unix seconds when the dispute was opened.
    pub opened_at: i64,
}

impl DisputeRecord {
    /// Whether `reason` is within the Phase-1 bound. A dispute with an
    /// over-long reason is rejected at append time (`DisputeReasonTooLong`).
    pub fn reason_within_bound(&self) -> bool {
        self.reason.len() <= MAX_DISPUTE_REASON_BYTES
    }
}

/// A [`DisputeRecord`] signed by the party who raised it.
pub type SignedDispute = SignedPayload<DisputeRecord>;

/// A 32-byte content hash on the wire, mirroring `ListingRef`'s byte-string
/// idiom so an optional hash decodes with the same `map.get` path as the other
/// optional record fields.
struct EvidenceHash(Hash);

impl From<EvidenceHash> for CBOR {
    fn from(h: EvidenceHash) -> Self {
        CBOR::to_byte_string(h.0.to_bytes())
    }
}

impl TryFrom<CBOR> for EvidenceHash {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let bytes: [u8; 32] = cbor
            .try_into_byte_string()?
            .as_slice()
            .try_into()
            .map_err(|_| dcbor::Error::WrongType)?;
        Ok(EvidenceHash(Hash::from_bytes(bytes)))
    }
}

impl From<DisputeRecord> for CBOR {
    fn from(d: DisputeRecord) -> Self {
        let mut m = Map::new();
        m.insert("kind", DISPUTE_KIND);
        m.insert("proposal_id", d.proposal_id);
        m.insert("raiser", d.raiser);
        m.insert("reason", d.reason);
        // Omit-when-`None`, like `listing_id`: a statement-only dispute carries no
        // `evidence_hash` key at all rather than a null.
        if let Some(hash) = d.evidence_hash {
            m.insert("evidence_hash", EvidenceHash(hash));
        }
        m.insert("opened_at", d.opened_at);
        m.into()
    }
}

impl TryFrom<CBOR> for DisputeRecord {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != DISPUTE_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(DisputeRecord {
            proposal_id: map.extract::<&str, TransactionId>("proposal_id")?,
            raiser: map.extract::<&str, Address>("raiser")?,
            reason: map.extract::<&str, String>("reason")?,
            // Absent decodes to `None`; a byte string to a `Some` hash.
            evidence_hash: map.get::<&str, EvidenceHash>("evidence_hash").map(|e| e.0),
            opened_at: map.extract::<&str, i64>("opened_at")?,
        })
    }
}

/// Discriminant string carried in a dispute-response record's canonical CBOR.
pub const DISPUTE_RESPONSE_KIND: &str = "rrn.tx.dispute.response";

/// A party's signed reply to a dispute raised against a transaction they are a
/// party to — the counterparty's side of the story for the jury to weigh.
///
/// Where a [`DisputeRecord`] *opens* a dispute and drives the `Confirmed →
/// Disputed` edge, a response changes no ledger state: it records argument and
/// evidence onto the log while the transaction is frozen. Either party may
/// respond, at most once each — [`respond_to_dispute`](crate::engine::Engine::respond_to_dispute)
/// enforces the one-per-party cap so the record cannot be used to bloat the log —
/// and jurors read the responses alongside the opening reason. Mirrors
/// [`DisputeRecord`] in shape (bounded statement plus an optional evidence hash)
/// and in serde/CBOR handling so it embeds and travels the same way.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DisputeResponse {
    /// The disputed transaction this responds to.
    pub proposal_id: TransactionId,
    /// The party responding (must be the transaction's sender or receiver).
    pub responder: Address,
    /// A bounded free-text statement of their side
    /// (≤ [`MAX_DISPUTE_REASON_BYTES`]).
    pub statement: String,
    /// Optional content hash of out-of-band evidence. `None` for a
    /// statement-only response.
    pub evidence_hash: Option<Hash>,
    /// Unix seconds when the response was made.
    pub responded_at: i64,
}

impl DisputeResponse {
    /// Whether `statement` is within the Phase-1 bound. A response with an
    /// over-long statement is rejected at append time (`DisputeReasonTooLong`).
    pub fn statement_within_bound(&self) -> bool {
        self.statement.len() <= MAX_DISPUTE_REASON_BYTES
    }
}

/// A [`DisputeResponse`] signed by the party who made it.
pub type SignedDisputeResponse = SignedPayload<DisputeResponse>;

impl From<DisputeResponse> for CBOR {
    fn from(r: DisputeResponse) -> Self {
        let mut m = Map::new();
        m.insert("kind", DISPUTE_RESPONSE_KIND);
        m.insert("proposal_id", r.proposal_id);
        m.insert("responder", r.responder);
        m.insert("statement", r.statement);
        // Omit-when-`None`, matching `DisputeRecord`'s evidence handling.
        if let Some(hash) = r.evidence_hash {
            m.insert("evidence_hash", EvidenceHash(hash));
        }
        m.insert("responded_at", r.responded_at);
        m.into()
    }
}

impl TryFrom<CBOR> for DisputeResponse {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != DISPUTE_RESPONSE_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(DisputeResponse {
            proposal_id: map.extract::<&str, TransactionId>("proposal_id")?,
            responder: map.extract::<&str, Address>("responder")?,
            statement: map.extract::<&str, String>("statement")?,
            evidence_hash: map.get::<&str, EvidenceHash>("evidence_hash").map(|e| e.0),
            responded_at: map.extract::<&str, i64>("responded_at")?,
        })
    }
}

/// Every response appended against `tx_id`, in log (chronological) order.
///
/// A thin replay read, like the dispute layer's verdict scan: whether a response
/// *counts* — its signer is a party who had not already responded — was decided
/// when it was appended (see
/// [`respond_to_dispute`](crate::engine::Engine::respond_to_dispute)). Like the
/// other dispute readers, it still re-checks the signer and skips a response whose
/// signer is not the named responder. A non-response log entry fails the CBOR
/// decode and is skipped.
pub fn dispute_responses(
    db: &Database,
    tx_id: &TransactionId,
) -> crate::Result<Vec<DisputeResponse>> {
    responses_from(db, tx_id, 1)
        .map(|found| found.map(|(_, response)| response))
        .collect()
}

/// [`dispute_responses`], each with the log entry that holds its signed bytes.
pub fn dispute_response_entries(
    db: &Database,
    tx_id: &TransactionId,
) -> crate::Result<Vec<(LogEntry, DisputeResponse)>> {
    responses_from(db, tx_id, 1).collect()
}

/// The log position and admission time of `responder`'s first response to
/// `tx_id` admitted after `after_seq` (the dispute's own position), if there is
/// one (ADR-0022).
pub fn response_admitted(
    db: &Database,
    tx_id: &TransactionId,
    responder: &Address,
    after_seq: u64,
) -> crate::Result<Option<(u64, i64)>> {
    let wanted = HashMap::from([(*tx_id, (*responder, after_seq))]);
    Ok(responses_admitted(db, &wanted)?.remove(tx_id))
}

/// [`response_admitted`] for many disputes from one read of the log: `wanted`
/// names each disputed transaction's responder and the dispute's position. A
/// dispute with no such response has no entry.
pub fn responses_admitted(
    db: &Database,
    wanted: &HashMap<TransactionId, (Address, u64)>,
) -> crate::Result<HashMap<TransactionId, (u64, i64)>> {
    let mut first = HashMap::new();
    let Some(after) = wanted.values().map(|(_, after_seq)| *after_seq).min() else {
        return Ok(first);
    };
    for found in signed_responses(db, after.saturating_add(1)) {
        let (entry, response) = found?;
        let asked = wanted.get(&response.proposal_id);
        if asked.is_some_and(|(responder, after_seq)| {
            response.responder == *responder && entry.seq > *after_seq
        }) {
            first
                .entry(response.proposal_id)
                .or_insert((entry.seq, entry.created_at));
        }
    }
    Ok(first)
}

/// The responses to `tx_id` from `from_seq` on, each signed by the responder it
/// names, with the entry that admitted it.
fn responses_from<'a>(
    db: &'a Database,
    tx_id: &'a TransactionId,
    from_seq: u64,
) -> impl Iterator<Item = crate::Result<(LogEntry, DisputeResponse)>> + 'a {
    signed_responses(db, from_seq).filter(move |found| {
        found
            .as_ref()
            .map_or(true, |(_, response)| response.proposal_id == *tx_id)
    })
}

fn signed_responses<'a>(
    db: &'a Database,
    from_seq: u64,
) -> impl Iterator<Item = crate::Result<(LogEntry, DisputeResponse)>> + 'a {
    AppendLog::new(db)
        .iter_kinds(from_seq, &[DISPUTE_RESPONSE_KIND])
        .filter_map(|entry| {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => return Some(Err(e.into())),
            };
            let response = from_canonical_bytes::<DisputeResponse>(&entry.payload.bytes).ok()?;
            (Address::from_public_key(entry.payload.signer) == response.responder)
                .then_some(Ok((entry, response)))
        })
}

/// Why [`open_statement`] refused a statement, in check order.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenStatementError {
    /// The body is not a canonical dispute or dispute response.
    #[error("not a dispute statement")]
    Malformed,
    /// The signature does not verify over the body, or the key or signature is
    /// not well-formed.
    #[error("the statement's signature does not verify")]
    BadSignature,
    /// The statement is about another payment.
    #[error("the statement is about another payment")]
    OtherPayment,
    /// The statement is not signed by the member it names as its author.
    #[error("the statement is not signed by its author")]
    SignerNotAuthor,
}

/// One side's checked words in a dispute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    /// The member who signed it.
    pub author: Address,
    /// What they wrote.
    pub text: String,
    /// The hash of their evidence, if they named any.
    pub evidence_hash: Option<Hash>,
    /// Their clock when they signed: testimony (ADR-0022).
    pub signed_at: i64,
}

/// Opens one of the `statements` the station's `dispute` read serves: the
/// dispute itself or a response to it. Checks, in order, that `body` is a
/// canonical record of one of those kinds, that `signature` verifies over it
/// under `signer`, that it is about the payment `tx_id`, and that `signer` is
/// the member it names. Whether that member is a party to the payment is the
/// caller's to check, against the payment it opened. The phone
/// (`dispute_statement_open`) and `rrn wallet` both open statements here.
pub fn open_statement(
    body: &[u8],
    signer: &[u8],
    signature: &[u8],
    tx_id: &[u8],
) -> std::result::Result<Statement, OpenStatementError> {
    use OpenStatementError::*;
    let (about, statement) =
        if let Ok(Some(d)) = from_canonical_bytes_if_kind::<DisputeRecord>(body, DISPUTE_KIND) {
            let statement = Statement {
                author: d.raiser,
                text: d.reason,
                evidence_hash: d.evidence_hash,
                signed_at: d.opened_at,
            };
            (d.proposal_id, statement)
        } else if let Ok(Some(r)) =
            from_canonical_bytes_if_kind::<DisputeResponse>(body, DISPUTE_RESPONSE_KIND)
        {
            let statement = Statement {
                author: r.responder,
                text: r.statement,
                evidence_hash: r.evidence_hash,
                signed_at: r.responded_at,
            };
            (r.proposal_id, statement)
        } else {
            return Err(Malformed);
        };
    let signer = <[u8; 32]>::try_from(signer)
        .ok()
        .and_then(|b| PublicKey::from_bytes(b).ok())
        .ok_or(BadSignature)?;
    let signature = <[u8; 64]>::try_from(signature)
        .ok()
        .and_then(|b| Signature::from_bytes(b).ok())
        .ok_or(BadSignature)?;
    if signer.verify(body, &signature).is_err() {
        return Err(BadSignature);
    }
    if about.0.to_bytes().as_slice() != tx_id {
        return Err(OtherPayment);
    }
    if &signer != statement.author.public_key() {
        return Err(SignerNotAuthor);
    }
    Ok(statement)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};

    fn sample(evidence: Option<Hash>) -> DisputeRecord {
        let raiser = Keypair::generate();
        DisputeRecord {
            proposal_id: TransactionId(Hash::of(b"tx")),
            raiser: Address::from_public_key(raiser.public_key()),
            reason: "goods never arrived".into(),
            evidence_hash: evidence,
            opened_at: 1_700,
        }
    }

    #[test]
    fn roundtrip_without_evidence() {
        let rec = sample(None);
        let bytes = to_canonical_bytes(rec.clone());
        // A statement-only dispute must not carry the evidence key at all.
        assert!(!bytes
            .windows(b"evidence_hash".len())
            .any(|w| w == b"evidence_hash"));
        let decoded: DisputeRecord = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_with_evidence() {
        let rec = sample(Some(Hash::of(b"receipt.pdf")));
        let bytes = to_canonical_bytes(rec.clone());
        let decoded: DisputeRecord = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(rec, decoded);
        assert_eq!(decoded.evidence_hash, Some(Hash::of(b"receipt.pdf")));
    }

    #[test]
    fn signed_dispute_verifies() {
        let raiser = Keypair::generate();
        let mut rec = sample(None);
        rec.raiser = Address::from_public_key(raiser.public_key());
        let signed = SignedDispute::sign(rec, &raiser);
        assert!(signed.verify().is_ok());
    }

    #[test]
    fn reason_bound() {
        let mut rec = sample(None);
        rec.reason = "x".repeat(MAX_DISPUTE_REASON_BYTES);
        assert!(rec.reason_within_bound());
        rec.reason = "x".repeat(MAX_DISPUTE_REASON_BYTES + 1);
        assert!(!rec.reason_within_bound());
    }

    #[test]
    fn window_lapses_at_end() {
        let cfg = DisputeConfig {
            window_seconds: 100,
        };
        assert!(!cfg.has_lapsed(1_000, 1_099));
        assert!(cfg.has_lapsed(1_000, 1_100));
    }

    fn sample_response(evidence: Option<Hash>) -> DisputeResponse {
        let responder = Keypair::generate();
        DisputeResponse {
            proposal_id: TransactionId(Hash::of(b"tx")),
            responder: Address::from_public_key(responder.public_key()),
            statement: "the goods were delivered on time".into(),
            evidence_hash: evidence,
            responded_at: 1_800,
        }
    }

    #[test]
    fn response_roundtrip_without_evidence() {
        let rec = sample_response(None);
        let bytes = to_canonical_bytes(rec.clone());
        // A statement-only response must not carry the evidence key at all.
        assert!(!bytes
            .windows(b"evidence_hash".len())
            .any(|w| w == b"evidence_hash"));
        let decoded: DisputeResponse = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(rec, decoded);
    }

    #[test]
    fn response_roundtrip_with_evidence() {
        let rec = sample_response(Some(Hash::of(b"proof.jpg")));
        let bytes = to_canonical_bytes(rec.clone());
        let decoded: DisputeResponse = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(rec, decoded);
        assert_eq!(decoded.evidence_hash, Some(Hash::of(b"proof.jpg")));
    }

    #[test]
    fn response_and_dispute_do_not_cross_decode() {
        // The two records share fields but carry distinct kind tags, so neither
        // decodes as the other (the `dispute_responses` scan relies on this).
        let dispute_bytes = to_canonical_bytes(sample(None));
        assert!(from_canonical_bytes::<DisputeResponse>(&dispute_bytes).is_err());
        let response_bytes = to_canonical_bytes(sample_response(None));
        assert!(from_canonical_bytes::<DisputeRecord>(&response_bytes).is_err());
    }

    #[test]
    fn statement_bound() {
        let mut rec = sample_response(None);
        rec.statement = "x".repeat(MAX_DISPUTE_REASON_BYTES);
        assert!(rec.statement_within_bound());
        rec.statement = "x".repeat(MAX_DISPUTE_REASON_BYTES + 1);
        assert!(!rec.statement_within_bound());
    }
}
