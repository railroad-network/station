//! Opening a served equivocation record on a member's device.
//!
//! The station serves the record that proves an equivocation to those with a
//! part in the case (ADR-0044). A client does not take the station's word for
//! what it holds: [`open_equivocation`] returns it only if it is the record
//! asked for, the community station signed it, and its evidence proves the
//! conflict as a replica checks it. The phone (`signed_record_open`) and
//! `rrn wallet` both open it here.
//!
//! One thing is not checked. A `cert-overspend` record does not hold the
//! certificate's cap, so an opened one does not show that the cap was passed.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::serialize::{decode_kinded, from_canonical_bytes, from_canonical_bytes_if_kind};
use rrn_protocol::outbox::OutboxEntry;

use crate::escrow::{EquivocationRecord, EQUIVOCATION_KIND};

/// Why a served equivocation record was not opened, in check order.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OpenEquivocationError {
    /// The body does not hash to the id asked for.
    #[error("the record does not hash to the expected id")]
    IdMismatch,
    /// The body is not a canonical equivocation record.
    #[error("malformed record")]
    Malformed,
    /// The signature does not verify over the body, or there is no well-formed
    /// key or signature.
    #[error("the record's signature does not verify")]
    BadSignature,
    /// Signed by a key other than the community station's.
    #[error("the record is not signed by the station")]
    SignerNotStation,
    /// The evidence does not prove the conflict the basis claims, or carries an
    /// item the accused did not validly sign.
    #[error("the record's evidence does not prove the equivocation")]
    BadEvidence,
}

/// An equivocation record that passed every check, with its evidence decoded.
#[derive(Debug, Clone)]
pub struct OpenedEquivocation {
    /// The record.
    pub record: EquivocationRecord,
    /// Its evidence, in record order, each signed by the accused.
    pub evidence: Vec<OpenedEvidence>,
}

/// One piece of an equivocation record's evidence.
#[derive(Debug, Clone)]
pub struct OpenedEvidence {
    /// The kind of the bytes the accused signed, `rrn.dtn.outbox` for an outbox
    /// entry.
    pub kind: String,
    /// The outbox entry, when the evidence is one. The signature of the record
    /// it carries is checked.
    pub entry: Option<OutboxEntry>,
    /// The record that counts: the one an entry carries, or else the evidence
    /// itself.
    pub record: Vec<u8>,
}

/// Opens the verbatim parts of a served equivocation record. `id` is the record
/// asked for and `station_key` the community station key the client pins.
pub fn open_equivocation(
    body: &[u8],
    id: &Hash,
    signer: Option<PublicKey>,
    signature: Option<Signature>,
    station_key: &[u8],
) -> Result<OpenedEquivocation, OpenEquivocationError> {
    use OpenEquivocationError::*;

    if Hash::of(body) != *id {
        return Err(IdMismatch);
    }
    let record: EquivocationRecord = match from_canonical_bytes_if_kind(body, EQUIVOCATION_KIND) {
        Ok(Some(r)) => r,
        _ => return Err(Malformed),
    };
    if record.equivocation_id.0 != *id {
        return Err(Malformed);
    }
    let (Some(signer), Some(signature)) = (signer, signature) else {
        return Err(BadSignature);
    };
    if signer.verify(body, &signature).is_err() {
        return Err(BadSignature);
    }
    if signer.to_bytes().as_slice() != station_key {
        return Err(SignerNotStation);
    }
    // The same check a replica runs before the record counts. A cert overspend's
    // cap lives in the certificate, which no client is given: a zero cap leaves
    // the sum check vacuous (every spend must be positive) and checks everything
    // else.
    if !record.verify_evidence(Some(0)) {
        return Err(BadEvidence);
    }
    let evidence = record
        .evidence
        .iter()
        .map(|item| {
            if &item.signer != record.member.public_key() || !item.signature_verifies() {
                return Err(BadEvidence);
            }
            let kind = decode_kinded(&item.bytes)
                .ok()
                .and_then(|k| k.kind)
                .ok_or(BadEvidence)?;
            let entry = from_canonical_bytes::<OutboxEntry>(&item.bytes).ok();
            if let Some(entry) = &entry {
                entry.verify_embedded().map_err(|_| BadEvidence)?;
            }
            let bytes = entry.as_ref().map_or(&item.bytes, |e| &e.record_bytes);
            Ok(OpenedEvidence {
                kind,
                record: bytes.clone(),
                entry,
            })
        })
        .collect::<Result<_, _>>()?;
    Ok(OpenedEquivocation { record, evidence })
}
