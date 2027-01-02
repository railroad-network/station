//! Opening a record the station served by content id, before signing over it.
//!
//! The phone confirms, rules on, votes on and co-signs records by their content
//! id. It must not sign over an id on the strength of a station-rendered row:
//! [`signed_record_open`] takes the verbatim parts the station's `signed_record`
//! read returns — the record `kind`, its canonical `body`, the `signer` and the
//! `signature` — and the id the phone is about to sign over, and returns the
//! record's fields only if the body hashes to that id, decodes as that kind,
//! carries a valid signature, and is signed by its own author. The UI renders
//! from the returned fields, never from the station's JSON.
//!
//! Where a crate has an opener, this uses it: a transaction proposal opens
//! through `rrn_ledger::transaction::open_signed_proposal`, the helper `rrn
//! wallet confirm` uses; an equivocation record through
//! `rrn_ledger::equivocation_proof::open_equivocation`, the one `rrn wallet
//! equivocation` uses. The governance records (a proposal, an emergency
//! declaration, an emergency ending) have none, so their checks are here, over
//! `rrn-governance`'s record types.

use std::collections::HashMap;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::serialize::{
    from_canonical_bytes, from_canonical_bytes_if_kind, to_canonical_bytes,
};
use rrn_governance::emergency::{EmergencyDeclaration, EmergencyLapse};
use rrn_governance::proposal::{Proposal, ProposalKind};
use rrn_identity::address::Address;
use rrn_ledger::dispute::{open_statement, OpenStatementError};
use rrn_ledger::equivocation_proof::{self, OpenEquivocationError, OpenedEquivocation};
use rrn_ledger::escrow::{CertificateReturn, EquivocationBasis, EQUIVOCATION_KIND};
use rrn_ledger::transaction::{
    self, OpenProposalError, TransactionId, TransactionProposal, PROPOSAL_KIND,
};

use crate::market::{self, AvailabilityRecord, CadenceRecord, PricingRecord};

/// The governance record kinds this opens, each named as its canonical body
/// names it.
pub(crate) const GOV_PROPOSAL_KIND: &str = "rrn.gov.proposal";
const DECLARATION_KIND: &str = "rrn.gov.emergency_declaration";
const LAPSE_KIND: &str = "rrn.gov.emergency_lapse";

/// Why [`signed_record_open`] refused a served record. Flat, like the other
/// FFI error enums; variants follow the order the checks run.
#[derive(Debug, thiserror::Error)]
pub enum RecordError {
    /// `kind` is not one of the kinds the station serves.
    #[error("unknown record kind")]
    UnknownKind,
    /// The body does not hash to the expected id (or the id is not 32 bytes).
    #[error("the record does not hash to the expected id")]
    IdMismatch,
    /// The body is not a canonical record of the stated kind.
    #[error("malformed record")]
    Malformed,
    /// The signature does not verify over the body (or the key or signature is
    /// not well-formed).
    #[error("the record's signature does not verify")]
    BadSignature,
    /// A transaction proposal not signed by its sender.
    #[error("the proposal is not signed by its sender")]
    SignerNotSender,
    /// A governance record not signed by its author.
    #[error("the record is not signed by its author")]
    SignerNotAuthor,
    /// An equivocation record not signed by the community station key.
    #[error("the record is not signed by the station")]
    SignerNotStation,
    /// An equivocation record whose evidence does not prove the conflict its
    /// basis claims, or carries an item not validly signed by the subject.
    #[error("the record's evidence does not prove the equivocation")]
    BadEvidence,
    /// A later record that speaks of another listing, inquiry or contract.
    #[error("the record is about another listing, inquiry or contract")]
    OtherRecord,
}

impl From<OpenProposalError> for RecordError {
    fn from(e: OpenProposalError) -> Self {
        match e {
            OpenProposalError::IdMismatch => RecordError::IdMismatch,
            OpenProposalError::Malformed => RecordError::Malformed,
            OpenProposalError::BadSignature => RecordError::BadSignature,
            OpenProposalError::SignerNotSender => RecordError::SignerNotSender,
        }
    }
}

impl From<OpenEquivocationError> for RecordError {
    fn from(e: OpenEquivocationError) -> Self {
        match e {
            OpenEquivocationError::IdMismatch => RecordError::IdMismatch,
            OpenEquivocationError::Malformed => RecordError::Malformed,
            OpenEquivocationError::BadSignature => RecordError::BadSignature,
            OpenEquivocationError::SignerNotStation => RecordError::SignerNotStation,
            OpenEquivocationError::BadEvidence => RecordError::BadEvidence,
        }
    }
}

impl From<OpenStatementError> for StatementError {
    fn from(e: OpenStatementError) -> Self {
        match e {
            OpenStatementError::Malformed => StatementError::Malformed,
            OpenStatementError::BadSignature => StatementError::BadSignature,
            OpenStatementError::OtherPayment => StatementError::OtherPayment,
            OpenStatementError::SignerNotAuthor => StatementError::SignerNotAuthor,
        }
    }
}

/// A verified record's display fields. Addresses are `rrn1…` strings, ids and
/// hashes are 64-char lowercase hex, amounts are signed centicommons.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedRecord {
    /// A transaction proposal (`rrn.tx.proposal`). A negative `amount_centi`
    /// is a payment request: confirming it debits the receiver (ADR-0018).
    TransactionProposal {
        /// The transaction id (the hash of the body).
        id: String,
        /// The proposer, who signed it.
        sender: String,
        /// The party who must confirm it.
        receiver: String,
        /// Signed centicommons; positive = sender pays receiver.
        amount_centi: i64,
        /// The sender's note, if any.
        memo: Option<String>,
        /// The marketplace listing it settles, as hex, if any.
        listing_id: Option<String>,
        /// The headroom certificate it draws against, as hex, if any.
        cert_id: Option<String>,
        /// The oracle tier that governs it (amount floor or opt-up).
        effective_tier: u8,
        /// The sender's nonce.
        nonce: u64,
        /// The sender's clock at proposal — testimony (ADR-0022).
        proposed_at: i64,
        /// When the proposal stops being confirmable.
        expires_at: i64,
    },
    /// A governance proposal (`rrn.gov.proposal`). Its voting window is not
    /// part of the signed record (it runs from the station's admission,
    /// ADR-0022) and so is not here; read it from the `governance_proposal`
    /// view.
    GovernanceProposal {
        /// The proposal id (the hash of the body).
        id: String,
        /// The member who authored and signed it.
        author: String,
        /// Its title.
        title: String,
        /// Its full text.
        body: String,
        /// `statute`, `administrative_rule`, `charter_amendment` or `emergency`.
        kind: String,
        /// The scope label of an administrative rule.
        scope: Option<String>,
        /// When an emergency measure lapses.
        emergency_expires_at: Option<i64>,
        /// The author's clock at creation — testimony (ADR-0022).
        created_at: i64,
        /// For a charter amendment, the hash of the Charter it replaces, as its
        /// author signed it.
        amends_charter_hash: Option<String>,
        /// For a charter amendment, the canonical bytes of the replacement
        /// Charter: what a later amendment of it is compared against.
        new_charter_body: Option<Vec<u8>>,
    },
    /// A member's declaration of an emergency
    /// (`rrn.gov.emergency_declaration`, ADR-0023).
    EmergencyDeclaration {
        /// The declaration's id (the hash of the body).
        id: String,
        /// The community it declares an emergency in.
        community_id: String,
        /// The member who raised and signed it.
        author: String,
        /// The crisis, in the author's words.
        reason: String,
        /// The domain it names, in the author's words.
        scope: String,
        /// The lifetime asked for; the station clamps it on activation.
        duration_secs: i64,
        /// The author's clock at creation — testimony (ADR-0022).
        created_at: i64,
    },
    /// A member's motion to end an emergency (`rrn.gov.emergency_lapse`).
    EmergencyLapse {
        /// The ending's id (the hash of the body).
        id: String,
        /// The declaration whose emergency it would end.
        declaration_id: String,
        /// The member who raised and signed it.
        author: String,
    },
    /// A listing as published (`rrn.marketplace.listing.v1`); later edits come
    /// from [`signed_followup_open`](crate::signed_followup_open).
    Listing {
        /// The listing id (the hash of the body).
        id: String,
        /// Who offers, and signed it.
        provider: String,
        /// The community it is listed in.
        community: String,
        /// `goods`, `services` or `commons`.
        surface: String,
        /// Its category.
        category: String,
        /// Its title.
        title: String,
        /// Its description.
        description: String,
        /// The price asked.
        pricing: PricingRecord,
        /// What there was to give.
        availability: AvailabilityRecord,
        /// The terms of a recurring service.
        recurring: Option<CadenceRecord>,
        /// The provider's clock — testimony (ADR-0022).
        created_at: i64,
        /// When it stops being offered.
        expires_at: Option<i64>,
    },
    /// A buyer's opening of an inquiry (`rrn.marketplace.inquiry_opened.v1`).
    Inquiry {
        /// The inquiry id (the hash of the body).
        id: String,
        /// The listing it asks about.
        listing_id: String,
        /// Who asks, and signed it.
        buyer: String,
        /// Their first message.
        message: String,
        /// The price they offered, if any, in centicommons.
        offer_centi: Option<i64>,
        /// The buyer's clock — testimony (ADR-0022).
        opened_at: i64,
    },
    /// A buyer's mandate for a recurring service
    /// (`rrn.marketplace.service_contract.v1`). The provider's consent is their
    /// agreed close of the inquiry, not this record.
    ServiceContract {
        /// The contract id (the hash of the body).
        id: String,
        /// The inquiry it came from.
        inquiry_id: String,
        /// The listing.
        listing_id: String,
        /// Who pays, and signed it.
        buyer: String,
        /// Who is paid.
        provider: String,
        /// How often, how long, and on what notice.
        cadence: CadenceRecord,
        /// Charged each period, in centicommons.
        per_period_centi: i64,
        /// Free-form terms.
        performance_metrics: HashMap<String, String>,
        /// The buyer's clock — testimony (ADR-0022).
        started_at: i64,
    },
    /// A station-signed record that `subject` equivocated
    /// (`rrn.credit.equivocation`, ADR-0021 §5): the case a juror rules on and
    /// a re-seat names (ADR-0025).
    EquivocationRecord {
        /// The record id (the hash of the body).
        id: String,
        /// The member accused of equivocating.
        subject: String,
        /// `cert_overspend` or `cert_return`.
        basis: String,
        /// The certificate concerned, as hex.
        cert_id: Option<String>,
        /// The station's admission clock when it recorded the equivocation.
        recorded_at: i64,
        /// The subject-signed records that prove it, in record order.
        evidence: Vec<EquivocationEvidence>,
    },
}

/// One subject-signed record embedded in an equivocation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EquivocationEvidence {
    /// Who signed it — always the subject, or the record is refused.
    pub signer: String,
    /// The embedded record's kind, e.g. `rrn.tx.proposal`.
    pub kind: String,
    /// A spend's amount, or the amount a certificate return declares spent.
    pub amount_centi: Option<i64>,
    /// A spend's receiver.
    pub receiver: Option<String>,
}

/// Why [`dispute_statement_open`] refused a statement, in check order.
#[derive(Debug, thiserror::Error)]
pub enum StatementError {
    /// The body is not a canonical dispute or dispute response.
    #[error("not a dispute statement")]
    Malformed,
    /// The signature does not verify over the body (or the key or signature is
    /// not well-formed).
    #[error("the statement's signature does not verify")]
    BadSignature,
    /// The statement is about another payment.
    #[error("the statement is about another payment")]
    OtherPayment,
    /// The statement is not signed by the member it names as its author.
    #[error("the statement is not signed by its author")]
    SignerNotAuthor,
}

/// One side's verified words in a dispute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisputeStatement {
    /// The member who signed it, `rrn1…`.
    pub author: String,
    /// What they wrote.
    pub text: String,
    /// The hash of their evidence, as hex, if they named any.
    pub evidence_hash: Option<String>,
    /// Their clock when they signed — testimony (ADR-0022).
    pub signed_at: i64,
}

/// Opens one of the `statements` the station's `dispute` read serves: the
/// dispute itself or a response to it. Checks, in order: `body` is a canonical
/// record of one of those kinds; `signature` verifies over it under `signer`; it
/// is about the payment `tx_id`; and `signer` is the member it names as its
/// author. Whether that author is a party to the payment is the caller's to
/// check, against the proposal it opened.
pub fn dispute_statement_open(
    body: Vec<u8>,
    signer: Vec<u8>,
    signature: Vec<u8>,
    tx_id: Vec<u8>,
) -> Result<DisputeStatement, StatementError> {
    let statement = open_statement(&body, &signer, &signature, &tx_id)?;
    Ok(DisputeStatement {
        author: statement.author.to_string(),
        text: statement.text,
        evidence_hash: statement.evidence_hash.map(|h| hex::encode(h.to_bytes())),
        signed_at: statement.signed_at,
    })
}

/// Opens a record served by the station's `signed_record` read, verifying it
/// against `expected_id` — the id the caller is about to sign over. A listing, an
/// inquiry's opening and a service contract are signed by the provider, the
/// buyer and the buyer; what came after them opens through
/// [`signed_followup_open`](crate::signed_followup_open). Checks, in
/// order: the kind is served; the body hashes to `expected_id`; the body is a
/// canonical record of that kind; the signature verifies over the body; the
/// signer is the record's sender (a transaction proposal), author (a
/// governance proposal, emergency declaration or ending), or `station_key` (an
/// equivocation record, whose evidence must then prove the conflict its basis
/// claims). A governance record's body must also encode back to the same
/// bytes. `station_key` is the community station key and is read only for an
/// equivocation record.
///
/// An opened `cert_overspend` record does not prove the certificate's cap was
/// crossed: the cap is not in the record, so only the certificate shows it.
pub fn signed_record_open(
    kind: String,
    body: Vec<u8>,
    signer: Vec<u8>,
    signature: Vec<u8>,
    expected_id: Vec<u8>,
    station_key: Vec<u8>,
) -> Result<VerifiedRecord, RecordError> {
    let served = [
        PROPOSAL_KIND,
        GOV_PROPOSAL_KIND,
        DECLARATION_KIND,
        LAPSE_KIND,
        EQUIVOCATION_KIND,
    ];
    let market = market::FIRST_KINDS.contains(&kind.as_str());
    if !market && !served.contains(&kind.as_str()) {
        return Err(RecordError::UnknownKind);
    }
    let expected: [u8; 32] = expected_id
        .as_slice()
        .try_into()
        .map_err(|_| RecordError::IdMismatch)?;
    let expected = Hash::from_bytes(expected);
    if Hash::of(&body) != expected {
        return Err(RecordError::IdMismatch);
    }
    // A key or signature of the wrong shape cannot verify anything.
    let signer = <[u8; 32]>::try_from(signer.as_slice())
        .ok()
        .and_then(|b| PublicKey::from_bytes(b).ok());
    let signature = <[u8; 64]>::try_from(signature.as_slice())
        .ok()
        .and_then(|b| Signature::from_bytes(b).ok());

    if market {
        let served = market::Served {
            body: &body,
            signer,
            signature,
        };
        return market::open_first(&kind, hex::encode(expected.to_bytes()), &served);
    }

    if kind == PROPOSAL_KIND {
        // Hash, shape, then signature: a malformed body is reported as such
        // even when the key or signature is malformed too.
        let (Some(signer), Some(signature)) = (signer, signature) else {
            return match rrn_crypto::serialize::from_canonical_bytes_if_kind::<
                rrn_ledger::transaction::TransactionProposal,
            >(&body, PROPOSAL_KIND)
            {
                Ok(Some(p)) if p.id.0 == expected => Err(RecordError::BadSignature),
                _ => Err(RecordError::Malformed),
            };
        };
        let opened = transaction::open_signed_proposal(
            &signer,
            &signature,
            &body,
            &TransactionId(expected),
        )?;
        let p = opened.payload;
        return Ok(VerifiedRecord::TransactionProposal {
            id: hex::encode(p.id.to_bytes()),
            sender: p.sender.to_string(),
            receiver: p.receiver.to_string(),
            amount_centi: p.amount_centi,
            memo: p.memo.clone(),
            listing_id: p.listing_id.map(|l| hex::encode(l.0)),
            cert_id: p.cert_id.map(|c| hex::encode(c.0.to_bytes())),
            effective_tier: p.effective_tier(),
            nonce: p.nonce,
            proposed_at: p.proposed_at,
            expires_at: p.expires_at,
        });
    }

    if kind == EQUIVOCATION_KIND {
        return open_equivocation(&body, expected, signer, signature, &station_key);
    }

    let authored = Authored {
        body: &body,
        signer,
        signature,
    };
    let id = hex::encode(expected.to_bytes());
    if kind == DECLARATION_KIND {
        let d = authored.open(DECLARATION_KIND, |d: &EmergencyDeclaration| d.author)?;
        return Ok(VerifiedRecord::EmergencyDeclaration {
            id,
            community_id: d.community_id,
            author: d.author.to_string(),
            reason: d.reason,
            scope: d.scope,
            duration_secs: d.duration_secs,
            created_at: d.created_at,
        });
    }
    if kind == LAPSE_KIND {
        let lapse = authored.open(LAPSE_KIND, |l: &EmergencyLapse| l.author)?;
        return Ok(VerifiedRecord::EmergencyLapse {
            id,
            declaration_id: hex::encode(lapse.declaration_hash.to_bytes()),
            author: lapse.author.to_string(),
        });
    }

    let proposal = authored.open(GOV_PROPOSAL_KIND, |p: &Proposal| p.author)?;
    let (amends_charter_hash, new_charter_body) = match &proposal.kind {
        ProposalKind::CharterAmendment { new_charter } => (
            new_charter.previous_hash.map(|h| hex::encode(h.to_bytes())),
            Some(to_canonical_bytes(new_charter.clone())),
        ),
        _ => (None, None),
    };
    let (kind, scope, emergency_expires_at) = match &proposal.kind {
        ProposalKind::Statute => ("statute", None, None),
        ProposalKind::AdministrativeRule { scope } => {
            ("administrative_rule", Some(scope.clone()), None)
        }
        ProposalKind::CharterAmendment { .. } => ("charter_amendment", None, None),
        ProposalKind::Emergency { expires_at } => ("emergency", None, Some(*expires_at)),
    };
    Ok(VerifiedRecord::GovernanceProposal {
        id,
        author: proposal.author.to_string(),
        title: proposal.title,
        body: proposal.body,
        kind: kind.to_string(),
        scope,
        emergency_expires_at,
        created_at: proposal.created_at,
        amends_charter_hash,
        new_charter_body,
    })
}

/// A served record whose author signs it, its id already checked.
struct Authored<'a> {
    body: &'a [u8],
    signer: Option<PublicKey>,
    signature: Option<Signature>,
}

impl Authored<'_> {
    /// Checks, in order: the body is a record of `kind` that encodes back to
    /// the same bytes, so that it holds no field this build does not know; the
    /// signature verifies; the signer is the record's author.
    fn open<T>(&self, kind: &str, author: fn(&T) -> Address) -> Result<T, RecordError>
    where
        T: Clone + Into<dcbor::CBOR> + TryFrom<dcbor::CBOR>,
        <T as TryFrom<dcbor::CBOR>>::Error: std::fmt::Display,
    {
        let record: T = decode_exact(self.body, kind).ok_or(RecordError::Malformed)?;
        let (Some(signer), Some(signature)) = (self.signer, self.signature) else {
            return Err(RecordError::BadSignature);
        };
        if signer.verify(self.body, &signature).is_err() {
            return Err(RecordError::BadSignature);
        }
        if &signer != author(&record).public_key() {
            return Err(RecordError::SignerNotAuthor);
        }
        Ok(record)
    }
}

pub(crate) fn decode_exact<T>(body: &[u8], kind: &str) -> Option<T>
where
    T: Clone + Into<dcbor::CBOR> + TryFrom<dcbor::CBOR>,
    <T as TryFrom<dcbor::CBOR>>::Error: std::fmt::Display,
{
    let record: T = from_canonical_bytes_if_kind(body, kind).ok()??;
    (to_canonical_bytes(record.clone()) == body).then_some(record)
}

fn open_equivocation(
    body: &[u8],
    expected: Hash,
    signer: Option<PublicKey>,
    signature: Option<Signature>,
    station_key: &[u8],
) -> Result<VerifiedRecord, RecordError> {
    let OpenedEquivocation { record, evidence } =
        equivocation_proof::open_equivocation(body, &expected, signer, signature, station_key)?;
    let subject = record.member.to_string();
    let evidence = evidence
        .into_iter()
        .map(|item| {
            let (amount_centi, receiver) = amount_and_receiver(&item.record);
            EquivocationEvidence {
                signer: subject.clone(),
                kind: item.kind,
                amount_centi,
                receiver,
            }
        })
        .collect();
    Ok(VerifiedRecord::EquivocationRecord {
        id: hex::encode(record.equivocation_id.0.to_bytes()),
        subject,
        basis: match record.basis {
            EquivocationBasis::CertOverspend => "cert_overspend",
            EquivocationBasis::CertReturn => "cert_return",
        }
        .to_string(),
        cert_id: record.cert_id.map(|c| hex::encode(c.0.to_bytes())),
        recorded_at: record.recorded_at,
        evidence,
    })
}

/// A spend's amount and receiver, or the amount a certificate return declares
/// spent.
fn amount_and_receiver(bytes: &[u8]) -> (Option<i64>, Option<String>) {
    if let Ok(p) = from_canonical_bytes::<TransactionProposal>(bytes) {
        return (Some(p.amount_centi), Some(p.receiver.to_string()));
    }
    from_canonical_bytes::<CertificateReturn>(bytes).map_or((None, None), |r| (r.spent_centi, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::serialize::to_canonical_bytes;
    use rrn_crypto::signed::SignedPayload;
    use rrn_identity::address::Address;
    use rrn_ledger::escrow::{CertId, EquivocationRecord, EvidenceItem};

    /// Parts as the `signed_record` read serves them: (body, signer, sig, id).
    type Served = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

    fn served<T: Clone + Into<dcbor::CBOR>>(signed: SignedPayload<T>) -> Served {
        let body = to_canonical_bytes(signed.payload);
        let id = Hash::of(&body).to_bytes().to_vec();
        (
            body,
            signed.signer.to_bytes().to_vec(),
            signed.signature.to_bytes().to_vec(),
            id,
        )
    }

    fn tx(sender: &Keypair, amount: i64) -> Served {
        let p = TransactionProposal::new(
            Address::from_public_key(sender.public_key()),
            Address::from_public_key(Keypair::generate().public_key()),
            amount,
            Some("seedlings".into()),
            7,
            1_000,
            2_000,
        );
        served(SignedPayload::sign(p, sender))
    }

    fn gov(author: &Keypair, kind: ProposalKind) -> Served {
        let p = Proposal::new(
            Address::from_public_key(author.public_key()),
            "Quiet hours".into(),
            "No generators after ten.".into(),
            kind,
            1_000,
        )
        .unwrap();
        served(SignedPayload::sign(p, author))
    }

    fn open(kind: &str, s: Served) -> Result<VerifiedRecord, RecordError> {
        signed_record_open(kind.into(), s.0, s.1, s.2, s.3, vec![])
    }

    fn spend(sender: &Keypair, receiver: &Address, amount: i64, cert: CertId) -> EvidenceItem {
        let p = TransactionProposal::new(
            Address::from_public_key(sender.public_key()),
            *receiver,
            amount,
            None,
            1,
            1_000,
            2_000,
        )
        .with_certificate(cert);
        EvidenceItem::from_signed(&SignedPayload::sign(p, sender))
    }

    fn equivocation(
        basis: EquivocationBasis,
        evidence: Vec<EvidenceItem>,
        member: &Keypair,
        cert: CertId,
        station: &Keypair,
    ) -> (Served, Vec<u8>) {
        let record = EquivocationRecord::new(
            Address::from_public_key(member.public_key()),
            basis,
            Some(cert),
            evidence,
            3_000,
        );
        (
            served(SignedPayload::sign(record, station)),
            station.public_key().to_bytes().to_vec(),
        )
    }

    fn open_equivocation_parts(
        s: Served,
        station_key: Vec<u8>,
    ) -> Result<VerifiedRecord, RecordError> {
        signed_record_open(EQUIVOCATION_KIND.into(), s.0, s.1, s.2, s.3, station_key)
    }

    #[test]
    fn an_equivocation_record_round_trips() {
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let bob = Address::from_public_key(Keypair::generate().public_key());
        let cert = CertId(Hash::of(b"certificate"));
        let evidence = vec![
            spend(&alice, &bob, 300, cert),
            spend(&alice, &bob, 201, cert),
        ];
        let (s, key) = equivocation(
            EquivocationBasis::CertOverspend,
            evidence,
            &alice,
            cert,
            &station,
        );
        let id_hex = hex::encode(&s.3);
        match open_equivocation_parts(s, key).unwrap() {
            VerifiedRecord::EquivocationRecord {
                id,
                subject,
                basis,
                cert_id,
                recorded_at,
                evidence,
            } => {
                let alice = Address::from_public_key(alice.public_key()).to_string();
                assert_eq!(id, id_hex);
                assert_eq!(subject, alice);
                assert_eq!(basis, "cert_overspend");
                assert_eq!(cert_id, Some(hex::encode(cert.0.to_bytes())));
                assert_eq!(recorded_at, 3_000);
                let amounts: Vec<_> = evidence.iter().map(|e| e.amount_centi).collect();
                assert_eq!(amounts, [Some(300), Some(201)]);
                assert!(evidence.iter().all(|e| e.signer == alice
                    && e.kind == PROPOSAL_KIND
                    && e.receiver == Some(bob.to_string())));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn a_cert_return_record_opens_with_the_return_as_evidence() {
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let bob = Address::from_public_key(Keypair::generate().public_key());
        let cert = CertId(Hash::of(b"certificate"));
        let ret = CertificateReturn {
            member: Address::from_public_key(alice.public_key()),
            cert_id: cert,
            returned_at: 1_500,
            spent_centi: Some(200),
        };
        let evidence = vec![
            spend(&alice, &bob, 200, cert),
            EvidenceItem::from_signed(&SignedPayload::sign(ret, &alice)),
            spend(&alice, &bob, 100, cert),
        ];
        let (s, key) = equivocation(
            EquivocationBasis::CertReturn,
            evidence,
            &alice,
            cert,
            &station,
        );
        match open_equivocation_parts(s, key).unwrap() {
            VerifiedRecord::EquivocationRecord {
                basis, evidence, ..
            } => {
                assert_eq!(basis, "cert_return");
                let returned = &evidence[1];
                assert_eq!(returned.kind, "rrn.credit.cert_return");
                assert_eq!(
                    (returned.amount_centi, &returned.receiver),
                    (Some(200), &None)
                );
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn an_equivocation_record_not_signed_by_the_station_is_refused() {
        let alice = Keypair::generate();
        let bob = Address::from_public_key(Keypair::generate().public_key());
        let cert = CertId(Hash::of(b"certificate"));
        let evidence = vec![
            spend(&alice, &bob, 300, cert),
            spend(&alice, &bob, 201, cert),
        ];
        let (s, _) = equivocation(
            EquivocationBasis::CertOverspend,
            evidence,
            &alice,
            cert,
            &Keypair::generate(),
        );
        let community_station = Keypair::generate().public_key().to_bytes().to_vec();
        assert!(matches!(
            open_equivocation_parts(s, community_station),
            Err(RecordError::SignerNotStation)
        ));
    }

    #[test]
    fn an_equivocation_record_with_tampered_evidence_is_refused() {
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let bob = Address::from_public_key(Keypair::generate().public_key());
        let cert = CertId(Hash::of(b"certificate"));
        let mut tampered = spend(&alice, &bob, 201, cert);
        tampered.bytes = to_canonical_bytes(
            TransactionProposal::new(
                Address::from_public_key(alice.public_key()),
                bob,
                9_999,
                None,
                1,
                1_000,
                2_000,
            )
            .with_certificate(cert),
        );
        let evidence = vec![spend(&alice, &bob, 300, cert), tampered];
        let (s, key) = equivocation(
            EquivocationBasis::CertOverspend,
            evidence,
            &alice,
            cert,
            &station,
        );
        assert!(matches!(
            open_equivocation_parts(s, key),
            Err(RecordError::BadEvidence)
        ));

        let impostor = spend(&Keypair::generate(), &bob, 201, cert);
        let evidence = vec![spend(&alice, &bob, 300, cert), impostor];
        let (s, key) = equivocation(
            EquivocationBasis::CertOverspend,
            evidence,
            &alice,
            cert,
            &station,
        );
        assert!(matches!(
            open_equivocation_parts(s, key),
            Err(RecordError::BadEvidence)
        ));
    }

    #[test]
    fn a_transaction_proposal_round_trips() {
        let sender = Keypair::generate();
        let s = tx(&sender, -500);
        let id_hex = hex::encode(&s.3);
        match open("rrn.tx.proposal", s).unwrap() {
            VerifiedRecord::TransactionProposal {
                id,
                sender: from,
                amount_centi,
                memo,
                listing_id,
                cert_id,
                effective_tier,
                nonce,
                expires_at,
                ..
            } => {
                assert_eq!(id, id_hex);
                assert_eq!(
                    from,
                    Address::from_public_key(sender.public_key()).to_string()
                );
                assert_eq!(amount_centi, -500);
                assert_eq!(memo.as_deref(), Some("seedlings"));
                assert_eq!((listing_id, cert_id), (None, None));
                assert_eq!(effective_tier, 2, "5.00 is a Tier-2 amount");
                assert_eq!((nonce, expires_at), (7, 2_000));
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn a_governance_proposal_round_trips() {
        let author = Keypair::generate();
        let s = gov(
            &author,
            ProposalKind::AdministrativeRule {
                scope: "tool library".into(),
            },
        );
        let id_hex = hex::encode(&s.3);
        match open("rrn.gov.proposal", s).unwrap() {
            VerifiedRecord::GovernanceProposal {
                id,
                author: by,
                title,
                kind,
                scope,
                emergency_expires_at,
                created_at,
                ..
            } => {
                assert_eq!(id, id_hex);
                assert_eq!(
                    by,
                    Address::from_public_key(author.public_key()).to_string()
                );
                assert_eq!(title, "Quiet hours");
                assert_eq!(kind, "administrative_rule");
                assert_eq!(scope.as_deref(), Some("tool library"));
                assert_eq!(emergency_expires_at, None);
                assert_eq!(created_at, 1_000);
            }
            other => panic!("wrong variant: {other:?}"),
        }
    }

    #[test]
    fn an_unknown_kind_is_refused() {
        let s = tx(&Keypair::generate(), 100);
        assert!(matches!(
            open("rrn.tx.confirmation", s),
            Err(RecordError::UnknownKind)
        ));
    }

    #[test]
    fn a_body_that_does_not_hash_to_the_id_is_refused() {
        let mut s = tx(&Keypair::generate(), 100);
        s.3 = vec![0x11; 32];
        assert!(matches!(
            open("rrn.tx.proposal", s),
            Err(RecordError::IdMismatch)
        ));
    }

    #[test]
    fn a_record_of_the_other_kind_is_malformed() {
        // A governance proposal's bytes, presented as a transaction proposal.
        let s = gov(&Keypair::generate(), ProposalKind::Statute);
        assert!(matches!(
            open("rrn.tx.proposal", s),
            Err(RecordError::Malformed)
        ));
    }

    #[test]
    fn a_bad_signature_is_refused() {
        let mut s = gov(&Keypair::generate(), ProposalKind::Statute);
        s.2[0] ^= 0x01;
        assert!(matches!(
            open("rrn.gov.proposal", s),
            Err(RecordError::BadSignature)
        ));
    }

    #[test]
    fn a_proposal_signed_by_another_key_is_refused() {
        // Valid signatures over the right bytes, by someone other than the
        // sender / author.
        let impostor = Keypair::generate();
        let mut s = tx(&Keypair::generate(), 100);
        s.1 = impostor.public_key().to_bytes().to_vec();
        s.2 = impostor.sign(&s.0).to_bytes().to_vec();
        assert!(matches!(
            open("rrn.tx.proposal", s),
            Err(RecordError::SignerNotSender)
        ));

        let mut s = gov(&Keypair::generate(), ProposalKind::Statute);
        s.1 = impostor.public_key().to_bytes().to_vec();
        s.2 = impostor.sign(&s.0).to_bytes().to_vec();
        assert!(matches!(
            open("rrn.gov.proposal", s),
            Err(RecordError::SignerNotAuthor)
        ));
    }

    /// Signs a record over `evidence` with a fresh station key and opens it
    /// pinned to that key.
    fn open_record(
        member: &Keypair,
        basis: EquivocationBasis,
        cert: Option<CertId>,
        evidence: Vec<EvidenceItem>,
    ) -> Result<VerifiedRecord, RecordError> {
        let station = Keypair::generate();
        let record = EquivocationRecord::new(
            Address::from_public_key(member.public_key()),
            basis,
            cert,
            evidence,
            3_000,
        );
        open_equivocation_parts(
            served(SignedPayload::sign(record, &station)),
            station.public_key().to_bytes().to_vec(),
        )
    }

    fn cert_return(member: &Keypair, cert: CertId, spent_centi: i64) -> EvidenceItem {
        let r = CertificateReturn {
            member: Address::from_public_key(member.public_key()),
            cert_id: cert,
            returned_at: 1_500,
            spent_centi: Some(spent_centi),
        };
        EvidenceItem::from_signed(&SignedPayload::sign(r, member))
    }

    #[test]
    fn an_equivocation_record_whose_evidence_proves_no_conflict_is_refused() {
        let alice = Keypair::generate();
        let bob = Address::from_public_key(Keypair::generate().public_key());
        let (x, y) = (CertId(Hash::of(b"cert-x")), CertId(Hash::of(b"cert-y")));
        let once = spend(&alice, &bob, 300, x);
        use EquivocationBasis::{CertOverspend, CertReturn};
        let cases: Vec<(&str, EquivocationBasis, Option<CertId>, Vec<EvidenceItem>)> = vec![
            (
                "overspend whose spends draw on another certificate",
                CertOverspend,
                Some(x),
                vec![spend(&alice, &bob, 300, y), spend(&alice, &bob, 201, y)],
            ),
            (
                "overspend listing one spend twice",
                CertOverspend,
                Some(x),
                vec![once.clone(), once],
            ),
            ("overspend with no evidence", CertOverspend, Some(x), vec![]),
            ("return with no evidence", CertReturn, Some(x), vec![]),
            (
                "return with no return",
                CertReturn,
                Some(x),
                vec![spend(&alice, &bob, 200, x), spend(&alice, &bob, 100, x)],
            ),
            (
                "return for another certificate",
                CertReturn,
                Some(x),
                vec![spend(&alice, &bob, 200, x), cert_return(&alice, y, 0)],
            ),
            (
                "honest return: spends within the declaration",
                CertReturn,
                Some(x),
                vec![spend(&alice, &bob, 200, x), cert_return(&alice, x, 200)],
            ),
        ];
        let opened: Vec<_> = cases
            .into_iter()
            .filter(|(_, basis, cert, evidence)| {
                !matches!(
                    open_record(&alice, *basis, *cert, evidence.clone()),
                    Err(RecordError::BadEvidence)
                )
            })
            .map(|(label, ..)| label)
            .collect();
        assert!(opened.is_empty(), "opened: {opened:?}");
    }

    /// The residual the threat model records: the cap a cert overspend
    /// crossed is in the certificate, not the record, so two spends within it
    /// open. Only the certificate shows whether the cap was crossed.
    #[test]
    fn an_overspend_record_within_the_cap_opens_because_the_cap_is_not_in_it() {
        let alice = Keypair::generate();
        let bob = Address::from_public_key(Keypair::generate().public_key());
        let x = CertId(Hash::of(b"cert-x"));
        let evidence = vec![spend(&alice, &bob, 100, x), spend(&alice, &bob, 150, x)];
        assert!(open_record(&alice, EquivocationBasis::CertOverspend, Some(x), evidence).is_ok());
    }
}
