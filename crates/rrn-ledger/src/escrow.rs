//! Escrowed offline spending certificates: the on-log records and the reserved
//! headroom they represent (ADR-0021).
//!
//! Under a partition, ADR-0020 keeps a single delay-tolerant front door, which
//! opens a gap on the receiver's side: a receiver who accepts a signed proposal
//! (and hands over goods) trusts that the sender's debit will still clear the
//! debt floor when it finally reaches the station — but the sender may have spent
//! the same headroom several times over during the same outage, and whichever
//! records arrive last are refused, stranding an honest receiver.
//!
//! A **headroom certificate** closes that gap by reserving the capacity to commit
//! *ahead of time*, while connected. A member requests a station-signed,
//! expiring, amount-capped certificate; issuing it reserves the full cap against
//! the member's debt-floor headroom, exactly as a pending signed debit does
//! ([`crate::credit::committed_debits_centi`]). A spend that references the
//! certificate, within its cap and validity, is later admitted without a fresh
//! floor check — the headroom was already paid for. (Spending against a
//! certificate is handled elsewhere; this module delivers issuance, return, and
//! the reservation arithmetic.)
//!
//! Three signed record kinds carry the instrument, each following the
//! content-addressed, omit-when-`None` discipline of
//! [`crate::transaction`] (ADR-0002/ADR-0010):
//!
//! - [`CertificateRequest`] — member-signed, "I want a cap-`cap_centi`
//!   certificate". Content-addressed by [`RequestId`].
//! - [`HeadroomCertificate`] — station-signed grant, naming the request it
//!   honors. Content-addressed by [`CertId`].
//! - [`CertificateReturn`] — member-signed early return, declaring what was
//!   spent and releasing the rest of the cap before expiry (ADR-0040).
//!
//! The request and the certificate are **both** appended to the log, request
//! first, so replay can prove member consent and the station's grant
//! independently.

use dcbor::prelude::*;
use rrn_crypto::hash::{Hash, Hasher};
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_protocol::outbox::{self, OutboxEntry, SignedOutboxEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, MutexGuard, PoisonError};

use crate::credit::CreditConfig;

/// Discriminant strings carried in the `kind` field of each record's canonical
/// CBOR, so log replay can tell the record types apart unambiguously.
pub(crate) const CERT_REQUEST_KIND: &str = "rrn.credit.cert_request";
pub(crate) const CERTIFICATE_KIND: &str = "rrn.credit.certificate";
pub(crate) const CERT_RETURN_KIND: &str = "rrn.credit.cert_return";

/// The content address of a [`CertificateRequest`]: the Blake3 hash of its
/// canonical bytes. Like [`crate::transaction::TransactionId`] the id is derived,
/// not independent — it *is* the hash of everything else.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct RequestId(pub Hash);

/// The content address of a [`HeadroomCertificate`]: the Blake3 hash of its
/// canonical bytes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct CertId(pub Hash);

macro_rules! hash_newtype_cbor {
    ($ty:ident) => {
        impl $ty {
            /// The 32 raw hash bytes.
            pub fn to_bytes(&self) -> [u8; 32] {
                self.0.to_bytes()
            }
        }

        // A total order over the hash bytes, so the id can key a `BTreeMap`
        // during log replay — content order, arbitrary but stable and identical
        // on every replica (mirrors `TransactionId`).
        impl Ord for $ty {
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                self.0.to_bytes().cmp(&other.0.to_bytes())
            }
        }
        impl PartialOrd for $ty {
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }
        impl From<$ty> for CBOR {
            fn from(id: $ty) -> Self {
                CBOR::to_byte_string(id.0.to_bytes())
            }
        }
        impl TryFrom<CBOR> for $ty {
            type Error = dcbor::Error;
            fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
                let bytes: [u8; 32] = cbor
                    .try_into_byte_string()?
                    .as_slice()
                    .try_into()
                    .map_err(|_| dcbor::Error::WrongType)?;
                Ok($ty(Hash::from_bytes(bytes)))
            }
        }
    };
}

hash_newtype_cbor!(RequestId);
hash_newtype_cbor!(CertId);

/// A member's signed request for a headroom certificate (ADR-0021 §1).
///
/// Content-addressed by [`request_id`](Self::request_id): the id is the Blake3
/// hash of every other field, omitted from the CBOR and recomputed on decode, so
/// a request names itself and cannot carry an id that disagrees with its
/// contents.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CertificateRequest {
    /// Content address: Blake3 of this request's canonical bytes. Derived — see
    /// the type docs.
    pub request_id: RequestId,
    /// The member requesting (and signing) the certificate; must equal the
    /// signer.
    pub member: Address,
    /// The cap requested, in centicommons. Must be `> 0` and `<=` the engine's
    /// `cert_max_cap_centi`.
    pub cap_centi: i64,
    /// A per-member monotonic nonce that **shares the member's ordinary-proposal
    /// nonce sequence** ([`LedgerSnapshot::next_nonce`](crate::state::LedgerSnapshot::next_nonce)):
    /// one sequence per key keeps replay protection single-tracked and gives a
    /// request replay protection for free.
    pub nonce: u64,
    /// Unix seconds the request was made — plausibility-bounded testimony
    /// (ADR-0022 §3), never a window anchor.
    pub requested_at: i64,
}

impl CertificateRequest {
    /// Builds a request and computes its content-addressed
    /// [`request_id`](Self::request_id).
    pub fn new(member: Address, cap_centi: i64, nonce: u64, requested_at: i64) -> Self {
        let mut req = Self {
            // Placeholder; overwritten immediately by `compute_id`, which hashes
            // every field *except* `request_id`.
            request_id: RequestId(Hash::from_bytes([0u8; 32])),
            member,
            cap_centi,
            nonce,
            requested_at,
        };
        req.request_id = req.compute_id();
        req
    }

    fn compute_id(&self) -> RequestId {
        use rrn_crypto::serialize::to_canonical_bytes;
        // `Into<CBOR>` (below) omits `request_id`, so this hashes only content.
        RequestId(Hash::of(&to_canonical_bytes(self.clone())))
    }
}

impl From<CertificateRequest> for CBOR {
    fn from(r: CertificateRequest) -> Self {
        let mut m = Map::new();
        // `request_id` is deliberately omitted — it is the hash of these bytes.
        m.insert("kind", CERT_REQUEST_KIND);
        m.insert("member", r.member);
        m.insert("cap_centi", r.cap_centi);
        m.insert("nonce", r.nonce);
        m.insert("requested_at", r.requested_at);
        m.into()
    }
}

impl TryFrom<CBOR> for CertificateRequest {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CERT_REQUEST_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(CertificateRequest::new(
            map.extract::<&str, Address>("member")?,
            map.extract::<&str, i64>("cap_centi")?,
            map.extract::<&str, u64>("nonce")?,
            map.extract::<&str, i64>("requested_at")?,
        ))
    }
}

/// A [`CertificateRequest`] signed by its member.
pub type SignedCertificateRequest = SignedPayload<CertificateRequest>;

/// A station-signed headroom certificate (ADR-0021 §1).
///
/// Content-addressed by [`cert_id`](Self::cert_id). Its remaining cap counts
/// against the member's committed position for as long as the certificate is
/// outstanding and a spend against it could still be admitted (see
/// [`spend_admissible_until`]).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct HeadroomCertificate {
    /// Content address: Blake3 of this certificate's canonical bytes. Derived.
    pub cert_id: CertId,
    /// The member the certificate is for — copied from the honored request.
    pub member: Address,
    /// The reserved cap, in centicommons — copied from the request.
    pub cap_centi: i64,
    /// The request this certificate honors, proving member consent to the
    /// reservation.
    pub request_id: RequestId,
    /// The admission-clock reading at issuance (ADR-0022).
    pub issued_at: i64,
    /// `issued_at + cert_validity_seconds`: after this (plus the DTN grace and
    /// skew — [`spend_admissible_until`]) no spend can be admitted, so the
    /// reservation releases.
    pub expires_at: i64,
}

impl HeadroomCertificate {
    /// Builds a certificate and computes its content-addressed
    /// [`cert_id`](Self::cert_id).
    pub fn new(
        member: Address,
        cap_centi: i64,
        request_id: RequestId,
        issued_at: i64,
        expires_at: i64,
    ) -> Self {
        let mut cert = Self {
            cert_id: CertId(Hash::from_bytes([0u8; 32])),
            member,
            cap_centi,
            request_id,
            issued_at,
            expires_at,
        };
        cert.cert_id = cert.compute_id();
        cert
    }

    fn compute_id(&self) -> CertId {
        use rrn_crypto::serialize::to_canonical_bytes;
        CertId(Hash::of(&to_canonical_bytes(self.clone())))
    }
}

impl From<HeadroomCertificate> for CBOR {
    fn from(c: HeadroomCertificate) -> Self {
        let mut m = Map::new();
        // `cert_id` is deliberately omitted — it is the hash of these bytes.
        m.insert("kind", CERTIFICATE_KIND);
        m.insert("member", c.member);
        m.insert("cap_centi", c.cap_centi);
        m.insert("request_id", c.request_id);
        m.insert("issued_at", c.issued_at);
        m.insert("expires_at", c.expires_at);
        m.into()
    }
}

impl TryFrom<CBOR> for HeadroomCertificate {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CERTIFICATE_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(HeadroomCertificate::new(
            map.extract::<&str, Address>("member")?,
            map.extract::<&str, i64>("cap_centi")?,
            map.extract::<&str, RequestId>("request_id")?,
            map.extract::<&str, i64>("issued_at")?,
            map.extract::<&str, i64>("expires_at")?,
        ))
    }
}

/// A [`HeadroomCertificate`] signed by the station.
pub type SignedHeadroomCertificate = SignedPayload<HeadroomCertificate>;

/// Encodes a signed headroom certificate as portable `{signer, sig, body}`
/// envelope bytes: the same canonical-dCBOR triple
/// [`rrn_protocol::receipt::encode_signed`] and the DTN entry envelope use,
/// where `body` is the canonical bytes of the [`HeadroomCertificate`] the
/// station signed. This is the exact byte form a `rrncert:` QR carries and the
/// mobile FFI's `certificate_parse` decodes.
///
/// A [`SignedPayload`] is a serde envelope, not a dCBOR value, so it needs an
/// explicit framing to travel as bytes over a carrier (or hex over RPC). Because
/// the signature covers only the payload's canonical bytes (ADR-0002), the
/// envelope may be re-framed freely without invalidating it.
pub fn encode_certificate_envelope(signed: &SignedHeadroomCertificate) -> Vec<u8> {
    use rrn_crypto::serialize::to_canonical_bytes;
    let mut m = Map::new();
    m.insert("signer", CBOR::to_byte_string(signed.signer.to_bytes()));
    m.insert("sig", CBOR::to_byte_string(signed.signature.to_bytes()));
    m.insert(
        "body",
        CBOR::to_byte_string(to_canonical_bytes(signed.payload.clone())),
    );
    CBOR::from(m).to_cbor_data()
}

/// Decodes portable certificate-envelope bytes (see
/// [`encode_certificate_envelope`]) back into a [`SignedHeadroomCertificate`].
///
/// Does **not** verify the station signature — call
/// [`SignedPayload::verify`](rrn_crypto::signed::SignedPayload::verify) on the
/// result. Returns `None` for any input that is not a canonical
/// `{signer, sig, body}` map whose `body` is a canonical [`HeadroomCertificate`].
pub fn decode_certificate_envelope(bytes: &[u8]) -> Option<SignedHeadroomCertificate> {
    use rrn_crypto::serialize::checked_from_data;
    let cbor = checked_from_data(bytes).ok()?;
    let map = match cbor.into_case() {
        CBORCase::Map(map) => map,
        _ => return None,
    };
    let signer_bytes: [u8; 32] = map
        .extract::<&str, CBOR>("signer")
        .ok()?
        .try_into_byte_string()
        .ok()?
        .as_slice()
        .try_into()
        .ok()?;
    let sig_bytes: [u8; 64] = map
        .extract::<&str, CBOR>("sig")
        .ok()?
        .try_into_byte_string()
        .ok()?
        .as_slice()
        .try_into()
        .ok()?;
    let body = map
        .extract::<&str, CBOR>("body")
        .ok()?
        .try_into_byte_string()
        .ok()?
        .as_slice()
        .to_vec();
    let payload: HeadroomCertificate = from_canonical_bytes(&body).ok()?;
    Some(SignedPayload {
        payload,
        signer: PublicKey::from_bytes(signer_bytes).ok()?,
        signature: Signature::from_bytes(sig_bytes).ok()?,
    })
}

/// A member's signed early return of an outstanding certificate (ADR-0021 §2,
/// ADR-0040 §1), declaring how much was spent against it.
///
/// Admitting it releases `cap − declared` at once and keeps `declared −
/// consumed` reserved until [`spend_admissible_until`]; later spends admit up to
/// the declaration (see [`CertificateState::spend_limit_centi`]).
///
/// Unlike [`CertificateRequest`] this is **not** nonce-tracked: returning is
/// idempotent (a second return of the same certificate is refused at the engine
/// as already-returned, and tolerated at derive by keeping the first), so it
/// needs no per-member ordering to be replay-safe — there is nothing to reorder.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CertificateReturn {
    /// The member returning the certificate; must equal the signer and the
    /// certificate's member.
    pub member: Address,
    /// The certificate being returned.
    pub cert_id: CertId,
    /// Unix seconds the return was made — testimony, used in no arithmetic.
    pub returned_at: i64,
    /// What the member declares they spent against the certificate. `None`
    /// declares the whole cap (ADR-0040 §2). Omitted from the CBOR when `None`,
    /// so a return without it keeps its bytes (ADR-0010).
    pub spent_centi: Option<i64>,
}

impl From<CertificateReturn> for CBOR {
    fn from(r: CertificateReturn) -> Self {
        let mut m = Map::new();
        m.insert("kind", CERT_RETURN_KIND);
        m.insert("member", r.member);
        m.insert("cert_id", r.cert_id);
        m.insert("returned_at", r.returned_at);
        if let Some(spent) = r.spent_centi {
            m.insert("spent_centi", spent);
        }
        m.into()
    }
}

impl TryFrom<CBOR> for CertificateReturn {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CERT_RETURN_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(CertificateReturn {
            member: map.extract::<&str, Address>("member")?,
            cert_id: map.extract::<&str, CertId>("cert_id")?,
            returned_at: map.extract::<&str, i64>("returned_at")?,
            spent_centi: map
                .get::<&str, CBOR>("spent_centi")
                .map(i64::try_from)
                .transpose()?,
        })
    }
}

/// A [`CertificateReturn`] signed by its member.
pub type SignedCertificateReturn = SignedPayload<CertificateReturn>;

/// Whether an outstanding certificate is live or has been returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CertificateStatus {
    /// Live: unexpired-or-within-grace, unreturned, not fully spent. Its
    /// remaining cap is reserved against the member's headroom.
    Outstanding,
    /// Returned by its member at log seq `at_seq`. The admitted return is kept
    /// whole: its declaration bounds later spends (ADR-0040 §1), and it is the
    /// member-signed half of a cert-return equivocation proof (§3).
    Returned {
        /// The log sequence of the admitting return entry.
        at_seq: u64,
        /// The admitted, member-signed return.
        record: SignedCertificateReturn,
    },
}

/// The derived state of one certificate in a [`LedgerSnapshot`](crate::state::LedgerSnapshot).
#[derive(Clone, Debug, PartialEq)]
pub struct CertificateState {
    /// The station-signed certificate itself.
    pub certificate: SignedHeadroomCertificate,
    /// Whether it is still outstanding or has been returned.
    pub status: CertificateStatus,
    /// Cumulative admitted cert-backed spend against it, in centicommons.
    /// Populated by replay from admitted cert-backed proposals and **monotone**:
    /// a cancelled spend stays consumed (ADR-0021 §5), so the remaining allowance
    /// an offline receiver is shown is a true floor. The reservation arithmetic in
    /// [`crate::credit`] subtracts it from the reserved cap.
    pub consumed_centi: i64,
}

/// The bound a cert-backed spend would cross (ADR-0040 §3). The cap is judged
/// first, so a [`Declaration`](Self::Declaration) breach stays within the cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertBreach {
    /// Cumulative spend would pass the certificate's cap.
    Cap,
    /// Cumulative spend would pass the amount a return declared, within the cap.
    Declaration,
}

/// Why the engine refuses a further cert-backed spend. A breach outranks the
/// spend-count limit: the refused spend is half of its own equivocation proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertSpendRefusal {
    /// The spend would cross a bound ([`CertificateState::breach_by`]).
    Breach(CertBreach),
    /// The spend is within every bound, but the certificate already has
    /// [`MAX_CERT_BACKED_SPENDS`] admitted spends.
    SpendLimit,
}

impl CertificateState {
    /// The most cumulative spend the certificate admits: its cap while
    /// outstanding, the declared amount once returned.
    pub fn spend_limit_centi(&self) -> i64 {
        match &self.status {
            CertificateStatus::Outstanding => self.certificate.payload.cap_centi,
            CertificateStatus::Returned { record, .. } => {
                self.declared_by(record.payload.spent_centi)
            }
        }
    }

    /// The headroom the certificate still reserves against its member at `now`:
    /// what is left of its spend limit while a spend could still be admitted,
    /// nothing after (ADR-0021 §2, ADR-0040 §1). A return lowers the limit from
    /// the cap to the declaration, so `cap − declared` releases at once and the
    /// rest releases at [`spend_admissible_until`].
    pub fn reserved_centi(&self, now: i64, config: &CreditConfig) -> i64 {
        if now > spend_admissible_until(&self.certificate.payload, config) {
            return 0;
        }
        self.spend_limit_centi()
            .saturating_sub(self.consumed_centi)
            .max(0)
    }

    /// What a return carrying `spent_centi` declares: the declaration, or the
    /// whole cap when it carries none (ADR-0040 §2).
    pub fn declared_by(&self, spent_centi: Option<i64>) -> i64 {
        spent_centi.unwrap_or(self.certificate.payload.cap_centi)
    }

    /// Whether a return may declare `declared_centi`: no less than what was
    /// already consumed and no more than the cap (ADR-0040 §1).
    pub fn admits_declaration(&self, declared_centi: i64) -> bool {
        (self.consumed_centi..=self.certificate.payload.cap_centi).contains(&declared_centi)
    }

    /// Which bound a further spend of `attempted_centi` would cross, if any.
    pub fn breach_by(&self, attempted_centi: i64) -> Option<CertBreach> {
        let total = self.consumed_centi.saturating_add(attempted_centi);
        if total > self.certificate.payload.cap_centi {
            Some(CertBreach::Cap)
        } else if total > self.spend_limit_centi() {
            Some(CertBreach::Declaration)
        } else {
            None
        }
    }

    /// Why a further spend of `attempted_centi` is refused, given the
    /// `admitted_spends` already against the certificate, if it is.
    pub fn spend_refusal(
        &self,
        attempted_centi: i64,
        admitted_spends: usize,
    ) -> Option<CertSpendRefusal> {
        self.breach_by(attempted_centi)
            .map(CertSpendRefusal::Breach)
            .or_else(|| {
                (admitted_spends >= MAX_CERT_BACKED_SPENDS).then_some(CertSpendRefusal::SpendLimit)
            })
    }
}

/// The admission-clock instant past which no spend against `cert` can ever be
/// admitted, so its reserved headroom releases (ADR-0021 §2, ADR-0018 point 2).
///
/// This is the **single shared definition** of the escrow boundary: the
/// reservation-release condition in [`crate::credit::committed_debits_centi`] and
/// the cert-backed-spend admission bound are the same instant, derived here,
/// so over- and under-reservation cannot diverge. A spend is admissible while
/// `now <= spend_admissible_until(cert, config)` — the certificate's `expires_at`
/// extended by the DTN delivery grace and the engine's clock-skew tolerance.
pub fn spend_admissible_until(cert: &HeadroomCertificate, config: &CreditConfig) -> i64 {
    cert.expires_at
        .saturating_add(config.cert_delivery_grace_seconds)
        .saturating_add(crate::engine::CLOCK_SKEW_TOLERANCE_SECS)
}

// ===========================================================================
// Provable equivocation (ADR-0021 §5)
// ===========================================================================
//
// Offline spending cannot be *prevented* under a partition — no connectivity,
// no coordination — but a member who overspends a certificate, or forks their
// own outbox chain, has signed conflicting commitments, and the conjunction of
// those member-signed artifacts is a self-contained *proof* of it. When the
// station refuses the excess spend (or the forked entry) it appends a
// station-signed [`EquivocationRecord`] bundling that proof. The record is
// on-log community-public state: a dispute case opens on it (the jury path is a
// follow-up ticket) and it is a negative reputation input (ADR-0009), gated by
// [`EquivocationRecord::verify_evidence`] so a bogus record convicts no one.
//
// Evidence is embedded **in full** (signer/sig/bytes envelope triples, the shape
// [`rrn_protocol::outbox::OutboxEntry`] carries a wrapped record as) rather than
// by content hash, because the refused spend that completes an overspend proof
// never entered the log — this record is the only place it is preserved.

/// Discriminant string carried in an [`EquivocationRecord`]'s canonical CBOR.
pub const EQUIVOCATION_KIND: &str = "rrn.credit.equivocation";
/// Discriminant string carried in an [`EquivocationVerdictRecord`]'s canonical
/// CBOR.
pub const EQUIVOCATION_VERDICT_KIND: &str = "rrn.credit.equivocation_verdict";

/// Maximum evidence items in one record — a front-door DoS bound (ADR-0021 §5).
/// Room for every admitted spend a certificate allows, the refused spend, and a
/// return (ADR-0040 §4).
pub const MAX_EVIDENCE_ITEMS: usize = 17;
/// Maximum admitted cert-backed spends per certificate, so a cert-return proof
/// (the return, these spends and the refused one) always fits in
/// [`MAX_EVIDENCE_ITEMS`] (ADR-0025 Mechanics 6, ADR-0040 §4).
pub const MAX_CERT_BACKED_SPENDS: usize = MAX_EVIDENCE_ITEMS - 2;
/// Maximum embedded bytes in one evidence item — a front-door DoS bound.
pub const MAX_EVIDENCE_ITEM_BYTES: usize = 64 * 1024;

/// How many [`EquivocationRecord::verify_evidence`] verdicts the process
/// remembers at once.
const EVIDENCE_MEMO_CAPACITY: usize = 1 << 12;

/// An evidence digest and the cap it was verified against.
type EvidenceKey = (Hash, Option<i64>);

/// Remembered verdicts, never more than [`EVIDENCE_MEMO_CAPACITY`]. Once full, a
/// new verdict takes the slot its digest picks, so a working set past the
/// capacity keeps a share of its hits instead of losing them all at once.
#[derive(Default)]
struct EvidenceMemo {
    verdicts: HashMap<EvidenceKey, bool>,
    slots: Vec<EvidenceKey>,
}

impl EvidenceMemo {
    fn get(&self, key: &EvidenceKey) -> Option<bool> {
        self.verdicts.get(key).copied()
    }

    fn insert(&mut self, key: EvidenceKey, verified: bool) {
        if self.verdicts.contains_key(&key) {
            return;
        }
        if self.slots.len() < EVIDENCE_MEMO_CAPACITY {
            self.slots.push(key);
        } else {
            let [a, b, c, d, e, f, g, h, ..] = key.0.to_bytes();
            let digest_low = u64::from_le_bytes([a, b, c, d, e, f, g, h]);
            let slot = (digest_low % EVIDENCE_MEMO_CAPACITY as u64) as usize;
            let evicted = std::mem::replace(&mut self.slots[slot], key);
            self.verdicts.remove(&evicted);
        }
        self.verdicts.insert(key, verified);
    }
}

static EVIDENCE_MEMO: LazyLock<Mutex<EvidenceMemo>> = LazyLock::new(Mutex::default);

fn evidence_memo() -> MutexGuard<'static, EvidenceMemo> {
    EVIDENCE_MEMO.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The content address of an [`EquivocationRecord`]: the Blake3 hash of its
/// canonical bytes. Derived, like the other ids in this module.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct EquivocationId(pub Hash);

hash_newtype_cbor!(EquivocationId);

/// What proved a member's equivocation (ADR-0021 §5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum EquivocationBasis {
    /// Cert-referenced spends whose admitted+refused amounts jointly exceed the
    /// certificate's cap. `cert_id` names the certificate.
    CertOverspend,
    /// The member's return of a certificate declared `spent_centi`, and their
    /// cert-referenced spends sum past it (ADR-0040 §3). `cert_id` names the
    /// certificate.
    CertReturn,
    /// Two independently-valid outbox entries by the member at one chain
    /// position (ADR-0020 §2). Carries no `cert_id`.
    OutboxFork,
}

impl EquivocationBasis {
    /// The wire slug carried in the record's `basis` field.
    pub fn as_str(&self) -> &'static str {
        match self {
            EquivocationBasis::CertOverspend => "cert-overspend",
            EquivocationBasis::CertReturn => "cert-return",
            EquivocationBasis::OutboxFork => "outbox-fork",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "cert-overspend" => Some(EquivocationBasis::CertOverspend),
            "cert-return" => Some(EquivocationBasis::CertReturn),
            "outbox-fork" => Some(EquivocationBasis::OutboxFork),
            _ => None,
        }
    }
}

/// One member-signed artifact embedded verbatim as equivocation evidence: the
/// signer, the signature, and the canonical signed bytes — the same
/// signer/sig/body envelope triple [`rrn_protocol::receipt::encode_signed`] and
/// [`rrn_protocol::outbox::OutboxEntry`]'s `record_*` fields use. Embedded in
/// full (not by hash) so the proof is self-contained even for the refused spend
/// that never reached the log.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EvidenceItem {
    /// Ed25519 public key that produced [`signature`](Self::signature).
    pub signer: PublicKey,
    /// Signature by [`signer`](Self::signer) over [`bytes`](Self::bytes).
    pub signature: Signature,
    /// The signed artifact's canonical dCBOR — the exact bytes its author
    /// signed.
    pub bytes: Vec<u8>,
}

impl EvidenceItem {
    /// Decomposes a signed envelope into its evidence triple, copying the
    /// signer and signature verbatim (never regenerated).
    pub fn from_signed<T: Clone + Into<CBOR>>(signed: &SignedPayload<T>) -> Self {
        use rrn_crypto::serialize::to_canonical_bytes;
        Self {
            signer: signed.signer,
            signature: signed.signature,
            bytes: to_canonical_bytes(signed.payload.clone()),
        }
    }

    /// Whether [`signature`](Self::signature) is a valid signature by
    /// [`signer`](Self::signer) over [`bytes`](Self::bytes).
    pub fn signature_verifies(&self) -> bool {
        self.signer.verify(&self.bytes, &self.signature).is_ok()
    }
}

impl From<EvidenceItem> for CBOR {
    fn from(e: EvidenceItem) -> Self {
        let mut m = Map::new();
        m.insert("signer", CBOR::to_byte_string(e.signer.to_bytes()));
        m.insert("sig", CBOR::to_byte_string(e.signature.to_bytes()));
        m.insert("body", CBOR::to_byte_string(e.bytes));
        m.into()
    }
}

impl TryFrom<CBOR> for EvidenceItem {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        let signer: [u8; 32] = map
            .extract::<&str, CBOR>("signer")?
            .try_into_byte_string()?
            .as_slice()
            .try_into()
            .map_err(|_| dcbor::Error::WrongType)?;
        let sig: [u8; 64] = map
            .extract::<&str, CBOR>("sig")?
            .try_into_byte_string()?
            .as_slice()
            .try_into()
            .map_err(|_| dcbor::Error::WrongType)?;
        Ok(EvidenceItem {
            signer: PublicKey::from_bytes(signer).map_err(|_| dcbor::Error::WrongType)?,
            signature: Signature::from_bytes(sig).map_err(|_| dcbor::Error::WrongType)?,
            bytes: map
                .extract::<&str, CBOR>("body")?
                .try_into_byte_string()?
                .as_slice()
                .to_vec(),
        })
    }
}

/// A station-signed record that a member equivocated (ADR-0021 §5).
///
/// Content-addressed by [`equivocation_id`](Self::equivocation_id) — the Blake3
/// hash of every other field, omitted from the CBOR and recomputed on decode.
/// The record is only as convincing as [`verify_evidence`](Self::verify_evidence)
/// makes it: a replica re-checks every embedded member signature and re-derives
/// the conflict from the record itself, so the station cannot fabricate an
/// equivocation (it cannot forge member signatures) and a hostile log copy's
/// bogus record produces no reputation consequence.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EquivocationRecord {
    /// Content address: Blake3 of this record's canonical bytes. Derived.
    pub equivocation_id: EquivocationId,
    /// The equivocator.
    pub member: Address,
    /// What proved the equivocation.
    pub basis: EquivocationBasis,
    /// The certificate concerned — `Some` iff `basis` is
    /// [`CertOverspend`](EquivocationBasis::CertOverspend) or
    /// [`CertReturn`](EquivocationBasis::CertReturn), omitted from the CBOR
    /// otherwise (ADR-0010 additive-field discipline).
    pub cert_id: Option<CertId>,
    /// The member-signed artifacts that jointly prove the conflict (see the
    /// module docs). Bounded by [`MAX_EVIDENCE_ITEMS`] /
    /// [`MAX_EVIDENCE_ITEM_BYTES`].
    pub evidence: Vec<EvidenceItem>,
    /// The admission-clock reading when the station recorded it (ADR-0022).
    pub recorded_at: i64,
}

impl EquivocationRecord {
    /// Builds a record and computes its content-addressed
    /// [`equivocation_id`](Self::equivocation_id).
    pub fn new(
        member: Address,
        basis: EquivocationBasis,
        cert_id: Option<CertId>,
        evidence: Vec<EvidenceItem>,
        recorded_at: i64,
    ) -> Self {
        let mut record = Self {
            equivocation_id: EquivocationId(Hash::from_bytes([0u8; 32])),
            member,
            basis,
            cert_id,
            evidence,
            recorded_at,
        };
        record.equivocation_id = record.compute_id();
        record
    }

    /// Builds a record only when its evidence proves the equivocation
    /// ([`verify_evidence`](Self::verify_evidence) against `cap_centi`), so a
    /// station never signs a record a replica cannot verify.
    pub fn proven(
        member: Address,
        basis: EquivocationBasis,
        cert_id: Option<CertId>,
        evidence: Vec<EvidenceItem>,
        recorded_at: i64,
        cap_centi: Option<i64>,
    ) -> Option<Self> {
        let record = Self::new(member, basis, cert_id, evidence, recorded_at);
        record.verify_evidence(cap_centi).then_some(record)
    }

    fn compute_id(&self) -> EquivocationId {
        use rrn_crypto::serialize::to_canonical_bytes;
        EquivocationId(Hash::of(&to_canonical_bytes(self.clone())))
    }

    /// Whether the embedded evidence genuinely proves the claimed equivocation.
    ///
    /// Re-checks every embedded member signature and re-derives the conflict
    /// **from the record and the supplied cap alone**, so a replica can validate
    /// the station's claim without trusting it:
    ///
    /// - **Cert-overspend** (`cap_centi` = the certificate's cap, looked up on
    ///   the log by the caller): every item is a distinct `TransactionProposal`
    ///   signed by `member`, referencing `cert_id`, with a positive amount, and
    ///   the amounts sum **past the cap**. Fewer than two items, a foreign
    ///   member, a mismatched or absent `cert_id`, a non-positive amount, a
    ///   duplicated proposal, or a sum within the cap all fail.
    /// - **Cert-return** (`cap_centi` ignored): exactly one item is the member's
    ///   [`CertificateReturn`] of `cert_id` carrying `spent_centi`; every other
    ///   item (at least one) is a distinct positive spend as above, and they sum
    ///   **past the declared `spent_centi`** (ADR-0040 §3).
    /// - **Outbox-fork** (`cap_centi` ignored): exactly two items that
    ///   reconstruct to valid [`SignedOutboxEntry`]s which
    ///   [`is_fork`](rrn_protocol::outbox::is_fork) — same author (= `member`),
    ///   same position, different content.
    ///
    /// The DoS bounds ([`MAX_EVIDENCE_ITEMS`], [`MAX_EVIDENCE_ITEM_BYTES`]) are
    /// re-enforced here too: a decoded record that exceeds them verifies as
    /// false, never panicking.
    ///
    /// Replay re-verifies the same records many times, so the process remembers
    /// each verdict, keyed by the cap and a Blake3 digest of every field this
    /// check reads (`member`, `basis`, `cert_id`, and each evidence item's
    /// signer, signature, and bytes, length-framed). The verdict is a pure
    /// function of that key, so a remembered answer is the answer a fresh check
    /// would give. The memo holds at most 4,096 verdicts, lives only in memory,
    /// and is never persisted or shared between processes.
    pub fn verify_evidence(&self, cap_centi: Option<i64>) -> bool {
        if !self.within_evidence_bounds() {
            return false;
        }
        let key = (self.evidence_digest(), cap_centi);
        let remembered = evidence_memo().get(&key);
        if let Some(verified) = remembered {
            return verified;
        }
        let verified = self.evidence_proves(cap_centi);
        evidence_memo().insert(key, verified);
        verified
    }

    fn within_evidence_bounds(&self) -> bool {
        self.evidence.len() <= MAX_EVIDENCE_ITEMS
            && self
                .evidence
                .iter()
                .all(|e| e.bytes.len() <= MAX_EVIDENCE_ITEM_BYTES)
    }

    fn evidence_digest(&self) -> Hash {
        let EquivocationRecord {
            equivocation_id: _,
            member,
            basis,
            cert_id,
            evidence,
            recorded_at: _,
        } = self;
        let mut hasher = Hasher::new();
        hasher
            .update(&member.public_key().to_bytes())
            .update(&[*basis as u8]);
        match cert_id {
            Some(cert_id) => hasher.update(&[1]).update(&cert_id.0.to_bytes()),
            None => hasher.update(&[0]),
        };
        hasher.update(&(evidence.len() as u64).to_le_bytes());
        for EvidenceItem {
            signer,
            signature,
            bytes,
        } in evidence
        {
            hasher
                .update(&signer.to_bytes())
                .update(&signature.to_bytes())
                .update(&(bytes.len() as u64).to_le_bytes())
                .update(bytes);
        }
        hasher.finalize()
    }

    /// The check [`verify_evidence`](Self::verify_evidence) remembers, for a
    /// record already within the DoS bounds.
    fn evidence_proves(&self, cap_centi: Option<i64>) -> bool {
        // Every embedded artifact must carry a signature that verifies over its
        // own bytes — the station cannot forge these.
        if !self.evidence.iter().all(EvidenceItem::signature_verifies) {
            return false;
        }
        match self.basis {
            EquivocationBasis::CertOverspend => self.verify_cert_overspend(cap_centi),
            EquivocationBasis::CertReturn => self.verify_cert_return(),
            EquivocationBasis::OutboxFork => self.verify_outbox_fork(),
        }
    }

    fn verify_cert_overspend(&self, cap_centi: Option<i64>) -> bool {
        let (Some(cert_id), Some(cap)) = (self.cert_id, cap_centi) else {
            return false;
        };
        if self.evidence.len() < 2 {
            return false;
        }
        self.validated_cert_spend_total(cert_id, &self.evidence)
            .is_some_and(|sum| sum > cap)
    }

    fn verify_cert_return(&self) -> bool {
        let Some(cert_id) = self.cert_id else {
            return false;
        };
        let mut declared = None;
        let mut spends = Vec::with_capacity(self.evidence.len());
        for item in &self.evidence {
            let Ok(r) = from_canonical_bytes::<CertificateReturn>(&item.bytes) else {
                spends.push(item);
                continue;
            };
            if declared.is_some()
                || &item.signer != self.member.public_key()
                || r.member != self.member
                || r.cert_id != cert_id
            {
                return false;
            }
            let Some(spent) = r.spent_centi else {
                return false;
            };
            declared = Some(spent);
        }
        let Some(declared) = declared else {
            return false;
        };
        !spends.is_empty()
            && self
                .validated_cert_spend_total(cert_id, spends)
                .is_some_and(|sum| sum > declared)
    }

    fn validated_cert_spend_total<'a>(
        &self,
        cert_id: CertId,
        items: impl IntoIterator<Item = &'a EvidenceItem>,
    ) -> Option<i64> {
        let member_pk = self.member.public_key();
        let mut seen: std::collections::BTreeSet<crate::transaction::TransactionId> =
            std::collections::BTreeSet::new();
        let mut sum: i64 = 0;
        for item in items {
            if &item.signer != member_pk {
                return None;
            }
            let p = from_canonical_bytes::<crate::transaction::TransactionProposal>(&item.bytes)
                .ok()?;
            if p.cert_id != Some(cert_id) || p.sender != self.member || p.amount_centi <= 0 {
                return None;
            }
            // Distinct spends only — the same proposal listed twice is not proof
            // of two commitments.
            if !seen.insert(p.id) {
                return None;
            }
            sum = sum.saturating_add(p.amount_centi);
        }
        Some(sum)
    }

    fn verify_outbox_fork(&self) -> bool {
        if self.cert_id.is_some() || self.evidence.len() != 2 {
            return false;
        }
        let (Some(a), Some(b)) = (
            self.reconstruct_entry(&self.evidence[0]),
            self.reconstruct_entry(&self.evidence[1]),
        ) else {
            return false;
        };
        // `is_fork` re-validates both entries (outer sig, author==signer, embedded
        // sig) and checks same author + same position + different content.
        outbox::is_fork(&a, &b)
            && a.payload.author == self.member
            && b.payload.author == self.member
    }

    fn reconstruct_entry(&self, item: &EvidenceItem) -> Option<SignedOutboxEntry> {
        let payload = from_canonical_bytes::<OutboxEntry>(&item.bytes).ok()?;
        Some(SignedOutboxEntry {
            payload,
            signer: item.signer,
            signature: item.signature,
        })
    }

    /// The forked chain position, for `basis` [`OutboxFork`](EquivocationBasis::OutboxFork)
    /// — the second half of the `(member, position)` dedup key. `None` for a
    /// certificate record or unparseable fork evidence.
    pub fn fork_position(&self) -> Option<u64> {
        if self.basis != EquivocationBasis::OutboxFork {
            return None;
        }
        self.reconstruct_entry(self.evidence.first()?)
            .map(|e| e.payload.position)
    }
}

impl From<EquivocationRecord> for CBOR {
    fn from(r: EquivocationRecord) -> Self {
        let mut m = Map::new();
        // `equivocation_id` is deliberately omitted — it is the hash of these
        // bytes.
        m.insert("kind", EQUIVOCATION_KIND);
        m.insert("member", r.member);
        m.insert("basis", r.basis.as_str());
        // Omit-when-`None`: a fork record carries no `cert_id` key at all.
        if let Some(cid) = r.cert_id {
            m.insert("cert_id", cid);
        }
        let evidence: Vec<CBOR> = r.evidence.into_iter().map(CBOR::from).collect();
        m.insert("evidence", evidence);
        m.insert("recorded_at", r.recorded_at);
        m.into()
    }
}

impl TryFrom<CBOR> for EquivocationRecord {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != EQUIVOCATION_KIND {
            return Err(dcbor::Error::WrongType);
        }
        let basis = EquivocationBasis::from_str(&map.extract::<&str, String>("basis")?)
            .ok_or(dcbor::Error::WrongType)?;
        let raw = match map.extract::<&str, CBOR>("evidence")?.into_case() {
            CBORCase::Array(items) => items,
            _ => return Err(dcbor::Error::WrongType),
        };
        let mut evidence = Vec::with_capacity(raw.len());
        for item in raw {
            evidence.push(EvidenceItem::try_from(item)?);
        }
        Ok(EquivocationRecord::new(
            map.extract::<&str, Address>("member")?,
            basis,
            // Absent decodes to `None`; present to `Some`.
            map.get::<&str, CertId>("cert_id"),
            evidence,
            map.extract::<&str, i64>("recorded_at")?,
        ))
    }
}

/// An [`EquivocationRecord`] signed by the station.
pub type SignedEquivocationRecord = SignedPayload<EquivocationRecord>;

/// A jury's terminal ruling on an equivocation case (ADR-0021 §5, ADR-0014).
///
/// The record kind and its two decisions are defined here so that reputation
/// scoring can read a ruling deterministically from the log (a
/// [`Overturn`](VerdictDecision::Overturn) neutralizes the equivocation as a
/// scoring input). The jury *that produces* this record — sortition, panel,
/// windows — lives in `rrn-dispute::equivocation` (ADR-0025), and the station
/// appends one verdict per attached record on a majority. An unruled case lapses to a
/// distinct `Lapsed` state (ADR-0025 §5), **never a synthesized `Confirm`**: the
/// reputation penalty already applies at record verification, so a lapse leaving
/// it standing is ADR-0014's fail-open with the status quo correctly identified.
/// A `Confirm` verdict is written only when a jury affirmatively confirms.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct EquivocationVerdictRecord {
    /// The equivocation case being ruled on.
    pub equivocation_id: EquivocationId,
    /// The panel's terminal decision.
    pub decision: VerdictDecision,
    /// The admission-clock reading when the ruling was recorded.
    pub decided_at: i64,
}

/// A panel's terminal decision on an equivocation case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum VerdictDecision {
    /// A jury affirmatively confirmed the evidence. This is written only on an
    /// actual ruling — **not** synthesized when a panel lapses (a lapse is the
    /// distinct `Lapsed` case state, ADR-0025 §5, under which the already-applied
    /// reputation penalty simply stands).
    Confirm,
    /// The panel found the station's evidence invalid (e.g. a buggy or malicious
    /// station); the record is neutralized as a scoring input.
    Overturn,
}

impl VerdictDecision {
    /// The wire slug carried in the record's `decision` field.
    pub fn as_str(&self) -> &'static str {
        match self {
            VerdictDecision::Confirm => "confirm",
            VerdictDecision::Overturn => "overturn",
        }
    }

    fn from_str(s: &str) -> Option<Self> {
        match s {
            "confirm" => Some(VerdictDecision::Confirm),
            "overturn" => Some(VerdictDecision::Overturn),
            _ => None,
        }
    }
}

impl From<EquivocationVerdictRecord> for CBOR {
    fn from(v: EquivocationVerdictRecord) -> Self {
        let mut m = Map::new();
        m.insert("kind", EQUIVOCATION_VERDICT_KIND);
        m.insert("equivocation_id", v.equivocation_id);
        m.insert("decision", v.decision.as_str());
        m.insert("decided_at", v.decided_at);
        m.into()
    }
}

impl TryFrom<CBOR> for EquivocationVerdictRecord {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != EQUIVOCATION_VERDICT_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(EquivocationVerdictRecord {
            equivocation_id: map.extract::<&str, EquivocationId>("equivocation_id")?,
            decision: VerdictDecision::from_str(&map.extract::<&str, String>("decision")?)
                .ok_or(dcbor::Error::WrongType)?,
            decided_at: map.extract::<&str, i64>("decided_at")?,
        })
    }
}

/// An [`EquivocationVerdictRecord`] signed by the station (on behalf of the
/// jury tally, in the follow-up ticket).
pub type SignedEquivocationVerdict = SignedPayload<EquivocationVerdictRecord>;

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};

    fn addr() -> Address {
        Address::from_public_key(Keypair::generate().public_key())
    }

    #[test]
    fn request_canonical_roundtrip_and_content_address() {
        let req = CertificateRequest::new(addr(), 1_000, 3, 1_700_000_000);
        let bytes = to_canonical_bytes(req.clone());
        let decoded: CertificateRequest = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(req, decoded);
        // A decoded request recomputes the same content id.
        assert_eq!(decoded.request_id, req.request_id);
        // Changing any content field changes the id.
        let other = CertificateRequest::new(req.member, 1_001, 3, 1_700_000_000);
        assert_ne!(other.request_id, req.request_id);
    }

    #[test]
    fn certificate_canonical_roundtrip_and_content_address() {
        let req = CertificateRequest::new(addr(), 1_000, 0, 1_000);
        let cert = HeadroomCertificate::new(
            req.member,
            req.cap_centi,
            req.request_id,
            1_000,
            1_000 + 604_800,
        );
        let bytes = to_canonical_bytes(cert.clone());
        let decoded: HeadroomCertificate = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(cert, decoded);
        assert_eq!(decoded.cert_id, cert.cert_id);
    }

    #[test]
    fn certificate_envelope_roundtrip_and_verifies() {
        let station = Keypair::generate();
        let req = CertificateRequest::new(addr(), 1_000, 0, 1_000);
        let cert =
            HeadroomCertificate::new(req.member, req.cap_centi, req.request_id, 1_000, 605_800);
        let signed = SignedHeadroomCertificate::sign(cert.clone(), &station);

        let envelope = encode_certificate_envelope(&signed);
        let decoded = decode_certificate_envelope(&envelope).expect("well-formed envelope decodes");
        assert_eq!(decoded.payload, cert);
        assert_eq!(decoded.signer, station.public_key());
        decoded.verify().expect("station signature verifies");

        // Garbage and a bare (unframed) certificate body are both rejected.
        assert!(decode_certificate_envelope(b"not cbor").is_none());
        assert!(decode_certificate_envelope(&to_canonical_bytes(cert)).is_none());
    }

    #[test]
    fn return_canonical_roundtrip() {
        let ret = CertificateReturn {
            member: addr(),
            cert_id: CertId(Hash::of(b"cert")),
            returned_at: 42,
            spent_centi: None,
        };
        let bytes = to_canonical_bytes(ret.clone());
        let decoded: CertificateReturn = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(ret, decoded);
    }

    #[test]
    fn a_return_without_spent_encodes_as_before() {
        // The additive-field guard (ADR-0010): a return with no declaration is
        // byte-identical to the map the record had before `spent_centi` existed,
        // so its signature and content address are unchanged.
        let ret = CertificateReturn {
            member: addr(),
            cert_id: CertId(Hash::of(b"cert")),
            returned_at: 42,
            spent_centi: None,
        };
        let mut legacy = Map::new();
        legacy.insert("kind", CERT_RETURN_KIND);
        legacy.insert("member", ret.member);
        legacy.insert("cert_id", ret.cert_id);
        legacy.insert("returned_at", ret.returned_at);
        let legacy_bytes = CBOR::from(legacy).to_cbor_data();
        assert_eq!(to_canonical_bytes(ret.clone()), legacy_bytes);

        let declared = CertificateReturn {
            spent_centi: Some(300),
            ..ret
        };
        let bytes = to_canonical_bytes(declared.clone());
        assert_ne!(bytes, legacy_bytes);
        assert_eq!(
            from_canonical_bytes::<CertificateReturn>(&bytes).unwrap(),
            declared
        );
    }

    #[test]
    fn a_return_with_a_non_integer_spent_is_refused_at_decode() {
        let mut map = Map::new();
        map.insert("kind", CERT_RETURN_KIND);
        map.insert("member", addr());
        map.insert("cert_id", CertId(Hash::of(b"cert")));
        map.insert("returned_at", 42);
        map.insert("spent_centi", "300");
        let bytes = CBOR::from(map).to_cbor_data();
        assert!(from_canonical_bytes::<CertificateReturn>(&bytes).is_err());
    }

    #[test]
    fn record_kinds_do_not_cross_decode() {
        use crate::transaction::TransactionProposal;

        // Each record's bytes must decode only as its own kind — the `kind`
        // discriminant keeps log replay unambiguous across the three new kinds
        // and the existing proposal one.
        let req = CertificateRequest::new(addr(), 1_000, 0, 1_000);
        let req_bytes = to_canonical_bytes(req.clone());
        assert!(from_canonical_bytes::<HeadroomCertificate>(&req_bytes).is_err());
        assert!(from_canonical_bytes::<CertificateReturn>(&req_bytes).is_err());

        let cert = HeadroomCertificate::new(req.member, 1_000, req.request_id, 1_000, 2_000);
        let cert_bytes = to_canonical_bytes(cert);
        assert!(from_canonical_bytes::<CertificateRequest>(&cert_bytes).is_err());
        assert!(from_canonical_bytes::<CertificateReturn>(&cert_bytes).is_err());

        let ret = CertificateReturn {
            member: addr(),
            cert_id: CertId(Hash::of(b"c")),
            returned_at: 1,
            spent_centi: None,
        };
        let ret_bytes = to_canonical_bytes(ret);
        assert!(from_canonical_bytes::<CertificateRequest>(&ret_bytes).is_err());
        assert!(from_canonical_bytes::<HeadroomCertificate>(&ret_bytes).is_err());

        // And a plain transaction proposal decodes as none of the cert kinds —
        // the guard that keeps `state::apply`'s decode chain unambiguous.
        let proposal_bytes =
            to_canonical_bytes(TransactionProposal::new(addr(), addr(), 300, None, 0, 1, 2));
        assert!(from_canonical_bytes::<CertificateRequest>(&proposal_bytes).is_err());
        assert!(from_canonical_bytes::<HeadroomCertificate>(&proposal_bytes).is_err());
        assert!(from_canonical_bytes::<CertificateReturn>(&proposal_bytes).is_err());
    }

    #[test]
    fn spend_admissible_until_extends_expiry_by_grace_and_skew() {
        let cfg = CreditConfig::default();
        let cert = HeadroomCertificate::new(addr(), 1_000, RequestId(Hash::of(b"r")), 1_000, 5_000);
        assert_eq!(
            spend_admissible_until(&cert, &cfg),
            5_000 + cfg.cert_delivery_grace_seconds + crate::engine::CLOCK_SKEW_TOLERANCE_SECS
        );
    }

    fn cert_state(cap: i64, consumed: i64, declared: Option<i64>) -> CertificateState {
        let station = Keypair::generate();
        let member = Keypair::generate();
        let cert = HeadroomCertificate::new(
            Address::from_public_key(member.public_key()),
            cap,
            RequestId(Hash::of(b"r")),
            1_000,
            5_000,
        );
        let status = match declared {
            None => CertificateStatus::Outstanding,
            Some(declared) => CertificateStatus::Returned {
                at_seq: 1,
                record: SignedPayload::sign(
                    CertificateReturn {
                        member: cert.member,
                        cert_id: cert.cert_id,
                        returned_at: 2_000,
                        spent_centi: Some(declared),
                    },
                    &member,
                ),
            },
        };
        CertificateState {
            certificate: SignedPayload::sign(cert, &station),
            status,
            consumed_centi: consumed,
        }
    }

    #[test]
    fn a_breach_past_the_spend_count_is_refused_as_the_breach() {
        let at_limit = MAX_CERT_BACKED_SPENDS;
        let outstanding = cert_state(500, 450, None);
        assert_eq!(
            outstanding.spend_refusal(51, at_limit),
            Some(CertSpendRefusal::Breach(CertBreach::Cap))
        );
        let returned = cert_state(500, 200, Some(200));
        assert_eq!(
            returned.spend_refusal(1, at_limit),
            Some(CertSpendRefusal::Breach(CertBreach::Declaration))
        );
    }

    #[test]
    fn a_spend_within_every_bound_is_refused_only_at_the_spend_count() {
        let state = cert_state(500, 450, None);
        assert_eq!(
            state.spend_refusal(50, MAX_CERT_BACKED_SPENDS),
            Some(CertSpendRefusal::SpendLimit)
        );
        assert_eq!(state.spend_refusal(50, MAX_CERT_BACKED_SPENDS - 1), None);
    }

    // --- equivocation records -----------------------------------------------

    use crate::transaction::TransactionProposal;
    use rrn_crypto::signed::SignedPayload;

    /// A `member`-signed cert-backed spend of `amount` against `cert`.
    fn cert_spend(
        member_kp: &Keypair,
        cert: CertId,
        amount: i64,
        nonce: u64,
    ) -> SignedPayload<TransactionProposal> {
        let member = Address::from_public_key(member_kp.public_key());
        let p = TransactionProposal::new(member, addr(), amount, None, nonce, 1_000, 9_000)
            .with_certificate(cert);
        SignedPayload::sign(p, member_kp)
    }

    /// A `member`-signed plain spend (no certificate link), for wrapping inside
    /// fork evidence where an embedded `cert_id` would confuse a byte-scan.
    fn plain_spend(
        member_kp: &Keypair,
        amount: i64,
        nonce: u64,
    ) -> SignedPayload<TransactionProposal> {
        let member = Address::from_public_key(member_kp.public_key());
        SignedPayload::sign(
            TransactionProposal::new(member, addr(), amount, None, nonce, 1_000, 9_000),
            member_kp,
        )
    }

    /// A `member`-authored outbox entry at `position` wrapping `inner`.
    fn signed_entry(
        member_kp: &Keypair,
        position: u64,
        inner: &SignedPayload<TransactionProposal>,
    ) -> SignedOutboxEntry {
        let author = Address::from_public_key(member_kp.public_key());
        let entry = OutboxEntry::wrapping(
            author,
            position,
            Hash::from_bytes([0u8; 32]),
            inner,
            position as i64,
        );
        SignedPayload::sign(entry, member_kp)
    }

    impl EquivocationRecord {
        fn verify_evidence_fresh(&self, cap_centi: Option<i64>) -> bool {
            self.within_evidence_bounds() && self.evidence_proves(cap_centi)
        }
    }

    fn fork_record(member_kp: &Keypair) -> EquivocationRecord {
        let a = signed_entry(member_kp, 4, &plain_spend(member_kp, 100, 0));
        let b = signed_entry(member_kp, 4, &plain_spend(member_kp, 200, 1));
        EquivocationRecord::new(
            Address::from_public_key(member_kp.public_key()),
            EquivocationBasis::OutboxFork,
            None,
            vec![EvidenceItem::from_signed(&a), EvidenceItem::from_signed(&b)],
            7_000,
        )
    }

    fn cert_overspend_record(member_kp: &Keypair) -> (EquivocationRecord, i64) {
        // cap 500; admitted 300 + refused 300 = 600 > cap → overspend.
        let cert = CertId(Hash::of(b"cert"));
        let cap = 500;
        let admitted = cert_spend(member_kp, cert, 300, 0);
        let refused = cert_spend(member_kp, cert, 300, 1);
        let member = Address::from_public_key(member_kp.public_key());
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::CertOverspend,
            Some(cert),
            vec![
                EvidenceItem::from_signed(&admitted),
                EvidenceItem::from_signed(&refused),
            ],
            7_000,
        );
        (record, cap)
    }

    fn cert_return_item(member_kp: &Keypair, cert: CertId, spent: Option<i64>) -> EvidenceItem {
        let r = CertificateReturn {
            member: Address::from_public_key(member_kp.public_key()),
            cert_id: cert,
            returned_at: 5_000,
            spent_centi: spent,
        };
        EvidenceItem::from_signed(&SignedPayload::sign(r, member_kp))
    }

    fn cert_return_record(
        member_kp: &Keypair,
        cert: CertId,
        spent: Option<i64>,
        amounts: &[i64],
    ) -> EquivocationRecord {
        let mut evidence = vec![cert_return_item(member_kp, cert, spent)];
        for (n, amount) in amounts.iter().enumerate() {
            evidence.push(EvidenceItem::from_signed(&cert_spend(
                member_kp, cert, *amount, n as u64,
            )));
        }
        EquivocationRecord::new(
            Address::from_public_key(member_kp.public_key()),
            EquivocationBasis::CertReturn,
            Some(cert),
            evidence,
            7_000,
        )
    }

    #[test]
    fn verify_evidence_accepts_spends_past_a_declared_return() {
        let kp = Keypair::generate();
        let cert = CertId(Hash::of(b"cert"));
        let record = cert_return_record(&kp, cert, Some(200), &[150, 100]);
        assert!(record.verify_evidence(None));
        assert!(cert_return_record(&kp, cert, Some(0), &[1]).verify_evidence(None));
        let decoded: EquivocationRecord =
            from_canonical_bytes(&to_canonical_bytes(record.clone())).unwrap();
        assert_eq!(decoded, record);
        assert_eq!(decoded.basis.as_str(), "cert-return");
    }

    #[test]
    fn verify_evidence_rejects_a_cert_return_that_does_not_prove_the_breach() {
        let kp = Keypair::generate();
        let cert = CertId(Hash::of(b"cert"));
        assert!(!cert_return_record(&kp, cert, Some(250), &[150, 100]).verify_evidence(None));
        assert!(!cert_return_record(&kp, cert, None, &[150, 100]).verify_evidence(Some(200)));
        assert!(!cert_return_record(&kp, cert, Some(0), &[]).verify_evidence(None));
        let mut other = cert_return_record(&kp, cert, Some(0), &[100]);
        other.evidence[0] = cert_return_item(&kp, CertId(Hash::of(b"other")), Some(0));
        assert!(!other.verify_evidence(None));
        let mut foreign = cert_return_record(&kp, cert, Some(0), &[100]);
        foreign.evidence[0] = cert_return_item(&Keypair::generate(), cert, Some(0));
        assert!(!foreign.verify_evidence(None));
        let mut twice = cert_return_record(&kp, cert, Some(0), &[100]);
        twice.evidence.push(cert_return_item(&kp, cert, Some(50)));
        assert!(!twice.verify_evidence(None));
        let mut relabelled = cert_return_record(&kp, cert, Some(0), &[600]);
        relabelled.basis = EquivocationBasis::CertOverspend;
        assert!(!relabelled.verify_evidence(Some(500)));
    }

    #[test]
    fn equivocation_record_roundtrip_and_content_address() {
        let (record, _) = cert_overspend_record(&Keypair::generate());
        let bytes = to_canonical_bytes(record.clone());
        let decoded: EquivocationRecord = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(record, decoded);
        assert_eq!(decoded.equivocation_id, record.equivocation_id);
    }

    #[test]
    fn fork_record_omits_cert_id_from_cbor() {
        let member_kp = Keypair::generate();
        let a = signed_entry(&member_kp, 0, &plain_spend(&member_kp, 100, 0));
        let b = signed_entry(&member_kp, 0, &plain_spend(&member_kp, 200, 1));
        let member = Address::from_public_key(member_kp.public_key());
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::OutboxFork,
            None,
            vec![EvidenceItem::from_signed(&a), EvidenceItem::from_signed(&b)],
            7_000,
        );
        let bytes = to_canonical_bytes(record.clone());
        // A fork record carries no `cert_id` key at all (omit-when-`None`).
        assert!(!bytes.windows(b"cert_id".len()).any(|w| w == b"cert_id"));
        let decoded: EquivocationRecord = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(record, decoded);
    }

    #[test]
    fn verify_evidence_accepts_a_genuine_overspend() {
        let (record, cap) = cert_overspend_record(&Keypair::generate());
        assert!(record.verify_evidence(Some(cap)));
    }

    #[test]
    fn a_proven_record_is_built_only_from_evidence_that_verifies() {
        let kp = Keypair::generate();
        let (genuine, cap) = cert_overspend_record(&kp);
        let proven = |evidence: Vec<EvidenceItem>| {
            EquivocationRecord::proven(
                genuine.member,
                genuine.basis,
                genuine.cert_id,
                evidence,
                genuine.recorded_at,
                Some(cap),
            )
        };
        assert_eq!(proven(genuine.evidence.clone()), Some(genuine.clone()));
        let lone_over_cap = vec![EvidenceItem::from_signed(&cert_spend(
            &kp,
            genuine.cert_id.unwrap(),
            cap + 1,
            2,
        ))];
        assert_eq!(proven(lone_over_cap), None);
    }

    #[test]
    fn verify_evidence_rejects_tampered_evidence_bytes() {
        let (mut record, cap) = cert_overspend_record(&Keypair::generate());
        // Flip a byte in an embedded artifact: its signature no longer verifies.
        let last = record.evidence[0].bytes.len() - 1;
        record.evidence[0].bytes[last] ^= 0x01;
        assert!(!record.verify_evidence(Some(cap)));
    }

    #[test]
    fn verify_evidence_answers_by_content_and_cap_on_every_call() {
        let member_kp = Keypair::generate();
        let (overspend, cap) = cert_overspend_record(&member_kp);
        let mut tampered = overspend.clone();
        let last = tampered.evidence[0].bytes.len() - 1;
        tampered.evidence[0].bytes[last] ^= 0x01;
        let mut relabelled = overspend.clone();
        relabelled.basis = EquivocationBasis::CertReturn;
        assert_eq!(tampered.equivocation_id, overspend.equivocation_id);
        assert_eq!(relabelled.equivocation_id, overspend.equivocation_id);
        let fork = fork_record(&member_kp);
        let cases = [
            (&overspend, Some(cap), true),
            (&overspend, Some(i64::MAX), false),
            (&overspend, None, false),
            (&tampered, Some(cap), false),
            (&relabelled, Some(cap), false),
            (&fork, None, true),
            (&fork, Some(cap), true),
        ];
        for _ in 0..2 {
            for (record, cap, proves) in cases {
                assert_eq!(record.verify_evidence(cap), proves, "{cap:?}");
                assert_eq!(record.verify_evidence_fresh(cap), proves, "{cap:?}");
            }
        }
    }

    /// Single-field edits of `base`, the kind a forger would try.
    fn single_field_edits(base: &EquivocationRecord) -> Vec<(String, EquivocationRecord)> {
        let stranger = Keypair::generate();
        let mut edits: Vec<(String, EquivocationRecord)> = Vec::new();
        let mut edit = |name: String, f: &dyn Fn(&mut EquivocationRecord)| {
            let mut record = base.clone();
            f(&mut record);
            edits.push((name, record));
        };
        edit("member".into(), &|r| {
            r.member = Address::from_public_key(stranger.public_key())
        });
        for basis in [
            EquivocationBasis::CertOverspend,
            EquivocationBasis::CertReturn,
            EquivocationBasis::OutboxFork,
        ] {
            edit(format!("basis={basis:?}"), &|r| r.basis = basis);
        }
        edit("cert_id=None".into(), &|r| r.cert_id = None);
        edit("cert_id=other".into(), &|r| {
            r.cert_id = Some(CertId(Hash::of(b"another cert")))
        });
        edit("cert_id=zero".into(), &|r| {
            r.cert_id = Some(CertId(Hash::from_bytes([0u8; 32])))
        });
        edit("evidence=empty".into(), &|r| r.evidence.clear());
        edit("evidence=reversed".into(), &|r| r.evidence.reverse());
        for i in 0..base.evidence.len() {
            edit(format!("drop[{i}]"), &|r| {
                r.evidence.remove(i);
            });
            edit(format!("dup[{i}]"), &|r| {
                let item = r.evidence[i].clone();
                r.evidence.push(item);
            });
            edit(format!("signer[{i}]"), &|r| {
                r.evidence[i].signer = stranger.public_key()
            });
            for at in [0usize, 31, 32, 63] {
                edit(format!("signature[{i}]^{at}"), &|r| {
                    let mut sig = r.evidence[i].signature.to_bytes();
                    sig[at] ^= 0x01;
                    r.evidence[i].signature = Signature::from_bytes(sig).unwrap();
                });
            }
            let len = base.evidence[i].bytes.len();
            for at in [0usize, len / 2, len - 1] {
                edit(format!("bytes[{i}]^{at}"), &|r| {
                    r.evidence[i].bytes[at] ^= 0x01
                });
            }
            edit(format!("bytes[{i}]-truncate"), &|r| {
                r.evidence[i].bytes.pop();
            });
            edit(format!("bytes[{i}]-extend"), &|r| {
                r.evidence[i].bytes.push(0)
            });
            edit(format!("bytes[{i}]-empty"), &|r| {
                r.evidence[i].bytes.clear()
            });
            for j in (0..base.evidence.len()).filter(|j| *j != i) {
                edit(format!("signature-swap[{i},{j}]"), &|r| {
                    let sig = r.evidence[i].signature;
                    r.evidence[i].signature = r.evidence[j].signature;
                    r.evidence[j].signature = sig;
                });
                edit(format!("bytes-swap[{i},{j}]"), &|r| {
                    let bytes = r.evidence[i].bytes.clone();
                    r.evidence[i].bytes = r.evidence[j].bytes.clone();
                    r.evidence[j].bytes = bytes;
                });
            }
        }
        edits
    }

    #[test]
    fn an_edited_record_never_gets_the_verdict_remembered_for_the_original() {
        let member_kp = Keypair::generate();
        let (overspend, cap) = cert_overspend_record(&member_kp);
        let cert_return =
            cert_return_record(&member_kp, CertId(Hash::of(b"cert")), Some(100), &[80, 80]);
        let fork = fork_record(&member_kp);
        let caps = [
            None,
            Some(cap),
            Some(cap - 1),
            Some(599),
            Some(600),
            Some(0),
            Some(i64::MIN),
            Some(i64::MAX),
        ];
        let mut passes_an_edit_must_not_inherit = 0usize;
        for base in [&overspend, &cert_return, &fork] {
            for c in caps {
                assert_eq!(base.verify_evidence(c), base.verify_evidence_fresh(c));
            }
            assert!(caps.iter().any(|c| base.verify_evidence(*c)));
            for (name, edited) in single_field_edits(base) {
                for c in caps {
                    let fresh = edited.verify_evidence_fresh(c);
                    assert_eq!(edited.verify_evidence(c), fresh, "{name} {c:?}");
                    assert_eq!(edited.verify_evidence(c), fresh, "{name} {c:?} again");
                    if base.verify_evidence_fresh(c) && !fresh {
                        passes_an_edit_must_not_inherit += 1;
                    }
                }
            }
            // The id and the timestamp are not evidence: a record that differs
            // only there gets the same verdict, remembered or not.
            let mut restamped = base.clone();
            restamped.recorded_at = i64::MAX;
            restamped.equivocation_id = EquivocationId(Hash::of(b"not this record's id"));
            for c in caps {
                assert_eq!(restamped.verify_evidence(c), base.verify_evidence_fresh(c));
            }
        }
        assert!(passes_an_edit_must_not_inherit > 50);
    }

    #[test]
    fn evidence_split_differently_into_items_gets_a_different_memo_key() {
        let kp = Keypair::generate();
        let member = Address::from_public_key(kp.public_key());
        let cert = CertId(Hash::of(b"c"));
        let a = EvidenceItem::from_signed(&cert_spend(&kp, cert, 10, 0));
        let b = EvidenceItem::from_signed(&cert_spend(&kp, cert, 20, 1));
        let record = |cert_id, evidence| {
            EquivocationRecord::new(
                member,
                EquivocationBasis::CertOverspend,
                cert_id,
                evidence,
                1,
            )
        };

        // Two items against one item whose bytes run on into the second item.
        let mut glued = a.bytes.clone();
        glued.extend_from_slice(&b.signer.to_bytes());
        glued.extend_from_slice(&b.signature.to_bytes());
        glued.extend_from_slice(&b.bytes);
        let two = record(Some(cert), vec![a.clone(), b.clone()]);
        let one = record(
            Some(cert),
            vec![EvidenceItem {
                signer: a.signer,
                signature: a.signature,
                bytes: glued,
            }],
        );
        assert!(two.verify_evidence(Some(15)));
        assert!(!one.verify_evidence(Some(15)));
        assert_ne!(one.evidence_digest(), two.evidence_digest());

        // The same item count and the same concatenated stream, split at a
        // different point.
        let other = Keypair::generate();
        let mut tail = vec![0xEEu8; 5];
        tail.extend_from_slice(&other.public_key().to_bytes());
        tail.extend_from_slice(&[0x11u8; 64]);
        tail.extend_from_slice(b"rest");
        let early = record(
            None,
            vec![
                EvidenceItem {
                    signer: a.signer,
                    signature: a.signature,
                    bytes: b"head".to_vec(),
                },
                EvidenceItem {
                    signer: b.signer,
                    signature: b.signature,
                    bytes: tail.clone(),
                },
            ],
        );
        let mut long_head = b"head".to_vec();
        long_head.extend_from_slice(&b.signer.to_bytes());
        long_head.extend_from_slice(&b.signature.to_bytes());
        long_head.extend_from_slice(&tail[..5]);
        let late = record(
            None,
            vec![
                EvidenceItem {
                    signer: a.signer,
                    signature: a.signature,
                    bytes: long_head,
                },
                EvidenceItem {
                    signer: other.public_key(),
                    signature: Signature::from_bytes([0x11u8; 64]).unwrap(),
                    bytes: b"rest".to_vec(),
                },
            ],
        );
        assert_ne!(early.evidence_digest(), late.evidence_digest());

        // An absent cert id against an all-zero one.
        let none = EquivocationRecord::new(member, EquivocationBasis::OutboxFork, None, vec![], 1);
        let some = EquivocationRecord::new(
            member,
            EquivocationBasis::OutboxFork,
            Some(CertId(Hash::from_bytes([0u8; 32]))),
            vec![],
            1,
        );
        assert_ne!(none.evidence_digest(), some.evidence_digest());
    }

    #[test]
    fn a_full_evidence_memo_keeps_answering_most_of_a_working_set_past_its_capacity() {
        let key = |n: u64| (Hash::of(&n.to_le_bytes()), None);
        // The share of reads a round-robin reader gets from the memo once it is
        // warm, the way replay reads every record per case.
        let hit_rate = |working_set: u64| {
            let mut memo = EvidenceMemo::default();
            let mut hits = 0;
            for pass in 0..4 {
                for n in 0..working_set {
                    match memo.get(&key(n)) {
                        Some(verified) => {
                            assert_eq!(verified, n % 3 == 0, "key {n} got another key's verdict");
                            hits += u64::from(pass == 3);
                        }
                        None => memo.insert(key(n), n % 3 == 0),
                    }
                    assert!(memo.verdicts.len() <= EVIDENCE_MEMO_CAPACITY);
                }
            }
            hits as f64 / working_set as f64
        };
        let capacity = EVIDENCE_MEMO_CAPACITY as u64;
        assert_eq!(hit_rate(capacity), 1.0);
        assert!(hit_rate(capacity + 1) > 0.99);
        assert!(hit_rate(capacity * 3 / 2) > 0.3);
        assert!(hit_rate(capacity * 2) > 0.15);
    }

    #[test]
    fn verify_evidence_rejects_amounts_within_cap() {
        let member_kp = Keypair::generate();
        let cert = CertId(Hash::of(b"cert"));
        let member = Address::from_public_key(member_kp.public_key());
        // 100 + 100 = 200, cap 500 → no conflict, not equivocation.
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::CertOverspend,
            Some(cert),
            vec![
                EvidenceItem::from_signed(&cert_spend(&member_kp, cert, 100, 0)),
                EvidenceItem::from_signed(&cert_spend(&member_kp, cert, 100, 1)),
            ],
            7_000,
        );
        assert!(!record.verify_evidence(Some(500)));
    }

    #[test]
    fn verify_evidence_rejects_wrong_member() {
        let member_kp = Keypair::generate();
        let (record, cap) = cert_overspend_record(&member_kp);
        // Re-label the record against a different member: the embedded proposals
        // are signed by the real member, so signer != claimed member.
        let stranger = Address::from_public_key(Keypair::generate().public_key());
        let mislabeled = EquivocationRecord::new(
            stranger,
            record.basis,
            record.cert_id,
            record.evidence.clone(),
            record.recorded_at,
        );
        assert!(!mislabeled.verify_evidence(Some(cap)));
    }

    #[test]
    fn verify_evidence_rejects_a_duplicated_spend() {
        let member_kp = Keypair::generate();
        let cert = CertId(Hash::of(b"cert"));
        let member = Address::from_public_key(member_kp.public_key());
        // The same 300-spend listed twice sums to 600 > cap 500, but it is one
        // commitment, not two — not proof of equivocation.
        let spend = cert_spend(&member_kp, cert, 300, 0);
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::CertOverspend,
            Some(cert),
            vec![
                EvidenceItem::from_signed(&spend),
                EvidenceItem::from_signed(&spend),
            ],
            7_000,
        );
        assert!(!record.verify_evidence(Some(500)));
    }

    #[test]
    fn verify_evidence_rejects_overspend_without_a_cap() {
        let (record, _) = cert_overspend_record(&Keypair::generate());
        // The cap is looked up from the on-log certificate; absent it, the claim
        // cannot be re-derived and convicts no one.
        assert!(!record.verify_evidence(None));
    }

    #[test]
    fn verify_evidence_accepts_a_genuine_fork_and_reports_its_position() {
        let member_kp = Keypair::generate();
        // Same author, same position 4, different content → a fork.
        let a = signed_entry(&member_kp, 4, &plain_spend(&member_kp, 100, 0));
        let b = signed_entry(&member_kp, 4, &plain_spend(&member_kp, 200, 1));
        let member = Address::from_public_key(member_kp.public_key());
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::OutboxFork,
            None,
            vec![EvidenceItem::from_signed(&a), EvidenceItem::from_signed(&b)],
            7_000,
        );
        assert!(record.verify_evidence(None));
        assert_eq!(record.fork_position(), Some(4));
    }

    #[test]
    fn verify_evidence_rejects_entries_at_different_positions() {
        let member_kp = Keypair::generate();
        // Different positions are not a fork (they are just two chain entries).
        let a = signed_entry(&member_kp, 0, &plain_spend(&member_kp, 100, 0));
        let b = signed_entry(&member_kp, 1, &plain_spend(&member_kp, 200, 1));
        let member = Address::from_public_key(member_kp.public_key());
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::OutboxFork,
            None,
            vec![EvidenceItem::from_signed(&a), EvidenceItem::from_signed(&b)],
            7_000,
        );
        assert!(!record.verify_evidence(None));
    }

    #[test]
    fn equivocation_kinds_do_not_cross_decode() {
        let (record, _) = cert_overspend_record(&Keypair::generate());
        let record_bytes = to_canonical_bytes(record.clone());
        let verdict = EquivocationVerdictRecord {
            equivocation_id: record.equivocation_id,
            decision: VerdictDecision::Overturn,
            decided_at: 8_000,
        };
        let verdict_bytes = to_canonical_bytes(verdict);
        // Neither decodes as the other, nor as a certificate kind.
        assert!(from_canonical_bytes::<EquivocationVerdictRecord>(&record_bytes).is_err());
        assert!(from_canonical_bytes::<EquivocationRecord>(&verdict_bytes).is_err());
        assert!(from_canonical_bytes::<CertificateRequest>(&record_bytes).is_err());
        assert!(from_canonical_bytes::<EquivocationRecord>(&record_bytes).is_ok());
    }

    #[test]
    fn verify_evidence_rejects_too_many_items() {
        let member_kp = Keypair::generate();
        let cert = CertId(Hash::of(b"cert"));
        let member = Address::from_public_key(member_kp.public_key());
        let evidence: Vec<EvidenceItem> = (0..(MAX_EVIDENCE_ITEMS as u64 + 1))
            .map(|n| EvidenceItem::from_signed(&cert_spend(&member_kp, cert, 300, n)))
            .collect();
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::CertOverspend,
            Some(cert),
            evidence,
            7_000,
        );
        assert!(!record.verify_evidence(Some(500)));
    }

    #[test]
    fn verify_evidence_rejects_an_oversized_item() {
        let member_kp = Keypair::generate();
        let cert = CertId(Hash::of(b"cert"));
        let member = Address::from_public_key(member_kp.public_key());
        // A genuine 300-spend plus a second item whose bytes exceed
        // MAX_EVIDENCE_ITEM_BYTES: the size guard rejects the record, so an
        // admitted-but-oversized artifact cannot poison a proof.
        let good = EvidenceItem::from_signed(&cert_spend(&member_kp, cert, 300, 0));
        let oversized = EvidenceItem {
            signer: good.signer,
            signature: good.signature,
            bytes: vec![0u8; MAX_EVIDENCE_ITEM_BYTES + 1],
        };
        let record = EquivocationRecord::new(
            member,
            EquivocationBasis::CertOverspend,
            Some(cert),
            vec![good, oversized],
            7_000,
        );
        assert!(!record.verify_evidence(Some(500)));
    }

    #[test]
    fn verify_evidence_rejects_a_fork_by_a_different_member() {
        let member_kp = Keypair::generate();
        let a = signed_entry(&member_kp, 0, &plain_spend(&member_kp, 100, 0));
        let b = signed_entry(&member_kp, 0, &plain_spend(&member_kp, 200, 1));
        // The entries are a genuine fork, but the record names a stranger as the
        // member — `verify_outbox_fork` requires the fork's author to be the
        // record's member.
        let stranger = Address::from_public_key(Keypair::generate().public_key());
        let record = EquivocationRecord::new(
            stranger,
            EquivocationBasis::OutboxFork,
            None,
            vec![EvidenceItem::from_signed(&a), EvidenceItem::from_signed(&b)],
            7_000,
        );
        assert!(!record.verify_evidence(None));
    }

    #[test]
    fn verdict_roundtrip() {
        let verdict = EquivocationVerdictRecord {
            equivocation_id: EquivocationId(Hash::of(b"eq")),
            decision: VerdictDecision::Confirm,
            decided_at: 8_000,
        };
        let bytes = to_canonical_bytes(verdict);
        let decoded: EquivocationVerdictRecord = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(verdict, decoded);
    }
}
