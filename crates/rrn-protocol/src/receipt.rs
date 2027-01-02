//! Station delivery receipts (ADR-0020 §3).
//!
//! When the station ingests a bundle it answers with a station-signed
//! [`DeliveryReceipt`] enumerating, per presented record, whether it was
//! **admitted**, was **already known**, or was **refused** (with a machine-stable
//! reason). Receipts travel back to members by the same carriers, so an offline
//! sender learns the fate of a record they handed to a courier days ago.
//!
//! Each outcome keys on the record's [`crate::outbox::OutboxEntry::record_hash`]
//! — the Blake3 of the carried record's canonical bytes, the same identifier the
//! log admits under — never on a bundle id, so a receipt is meaningful no matter
//! how the record was bundled.
//!
//! # A receipt is transport state, not community state
//!
//! A [`DeliveryReceipt`] is **never appended to the community log**. It attests
//! delivery, not a ledger fact; the ledger facts (settlement, cancellation) are
//! their own station-signed records (ADR-0005). Ingest persists receipts in a
//! local, unsigned table for redelivery. `received_at` is the station's
//! admission-clock reading at ingest — evidence of when it answered, testimony
//! only (ADR-0022 §3), never an input to any window.

use dcbor::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey, Signature, VerifyError};
use rrn_crypto::serialize::{checked_from_data, from_canonical_bytes, to_canonical_bytes};
use rrn_identity::address::Address;
use serde::{Deserialize, Serialize};

use crate::{Error, Result};

/// Discriminant carried in the `kind` field of a receipt's canonical CBOR.
pub(crate) const RECEIPT_KIND: &str = "rrn.dtn.receipt";

/// Why the station refused to admit a presented record. A closed set of
/// machine-stable slugs, never free text, so a receipt reader on any platform
/// can branch on the reason deterministically.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalReason {
    /// A signature (record or outbox entry) did not verify.
    BadSignature,
    /// The sender's per-sender nonce was a gap or a duplicate.
    NonceGap,
    /// Admitting the record would commit its signer below the debt floor
    /// (ADR-0018).
    DebtFloor,
    /// The signer is not enrolled in this community, so it may spend only what
    /// it holds, and this record would take it below zero (ADR-0038 §4); or an
    /// unenrolled key presented a transport/SMS binding (ADR-0038 §3). Like
    /// `debt-floor` it depends on state: the record can be admitted later, after
    /// an inflow or after enrollment — re-presenting the same bytes re-evaluates
    /// it (a transient refusal, [`RefusalReason::is_final`]).
    NotEnrolled,
    /// The proposal had expired by the admission clock (ADR-0022 §4).
    Expired,
    /// The record's `kind` is not one the station admits over DTN.
    UnroutableKind,
    /// The entry is one side of an outbox fork. Not issued for a member's entry
    /// (ADR-0052); kept for a partner station's chain (ADR-0029 §3) and to read
    /// an older station's answer.
    OutboxFork,
    /// A record content-identical to one already in the log was re-presented as
    /// a *new* admission (the ledger's own duplicate guard fired). Distinct from
    /// the idempotent `known` outcome, which is the benign re-carriage of an
    /// already-admitted record; this is the engine refusing a second admission.
    Duplicate,
    /// The record's oracle tier is above what this phase admits (ADR-0011): the
    /// amount is too large, and is *blocked*, never clamped.
    TierUnsupported,
    /// The referenced transaction is absent from the log (e.g. a confirmation
    /// whose proposal has not been admitted yet — couriers must keep outbox
    /// order, ADR-0020 §4). Transient: the proposal may still arrive.
    NotProposed,
    /// A confirmation names a transaction that exists but is no longer open to
    /// confirmation — already confirmed (by another confirmation), settled,
    /// cancelled, or disputed. Final: a transaction never returns to the
    /// proposed state (ADR-0020 Clarification, receipt idempotency). A
    /// confirmer's own record of a confirmed one answers
    /// [`AlreadyConfirmed`](Self::AlreadyConfirmed).
    TransactionClosed,
    /// The confirmer of a Tier-2 payment does not clear the Member band and the
    /// community is past bootstrap grace, so the reputation-staking gate
    /// refuses the confirmation. An eligibility fault, not a signature or state
    /// fault — a courier's owner can tell "raise your standing" from a generic
    /// rejection.
    Tier2Stake,
    /// A cert-backed proposal is not a spend its certificate can back — its
    /// amount is not a positive debit of the holder (ADR-0021 §3–§4).
    CertMisuse,
    /// A cert-backed proposal (or a certificate return) names a certificate the
    /// station has not issued to its signer (ADR-0021 §3).
    CertUnknown,
    /// A cert-backed proposal (or a return) names a certificate its member has
    /// already returned (ADR-0021 §2–§3).
    CertReturned,
    /// No longer issued: another member's certificate answers
    /// [`CertUnknown`](Self::CertUnknown). Kept so that an older receipt still
    /// decodes.
    CertWrongMember,
    /// A cert-backed proposal arrived past its certificate's spend-admissibility
    /// boundary (validity + delivery grace + skew — ADR-0021 §4).
    CertExpired,
    /// A cert-backed spend would push the certificate's cumulative admitted spend
    /// past its cap (ADR-0021 §5) — the excess is refused (and is equivocation
    /// evidence).
    CertOverspent,
    /// A co-signature targets an emergency declaration whose first threshold
    /// crossing was refused by a §4 cap: the declaration is dead and never
    /// revives (ADR-0027 D1/D3). The remedy is a fresh declaration after the
    /// cooldown (count cap) or with a shorter duration (duration cap).
    DeclarationDead,
    /// A co-signature targets an emergency declaration whose first crossing was
    /// not reached within the declaration TTL of its admission, so it no longer
    /// counts toward activation (ADR-0027 D2/D3).
    DeclarationExpired,
    /// A co-signature targets an emergency declaration that has already taken
    /// force; further co-signatures are dead weight (ADR-0027 D3).
    AlreadyActivated,
    /// A dispute names a payment that is not awaiting settlement. Not final:
    /// its confirmation may still arrive.
    NotConfirmed,
    /// A response names a payment that is not under dispute. Not final: the
    /// dispute may still arrive.
    NotDisputed,
    /// A dispute arrived after the payment's settlement window. Not final, as
    /// for [`VotingClosed`](Self::VotingClosed).
    DisputeClosed,
    /// The text of a dispute or a response is over its bound.
    TextTooLong,
    /// The signer has already responded to this dispute.
    AlreadyAnswered,
    /// The confirmer's transaction is already confirmed.
    AlreadyConfirmed,
    /// A ballot arrived after its proposal's voting window. Not final: the
    /// station's clock judges the window, and one set back would admit it.
    VotingClosed,
    /// The voter is not in the electorate pinned for this proposal.
    NotAVoter,
    /// The voter already has a ballot on this proposal.
    AlreadyVoted,
    /// A co-signature arrived after its proposal's window. Not final, as for
    /// [`VotingClosed`](Self::VotingClosed).
    CosignClosed,
    /// The co-signer was not eligible when the proposal opened.
    NotACosigner,
    /// The member has already co-signed this proposal.
    AlreadyCosigned,
    /// The author of a proposal was not in the electorate when it was admitted.
    /// Not final: the next presentation is judged at its own admission.
    NotAProposer,
    /// The author already has as many proposals open as one may. Not final.
    TooManyOpen,
    /// An emergency measure with no emergency in force (ADR-0056). Not final:
    /// the same bytes are admitted once one is.
    NoEmergency,
    /// A charter amendment while an emergency holds the charter. Not final.
    CharterFrozen,
    /// A charter amendment whose place in the charter's lineage is taken.
    CharterChanged,
    /// The presenter's write allowance is used up and the record waits
    /// (ADR-0054). Not final: nothing was examined or noted. A receipt cannot
    /// say when to send it again.
    WriteLimit,
    /// The engine refused the record for a reason without a more specific slug
    /// (a state-machine or plausibility fault). A machine-stable catch-all so the
    /// closed set need not grow a variant per ledger error.
    Rejected,
    /// A slug this reader does not know, from a station that has one more
    /// (ADR-0053). No station sends it. It is not final: a reader keeps the
    /// record pending and guarded.
    Unrecognized,
}

/// The longest slug a reader takes, known or not.
const MAX_SLUG_BYTES: usize = 64;

/// The slugs that stand for one reason code (ADR-0037). A station gives one
/// only for a record of the member who presented it (ADR-0053).
const CODED: &[(RefusalReason, &str)] = &[
    (RefusalReason::NotConfirmed, "ledger.not_confirmed"),
    (RefusalReason::NotDisputed, "ledger.not_disputed"),
    (RefusalReason::DisputeClosed, "ledger.dispute_window_closed"),
    (RefusalReason::TextTooLong, "ledger.dispute_reason_too_long"),
    (RefusalReason::AlreadyAnswered, "ledger.already_responded"),
    (RefusalReason::AlreadyConfirmed, "ledger.already_confirmed"),
    (
        RefusalReason::VotingClosed,
        "governance.vote.outside_voting_window",
    ),
    (
        RefusalReason::NotAVoter,
        "governance.vote.voter_not_established",
    ),
    (RefusalReason::AlreadyVoted, "governance.vote.already_voted"),
    (
        RefusalReason::CosignClosed,
        "governance.proposal.window_closed",
    ),
    (
        RefusalReason::NotACosigner,
        "governance.proposal.cosigner_not_established",
    ),
    (
        RefusalReason::AlreadyCosigned,
        "governance.proposal.already_cosigned",
    ),
    (
        RefusalReason::WriteLimit,
        "station.write_allowance_exhausted",
    ),
    (
        RefusalReason::NotAProposer,
        "governance.proposal.author_not_established",
    ),
    (
        RefusalReason::TooManyOpen,
        "governance.proposal.too_many_open",
    ),
    (
        RefusalReason::NoEmergency,
        "governance.proposal.no_emergency",
    ),
    (
        RefusalReason::CharterFrozen,
        "governance.proposal.charter_frozen",
    ),
    (
        RefusalReason::CharterChanged,
        "governance.proposal.amendment_out_of_date",
    ),
];

impl RefusalReason {
    /// The reason code this slug stands for, if it stands for one.
    pub fn code(&self) -> Option<&'static str> {
        CODED.iter().find(|(r, _)| r == self).map(|(_, code)| *code)
    }

    /// The reason whose [`code`](Self::code) is `code`, or `None`.
    pub fn for_code(code: &str) -> Option<Self> {
        CODED.iter().find(|(_, c)| *c == code).map(|(r, _)| *r)
    }

    /// The wire slug for this reason.
    pub fn as_slug(&self) -> &'static str {
        match self {
            RefusalReason::BadSignature => "bad-signature",
            RefusalReason::NonceGap => "nonce-gap",
            RefusalReason::DebtFloor => "debt-floor",
            RefusalReason::NotEnrolled => "not-enrolled",
            RefusalReason::Expired => "expired",
            RefusalReason::UnroutableKind => "unroutable-kind",
            RefusalReason::OutboxFork => "outbox-fork",
            RefusalReason::Duplicate => "duplicate",
            RefusalReason::TierUnsupported => "tier-unsupported",
            RefusalReason::NotProposed => "not-proposed",
            RefusalReason::TransactionClosed => "tx-closed",
            RefusalReason::Tier2Stake => "tier2-stake",
            RefusalReason::CertMisuse => "cert-misuse",
            RefusalReason::CertUnknown => "cert-unknown",
            RefusalReason::CertReturned => "cert-returned",
            RefusalReason::CertWrongMember => "cert-wrong-member",
            RefusalReason::CertExpired => "cert-expired",
            RefusalReason::CertOverspent => "cert-overspent",
            RefusalReason::DeclarationDead => "declaration-dead",
            RefusalReason::DeclarationExpired => "declaration-expired",
            RefusalReason::AlreadyActivated => "already-activated",
            RefusalReason::NotConfirmed => "not-confirmed",
            RefusalReason::NotDisputed => "not-disputed",
            RefusalReason::DisputeClosed => "dispute-closed",
            RefusalReason::TextTooLong => "text-too-long",
            RefusalReason::AlreadyAnswered => "already-answered",
            RefusalReason::AlreadyConfirmed => "tx-confirmed",
            RefusalReason::VotingClosed => "voting-closed",
            RefusalReason::NotAVoter => "not-a-voter",
            RefusalReason::AlreadyVoted => "already-voted",
            RefusalReason::CosignClosed => "cosign-closed",
            RefusalReason::NotACosigner => "not-a-cosigner",
            RefusalReason::AlreadyCosigned => "already-cosigned",
            RefusalReason::WriteLimit => "write-limit",
            RefusalReason::NotAProposer => "not-a-proposer",
            RefusalReason::TooManyOpen => "too-many-open",
            RefusalReason::NoEmergency => "no-emergency",
            RefusalReason::CharterFrozen => "charter-frozen",
            RefusalReason::CharterChanged => "charter-changed",
            RefusalReason::Rejected => "rejected",
            RefusalReason::Unrecognized => "unrecognized",
        }
    }

    /// Reads the slug of a received outcome: one this reader knows, or else
    /// [`Unrecognized`](Self::Unrecognized) for anything shaped like a slug (at
    /// most 64 of `a-z`, `0-9` and `-`), so that no slug is free text.
    fn from_wire(s: &str) -> Option<Self> {
        let shaped = (1..=MAX_SLUG_BYTES).contains(&s.len())
            && s.bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'-'));
        Self::from_slug(s).or_else(|| shaped.then_some(RefusalReason::Unrecognized))
    }

    /// The [`RefusalReason`] whose [`as_slug`](Self::as_slug) is `s`, or `None`.
    pub fn from_slug(s: &str) -> Option<Self> {
        match s {
            "bad-signature" => Some(RefusalReason::BadSignature),
            "nonce-gap" => Some(RefusalReason::NonceGap),
            "debt-floor" => Some(RefusalReason::DebtFloor),
            "not-enrolled" => Some(RefusalReason::NotEnrolled),
            "expired" => Some(RefusalReason::Expired),
            "unroutable-kind" => Some(RefusalReason::UnroutableKind),
            "outbox-fork" => Some(RefusalReason::OutboxFork),
            "duplicate" => Some(RefusalReason::Duplicate),
            "tier-unsupported" => Some(RefusalReason::TierUnsupported),
            "not-proposed" => Some(RefusalReason::NotProposed),
            "tx-closed" => Some(RefusalReason::TransactionClosed),
            "tier2-stake" => Some(RefusalReason::Tier2Stake),
            "cert-misuse" => Some(RefusalReason::CertMisuse),
            "cert-unknown" => Some(RefusalReason::CertUnknown),
            "cert-returned" => Some(RefusalReason::CertReturned),
            "cert-wrong-member" => Some(RefusalReason::CertWrongMember),
            "cert-expired" => Some(RefusalReason::CertExpired),
            "cert-overspent" => Some(RefusalReason::CertOverspent),
            "declaration-dead" => Some(RefusalReason::DeclarationDead),
            "declaration-expired" => Some(RefusalReason::DeclarationExpired),
            "already-activated" => Some(RefusalReason::AlreadyActivated),
            "not-confirmed" => Some(RefusalReason::NotConfirmed),
            "not-disputed" => Some(RefusalReason::NotDisputed),
            "dispute-closed" => Some(RefusalReason::DisputeClosed),
            "text-too-long" => Some(RefusalReason::TextTooLong),
            "already-answered" => Some(RefusalReason::AlreadyAnswered),
            "tx-confirmed" => Some(RefusalReason::AlreadyConfirmed),
            "voting-closed" => Some(RefusalReason::VotingClosed),
            "not-a-voter" => Some(RefusalReason::NotAVoter),
            "already-voted" => Some(RefusalReason::AlreadyVoted),
            "cosign-closed" => Some(RefusalReason::CosignClosed),
            "not-a-cosigner" => Some(RefusalReason::NotACosigner),
            "already-cosigned" => Some(RefusalReason::AlreadyCosigned),
            "write-limit" => Some(RefusalReason::WriteLimit),
            "not-a-proposer" => Some(RefusalReason::NotAProposer),
            "too-many-open" => Some(RefusalReason::TooManyOpen),
            "no-emergency" => Some(RefusalReason::NoEmergency),
            "charter-frozen" => Some(RefusalReason::CharterFrozen),
            "charter-changed" => Some(RefusalReason::CharterChanged),
            "rejected" => Some(RefusalReason::Rejected),
            "unrecognized" => Some(RefusalReason::Unrecognized),
            _ => None,
        }
    }

    /// Whether re-presenting the same entry envelopes can never change this
    /// answer (ADR-0020 Clarification, receipt idempotency).
    ///
    /// A **final** refusal is a fact about the presented bytes or about a
    /// commitment that only grows (a bad signature, an expired proposal, a
    /// fork, a returned certificate, a dead declaration), so a station re-issues
    /// the stored receipt verbatim. A **transient** refusal depends on community
    /// state that can still change in the record's favor — an earlier nonce
    /// arriving, an inflow, the proposal landing, standing rising, enrollment —
    /// so a station re-evaluates the presentation instead of serving it.
    ///
    /// Exhaustive with no wildcard arm on purpose: a new reason must declare its
    /// finality to compile, and `docs/spec/dtn-bundles.md` §3 registers it.
    pub fn is_final(&self) -> bool {
        match self {
            RefusalReason::BadSignature
            | RefusalReason::Expired
            | RefusalReason::UnroutableKind
            | RefusalReason::OutboxFork
            | RefusalReason::Duplicate
            | RefusalReason::TierUnsupported
            | RefusalReason::CertMisuse
            | RefusalReason::CertUnknown
            | RefusalReason::CertReturned
            | RefusalReason::CertWrongMember
            | RefusalReason::CertExpired
            | RefusalReason::CertOverspent
            | RefusalReason::DeclarationDead
            | RefusalReason::DeclarationExpired
            | RefusalReason::AlreadyActivated
            | RefusalReason::TransactionClosed
            | RefusalReason::TextTooLong
            | RefusalReason::AlreadyAnswered
            | RefusalReason::AlreadyConfirmed
            | RefusalReason::NotAVoter
            | RefusalReason::AlreadyVoted
            | RefusalReason::NotACosigner
            | RefusalReason::AlreadyCosigned
            | RefusalReason::CharterChanged => true,
            RefusalReason::NonceGap
            | RefusalReason::DebtFloor
            | RefusalReason::NotEnrolled
            | RefusalReason::NotProposed
            | RefusalReason::Tier2Stake
            | RefusalReason::NotConfirmed
            | RefusalReason::NotDisputed
            | RefusalReason::DisputeClosed
            | RefusalReason::VotingClosed
            | RefusalReason::CosignClosed
            | RefusalReason::WriteLimit
            | RefusalReason::NotAProposer
            | RefusalReason::TooManyOpen
            | RefusalReason::NoEmergency
            | RefusalReason::CharterFrozen
            | RefusalReason::Rejected
            | RefusalReason::Unrecognized => false,
        }
    }
}

/// Whether every outcome in `receipt` is one re-presentation cannot change:
/// `admitted`, `known`, or a [final](RefusalReason::is_final) refusal. Only a
/// final receipt is re-issued verbatim; any other is re-evaluated, which never
/// admits a record twice (an already-admitted record answers `known`).
pub fn receipt_is_final(receipt: &DeliveryReceipt) -> bool {
    receipt.outcomes.iter().all(|o| o.disposition.is_final())
}

/// What the station did with one presented record.
///
/// `seq` (the admitting log sequence) is present exactly for
/// [`Admitted`](Disposition::Admitted) and [`Known`](Disposition::Known); a
/// `reason` is present exactly for [`Refused`](Disposition::Refused). The
/// encoder omits the absent key entirely (never `null`), matching the additive-
/// field discipline of the rest of the wire layer.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Newly admitted at log sequence `seq`.
    Admitted {
        /// Log sequence at which the record was admitted.
        seq: u64,
    },
    /// Already present at log sequence `seq` (idempotent re-submission).
    Known {
        /// Log sequence at which the record already sits.
        seq: u64,
    },
    /// Refused with a machine-stable reason; nothing was admitted.
    Refused {
        /// Why the record was refused.
        reason: RefusalReason,
    },
}

impl Disposition {
    /// Whether re-presentation can never change this outcome: `admitted`,
    /// `known`, or a [final](RefusalReason::is_final) refusal.
    pub fn is_final(&self) -> bool {
        match self {
            Disposition::Admitted { .. } | Disposition::Known { .. } => true,
            Disposition::Refused { reason } => reason.is_final(),
        }
    }

    /// The wire slug for the `outcome` field.
    fn outcome_slug(&self) -> &'static str {
        match self {
            Disposition::Admitted { .. } => "admitted",
            Disposition::Known { .. } => "known",
            Disposition::Refused { .. } => "refused",
        }
    }
}

/// One record's fate in a [`DeliveryReceipt`].
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Blake3 of the presented record's canonical bytes
    /// ([`crate::outbox::OutboxEntry::record_hash`]).
    pub record_hash: Hash,
    /// What the station did with it.
    pub disposition: Disposition,
}

impl From<Outcome> for CBOR {
    fn from(o: Outcome) -> Self {
        let mut m = Map::new();
        m.insert(
            "record_hash",
            CBOR::to_byte_string(o.record_hash.to_bytes()),
        );
        m.insert("outcome", o.disposition.outcome_slug());
        // `seq` present iff admitted/known; `reason` present iff refused —
        // omit-when-absent, never null (ADR-0010 discipline).
        match o.disposition {
            Disposition::Admitted { seq } | Disposition::Known { seq } => {
                m.insert("seq", seq);
            }
            Disposition::Refused { reason } => {
                m.insert("reason", reason.as_slug());
            }
        }
        m.into()
    }
}

impl TryFrom<CBOR> for Outcome {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        let record_hash = {
            let bytes: [u8; 32] = map
                .extract::<&str, CBOR>("record_hash")?
                .try_into_byte_string()?
                .as_slice()
                .try_into()
                .map_err(|_| dcbor::Error::WrongType)?;
            Hash::from_bytes(bytes)
        };
        // Enforce the tagged-union invariant on decode, mirroring the encoder's
        // omit-when-absent discipline: `seq` is present exactly for
        // admitted/known, `reason` exactly for refused. A contradictory extra
        // key (a `reason` on an admitted outcome, a `seq` on a refused one) is a
        // malformed outcome, not a silently-ignored one — reject it rather than
        // round-trip it as well-formed.
        let has_seq = map.extract::<&str, CBOR>("seq").is_ok();
        let has_reason = map.extract::<&str, CBOR>("reason").is_ok();
        let disposition = match map.extract::<&str, String>("outcome")?.as_str() {
            "admitted" | "known" if has_reason => return Err(dcbor::Error::WrongType),
            "admitted" => Disposition::Admitted {
                seq: sequence(map.extract::<&str, CBOR>("seq")?)?,
            },
            "known" => Disposition::Known {
                seq: sequence(map.extract::<&str, CBOR>("seq")?)?,
            },
            "refused" if has_seq => return Err(dcbor::Error::WrongType),
            "refused" => {
                let slug = map.extract::<&str, String>("reason")?;
                let reason = RefusalReason::from_wire(&slug).ok_or(dcbor::Error::WrongType)?;
                Disposition::Refused { reason }
            }
            _ => return Err(dcbor::Error::WrongType),
        };
        Ok(Outcome {
            record_hash,
            disposition,
        })
    }
}

/// A log sequence: an unsigned integer and nothing dCBOR would convert to one.
fn sequence(value: CBOR) -> std::result::Result<u64, dcbor::Error> {
    match value.into_case() {
        CBORCase::Unsigned(n) => Ok(n),
        _ => Err(dcbor::Error::WrongType),
    }
}

/// A station-signed answer to an ingested bundle: one [`Outcome`] per presented
/// record, in presented order.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DeliveryReceipt {
    /// The issuing station's address.
    pub station: Address,
    /// One outcome per record presented, in the order presented.
    pub outcomes: Vec<Outcome>,
    /// The station's admission-clock reading at ingest (testimony, ADR-0022 §3).
    pub received_at: i64,
}

impl From<DeliveryReceipt> for CBOR {
    fn from(r: DeliveryReceipt) -> Self {
        let mut m = Map::new();
        m.insert("kind", RECEIPT_KIND);
        m.insert("station", r.station);
        let outcomes: Vec<CBOR> = r.outcomes.into_iter().map(CBOR::from).collect();
        m.insert("outcomes", outcomes);
        m.insert("received_at", r.received_at);
        m.into()
    }
}

impl TryFrom<CBOR> for DeliveryReceipt {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != RECEIPT_KIND {
            return Err(dcbor::Error::WrongType);
        }
        let raw = match map.extract::<&str, CBOR>("outcomes")?.into_case() {
            CBORCase::Array(items) => items,
            _ => return Err(dcbor::Error::WrongType),
        };
        let mut outcomes = Vec::with_capacity(raw.len());
        for item in raw {
            outcomes.push(Outcome::try_from(item)?);
        }
        Ok(DeliveryReceipt {
            station: map.extract::<&str, Address>("station")?,
            outcomes,
            received_at: map.extract::<&str, i64>("received_at")?,
        })
    }
}

/// A [`DeliveryReceipt`] signed by the issuing station, with the body bytes the
/// signature covers.
///
/// A reader checks the signature over those bytes as they arrived, not over a
/// re-encoding of what it read from them, so a receipt that carries a key the
/// reader does not know still verifies (ADR-0053). The bytes are canonical
/// dCBOR either way: [`decode_signed`] takes no other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedReceipt {
    payload: DeliveryReceipt,
    signer: PublicKey,
    signature: Signature,
    body: Vec<u8>,
}

impl SignedReceipt {
    /// Signs `payload` with the station's `keypair`.
    pub fn sign(payload: DeliveryReceipt, keypair: &Keypair) -> Self {
        let body = to_canonical_bytes(payload.clone());
        Self {
            signature: keypair.sign(&body),
            signer: keypair.public_key(),
            payload,
            body,
        }
    }

    /// Verifies the signature by [`signer`](Self::signer) over the body as it
    /// stands. The caller checks that the signer is the station it expects.
    pub fn verify(&self) -> std::result::Result<(), VerifyError> {
        self.signer.verify(&self.body, &self.signature)
    }

    /// This receipt with only the outcomes `keep` marks, in order, signed by
    /// `keypair`. Every other part of the body stays as it was, whether or not
    /// this version knows it.
    pub fn keeping(&self, keep: &[bool], keypair: &Keypair) -> Result<Self> {
        let cbor = |e: dcbor::Error| Error::Cbor(e.to_string());
        let CBORCase::Map(mut map) = checked_from_data(&self.body)
            .map_err(|e| Error::Cbor(e.to_string()))?
            .into_case()
        else {
            return Err(Error::Cbor("receipt body is not a map".into()));
        };
        let CBORCase::Array(outcomes) = map
            .extract::<&str, CBOR>("outcomes")
            .map_err(cbor)?
            .into_case()
        else {
            return Err(Error::Cbor("receipt outcomes are not an array".into()));
        };
        let kept: Vec<CBOR> = outcomes
            .into_iter()
            .zip(keep)
            .filter_map(|(outcome, &keep)| keep.then_some(outcome))
            .collect();
        map.insert("outcomes", kept);
        let body = CBOR::from(map).to_cbor_data();
        Ok(Self {
            signature: keypair.sign(&body),
            signer: keypair.public_key(),
            payload: from_canonical_bytes(&body)?,
            body,
        })
    }

    /// What the body says.
    pub fn payload(&self) -> &DeliveryReceipt {
        &self.payload
    }

    /// [`payload`](Self::payload), owned.
    pub fn into_payload(self) -> DeliveryReceipt {
        self.payload
    }

    /// The key that signed.
    pub fn signer(&self) -> &PublicKey {
        &self.signer
    }

    /// The signature.
    pub fn signature(&self) -> &Signature {
        &self.signature
    }
}

/// Encodes a signed receipt as portable **receipt-envelope bytes**: the
/// `{signer, sig, body}` triple as canonical dCBOR, where `body` is the
/// canonical bytes of the [`DeliveryReceipt`] the station signed. This mirrors
/// [`crate::bundle::EntryEnvelope`] field-for-field — a [`SignedPayload`] is a
/// serde envelope, not a dCBOR value, so it needs an explicit framing to travel
/// as bytes over a carrier (or hex over RPC).
///
/// This is the exact byte format an offline receiver decodes and verifies the
/// station signature over (the mobile FFI's `receipt_parse`). Because
/// the signature covers only the payload's canonical bytes (ADR-0002), the
/// envelope may be re-framed freely without invalidating it.
pub fn encode_signed(signed: &SignedReceipt) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("signer", CBOR::to_byte_string(signed.signer.to_bytes()));
    m.insert("sig", CBOR::to_byte_string(signed.signature.to_bytes()));
    m.insert("body", CBOR::to_byte_string(signed.body.as_slice()));
    CBOR::from(m).to_cbor_data()
}

/// Decodes portable receipt-envelope bytes (see [`encode_signed`]) back into a
/// [`SignedReceipt`].
///
/// This does **not** verify the station signature — call [`SignedReceipt::verify`]
/// on the result. It only reconstructs the typed envelope, failing if the bytes
/// are not a canonical dCBOR map of exactly `signer`, `sig` and `body`, whose
/// `body` is canonical dCBOR holding a [`DeliveryReceipt`]. Keys of the body
/// that this version does not know are ignored; nothing unsigned rides beside
/// it (ADR-0053).
pub fn decode_signed(bytes: &[u8]) -> Result<SignedReceipt> {
    let cbor = checked_from_data(bytes).map_err(|e| Error::Cbor(e.to_string()))?;
    let map = match cbor.into_case() {
        CBORCase::Map(map) => map,
        _ => return Err(Error::Cbor("receipt envelope is not a CBOR map".into())),
    };
    if map.len() != 3 {
        return Err(Error::Cbor(
            "receipt envelope holds more than signer, sig and body".into(),
        ));
    }
    let signer_bytes: [u8; 32] = map
        .extract::<&str, CBOR>("signer")
        .map_err(|e| Error::Cbor(e.to_string()))?
        .try_into_byte_string()
        .map_err(|e| Error::Cbor(e.to_string()))?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Cbor("signer is not 32 bytes".into()))?;
    let sig_bytes: [u8; 64] = map
        .extract::<&str, CBOR>("sig")
        .map_err(|e| Error::Cbor(e.to_string()))?
        .try_into_byte_string()
        .map_err(|e| Error::Cbor(e.to_string()))?
        .as_slice()
        .try_into()
        .map_err(|_| Error::Cbor("sig is not 64 bytes".into()))?;
    let body = map
        .extract::<&str, CBOR>("body")
        .map_err(|e| Error::Cbor(e.to_string()))?
        .try_into_byte_string()
        .map_err(|e| Error::Cbor(e.to_string()))?;
    // dCBOR takes some whole-number floats for the integers they equal, so a
    // body is canonical only if it is what its own reading writes back.
    let tree = checked_from_data(body.as_slice()).map_err(|e| Error::Cbor(e.to_string()))?;
    if tree.to_cbor_data() != body.as_slice() {
        return Err(Error::Cbor("receipt body is not canonical".into()));
    }
    let payload = DeliveryReceipt::try_from(tree).map_err(|e| Error::Cbor(e.to_string()))?;
    Ok(SignedReceipt {
        payload,
        signer: PublicKey::from_bytes(signer_bytes)
            .map_err(|_| Error::Cbor("bad signer".into()))?,
        signature: Signature::from_bytes(sig_bytes).map_err(|_| Error::Cbor("bad sig".into()))?,
        body: body.as_slice().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};

    fn station() -> Address {
        Address::from_public_key(Keypair::generate().public_key())
    }

    fn sample() -> DeliveryReceipt {
        DeliveryReceipt {
            station: station(),
            outcomes: vec![
                Outcome {
                    record_hash: Hash::of(b"a"),
                    disposition: Disposition::Admitted { seq: 42 },
                },
                Outcome {
                    record_hash: Hash::of(b"b"),
                    disposition: Disposition::Known { seq: 7 },
                },
                Outcome {
                    record_hash: Hash::of(b"c"),
                    disposition: Disposition::Refused {
                        reason: RefusalReason::DebtFloor,
                    },
                },
            ],
            received_at: 1_700_000_000,
        }
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn canonical_roundtrip() {
        let receipt = sample();
        let bytes = to_canonical_bytes(receipt.clone());
        let decoded: DeliveryReceipt = from_canonical_bytes(&bytes).unwrap();
        assert_eq!(receipt, decoded);
    }

    #[test]
    fn empty_outcomes_roundtrip() {
        let receipt = DeliveryReceipt {
            station: station(),
            outcomes: vec![],
            received_at: 5,
        };
        let bytes = to_canonical_bytes(receipt.clone());
        assert_eq!(
            from_canonical_bytes::<DeliveryReceipt>(&bytes).unwrap(),
            receipt
        );
    }

    #[test]
    fn seq_and_reason_are_omitted_when_absent() {
        // A refused outcome carries no `seq`; an admitted one carries no `reason`.
        let refused = to_canonical_bytes(Outcome {
            record_hash: Hash::of(b"x"),
            disposition: Disposition::Refused {
                reason: RefusalReason::Expired,
            },
        });
        assert!(!contains(&refused, b"seq"));
        assert!(contains(&refused, b"reason"));

        let admitted = to_canonical_bytes(Outcome {
            record_hash: Hash::of(b"y"),
            disposition: Disposition::Admitted { seq: 1 },
        });
        assert!(contains(&admitted, b"seq"));
        assert!(!contains(&admitted, b"reason"));
    }

    #[test]
    fn every_refusal_reason_round_trips_through_its_slug() {
        for reason in [
            RefusalReason::BadSignature,
            RefusalReason::NonceGap,
            RefusalReason::DebtFloor,
            RefusalReason::NotEnrolled,
            RefusalReason::Expired,
            RefusalReason::UnroutableKind,
            RefusalReason::OutboxFork,
            RefusalReason::Duplicate,
            RefusalReason::TierUnsupported,
            RefusalReason::NotProposed,
            RefusalReason::TransactionClosed,
            RefusalReason::Tier2Stake,
            RefusalReason::CertMisuse,
            RefusalReason::CertUnknown,
            RefusalReason::CertReturned,
            RefusalReason::CertWrongMember,
            RefusalReason::CertExpired,
            RefusalReason::CertOverspent,
            RefusalReason::DeclarationDead,
            RefusalReason::DeclarationExpired,
            RefusalReason::AlreadyActivated,
            RefusalReason::NotConfirmed,
            RefusalReason::NotDisputed,
            RefusalReason::DisputeClosed,
            RefusalReason::TextTooLong,
            RefusalReason::AlreadyAnswered,
            RefusalReason::AlreadyConfirmed,
            RefusalReason::VotingClosed,
            RefusalReason::NotAVoter,
            RefusalReason::AlreadyVoted,
            RefusalReason::CosignClosed,
            RefusalReason::NotACosigner,
            RefusalReason::AlreadyCosigned,
            RefusalReason::WriteLimit,
            RefusalReason::NotAProposer,
            RefusalReason::TooManyOpen,
            RefusalReason::NoEmergency,
            RefusalReason::CharterFrozen,
            RefusalReason::CharterChanged,
            RefusalReason::Rejected,
        ] {
            assert_eq!(RefusalReason::from_slug(reason.as_slug()), Some(reason));
        }
        assert_eq!(RefusalReason::from_slug("not-a-reason"), None);
    }

    #[test]
    fn refusal_finality_is_classified() {
        use RefusalReason::*;
        let finals = [
            BadSignature,
            Expired,
            UnroutableKind,
            OutboxFork,
            Duplicate,
            TierUnsupported,
            CertMisuse,
            CertUnknown,
            CertReturned,
            CertWrongMember,
            CertExpired,
            CertOverspent,
            DeclarationDead,
            DeclarationExpired,
            AlreadyActivated,
            TransactionClosed,
            TextTooLong,
            AlreadyAnswered,
            AlreadyConfirmed,
            NotAVoter,
            AlreadyVoted,
            NotACosigner,
            AlreadyCosigned,
            CharterChanged,
        ];
        let transients = [
            NonceGap,
            DebtFloor,
            NotEnrolled,
            NotProposed,
            Tier2Stake,
            NotConfirmed,
            NotDisputed,
            DisputeClosed,
            VotingClosed,
            CosignClosed,
            WriteLimit,
            NotAProposer,
            TooManyOpen,
            NoEmergency,
            CharterFrozen,
            Rejected,
        ];
        for r in finals {
            assert!(r.is_final(), "{} must be final", r.as_slug());
        }
        for r in transients {
            assert!(!r.is_final(), "{} must be transient", r.as_slug());
        }
        // Every slug is classified exactly once across the two lists.
        assert_eq!(finals.len() + transients.len(), 40);
    }

    #[test]
    fn a_receipt_is_final_only_when_every_outcome_is() {
        let h = Hash::of(b"r");
        let receipt = |dispositions: &[Disposition]| DeliveryReceipt {
            station: station(),
            outcomes: dispositions
                .iter()
                .map(|&disposition| Outcome {
                    record_hash: h,
                    disposition,
                })
                .collect(),
            received_at: 0,
        };
        let refused = |reason| Disposition::Refused { reason };
        assert!(receipt_is_final(&receipt(&[])));
        assert!(receipt_is_final(&receipt(&[
            Disposition::Admitted { seq: 1 },
            Disposition::Known { seq: 0 },
            refused(RefusalReason::Expired),
        ])));
        assert!(!receipt_is_final(&receipt(&[
            Disposition::Admitted { seq: 1 },
            refused(RefusalReason::NotProposed),
        ])));
    }

    #[test]
    fn signed_envelope_roundtrips_and_carries_the_signature() {
        let kp = Keypair::generate();
        let receipt = DeliveryReceipt {
            station: Address::from_public_key(kp.public_key()),
            ..sample()
        };
        let signed = SignedReceipt::sign(receipt, &kp);
        let bytes = encode_signed(&signed);
        let decoded = decode_signed(&bytes).unwrap();
        assert_eq!(decoded, signed);
        // The reconstructed envelope still verifies against the station key.
        assert!(decoded.verify().is_ok());
        // Re-encoding is byte-stable (canonical framing).
        assert_eq!(encode_signed(&decoded), bytes);
    }

    #[test]
    fn decode_signed_rejects_garbage_and_wrong_shapes() {
        assert!(decode_signed(&[0xff, 0x00, 0x13]).is_err());
        // A bare (unframed) receipt body is not a `{signer,sig,body}` envelope.
        let bare = to_canonical_bytes(sample());
        assert!(decode_signed(&bare).is_err());
    }

    #[test]
    fn signs_and_verifies() {
        let kp = Keypair::generate();
        let receipt = DeliveryReceipt {
            station: Address::from_public_key(kp.public_key()),
            ..sample()
        };
        let signed = SignedReceipt::sign(receipt, &kp);
        assert!(signed.verify().is_ok());
    }

    #[test]
    fn a_contradictory_extra_key_is_rejected() {
        // An "admitted" outcome carrying a stray `reason`, and a "refused" one
        // carrying a stray `seq`, are malformed — the tagged-union invariant is
        // enforced on decode, not silently ignored.
        let mut admitted_with_reason = Map::new();
        admitted_with_reason.insert(
            "record_hash",
            CBOR::to_byte_string(Hash::of(b"a").to_bytes()),
        );
        admitted_with_reason.insert("outcome", "admitted");
        admitted_with_reason.insert("seq", 1u64);
        admitted_with_reason.insert("reason", "debt-floor");
        assert!(Outcome::try_from(CBOR::from(admitted_with_reason)).is_err());

        let mut refused_with_seq = Map::new();
        refused_with_seq.insert(
            "record_hash",
            CBOR::to_byte_string(Hash::of(b"b").to_bytes()),
        );
        refused_with_seq.insert("outcome", "refused");
        refused_with_seq.insert("reason", "expired");
        refused_with_seq.insert("seq", 9u64);
        assert!(Outcome::try_from(CBOR::from(refused_with_seq)).is_err());
    }

    #[test]
    fn a_refused_outcome_without_a_reason_is_rejected() {
        // Hand-build an outcome map claiming "refused" but omitting `reason`.
        let mut m = Map::new();
        m.insert(
            "record_hash",
            CBOR::to_byte_string(Hash::of(b"z").to_bytes()),
        );
        m.insert("outcome", "refused");
        let cbor: CBOR = m.into();
        assert!(Outcome::try_from(cbor).is_err());
    }

    #[test]
    fn record_kinds_do_not_cross_decode() {
        // A receipt's bytes must not decode as an outbox entry (different kind),
        // and a foreign record kind must not decode as a receipt.
        let receipt_bytes = to_canonical_bytes(sample());
        assert!(from_canonical_bytes::<crate::outbox::OutboxEntry>(&receipt_bytes).is_err());

        // A stand-in "foreign" signed record (kind "rrn.tx.proposal").
        let mut foreign = Map::new();
        foreign.insert("kind", "rrn.tx.proposal");
        foreign.insert("amount_centi", 1i64);
        let foreign_bytes = CBOR::from(foreign).to_cbor_data();
        assert!(from_canonical_bytes::<DeliveryReceipt>(&foreign_bytes).is_err());
    }
}
