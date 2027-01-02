//! Charter — a community's constitution: a multisig-signed, canonically hashed
//! document fixing its governance parameters, its founding set, and its lineage.
//!
//! # Shape
//!
//! A [`Charter`] is the constitutional *body* — governance parameters, founding
//! principles, the declared founding set, and the lineage link to the Charter it
//! replaces. Its founders authorize it by co-signing its canonical bytes, which
//! yields a [`SignedCharter`] (a [`MultiSignedPayload`] of the body). The
//! `charter_hash` treaty partners pin is the Blake3 of the *body* alone
//! ([`SignedCharter::charter_hash`]) — independent of how many founders signed —
//! so any change to the constitution changes the hash (ADR-0012, design overview
//! § 2.2.1 / § 8.3).
//!
//! # Founder authorization — trust on first use
//!
//! No roster or founder record exists anywhere else in the system (membership is
//! derived from the log), so the Charter *is* the source of truth for its own
//! founders: it names them in [`Charter::founders`] and is valid iff the distinct
//! valid founder-signers number at least `ceil(founders * 0.75)`
//! ([`founder_threshold`]). That ≥ 75 % bar is what stops any single named founder
//! from standing up a constitution alone. See [`SignedCharter::verify_founders`].
//!
//! # On the log
//!
//! The append-only log stores single-signer entries, so a [`SignedCharter`] is
//! published wrapped in a [`SignedPayload`] signed by the publishing founder —
//! the outer signature is log attribution; the inner multisig is the authority.
//! Its canonical form carries `kind = "rrn.gov.charter"` so replay can tell it
//! apart. The newest published, founder-authorized Charter (highest `version`)
//! is the community's genesis root; see [`founder_charter`]. The *effective*
//! Charter — that root plus any amendments the community has since enacted through
//! the vote lifecycle — is resolved a layer up, in [`crate::tally::effective_charter`]
//! (ADR-0012 § 4). Founder authorization lives here; amendment authority is a
//! tally, so it lives with the tally.

use std::collections::HashSet;

use dcbor::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey, Signature};
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_crypto::signed::{MultiSignedPayload, MultiVerifyError, SignedPayload};
use rrn_identity::address::Address;
use rrn_identity::vouch::MAX_VOUCH_COMMUNITY_BYTES;
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogBatch, LogEntry};

use crate::compare::is_unseen;

/// Discriminant carried in the `kind` field of a [`SignedCharter`]'s canonical
/// CBOR, so log replay can tell it apart from other records.
pub(crate) const CHARTER_KIND: &str = "rrn.gov.charter";

/// The voting mechanism a community uses. Phase 1 ships direct voting only; the
/// design overview's other mechanisms (liquid, sortition, council, consent,
/// quadratic) are Phase 2+, and this enum is where they will be added (ADR-0012).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum VotingMechanism {
    /// One established member, one vote.
    #[default]
    Direct,
}

/// The governance parameters a Charter fixes for ordinary (statute / admin-rule)
/// proposals. Defaults are ADR-0012's Phase-1 numbers; every field is a Charter
/// value, so a community may set its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GovernanceStructure {
    /// How votes are cast. Phase 1: [`VotingMechanism::Direct`].
    pub voting_mechanism: VotingMechanism,
    /// Minimum share of the electorate that must participate for a statute vote
    /// to be quorate.
    pub statute_quorum_pct: u8,
    /// Share of cast yes/no votes required to pass a statute.
    pub statute_approval_pct: u8,
    /// Days a statute proposal deliberates before its vote opens.
    pub deliberation_window_days: u8,
    /// Days between a non-emergency statute passing and taking effect.
    pub implementation_delay_days: u8,
    /// Approval share required for an emergency proposal (a higher bar; takes
    /// effect immediately). Clamped up to
    /// [`crate::emergency::EMERGENCY_THRESHOLD_PCT_FLOOR`] on use, and the floor
    /// value is read as an exact two-thirds of the decisive votes — the same
    /// two-thirds the declaration needs — not a literal 67 % (ADR-0023 §3).
    pub emergency_threshold_pct: u8,
    /// Seconds an `Emergency`-kind proposal deliberates/votes **while an emergency
    /// declaration is in force** — the compressed decision window (ADR-0023 §3a).
    /// Clamped up to [`crate::emergency::EMERGENCY_WINDOW_FLOOR_SECS`] on use, so a
    /// charter can never shrink the window below the floor.
    pub emergency_window_secs: i64,
    /// Share of the electorate whose co-signatures a declaration needs to take
    /// force (author included), a supermajority (ADR-0023 §2). Clamped up to
    /// [`crate::emergency::EMERGENCY_DECLARATION_PCT_FLOOR`] on use.
    pub emergency_declaration_pct: u8,
    /// Quorum an emergency-passed (compressed-path) measure must meet — a majority
    /// of the pinned electorate, so speed does not shrink the deciding body
    /// (ADR-0023 §3). Clamped up to [`crate::emergency::EMERGENCY_QUORUM_PCT_FLOOR`].
    pub emergency_quorum_pct: u8,
    /// Most consecutive renewals an emergency chain may take (ADR-0023 §4). Clamped
    /// down to [`crate::emergency::MAX_CONSECUTIVE_RENEWALS_CEILING`] on use.
    pub max_consecutive_renewals: u32,
}

impl Default for GovernanceStructure {
    fn default() -> Self {
        Self {
            voting_mechanism: VotingMechanism::Direct,
            statute_quorum_pct: 30,
            statute_approval_pct: 50,
            deliberation_window_days: 7,
            implementation_delay_days: 7,
            emergency_threshold_pct: 67,
            emergency_window_secs: crate::emergency::EMERGENCY_WINDOW_FLOOR_SECS,
            emergency_declaration_pct: crate::emergency::EMERGENCY_DECLARATION_PCT_FLOOR,
            emergency_quorum_pct: crate::emergency::EMERGENCY_QUORUM_PCT_FLOOR,
            max_consecutive_renewals: crate::emergency::MAX_CONSECUTIVE_RENEWALS_CEILING,
        }
    }
}

impl GovernanceStructure {
    /// The compressed emergency window, floored *and* ceilinged — a charter may raise
    /// it above [`crate::emergency::EMERGENCY_WINDOW_FLOOR_SECS`] (ADR-0023 §3, "window
    /// floor") but never below, and never above the ordinary deliberation window it
    /// compresses. This is the *derive tolerance*: even a hostile charter that stored a
    /// sub-floor or absurdly large value (`emergency_window_secs` is the one unbounded
    /// charter time parameter) cannot escape `[floor, ordinary window]`, so
    /// `admitted_at + secs` in [`crate::window::compressed_emergency_window`] can
    /// neither undercut the floor nor overflow.
    pub fn effective_emergency_window_secs(&self) -> i64 {
        let floor = crate::emergency::EMERGENCY_WINDOW_FLOOR_SECS;
        // An emergency window is a *compression* of the ordinary deliberation window,
        // so it can never sensibly exceed it; clamp the ceiling up to the floor for a
        // degenerate charter whose ordinary window is itself below the floor.
        let ceiling = (i64::from(self.deliberation_window_days) * 86_400).max(floor);
        self.emergency_window_secs.clamp(floor, ceiling)
    }

    /// The declaration supermajority, floored to
    /// [`crate::emergency::EMERGENCY_DECLARATION_PCT_FLOOR`] (ADR-0023 §2).
    pub fn effective_emergency_declaration_pct(&self) -> u8 {
        self.emergency_declaration_pct
            .max(crate::emergency::EMERGENCY_DECLARATION_PCT_FLOOR)
    }

    /// The emergency measure quorum, floored to
    /// [`crate::emergency::EMERGENCY_QUORUM_PCT_FLOOR`] (ADR-0023 §3, "measure
    /// quorum") — never lower than the declaration's own collective bar.
    pub fn effective_emergency_quorum_pct(&self) -> u8 {
        self.emergency_quorum_pct
            .max(crate::emergency::EMERGENCY_QUORUM_PCT_FLOOR)
    }

    /// The emergency measure *approval* bar, floored to
    /// [`crate::emergency::EMERGENCY_THRESHOLD_PCT_FLOOR`] (ADR-0023 §3) — a charter
    /// may raise the emergency bar, never lower it. The floor value is applied as an
    /// exact two-thirds, not a literal 67 %, by
    /// [`crate::emergency::emergency_measure_approved`], which this feeds; a raised
    /// value is applied literally.
    pub fn effective_emergency_threshold_pct(&self) -> u8 {
        self.emergency_threshold_pct
            .max(crate::emergency::EMERGENCY_THRESHOLD_PCT_FLOOR)
    }

    /// The consecutive-renewal cap, capped at
    /// [`crate::emergency::MAX_CONSECUTIVE_RENEWALS_CEILING`] (ADR-0023 §4) — a
    /// charter may set a *stricter* cap but never a looser one.
    pub fn effective_max_consecutive_renewals(&self) -> u32 {
        self.max_consecutive_renewals
            .min(crate::emergency::MAX_CONSECUTIVE_RENEWALS_CEILING)
    }
}

/// The bar for amending the Charter itself — deliberately higher than for a
/// statute, since the Charter is the layer everything else references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AmendmentRules {
    /// Minimum electorate participation for a Charter-amendment vote.
    pub charter_quorum_pct: u8,
    /// Share of cast yes/no votes required to ratify an amendment.
    pub charter_approval_pct: u8,
    /// Days a proposed amendment deliberates before its vote opens.
    pub charter_deliberation_window_days: u8,
}

impl Default for AmendmentRules {
    fn default() -> Self {
        Self {
            charter_quorum_pct: 50,
            charter_approval_pct: 75,
            charter_deliberation_window_days: 30,
        }
    }
}

/// A community's constitution: the signed, hashed, lineage-tracked body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charter {
    /// 1 at genesis; incremented by one per amendment.
    pub version: u32,
    /// A stable identifier for the community this Charter governs.
    pub community_id: String,
    /// The founding principles, as free text.
    pub founding_principles: Vec<String>,
    /// Rights this community guarantees above the federation universal floor.
    pub rights_floor: Vec<String>,
    /// The governance parameters for ordinary proposals.
    pub governance_structure: GovernanceStructure,
    /// The (higher) bar for amending this Charter.
    pub amendment_rules: AmendmentRules,
    /// Unix seconds when the Charter was created.
    pub created_at: i64,
    /// The genesis founding set. Retained unchanged on amendment as a historical
    /// record — it is a genesis fact, not a live membership list.
    pub founders: Vec<Address>,
    /// The prior Charter's `charter_hash`, chaining the lineage; `None` at
    /// genesis.
    pub previous_hash: Option<Hash>,
}

impl Charter {
    /// The Blake3 hash of this body's canonical bytes — the same content address
    /// [`SignedCharter::charter_hash`] pins, computed from the body alone so a
    /// bare amended Charter (which carries no signatures of its own) can still be
    /// chained by `previous_hash` and matched against a prior Charter's hash.
    pub fn hash(&self) -> Hash {
        Hash::of(&to_canonical_bytes(self.clone()))
    }

    /// The rules every Charter must meet, a founder genesis or an amendment's
    /// replacement alike: a non-empty founding set without duplicates, version 1
    /// exactly when there is no `previous_hash`, and governance parameters inside
    /// the bounds where the tally means something (ADR-0012 Clarification).
    pub fn validate(&self) -> Result<(), CharterError> {
        if self.founders.is_empty() {
            return Err(CharterError::NoFounders);
        }
        let mut declared = HashSet::with_capacity(self.founders.len());
        if !self.founders.iter().all(|f| declared.insert(*f)) {
            return Err(CharterError::DuplicateFounder);
        }
        let has_previous = self.previous_hash.is_some();
        if self.version == 0 || (self.version == 1) == has_previous {
            return Err(CharterError::BadLineage {
                version: self.version,
                has_previous,
            });
        }
        let gs = &self.governance_structure;
        let ar = &self.amendment_rules;
        let bounds = [
            ("statute_quorum_pct", gs.statute_quorum_pct, 1, 100),
            ("charter_quorum_pct", ar.charter_quorum_pct, 1, 100),
            ("statute_approval_pct", gs.statute_approval_pct, 50, 100),
            ("charter_approval_pct", ar.charter_approval_pct, 50, 100),
            (
                "deliberation_window_days",
                gs.deliberation_window_days,
                1,
                255,
            ),
            (
                "charter_deliberation_window_days",
                ar.charter_deliberation_window_days,
                1,
                255,
            ),
            (
                "emergency_threshold_pct",
                gs.emergency_threshold_pct,
                0,
                100,
            ),
            (
                "emergency_declaration_pct",
                gs.emergency_declaration_pct,
                0,
                100,
            ),
            ("emergency_quorum_pct", gs.emergency_quorum_pct, 0, 100),
        ];
        for (field, value, min, max) in bounds {
            let value = i64::from(value);
            if !(min..=max).contains(&value) {
                return Err(CharterError::ParameterOutOfRange {
                    field,
                    value,
                    min,
                    max,
                });
            }
        }
        Ok(())
    }
}

/// The inputs to [`create_charter`]. Mirrors [`Charter`] minus the parts the
/// constructor derives from context — nothing here, currently, so the split is a
/// forward-looking seam. For genesis, set `version = 1` and `previous_hash =
/// None`; an amendment sets `version = prior + 1` and links `previous_hash`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharterParams {
    /// See [`Charter::version`].
    pub version: u32,
    /// See [`Charter::community_id`].
    pub community_id: String,
    /// See [`Charter::founding_principles`].
    pub founding_principles: Vec<String>,
    /// See [`Charter::rights_floor`].
    pub rights_floor: Vec<String>,
    /// See [`Charter::governance_structure`].
    pub governance_structure: GovernanceStructure,
    /// See [`Charter::amendment_rules`].
    pub amendment_rules: AmendmentRules,
    /// See [`Charter::founders`].
    pub founders: Vec<Address>,
    /// See [`Charter::created_at`].
    pub created_at: i64,
    /// See [`Charter::previous_hash`].
    pub previous_hash: Option<Hash>,
}

/// A [`Charter`] co-signed by its founders — the constitutional artifact.
///
/// Wraps a [`MultiSignedPayload`] whose signatures are over the Charter body's
/// canonical bytes. Verify founder authorization with
/// [`verify_founders`](Self::verify_founders); read the body with
/// [`charter`](Self::charter) and its pinned hash with
/// [`charter_hash`](Self::charter_hash).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedCharter(MultiSignedPayload<Charter>);

/// Errors creating, authorizing, or storing a Charter.
#[derive(thiserror::Error, Debug)]
pub enum CharterError {
    /// The founding set was empty.
    #[error("the founding set is empty")]
    NoFounders,
    /// The same founder was listed more than once in the founding set.
    #[error("the founding set names the same founder more than once")]
    DuplicateFounder,
    /// The version and `previous_hash` disagree: version 1 has no predecessor,
    /// and every later version names one.
    #[error("charter version {version} with has_previous = {has_previous} breaks the lineage")]
    BadLineage {
        /// The charter's version.
        version: u32,
        /// Whether it names a `previous_hash`.
        has_previous: bool,
    },
    /// A governance parameter is outside the bounds every charter must meet.
    #[error("{field} is {value}, outside {min}..={max}")]
    ParameterOutOfRange {
        /// The parameter's field name.
        field: &'static str,
        /// The value the charter sets.
        value: i64,
        /// The lowest value allowed.
        min: i64,
        /// The highest value allowed.
        max: i64,
    },
    /// A community name that founding refuses (see [`check_community_name`]).
    #[error("the community name {0}")]
    BadCommunityName(String),
    /// A signing keypair is not among the declared founders.
    #[error("a signer is not one of the declared founders")]
    NonFounderSigner,
    /// A collected signature did not verify over the Charter body.
    #[error("a collected founder signature did not verify over the Charter body")]
    BadSignature,
    /// A founder whose signature is already present tried to sign again.
    #[error("this founder has already signed the Charter")]
    AlreadySigned,
    /// The signatures were structurally malformed.
    #[error("charter signatures: {0}")]
    Signatures(#[from] MultiVerifyError),
    /// Too few founders signed to authorize the Charter.
    #[error("charter under-signed: {valid} of {founders} founders signed, need {required}")]
    BelowThreshold {
        /// Distinct valid founder-signers.
        valid: usize,
        /// The `ceil(founders * 0.75)` bar.
        required: usize,
        /// Size of the declared founding set.
        founders: usize,
    },
    /// A higher-version founder-authorized charter cannot be admitted while an
    /// emergency holds — the effective charter is frozen on *every* door, not only
    /// the amendment path (ADR-0023 §3b). Names the active declaration and its
    /// scheduled expiry so the operator knows when the freeze lifts.
    #[error("the charter is frozen while emergency {declaration} holds (until {expiry})")]
    FrozenByEmergency {
        /// The declaration hash of the emergency in force.
        declaration: Hash,
        /// The station-attested scheduled expiry of that emergency (Unix seconds).
        expiry: i64,
    },
    /// An error re-deriving the active-emergency state for the freeze check. Boxed
    /// because [`crate::emergency::EmergencyError`] carries a [`CharterError`] of
    /// its own.
    #[error("emergency: {0}")]
    Emergency(Box<crate::emergency::EmergencyError>),
    /// A storage/log error while publishing or reading the Charter.
    #[error("storage: {0}")]
    Storage(#[from] rrn_storage::Error),
}

/// The founder-signature bar: `ceil(n * 0.75)`, in integer arithmetic so it
/// matches on every platform. Genesis (`n = 0`) has a bar of 0.
pub fn founder_threshold(n: usize) -> usize {
    n.saturating_mul(3).div_ceil(4)
}

/// Builds and founder-signs a Charter.
///
/// `signers` are the founder keypairs co-signing at creation; they must each be
/// among `params.founders`. The result is not required to clear the threshold
/// here — that is [`SignedCharter::verify_founders`]'s job — so an intentionally
/// under-signed Charter can be constructed and then rejected on verification.
pub fn create_charter(
    params: CharterParams,
    signers: &[Keypair],
) -> Result<SignedCharter, CharterError> {
    let charter = Charter {
        version: params.version,
        community_id: params.community_id,
        founding_principles: params.founding_principles,
        rights_floor: params.rights_floor,
        governance_structure: params.governance_structure,
        amendment_rules: params.amendment_rules,
        created_at: params.created_at,
        founders: params.founders,
        previous_hash: params.previous_hash,
    };
    charter.validate()?;
    for kp in signers {
        if !charter
            .founders
            .contains(&Address::from_public_key(kp.public_key()))
        {
            return Err(CharterError::NonFounderSigner);
        }
    }
    Ok(SignedCharter(MultiSignedPayload::sign(charter, signers)))
}

impl SignedCharter {
    /// The constitutional body.
    pub fn charter(&self) -> &Charter {
        &self.0.payload
    }

    /// The Blake3 hash of the Charter *body*'s canonical bytes — the stable
    /// content address treaty partners and the community profile pin. Independent
    /// of the signatures, so co-signing does not change it.
    pub fn charter_hash(&self) -> Hash {
        self.0.payload_hash()
    }

    /// Verifies founder authorization: at least `ceil(founders * 0.75)` distinct
    /// declared founders produced a valid signature over the body.
    ///
    /// A signature from a key that is *not* a declared founder is ignored rather
    /// than fatal — it simply does not count toward the threshold — so a stray
    /// valid signature cannot grief an otherwise-authorized Charter. Structural
    /// signature faults (count mismatch, duplicated signer) are still hard errors.
    pub fn verify_founders(&self) -> Result<(), CharterError> {
        let valid = self.0.verify()?;
        let founders: HashSet<Address> = self.charter().founders.iter().copied().collect();
        let valid_founders = valid
            .iter()
            .filter(|pk| founders.contains(&Address::from_public_key(**pk)))
            .count();
        let required = founder_threshold(founders.len());
        if valid_founders < required {
            return Err(CharterError::BelowThreshold {
                valid: valid_founders,
                required,
                founders: founders.len(),
            });
        }
        Ok(())
    }

    /// Appends one founder's signature collected *remotely* — the distributed
    /// founding ceremony, where each founder (a phone holding its key in the
    /// device keychain, or another station) signs the Charter body on their own
    /// device and hands back only the `(signer, signature)` pair, never their
    /// secret. This is the [`MultiSignedPayload::sign`]-with-every-secret path's
    /// counterpart for a set of founders who cannot pool their keys.
    ///
    /// The signature must verify over *this* Charter body's canonical bytes and be
    /// produced by a **declared founder** who has not already signed. A single
    /// added signature never on its own authorizes the Charter — that is still
    /// [`verify_founders`](Self::verify_founders)' threshold decision.
    pub fn add_remote_signature(
        &mut self,
        signer: PublicKey,
        signature: Signature,
    ) -> Result<(), CharterError> {
        let address = Address::from_public_key(signer);
        if !self.charter().founders.contains(&address) {
            return Err(CharterError::NonFounderSigner);
        }
        if self.0.signers.contains(&signer) {
            return Err(CharterError::AlreadySigned);
        }
        let bytes = to_canonical_bytes(self.0.payload.clone());
        signer
            .verify(&bytes, &signature)
            .map_err(|_| CharterError::BadSignature)?;
        self.0.signers.push(signer);
        self.0.signatures.push(signature);
        Ok(())
    }

    /// The declared founders who have contributed a valid signature so far, in
    /// founder-declaration order — the ceremony's progress. Deduplicated, and a
    /// signature from a non-founder key is ignored, mirroring
    /// [`verify_founders`](Self::verify_founders).
    pub fn signed_founders(&self) -> Vec<Address> {
        let valid: HashSet<Address> = match self.0.verify() {
            Ok(signers) => signers.into_iter().map(Address::from_public_key).collect(),
            Err(_) => HashSet::new(),
        };
        self.charter()
            .founders
            .iter()
            .copied()
            .filter(|f| valid.contains(f))
            .collect()
    }
}

/// ADR-0023 §3b — the constitution freeze, shared by both founder-charter write
/// doors ([`store_charter`] and [`store_pending_charter`]).
///
/// While an emergency holds, **no founder charter may be admitted onto an existing
/// root**: any charter appended once a root exists would either re-root the
/// community — [`founder_charter`] selects the highest `version`, ties broken by
/// the *later* seq, so even an equal-version charter supersedes — or, if lower, is
/// inert anyway, so refusing it costs nothing. Left open, a replacement root could
/// also re-tune the emergency's own legitimacy bars mid-crisis
/// ([`crate::emergency::emergency_params`] reads them from that root).
///
/// **Genesis is never frozen**: with no root yet there can be no emergency (a
/// declaration requires a charter), and the guard must not be able to deadlock
/// founding — so it does not consult the emergency predicate at all until a root
/// exists. The freeze is judged at the monotone-clamped admission instant the
/// entry will carry (mirroring `statute::record_implementation`), so a station
/// clock that regresses below the activation instant cannot slip a charter past
/// it; replay simply trusts the log (ADR-0022 §2) and never re-gates.
///
/// `station` must be the community's sole-writer station key (ADR-0020) — the key
/// the emergency attestations are signed with — or the freeze is judged against an
/// empty timeline and never fires.
fn check_charter_freeze(
    log: &AppendLog,
    db: &Database,
    station: &PublicKey,
    now: i64,
) -> Result<(), CharterError> {
    if founder_charter(db)?.is_some() {
        let admitted_at = match log.tail()? {
            Some(tail) => now.max(tail.created_at),
            None => now,
        };
        if let Some(active) =
            crate::emergency::active_emergency_at(db, admitted_at, u64::MAX, station)
                .map_err(|e| CharterError::Emergency(Box::new(e)))?
        {
            return Err(CharterError::FrozenByEmergency {
                declaration: active.declaration_hash,
                expiry: active.scheduled_expiry,
            });
        }
    }
    Ok(())
}

/// Publishes a founder-authorized Charter to the log, wrapped in a
/// single-signer envelope signed by `publisher` (attribution; the inner multisig
/// is the authority). `publisher` must be the community's station key — the sole
/// writer (ADR-0020) — since the §3b freeze below is judged against that key's
/// emergency timeline.
///
/// Rejects a Charter that fails [`Charter::validate`], one that does not clear
/// the founder threshold, and — while an emergency holds — any founder charter
/// that would land on an existing root (ADR-0023 §3b; see
/// [`check_charter_freeze`]). Nothing is written on any refusal.
pub fn store_charter(
    log: &mut AppendLog,
    db: &Database,
    publisher: &Keypair,
    charter: SignedCharter,
    now: i64,
) -> Result<LogEntry, CharterError> {
    charter.charter().validate()?;
    charter.verify_founders()?;
    check_charter_freeze(log, db, &publisher.public_key(), now)?;
    Ok(log.append(SignedPayload::sign(charter, publisher), now)?)
}

/// [`store_charter`] into an open [`LogBatch`], so the writer can land records
/// that must accompany a published charter — the founders' enrollments (ADR-0038
/// §1) — in the same atomic append. Same checks, same refusals; nothing is
/// durable until the caller commits the batch.
pub fn store_charter_in(
    batch: &mut LogBatch<'_>,
    db: &Database,
    publisher: &Keypair,
    charter: SignedCharter,
    now: i64,
) -> Result<LogEntry, CharterError> {
    charter.charter().validate()?;
    charter.verify_founders()?;
    check_charter_freeze(&AppendLog::new(db), db, &publisher.public_key(), now)?;
    Ok(batch.append(SignedPayload::sign(charter, publisher), now)?)
}

/// The community's root founder Charter: the highest-`version`, founder-authorized
/// Charter on the log, or `None` if none has been published yet. Ties on version
/// break toward the later log entry — so an equal-version charter admitted later
/// supersedes too.
///
/// This is the *founder* charter only — it does not fold in amendments enacted
/// through the vote lifecycle (those carry no founder authority). The effective,
/// possibly-amended Charter is [`crate::tally::effective_charter`], which builds
/// on this root.
///
/// The selection rule is deliberately *not* emergency-aware: the freeze on a
/// replacement root is enforced at admission by the writer ([`store_charter`] /
/// [`store_pending_charter`] via [`check_charter_freeze`], ADR-0022 §2 pattern),
/// so any founder charter that re-roots the community is — by construction — one
/// admitted outside any emergency, and replay just trusts it. The one exception is
/// a record injected straight onto the log via the ungated gossip front door
/// (ADR-0020 §7); closing that is a separate conformance follow-up, not this
/// selection's concern.
///
/// Deviation from the task sketch's non-optional return: a community may legally
/// have no Charter yet (it is bootstrapping), which is an absence, not an error.
pub fn founder_charter(db: &Database) -> Result<Option<SignedCharter>, CharterError> {
    let mut root = FounderRoot::default();
    for entry in AppendLog::new(db).iter_kinds(1, &[CHARTER_KIND]) {
        root.observe(&entry?);
    }
    Ok(root.0.map(|(_, signed)| signed))
}

#[derive(Default)]
pub(crate) struct FounderRoot(Option<(u64, SignedCharter)>);

impl FounderRoot {
    pub(crate) fn observe(&mut self, entry: &LogEntry) {
        // Non-Charter entries (and any that no longer decode) are simply skipped.
        let Ok(signed) = from_canonical_bytes::<SignedCharter>(&entry.payload.bytes) else {
            return;
        };
        if signed.verify_founders().is_err() {
            return;
        }
        let version = signed.charter().version;
        let supersedes = self.0.as_ref().is_none_or(|(seq, best)| {
            let best = best.charter().version;
            version > best || (version == best && entry.seq > *seq)
        });
        if supersedes {
            self.0 = Some((entry.seq, signed));
        }
    }

    pub(crate) fn charter(&self) -> Option<&Charter> {
        self.0.as_ref().map(|(_, signed)| signed.charter())
    }
}

/// The `charter_hash` of the [`founder_charter`], or `None` if none is published.
pub fn founder_charter_hash(db: &Database) -> Result<Option<Hash>, CharterError> {
    Ok(founder_charter(db)?.map(|signed| signed.charter_hash()))
}

/// Appends a Charter to the log **without** the founder-threshold check that
/// [`store_charter`] enforces — the distributed founding ceremony's write path,
/// where the Charter starts under-signed and accumulates signatures over several
/// appends. Under-signed entries are inert: [`founder_charter`] skips any that do
/// not clear the threshold, so a pending Charter is not treated as the community's
/// genesis root until enough founders have signed. The final, threshold-clearing
/// append is what publishes it.
///
/// This is the ceremony's *actual* publishing door — the threshold-clearing append
/// lands here, not in [`store_charter`] — so it carries the same ADR-0023 §3b
/// freeze ([`check_charter_freeze`]): once a root exists, no ceremony may publish a
/// replacement root while an emergency holds. `publisher` must be the station key
/// (see [`store_charter`]). Genesis is unaffected (no root yet). Like every door,
/// it refuses a Charter that fails [`Charter::validate`].
pub fn store_pending_charter(
    log: &mut AppendLog,
    db: &Database,
    publisher: &Keypair,
    charter: SignedCharter,
    now: i64,
) -> Result<LogEntry, CharterError> {
    charter.charter().validate()?;
    check_charter_freeze(log, db, &publisher.public_key(), now)?;
    Ok(log.append(SignedPayload::sign(charter, publisher), now)?)
}

/// [`store_pending_charter`] into an open [`LogBatch`] — the ceremony's
/// counterpart of [`store_charter_in`], for the threshold-clearing append that
/// publishes the charter alongside its founders' enrollments (ADR-0038 §1).
pub fn store_pending_charter_in(
    batch: &mut LogBatch<'_>,
    db: &Database,
    publisher: &Keypair,
    charter: SignedCharter,
    now: i64,
) -> Result<LogEntry, CharterError> {
    charter.charter().validate()?;
    check_charter_freeze(&AppendLog::new(db), db, &publisher.public_key(), now)?;
    Ok(batch.append(SignedPayload::sign(charter, publisher), now)?)
}

/// What a community with no charter is called (ADR-0032 §7). The phone shows it
/// as no name at all, so founding under it would have founders shown something
/// other than what they sign.
pub const UNNAMED_COMMUNITY: &str = "rrn-phase0";

/// Checks a community name where a charter is founded, before anyone signs it.
/// No amendment can change the name (ADR-0012, Clarification 2026-12-08), and
/// vouches carry it (ADR-0032 §7). [`Charter::validate`] does not apply this
/// rule, because replay runs it.
pub fn check_community_name(name: &str) -> Result<(), CharterError> {
    // A variation selector draws nothing alone; `is_unseen` leaves it out
    // because one is proper after an emoji.
    let blank = |c: char| c.is_whitespace() || is_unseen(c) || matches!(c, '\u{FE00}'..='\u{FE0F}');
    let problem = if name.chars().all(blank) {
        "is empty".to_string()
    } else if stored_len(name) > MAX_VOUCH_COMMUNITY_BYTES {
        format!("is longer than {MAX_VOUCH_COMMUNITY_BYTES} bytes")
    } else if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        "holds a control or line-break character".to_string()
    } else if name
        .trim_matches(blank)
        .eq_ignore_ascii_case(UNNAMED_COMMUNITY)
    {
        format!("{UNNAMED_COMMUNITY} stands for a community with no name: choose another")
    } else {
        return Ok(());
    };
    Err(CharterError::BadCommunityName(problem))
}

/// The bytes `name` takes once signed: a record holds text in NFC, which can be
/// longer than what was typed.
fn stored_len(name: &str) -> usize {
    from_canonical_bytes::<String>(&to_canonical_bytes(name)).map_or(usize::MAX, |s| s.len())
}

/// The community's **genesis** founder charter: the first founder-signed charter
/// on the log to clear its founder threshold (ADR-0038 §1), or `None` before one
/// has. Its `founders` are the community's roots of trust — the only identities
/// the writer enrolls with the `founder` basis.
///
/// Distinct from [`founder_charter`], which selects the *highest-version*
/// founder charter. The console doors refuse to re-root a community, so on a
/// writer's own log the two agree; reading the first one keeps a later founder
/// charter — however it reached the log — from minting new roots.
pub fn root_founder_charter(db: &Database) -> Result<Option<SignedCharter>, CharterError> {
    let log = AppendLog::new(db);
    for entry in log.iter_kinds(1, &[CHARTER_KIND]) {
        let entry = entry?;
        let Ok(signed) = from_canonical_bytes::<SignedCharter>(&entry.payload.bytes) else {
            continue;
        };
        if signed.verify_founders().is_ok() {
            return Ok(Some(signed));
        }
    }
    Ok(None)
}

/// The most recently appended Charter, **regardless of whether it clears the
/// founder threshold** — the current state of a founding ceremony (the pending,
/// still-accumulating Charter, or the published one once enough have signed). Ties
/// on log position break toward the later entry.
///
/// Distinct from [`founder_charter`], which returns only a threshold-cleared
/// (authorized) Charter: this is what the ceremony reads to know what to sign and
/// how far along it is. Call [`SignedCharter::verify_founders`] on the result to
/// tell a still-pending Charter from a now-published one.
pub fn latest_charter(db: &Database) -> Result<Option<SignedCharter>, CharterError> {
    let log = AppendLog::new(db);
    let mut best: Option<(u64, SignedCharter)> = None;
    for entry in log.iter_kinds(1, &[CHARTER_KIND]) {
        let entry = entry?;
        let Ok(signed) = from_canonical_bytes::<SignedCharter>(&entry.payload.bytes) else {
            continue;
        };
        if best.as_ref().is_none_or(|(seq, _)| entry.seq > *seq) {
            best = Some((entry.seq, signed));
        }
    }
    Ok(best.map(|(_, signed)| signed))
}

// --- Canonical CBOR ---------------------------------------------------------
//
// `PublicKey`/`Signature` have no CBOR mapping of their own (they are wire-level
// byte arrays), so they are encoded here as CBOR byte strings; `Address` and the
// scalar fields carry their own mappings.

impl From<VotingMechanism> for CBOR {
    fn from(v: VotingMechanism) -> Self {
        match v {
            VotingMechanism::Direct => "direct".into(),
        }
    }
}

impl TryFrom<CBOR> for VotingMechanism {
    type Error = dcbor::Error;
    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        match String::try_from(cbor)?.as_str() {
            "direct" => Ok(VotingMechanism::Direct),
            _ => Err(dcbor::Error::WrongType),
        }
    }
}

impl From<GovernanceStructure> for CBOR {
    fn from(g: GovernanceStructure) -> Self {
        let mut m = Map::new();
        m.insert("voting_mechanism", g.voting_mechanism);
        m.insert("statute_quorum_pct", g.statute_quorum_pct as u64);
        m.insert("statute_approval_pct", g.statute_approval_pct as u64);
        m.insert(
            "deliberation_window_days",
            g.deliberation_window_days as u64,
        );
        m.insert(
            "implementation_delay_days",
            g.implementation_delay_days as u64,
        );
        m.insert("emergency_threshold_pct", g.emergency_threshold_pct as u64);
        // The emergency parameters are **additive** fields on a
        // content-addressed record: each is omitted from the map when it equals its
        // default, so a pre-emergency (Phase-1) charter — which never carried these
        // keys — hashes byte-identically under this encoder, and an unchanged
        // charter's `charter_hash` does not move (ADR-0010 discipline). A charter
        // that customises a parameter carries only that key.
        let d = GovernanceStructure::default();
        if g.emergency_window_secs != d.emergency_window_secs {
            m.insert("emergency_window_secs", g.emergency_window_secs);
        }
        if g.emergency_declaration_pct != d.emergency_declaration_pct {
            m.insert(
                "emergency_declaration_pct",
                g.emergency_declaration_pct as u64,
            );
        }
        if g.emergency_quorum_pct != d.emergency_quorum_pct {
            m.insert("emergency_quorum_pct", g.emergency_quorum_pct as u64);
        }
        if g.max_consecutive_renewals != d.max_consecutive_renewals {
            m.insert(
                "max_consecutive_renewals",
                g.max_consecutive_renewals as u64,
            );
        }
        m.into()
    }
}

impl TryFrom<CBOR> for GovernanceStructure {
    type Error = dcbor::Error;
    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        let default_gov = GovernanceStructure::default();
        Ok(GovernanceStructure {
            voting_mechanism: map.extract::<&str, VotingMechanism>("voting_mechanism")?,
            statute_quorum_pct: extract_u8(&map, "statute_quorum_pct")?,
            statute_approval_pct: extract_u8(&map, "statute_approval_pct")?,
            deliberation_window_days: extract_u8(&map, "deliberation_window_days")?,
            implementation_delay_days: extract_u8(&map, "implementation_delay_days")?,
            emergency_threshold_pct: extract_u8(&map, "emergency_threshold_pct")?,
            // Additive fields: absent on a pre-emergency charter (and omitted when
            // default), so each falls back to the default rather than failing decode.
            emergency_window_secs: match map.get::<&str, CBOR>("emergency_window_secs") {
                Some(c) => i64::try_from(c).map_err(|_| dcbor::Error::WrongType)?,
                None => default_gov.emergency_window_secs,
            },
            emergency_declaration_pct: match map.get::<&str, CBOR>("emergency_declaration_pct") {
                Some(_) => extract_u8(&map, "emergency_declaration_pct")?,
                None => default_gov.emergency_declaration_pct,
            },
            emergency_quorum_pct: match map.get::<&str, CBOR>("emergency_quorum_pct") {
                Some(_) => extract_u8(&map, "emergency_quorum_pct")?,
                None => default_gov.emergency_quorum_pct,
            },
            max_consecutive_renewals: match map.get::<&str, CBOR>("max_consecutive_renewals") {
                Some(_) => extract_u32(&map, "max_consecutive_renewals")?,
                None => default_gov.max_consecutive_renewals,
            },
        })
    }
}

impl From<AmendmentRules> for CBOR {
    fn from(a: AmendmentRules) -> Self {
        let mut m = Map::new();
        m.insert("charter_quorum_pct", a.charter_quorum_pct as u64);
        m.insert("charter_approval_pct", a.charter_approval_pct as u64);
        m.insert(
            "charter_deliberation_window_days",
            a.charter_deliberation_window_days as u64,
        );
        m.into()
    }
}

impl TryFrom<CBOR> for AmendmentRules {
    type Error = dcbor::Error;
    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        Ok(AmendmentRules {
            charter_quorum_pct: extract_u8(&map, "charter_quorum_pct")?,
            charter_approval_pct: extract_u8(&map, "charter_approval_pct")?,
            charter_deliberation_window_days: extract_u8(&map, "charter_deliberation_window_days")?,
        })
    }
}

impl From<Charter> for CBOR {
    fn from(c: Charter) -> Self {
        let mut m = Map::new();
        m.insert("version", c.version as u64);
        m.insert("community_id", c.community_id);
        m.insert("founding_principles", string_list(c.founding_principles));
        m.insert("rights_floor", string_list(c.rights_floor));
        m.insert("governance_structure", c.governance_structure);
        m.insert("amendment_rules", c.amendment_rules);
        m.insert("created_at", c.created_at);
        m.insert(
            "founders",
            c.founders.into_iter().map(CBOR::from).collect::<Vec<_>>(),
        );
        // Lineage link is omitted at genesis rather than encoded as null, matching
        // the log's optional-field convention.
        if let Some(prev) = c.previous_hash {
            m.insert("previous_hash", CBOR::to_byte_string(prev.to_bytes()));
        }
        m.into()
    }
}

impl TryFrom<CBOR> for Charter {
    type Error = dcbor::Error;
    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        let previous_hash = match map.get::<&str, CBOR>("previous_hash") {
            Some(cbor) => Some(hash_from_cbor(cbor)?),
            None => None,
        };
        Ok(Charter {
            version: extract_u32(&map, "version")?,
            community_id: map.extract::<&str, String>("community_id")?,
            founding_principles: string_vec(map.extract::<&str, CBOR>("founding_principles")?)?,
            rights_floor: string_vec(map.extract::<&str, CBOR>("rights_floor")?)?,
            governance_structure: map
                .extract::<&str, GovernanceStructure>("governance_structure")?,
            amendment_rules: map.extract::<&str, AmendmentRules>("amendment_rules")?,
            created_at: map.extract::<&str, i64>("created_at")?,
            founders: address_vec(map.extract::<&str, CBOR>("founders")?)?,
            previous_hash,
        })
    }
}

impl From<SignedCharter> for CBOR {
    fn from(sc: SignedCharter) -> Self {
        let MultiSignedPayload {
            payload,
            signers,
            signatures,
        } = sc.0;
        let mut m = Map::new();
        m.insert("kind", CHARTER_KIND);
        m.insert("charter", payload);
        m.insert(
            "signers",
            signers
                .iter()
                .map(|pk| CBOR::to_byte_string(pk.to_bytes()))
                .collect::<Vec<_>>(),
        );
        m.insert(
            "signatures",
            signatures
                .iter()
                .map(|s| CBOR::to_byte_string(s.to_bytes()))
                .collect::<Vec<_>>(),
        );
        m.into()
    }
}

impl TryFrom<CBOR> for SignedCharter {
    type Error = dcbor::Error;
    fn try_from(cbor: CBOR) -> Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CHARTER_KIND {
            return Err(dcbor::Error::WrongType);
        }
        let payload = map.extract::<&str, Charter>("charter")?;
        let signers = pubkey_vec(map.extract::<&str, CBOR>("signers")?)?;
        let signatures = signature_vec(map.extract::<&str, CBOR>("signatures")?)?;
        Ok(SignedCharter(MultiSignedPayload {
            payload,
            signers,
            signatures,
        }))
    }
}

// --- CBOR helpers -----------------------------------------------------------

fn string_list(items: Vec<String>) -> Vec<CBOR> {
    items.into_iter().map(CBOR::from).collect()
}

fn extract_u8(map: &dcbor::Map, key: &str) -> Result<u8, dcbor::Error> {
    u8::try_from(map.extract::<&str, u64>(key)?).map_err(|_| dcbor::Error::WrongType)
}

fn extract_u32(map: &dcbor::Map, key: &str) -> Result<u32, dcbor::Error> {
    u32::try_from(map.extract::<&str, u64>(key)?).map_err(|_| dcbor::Error::WrongType)
}

fn string_vec(cbor: CBOR) -> Result<Vec<String>, dcbor::Error> {
    match cbor.into_case() {
        CBORCase::Array(items) => items.into_iter().map(String::try_from).collect(),
        _ => Err(dcbor::Error::WrongType),
    }
}

fn address_vec(cbor: CBOR) -> Result<Vec<Address>, dcbor::Error> {
    match cbor.into_case() {
        CBORCase::Array(items) => items.into_iter().map(Address::try_from).collect(),
        _ => Err(dcbor::Error::WrongType),
    }
}

fn hash_from_cbor(cbor: CBOR) -> Result<Hash, dcbor::Error> {
    let bytes: [u8; 32] = cbor
        .try_into_byte_string()?
        .as_slice()
        .try_into()
        .map_err(|_| dcbor::Error::WrongType)?;
    Ok(Hash::from_bytes(bytes))
}

fn pubkey_vec(cbor: CBOR) -> Result<Vec<PublicKey>, dcbor::Error> {
    match cbor.into_case() {
        CBORCase::Array(items) => items
            .into_iter()
            .map(|c| {
                let bytes: [u8; 32] = c
                    .try_into_byte_string()?
                    .as_slice()
                    .try_into()
                    .map_err(|_| dcbor::Error::WrongType)?;
                PublicKey::from_bytes(bytes).map_err(|_| dcbor::Error::WrongType)
            })
            .collect(),
        _ => Err(dcbor::Error::WrongType),
    }
}

fn signature_vec(cbor: CBOR) -> Result<Vec<Signature>, dcbor::Error> {
    match cbor.into_case() {
        CBORCase::Array(items) => items
            .into_iter()
            .map(|c| {
                let bytes: [u8; 64] = c
                    .try_into_byte_string()?
                    .as_slice()
                    .try_into()
                    .map_err(|_| dcbor::Error::WrongType)?;
                Signature::from_bytes(bytes).map_err(|_| dcbor::Error::WrongType)
            })
            .collect(),
        _ => Err(dcbor::Error::WrongType),
    }
}

rrn_reason::reasons! {
    CharterError = "governance.charter";
    coded {
        NonFounderSigner => "non_founder_signer",
        BadSignature => "bad_signature",
        AlreadySigned => "already_signed",
    }
    wraps { Emergency }
    internal { Storage }
    unassigned {
        NoFounders, DuplicateFounder, BadLineage, ParameterOutOfRange, BadCommunityName, Signatures,
        BelowThreshold, FrozenByEmergency,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::serialize::to_canonical_bytes;

    /// A fixed admission time for appends whose exact value the test ignores
    /// (ADR-0022: `created_at` is station-local metadata; nothing here reads it).
    const NOW: i64 = 1_700_000_000;

    fn founder_keys(n: usize) -> Vec<Keypair> {
        (0..n).map(|_| Keypair::generate()).collect()
    }

    fn params_for(founders: &[Keypair]) -> CharterParams {
        CharterParams {
            version: 1,
            community_id: "rrn-testville".into(),
            founding_principles: vec!["mutual credit".into(), "one member one vote".into()],
            rights_floor: vec!["exit".into()],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            founders: founders
                .iter()
                .map(|kp| Address::from_public_key(kp.public_key()))
                .collect(),
            created_at: 1_700_000_000,
            previous_hash: None,
        }
    }

    fn fresh_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        rrn_storage::migrations::run(&db).unwrap();
        db
    }

    /// The genesis root is the *first* threshold-clearing founder charter: a later
    /// founder charter, however it reached the log, re-roots `founder_charter`
    /// but never `root_founder_charter` — so it cannot mint new roots of trust
    /// (ADR-0038 §1). The batch door lands the same append as the plain one.
    #[test]
    fn the_root_founder_charter_is_the_first_to_clear_its_threshold() {
        let db = fresh_db();
        let station = Keypair::generate();
        assert!(root_founder_charter(&db).unwrap().is_none());

        let first = founder_keys(2);
        let v1 = create_charter(params_for(&first), &first).unwrap();
        let log = AppendLog::new(&db);
        let mut batch = log.begin_batch().unwrap();
        store_charter_in(&mut batch, &db, &station, v1.clone(), 100).unwrap();
        batch.commit().unwrap();

        let second = founder_keys(2);
        let mut params = params_for(&second);
        params.version = 2;
        params.previous_hash = Some(v1.charter_hash());
        let v2 = create_charter(params, &second).unwrap();
        store_charter(&mut AppendLog::new(&db), &db, &station, v2.clone(), 200).unwrap();

        assert_eq!(
            root_founder_charter(&db).unwrap().unwrap().charter_hash(),
            v1.charter_hash()
        );
        assert_eq!(
            founder_charter(&db).unwrap().unwrap().charter_hash(),
            v2.charter_hash()
        );
    }

    #[test]
    fn threshold_is_ceil_three_quarters() {
        assert_eq!(founder_threshold(0), 0);
        assert_eq!(founder_threshold(1), 1);
        assert_eq!(founder_threshold(2), 2); // ceil(1.5)
        assert_eq!(founder_threshold(3), 3); // ceil(2.25)
        assert_eq!(founder_threshold(4), 3); // ceil(3.0)
        assert_eq!(founder_threshold(5), 4); // ceil(3.75)
        assert_eq!(founder_threshold(8), 6);
    }

    #[test]
    fn four_founders_three_sign_is_valid() {
        let founders = founder_keys(4);
        let signed = create_charter(params_for(&founders), &founders[..3]).unwrap();
        assert!(signed.verify_founders().is_ok());
    }

    #[test]
    fn four_founders_two_sign_is_below_threshold() {
        let founders = founder_keys(4);
        let signed = create_charter(params_for(&founders), &founders[..2]).unwrap();
        assert!(matches!(
            signed.verify_founders(),
            Err(CharterError::BelowThreshold {
                valid: 2,
                required: 3,
                founders: 4,
            })
        ));
    }

    /// Signs a Charter body the way a remote founder (a phone) does: over the
    /// body's canonical bytes, handing back only the `(pubkey, signature)` pair.
    fn remote_sign(signed: &SignedCharter, founder: &Keypair) -> Signature {
        let bytes = to_canonical_bytes(signed.charter().clone());
        founder.sign(&bytes)
    }

    #[test]
    fn remote_signatures_accumulate_to_threshold() {
        let founders = founder_keys(4);
        // The coordinator (founder 0) begins with only its own signature — below
        // the 3-of-4 bar.
        let mut signed = create_charter(params_for(&founders), &founders[..1]).unwrap();
        assert!(signed.verify_founders().is_err());
        assert_eq!(signed.signed_founders().len(), 1);

        // Two more founders sign remotely; now 3 of 4 → authorized.
        let sig1 = remote_sign(&signed, &founders[1]);
        signed
            .add_remote_signature(founders[1].public_key(), sig1)
            .unwrap();
        let sig2 = remote_sign(&signed, &founders[2]);
        signed
            .add_remote_signature(founders[2].public_key(), sig2)
            .unwrap();

        assert_eq!(signed.signed_founders().len(), 3);
        assert!(signed.verify_founders().is_ok());
    }

    #[test]
    fn remote_signature_from_a_non_founder_is_rejected() {
        let founders = founder_keys(4);
        let mut signed = create_charter(params_for(&founders), &founders[..1]).unwrap();
        let outsider = Keypair::generate();
        let sig = remote_sign(&signed, &outsider);
        assert!(matches!(
            signed.add_remote_signature(outsider.public_key(), sig),
            Err(CharterError::NonFounderSigner)
        ));
    }

    #[test]
    fn a_signature_that_does_not_verify_is_rejected() {
        let founders = founder_keys(4);
        let mut signed = create_charter(params_for(&founders), &founders[..1]).unwrap();
        // Founder 1's key, but a signature over the *wrong* bytes.
        let bogus = founders[1].sign(b"not the charter body");
        assert!(matches!(
            signed.add_remote_signature(founders[1].public_key(), bogus),
            Err(CharterError::BadSignature)
        ));
    }

    #[test]
    fn the_same_founder_cannot_sign_twice() {
        let founders = founder_keys(4);
        let mut signed = create_charter(params_for(&founders), &founders[..1]).unwrap();
        let sig = remote_sign(&signed, &founders[1]);
        signed
            .add_remote_signature(founders[1].public_key(), sig)
            .unwrap();
        let again = remote_sign(&signed, &founders[1]);
        assert!(matches!(
            signed.add_remote_signature(founders[1].public_key(), again),
            Err(CharterError::AlreadySigned)
        ));
    }

    #[test]
    fn pending_charter_is_not_genesis_until_it_clears_the_threshold() {
        let db = fresh_db();
        let founders = founder_keys(4);
        let coordinator = &founders[0];

        // Begin: the coordinator's signature only, appended as a pending charter.
        let mut signed = create_charter(params_for(&founders), &founders[..1]).unwrap();
        let mut log = AppendLog::new(&db);
        store_pending_charter(&mut log, &db, coordinator, signed.clone(), NOW).unwrap();
        // Latest sees the pending one; founder_charter (threshold-gated) does not.
        assert!(latest_charter(&db).unwrap().is_some());
        assert!(latest_charter(&db)
            .unwrap()
            .unwrap()
            .verify_founders()
            .is_err());
        assert!(founder_charter(&db).unwrap().is_none());

        // Collect two more signatures and append the now-authorized charter.
        for f in &founders[1..3] {
            let sig = remote_sign(&signed, f);
            signed.add_remote_signature(f.public_key(), sig).unwrap();
        }
        let mut log = AppendLog::new(&db);
        store_charter(&mut log, &db, coordinator, signed, NOW).unwrap();
        // Now it is the community's genesis root.
        assert!(founder_charter(&db).unwrap().is_some());
    }

    #[test]
    fn charter_hash_is_stable_across_runs_and_signer_sets() {
        let founders = founder_keys(4);
        let params = params_for(&founders);
        // Same body, signed by different founder subsets → identical body hash.
        let a = create_charter(params.clone(), &founders[..3]).unwrap();
        let b = create_charter(params.clone(), &founders[..4]).unwrap();
        assert_eq!(a.charter_hash(), b.charter_hash());
        // And stable against a fresh construction of the same params.
        let c = create_charter(params, &founders[..3]).unwrap();
        assert_eq!(a.charter_hash(), c.charter_hash());
    }

    #[test]
    fn a_non_founder_signature_does_not_count() {
        let founders = founder_keys(4);
        let mut signed = create_charter(params_for(&founders), &founders[..2]).unwrap();
        // A valid signature from an outsider must not push it over the threshold.
        signed.0.add_signature(&Keypair::generate());
        assert!(matches!(
            signed.verify_founders(),
            Err(CharterError::BelowThreshold { valid: 2, .. })
        ));
    }

    #[test]
    fn create_rejects_empty_and_duplicate_founders_and_outsiders() {
        let founders = founder_keys(3);
        let mut empty = params_for(&founders);
        empty.founders.clear();
        assert!(matches!(
            create_charter(empty, &founders),
            Err(CharterError::NoFounders)
        ));

        let mut dup = params_for(&founders);
        dup.founders.push(dup.founders[0]);
        assert!(matches!(
            create_charter(dup, &founders),
            Err(CharterError::DuplicateFounder)
        ));

        let outsider = Keypair::generate();
        assert!(matches!(
            create_charter(params_for(&founders), &[outsider]),
            Err(CharterError::NonFounderSigner)
        ));
    }

    #[test]
    fn charter_validate_bounds_every_parameter() {
        let founders = founder_keys(3);
        let base = || {
            create_charter(params_for(&founders), &founders)
                .unwrap()
                .charter()
                .clone()
        };
        base().validate().unwrap();

        type Setter = fn(&mut Charter, u8);
        let bounded: [(&str, Setter, u8, u8); 9] = [
            (
                "statute_quorum_pct",
                |c, v| c.governance_structure.statute_quorum_pct = v,
                1,
                100,
            ),
            (
                "charter_quorum_pct",
                |c, v| c.amendment_rules.charter_quorum_pct = v,
                1,
                100,
            ),
            (
                "statute_approval_pct",
                |c, v| c.governance_structure.statute_approval_pct = v,
                50,
                100,
            ),
            (
                "charter_approval_pct",
                |c, v| c.amendment_rules.charter_approval_pct = v,
                50,
                100,
            ),
            (
                "deliberation_window_days",
                |c, v| c.governance_structure.deliberation_window_days = v,
                1,
                255,
            ),
            (
                "charter_deliberation_window_days",
                |c, v| c.amendment_rules.charter_deliberation_window_days = v,
                1,
                255,
            ),
            (
                "emergency_threshold_pct",
                |c, v| c.governance_structure.emergency_threshold_pct = v,
                0,
                100,
            ),
            (
                "emergency_declaration_pct",
                |c, v| c.governance_structure.emergency_declaration_pct = v,
                0,
                100,
            ),
            (
                "emergency_quorum_pct",
                |c, v| c.governance_structure.emergency_quorum_pct = v,
                0,
                100,
            ),
        ];
        for (name, set, min, max) in bounded {
            for ok in [min, max] {
                let mut c = base();
                set(&mut c, ok);
                assert!(c.validate().is_ok(), "{name} = {ok} is in range");
            }
            let outside = [min.checked_sub(1), max.checked_add(1)];
            for bad in outside.into_iter().flatten() {
                let mut c = base();
                set(&mut c, bad);
                assert!(
                    matches!(
                        c.validate(),
                        Err(CharterError::ParameterOutOfRange { field, value, min: lo, max: hi })
                            if field == name && value == i64::from(bad)
                                && lo == i64::from(min) && hi == i64::from(max)
                    ),
                    "{name} = {bad} is refused"
                );
            }
        }

        let mut c = base();
        c.governance_structure.implementation_delay_days = 0;
        c.governance_structure.emergency_window_secs = 0;
        c.governance_structure.max_consecutive_renewals = u32::MAX;
        c.validate().unwrap();

        let mut c = base();
        c.founders.clear();
        assert!(matches!(c.validate(), Err(CharterError::NoFounders)));
        let mut c = base();
        c.founders.push(c.founders[0]);
        assert!(matches!(c.validate(), Err(CharterError::DuplicateFounder)));

        let mut c = base();
        c.previous_hash = Some(Hash::of(b"a predecessor"));
        assert!(matches!(
            c.validate(),
            Err(CharterError::BadLineage {
                version: 1,
                has_previous: true
            })
        ));
        let mut c = base();
        c.version = 2;
        assert!(matches!(
            c.validate(),
            Err(CharterError::BadLineage {
                version: 2,
                has_previous: false
            })
        ));
        let mut c = base();
        c.version = 0;
        c.previous_hash = Some(Hash::of(b"a predecessor"));
        assert!(matches!(
            c.validate(),
            Err(CharterError::BadLineage {
                version: 0,
                has_previous: true
            })
        ));

        let mut params = params_for(&founders);
        params.governance_structure.statute_approval_pct = 49;
        assert!(matches!(
            create_charter(params, &founders),
            Err(CharterError::ParameterOutOfRange {
                field: "statute_approval_pct",
                ..
            })
        ));
    }

    #[test]
    fn signed_charter_cbor_roundtrips() {
        let founders = founder_keys(4);
        let signed = create_charter(params_for(&founders), &founders[..3]).unwrap();
        let bytes = to_canonical_bytes(signed.clone());
        let back = from_canonical_bytes::<SignedCharter>(&bytes).unwrap();
        assert_eq!(signed, back);
        assert_eq!(signed.charter_hash(), back.charter_hash());
        assert!(back.verify_founders().is_ok());
    }

    #[test]
    fn store_then_read_founder_charter() {
        let db = fresh_db();
        let founders = founder_keys(4);
        let signed = create_charter(params_for(&founders), &founders[..3]).unwrap();
        let want_hash = signed.charter_hash();
        {
            let mut log = AppendLog::new(&db);
            store_charter(&mut log, &db, &founders[0], signed, NOW).unwrap();
        }
        let current = founder_charter(&db)
            .unwrap()
            .expect("a charter is published");
        assert_eq!(current.charter_hash(), want_hash);
        assert_eq!(founder_charter_hash(&db).unwrap(), Some(want_hash));
    }

    #[test]
    fn higher_version_supersedes() {
        let db = fresh_db();
        let founders = founder_keys(4);
        let v1 = create_charter(params_for(&founders), &founders[..3]).unwrap();

        let mut p2 = params_for(&founders);
        p2.version = 2;
        p2.previous_hash = Some(v1.charter_hash());
        let v2 = create_charter(p2, &founders[..4]).unwrap();
        let v2_hash = v2.charter_hash();

        let mut log = AppendLog::new(&db);
        store_charter(&mut log, &db, &founders[0], v1, NOW).unwrap();
        store_charter(&mut log, &db, &founders[1], v2, NOW).unwrap();

        let current = founder_charter(&db).unwrap().unwrap();
        assert_eq!(current.charter().version, 2);
        assert_eq!(current.charter_hash(), v2_hash);
    }

    #[test]
    fn store_rejects_under_signed_charter() {
        let db = fresh_db();
        let founders = founder_keys(4);
        let under = create_charter(params_for(&founders), &founders[..2]).unwrap();
        let mut log = AppendLog::new(&db);
        assert!(matches!(
            store_charter(&mut log, &db, &founders[0], under, NOW),
            Err(CharterError::BelowThreshold { .. })
        ));
        // Nothing was written.
        assert!(founder_charter(&db).unwrap().is_none());
    }

    #[test]
    fn no_charter_yet_reads_as_none() {
        let db = fresh_db();
        assert!(founder_charter(&db).unwrap().is_none());
        assert!(founder_charter_hash(&db).unwrap().is_none());
    }

    #[test]
    fn emergency_params_are_additive_default_charter_bytes_unchanged() {
        // A default charter OMITS every emergency key, so a pre-emergency
        // (Phase-1) charter — which never carried them — decodes and hashes
        // identically under this encoder; the `charter_hash` does not move on
        // upgrade (ADR-0010 additive-field discipline).
        let gov = GovernanceStructure::default();
        let cbor = CBOR::from(gov.clone());
        let CBORCase::Map(map) = cbor.clone().into_case() else {
            panic!("map");
        };
        for key in [
            "emergency_window_secs",
            "emergency_declaration_pct",
            "emergency_quorum_pct",
            "max_consecutive_renewals",
        ] {
            assert!(
                map.get::<&str, CBOR>(key).is_none(),
                "{key} must be omitted"
            );
        }
        let back: GovernanceStructure = cbor.try_into().unwrap();
        assert_eq!(gov, back);

        // Customising one parameter carries just that key and changes the bytes.
        let custom = GovernanceStructure {
            emergency_window_secs: 48 * 3600,
            ..GovernanceStructure::default()
        };
        assert_ne!(to_canonical_bytes(gov), to_canonical_bytes(custom.clone()));
        let back2: GovernanceStructure =
            from_canonical_bytes(&to_canonical_bytes(custom.clone())).unwrap();
        assert_eq!(custom, back2);
    }

    #[test]
    fn a_pre_emergency_governance_map_decodes_with_defaults() {
        // A Phase-1 governance_structure map (only the original six keys) must decode
        // — not hard-fail — with the emergency parameters at their defaults.
        let mut m = Map::new();
        m.insert("voting_mechanism", VotingMechanism::Direct);
        m.insert("statute_quorum_pct", 30u64);
        m.insert("statute_approval_pct", 50u64);
        m.insert("deliberation_window_days", 7u64);
        m.insert("implementation_delay_days", 7u64);
        m.insert("emergency_threshold_pct", 67u64);
        let gov: GovernanceStructure = CBOR::from(m).try_into().unwrap();
        assert_eq!(gov, GovernanceStructure::default());
    }
}
