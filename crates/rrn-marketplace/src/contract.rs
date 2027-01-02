//! Service contracts — the recurring commitment a buyer and a provider enter
//! into when a subscription service (a weekly veg box, a monthly checkup) is
//! agreed, the step that turns a one-off [`inquiry`](crate::inquiry) into a
//! standing order.
//!
//! A one-off sale settles as a single [`TransactionProposal`](rrn_ledger::transaction::TransactionProposal)
//! the buyer signs. A subscription cannot: the buyer is not present to sign each
//! period's charge. Resolved with a *direct debit* — the buyer's one signature on
//! the [`ServiceContract`] pre-authorizes every identical period, and the station
//! executes each period's balance move directly (the ledger side is
//! [`ContractCharge`](rrn_ledger::contract)). Two record kinds
//! live on the log for one contract:
//!
//! | Kind | Payload | Signer |
//! |---|---|---|
//! | `rrn.marketplace.service_contract.v1` | [`ServiceContract`] | the buyer |
//! | `rrn.marketplace.contract_termination.v1` | [`ContractTermination`] | the buyer *or* the provider |
//!
//! # A contract names itself
//!
//! A [`ContractId`] is the Blake3 hash of the [`ServiceContract`]'s canonical
//! bytes — the same content-addressing [`Listing`](crate::listing::Listing) and
//! [`InquiryOpened`](crate::inquiry::InquiryOpened) use. The `contract_id` field
//! is not part of the hashed content, it *is* the hash of everything else; the
//! termination references that id.
//!
//! # Born from an agreed inquiry, no provider co-sign
//!
//! The provider *granting* an inquiry (an [`InquiryClosed`](crate::inquiry::InquiryClosed)
//! with an `Agreed` outcome, provider-signed) already is their signed acceptance
//! of the terms. So there is no separate provider signature on the contract: the
//! buyer signs the [`ServiceContract`] *citing that agreed inquiry*, and
//! [`append_service_contract`] refuses one whose cited inquiry is not
//! [`Agreed`](crate::inquiry::InquiryOutcome::Agreed) for exactly this
//! buyer + provider + listing, or was agreed longer ago than the buyer has to
//! sign up. The cadence (frequency, duration, notice, penalty)
//! is the *listing's* standing terms; the per-period price is the *agreement's*
//! `final_price_centi`; the contract snapshots both as its [`ContractTerms`], so a
//! contract is self-contained on the log even if the listing later changes.
//!
//! # These checks are not the last line of defence
//!
//! As everywhere in this crate, the append helpers guard the *local* write path,
//! and a replicated entry arrives through `append_raw` (gossip) without passing
//! through them. So [`scan`] re-applies the buyer's signature, the
//! agreed-inquiry provenance, the terms match and the termination entitlement
//! when it derives state, through the functions the write path also calls. Three
//! rules are the door's alone: one contract per agreement, the time to sign up,
//! and the size of the performance metrics.

use std::collections::BTreeMap;

use dcbor::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::{decode_kinded, from_canonical_bytes, to_canonical_bytes, KindedCbor};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::removal::{Removal, Removals};
use rrn_storage::log::{AppendLog, LogEntry};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::inquiry::{
    inquiry_records, InquiriesSoFar, InquiryId, InquiryOutcome, InquiryRecords, Yes,
};
use crate::listing::{
    Frequency, Listing, ListingId, RecurringTerms, MAX_CONTRACT_CHARGE_CENTI, MAX_DURATION_PERIODS,
    MAX_NOTICE_PERIOD_DAYS, MIN_CUSTOM_PERIOD_SECS,
};
use crate::Result;

/// Discriminant strings carried in the `kind` field of each record's canonical
/// CBOR, so replay can tell the record types apart unambiguously.
pub const CONTRACT_KIND: &str = "rrn.marketplace.service_contract.v1";
/// The `kind` this record names itself by.
pub const TERMINATION_KIND: &str = "rrn.marketplace.contract_termination.v1";

/// Seconds in a day — notice periods are stated in days, applied in seconds.
const SECS_PER_DAY: i64 = 86_400;

/// The content address of a contract: the Blake3 hash of its
/// [`ServiceContract`]'s canonical bytes.
#[derive(Clone, Copy, PartialEq, Eq, std::hash::Hash, Debug, Serialize, Deserialize)]
pub struct ContractId(pub Hash);

impl ContractId {
    /// The 32 raw hash bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

/// Bare hex, the form a contract id takes everywhere a person meets one — a CLI
/// argument, a wire field, an error message. `Debug` stays wrapped for panics.
impl std::fmt::Display for ContractId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

// A total order over the hash bytes, so a `ContractId` can key a `BTreeMap`
// during replay. Content, not chronology: arbitrary but identical everywhere.
impl Ord for ContractId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.to_bytes().cmp(&other.0.to_bytes())
    }
}

impl PartialOrd for ContractId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl From<ContractId> for CBOR {
    fn from(id: ContractId) -> Self {
        CBOR::to_byte_string(id.0.to_bytes())
    }
}

impl TryFrom<CBOR> for ContractId {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let bytes: [u8; 32] = cbor
            .try_into_byte_string()?
            .as_slice()
            .try_into()
            .map_err(|_| dcbor::Error::WrongType)?;
        Ok(ContractId(Hash::from_bytes(bytes)))
    }
}

/// The terms a contract commits to, snapshotted at signing so the contract is
/// self-contained even if the listing later changes.
///
/// The cadence fields ([`frequency`](Self::frequency),
/// [`duration_periods`](Self::duration_periods),
/// [`notice_period_days`](Self::notice_period_days),
/// [`early_termination_penalty_centi`](Self::early_termination_penalty_centi))
/// come from the listing's [`RecurringTerms`]; the price
/// ([`commons_per_period_centi`](Self::commons_per_period_centi)) is the agreed
/// inquiry's `final_price_centi`. [`performance_metrics`](Self::performance_metrics)
/// is free-form buyer-recorded metadata — a Phase-1 placeholder with no logic
/// behind it, since Phase 1 has no dispute system to weigh performance against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractTerms {
    /// How often a period falls due.
    pub frequency: Frequency,
    /// How many periods the commitment runs for.
    pub duration_periods: u32,
    /// The per-period charge in centicommons — the agreed inquiry's price.
    pub commons_per_period_centi: i64,
    /// Free-form metadata the buyer recorded (labels, notes). No logic reads it.
    pub performance_metrics: BTreeMap<String, String>,
    /// How much notice either side must give to end it early.
    pub notice_period_days: u32,
    /// A charge levied on the party who ends it before its natural end.
    pub early_termination_penalty_centi: i64,
}

impl ContractTerms {
    /// Whether these terms are the ones this listing + agreement dictate: the
    /// cadence must equal the listing's standing [`RecurringTerms`] and the
    /// per-period price the inquiry's agreed price.
    ///
    /// [`performance_metrics`](Self::performance_metrics) is deliberately not
    /// compared — it is the buyer's own free-form note, not a term the provider
    /// or the agreement fixes.
    fn matches(&self, recurring: &RecurringTerms, agreed_price_centi: i64) -> bool {
        self.frequency == recurring.frequency
            && self.duration_periods == recurring.duration_periods
            && self.notice_period_days == recurring.notice_period_days
            && self.early_termination_penalty_centi == recurring.early_termination_penalty_centi
            && self.commons_per_period_centi == agreed_price_centi
    }
}

impl From<ContractTerms> for CBOR {
    fn from(t: ContractTerms) -> Self {
        let mut m = Map::new();
        m.insert("frequency", t.frequency);
        m.insert("duration_periods", t.duration_periods);
        m.insert("commons_per_period_centi", t.commons_per_period_centi);
        // A nested map of the buyer's free-form notes. dcbor canonicalizes the
        // key order, so the same metadata encodes identically everywhere.
        let mut metrics = Map::new();
        for (k, v) in t.performance_metrics {
            metrics.insert(k, v);
        }
        m.insert("performance_metrics", metrics);
        m.insert("notice_period_days", t.notice_period_days);
        m.insert(
            "early_termination_penalty_centi",
            t.early_termination_penalty_centi,
        );
        m.into()
    }
}

impl TryFrom<CBOR> for ContractTerms {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        let mut performance_metrics = BTreeMap::new();
        match map
            .extract::<&str, CBOR>("performance_metrics")?
            .into_case()
        {
            CBORCase::Map(metrics) => {
                for (k, v) in metrics.iter() {
                    performance_metrics
                        .insert(k.clone().try_into_text()?, v.clone().try_into_text()?);
                }
            }
            _ => return Err(dcbor::Error::WrongType),
        }
        Ok(ContractTerms {
            frequency: map.extract::<&str, Frequency>("frequency")?,
            duration_periods: map.extract::<&str, u32>("duration_periods")?,
            commons_per_period_centi: map.extract::<&str, i64>("commons_per_period_centi")?,
            performance_metrics,
            notice_period_days: map.extract::<&str, u32>("notice_period_days")?,
            early_termination_penalty_centi: map
                .extract::<&str, i64>("early_termination_penalty_centi")?,
        })
    }
}

/// A buyer's signed commitment to a recurring service, citing the agreed inquiry
/// that authorizes it.
///
/// Content-addressed: [`contract_id`](Self::contract_id) is the hash of every
/// *other* field, so it is omitted from the CBOR and recomputed on decode, and
/// two byte-identical commitments are the same contract rather than two.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ServiceContract {
    /// Content address: Blake3 of every *other* field's canonical bytes.
    pub contract_id: ContractId,
    /// The agreed inquiry this contract is born from — the provider's grant of it
    /// is their acceptance of the terms.
    pub inquiry_id: InquiryId,
    /// The listing being subscribed to.
    pub listing_id: ListingId,
    /// The member committing. Must equal the signer of the record.
    pub buyer: Address,
    /// The provider on the other side (the listing's provider).
    pub provider: Address,
    /// The terms, snapshotted from the listing + agreement.
    pub terms: ContractTerms,
    /// Unix seconds the buyer says the contract began, from their own clock.
    /// Testimony only: scheduling runs from the contract's admission
    /// (ADR-0022, [`ContractRecords::admitted_at`]), never from this.
    pub started_at: i64,
}

impl ServiceContract {
    /// Builds a contract and computes its content-addressed
    /// [`contract_id`](Self::contract_id), refusing one that breaks its own rules.
    pub fn new(
        inquiry_id: InquiryId,
        listing_id: ListingId,
        buyer: Address,
        provider: Address,
        terms: ContractTerms,
        started_at: i64,
    ) -> std::result::Result<Self, ContractError> {
        let contract = Self::assembled(inquiry_id, listing_id, buyer, provider, terms, started_at);
        contract.validate()?;
        Ok(contract)
    }

    /// Assembles a contract and computes its id *without* validating. Private:
    /// the only unvalidated path is decoding, which is structural by design.
    fn assembled(
        inquiry_id: InquiryId,
        listing_id: ListingId,
        buyer: Address,
        provider: Address,
        terms: ContractTerms,
        started_at: i64,
    ) -> Self {
        let mut contract = Self {
            // Placeholder; overwritten immediately by `compute_id`, which hashes
            // every field *except* `contract_id`.
            contract_id: ContractId(Hash::from_bytes([0u8; 32])),
            inquiry_id,
            listing_id,
            buyer,
            provider,
            terms,
            started_at,
        };
        contract.contract_id = contract.compute_id();
        contract
    }

    /// Recomputes the content address from the current field values.
    fn compute_id(&self) -> ContractId {
        // `Into<CBOR>` omits `contract_id`, so this hashes only the content.
        ContractId(Hash::of(&to_canonical_bytes(self.clone())))
    }

    /// Checks the contract's own rules — that its terms are internally sane and
    /// inside the bounds a station-executed direct debit may carry. That they
    /// *match the listing and agreement* is the append path's, since that needs
    /// the log the contract does not carry.
    ///
    /// The cadence bounds are the listing's own ([`Listing::validate`]), re-checked
    /// here so a contract is bounded even if it cites a listing that was never
    /// validated. The per-period amount must be positive — a free recurring
    /// service needs no direct debit — and under the Tier-3 floor, because a
    /// contract charge never passes the transaction engine's tier gate.
    pub fn validate(&self) -> std::result::Result<(), ContractError> {
        let terms = &self.terms;
        if terms.duration_periods == 0 {
            return Err(ContractError::ZeroDuration);
        }
        if terms.duration_periods > MAX_DURATION_PERIODS {
            return Err(ContractError::RecurringDurationTooLong {
                periods: terms.duration_periods,
                max: MAX_DURATION_PERIODS,
            });
        }
        if matches!(terms.frequency, Frequency::Custom(0)) {
            return Err(ContractError::ZeroPeriod);
        }
        if let Frequency::Custom(secs) = terms.frequency {
            if secs < MIN_CUSTOM_PERIOD_SECS {
                return Err(ContractError::RecurringPeriodTooShort {
                    secs,
                    min: MIN_CUSTOM_PERIOD_SECS,
                });
            }
        }
        if terms.notice_period_days > MAX_NOTICE_PERIOD_DAYS {
            return Err(ContractError::RecurringNoticeTooLong {
                days: terms.notice_period_days,
                max: MAX_NOTICE_PERIOD_DAYS,
            });
        }
        if !(1..=MAX_CONTRACT_CHARGE_CENTI).contains(&terms.commons_per_period_centi) {
            return Err(ContractError::AmountOutOfRange {
                amount_centi: terms.commons_per_period_centi,
                max_centi: MAX_CONTRACT_CHARGE_CENTI,
            });
        }
        if terms.early_termination_penalty_centi < 0 {
            return Err(ContractError::NegativePenalty {
                penalty_centi: terms.early_termination_penalty_centi,
            });
        }
        if terms.early_termination_penalty_centi > MAX_CONTRACT_CHARGE_CENTI {
            return Err(ContractError::PenaltyTooLarge {
                penalty_centi: terms.early_termination_penalty_centi,
                max: MAX_CONTRACT_CHARGE_CENTI,
            });
        }
        Ok(())
    }

    /// The period length in seconds — how far apart charges fall.
    fn period_secs(&self) -> i64 {
        self.terms.frequency.period_secs()
    }
}

impl From<ServiceContract> for CBOR {
    fn from(c: ServiceContract) -> Self {
        let mut m = Map::new();
        // `contract_id` is deliberately omitted — it is the hash of these bytes.
        m.insert("kind", CONTRACT_KIND);
        m.insert("inquiry_id", c.inquiry_id);
        m.insert("listing_id", c.listing_id);
        m.insert("buyer", c.buyer);
        m.insert("provider", c.provider);
        m.insert("terms", c.terms);
        m.insert("started_at", c.started_at);
        m.into()
    }
}

impl TryFrom<CBOR> for ServiceContract {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CONTRACT_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(Self::assembled(
            map.extract::<&str, InquiryId>("inquiry_id")?,
            map.extract::<&str, ListingId>("listing_id")?,
            map.extract::<&str, Address>("buyer")?,
            map.extract::<&str, Address>("provider")?,
            map.extract::<&str, ContractTerms>("terms")?,
            map.extract::<&str, i64>("started_at")?,
        ))
    }
}

/// Which party asked to end a contract early.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminatedBy {
    /// The buyer walked away.
    Buyer,
    /// The provider ended it.
    Provider,
}

impl TerminatedBy {
    /// The wire discriminant carried in the `terminated_by` field.
    pub fn tag(self) -> &'static str {
        match self {
            TerminatedBy::Buyer => "buyer",
            TerminatedBy::Provider => "provider",
        }
    }
}

impl From<TerminatedBy> for CBOR {
    fn from(t: TerminatedBy) -> Self {
        t.tag().into()
    }
}

impl TryFrom<CBOR> for TerminatedBy {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        match cbor.try_into_text()?.as_str() {
            "buyer" => Ok(TerminatedBy::Buyer),
            "provider" => Ok(TerminatedBy::Provider),
            _ => Err(dcbor::Error::WrongType),
        }
    }
}

/// Either party's signed request to end a contract before its natural end. Takes
/// effect after the contract's notice period, or at once where the other party
/// has been put out (see [`ContractRecords::state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractTermination {
    /// The contract being ended.
    pub contract_id: ContractId,
    /// Which party asked. Must equal the signer's role.
    pub terminated_by: TerminatedBy,
    /// Unix seconds the signer says the request was made, from their own clock.
    /// Testimony only: notice runs from the termination's admission (ADR-0022,
    /// [`ContractRecords::termination_admitted_at`]), never from this.
    pub requested_at: i64,
}

impl From<ContractTermination> for CBOR {
    fn from(t: ContractTermination) -> Self {
        let mut m = Map::new();
        m.insert("kind", TERMINATION_KIND);
        m.insert("contract_id", t.contract_id);
        m.insert("terminated_by", t.terminated_by);
        m.insert("requested_at", t.requested_at);
        m.into()
    }
}

impl TryFrom<CBOR> for ContractTermination {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != TERMINATION_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(ContractTermination {
            contract_id: map.extract::<&str, ContractId>("contract_id")?,
            terminated_by: map.extract::<&str, TerminatedBy>("terminated_by")?,
            requested_at: map.extract::<&str, i64>("requested_at")?,
        })
    }
}

/// A [`ServiceContract`] signed by the buyer.
pub type SignedServiceContract = SignedPayload<ServiceContract>;
/// A [`ContractTermination`] signed by the buyer or the provider.
pub type SignedContractTermination = SignedPayload<ContractTermination>;

/// Every record on the log concerning one contract, in log order, together with
/// the listing it subscribes to.
///
/// A key exists in a [`scan`]'s result only once a valid, agreed-inquiry-backed
/// [`ServiceContract`] has been seen — so "no contract before a valid signing
/// counts" falls out of the structure, exactly as it does for
/// [`InquiryRecords`](crate::inquiry::InquiryRecords).
#[derive(Clone, Debug)]
pub struct ContractRecords {
    /// The signing record.
    pub contract: ServiceContract,
    /// The listing as it read when the cited inquiry was opened — carried so the
    /// provider and price are on hand without a second scan.
    pub listing: Listing,
    /// The termination, if one has landed: the first, which says who ended the
    /// contract early and so who owes the penalty.
    pub terminated: Option<ContractTermination>,
    /// A party ending the contract at once because the other was put out.
    pub left_at_once: Option<LeftAtOnce>,
    /// Why the buyer is put out, as of the end of the log read.
    pub buyer_removal: Option<Removal>,
    /// Why the provider is put out, as of the end of the log read.
    pub provider_removal: Option<Removal>,
    /// When the station admitted the contract — the log entry's `created_at`.
    /// The schedule's anchor: period 0 falls due here (ADR-0022).
    pub admitted_at: i64,
    /// When the station admitted the termination, set together with
    /// [`terminated`](Self::terminated). The notice window runs from here.
    pub termination_admitted_at: Option<i64>,
    /// The termination's log position, set together with
    /// [`terminated`](Self::terminated).
    pub termination_seq: Option<u64>,
}

impl ContractRecords {
    fn new(contract: ServiceContract, listing: Listing, admitted_at: i64) -> Self {
        Self {
            contract,
            listing,
            terminated: None,
            left_at_once: None,
            buyer_removal: None,
            provider_removal: None,
            admitted_at,
            termination_admitted_at: None,
            termination_seq: None,
        }
    }

    /// The buyer.
    pub fn buyer(&self) -> Address {
        self.contract.buyer
    }

    /// The provider.
    pub fn provider(&self) -> Address {
        self.contract.provider
    }

    /// The total number of periods the contract runs for.
    pub fn total_periods(&self) -> u32 {
        self.contract.terms.duration_periods
    }

    /// When period `index` (0-based) falls due — `admitted_at + index * period`.
    /// Period 0 is due at admission, so the first charge is taken up front. The
    /// buyer's `started_at` enters no arithmetic (ADR-0022). Saturating, so no
    /// index or period can overflow it.
    pub fn period_due_at(&self, index: u32) -> i64 {
        self.admitted_at
            .saturating_add(i64::from(index).saturating_mul(self.contract.period_secs()))
    }

    /// When the contract would end of its own accord, had no one terminated it —
    /// the moment after the last period.
    fn natural_end_at(&self) -> i64 {
        self.period_due_at(self.total_periods())
    }

    /// Takes who is put out from `removals`, as of the position it has reached.
    fn note_removals(&mut self, removals: &Removals) {
        self.buyer_removal = removals.of(&self.contract.buyer);
        self.provider_removal = removals.of(&self.contract.provider);
    }

    /// Why `viewer` may end the contract at once with no fee at `now`: a party
    /// who is not put out, of a contract with one who is, that a termination has
    /// not already ended (ADR-0010, Clarification 2027-01-01).
    pub fn may_leave_at_once(&self, viewer: Address, now: i64) -> Option<Removal> {
        let (own, other) = if viewer == self.buyer() {
            (self.buyer_removal, self.provider_removal)
        } else if viewer == self.provider() {
            (self.provider_removal, self.buyer_removal)
        } else {
            return None;
        };
        let over = self.left_at_once.is_some()
            || self
                .termination_effective_at()
                .is_some_and(|effective_at| effective_at <= now);
        other.filter(|_| own.is_none() && !over)
    }

    /// When a termination takes effect: its admission plus the notice period, or
    /// the admission of a party's leaving at once. `None` if no termination has
    /// landed. The signer's `requested_at` enters no arithmetic (ADR-0022).
    pub fn termination_effective_at(&self) -> Option<i64> {
        match self.left_at_once {
            Some(left) => Some(left.admitted_at),
            None => self.notice_ends_at(),
        }
    }

    /// When the notice given by the first termination runs out.
    fn notice_ends_at(&self) -> Option<i64> {
        self.termination_admitted_at.map(|admitted_at| {
            admitted_at.saturating_add(
                i64::from(self.contract.terms.notice_period_days).saturating_mul(SECS_PER_DAY),
            )
        })
    }

    /// The next period the station's charge sweep should bill, given how many
    /// have already been charged, or `None` if none is due at `now`.
    ///
    /// The sweep hands in `periods_charged` — the count of periods already
    /// billed, which lives in the ledger, not here — so this
    /// crate performs no ledger lookup, exactly as the inquiry gate takes the
    /// buyer's reputation as an input rather than reading it. A period is billable
    /// when it is due, still within the commitment's duration, and (if the
    /// contract is terminating) falls on or before the notice window closes:
    /// charges run *through* the notice window, then stop.
    pub fn next_due_charge(&self, now: i64, periods_charged: u32) -> Option<u32> {
        if periods_charged >= self.total_periods() {
            return None;
        }
        let index = periods_charged;
        let due_at = self.period_due_at(index);
        if now < due_at {
            return None;
        }
        if let Some(effective_at) = self.termination_effective_at() {
            if due_at > effective_at {
                return None;
            }
        }
        Some(index)
    }

    /// Whether a termination ended the contract before its natural end — the
    /// condition under which the [`early_termination_penalty_centi`](ContractTerms::early_termination_penalty_centi)
    /// applies. `false` when no termination has landed.
    pub fn is_early_termination(&self) -> bool {
        self.termination_effective_at()
            .is_some_and(|effective_at| effective_at < self.natural_end_at())
    }

    /// Whether no early-termination penalty is levied: the side that would owe it
    /// left a put-out member at once; or a put-out member's notice ran until the
    /// last period fell due, so owed none before the other side left; or it is
    /// the provider and ended a contract in arrears (ADR-0010 Clarification
    /// 2026-12-07).
    ///
    /// In arrears means a period was due and uncharged when the termination was
    /// admitted. The caller counts `charges_before_termination`, the real periods
    /// charged at log positions before [`termination_seq`](Self::termination_seq).
    pub fn penalty_waived(&self, charges_before_termination: u32) -> bool {
        match (self.terminated, self.termination_admitted_at) {
            (Some(term), Some(admitted_at)) => {
                let last_due = self.period_due_at(self.total_periods().saturating_sub(1));
                let notice_owed_none = self.notice_ends_at().is_some_and(|at| at >= last_due);
                self.left_at_once
                    .is_some_and(|left| left.by == term.terminated_by || notice_owed_none)
                    || (term.terminated_by == TerminatedBy::Provider
                        && self
                            .next_due_charge(admitted_at, charges_before_termination)
                            .is_some())
            }
            _ => false,
        }
    }

    /// Where the contract stands at `now`, given how many periods the ledger has
    /// charged so far.
    ///
    /// A contract that has been charged its full [`duration`](ContractRecords::total_periods)
    /// reads [`Ended`](ContractState::Ended) with [`Completed`](EndReason::Completed)
    /// even if a stray termination also landed — a commitment that ran its course
    /// is done, and the termination is moot.
    pub fn state(&self, now: i64, periods_charged: u32) -> ContractState {
        if periods_charged >= self.total_periods() {
            return ContractState::Ended {
                reason: EndReason::Completed,
                at: self.natural_end_at(),
            };
        }
        if let (Some(term), Some(effective_at)) = (self.terminated, self.termination_effective_at())
        {
            if now < effective_at {
                return ContractState::Terminating {
                    effective_at,
                    periods_charged,
                };
            }
            return ContractState::Ended {
                reason: EndReason::Terminated {
                    by: term.terminated_by,
                    early: self.is_early_termination(),
                },
                at: effective_at,
            };
        }
        ContractState::Active {
            next_charge_due: self.period_due_at(periods_charged),
            periods_charged,
            periods_remaining: self.total_periods().saturating_sub(periods_charged),
        }
    }
}

/// Why a contract ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndReason {
    /// It ran its full duration — every period was charged.
    Completed,
    /// A party terminated it.
    Terminated {
        /// Which party asked.
        by: TerminatedBy,
        /// Whether it ended before its natural end (so the penalty applies,
        /// unless [`ContractRecords::penalty_waived`]).
        early: bool,
    },
}

/// Where a contract stands, derived by replaying the log against the ledger's
/// charge count. A computed view, never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractState {
    /// Live and billing: the station charges each period as it falls due.
    Active {
        /// When the next unbilled period falls due.
        next_charge_due: i64,
        /// How many periods have been charged.
        periods_charged: u32,
        /// How many periods are still to run.
        periods_remaining: u32,
    },
    /// A termination has landed but its notice window has not closed yet: the
    /// contract keeps billing through the window, then ends.
    Terminating {
        /// When the termination takes effect.
        effective_at: i64,
        /// How many periods have been charged so far.
        periods_charged: u32,
    },
    /// Ended for good. Terminal.
    Ended {
        /// Why it ended.
        reason: EndReason,
        /// When, from the relevant clock.
        at: i64,
    },
}

impl ContractState {
    /// The wire name of the state.
    pub fn tag(&self) -> &'static str {
        match self {
            ContractState::Active { .. } => "active",
            ContractState::Terminating { .. } => "terminating",
            ContractState::Ended { .. } => "ended",
        }
    }

    /// Whether the contract is still live (billing or in its notice window).
    pub fn is_live(&self) -> bool {
        matches!(
            self,
            ContractState::Active { .. } | ContractState::Terminating { .. }
        )
    }
}

/// A termination by a party whose other side had been put out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeftAtOnce {
    /// The side that left.
    pub by: TerminatedBy,
    /// When the station admitted it, which is when the contract ended.
    pub admitted_at: i64,
    /// The log position of the termination it left by. Not
    /// [`ContractRecords::termination_seq`] when a notice was already running.
    pub seq: u64,
}

/// Which contracts a scan collects.
enum Scope<'a> {
    /// Just this one.
    One(&'a ContractId),
    /// Every contract on the log.
    All,
}

impl Scope<'_> {
    fn wants(&self, id: &ContractId) -> bool {
        match self {
            Scope::One(wanted) => *wanted == id,
            Scope::All => true,
        }
    }
}

/// Whether this signer may terminate the contract with this claim: the buyer may
/// terminate as the buyer, the provider as the provider — and the record's own
/// `terminated_by` must agree with who actually signed.
fn terminator_entitled(
    term: &ContractTermination,
    signer: &Address,
    contract: &ServiceContract,
) -> bool {
    match term.terminated_by {
        TerminatedBy::Buyer => *signer == contract.buyer,
        TerminatedBy::Provider => *signer == contract.provider,
    }
}

/// Checks a signed contract against the inquiry it cites (`None` when the log
/// holds no qualifying open for it), returning the listing it subscribes to when
/// it holds up: the signer is the buyer, the cited inquiry is `Agreed` for
/// exactly this buyer + provider + listing, the listing is recurring, and the
/// terms match the listing's cadence and the agreement's price.
///
/// The one function the write path and replay both run, so they reach the same
/// verdict by construction. The one-contract-per-agreement rule is *not* here:
/// only [`check_service_contract`] applies it.
pub(crate) fn check_contract(
    contract: &ServiceContract,
    signer: &Address,
    inquiry: Option<&InquiryRecords>,
) -> std::result::Result<Listing, ContractError> {
    if *signer != contract.buyer {
        return Err(ContractError::SignerNotBuyer {
            signer: *signer,
            buyer: contract.buyer,
        });
    }
    contract.validate()?;

    let inquiry = inquiry
        .filter(|inquiry| inquiry.has_party(signer))
        .ok_or(ContractError::UnknownInquiry(contract.inquiry_id))?;

    // The provider's grant of the inquiry is their acceptance; without it there
    // is no agreement for the buyer to commit to.
    let Some(closed) = &inquiry.closed else {
        return Err(ContractError::InquiryNotAgreed {
            inquiry_id: contract.inquiry_id,
        });
    };
    let InquiryOutcome::Agreed { final_price_centi } = closed.outcome else {
        return Err(ContractError::InquiryNotAgreed {
            inquiry_id: contract.inquiry_id,
        });
    };

    if inquiry.buyer() != contract.buyer || inquiry.provider() != contract.provider {
        return Err(ContractError::PartyMismatch(Box::new(PartyMismatch {
            contract_buyer: contract.buyer,
            contract_provider: contract.provider,
            inquiry_buyer: inquiry.buyer(),
            inquiry_provider: inquiry.provider(),
        })));
    }
    if inquiry.listing.id != contract.listing_id {
        return Err(ContractError::ListingMismatch {
            contract: contract.listing_id,
            inquiry: inquiry.listing.id,
        });
    }

    let Some(recurring) = inquiry.listing.recurring else {
        return Err(ContractError::ListingNotRecurring(contract.listing_id));
    };
    if !contract.terms.matches(&recurring, final_price_centi) {
        return Err(ContractError::TermsMismatch {
            contract_id: contract.contract_id,
        });
    }

    Ok(inquiry.listing.clone())
}

/// Collects the records for every contract in `scope` in one pass over the log.
///
/// A contract is judged by the inquiry it cites as that stood at the contract's
/// own position.
fn scan(
    log: &AppendLog,
    scope: Scope<'_>,
    station: &PublicKey,
) -> Result<BTreeMap<ContractId, ContractRecords>> {
    let mut found: BTreeMap<ContractId, ContractRecords> = BTreeMap::new();
    // Without a contract there is nothing to judge, and no inquiry worth reading.
    if log.iter_kinds(1, &[CONTRACT_KIND]).next().is_none() {
        return Ok(found);
    }
    let mut inquiries = InquiriesSoFar::all();
    let mut removals = Removals::new(station);
    let kinds = [
        &InquiriesSoFar::KINDS[..],
        &[TERMINATION_KIND],
        &Removals::KINDS[..],
    ]
    .concat();

    for entry in log.iter_kinds(1, &kinds) {
        let entry = entry?;
        let Ok(KindedCbor {
            kind: Some(kind),
            cbor,
        }) = decode_kinded(&entry.payload.bytes)
        else {
            continue;
        };
        let signer = Address::from_public_key(entry.payload.signer);

        match kind.as_str() {
            CONTRACT_KIND => {
                let Ok(contract) = ServiceContract::try_from(cbor) else {
                    continue;
                };
                // Every contract uses up its yes, whichever one is asked for.
                let Some(listing) = inquiries.sign_up(&contract, &signer) else {
                    continue;
                };
                if scope.wants(&contract.contract_id) {
                    // First valid signing wins; a duplicate id is the same contract
                    // stated twice, and `append_service_contract` refuses one.
                    found.entry(contract.contract_id).or_insert_with(|| {
                        ContractRecords::new(contract, listing, entry.created_at)
                    });
                }
            }
            TERMINATION_KIND => {
                let Ok(term) = ContractTermination::try_from(cbor) else {
                    continue;
                };
                let Some(records) = found.get_mut(&term.contract_id) else {
                    continue;
                };
                if !terminator_entitled(&term, &signer, &records.contract) {
                    continue;
                }
                records.note_removals(&removals);
                let at_once = records
                    .may_leave_at_once(signer, entry.created_at)
                    .map(|_| LeftAtOnce {
                        by: term.terminated_by,
                        admitted_at: entry.created_at,
                        seq: entry.seq,
                    });
                if records.terminated.is_none() {
                    records.terminated = Some(term);
                    records.left_at_once = at_once;
                    records.termination_admitted_at = Some(entry.created_at);
                    records.termination_seq = Some(entry.seq);
                } else if at_once.is_some() {
                    // A second termination counts only to cut a notice short.
                    records.left_at_once = at_once;
                }
            }
            kind if Removals::KINDS.contains(&kind) => removals.fold(&entry),
            _ => inquiries.fold(&kind, cbor, &signer, station, entry.created_at),
        }
    }
    for records in found.values_mut() {
        records.note_removals(&removals);
    }
    Ok(found)
}

/// Collects every record for `contract_id` in one pass, or `None` if this log has
/// no valid signing for it.
pub fn contract_records(
    log: &AppendLog,
    contract_id: &ContractId,
    station: &PublicKey,
) -> Result<Option<ContractRecords>> {
    Ok(scan(log, Scope::One(contract_id), station)?.remove(contract_id))
}

/// Every contract this log has seen, keyed by content address. What the station's
/// read views and its charge sweep replay from.
pub fn all_contract_records(
    log: &AppendLog,
    station: &PublicKey,
) -> Result<BTreeMap<ContractId, ContractRecords>> {
    scan(log, Scope::All, station)
}

/// Which contract a log payload concerns, or `None` for a payload that is not one
/// of the two contract kinds. For a caller maintaining a derived view
/// incrementally; see [`crate::lifecycle::touched_listing`] on why the kind
/// mapping lives in this crate.
pub fn touched_contract(payload_bytes: &[u8]) -> Option<ContractId> {
    if let Ok(contract) = from_canonical_bytes::<ServiceContract>(payload_bytes) {
        return Some(contract.contract_id);
    }
    if let Ok(term) = from_canonical_bytes::<ContractTermination>(payload_bytes) {
        return Some(term.contract_id);
    }
    None
}

/// The most performance metrics a contract may be admitted with.
pub const MAX_PERFORMANCE_METRICS: usize = 16;

/// The longest metric key a contract may be admitted with, in bytes.
pub const MAX_METRIC_KEY_BYTES: usize = 64;

/// The longest metric value a contract may be admitted with, in bytes.
pub const MAX_METRIC_VALUE_BYTES: usize = 256;

fn check_admission_metrics_size(
    metrics: &BTreeMap<String, String>,
) -> std::result::Result<(), ContractError> {
    let fits = metrics.len() <= MAX_PERFORMANCE_METRICS
        && metrics.iter().all(|(key, value)| {
            key.len() <= MAX_METRIC_KEY_BYTES && value.len() <= MAX_METRIC_VALUE_BYTES
        });
    if fits {
        Ok(())
    } else {
        Err(ContractError::MetricsTooLarge)
    }
}

/// Signs a buyer up to a recurring service: appends the buyer's signed
/// [`ServiceContract`] once [`check_service_contract`] passes it.
pub fn append_service_contract(
    log: &mut AppendLog,
    signed: SignedServiceContract,
    station: &PublicKey,
    now: i64,
) -> Result<LogEntry> {
    check_service_contract(log, &signed, station, now)?;
    Ok(log.append(signed, now)?)
}

/// The admission check [`append_service_contract`] runs, without the append: the
/// contract is born from a matching agreed inquiry.
///
/// Rejects a contract whose signer is not its buyer, one that breaks its own
/// rules, one whose cited inquiry is not `Agreed` for this buyer + provider +
/// listing, one whose listing is not recurring, one whose terms do not match the
/// listing and agreement, performance metrics over their size limits, a second
/// contract over an inquiry already committed, and one admitted after the time
/// to sign up ([`SIGN_UP_WINDOW_SECS`](crate::inquiry::SIGN_UP_WINDOW_SECS)) has
/// passed. Those last three are asked here alone, never on replay.
pub fn check_service_contract(
    log: &AppendLog,
    signed: &SignedServiceContract,
    station: &PublicKey,
    now: i64,
) -> Result<()> {
    let contract = &signed.payload;
    let signer = Address::from_public_key(signed.signer);
    let cited = inquiry_records(log, &contract.inquiry_id, station)
        .ok()
        .flatten();
    check_contract(contract, &signer, cited.as_ref())?;
    check_admission_metrics_size(&contract.terms.performance_metrics)?;
    if let Some(cited) = &cited {
        if cited.yes == Some(Yes::SignedUp) {
            return Err(ContractError::AlreadyContracted {
                inquiry_id: contract.inquiry_id,
            }
            .into());
        }
        // The time the log will stamp on this contract (ADR-0022).
        let admitted_at = log.tail()?.map_or(now, |tail| now.max(tail.created_at));
        if cited.sign_up_by().is_some_and(|by| admitted_at > by) {
            return Err(ContractError::AgreementLapsed {
                inquiry_id: contract.inquiry_id,
            }
            .into());
        }
    }
    Ok(())
}

/// Ends a contract early, signed by the buyer or the provider. Takes effect after
/// the contract's notice period, or at once where the other party has been put
/// out; the charge sweep bills up to then and applies any penalty.
///
/// `station` is passed to read the contract's history, not to authorize the
/// termination — either party may.
pub fn append_contract_termination(
    log: &mut AppendLog,
    signed: SignedContractTermination,
    station: &PublicKey,
    now: i64,
) -> Result<LogEntry> {
    check_contract_termination(log, &signed, station, now)?;
    Ok(log.append(signed, now)?)
}

/// The admission check [`append_contract_termination`] runs, without the append:
/// the contract exists, the signer is the party the termination names, and there
/// is no termination yet or the signer may now leave at once. Returns the
/// contract's records when all three hold. To anyone but its two parties the
/// contract does not exist.
pub fn check_contract_termination(
    log: &AppendLog,
    signed: &SignedContractTermination,
    station: &PublicKey,
    now: i64,
) -> Result<ContractRecords> {
    let term = &signed.payload;
    let signer = Address::from_public_key(signed.signer);

    let Some(records) = contract_records(log, &term.contract_id, station)?
        .filter(|records| signer == records.buyer() || signer == records.provider())
    else {
        return Err(ContractError::UnknownContract(term.contract_id).into());
    };
    // The time the log will stamp on this termination (ADR-0022).
    let admitted_at = log.tail()?.map_or(now, |tail| now.max(tail.created_at));
    if let Some(existing) = records
        .terminated
        .filter(|_| records.may_leave_at_once(signer, admitted_at).is_none())
    {
        return Err(ContractError::AlreadyTerminated {
            contract_id: term.contract_id,
            requested_at: existing.requested_at,
        }
        .into());
    }
    if !terminator_entitled(term, &signer, &records.contract) {
        return Err(ContractError::TerminationNotPermitted { signer }.into());
    }
    Ok(records)
}

/// The four parties involved when a contract's buyer/provider disagree with its
/// inquiry's. Carried behind a `Box` in [`ContractError::PartyMismatch`] to keep
/// the error small.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartyMismatch {
    /// The buyer the contract names.
    pub contract_buyer: Address,
    /// The provider the contract names.
    pub contract_provider: Address,
    /// The buyer the inquiry names.
    pub inquiry_buyer: Address,
    /// The provider the inquiry names.
    pub inquiry_provider: Address,
}

/// A contract record the log would not accept. One variant per rule, so a caller
/// learns which entitlement or match was missing.
#[derive(Clone, Debug, PartialEq, Error)]
pub enum ContractError {
    /// The envelope's signer is not the contract's buyer.
    #[error("contract signed by {signer}, but its buyer is {buyer}")]
    SignerNotBuyer {
        /// Who signed.
        signer: Address,
        /// Who was entitled to.
        buyer: Address,
    },
    /// The performance metrics are over their admission limits.
    #[error(
        "performance metrics are limited to {MAX_PERFORMANCE_METRICS} entries, with keys up to \
         {MAX_METRIC_KEY_BYTES} bytes and values up to {MAX_METRIC_VALUE_BYTES}"
    )]
    MetricsTooLarge,
    /// A contract that runs for zero periods.
    #[error("a contract must run for at least one period")]
    ZeroDuration,
    /// A `Frequency::Custom(0)` — a period of no length.
    #[error("a custom billing period must be a positive number of seconds")]
    ZeroPeriod,
    /// A negative early-termination penalty.
    #[error("early-termination penalty {penalty_centi} is negative")]
    NegativePenalty {
        /// The offending penalty.
        penalty_centi: i64,
    },
    /// A contract that runs for more than [`MAX_DURATION_PERIODS`].
    #[error("a contract may run for at most {max} periods, not {periods}")]
    RecurringDurationTooLong {
        /// The declared duration.
        periods: u32,
        /// The limit.
        max: u32,
    },
    /// A `Frequency::Custom` period shorter than [`MIN_CUSTOM_PERIOD_SECS`].
    #[error("a custom billing period must be at least {min} seconds, not {secs}")]
    RecurringPeriodTooShort {
        /// The declared period.
        secs: u32,
        /// The limit.
        min: u32,
    },
    /// A notice period longer than [`MAX_NOTICE_PERIOD_DAYS`].
    #[error("a notice period may be at most {max} days, not {days}")]
    RecurringNoticeTooLong {
        /// The declared notice.
        days: u32,
        /// The limit.
        max: u32,
    },
    /// A per-period amount that is not positive, or is over
    /// [`MAX_CONTRACT_CHARGE_CENTI`].
    #[error(
        "a contract's per-period amount must be 1..={max_centi} centicommons, not {amount_centi}"
    )]
    AmountOutOfRange {
        /// The offending amount.
        amount_centi: i64,
        /// The limit.
        max_centi: i64,
    },
    /// An early-termination penalty above [`MAX_CONTRACT_CHARGE_CENTI`].
    #[error("early-termination penalty {penalty_centi} is over the {max}-centicommon limit")]
    PenaltyTooLarge {
        /// The offending penalty.
        penalty_centi: i64,
        /// The limit.
        max: i64,
    },
    /// No qualifying inquiry for the cited id that the signer has a part in.
    #[error("no inquiry {0} this contract could be born from")]
    UnknownInquiry(InquiryId),
    /// The cited inquiry is not agreed, so there is no acceptance to commit to.
    #[error("inquiry {inquiry_id} is not an agreed inquiry")]
    InquiryNotAgreed {
        /// The cited inquiry.
        inquiry_id: InquiryId,
    },
    /// The contract's parties disagree with the inquiry's. Boxed so the four
    /// addresses do not bloat every `Result<_, ContractError>` on the write path
    /// (clippy's `result_large_err`).
    #[error("contract parties (buyer {}, provider {}) do not match inquiry (buyer {}, provider {})", .0.contract_buyer, .0.contract_provider, .0.inquiry_buyer, .0.inquiry_provider)]
    PartyMismatch(Box<PartyMismatch>),
    /// The contract names a listing other than the inquiry's.
    #[error("contract names listing {contract}, but its inquiry is about {inquiry}")]
    ListingMismatch {
        /// The listing the contract names.
        contract: ListingId,
        /// The listing the inquiry is about.
        inquiry: ListingId,
    },
    /// The listing is not a recurring service, so it cannot back a contract.
    #[error("listing {0} is not a recurring service")]
    ListingNotRecurring(ListingId),
    /// The contract's terms are not the listing's cadence and the agreement's
    /// price.
    #[error("contract {contract_id} terms do not match the listing and agreement")]
    TermsMismatch {
        /// The contract.
        contract_id: ContractId,
    },
    /// The provider's yes is older than the time a buyer has to sign up.
    #[error("inquiry {inquiry_id}: the time to sign up has passed, so ask again")]
    AgreementLapsed {
        /// The inquiry.
        inquiry_id: InquiryId,
    },
    /// A contract for this inquiry already exists; one agreement, one contract.
    #[error("inquiry {inquiry_id} already has a contract")]
    AlreadyContracted {
        /// The inquiry already committed.
        inquiry_id: InquiryId,
    },
    /// No contract with this id that the signer has a part in.
    #[error("no contract {0} on this log")]
    UnknownContract(ContractId),
    /// The contract is already terminating, and the signer may not leave it at
    /// once.
    #[error("contract {contract_id} was already terminated at {requested_at}")]
    AlreadyTerminated {
        /// The contract.
        contract_id: ContractId,
        /// When the first termination was requested.
        requested_at: i64,
    },
    /// A termination from a party whose claimed role disagrees with their
    /// signature.
    #[error("{signer} may not terminate this contract")]
    TerminationNotPermitted {
        /// Who tried.
        signer: Address,
    },
}

rrn_reason::reasons! {
    ContractError = "marketplace.contract";
    coded {
        AmountOutOfRange { amount_centi, max_centi } => "amount_out_of_range",
        AgreementLapsed => "agreement_lapsed",
        AlreadyContracted => "already_contracted",
        AlreadyTerminated => "already_terminated",
    }
    unassigned {
        SignerNotBuyer, ZeroDuration, ZeroPeriod, NegativePenalty, RecurringDurationTooLong,
        RecurringPeriodTooShort, RecurringNoticeTooLong, PenaltyTooLarge, UnknownInquiry,
        InquiryNotAgreed, PartyMismatch, ListingMismatch, ListingNotRecurring, TermsMismatch,
        UnknownContract, TerminationNotPermitted, MetricsTooLarge,
    }
}

#[cfg(test)]
mod tests {
    /// Fixed admission time; nothing in these tests reads `created_at` (ADR-0022).
    const NOW: i64 = 1_800_000_000;
    use super::*;
    use crate::inquiry::{
        all_inquiry_records, append_inquiry_closed, append_inquiry_opened, InquiryClosed,
        InquiryOpened, SignedInquiryClosed, SignedInquiryOpened,
    };
    use crate::lifecycle::{
        append_listing_closed, append_listing_created, append_listing_updated, listing_records,
        CloseReason, ListingClosed, ListingPatch, ListingUpdated,
    };
    use crate::listing::{
        Availability, AvailabilityStatus, Pricing, PricingModel, Requirements, Surface,
    };
    use crate::Error;
    use rrn_crypto::keypair::Keypair;
    use rrn_storage::db::Database;
    use rrn_storage::migrations;

    const STARTED_AT: i64 = 1_800_000_000;
    const OPENED_AT: i64 = 1_799_000_000;
    const PRICE: i64 = 500;
    const PERIODS: u32 = 4;
    const NOTICE_DAYS: u32 = 7;
    const PENALTY: i64 = 500;
    const COMMUNITY: &str = "blue_ridge_collective";
    const WEEK: i64 = 7 * 86_400;

    fn open_log_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    fn recurring_terms() -> RecurringTerms {
        RecurringTerms {
            frequency: Frequency::Weekly,
            duration_periods: PERIODS,
            notice_period_days: NOTICE_DAYS,
            early_termination_penalty_centi: PENALTY,
        }
    }

    /// A recurring services listing priced so a buyer accepting the listed price
    /// agrees at [`PRICE`].
    fn recurring_listing(provider: &Keypair) -> Listing {
        Listing::new(
            Address::from_public_key(provider.public_key()),
            COMMUNITY.into(),
            Surface::Services,
            "education".into(),
            "Weekly house clean".into(),
            "Every Tuesday.".into(),
            Pricing {
                amount_centi: PRICE,
                model: PricingModel::Fixed,
                negotiable: false,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: None,
                next_slot: Some(1_900_000_000),
            },
            Requirements {
                min_reputation: 0.0,
                community_member_only: false,
                federation_only: false,
            },
            2,
            false,
            1_700_000_000,
            None,
        )
        .unwrap()
        .with_recurring(recurring_terms())
    }

    fn publish(log: &mut AppendLog, provider: &Keypair) -> Listing {
        let listing = recurring_listing(provider);
        append_listing_created(log, SignedPayload::sign(listing.clone(), provider), NOW).unwrap();
        listing
    }

    fn opened_of(buyer: &Keypair, listing: &Listing) -> SignedInquiryOpened {
        // Accept the listed price with no counter-offer: the standing offer is the
        // listed price, which the provider may grant.
        let opened = InquiryOpened::new(
            listing.id,
            Address::from_public_key(buyer.public_key()),
            "Sign me up.".into(),
            None,
            OPENED_AT,
        )
        .unwrap();
        SignedPayload::sign(opened, buyer)
    }

    fn agreed_close(provider: &Keypair, inquiry_id: InquiryId, price: i64) -> SignedInquiryClosed {
        SignedPayload::sign(
            InquiryClosed {
                inquiry_id,
                outcome: InquiryOutcome::Agreed {
                    final_price_centi: price,
                },
                closed_at: OPENED_AT + 10,
            },
            provider,
        )
    }

    /// Opens an inquiry and has the provider grant it at the listed price,
    /// returning the agreed inquiry's id.
    fn agree_inquiry(
        log: &mut AppendLog,
        buyer: &Keypair,
        provider: &Keypair,
        station: &Keypair,
        listing: &Listing,
    ) -> InquiryId {
        let opened = opened_of(buyer, listing);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(log, opened, listing, 3.0, true, NOW).unwrap();
        append_inquiry_closed(
            log,
            agreed_close(provider, inquiry_id, listing.pricing.amount_centi),
            &station.public_key(),
            NOW,
        )
        .unwrap();
        inquiry_id
    }

    fn terms(price: i64) -> ContractTerms {
        ContractTerms {
            frequency: Frequency::Weekly,
            duration_periods: PERIODS,
            commons_per_period_centi: price,
            performance_metrics: BTreeMap::new(),
            notice_period_days: NOTICE_DAYS,
            early_termination_penalty_centi: PENALTY,
        }
    }

    fn contract_of(
        buyer: &Keypair,
        provider: &Keypair,
        inquiry_id: InquiryId,
        listing: &Listing,
        terms: ContractTerms,
    ) -> SignedServiceContract {
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            Address::from_public_key(buyer.public_key()),
            Address::from_public_key(provider.public_key()),
            terms,
            STARTED_AT,
        )
        .unwrap();
        SignedPayload::sign(contract, buyer)
    }

    fn termination_of(
        signer: &Keypair,
        contract_id: ContractId,
        by: TerminatedBy,
        requested_at: i64,
    ) -> SignedContractTermination {
        SignedPayload::sign(
            ContractTermination {
                contract_id,
                terminated_by: by,
                requested_at,
            },
            signer,
        )
    }

    // --- content addressing + wire ---------------------------------------

    #[test]
    fn contract_names_itself_and_survives_a_roundtrip() {
        let buyer = Keypair::generate();
        let provider = Keypair::generate();
        let mut metrics = BTreeMap::new();
        metrics.insert("note".to_string(), "prefers mornings".to_string());
        metrics.insert("zeta".to_string(), "last".to_string());
        let mut t = terms(PRICE);
        t.performance_metrics = metrics;

        let contract = ServiceContract::new(
            InquiryId(Hash::of(b"an inquiry")),
            ListingId(Hash::of(b"a listing")),
            Address::from_public_key(buyer.public_key()),
            Address::from_public_key(provider.public_key()),
            t,
            STARTED_AT,
        )
        .unwrap();

        let decoded: ServiceContract =
            from_canonical_bytes(&to_canonical_bytes(contract.clone())).unwrap();
        assert_eq!(decoded, contract);
        // The id is the hash of the content, so a forged id decodes back to the
        // honest one.
        let mut forged = contract.clone();
        forged.contract_id = ContractId(Hash::of(b"not this contract"));
        let decoded: ServiceContract = from_canonical_bytes(&to_canonical_bytes(forged)).unwrap();
        assert_eq!(decoded.contract_id, contract.contract_id);

        // The termination roundtrips too, for both parties.
        for by in [TerminatedBy::Buyer, TerminatedBy::Provider] {
            let term = ContractTermination {
                contract_id: contract.contract_id,
                terminated_by: by,
                requested_at: STARTED_AT + WEEK,
            };
            let cbor: CBOR = term.into();
            assert_eq!(ContractTermination::try_from(cbor).unwrap(), term);
        }
    }

    // --- born from an agreed inquiry -------------------------------------

    #[test]
    fn a_contract_is_born_from_an_agreed_inquiry() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let contract_id = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap();

        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();
        assert_eq!(
            records.buyer(),
            Address::from_public_key(buyer.public_key())
        );
        assert_eq!(
            records.provider(),
            Address::from_public_key(provider.public_key())
        );
        assert_eq!(records.total_periods(), PERIODS);
        assert!(records.terminated.is_none());
    }

    #[test]
    fn an_agreement_outlives_an_edit_and_a_close_of_its_listing() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let (early, late) = (Keypair::generate(), Keypair::generate());
        let station = Keypair::generate();
        let station_pk = station.public_key();
        let listing = publish(&mut log, &provider);

        let agreed_at_old_price = agree_inquiry(&mut log, &early, &provider, &station, &listing);
        let signed = contract_of(
            &early,
            &provider,
            agreed_at_old_price,
            &listing,
            terms(PRICE),
        );
        let early_contract = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station_pk, NOW).unwrap();

        let update = ListingUpdated {
            listing_id: listing.id,
            patch: ListingPatch {
                pricing: Some(Pricing {
                    amount_centi: PRICE + 100,
                    ..listing.pricing
                }),
                ..ListingPatch::empty()
            },
            signed_by: Address::from_public_key(provider.public_key()),
        };
        let update = SignedPayload::sign(update, &provider);
        append_listing_updated(&mut log, update, &station_pk, NOW).unwrap();
        let close = ListingClosed {
            listing_id: listing.id,
            reason: CloseReason::ProviderClosed,
            closed_at: NOW,
        };
        let close = SignedPayload::sign(close, &provider);
        append_listing_closed(&mut log, close, &station_pk, NOW).unwrap();

        let edited = listing_records(&log, &listing.id, &station_pk)
            .unwrap()
            .current()
            .unwrap();
        let agreed_at_new_price = agree_inquiry(&mut log, &late, &provider, &station, &edited);
        let signed = contract_of(
            &late,
            &provider,
            agreed_at_new_price,
            &edited,
            terms(PRICE + 100),
        );
        let late_contract = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station_pk, NOW).unwrap();

        let inquiries = all_inquiry_records(&log, &station_pk).unwrap();
        assert_eq!(inquiries[&agreed_at_old_price].listing, listing);
        assert_eq!(inquiries[&agreed_at_new_price].listing, edited);
        assert!(inquiries[&agreed_at_old_price].closed.is_some());
        assert!(inquiries[&agreed_at_new_price].closed.is_some());
        let contracts = all_contract_records(&log, &station_pk).unwrap();
        assert_eq!(contracts.len(), 2);
        assert_eq!(contracts[&early_contract].listing, listing);
        assert_eq!(contracts[&late_contract].listing, edited);

        for id in [agreed_at_old_price, agreed_at_new_price] {
            let one = inquiry_records(&log, &id, &station_pk).unwrap();
            assert_eq!(format!("{:?}", one), format!("{:?}", inquiries.get(&id)));
        }
        for id in [early_contract, late_contract] {
            let one = contract_records(&log, &id, &station_pk).unwrap();
            assert_eq!(format!("{:?}", one), format!("{:?}", contracts.get(&id)));
        }
    }

    fn taken_back(provider: &Keypair, inquiry_id: InquiryId) -> SignedInquiryClosed {
        SignedPayload::sign(
            InquiryClosed {
                inquiry_id,
                outcome: InquiryOutcome::DeclinedBySeller,
                closed_at: OPENED_AT + 20,
            },
            provider,
        )
    }

    #[test]
    fn a_contract_and_a_take_back_replay_by_which_came_first() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let (late, early) = (Keypair::generate(), Keypair::generate());
        let station = Keypair::generate();
        let station_pk = station.public_key();
        let listing = publish(&mut log, &provider);
        let withdrawn = agree_inquiry(&mut log, &late, &provider, &station, &listing);
        let committed = agree_inquiry(&mut log, &early, &provider, &station, &listing);

        // Neither record comes through a door.
        log.append(taken_back(&provider, withdrawn), NOW).unwrap();
        let signed = contract_of(&late, &provider, withdrawn, &listing, terms(PRICE));
        log.append(signed, NOW).unwrap();
        let signed = contract_of(&early, &provider, committed, &listing, terms(PRICE));
        let kept = signed.payload.contract_id;
        log.append(signed, NOW).unwrap();
        log.append(taken_back(&provider, committed), NOW).unwrap();

        let contracts = all_contract_records(&log, &station_pk).unwrap();
        assert_eq!(contracts.keys().collect::<Vec<_>>(), [&kept]);
        let inquiries = all_inquiry_records(&log, &station_pk).unwrap();
        let outcome = |id| inquiries[&id].closed.unwrap().outcome;
        assert_eq!(outcome(withdrawn), InquiryOutcome::DeclinedBySeller);
        assert_eq!(
            outcome(committed),
            InquiryOutcome::Agreed {
                final_price_centi: PRICE
            }
        );
        let one = inquiry_records(&log, &committed, &station_pk).unwrap();
        assert_eq!(
            format!("{:?}", one),
            format!("{:?}", inquiries.get(&committed))
        );
    }

    #[test]
    fn replay_keeps_a_contract_however_long_after_the_yes_it_was_admitted() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        // A replica stamps its own admission times (ADR-0022), so the two can
        // read any distance apart there.
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let contract_id = signed.payload.contract_id;
        log.append(signed, NOW + 52 * WEEK).unwrap();

        let records = contract_records(&log, &contract_id, &station.public_key()).unwrap();
        assert!(records.is_some());
    }

    #[test]
    fn a_clock_set_back_does_not_reopen_the_time_to_sign_up() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);
        let later = recurring_listing(&Keypair::generate());
        log.append(
            SignedPayload::sign(later, &Keypair::generate()),
            NOW + WEEK + 1,
        )
        .unwrap();

        // The clock reads the day of the yes again; the log cannot go back.
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let refused = append_service_contract(&mut log, signed, &station.public_key(), NOW);

        assert!(matches!(
            refused,
            Err(crate::Error::Contract(
                ContractError::AgreementLapsed { .. }
            ))
        ));
    }

    #[test]
    fn only_the_buyer_signs_the_contract() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let impostor = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        // The contract names `buyer` but is signed by `impostor`.
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            Address::from_public_key(buyer.public_key()),
            Address::from_public_key(provider.public_key()),
            terms(PRICE),
            STARTED_AT,
        )
        .unwrap();
        let err = append_service_contract(
            &mut log,
            SignedPayload::sign(contract, &impostor),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::SignerNotBuyer { .. })
        ));
    }

    #[test]
    fn a_contract_needs_an_agreed_inquiry() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);

        // Open the inquiry but do not have the provider grant it.
        let opened = opened_of(&buyer, &listing);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let err =
            append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::InquiryNotAgreed { .. })
        ));
    }

    #[test]
    fn the_listing_must_be_recurring() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();

        // A one-off (non-recurring) services listing at the same price.
        let one_off = Listing::new(
            Address::from_public_key(provider.public_key()),
            COMMUNITY.into(),
            Surface::Services,
            "education".into(),
            "One-time deep clean".into(),
            "Just the once.".into(),
            Pricing {
                amount_centi: PRICE,
                model: PricingModel::Fixed,
                negotiable: false,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: None,
                next_slot: Some(1_900_000_000),
            },
            Requirements {
                min_reputation: 0.0,
                community_member_only: false,
                federation_only: false,
            },
            2,
            false,
            1_700_000_000,
            None,
        )
        .unwrap();
        append_listing_created(
            &mut log,
            SignedPayload::sign(one_off.clone(), &provider),
            NOW,
        )
        .unwrap();
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &one_off);

        let signed = contract_of(&buyer, &provider, inquiry_id, &one_off, terms(PRICE));
        let err =
            append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::ListingNotRecurring(_))
        ));
    }

    #[test]
    fn terms_must_match_the_listing_and_agreement() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        // A price other than the agreed one is refused.
        let wrong_price = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE + 1));
        let err =
            append_service_contract(&mut log, wrong_price, &station.public_key(), NOW).unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::TermsMismatch { .. })
        ));

        // So is a cadence other than the listing's.
        let mut wrong_cadence = terms(PRICE);
        wrong_cadence.duration_periods = PERIODS + 1;
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, wrong_cadence);
        let err =
            append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::TermsMismatch { .. })
        ));
    }

    #[test]
    fn one_inquiry_yields_one_contract() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        append_service_contract(
            &mut log,
            contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE)),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        // A second contract over the same agreement is refused — even one whose
        // differing metrics give it a different id.
        let mut other = terms(PRICE);
        other
            .performance_metrics
            .insert("note".into(), "second try".into());
        let err = append_service_contract(
            &mut log,
            contract_of(&buyer, &provider, inquiry_id, &listing, other),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::AlreadyContracted { .. })
        ));
    }

    #[test]
    fn performance_metrics_are_bounded_at_admission_only() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);
        let with_metrics = |count: usize, key: usize, value: usize| {
            let mut t = terms(PRICE);
            for i in 0..count {
                t.performance_metrics
                    .insert(format!("{i:0>key$}"), "v".repeat(value));
            }
            contract_of(&buyer, &provider, inquiry_id, &listing, t)
        };
        let append = |log: &mut AppendLog, signed| {
            append_service_contract(log, signed, &station.public_key(), NOW)
        };

        for (count, key, value) in [(17, 2, 1), (1, 65, 1), (1, 2, 257)] {
            let refused = append(&mut log, with_metrics(count, key, value));
            assert!(refused.is_err(), "{count} of {key} + {value} bytes");
        }

        append(&mut log, with_metrics(16, 64, 256)).unwrap();

        let other = Keypair::generate();
        let inquiry_id = agree_inquiry(&mut log, &other, &provider, &station, &listing);
        let mut t = terms(PRICE);
        t.performance_metrics
            .insert("k".repeat(200_000), "v".into());
        let oversize = contract_of(&other, &provider, inquiry_id, &listing, t);
        let contract_id = oversize.payload.contract_id;
        log.append(oversize, NOW).unwrap();
        assert!(contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .is_some());
    }

    // --- termination + state machine -------------------------------------

    #[test]
    fn either_party_may_terminate_but_no_one_else() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let stranger = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let contract_id = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap();

        // To a stranger there is no such contract.
        let err = append_contract_termination(
            &mut log,
            termination_of(
                &stranger,
                contract_id,
                TerminatedBy::Buyer,
                STARTED_AT + WEEK,
            ),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::UnknownContract(_))
        ));

        // Nor may the buyer claim the provider's role.
        let err = append_contract_termination(
            &mut log,
            termination_of(
                &buyer,
                contract_id,
                TerminatedBy::Provider,
                STARTED_AT + WEEK,
            ),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::TerminationNotPermitted { .. })
        ));

        // The provider terminates as the provider: it lands.
        append_contract_termination(
            &mut log,
            termination_of(
                &provider,
                contract_id,
                TerminatedBy::Provider,
                STARTED_AT + WEEK,
            ),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        // A second termination is refused.
        let err = append_contract_termination(
            &mut log,
            termination_of(
                &buyer,
                contract_id,
                TerminatedBy::Buyer,
                STARTED_AT + 2 * WEEK,
            ),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::AlreadyTerminated { .. })
        ));
    }

    #[test]
    fn state_walks_from_active_through_terminating_to_ended() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let contract_id = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap();

        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();

        // Active up front: the first period is due at the start.
        assert_eq!(
            records.state(STARTED_AT, 0),
            ContractState::Active {
                next_charge_due: STARTED_AT,
                periods_charged: 0,
                periods_remaining: PERIODS,
            }
        );
        // Two periods in.
        assert_eq!(
            records.state(STARTED_AT + 2 * WEEK, 2),
            ContractState::Active {
                next_charge_due: STARTED_AT + 2 * WEEK,
                periods_charged: 2,
                periods_remaining: PERIODS - 2,
            }
        );
        // Fully charged: completed, regardless of `now`.
        assert_eq!(
            records.state(STARTED_AT + 10 * WEEK, PERIODS),
            ContractState::Ended {
                reason: EndReason::Completed,
                at: STARTED_AT + i64::from(PERIODS) * WEEK,
            }
        );

        // Now terminate after the first week and re-derive. Notice runs from the
        // termination's admission (ADR-0022), so it is admitted a week in.
        append_contract_termination(
            &mut log,
            termination_of(&buyer, contract_id, TerminatedBy::Buyer, STARTED_AT + WEEK),
            &station.public_key(),
            NOW + WEEK,
        )
        .unwrap();
        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();
        let effective_at = STARTED_AT + WEEK + i64::from(NOTICE_DAYS) * 86_400;

        // Inside the notice window: terminating, still billing.
        assert_eq!(
            records.state(STARTED_AT + WEEK + 100, 1),
            ContractState::Terminating {
                effective_at,
                periods_charged: 1,
            }
        );
        // Past the window, short of the duration: ended early (penalty applies).
        assert_eq!(
            records.state(effective_at, 2),
            ContractState::Ended {
                reason: EndReason::Terminated {
                    by: TerminatedBy::Buyer,
                    early: true,
                },
                at: effective_at,
            }
        );
        assert!(records.is_early_termination());
    }

    #[test]
    fn the_charge_sweep_sees_a_due_period_only_when_it_should() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let contract_id = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap();

        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();

        // Period 0 is due at the start; before then, nothing is due.
        assert_eq!(records.next_due_charge(STARTED_AT, 0), Some(0));
        assert_eq!(records.next_due_charge(STARTED_AT - 1, 0), None);
        // Period 1 not due until a week in, even long after period 0 was charged.
        assert_eq!(records.next_due_charge(STARTED_AT + 100, 1), None);
        assert_eq!(records.next_due_charge(STARTED_AT + WEEK, 1), Some(1));
        // Fully charged: nothing more, ever.
        assert_eq!(
            records.next_due_charge(STARTED_AT + 100 * WEEK, PERIODS),
            None
        );

        // With a termination, charges stop past the notice window even if a
        // later period would otherwise be due.
        append_contract_termination(
            &mut log,
            termination_of(&buyer, contract_id, TerminatedBy::Buyer, STARTED_AT),
            &station.public_key(),
            NOW,
        )
        .unwrap();
        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();
        // Notice is 7 days: the window closes exactly when period 1 falls due, so
        // that period still bills — charges run *through* the window, inclusive of
        // its last moment.
        assert_eq!(records.next_due_charge(STARTED_AT + 100 * WEEK, 1), Some(1));
        // But period 2, a further week past the window, does not.
        assert_eq!(records.next_due_charge(STARTED_AT + 100 * WEEK, 2), None);
    }

    /// A contract built without `validate`, the way a hand-crafted gossiped
    /// record would arrive: assembled field by field, its id recomputed by a
    /// decode of its own bytes.
    fn unvalidated_contract(
        inquiry_id: InquiryId,
        listing_id: ListingId,
        buyer: Address,
        provider: Address,
        terms: ContractTerms,
        started_at: i64,
    ) -> ServiceContract {
        let raw = ServiceContract {
            contract_id: ContractId(Hash::from_bytes([0u8; 32])),
            inquiry_id,
            listing_id,
            buyer,
            provider,
            terms,
            started_at,
        };
        from_canonical_bytes(&to_canonical_bytes(raw)).unwrap()
    }

    #[test]
    fn contract_validate_bounds_amount_penalty_period_duration_notice() {
        let check = |t: ContractTerms| {
            unvalidated_contract(
                InquiryId(Hash::of(b"an inquiry")),
                ListingId(Hash::of(b"a listing")),
                Address::from_public_key(Keypair::generate().public_key()),
                Address::from_public_key(Keypair::generate().public_key()),
                t,
                STARTED_AT,
            )
            .validate()
        };
        let max = MAX_CONTRACT_CHARGE_CENTI;
        let at_limits = ContractTerms {
            frequency: Frequency::Custom(MIN_CUSTOM_PERIOD_SECS),
            duration_periods: MAX_DURATION_PERIODS,
            notice_period_days: MAX_NOTICE_PERIOD_DAYS,
            early_termination_penalty_centi: max,
            ..terms(max)
        };
        assert_eq!(check(at_limits.clone()), Ok(()));

        // The per-period amount: positive and under the Tier-3 floor.
        assert_eq!(max, 4_999);
        assert_eq!(check(terms(4_999)), Ok(()));
        assert_eq!(check(terms(1)), Ok(()));
        for amount_centi in [0, -1, -2_000, 5_000, i64::MAX, i64::MIN] {
            assert_eq!(
                check(terms(amount_centi)),
                Err(ContractError::AmountOutOfRange {
                    amount_centi,
                    max_centi: max
                }),
                "{amount_centi}"
            );
        }

        assert_eq!(
            check(ContractTerms {
                early_termination_penalty_centi: max + 1,
                ..at_limits.clone()
            }),
            Err(ContractError::PenaltyTooLarge {
                penalty_centi: max + 1,
                max,
            })
        );
        assert_eq!(
            check(ContractTerms {
                early_termination_penalty_centi: -1,
                ..at_limits.clone()
            }),
            Err(ContractError::NegativePenalty { penalty_centi: -1 })
        );
        assert_eq!(
            check(ContractTerms {
                frequency: Frequency::Custom(MIN_CUSTOM_PERIOD_SECS - 1),
                ..at_limits.clone()
            }),
            Err(ContractError::RecurringPeriodTooShort {
                secs: MIN_CUSTOM_PERIOD_SECS - 1,
                min: MIN_CUSTOM_PERIOD_SECS,
            })
        );
        assert_eq!(
            check(ContractTerms {
                frequency: Frequency::Custom(0),
                ..at_limits.clone()
            }),
            Err(ContractError::ZeroPeriod)
        );
        assert_eq!(
            check(ContractTerms {
                duration_periods: MAX_DURATION_PERIODS + 1,
                ..at_limits.clone()
            }),
            Err(ContractError::RecurringDurationTooLong {
                periods: MAX_DURATION_PERIODS + 1,
                max: MAX_DURATION_PERIODS,
            })
        );
        assert_eq!(
            check(ContractTerms {
                notice_period_days: MAX_NOTICE_PERIOD_DAYS + 1,
                ..at_limits
            }),
            Err(ContractError::RecurringNoticeTooLong {
                days: MAX_NOTICE_PERIOD_DAYS + 1,
                max: MAX_NOTICE_PERIOD_DAYS,
            })
        );
    }

    #[test]
    fn an_out_of_bounds_contract_is_refused_and_skipped_on_replay() {
        // A negotiable listing may ask, and agree, the Tier-3 floor — a one-off
        // sale at that size is blocked by the engine's tier gate — but a
        // contract at that per-period amount would move it as a station-signed
        // charge that never meets that gate. Refused at the front door, skipped
        // on replay. (A fixed-price listing at that size is refused at publish
        // instead: ADR-0010, Clarification 2026-10-09.)
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let mut listing = recurring_listing(&provider);
        listing.pricing.amount_centi = rrn_ledger::tier::TIER_3_FLOOR_CENTI;
        listing.pricing.negotiable = true;
        let listing = listing.with_recurring(recurring_terms());
        assert_eq!(listing.validate(), Ok(()));
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        let price = rrn_ledger::tier::TIER_3_FLOOR_CENTI;
        let contract = unvalidated_contract(
            inquiry_id,
            listing.id,
            Address::from_public_key(buyer.public_key()),
            Address::from_public_key(provider.public_key()),
            terms(price),
            STARTED_AT,
        );
        let err = append_service_contract(
            &mut log,
            SignedPayload::sign(contract.clone(), &buyer),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Contract(ContractError::AmountOutOfRange { .. })
        ));

        // Appended raw, as gossip would carry it: replay drops it.
        log.append(SignedPayload::sign(contract.clone(), &buyer), NOW)
            .unwrap();
        assert!(
            contract_records(&log, &contract.contract_id, &station.public_key())
                .unwrap()
                .is_none()
        );
        assert!(all_contract_records(&log, &station.public_key())
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_schedule_and_notice_run_from_admission_not_party_timestamps() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        // The buyer claims the contract began at the epoch; the station admits it
        // at `ADMITTED`.
        const ADMITTED: i64 = NOW + WEEK / 2;
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            Address::from_public_key(buyer.public_key()),
            Address::from_public_key(provider.public_key()),
            terms(PRICE),
            0,
        )
        .unwrap();
        let contract_id = contract.contract_id;
        append_service_contract(
            &mut log,
            SignedPayload::sign(contract, &buyer),
            &station.public_key(),
            ADMITTED,
        )
        .unwrap();
        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();
        assert_eq!(records.admitted_at, ADMITTED);
        assert_eq!(records.period_due_at(0), ADMITTED);
        assert_eq!(records.period_due_at(1), ADMITTED + WEEK);
        // Nothing is due before admission, whatever `started_at` says.
        assert_eq!(records.next_due_charge(ADMITTED - 1, 0), None);
        assert_eq!(records.next_due_charge(ADMITTED, 0), Some(0));
        assert_eq!(records.next_due_charge(ADMITTED, 1), None);
        // The schedule saturates rather than overflowing at extreme indices.
        assert_eq!(
            records.period_due_at(u32::MAX),
            ADMITTED + i64::from(u32::MAX) * WEEK
        );

        // A termination claiming the epoch is admitted a week later: notice runs
        // from that admission.
        append_contract_termination(
            &mut log,
            termination_of(&buyer, contract_id, TerminatedBy::Buyer, 0),
            &station.public_key(),
            ADMITTED + WEEK,
        )
        .unwrap();
        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();
        let effective_at = ADMITTED + WEEK + i64::from(NOTICE_DAYS) * 86_400;
        assert_eq!(records.termination_admitted_at, Some(ADMITTED + WEEK));
        assert_eq!(records.termination_effective_at(), Some(effective_at));
        assert_eq!(
            records.state(ADMITTED + WEEK, 1),
            ContractState::Terminating {
                effective_at,
                periods_charged: 1,
            }
        );
    }

    #[test]
    fn replay_ignores_records_a_gossiped_entry_could_carry() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let impostor = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);

        // A contract signed by an impostor (not the buyer), bypassing the append
        // guard exactly as replication would.
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            Address::from_public_key(impostor.public_key()),
            Address::from_public_key(provider.public_key()),
            terms(PRICE),
            STARTED_AT,
        )
        .unwrap();
        log.append(SignedPayload::sign(contract.clone(), &impostor), 0)
            .unwrap();

        // Its buyer never agreed an inquiry, so replay drops it.
        assert!(
            contract_records(&log, &contract.contract_id, &station.public_key())
                .unwrap()
                .is_none()
        );

        // A real contract, then a stranger's termination bypassing the guard.
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let contract_id = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap();
        log.append(
            termination_of(
                &impostor,
                contract_id,
                TerminatedBy::Buyer,
                STARTED_AT + WEEK,
            ),
            0,
        )
        .unwrap();

        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();
        assert!(records.terminated.is_none());
    }

    #[test]
    fn arrears_at_termination_counts_only_earlier_charges() {
        use rrn_ledger::contract::{ContractCharge, ContractRef};

        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider);
        let inquiry_id = agree_inquiry(&mut log, &buyer, &provider, &station, &listing);
        let signed = contract_of(&buyer, &provider, inquiry_id, &listing, terms(PRICE));
        let contract_id = signed.payload.contract_id;
        append_service_contract(&mut log, signed, &station.public_key(), NOW).unwrap();
        let charge = |period_index: u32, at: i64| {
            SignedPayload::sign(
                ContractCharge {
                    contract_ref: ContractRef(contract_id.to_bytes()),
                    buyer: Address::from_public_key(buyer.public_key()),
                    provider: Address::from_public_key(provider.public_key()),
                    amount_centi: PRICE,
                    period_index,
                    charged_at: at,
                },
                &station,
            )
        };

        log.append(charge(0, NOW), NOW).unwrap();
        let terminated_at = NOW + WEEK + 100;
        append_contract_termination(
            &mut log,
            termination_of(
                &provider,
                contract_id,
                TerminatedBy::Provider,
                terminated_at,
            ),
            &station.public_key(),
            terminated_at,
        )
        .unwrap();
        log.append(charge(1, NOW + 2 * WEEK), NOW + 2 * WEEK)
            .unwrap();

        let records = contract_records(&log, &contract_id, &station.public_key())
            .unwrap()
            .unwrap();
        let termination_seq = records.termination_seq.unwrap();
        let charge_seqs: Vec<u64> = log
            .iter_from(1)
            .map(|e| e.unwrap())
            .filter(|e| from_canonical_bytes::<ContractCharge>(&e.payload.bytes).is_ok())
            .map(|e| e.seq)
            .collect();
        let before = charge_seqs.iter().filter(|&&seq| seq < termination_seq);
        assert_eq!(before.count(), 1, "{charge_seqs:?} vs {termination_seq}");

        assert!(records.penalty_waived(1));
        assert!(
            !records.penalty_waived(2),
            "the later catch-up charge must not clear the arrears"
        );
    }
}
