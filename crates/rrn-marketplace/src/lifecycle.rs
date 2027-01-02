//! Listing lifecycle — the records that change a listing after it is published,
//! and the append path that refuses the ones nobody was entitled to write.
//!
//! Three record kinds live on the log for one listing:
//!
//! | Kind | Payload | Signer |
//! |---|---|---|
//! | `rrn.marketplace.listing.v1` | [`Listing`] itself | the provider |
//! | `rrn.marketplace.listing_updated.v1` | [`ListingUpdated`] | the provider |
//! | `rrn.marketplace.listing_closed.v1` | [`ListingClosed`] | the provider *or* the station |
//!
//! Creation appends the signed [`Listing`] **directly** — there is no
//! `ListingCreated` wrapper, because a log entry already is a signed payload and
//! wrapping one in another would sign `CBOR(CBOR(Listing))`, the double-encoding
//! `rrn_storage::log` warns against. This follows `rrn_identity::vouch`, whose
//! append helper is likewise a thin function over
//! [`AppendLog::append`](rrn_storage::log::AppendLog::append) rather than a
//! method on the log: `rrn-storage` cannot depend on this crate without
//! inverting the stack.
//!
//! # Patch validity is the listing's own rulebook
//!
//! An update is checked by applying it and running
//! [`Listing::validate`] on the result, so there is exactly one set of rules
//! about what a listing may say, and a patch cannot smuggle in a state that
//! `Listing::new` would have refused.
//!
//! # These checks are not the last line of defence
//!
//! The helpers here guard the *local* write path. A replicated entry arrives
//! through `AppendLog::append_raw` (gossip) and never passes through this
//! module, so [`scan`] re-applies the same authorization rules when it derives
//! state. Enforcing on the write path is what stops this station writing a bad
//! record; enforcing in replay is what stops it believing someone else's. Both
//! read the log through that one function, so they cannot drift apart.
//!
//! # State is derived, never stored
//!
//! [`compute_state`] and [`compute_all_active`] replay the records into a
//! [`ListingState`]. Nothing writes that state down: the log is canonical, and
//! the materialized index built on top of it is a cache that can be
//! thrown away and rebuilt (ADR-0010).

use std::collections::{BTreeMap, BTreeSet};

use dcbor::prelude::*;
use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::{decode_kinded, from_canonical_bytes_if_kind, KindedCbor};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::state::Enrollments;
use rrn_ledger::transaction::TransactionId;
use rrn_storage::log::{AppendLog, LogEntry};
use serde::{Deserialize, Serialize};

use crate::listing::{Availability, Listing, ListingId, Pricing, SignedListing, LISTING_KIND};
use crate::Result;

/// Discriminant strings carried in the `kind` field of each record's canonical
/// CBOR, so replay can tell the record types apart unambiguously. The listing
/// record's own tag lives in [`crate::listing`].
pub const UPDATED_KIND: &str = "rrn.marketplace.listing_updated.v1";
pub(crate) const CLOSED_KIND: &str = "rrn.marketplace.listing_closed.v1";
pub(crate) const CONSUMED_KIND: &str = "rrn.marketplace.stock_consumed.v1";

/// What an update does to `expires_at`.
///
/// A plain `Option<i64>` cannot say the difference between "leave the expiry
/// alone" and "remove the expiry", and a provider extending an offer
/// indefinitely wants the second. On the wire the three cases are the key being
/// absent, null, or an integer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpiryPatch {
    /// Leave `expires_at` as it is.
    Unchanged,
    /// Remove the expiry: the listing stands until closed by hand.
    Clear,
    /// Set the expiry to this Unix second.
    Set(i64),
}

/// The subset of a listing its provider may change after publishing.
///
/// Absent from this type, deliberately: `id`, `provider`, `community`,
/// `surface`, and `category`. Those are what other systems key on — the content
/// address, who is accountable, and the reputation domain the listing scores in.
/// A listing that could change category after accumulating transactions would
/// move reputation between domains with no work done (ADR-0010).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListingPatch {
    /// New pricing, or `None` to leave it.
    pub pricing: Option<Pricing>,
    /// New description, or `None` to leave it.
    pub description: Option<String>,
    /// New availability, or `None` to leave it.
    pub availability: Option<Availability>,
    /// What to do with the expiry.
    pub expires_at: ExpiryPatch,
}

impl ListingPatch {
    /// A patch that changes nothing — the starting point for building one.
    pub fn empty() -> Self {
        Self {
            pricing: None,
            description: None,
            availability: None,
            expires_at: ExpiryPatch::Unchanged,
        }
    }

    /// Whether this patch would leave the listing untouched.
    pub fn is_empty(&self) -> bool {
        self.pricing.is_none()
            && self.description.is_none()
            && self.availability.is_none()
            && self.expires_at == ExpiryPatch::Unchanged
    }

    /// Applies the patch, returning the listing as it now reads.
    ///
    /// **The `id` is carried over unchanged and deliberately not re-derived from
    /// the patched content.** A listing's id is its identity, fixed when it was
    /// published: updates reference it, transactions link to it, and an id that
    /// moved when the price changed would detach a listing from its own history.
    /// So the result is the one kind of [`Listing`] whose `id` is not the hash of
    /// its fields, and it must never be re-encoded as a `listing.v1` record —
    /// which nothing does, because an update is a `listing_updated.v1` record.
    pub fn apply_to(&self, listing: &Listing) -> Listing {
        let mut patched = listing.clone();
        if let Some(pricing) = self.pricing {
            patched.pricing = pricing;
        }
        if let Some(description) = &self.description {
            patched.description = description.clone();
        }
        if let Some(availability) = self.availability {
            patched.availability = availability;
        }
        match self.expires_at {
            ExpiryPatch::Unchanged => {}
            ExpiryPatch::Clear => patched.expires_at = None,
            ExpiryPatch::Set(t) => patched.expires_at = Some(t),
        }
        patched
    }
}

impl From<ListingPatch> for CBOR {
    fn from(p: ListingPatch) -> Self {
        let mut m = Map::new();
        // Unset fields are *omitted*, not null: in a patch, absence is the
        // meaningful state ("do not touch this"), which is exactly the case
        // where a null would say something different.
        if let Some(pricing) = p.pricing {
            m.insert("pricing", pricing);
        }
        if let Some(description) = p.description {
            m.insert("description", description);
        }
        if let Some(availability) = p.availability {
            m.insert("availability", availability);
        }
        match p.expires_at {
            ExpiryPatch::Unchanged => {}
            ExpiryPatch::Clear => m.insert("expires_at", CBOR::null()),
            ExpiryPatch::Set(t) => m.insert("expires_at", t),
        }
        m.into()
    }
}

impl TryFrom<CBOR> for ListingPatch {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        // Absent key, null, or an integer — the three cases `ExpiryPatch` names.
        let expires_at = match map.get::<&str, CBOR>("expires_at") {
            None => ExpiryPatch::Unchanged,
            Some(value) if value.is_null() => ExpiryPatch::Clear,
            Some(value) => ExpiryPatch::Set(i64::try_from(value)?),
        };
        Ok(ListingPatch {
            pricing: map.get::<&str, Pricing>("pricing"),
            description: map.get::<&str, String>("description"),
            availability: map.get::<&str, Availability>("availability"),
            expires_at,
        })
    }
}

/// A provider's signed change to a listing they already published.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ListingUpdated {
    /// The listing being changed.
    pub listing_id: ListingId,
    /// What changes.
    pub patch: ListingPatch,
    /// Who is making the change. Redundant with the envelope's signer, and kept
    /// so the claim travels *inside* the signed content: replay checks both, and
    /// a record whose content disagrees with its signature is rejected rather
    /// than resolved in favour of either.
    pub signed_by: Address,
}

impl From<ListingUpdated> for CBOR {
    fn from(u: ListingUpdated) -> Self {
        let mut m = Map::new();
        m.insert("kind", UPDATED_KIND);
        m.insert("listing_id", u.listing_id);
        m.insert("patch", u.patch);
        m.insert("signed_by", u.signed_by);
        m.into()
    }
}

impl TryFrom<CBOR> for ListingUpdated {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != UPDATED_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(ListingUpdated {
            listing_id: map.extract::<&str, ListingId>("listing_id")?,
            patch: map.extract::<&str, ListingPatch>("patch")?,
            signed_by: map.extract::<&str, Address>("signed_by")?,
        })
    }
}

/// Why a listing stopped being on offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloseReason {
    /// `expires_at` passed and the station's sweep closed it.
    ExpirationReached,
    /// The provider withdrew the offer.
    ProviderClosed,
    /// The station closed it for housekeeping.
    StationCleanup,
    /// Every unit sold — the last settled sale took the stock to zero.
    /// Unlike the others this is **derived**: [`state_of`]
    /// synthesizes it from the [`StockConsumed`] records, and no signed
    /// `ListingClosed` ever carries it (`station_may_sign` refuses it below), so
    /// no party can *claim* sold-out — it is only ever what the sales add up to.
    SoldOut,
}

impl CloseReason {
    fn tag(self) -> &'static str {
        match self {
            CloseReason::ExpirationReached => "expiration_reached",
            CloseReason::ProviderClosed => "provider_closed",
            CloseReason::StationCleanup => "station_cleanup",
            CloseReason::SoldOut => "sold_out",
        }
    }

    /// Whether the station may sign this reason. It may attest to what happened
    /// with no party present (ADR-0005), but it may never claim the provider
    /// withdrew an offer — nor claim sold-out, which is derived from the sales,
    /// not asserted by anyone.
    fn station_may_sign(self) -> bool {
        matches!(
            self,
            CloseReason::ExpirationReached | CloseReason::StationCleanup
        )
    }
}

impl From<CloseReason> for CBOR {
    fn from(r: CloseReason) -> Self {
        r.tag().into()
    }
}

impl TryFrom<CBOR> for CloseReason {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        match cbor.try_into_text()?.as_str() {
            "expiration_reached" => Ok(CloseReason::ExpirationReached),
            "provider_closed" => Ok(CloseReason::ProviderClosed),
            "station_cleanup" => Ok(CloseReason::StationCleanup),
            "sold_out" => Ok(CloseReason::SoldOut),
            _ => Err(dcbor::Error::WrongType),
        }
    }
}

/// The terminal record for a listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListingClosed {
    /// The listing being closed.
    pub listing_id: ListingId,
    /// Why.
    pub reason: CloseReason,
    /// Unix seconds the close happened, from the signer's own clock.
    pub closed_at: i64,
}

impl From<ListingClosed> for CBOR {
    fn from(c: ListingClosed) -> Self {
        let mut m = Map::new();
        m.insert("kind", CLOSED_KIND);
        m.insert("listing_id", c.listing_id);
        m.insert("reason", c.reason);
        m.insert("closed_at", c.closed_at);
        m.into()
    }
}

impl TryFrom<CBOR> for ListingClosed {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CLOSED_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(ListingClosed {
            listing_id: map.extract::<&str, ListingId>("listing_id")?,
            reason: map.extract::<&str, CloseReason>("reason")?,
            closed_at: map.extract::<&str, i64>("closed_at")?,
        })
    }
}

/// The station's attestation that a settled marketplace payment took one unit of
/// a listing's stock.
///
/// When a listing-linked transaction settles, the provider is long gone — the
/// settlement window closes 48h after the payment, with no party present — so,
/// exactly as with expiry, only the station can witness the sale (ADR-0005). It
/// attests only a payment the provider agreed to sell for
/// ([`purchases_entitled`](crate::inquiry::purchases_entitled)), and one attested
/// sale consumes one unit; the model carries no quantity. `tx_id` is
/// the settled transaction, both for traceability and as the idempotency key:
/// replay counts *distinct* transactions, so a replayed or gossiped duplicate
/// takes no second unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StockConsumed {
    /// The listing a unit was taken from.
    pub listing_id: ListingId,
    /// The settled transaction that took it.
    pub tx_id: TransactionId,
    /// Unix seconds the sale settled, from the station's clock.
    pub consumed_at: i64,
}

impl From<StockConsumed> for CBOR {
    fn from(c: StockConsumed) -> Self {
        let mut m = Map::new();
        m.insert("kind", CONSUMED_KIND);
        m.insert("listing_id", c.listing_id);
        m.insert("tx_id", c.tx_id);
        m.insert("consumed_at", c.consumed_at);
        m.into()
    }
}

impl TryFrom<CBOR> for StockConsumed {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CONSUMED_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(StockConsumed {
            listing_id: map.extract::<&str, ListingId>("listing_id")?,
            tx_id: map.extract::<&str, TransactionId>("tx_id")?,
            consumed_at: map.extract::<&str, i64>("consumed_at")?,
        })
    }
}

/// A [`ListingUpdated`] signed by the provider.
pub type SignedListingUpdate = SignedPayload<ListingUpdated>;
/// A [`ListingClosed`] signed by the provider or the station.
pub type SignedListingClose = SignedPayload<ListingClosed>;
/// A [`StockConsumed`] signed by the station (the only party entitled to it).
pub type SignedStockConsumed = SignedPayload<StockConsumed>;

/// Every record on the log concerning one listing, in log order.
///
/// The single scan behind both the append guards here and the state machine —
/// so authorization and replay can never read the log differently.
#[derive(Clone, Debug, Default)]
pub struct ListingRecords {
    /// The creation record, absent if the listing was never published here.
    pub created: Option<Listing>,
    /// The listing as it reads now: every update folded so far applied, and
    /// its stock counted down by the sales since the last record that stated
    /// it.
    current: Option<Listing>,
    /// Every station-attested sale, in log order.
    pub consumed: Vec<StockConsumed>,
    /// The close, if it has happened.
    pub closed: Option<ListingClosed>,
    /// The transactions whose sale has been counted.
    sold: BTreeSet<TransactionId>,
    /// When the stock ran out, if a sale took the last unit or an edit stated
    /// none after one.
    ran_out_at: Option<i64>,
    /// Whether the sale that took the last unit came after the expiry the
    /// listing had then.
    ran_out_after_expiry: bool,
}

impl ListingRecords {
    /// The listing as it currently reads: creation with every update applied
    /// and every sale taken off, in log order. `None` when the listing was never
    /// created here. Its capacity is the units left.
    pub fn current(&self) -> Option<Listing> {
        self.current.clone()
    }

    /// Whether any unit has been sold from a listing that counts its stock. Its
    /// view then counts down, and its signed creation record does not.
    pub fn has_sold_stock(&self) -> bool {
        let counted = self
            .current
            .as_ref()
            .is_some_and(|l| l.availability.capacity.is_some());
        counted && !self.consumed.is_empty()
    }

    /// When the sale recorded last settled, by log position.
    fn last_consumed_at(&self) -> Option<i64> {
        self.consumed.last().map(|c| c.consumed_at)
    }
}

/// Which listings a scan collects.
enum Scope<'a> {
    /// Just this one — what the append guards and [`compute_state`] need.
    One(&'a ListingId),
    /// Every listing on the log, for [`compute_all_active`].
    All,
}

impl Scope<'_> {
    fn wants(&self, id: &ListingId) -> bool {
        match self {
            Scope::One(wanted) => *wanted == id,
            Scope::All => true,
        }
    }
}

/// Folds a decoded creation record into `found` (first valid creation per id
/// wins), returning whether it was the one kept.
fn fold_created(
    found: &mut BTreeMap<ListingId, ListingRecords>,
    scope: &Scope<'_>,
    listing: Listing,
    signer: &Address,
) -> bool {
    if scope.wants(&listing.id) && *signer == listing.provider && listing.validate().is_ok() {
        // First creation wins; a later duplicate id is not a second listing, and
        // `append_listing_created` refuses to write one.
        if let std::collections::btree_map::Entry::Vacant(slot) = found.entry(listing.id) {
            slot.insert(ListingRecords {
                created: Some(listing.clone()),
                current: Some(listing),
                ..ListingRecords::default()
            });
            return true;
        }
    }
    false
}

/// Folds a decoded update: kept only for a listing already created here, by its
/// provider, and not yet closed.
fn fold_updated(
    found: &mut BTreeMap<ListingId, ListingRecords>,
    update: ListingUpdated,
    signer: &Address,
) -> bool {
    // Only a listing this station has already seen created can have authorized
    // records, so anything before its creation is ignored.
    let Some(records) = found.get_mut(&update.listing_id) else {
        return false;
    };
    let Some(provider) = records.created.as_ref().map(|c| c.provider) else {
        return false;
    };
    if records.closed.is_none() && update.signed_by == provider && *signer == update.signed_by {
        let stated = update.patch.availability;
        let last_sale = records.last_consumed_at();
        if let Some(current) = &mut records.current {
            let had_run_out = current.availability.capacity == Some(0);
            *current = update.patch.apply_to(current);
            // Stating the stock states the units left, so every earlier sale is
            // already in the number. A restated zero keeps when it ran out.
            if let Some(availability) = stated {
                if availability.capacity != Some(0) {
                    records.ran_out_at = None;
                    records.ran_out_after_expiry = false;
                } else if !had_run_out {
                    records.ran_out_at = last_sale;
                    records.ran_out_after_expiry = false;
                }
            }
            // An expiry moved past the sell-out makes it one that happened while
            // the listing was on offer.
            if records
                .ran_out_at
                .is_some_and(|at| !has_expired(current, at))
            {
                records.ran_out_after_expiry = false;
            }
            return true;
        }
    }
    false
}

/// Folds a decoded stock-consumed sale: kept only against a created listing and
/// only when signed by the station (ADR-0005).
fn fold_consumed(
    found: &mut BTreeMap<ListingId, ListingRecords>,
    consumed: StockConsumed,
    signer: &Address,
    station: &PublicKey,
) {
    let Some(records) = found.get_mut(&consumed.listing_id) else {
        return;
    };
    // Only the station attests a sale (ADR-0005). A record from anyone else is
    // not evidence of anything and is dropped, exactly as an unauthorized close
    // would be.
    if records.created.is_none() || *signer != Address::from_public_key(*station) {
        return;
    }
    records.consumed.push(consumed);
    // One transaction takes one unit, however often its sale is recorded. Only
    // a listing that counts stock (goods with a capacity) has one to take.
    if !records.sold.insert(consumed.tx_id) {
        return;
    }
    let Some(current) = records.current.as_mut() else {
        return;
    };
    let expires_at = current.expires_at;
    if let Some(left) = current.availability.capacity.as_mut().filter(|l| **l > 0) {
        *left -= 1;
        if *left == 0 {
            // The station's own reading when it recorded the sale, not the log's
            // admission time, which stays ahead after a clock that once was.
            let at = consumed.consumed_at;
            records.ran_out_at = Some(at);
            records.ran_out_after_expiry = expires_at.is_some_and(|expires| at > expires);
        }
    }
}

/// Folds a decoded close: kept for a created, not-yet-closed listing when the
/// signer is entitled to close it for that reason.
fn fold_closed(
    found: &mut BTreeMap<ListingId, ListingRecords>,
    close: ListingClosed,
    signer: &Address,
    station: &PublicKey,
) {
    let Some(records) = found.get_mut(&close.listing_id) else {
        return;
    };
    let Some(provider) = records.created.as_ref().map(|c| c.provider) else {
        return;
    };
    if records.closed.is_none() && closer_is_entitled(signer, &provider, station, close.reason) {
        records.closed = Some(close);
    }
}

/// Folds one listing record of the given `kind` into `found`; any other kind, or
/// a value that does not fit its kind, is ignored.
fn fold_record(
    found: &mut BTreeMap<ListingId, ListingRecords>,
    scope: &Scope<'_>,
    kind: &str,
    cbor: CBOR,
    signer: &Address,
    station: &PublicKey,
) -> bool {
    match kind {
        LISTING_KIND => {
            if let Ok(listing) = Listing::try_from(cbor) {
                return fold_created(found, scope, listing, signer);
            }
        }
        UPDATED_KIND => {
            if let Ok(update) = ListingUpdated::try_from(cbor) {
                return fold_updated(found, update, signer);
            }
        }
        CONSUMED_KIND => {
            if let Ok(consumed) = StockConsumed::try_from(cbor) {
                fold_consumed(found, consumed, signer, station);
            }
        }
        CLOSED_KIND => {
            if let Ok(close) = ListingClosed::try_from(cbor) {
                fold_closed(found, close, signer, station);
            }
        }
        _ => {}
    }
    false
}

/// Every listing as it reads at the log position a replay has reached.
#[derive(Default)]
pub(crate) struct ListingsSoFar(BTreeMap<ListingId, ListingRecords>);

impl ListingsSoFar {
    /// The kinds that decide how a listing reads. A sale only counts down stock.
    pub(crate) const KINDS: [&'static str; 3] = [LISTING_KIND, UPDATED_KIND, CLOSED_KIND];

    pub(crate) fn fold(&mut self, kind: &str, cbor: CBOR, signer: &Address, station: &PublicKey) {
        // A reader can be handed more of the log than it asked for, and this
        // must read the same either way: a sale is not among its kinds.
        if !Self::KINDS.contains(&kind) {
            return;
        }
        let (found, scope) = (&mut self.0, &Scope::All);
        fold_record(found, scope, kind, cbor, signer, station);
    }

    pub(crate) fn get(&self, id: &ListingId) -> Option<&Listing> {
        self.0.get(id)?.current.as_ref()
    }
}

/// Collects the records for every listing in `scope` in **one** pass.
///
/// A payload that is not one of the three marketplace kinds is skipped, as are
/// records outside the scope. Entries whose signer was not entitled to write
/// them are skipped too: an unauthorized record is not evidence of anything, and
/// dropping it here means replay and the append guards agree by construction.
///
/// A key exists in the returned map only once a valid creation record has been
/// seen, which is what makes "no record before creation counts" fall out of the
/// structure rather than out of a separate check.
fn scan(
    log: &AppendLog,
    scope: Scope<'_>,
    station: &PublicKey,
) -> Result<BTreeMap<ListingId, ListingRecords>> {
    let mut found: BTreeMap<ListingId, ListingRecords> = BTreeMap::new();
    let kinds = [LISTING_KIND, UPDATED_KIND, CONSUMED_KIND, CLOSED_KIND];
    for entry in log.iter_kinds(1, &kinds) {
        let entry = entry?;
        let signer = Address::from_public_key(entry.payload.signer);

        // Parse the entry once and dispatch on its `kind`, instead of
        // trial-decoding each of the four listing record types in turn — this scan
        // runs once per listing when the daemon reindexes, so shaving the per-entry
        // decode cost matters quadratically. A malformed or non-listing entry is
        // skipped, exactly as four failed trial decodes were. Each fold is shared
        // with [`scan_all_reference`], so the two differ only in how they select the
        // record type — proven equivalent by `tests/compute_all_dispatch_equivalence.rs`.
        let Ok(KindedCbor {
            kind: Some(kind),
            cbor,
        }) = decode_kinded(&entry.payload.bytes)
        else {
            continue;
        };
        fold_record(&mut found, &scope, &kind, cbor, &signer, station);
    }
    Ok(found)
}

/// The log entries of `listing_id` that a reader checks it from: its creation
/// and each update replay applies, in log order. Empty for a listing never
/// published here.
pub fn signed_history(
    log: &AppendLog,
    listing_id: &ListingId,
    station: &PublicKey,
) -> Result<Vec<LogEntry>> {
    let mut found = BTreeMap::new();
    let mut history = Vec::new();
    for entry in log.iter_kinds(1, &[LISTING_KIND, UPDATED_KIND, CLOSED_KIND]) {
        let entry = entry?;
        let signer = Address::from_public_key(entry.payload.signer);
        let Ok(KindedCbor {
            kind: Some(kind),
            cbor,
        }) = decode_kinded(&entry.payload.bytes)
        else {
            continue;
        };
        let scope = Scope::One(listing_id);
        if fold_record(&mut found, &scope, &kind, cbor, &signer, station) {
            history.push(entry);
        }
    }
    Ok(history)
}

/// Collects every record for `listing_id` in one pass over the log.
///
/// Returns empty records for a listing this log has never seen created.
pub fn listing_records(
    log: &AppendLog,
    listing_id: &ListingId,
    station: &PublicKey,
) -> Result<ListingRecords> {
    Ok(scan(log, Scope::One(listing_id), station)?
        .remove(listing_id)
        .unwrap_or_default())
}

/// Whether this signer may close the listing for this reason: the provider may
/// withdraw their own offer, and the station may attest to expiry or cleanup.
fn closer_is_entitled(
    signer: &Address,
    provider: &Address,
    station: &PublicKey,
    reason: CloseReason,
) -> bool {
    if signer == provider {
        return reason == CloseReason::ProviderClosed;
    }
    *signer == Address::from_public_key(*station) && reason.station_may_sign()
}

/// Publishes a new listing: appends the provider's signed [`Listing`].
///
/// Rejects a listing whose signer is not its provider, one that breaks its own
/// rules, and one already on this log.
pub fn append_listing_created(
    log: &mut AppendLog,
    signed: SignedListing,
    now: i64,
) -> Result<LogEntry> {
    let listing = &signed.payload;
    let signer = Address::from_public_key(signed.signer);
    if signer != listing.provider {
        return Err(LifecycleError::SignerNotProvider {
            signer,
            provider: listing.provider,
        }
        .into());
    }
    listing.validate()?;
    if find_created(log, &listing.id)?.is_some() {
        return Err(LifecycleError::AlreadyCreated(listing.id).into());
    }
    Ok(log.append(signed, now)?)
}

/// Records a provider's change to their listing.
///
/// The patch is applied to the current listing and the result validated, so an
/// update cannot produce a listing that could not have been published.
///
/// `station` is needed to read the listing's history, not to authorize the
/// update: whether the listing is already closed depends on whether a
/// station-signed close counts, which only the station's own key can settle.
pub fn append_listing_updated(
    log: &mut AppendLog,
    signed: SignedListingUpdate,
    station: &PublicKey,
    now: i64,
) -> Result<LogEntry> {
    let update = &signed.payload;
    let signer = Address::from_public_key(signed.signer);
    if signer != update.signed_by {
        return Err(LifecycleError::SignerDisagreesWithContent {
            signer,
            claimed: update.signed_by,
        }
        .into());
    }
    if update.patch.is_empty() {
        return Err(LifecycleError::EmptyPatch(update.listing_id).into());
    }

    let records = listing_records(log, &update.listing_id, station)?;
    let Some(current) = records.current() else {
        return Err(LifecycleError::UnknownListing(update.listing_id).into());
    };
    if let Some(closed) = records.closed {
        return Err(LifecycleError::AlreadyClosed {
            listing_id: update.listing_id,
            closed_at: closed.closed_at,
        }
        .into());
    }
    if signer != current.provider {
        return Err(LifecycleError::SignerNotProvider {
            signer,
            provider: current.provider,
        }
        .into());
    }
    update.patch.apply_to(&current).validate()?;

    Ok(log.append(signed, now)?)
}

/// Closes a listing, signed by the provider or by `station`.
///
/// `station` is passed explicitly because "is this the station" is not something
/// the record can assert about itself — the caller running the station is the
/// only party that knows its key.
pub fn append_listing_closed(
    log: &mut AppendLog,
    signed: SignedListingClose,
    station: &PublicKey,
    now: i64,
) -> Result<LogEntry> {
    let close = signed.payload;
    let signer = Address::from_public_key(signed.signer);

    let records = listing_records(log, &close.listing_id, station)?;
    let Some(current) = records.current() else {
        return Err(LifecycleError::UnknownListing(close.listing_id).into());
    };
    if let Some(existing) = records.closed {
        return Err(LifecycleError::AlreadyClosed {
            listing_id: close.listing_id,
            closed_at: existing.closed_at,
        }
        .into());
    }
    if !closer_is_entitled(&signer, &current.provider, station, close.reason) {
        return Err(LifecycleError::CloseNotPermitted {
            signer,
            reason: close.reason,
        }
        .into());
    }

    Ok(log.append(signed, now)?)
}

/// Records a station-attested sale against a listing: appends a
/// [`StockConsumed`] the station signs when a listing-linked payment settles. Only the station may sign it (ADR-0005), and only against a listing
/// this log has seen created.
///
/// Intentionally does not check capacity or double-consumption: replay takes a
/// unit only from a stock-bearing listing, once for each `tx_id`,
/// so an attestation against a service, a sold-out listing, or a duplicate is
/// simply inert rather than an error — the sweep should never have to reason
/// about listing internals to stay correct.
pub fn append_stock_consumed(
    log: &mut AppendLog,
    signed: SignedStockConsumed,
    station: &PublicKey,
    now: i64,
) -> Result<LogEntry> {
    let consumed = signed.payload;
    let signer = Address::from_public_key(signed.signer);
    if signer != Address::from_public_key(*station) {
        return Err(LifecycleError::ConsumeNotPermitted { signer }.into());
    }
    if find_created(log, &consumed.listing_id)?.is_none() {
        return Err(LifecycleError::UnknownListing(consumed.listing_id).into());
    }
    Ok(log.append(signed, now)?)
}

/// Which listing a log payload concerns, or `None` for a payload that is not one
/// of the three marketplace listing kinds.
///
/// For a caller maintaining a derived view incrementally — the station's search
/// index — which has just appended or replicated entries and needs to
/// know which listings to recompute. The kind discriminants and the record shapes
/// behind them belong to this module, and a daemon matching on kind strings
/// itself would be a second copy of that mapping to keep in step.
///
/// Deliberately **not** an authorization check: it reports which listing the
/// bytes claim to be about, not whether the claim counts. The recompute that
/// follows goes through [`compute_state`], which is where entitlement is decided
/// — so pointing this at an impostor's record costs a wasted recompute and
/// changes no view.
pub fn touched_listing(payload_bytes: &[u8]) -> Option<ListingId> {
    // Parse once and dispatch on `kind` rather than trial-decoding each type.
    let KindedCbor {
        kind: Some(kind),
        cbor,
    } = decode_kinded(payload_bytes).ok()?
    else {
        return None;
    };
    match kind.as_str() {
        LISTING_KIND => Listing::try_from(cbor).ok().map(|l| l.id),
        UPDATED_KIND => ListingUpdated::try_from(cbor).ok().map(|u| u.listing_id),
        CLOSED_KIND => ListingClosed::try_from(cbor).ok().map(|c| c.listing_id),
        CONSUMED_KIND => StockConsumed::try_from(cbor).ok().map(|c| c.listing_id),
        _ => None,
    }
}

/// Finds a listing's creation record without caring about its later history.
fn find_created(log: &AppendLog, listing_id: &ListingId) -> Result<Option<Listing>> {
    for entry in log.iter_kinds(1, &[LISTING_KIND]) {
        let entry = entry?;
        let Ok(Some(listing)) =
            from_canonical_bytes_if_kind::<Listing>(&entry.payload.bytes, LISTING_KIND)
        else {
            continue;
        };
        if listing.id == *listing_id
            && Address::from_public_key(entry.payload.signer) == listing.provider
            && listing.validate().is_ok()
        {
            return Ok(Some(listing));
        }
    }
    Ok(None)
}

/// Where a listing stands, derived by replaying the log.
///
/// This is a *computed view*, never stored: the records in [`ListingRecords`]
/// are the facts, and the state is what they add up to at a given `now`. Two
/// stations holding the same records agree on the state without having to
/// exchange it.
#[derive(Clone, Debug, PartialEq)]
pub enum ListingState {
    /// Built but not yet published, so no record of it exists anywhere.
    ///
    /// [`compute_state`] never returns this — a listing absent from the log is
    /// `Ok(None)`, because the log cannot distinguish "drafted elsewhere" from
    /// "never existed". The variant is for a caller holding a [`Listing`] it has
    /// not appended yet, so that such a listing has a name in the same
    /// vocabulary as a published one.
    Draft,
    /// Published, not closed, and not past its expiry: on offer.
    Active(Listing),
    /// Closed for good. Terminal — no later record changes it.
    Closed {
        /// The listing as it last read before closing.
        listing: Listing,
        /// Why it closed.
        reason: CloseReason,
        /// When, from the closer's clock.
        closed_at: i64,
    },
    /// `expires_at` has passed but no close record has been written yet.
    ///
    /// A real state, not a gap in the data: the station's sweep converts it to a
    /// signed [`ListingClosed`] eventually, and until it does, every reader must
    /// already treat the listing as off the market (ADR-0010). Sweep latency
    /// must never be what decides whether a stale listing can be bought.
    Expired {
        /// The listing as it last read.
        listing: Listing,
    },
}

impl ListingState {
    /// The listing itself, whatever state it is in. `None` only for
    /// [`Draft`](ListingState::Draft), which holds no listing.
    pub fn listing(&self) -> Option<&Listing> {
        match self {
            ListingState::Draft => None,
            ListingState::Active(listing)
            | ListingState::Closed { listing, .. }
            | ListingState::Expired { listing } => Some(listing),
        }
    }

    /// The listing, if it can be bought: on offer, and the enrollment of its
    /// provider not ended (ADR-0049).
    pub fn offered_listing(&self, enrollments: &Enrollments) -> Option<&Listing> {
        match self {
            ListingState::Active(listing) if !enrollments.has_ended(&listing.provider) => {
                Some(listing)
            }
            _ => None,
        }
    }

    /// Whether the listing is on offer right now, as far as its own records say.
    ///
    /// The one question most callers actually have, answered in one place so
    /// that "expired but not yet swept" cannot be read as purchasable by a
    /// caller who forgot the case.
    pub fn is_on_offer(&self) -> bool {
        matches!(self, ListingState::Active(_))
    }
}

/// Whether `expires_at` has passed at `now`.
///
/// The window is inclusive of its last second — expiry at `t` means the listing
/// stands *through* `t`, matching `rrn_ledger`'s `proposed_at <= now <=
/// expires_at`. Unlike the ledger, no clock-skew grace is allowed: skew there
/// buys a live handshake room to complete, whereas here it would keep an expired
/// listing purchasable for a few seconds longer, and ADR-0010 puts the burden of
/// error on closing early rather than selling late.
fn has_expired(listing: &Listing, now: i64) -> bool {
    listing
        .expires_at
        .is_some_and(|expires_at| now > expires_at)
}

/// Resolves records into the state they add up to at `now`.
fn state_of(records: &ListingRecords, now: i64) -> Option<ListingState> {
    let listing = records.current()?;
    // A signed close is terminal and records *why* the listing ended, so it wins
    // over a derived sold-out: a listing closed after its expiry passed reads as
    // `Closed`, not `Expired`, and the same holds for a provider close that
    // landed alongside its final sales.
    if let Some(closed) = records.closed {
        return Some(ListingState::Closed {
            listing,
            reason: closed.reason,
            closed_at: closed.closed_at,
        });
    }
    // When the last unit goes, the listing is sold out — derived here, never a
    // stored close. A sale recorded after it had expired takes its unit without
    // renaming why the listing ended; should it not read expired now, it still
    // reads sold out, so that nothing with no units left is on offer.
    let expired = has_expired(&listing, now);
    if listing.availability.capacity == Some(0) && !(expired && records.ran_out_after_expiry) {
        return Some(ListingState::Closed {
            listing,
            reason: CloseReason::SoldOut,
            closed_at: records.ran_out_at.unwrap_or(now),
        });
    }
    if expired {
        return Some(ListingState::Expired { listing });
    }
    Some(ListingState::Active(listing))
}

/// Where one listing stands at `now`, or `None` if this log has no valid
/// creation record for it.
///
/// `station` is needed because whether the listing is closed depends on whether
/// a station-signed close counts, which only the station's own key settles —
/// the same reason [`append_listing_closed`] takes it.
pub fn compute_state(
    log: &AppendLog,
    listing_id: &ListingId,
    station: &PublicKey,
    now: i64,
) -> Result<Option<ListingState>> {
    let records = listing_records(log, listing_id, station)?;
    Ok(state_of(&records, now))
}

/// Every listing on offer at `now`, in a deterministic order.
///
/// One pass over the log for all listings, not one pass each: the browse index
/// this feeds would otherwise replay the listing records once per listing on
/// the station's single writer thread.
///
/// Results are ordered by [`ListingId`], which is a content address — so two
/// stations return the same order even if gossip delivered the entries to them
/// in different sequences. Ordering by anything chronological would not survive
/// that. Ranking for display is [`search`](crate::search)'s job, not this
/// function's.
pub fn compute_all_active(log: &AppendLog, station: &PublicKey, now: i64) -> Result<Vec<Listing>> {
    Ok(compute_all(log, station, now)?
        .into_values()
        .filter_map(|state| match state {
            ListingState::Active(listing) => Some(listing),
            _ => None,
        })
        .collect())
}

/// Every listing this log has seen, with the state it is in at `now`, keyed by
/// content address.
///
/// The whole picture in one replay — what the materialized index
/// rebuilds from, since it stores closed listings too and cannot be built from
/// the active set alone.
pub fn compute_all(
    log: &AppendLog,
    station: &PublicKey,
    now: i64,
) -> Result<BTreeMap<ListingId, ListingState>> {
    Ok(scan(log, Scope::All, station)?
        .into_iter()
        .filter_map(|(id, records)| state_of(&records, now).map(|state| (id, state)))
        .collect())
}

/// Like [`scan`] with [`Scope::All`], but selects each record type by
/// **trial decoding** rather than kind dispatch — the pre-dispatch path, folding
/// through the same `fold_*` helpers. Kept only as the oracle for the
/// `compute_all_dispatch_equivalence` test.
#[doc(hidden)]
fn scan_all_reference(
    log: &AppendLog,
    station: &PublicKey,
) -> Result<BTreeMap<ListingId, ListingRecords>> {
    use rrn_crypto::serialize::from_canonical_bytes;
    let scope = Scope::All;
    let mut found: BTreeMap<ListingId, ListingRecords> = BTreeMap::new();
    for entry in log.iter_from(1) {
        let entry = entry?;
        let signer = Address::from_public_key(entry.payload.signer);
        let bytes = &entry.payload.bytes;
        if let Ok(listing) = from_canonical_bytes::<Listing>(bytes) {
            fold_created(&mut found, &scope, listing, &signer);
        } else if let Ok(update) = from_canonical_bytes::<ListingUpdated>(bytes) {
            fold_updated(&mut found, update, &signer);
        } else if let Ok(consumed) = from_canonical_bytes::<StockConsumed>(bytes) {
            fold_consumed(&mut found, consumed, &signer, station);
        } else if let Ok(close) = from_canonical_bytes::<ListingClosed>(bytes) {
            fold_closed(&mut found, close, &signer, station);
        }
    }
    Ok(found)
}

/// The trial-decode counterpart of [`compute_all`], kept only as the oracle for
/// `tests/compute_all_dispatch_equivalence.rs`, which asserts it reproduces
/// [`compute_all`] over generated listing lifecycles — so kind dispatch is proven
/// to select the same record (or the same skip) as trial decoding. Not used in
/// production.
#[doc(hidden)]
pub fn compute_all_reference(
    log: &AppendLog,
    station: &PublicKey,
    now: i64,
) -> Result<BTreeMap<ListingId, ListingState>> {
    Ok(scan_all_reference(log, station)?
        .into_iter()
        .filter_map(|(id, records)| state_of(&records, now).map(|state| (id, state)))
        .collect())
}

/// A lifecycle record the log would not accept. One variant per rule, so a
/// caller can tell which entitlement was missing.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum LifecycleError {
    /// The envelope's signer is not the listing's provider.
    #[error("record signed by {signer}, but the listing's provider is {provider}")]
    SignerNotProvider {
        /// Who signed.
        signer: Address,
        /// Who was entitled to.
        provider: Address,
    },
    /// The record's own `signed_by` disagrees with who actually signed it.
    #[error("record signed by {signer} claims to be from {claimed}")]
    SignerDisagreesWithContent {
        /// Who signed the envelope.
        signer: Address,
        /// Who the content says signed it.
        claimed: Address,
    },
    /// A listing with this id is already on the log.
    #[error("listing {0} has already been created")]
    AlreadyCreated(ListingId),
    /// No creation record for this id — nothing to update or close.
    #[error("no listing {0} on this log")]
    UnknownListing(ListingId),
    /// The listing is already closed; `Closed` is terminal.
    #[error("listing {listing_id} was closed at {closed_at}")]
    AlreadyClosed {
        /// The listing.
        listing_id: ListingId,
        /// When it was closed.
        closed_at: i64,
    },
    /// An update that changes nothing — a permanent log entry for no effect.
    #[error("update to listing {0} changes nothing")]
    EmptyPatch(ListingId),
    /// This signer may not close the listing for this reason. In particular the
    /// station may attest to expiry or cleanup but never to a provider's
    /// withdrawal.
    #[error("{signer} may not close a listing as {reason:?}")]
    CloseNotPermitted {
        /// Who tried.
        signer: Address,
        /// The reason they claimed.
        reason: CloseReason,
    },
    /// Only the station may attest a sale; this signer is not it.
    #[error("{signer} may not attest a sale — only the station can")]
    ConsumeNotPermitted {
        /// Who tried.
        signer: Address,
    },
}

rrn_reason::reasons! {
    LifecycleError = "marketplace.lifecycle";
    coded {
        AlreadyCreated => "already_created",
        AlreadyClosed => "already_closed",
    }
    unassigned {
        SignerNotProvider, SignerDisagreesWithContent, UnknownListing, EmptyPatch,
        CloseNotPermitted, ConsumeNotPermitted,
    }
}

#[cfg(test)]
mod tests {
    /// Fixed admission time; nothing in these tests reads `created_at` (ADR-0022).
    const NOW: i64 = 1_800_000_000;
    use super::*;
    use crate::listing::{AvailabilityStatus, ListingError, PricingModel, Requirements, Surface};
    use crate::Error;
    use rrn_crypto::keypair::Keypair;
    use rrn_storage::db::Database;
    use rrn_storage::migrations;

    fn open_log_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    const CREATED_AT: i64 = 1_800_000_000;
    const EXPIRES_AT: i64 = 1_900_000_000;

    fn listing_of(provider: &Keypair) -> Listing {
        listing_expiring(provider, Some(EXPIRES_AT))
    }

    fn listing_expiring(provider: &Keypair, expires_at: Option<i64>) -> Listing {
        Listing::new(
            Address::from_public_key(provider.public_key()),
            "blue_ridge_collective".into(),
            Surface::Goods,
            "food".into(),
            "Winter squash, by the crate".into(),
            "Picked this week.".into(),
            Pricing {
                amount_centi: 250,
                model: PricingModel::Fixed,
                negotiable: false,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: Some(12),
                next_slot: None,
            },
            Requirements {
                min_reputation: 0.0,
                community_member_only: false,
                federation_only: false,
            },
            1,
            false,
            CREATED_AT,
            expires_at,
        )
        .unwrap()
    }

    fn price_patch(amount_centi: i64) -> ListingPatch {
        ListingPatch {
            pricing: Some(Pricing {
                amount_centi,
                model: PricingModel::Fixed,
                negotiable: false,
            }),
            ..ListingPatch::empty()
        }
    }

    fn update_of(
        provider: &Keypair,
        listing: &Listing,
        patch: ListingPatch,
    ) -> SignedListingUpdate {
        SignedPayload::sign(
            ListingUpdated {
                listing_id: listing.id,
                patch,
                signed_by: Address::from_public_key(provider.public_key()),
            },
            provider,
        )
    }

    fn close_of(signer: &Keypair, listing: &Listing, reason: CloseReason) -> SignedListingClose {
        SignedPayload::sign(
            ListingClosed {
                listing_id: listing.id,
                reason,
                closed_at: 1_850_000_000,
            },
            signer,
        )
    }

    #[test]
    fn creating_puts_one_entry_on_the_log_that_reads_back() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);

        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        assert_eq!(log.iter_from(1).count(), 1);
        let records = listing_records(&log, &listing.id, &station.public_key()).unwrap();
        assert_eq!(records.created, Some(listing.clone()));
        assert_eq!(records.current(), Some(listing));
    }

    #[test]
    fn updating_adds_an_entry_and_the_current_listing_reflects_it() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        append_listing_updated(
            &mut log,
            update_of(&provider, &listing, price_patch(199)),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        assert_eq!(log.iter_from(1).count(), 2);
        let records = listing_records(&log, &listing.id, &station.public_key()).unwrap();
        let current = records.current().unwrap();
        assert_eq!(current.pricing.amount_centi, 199);
        // The creation record is untouched — the log is a history, not a cell.
        assert_eq!(records.created.unwrap().pricing.amount_centi, 250);
    }

    #[test]
    fn an_update_does_not_move_the_listings_identity() {
        let provider = Keypair::generate();
        let listing = listing_of(&provider);
        let patched = price_patch(199).apply_to(&listing);

        assert_eq!(patched.id, listing.id);

        // A patched listing is the one `Listing` whose id is *not* the hash of
        // its own fields: identity is fixed at publication, so that updates
        // reference something stable. Encoding one as a `listing.v1` record
        // would therefore mint a second listing — which is why nothing does,
        // and why an update is its own record kind.
        let recomputed: Listing = rrn_crypto::serialize::from_canonical_bytes(
            &rrn_crypto::serialize::to_canonical_bytes(patched.clone()),
        )
        .unwrap();
        assert_ne!(recomputed.id, patched.id);
    }

    #[test]
    fn closing_adds_a_third_entry_and_is_terminal() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();
        append_listing_updated(
            &mut log,
            update_of(&provider, &listing, price_patch(199)),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        append_listing_closed(
            &mut log,
            close_of(&provider, &listing, CloseReason::ProviderClosed),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        assert_eq!(log.iter_from(1).count(), 3);
        let records = listing_records(&log, &listing.id, &station.public_key()).unwrap();
        assert_eq!(
            records.closed.map(|c| c.reason),
            Some(CloseReason::ProviderClosed)
        );

        // A second close, and any later update, are refused.
        let err = append_listing_closed(
            &mut log,
            close_of(&provider, &listing, CloseReason::ProviderClosed),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::AlreadyClosed { .. })
        ));
        let err = append_listing_updated(
            &mut log,
            update_of(&provider, &listing, price_patch(150)),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::AlreadyClosed { .. })
        ));
        assert_eq!(log.iter_from(1).count(), 3);
    }

    #[test]
    fn only_the_provider_may_publish_their_own_listing() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let impostor = Keypair::generate();

        let err = append_listing_created(
            &mut log,
            SignedPayload::sign(listing_of(&provider), &impostor),
            NOW,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::SignerNotProvider { .. })
        ));
        assert_eq!(log.iter_from(1).count(), 0);
    }

    #[test]
    fn an_invalid_listing_never_reaches_the_log() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let mut listing = listing_of(&provider);
        listing.title = String::new();

        let err = append_listing_created(&mut log, SignedPayload::sign(listing, &provider), NOW)
            .unwrap_err();

        assert!(matches!(err, Error::Listing(ListingError::EmptyTitle)));
        assert_eq!(log.iter_from(1).count(), 0);
    }

    #[test]
    fn a_listing_cannot_be_created_twice() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        let err = append_listing_created(&mut log, SignedPayload::sign(listing, &provider), NOW)
            .unwrap_err();

        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::AlreadyCreated(_))
        ));
        assert_eq!(log.iter_from(1).count(), 1);
    }

    #[test]
    fn only_the_provider_may_update() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let impostor = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // Signed by someone else, and honest about it in the content.
        let err = append_listing_updated(
            &mut log,
            update_of(&impostor, &listing, price_patch(1)),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::SignerNotProvider { .. })
        ));

        // Signed by someone else while claiming to be the provider — caught
        // earlier, by the content disagreeing with the signature.
        let lie = SignedPayload::sign(
            ListingUpdated {
                listing_id: listing.id,
                patch: price_patch(1),
                signed_by: listing.provider,
            },
            &impostor,
        );
        let err = append_listing_updated(&mut log, lie, &station.public_key(), NOW).unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::SignerDisagreesWithContent { .. })
        ));
        assert_eq!(log.iter_from(1).count(), 1);
    }

    #[test]
    fn a_patch_cannot_produce_a_listing_that_could_not_be_published() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // Goods may not be subsidized — the same rule `Listing::new` enforces.
        let err = append_listing_updated(
            &mut log,
            update_of(&provider, &listing, price_patch(-1)),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Listing(ListingError::NegativeAmount { .. })
        ));

        // Nor may an update move the expiry to before the listing existed.
        let backdated = ListingPatch {
            expires_at: ExpiryPatch::Set(listing.created_at - 1),
            ..ListingPatch::empty()
        };
        let err = append_listing_updated(
            &mut log,
            update_of(&provider, &listing, backdated),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Listing(ListingError::ExpiryNotAfterCreation { .. })
        ));
        assert_eq!(log.iter_from(1).count(), 1);
    }

    #[test]
    fn a_fixed_price_recurring_listing_stays_in_the_contract_range() {
        use crate::listing::{Frequency, RecurringTerms, MAX_CONTRACT_CHARGE_CENTI};

        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let recurring_at = |amount_centi: i64, negotiable: bool| {
            let mut listing = listing_of(&provider);
            listing.surface = Surface::Services;
            listing.pricing = Pricing {
                amount_centi,
                model: PricingModel::Fixed,
                negotiable,
            };
            listing.with_recurring(RecurringTerms {
                frequency: Frequency::Weekly,
                duration_periods: 4,
                notice_period_days: 7,
                early_termination_penalty_centi: 0,
            })
        };
        let out_of_range = MAX_CONTRACT_CHARGE_CENTI + 1;

        // Publishing a fixed price no contract could charge is refused.
        let fixed = recurring_at(out_of_range, false);
        let err =
            append_listing_created(&mut log, SignedPayload::sign(fixed.clone(), &provider), NOW)
                .unwrap_err();
        assert!(matches!(
            err,
            Error::Listing(ListingError::RecurringPriceOutOfRange { .. })
        ));

        // Replication bypasses that door; replay skips the creation record, so
        // nothing can attach to the listing.
        log.append(SignedPayload::sign(fixed.clone(), &provider), NOW)
            .unwrap();
        let records = listing_records(&log, &fixed.id, &station.public_key()).unwrap();
        assert_eq!(records.created, None);
        assert_eq!(
            compute_all_active(&log, &station.public_key(), NOW).unwrap(),
            vec![]
        );

        // An in-range fixed listing cannot be patched out of range.
        let in_range = recurring_at(MAX_CONTRACT_CHARGE_CENTI, false);
        append_listing_created(
            &mut log,
            SignedPayload::sign(in_range.clone(), &provider),
            NOW,
        )
        .unwrap();
        let err = append_listing_updated(
            &mut log,
            update_of(&provider, &in_range, price_patch(out_of_range)),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Listing(ListingError::RecurringPriceOutOfRange { .. })
        ));

        // A negotiable listing may ask more — the agreed offer is bounded by the
        // contract instead — but cannot then stop inviting offers at that price.
        let negotiable = recurring_at(out_of_range, true);
        append_listing_created(
            &mut log,
            SignedPayload::sign(negotiable.clone(), &provider),
            NOW,
        )
        .unwrap();
        let err = append_listing_updated(
            &mut log,
            update_of(&provider, &negotiable, price_patch(out_of_range)),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Listing(ListingError::RecurringPriceOutOfRange { .. })
        ));

        let mut active: Vec<ListingId> = compute_all_active(&log, &station.public_key(), NOW)
            .unwrap()
            .into_iter()
            .map(|l| l.id)
            .collect();
        active.sort();
        let mut expected = vec![in_range.id, negotiable.id];
        expected.sort();
        assert_eq!(active, expected);
    }

    #[test]
    fn an_empty_patch_is_refused() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        let err = append_listing_updated(
            &mut log,
            update_of(&provider, &listing, ListingPatch::empty()),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();

        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::EmptyPatch(_))
        ));
    }

    #[test]
    fn an_expiry_can_be_cleared_as_well_as_moved() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        let cleared = ListingPatch {
            expires_at: ExpiryPatch::Clear,
            ..ListingPatch::empty()
        };
        append_listing_updated(
            &mut log,
            update_of(&provider, &listing, cleared),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        let records = listing_records(&log, &listing.id, &station.public_key()).unwrap();
        assert_eq!(records.current().unwrap().expires_at, None);
    }

    #[test]
    fn the_station_may_close_for_expiry_but_never_as_the_provider() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // The station claiming the provider withdrew is the one thing ADR-0010
        // forbids it: it would be attesting to someone else's decision.
        let err = append_listing_closed(
            &mut log,
            close_of(&station, &listing, CloseReason::ProviderClosed),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::CloseNotPermitted { .. })
        ));

        append_listing_closed(
            &mut log,
            close_of(&station, &listing, CloseReason::ExpirationReached),
            &station.public_key(),
            NOW,
        )
        .unwrap();
        let records = listing_records(&log, &listing.id, &station.public_key()).unwrap();
        assert_eq!(
            records.closed.map(|c| c.reason),
            Some(CloseReason::ExpirationReached)
        );
    }

    #[test]
    fn a_provider_may_not_claim_the_stations_reasons() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        for reason in [CloseReason::ExpirationReached, CloseReason::StationCleanup] {
            let err = append_listing_closed(
                &mut log,
                close_of(&provider, &listing, reason),
                &station.public_key(),
                NOW,
            )
            .unwrap_err();
            assert!(matches!(
                err,
                Error::Lifecycle(LifecycleError::CloseNotPermitted { .. })
            ));
        }
    }

    #[test]
    fn a_stranger_may_not_close_a_listing() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let stranger = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        for reason in [
            CloseReason::ProviderClosed,
            CloseReason::ExpirationReached,
            CloseReason::StationCleanup,
        ] {
            let err = append_listing_closed(
                &mut log,
                close_of(&stranger, &listing, reason),
                &station.public_key(),
                NOW,
            )
            .unwrap_err();
            assert!(matches!(
                err,
                Error::Lifecycle(LifecycleError::CloseNotPermitted { .. })
            ));
        }
    }

    #[test]
    fn updating_or_closing_an_unknown_listing_is_refused() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);

        let err = append_listing_updated(
            &mut log,
            update_of(&provider, &listing, price_patch(1)),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::UnknownListing(_))
        ));

        let err = append_listing_closed(
            &mut log,
            close_of(&provider, &listing, CloseReason::ProviderClosed),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::UnknownListing(_))
        ));
    }

    #[test]
    fn replay_ignores_records_a_gossiped_entry_could_carry() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let impostor = Keypair::generate();
        let station = Keypair::generate();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // Bypass the append guards exactly as replication does, then check that
        // replay reaches the same verdict the write path would have.
        log.append(update_of(&impostor, &listing, price_patch(1)), 0)
            .unwrap();
        log.append(
            close_of(&impostor, &listing, CloseReason::ProviderClosed),
            0,
        )
        .unwrap();

        let records = listing_records(&log, &listing.id, &station.public_key()).unwrap();
        assert_eq!(records.current(), records.created);
        assert!(records.closed.is_none());
        assert_eq!(records.current(), Some(listing));
    }

    #[test]
    fn record_roundtrips_and_wire_tags_are_stable() {
        let provider = Keypair::generate();
        let listing = listing_of(&provider);

        let update = ListingUpdated {
            listing_id: listing.id,
            patch: ListingPatch {
                pricing: Some(Pricing {
                    amount_centi: 199,
                    model: PricingModel::Negotiable,
                    negotiable: true,
                }),
                description: Some("Now by the half-crate too.".into()),
                availability: None,
                expires_at: ExpiryPatch::Clear,
            },
            signed_by: listing.provider,
        };
        let cbor: CBOR = update.clone().into();
        assert_eq!(ListingUpdated::try_from(cbor).unwrap(), update);

        // An unchanged expiry must survive as unchanged, not collapse to Clear.
        let untouched = ListingUpdated {
            patch: price_patch(1),
            ..update.clone()
        };
        let cbor: CBOR = untouched.clone().into();
        assert_eq!(ListingUpdated::try_from(cbor).unwrap(), untouched);

        let close = ListingClosed {
            listing_id: listing.id,
            reason: CloseReason::StationCleanup,
            closed_at: 1_850_000_000,
        };
        let cbor: CBOR = close.into();
        assert_eq!(ListingClosed::try_from(cbor).unwrap(), close);

        for (reason, tag) in [
            (CloseReason::ExpirationReached, "expiration_reached"),
            (CloseReason::ProviderClosed, "provider_closed"),
            (CloseReason::StationCleanup, "station_cleanup"),
        ] {
            let cbor: CBOR = reason.into();
            assert_eq!(cbor.clone().try_into_text().unwrap(), tag);
            assert_eq!(CloseReason::try_from(cbor).unwrap(), reason);
        }
    }

    // --- the state machine -----------------------------------------------

    /// A moment comfortably inside the listing's window.
    const WHILE_OPEN: i64 = 1_850_000_000;

    #[test]
    fn a_listing_walks_from_active_through_an_update_to_closed() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = listing_of(&provider);

        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();
        let state = compute_state(&log, &listing.id, &station_key, WHILE_OPEN)
            .unwrap()
            .unwrap();
        assert_eq!(state, ListingState::Active(listing.clone()));
        assert!(state.is_on_offer());

        // An update leaves it active, carrying the patched content.
        append_listing_updated(
            &mut log,
            update_of(&provider, &listing, price_patch(199)),
            &station_key,
            NOW,
        )
        .unwrap();
        let state = compute_state(&log, &listing.id, &station_key, WHILE_OPEN)
            .unwrap()
            .unwrap();
        assert!(state.is_on_offer());
        assert_eq!(state.listing().unwrap().pricing.amount_centi, 199);

        append_listing_closed(
            &mut log,
            close_of(&provider, &listing, CloseReason::ProviderClosed),
            &station_key,
            NOW,
        )
        .unwrap();
        let state = compute_state(&log, &listing.id, &station_key, WHILE_OPEN)
            .unwrap()
            .unwrap();
        assert!(!state.is_on_offer());
        assert!(matches!(
            state,
            ListingState::Closed {
                reason: CloseReason::ProviderClosed,
                closed_at: 1_850_000_000,
                ..
            }
        ));
        // The closed state keeps the listing as it last read, not as published.
        assert_eq!(state.listing().unwrap().pricing.amount_centi, 199);
    }

    // --- Stock consumption on settlement -----------------------------------

    fn tx(n: u8) -> TransactionId {
        TransactionId(rrn_crypto::hash::Hash::from_bytes([n; 32]))
    }

    fn consumed(listing: &Listing, tx_id: TransactionId, at: i64) -> StockConsumed {
        StockConsumed {
            listing_id: listing.id,
            tx_id,
            consumed_at: at,
        }
    }

    fn records_with(listing: Listing, consumed: Vec<StockConsumed>) -> ListingRecords {
        let station = Keypair::generate().public_key();
        let signer = Address::from_public_key(station);
        let (id, provider) = (listing.id, listing.provider);
        let mut found = BTreeMap::new();
        assert!(fold_created(&mut found, &Scope::All, listing, &provider));
        for sale in consumed {
            fold_consumed(&mut found, sale, &signer, &station);
        }
        found.remove(&id).unwrap()
    }

    #[test]
    fn a_stock_consumed_record_roundtrips() {
        let listing = listing_of(&Keypair::generate());
        let record = consumed(&listing, tx(7), WHILE_OPEN);
        let cbor: CBOR = record.into();
        assert_eq!(StockConsumed::try_from(cbor).unwrap(), record);
    }

    #[test]
    fn sales_take_units_and_the_last_one_sells_out() {
        let mut listing = listing_of(&Keypair::generate());
        listing.availability.capacity = Some(2);

        // One sale: a unit gone, still on offer.
        let one = records_with(listing.clone(), vec![consumed(&listing, tx(1), WHILE_OPEN)]);
        let state = state_of(&one, WHILE_OPEN).unwrap();
        assert!(state.is_on_offer());
        assert_eq!(state.listing().unwrap().availability.capacity, Some(1));

        // A second, distinct sale takes the last unit: sold out, off offer, and
        // closed as of the settling sale — all derived, no stored close record.
        let two = records_with(
            listing.clone(),
            vec![
                consumed(&listing, tx(1), WHILE_OPEN),
                consumed(&listing, tx(2), WHILE_OPEN + 5),
            ],
        );
        let state = state_of(&two, WHILE_OPEN + 5).unwrap();
        assert!(!state.is_on_offer());
        assert!(matches!(
            state,
            ListingState::Closed {
                reason: CloseReason::SoldOut,
                closed_at,
                ..
            } if closed_at == WHILE_OPEN + 5
        ));
        assert_eq!(state.listing().unwrap().availability.capacity, Some(0));
    }

    #[test]
    fn a_listing_reads_the_units_left_in_every_state() {
        let mut listing = listing_of(&Keypair::generate());
        listing.availability.capacity = Some(2);
        let one_sold = vec![consumed(&listing, tx(1), WHILE_OPEN)];
        let both_sold = vec![
            consumed(&listing, tx(1), WHILE_OPEN),
            consumed(&listing, tx(2), WHILE_OPEN),
        ];

        for (sales, left) in [(one_sold, 1), (both_sold, 0)] {
            let mut records = records_with(listing.clone(), sales);
            let units = |records: &ListingRecords, now| {
                let state = state_of(records, now).unwrap();
                state.listing().unwrap().availability.capacity
            };
            assert_eq!(units(&records, WHILE_OPEN), Some(left));
            assert_eq!(units(&records, i64::MAX), Some(left), "past its expiry");
            for reason in [
                CloseReason::ProviderClosed,
                CloseReason::ExpirationReached,
                CloseReason::StationCleanup,
            ] {
                records.closed = Some(ListingClosed {
                    listing_id: listing.id,
                    reason,
                    closed_at: WHILE_OPEN,
                });
                assert_eq!(units(&records, WHILE_OPEN), Some(left), "{reason:?}");
            }
        }
    }

    #[test]
    fn a_duplicate_sale_takes_no_second_unit() {
        let mut listing = listing_of(&Keypair::generate());
        listing.availability.capacity = Some(2);
        // The same transaction attested twice (gossip, replay) is one sale.
        let records = records_with(
            listing.clone(),
            vec![
                consumed(&listing, tx(1), WHILE_OPEN),
                consumed(&listing, tx(1), WHILE_OPEN),
            ],
        );
        let state = state_of(&records, WHILE_OPEN).unwrap();
        assert!(state.is_on_offer());
        assert_eq!(state.listing().unwrap().availability.capacity, Some(1));
    }

    #[test]
    fn a_sale_against_a_listing_that_tracks_no_stock_is_inert() {
        let mut listing = listing_of(&Keypair::generate());
        listing.availability.capacity = None; // a service slot or commons offer
        let records = records_with(listing.clone(), vec![consumed(&listing, tx(1), WHILE_OPEN)]);
        assert_eq!(
            state_of(&records, WHILE_OPEN).unwrap(),
            ListingState::Active(listing)
        );
    }

    #[test]
    fn only_the_station_may_attest_a_sale() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // The provider — anyone but the station — may not attest a sale.
        let record = consumed(&listing, tx(1), WHILE_OPEN);
        let err = append_stock_consumed(
            &mut log,
            SignedPayload::sign(record, &provider),
            &station_key,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Lifecycle(LifecycleError::ConsumeNotPermitted { .. })
        ));

        // The station may, and the listing reads one unit lighter.
        append_stock_consumed(
            &mut log,
            SignedPayload::sign(record, &station),
            &station_key,
            NOW,
        )
        .unwrap();
        let state = compute_state(&log, &listing.id, &station_key, WHILE_OPEN)
            .unwrap()
            .unwrap();
        assert_eq!(state.listing().unwrap().availability.capacity, Some(11));
    }

    /// A counted listing on a log, and the three things that move its stock.
    struct Stocked {
        db: Database,
        provider: Keypair,
        station: Keypair,
        listing: Listing,
        sales: std::cell::Cell<u8>,
    }

    impl Stocked {
        fn new(capacity: u32) -> Self {
            let (provider, station) = (Keypair::generate(), Keypair::generate());
            let mut listing = listing_of(&provider);
            listing.availability.capacity = Some(capacity);
            let listing = Listing::new(
                listing.provider,
                listing.community,
                listing.surface,
                listing.category,
                listing.title,
                listing.description,
                listing.pricing,
                listing.availability,
                listing.requirements,
                listing.oracle_tier,
                listing.federation_visible,
                listing.created_at,
                listing.expires_at,
            )
            .unwrap();
            let db = open_log_db();
            append_listing_created(
                &mut AppendLog::new(&db),
                SignedPayload::sign(listing.clone(), &provider),
                NOW,
            )
            .unwrap();
            Self {
                db,
                provider,
                station,
                listing,
                sales: std::cell::Cell::new(0),
            }
        }

        /// One more sale, of a transaction not sold before.
        fn sell(&self, at: i64) {
            self.sales.set(self.sales.get() + 1);
            self.record_sale(tx(self.sales.get()), at);
        }

        fn record_sale(&self, tx_id: TransactionId, at: i64) {
            append_stock_consumed(
                &mut AppendLog::new(&self.db),
                SignedPayload::sign(consumed(&self.listing, tx_id, at), &self.station),
                &self.station.public_key(),
                at,
            )
            .unwrap();
        }

        fn edit(&self, patch: ListingPatch, at: i64) {
            let update = ListingUpdated {
                listing_id: self.listing.id,
                patch,
                signed_by: self.listing.provider,
            };
            append_listing_updated(
                &mut AppendLog::new(&self.db),
                SignedPayload::sign(update, &self.provider),
                &self.station.public_key(),
                at,
            )
            .unwrap();
        }

        fn state_stock(&self, capacity: u32, at: i64) {
            let availability = Availability {
                capacity: Some(capacity),
                ..self.listing.availability
            };
            self.edit(
                ListingPatch {
                    availability: Some(availability),
                    ..ListingPatch::empty()
                },
                at,
            );
        }

        fn reads(&self, now: i64) -> ListingState {
            compute_state(
                &AppendLog::new(&self.db),
                &self.listing.id,
                &self.station.public_key(),
                now,
            )
            .unwrap()
            .unwrap()
        }

        fn left(&self, now: i64) -> u32 {
            self.reads(now)
                .listing()
                .unwrap()
                .availability
                .capacity
                .unwrap()
        }
    }

    #[test]
    fn an_edit_states_the_units_left_and_only_later_sales_come_off() {
        let stocked = Stocked::new(5);
        stocked.sell(NOW + 1);
        stocked.state_stock(4, NOW + 2);
        assert_eq!(stocked.left(NOW + 2), 4, "the sale is already in the count");
        stocked.sell(NOW + 3);
        assert_eq!(stocked.left(NOW + 3), 3);

        // An edit that leaves availability alone states nothing.
        stocked.edit(
            ListingPatch {
                description: Some("Still picking.".into()),
                ..ListingPatch::empty()
            },
            NOW + 4,
        );
        assert_eq!(stocked.left(NOW + 4), 3);
    }

    #[test]
    fn a_sold_out_listing_is_restocked_by_an_edit() {
        let stocked = Stocked::new(1);
        stocked.sell(NOW + 1);
        assert!(!stocked.reads(NOW + 1).is_on_offer());

        stocked.state_stock(2, NOW + 2);

        assert!(stocked.reads(NOW + 2).is_on_offer());
        assert_eq!(stocked.left(NOW + 2), 2);
    }

    #[test]
    fn a_late_sale_changes_neither_why_nor_when_a_listing_ended() {
        // Sold out, then one more sale recorded.
        let stocked = Stocked::new(1);
        stocked.sell(NOW + 1);
        let sold_out = stocked.reads(NOW + 5);
        stocked.sell(NOW + 5);
        assert_eq!(stocked.reads(NOW + 5), sold_out);
        // Nor does stating the zero again.
        stocked.state_stock(0, NOW + 6);
        assert_eq!(stocked.reads(NOW + 6), sold_out);

        // Expired with one unit, which a sale then takes.
        let stocked = Stocked::new(1);
        let after = stocked.listing.expires_at.unwrap() + 1;
        stocked.sell(after);
        assert!(
            matches!(stocked.reads(after), ListingState::Expired { .. }),
            "{:?}",
            stocked.reads(after)
        );
        assert_eq!(stocked.left(after), 0);
    }

    #[test]
    fn a_listing_with_no_units_left_is_never_on_offer() {
        let sold_out_at = |state: ListingState| match state {
            ListingState::Closed {
                reason: CloseReason::SoldOut,
                closed_at,
                ..
            } => closed_at,
            other => panic!("not sold out: {other:?}"),
        };
        // The log never dates a record before one it holds, so a clock that was
        // once ahead leaves later admissions dated in the future.
        let stocked = Stocked::new(1);
        let ahead = stocked.listing.expires_at.unwrap() + 1_000;
        stocked.edit(
            ListingPatch {
                description: Some("Typed while the clock was fast.".into()),
                ..ListingPatch::empty()
            },
            ahead,
        );
        stocked.sell(NOW + 5);
        assert_eq!(sold_out_at(stocked.reads(NOW + 10)), NOW + 5);

        // The sale itself recorded while the clock was ahead, then corrected.
        let stocked = Stocked::new(1);
        stocked.sell(ahead);
        assert_eq!(sold_out_at(stocked.reads(NOW + 10)), ahead);
    }

    #[test]
    fn an_expiry_moved_back_does_not_rename_a_sell_out() {
        let stocked = Stocked::new(1);
        stocked.sell(NOW + 100);
        let sold_out = stocked.reads(NOW + 200);

        stocked.edit(
            ListingPatch {
                expires_at: ExpiryPatch::Set(NOW + 50),
                ..ListingPatch::empty()
            },
            NOW + 200,
        );

        assert!(matches!(
            (sold_out, stocked.reads(NOW + 300)),
            (
                ListingState::Closed {
                    closed_at: before, ..
                },
                ListingState::Closed {
                    reason: CloseReason::SoldOut,
                    closed_at: after,
                    ..
                }
            ) if before == after
        ));
    }

    #[test]
    fn a_listing_restored_with_nothing_left_stays_sold_out() {
        let stocked = Stocked::new(1);
        let expiry = stocked.listing.expires_at.unwrap();
        stocked.sell(expiry + 1);
        stocked.edit(
            ListingPatch {
                expires_at: ExpiryPatch::Set(expiry + 1_000),
                ..ListingPatch::empty()
            },
            expiry + 2,
        );

        for now in [expiry + 3, expiry + 2_000] {
            assert!(
                matches!(
                    stocked.reads(now),
                    ListingState::Closed {
                        reason: CloseReason::SoldOut,
                        closed_at,
                        ..
                    } if closed_at == expiry + 1
                ),
                "{:?}",
                stocked.reads(now)
            );
        }
    }

    #[test]
    fn a_stated_zero_is_dated_by_the_sale_recorded_last() {
        let stocked = Stocked::new(3);
        stocked.sell(NOW + 500);
        // The station's clock was put back between the two.
        stocked.sell(NOW + 5);
        stocked.state_stock(0, NOW + 600);

        assert!(matches!(
            stocked.reads(NOW + 700),
            ListingState::Closed { closed_at, .. } if closed_at == NOW + 5
        ));
    }

    #[derive(Clone, Copy, Debug)]
    enum Moved {
        Sale(u8),
        Stated(u32),
        Reworded,
    }

    fn moved() -> impl proptest::strategy::Strategy<Value = Moved> {
        use proptest::prelude::*;
        prop_oneof![
            // Few enough transactions that one is often recorded again.
            3 => (1u8..6).prop_map(Moved::Sale),
            1 => (0u32..5).prop_map(Moved::Stated),
            1 => Just(Moved::Reworded),
        ]
    }

    proptest::proptest! {
        /// After every record, the units left are the last stated count less the
        /// transactions first sold since, and a listing with none is not on offer.
        #[test]
        fn the_units_left_are_the_last_statement_less_what_sold_since(
            offered in 0u32..5,
            history in proptest::collection::vec(moved(), 0..16),
        ) {
            let stocked = Stocked::new(offered);
            let (mut left, mut sold) = (offered, BTreeSet::new());
            for (at, record) in (NOW + 1..).zip(history) {
                match record {
                    Moved::Sale(which) => {
                        stocked.record_sale(tx(which), at);
                        if sold.insert(which) {
                            left = left.saturating_sub(1);
                        }
                    }
                    Moved::Stated(count) => {
                        stocked.state_stock(count, at);
                        left = count;
                    }
                    Moved::Reworded => stocked.edit(
                        ListingPatch {
                            description: Some(format!("As of {at}.")),
                            ..ListingPatch::empty()
                        },
                        at,
                    ),
                }
                proptest::prop_assert_eq!(stocked.left(at), left, "after {:?}", record);
                proptest::prop_assert_eq!(stocked.reads(at).is_on_offer(), left > 0);
            }
        }
    }

    #[test]
    fn an_expired_listing_stays_expired_until_the_station_closes_it() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // The expiry passes. No record has been written — the sweep has not run
        // — but the listing must already be off the market, or sweep latency
        // would decide whether a stale offer can be bought.
        let after = EXPIRES_AT + 1;
        let state = compute_state(&log, &listing.id, &station_key, after)
            .unwrap()
            .unwrap();
        assert_eq!(
            state,
            ListingState::Expired {
                listing: listing.clone()
            }
        );
        assert!(!state.is_on_offer());
        assert!(compute_all_active(&log, &station_key, after)
            .unwrap()
            .is_empty());

        // The sweep catches up and turns the derived state into a real record.
        append_listing_closed(
            &mut log,
            close_of(&provider, &listing, CloseReason::ProviderClosed),
            &station_key,
            NOW,
        )
        .unwrap();
        assert!(matches!(
            compute_state(&log, &listing.id, &station_key, after)
                .unwrap()
                .unwrap(),
            ListingState::Closed { .. }
        ));
    }

    #[test]
    fn a_listing_stands_through_its_last_second() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station_key = Keypair::generate().public_key();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // Inclusive of `expires_at` itself, matching the ledger's window — and
        // expired the very next second, with no skew grace.
        let at = |now| {
            compute_state(&log, &listing.id, &station_key, now)
                .unwrap()
                .unwrap()
        };
        assert!(at(EXPIRES_AT - 1).is_on_offer());
        assert!(at(EXPIRES_AT).is_on_offer());
        assert!(!at(EXPIRES_AT + 1).is_on_offer());
    }

    #[test]
    fn a_listing_without_an_expiry_never_expires() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station_key = Keypair::generate().public_key();
        let listing = listing_expiring(&provider, None);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        assert!(compute_state(&log, &listing.id, &station_key, i64::MAX)
            .unwrap()
            .unwrap()
            .is_on_offer());
    }

    #[test]
    fn a_listing_closed_after_its_expiry_reads_as_closed_not_expired() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();
        append_listing_closed(
            &mut log,
            close_of(&station, &listing, CloseReason::ExpirationReached),
            &station_key,
            NOW,
        )
        .unwrap();

        // Closed is terminal and says *why*; reporting `Expired` here would
        // throw away the record that already answered the question.
        assert!(matches!(
            compute_state(&log, &listing.id, &station_key, EXPIRES_AT + 10_000)
                .unwrap()
                .unwrap(),
            ListingState::Closed {
                reason: CloseReason::ExpirationReached,
                ..
            }
        ));
    }

    #[test]
    fn a_listing_this_log_never_saw_has_no_state() {
        let db = open_log_db();
        let log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let station_key = Keypair::generate().public_key();
        let listing = listing_of(&provider);

        // Absent, not `Draft`: the log cannot tell "drafted elsewhere" from
        // "never existed", so it declines to guess.
        assert_eq!(
            compute_state(&log, &listing.id, &station_key, WHILE_OPEN).unwrap(),
            None
        );
    }

    #[test]
    fn a_draft_holds_no_listing_and_is_not_on_offer() {
        assert_eq!(ListingState::Draft.listing(), None);
        assert!(!ListingState::Draft.is_on_offer());
    }

    #[test]
    fn only_active_listings_are_returned_in_content_order() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let station = Keypair::generate();
        let station_key = station.public_key();

        // Four listings from four providers, so four distinct content addresses.
        let providers: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
        let listings: Vec<Listing> = providers.iter().map(listing_of).collect();
        for (provider, listing) in providers.iter().zip(&listings) {
            append_listing_created(
                &mut log,
                SignedPayload::sign(listing.clone(), provider),
                NOW,
            )
            .unwrap();
        }

        // One closed, one updated (still active), one never expiring.
        append_listing_closed(
            &mut log,
            close_of(&providers[0], &listings[0], CloseReason::ProviderClosed),
            &station_key,
            NOW,
        )
        .unwrap();
        append_listing_updated(
            &mut log,
            update_of(&providers[1], &listings[1], price_patch(199)),
            &station_key,
            NOW,
        )
        .unwrap();

        let active = compute_all_active(&log, &station_key, WHILE_OPEN).unwrap();

        let mut expected: Vec<Listing> = listings[1..].to_vec();
        expected[0] = price_patch(199).apply_to(&listings[1]);
        // Ordered by content address, so every station agrees regardless of the
        // order gossip happened to deliver the entries in.
        expected.sort_by_key(|l| l.id);
        assert_eq!(active, expected);

        // Past every expiry, nothing is on offer.
        assert!(compute_all_active(&log, &station_key, EXPIRES_AT + 1)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn the_whole_log_and_one_listing_are_read_the_same_way() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let station_key = Keypair::generate().public_key();
        let providers: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let listings: Vec<Listing> = providers.iter().map(listing_of).collect();
        for (provider, listing) in providers.iter().zip(&listings) {
            append_listing_created(
                &mut log,
                SignedPayload::sign(listing.clone(), provider),
                NOW,
            )
            .unwrap();
        }

        // The batch scan and the single-listing scan are the same function; this
        // pins that they cannot answer differently.
        let active = compute_all_active(&log, &station_key, WHILE_OPEN).unwrap();
        for listing in &listings {
            let state = compute_state(&log, &listing.id, &station_key, WHILE_OPEN)
                .unwrap()
                .unwrap();
            assert_eq!(state.is_on_offer(), active.contains(listing));
        }
    }

    #[test]
    fn replay_is_deterministic_across_runs() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let station = Keypair::generate();
        let station_key = station.public_key();
        let providers: Vec<Keypair> = (0..5).map(|_| Keypair::generate()).collect();
        let listings: Vec<Listing> = providers.iter().map(listing_of).collect();
        for (provider, listing) in providers.iter().zip(&listings) {
            append_listing_created(
                &mut log,
                SignedPayload::sign(listing.clone(), provider),
                NOW,
            )
            .unwrap();
        }
        append_listing_updated(
            &mut log,
            update_of(&providers[2], &listings[2], price_patch(199)),
            &station_key,
            NOW,
        )
        .unwrap();
        append_listing_closed(
            &mut log,
            close_of(&providers[3], &listings[3], CloseReason::ProviderClosed),
            &station_key,
            NOW,
        )
        .unwrap();

        let first = compute_all_active(&log, &station_key, WHILE_OPEN).unwrap();
        for _ in 0..4 {
            assert_eq!(
                compute_all_active(&log, &station_key, WHILE_OPEN).unwrap(),
                first
            );
        }
        assert_eq!(first.len(), 4);
    }

    #[test]
    fn a_gossiped_record_nobody_was_entitled_to_write_does_not_move_the_state() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let impostor = Keypair::generate();
        let station_key = Keypair::generate().public_key();
        let listing = listing_of(&provider);
        append_listing_created(
            &mut log,
            SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // Replication bypasses the append guards entirely, so the state machine
        // has to refuse these on its own.
        log.append(update_of(&impostor, &listing, price_patch(1)), 0)
            .unwrap();
        log.append(
            close_of(&impostor, &listing, CloseReason::ProviderClosed),
            0,
        )
        .unwrap();

        assert_eq!(
            compute_state(&log, &listing.id, &station_key, WHILE_OPEN)
                .unwrap()
                .unwrap(),
            ListingState::Active(listing.clone())
        );
        assert_eq!(
            compute_all_active(&log, &station_key, WHILE_OPEN).unwrap(),
            vec![listing]
        );
    }

    #[test]
    fn touched_listing_names_the_listing_behind_each_record_kind() {
        use rrn_crypto::serialize::to_canonical_bytes;

        let provider = Keypair::generate();
        let listing = listing_of(&provider);

        // All three kinds point at the same listing, which is what lets a caller
        // recompute one listing's derived state from any record about it.
        assert_eq!(
            touched_listing(&to_canonical_bytes(listing.clone())),
            Some(listing.id)
        );
        assert_eq!(
            touched_listing(&to_canonical_bytes(
                update_of(&provider, &listing, price_patch(199)).payload
            )),
            Some(listing.id)
        );
        assert_eq!(
            touched_listing(&to_canonical_bytes(
                close_of(&provider, &listing, CloseReason::ProviderClosed).payload
            )),
            Some(listing.id)
        );
    }

    #[test]
    fn touched_listing_ignores_a_payload_that_is_not_a_listing_record() {
        use rrn_crypto::serialize::to_canonical_bytes;

        // A vouch is the nearest neighbour on a real log: also a signed
        // attestation, also a map with a `kind`. It must not be mistaken for a
        // listing record.
        let voucher = Keypair::generate();
        let subject = Keypair::generate();
        let vouch = rrn_identity::vouch::create_vouch(
            &voucher,
            &Address::from_public_key(subject.public_key()),
            "blue_ridge_collective",
            "Known them for years.",
        );

        assert_eq!(touched_listing(&to_canonical_bytes(vouch.payload)), None);
        assert_eq!(touched_listing(b"not cbor at all"), None);
    }
}
