//! Marketplace reads for the mobile and the CLI.
//!
//! The marketplace ([`rrn_marketplace`]) was built, but nothing in the workspace
//! depended on it, so no listing was reachable over any network surface. This
//! module is that read path: it turns [`SearchHit`]s and a
//! [`ListingState`] into the flat, JSON-shaped views a browse screen and a
//! listing-detail screen render, and it is the one place the wire shape of a
//! listing lives.
//!
//! # A card carries its provider's band, not a promise to go and ask
//!
//! A browse row shows who is offering and what they are worth trading with, so
//! every [`ListingCard`] carries the provider's band inline. The alternative —
//! the client calling `reputation_band` per row — is a round trip per card on a
//! phone's LAN connection, and 50 of those is the difference between a screen
//! that loads and one that visibly fills in. Ranking already read each
//! provider's composite from the snapshot cache to order the results
//! ([`rrn_marketplace::search`]), so the band is a free byproduct of work that
//! has happened by the time a hit exists.
//!
//! # Search paging is bounded here
//!
//! [`rrn_marketplace::search::SearchQuery`] takes whatever `limit` its caller
//! asks for, which is fine inside the crate and not fine on a network surface —
//! the marketplace threat model names this as the gap this module has to close. [`search`]
//! clamps to [`MAX_SEARCH_LIMIT`] rather than erroring: a client asking for too
//! much gets a page, not a failure, and no caller can turn one request into an
//! unbounded index read.

use serde::Serialize;

use rrn_identity::address::Address;
use rrn_ledger::state::Enrollments;
use rrn_marketplace::lifecycle::{CloseReason, ListingState};
use rrn_marketplace::listing::{Frequency, Listing, ListingId, RecurringTerms, Surface};
use rrn_marketplace::search::{SearchHit, SearchIndex, SearchQuery};
use rrn_reputation::model::ReputationBand;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::enrollment_view::ended;
use crate::reputation_view::band_name;

/// The controlled category vocabulary, re-exported so a client can name it
/// without depending on [`rrn_marketplace`] directly.
///
/// The CLI builds `--category`'s accepted values from this, which is the
/// same reason it shares [`crate::rpc`]'s wire types rather than restating them: a
/// second copy of the list would drift, and expanding it is a protocol change.
pub use rrn_marketplace::listing::CATEGORIES;

/// The most listings one search may return, however large a `limit` the caller
/// sends. Generous next to a phone screen (a page is ~20 rows) and small enough
/// that a hostile client cannot make one request expensive.
pub const MAX_SEARCH_LIMIT: usize = 100;

/// What a listing's availability says, flattened. The three fields mean
/// different things per surface — capacity for Goods, next slot for Services,
/// neither for Commons — so the view sends all three and lets the client draw
/// the fulfillment indicator its surface calls for.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AvailabilityRow {
    /// `available`, `limited_stock`, or `unavailable`.
    pub status: &'static str,
    /// Units left, for Goods: the stated stock less the sales that settled while
    /// the listing was on offer, which one that has closed still reads. A replica
    /// counts no sales, so there it is the count the provider last stated.
    pub capacity: Option<u32>,
    /// Unix seconds of the next open slot, for Services.
    pub next_slot: Option<i64>,
}

/// A recurring service's standing terms, flattened for the wire.
///
/// A [`Services`](Surface::Services) listing may be a standing order rather than
/// a one-off: it carries the cadence, length, notice, and penalty a
/// [`ServiceContract`](rrn_marketplace::contract::ServiceContract) snapshots. The
/// phone reads this off the listing detail (to badge the offer) and off the
/// agreed inquiry thread (to build the contract it signs), so the fields are the
/// exact ones the contract commits to.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct RecurringTermsView {
    /// How often a period falls due: `daily`, `weekly`, `monthly`, or `custom`.
    pub frequency: &'static str,
    /// The period length in seconds — the only cadence detail a `custom`
    /// frequency does not otherwise reveal.
    pub period_secs: i64,
    /// How many periods the commitment runs for.
    pub duration_periods: u32,
    /// Days of notice either side must give to end it early.
    pub notice_period_days: u32,
    /// The penalty in centicommons on whoever ends it before its natural end.
    pub early_termination_penalty_centi: i64,
}

impl RecurringTermsView {
    /// Shapes a listing's [`RecurringTerms`] into the wire view.
    pub fn of(terms: &RecurringTerms) -> Self {
        Self {
            frequency: frequency_name(terms.frequency),
            period_secs: terms.frequency.period_secs(),
            duration_periods: terms.duration_periods,
            notice_period_days: terms.notice_period_days,
            early_termination_penalty_centi: terms.early_termination_penalty_centi,
        }
    }
}

/// One row in the browse list.
///
/// Everything a card draws and nothing more: the detail screen
/// ([`ListingDetailView`]) is where description, requirements, and provider
/// context arrive, on a tap the member chose to make.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ListingCard {
    /// Content address, hex — the id the detail read and an inquiry both take.
    pub listing_id: String,
    /// The provider's bech32m `rrn1…` address.
    pub provider: String,
    /// `goods`, `services`, or `commons`.
    pub surface: &'static str,
    /// The controlled-vocabulary category (also an ADR-0009 domain tag).
    pub category: String,
    /// The listing's title.
    pub title: String,
    /// The price in centi-Commons. Negative is legal on `commons` (a subsidy).
    pub amount_centi: i64,
    /// `fixed` or `negotiable` — what `amount_centi` *is*.
    pub pricing_model: &'static str,
    /// Whether offers are invited (independent of `pricing_model`).
    pub negotiable: bool,
    /// Availability, per surface.
    pub availability: AvailabilityRow,
    /// The provider's current composite, as ranking saw it.
    pub provider_composite: f32,
    /// The band that composite falls in — the chip the card shows.
    pub provider_band: &'static str,
    /// Unix seconds the listing was published.
    pub created_at: i64,
    /// Unix seconds it stops being on offer, if it does.
    pub expires_at: Option<i64>,
}

/// A listing in full, for the detail screen.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ListingDetailView {
    /// The same fields the card carries, so one renderer can draw the header.
    #[serde(flatten)]
    pub card: ListingCard,
    /// The community the listing was published in.
    pub community: String,
    /// The full description (markdown).
    pub description: String,
    /// The minimum capped composite an inquirer must have. Recorded provider
    /// intent; the inquiry path is where it becomes a check against a specific buyer.
    pub min_reputation: f32,
    /// Whether the provider will deal only with members of `community`. Same
    /// standing as `min_reputation`: stated here, enforced on inquiry.
    pub community_member_only: bool,
    /// The dispute tier a sale would run under (1 or 2 in Phase 1).
    pub oracle_tier: u8,
    /// The standing terms, when this listing is a recurring service.
    /// Absent on a one-off offer. A client badges the offer as recurring and, on
    /// an agreed inquiry, the phone snapshots these into the contract it signs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recurring: Option<RecurringTermsView>,
    /// `active`, `closed`, or `expired`. A client must treat anything but
    /// `active` as not for sale — including `expired`, which means the station's
    /// sweep has not yet written the close record (ADR-0010).
    pub state: &'static str,
    /// Why it closed, when `state` is `closed`.
    pub close_reason: Option<&'static str>,
    /// Unix seconds it closed, when `state` is `closed`.
    pub closed_at: Option<i64>,
    /// How many members have vouched for the provider — the vouching context a
    /// buyer weighs alongside the band (see [`crate::vouch_view`]).
    pub provider_vouches_received: u64,
    /// Whether the *authenticated* caller may open an inquiry against this
    /// listing, computed against its [`Requirements`](rrn_marketplace::listing::Requirements).
    /// `None` for an anonymous read (the operator socket). A courtesy
    /// that lets the client disable "Inquire" with a reason — the enforcement
    /// point is `submit_inquiry`, not this.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub viewer_eligible: Option<ViewerEligibility>,
}

/// Whether a viewer meets a listing's requirements, and if not, why.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ViewerEligibility {
    /// Whether the viewer may open an inquiry.
    pub eligible: bool,
    /// The unmet requirement in words, when `eligible` is false — the same
    /// message the buyer would see if they tried and were refused.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unmet: Option<String>,
}

impl ViewerEligibility {
    /// Shapes a [`check_requirements`](rrn_marketplace::inquiry::check_requirements)
    /// result into the wire view.
    pub fn from_check(
        check: std::result::Result<(), rrn_marketplace::inquiry::RequirementUnmet>,
    ) -> Self {
        match check {
            Ok(()) => Self {
                eligible: true,
                unmet: None,
            },
            Err(reason) => Self {
                eligible: false,
                unmet: Some(reason.to_string()),
            },
        }
    }
}

/// One of the caller's own listings, whatever state it is in.
///
/// The browse card plus its lifecycle, which is the difference between "what can
/// I buy" and "what have I put up": a provider's own list has to show the closed
/// and expired ones too, or a listing that quietly went off offer looks deleted.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MyListingRow {
    /// The same fields a browse card carries.
    #[serde(flatten)]
    pub card: ListingCard,
    /// `active`, `closed`, or `expired`.
    pub state: &'static str,
    /// Why it closed, when `state` is `closed`.
    pub close_reason: Option<&'static str>,
    /// Unix seconds it closed, when `state` is `closed`.
    pub closed_at: Option<i64>,
}

/// One of the caller's needs and the listings currently answering it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct NeedMatchRow {
    /// The log sequence number identifying the need.
    pub seq: u64,
    /// The need's category.
    pub category: String,
    /// How many units were asked for.
    pub quantity_needed: u32,
    /// The price ceiling, if the seeker set one.
    pub max_price_centi: Option<i64>,
    /// Unix seconds through which the need stands.
    pub valid_until: i64,
    /// Whether `valid_until` has passed. An expired need matches nothing, and
    /// saying so beats an empty list the seeker has to explain to themselves.
    pub expired: bool,
    /// The listings that answer it, best match first.
    pub listings: Vec<ListingCard>,
}

/// Runs a search and shapes the hits into cards, clamping `limit` to
/// [`MAX_SEARCH_LIMIT`].
///
/// `query.limit` is overwritten rather than validated — see the module note on
/// why a too-large page is answered and not refused.
pub fn search(
    index: &SearchIndex,
    db: &Database,
    mut query: SearchQuery,
    now: i64,
) -> rrn_marketplace::Result<Vec<ListingCard>> {
    query.limit = query.limit.clamp(1, MAX_SEARCH_LIMIT);
    Ok(index
        .search(db, &query, now)?
        .into_iter()
        .map(card_of_hit)
        .collect())
}

fn as_offered(state: ListingState, enrollments: &Enrollments) -> ListingState {
    match state {
        ListingState::Active(listing) => match ended(enrollments, &listing.provider) {
            Some(ending) => ListingState::Closed {
                listing,
                reason: CloseReason::StationCleanup,
                closed_at: ending.at,
            },
            None => ListingState::Active(listing),
        },
        other => other,
    }
}

/// The full view of one listing, or `None` when this log has never seen it
/// created.
///
/// Reads the listing's state from the **log**, not the index: a detail screen is
/// the one place a stale cache would be read as authoritative, and the log is
/// what ADR-0010 says is canonical. The provider's band comes from the snapshot
/// cache as everywhere else. An ended provider's listing reads as closed by the
/// station (ADR-0049).
pub fn detail(
    db: &Database,
    listing_id: &ListingId,
    station: &rrn_crypto::keypair::PublicKey,
    now: i64,
    standing_max_age: i64,
    enrollments: &Enrollments,
) -> rrn_marketplace::Result<Option<ListingDetailView>> {
    let log = AppendLog::new(db);
    let Some(state) = rrn_marketplace::lifecycle::compute_state(&log, listing_id, station, now)?
    else {
        return Ok(None);
    };
    let state = as_offered(state, enrollments);
    // `Draft` is the one state carrying no listing, and `compute_state` never
    // returns it (an absent listing is `None` above).
    let Some(listing) = state.listing() else {
        return Ok(None);
    };
    // Both of these are reads of derived caches/scans, and neither is worth
    // failing a detail view over: a provider with an unreadable snapshot still
    // has a listing to show. Fall back to what an unscored, unvouched provider
    // would read as.
    let composite = provider_composite(db, &listing.provider, now, standing_max_age);
    let vouches = crate::vouch_view::member_vouch_counts(db, &listing.provider)
        .inspect_err(|e| tracing::error!(cause = %e, "could not count a provider's vouches"))
        .map(|counts| counts.received)
        .unwrap_or(0);

    Ok(Some(ListingDetailView {
        card: card_of(listing, composite),
        community: listing.community.clone(),
        description: listing.description.clone(),
        min_reputation: listing.requirements.min_reputation,
        community_member_only: listing.requirements.community_member_only,
        oracle_tier: listing.oracle_tier,
        recurring: listing.recurring.as_ref().map(RecurringTermsView::of),
        state: state_name(&state),
        close_reason: match &state {
            ListingState::Closed { reason, .. } => Some(close_reason_name(*reason)),
            _ => None,
        },
        closed_at: match &state {
            ListingState::Closed { closed_at, .. } => Some(*closed_at),
            _ => None,
        },
        provider_vouches_received: vouches,
        // Filled in by the caller, which knows who is authenticated; a bare
        // detail read (the operator socket) leaves it `None`.
        viewer_eligible: None,
    }))
}

/// The caller's capped (public) composite from the snapshot cache, for the
/// requirements check a listing detail and an inquiry both run against a buyer.
/// The same read [`detail`]'s provider band uses — never a fresh replay.
pub fn capped_composite(db: &Database, member: &Address, now: i64, standing_max_age: i64) -> f32 {
    provider_composite(db, member, now, standing_max_age)
}

/// Every listing `provider` has published on this log, newest first, in whatever
/// state it is now in.
///
/// Reads from the **log** rather than the index for the reason [`detail`] does,
/// and one the index could not satisfy anyway: the index holds only what is on
/// offer, and this list is mostly interesting for the entries that no longer are.
/// Each call replays every listing record, not only the provider's —
/// [`search`] is the path that had to be cheap.
pub fn my_listings(
    db: &Database,
    provider: &Address,
    station: &rrn_crypto::keypair::PublicKey,
    now: i64,
    standing_max_age: i64,
    enrollments: &Enrollments,
) -> rrn_marketplace::Result<Vec<MyListingRow>> {
    let log = AppendLog::new(db);
    let composite = provider_composite(db, provider, now, standing_max_age);
    let mut rows: Vec<MyListingRow> = rrn_marketplace::lifecycle::compute_all(&log, station, now)?
        .into_values()
        .filter_map(|state| {
            let state = as_offered(state, enrollments);
            let listing = state.listing().filter(|l| l.provider == *provider)?;
            Some(MyListingRow {
                card: card_of(listing, composite),
                state: state_name(&state),
                close_reason: match &state {
                    ListingState::Closed { reason, .. } => Some(close_reason_name(*reason)),
                    _ => None,
                },
                closed_at: match &state {
                    ListingState::Closed { closed_at, .. } => Some(*closed_at),
                    _ => None,
                },
            })
        })
        .collect();
    // `compute_all` keys by content address, which is a stable order but not a
    // meaningful one. A provider reads their own list chronologically.
    rows.sort_by(|a, b| {
        b.card
            .created_at
            .cmp(&a.card.created_at)
            .then_with(|| a.card.listing_id.cmp(&b.card.listing_id))
    });
    Ok(rows)
}

/// The active listings that answer one need, best match first, as browse cards.
///
/// Ranking and the fill-fraction weighting are [`rrn_marketplace::need`]'s
///; this only shapes the result, so a match list and a browse list
/// render through the same card.
///
/// `find_matches` returns listings rather than ranked hits, so unlike [`search`]
/// this cannot reuse the composite ranking already read and has to look each
/// provider up. The lookups are memoized per provider: the snapshot cache is a
/// database read, and one member offering several of the matched listings is the
/// common shape of a small market.
pub fn matches(
    index: &SearchIndex,
    db: &Database,
    need: &rrn_marketplace::need::Need,
    now: i64,
) -> rrn_marketplace::Result<Vec<ListingCard>> {
    // Keyed by the provider's public-key bytes: `Address` is not `Ord`, and the
    // bytes are what identity it is anyway.
    let mut composites: std::collections::BTreeMap<[u8; 32], f32> =
        std::collections::BTreeMap::new();
    Ok(rrn_marketplace::need::find_matches(index, db, need, now)?
        .iter()
        .map(|listing| {
            let composite = *composites
                .entry(listing.provider.public_key().to_bytes())
                .or_insert_with(|| {
                    provider_composite(db, &listing.provider, now, index.standing_max_age())
                });
            card_of(listing, composite)
        })
        .collect())
}

/// The provider's current composite from the snapshot cache, or `0.0` on a miss.
///
/// Never a fresh replay: search ranks from the cache for the reason ADR-0010
/// gives (scoring is O(V·N) since anchoring, and a page of results must not mean
/// a page of replays on the single writer thread), and a detail view must not
/// quietly be the one path that does. An unscored provider reads as `New`, which
/// is what they are.
fn provider_composite(db: &Database, provider: &Address, now: i64, max_age: i64) -> f32 {
    rrn_reputation::snapshot::get_cached_profile(db, provider, max_age)
        .inspect_err(|e| {
            tracing::error!(
                member = %provider,
                cause = %e,
                "could not read a standing; reading it as unscored"
            )
        })
        .ok()
        .flatten()
        .filter(|profile| now - profile.last_updated <= max_age)
        .map(|profile| profile.composite())
        .unwrap_or(0.0)
}

/// Shapes a ranked hit into a card, reusing the composite ranking already read.
fn card_of_hit(hit: SearchHit) -> ListingCard {
    card_of(&hit.listing, hit.provider_reputation)
}

/// Shapes a listing plus its provider's composite into a card.
fn card_of(listing: &Listing, provider_composite: f32) -> ListingCard {
    ListingCard {
        listing_id: crate::core::hex(&listing.id.to_bytes()),
        provider: listing.provider.to_string(),
        surface: surface_name(listing.surface),
        category: listing.category.clone(),
        title: listing.title.clone(),
        amount_centi: listing.pricing.amount_centi,
        pricing_model: listing.pricing.model.tag(),
        negotiable: listing.pricing.negotiable,
        availability: AvailabilityRow {
            status: listing.availability.status.tag(),
            capacity: listing.availability.capacity,
            next_slot: listing.availability.next_slot,
        },
        provider_composite,
        provider_band: band_name(ReputationBand::from_composite(provider_composite)),
        created_at: listing.created_at,
        expires_at: listing.expires_at,
    }
}

/// The wire name of a surface. Reuses the crate's own tag so the browse tabs
/// filter on exactly the string the log records.
fn surface_name(surface: Surface) -> &'static str {
    surface.tag()
}

/// The wire name of a frequency, matching the `unit` its CBOR encodes.
fn frequency_name(f: Frequency) -> &'static str {
    match f {
        Frequency::Daily => "daily",
        Frequency::Weekly => "weekly",
        Frequency::Monthly => "monthly",
        Frequency::Custom(_) => "custom",
    }
}

/// The wire name of a lifecycle state.
fn state_name(state: &ListingState) -> &'static str {
    match state {
        ListingState::Draft => "draft",
        ListingState::Active(_) => "active",
        ListingState::Closed { .. } => "closed",
        ListingState::Expired { .. } => "expired",
    }
}

/// The wire name of a close reason.
fn close_reason_name(reason: CloseReason) -> &'static str {
    match reason {
        CloseReason::ExpirationReached => "expiration_reached",
        CloseReason::ProviderClosed => "provider_closed",
        CloseReason::StationCleanup => "station_cleanup",
        CloseReason::SoldOut => "sold_out",
    }
}
