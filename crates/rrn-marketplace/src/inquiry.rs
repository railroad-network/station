//! Inquiries — the signed message thread between a buyer and a listing's
//! provider, the step between finding an offer and committing to a transaction.
//!
//! An inquiry is opened by a buyer against an [`Active`](crate::lifecycle::ListingState::Active)
//! listing, carries an opening message and an optional opening offer, and then
//! runs as a thread of signed [`InquiryMessage`]s — each of which may carry a
//! counter-offer — until either party (or the station's expiry sweep) writes an
//! [`InquiryClosed`]. Three record kinds live on the log for one inquiry:
//!
//! | Kind | Payload | Signer |
//! |---|---|---|
//! | `rrn.marketplace.inquiry_opened.v1` | [`InquiryOpened`] | the buyer |
//! | `rrn.marketplace.inquiry_message.v1` | [`InquiryMessage`] | the buyer *or* the provider |
//! | `rrn.marketplace.inquiry_closed.v1` | [`InquiryClosed`] | the buyer, the provider, *or* the station |
//!
//! # An inquiry names itself
//!
//! An [`InquiryId`] is the Blake3 hash of the [`InquiryOpened`]'s canonical
//! bytes — the same content-addressing [`Listing`](crate::listing::Listing) uses:
//! the `inquiry_id` field is not part of the hashed content, it *is* the hash of
//! everything else. Messages and the close reference that id.
//!
//! # Requirements become access control here
//!
//! A listing's [`Requirements`](crate::listing::Requirements) are recorded
//! provider intent up to this point — earlier work checks they are *reachable*
//! and lets a provider *set* them, but nothing ever checked them against a
//! buyer. Opening an inquiry is the first moment a specific buyer approaches a
//! specific offer, so it is the one place the check belongs. [`check_requirements`]
//! is a pure comparison; the two facts it needs about the buyer — their capped
//! (public) composite and whether they belong to the listing's community — are
//! *inputs*, supplied by the caller, which keeps this crate free of any
//! reputation lookup.
//!
//! They are asked **once**, by [`append_inquiry_opened`] (ADR-0010, Clarification
//! 2027-01-01): a buyer whose standing drops afterwards keeps the inquiry and
//! whatever is agreed on it.
//!
//! # A thread is judged by the listing it was opened against
//!
//! An inquiry is judged by its listing as that read at the open's own log
//! position. The listed price and whether offers are invited are fixed there for
//! the whole thread, so a later edit or close of the listing changes nothing in
//! it.
//!
//! # A yes to a recurring service has an end
//!
//! The provider is bound by an `Agreed` close while the buyer owes nothing until
//! they sign a contract. So on a recurring service the buyer has
//! [`SIGN_UP_WINDOW_SECS`] to sign, asked at the door alone, and until they do
//! the provider may take the yes back with a `DeclinedBySeller` close (ADR-0010,
//! Clarification 2027-01-01). Between a contract and a take-back, log position
//! decides.
//!
//! # These checks are not the last line of defence
//!
//! As in [`lifecycle`](crate::lifecycle), the append helpers guard the *local*
//! write path, and a replicated entry arrives through `append_raw` (gossip)
//! without passing through them. So [`scan`] re-applies signer entitlement,
//! thread membership and the price rules when it derives state. The listing's
//! requirements are the exception: only the append asks them.

use std::collections::BTreeMap;

use dcbor::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::{decode_kinded, from_canonical_bytes, to_canonical_bytes, KindedCbor};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_storage::log::{AppendLog, LogEntry};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::contract::{check_contract, ServiceContract, CONTRACT_KIND};
use crate::lifecycle::ListingsSoFar;
use crate::listing::{Listing, ListingId, Requirements, Surface};
use crate::Result;

/// Discriminant strings carried in the `kind` field of each record's canonical
/// CBOR, so replay can tell the record types apart unambiguously.
pub const OPENED_KIND: &str = "rrn.marketplace.inquiry_opened.v1";
/// The `kind` this record names itself by.
pub const MESSAGE_KIND: &str = "rrn.marketplace.inquiry_message.v1";
/// The `kind` this record names itself by.
pub const CLOSED_KIND: &str = "rrn.marketplace.inquiry_closed.v1";

/// How long an inquiry may sit without activity before the station's sweep
/// closes it as [`Expired`](InquiryOutcome::Expired): seven days.
/// Measured from the latest of the open and the last message.
pub const INQUIRY_TTL_SECS: i64 = 7 * 24 * 60 * 60;

/// How long after the station admits a provider's yes to a recurring service the
/// buyer can still sign the contract: seven days.
pub const SIGN_UP_WINDOW_SECS: i64 = 7 * 24 * 60 * 60;

/// Longest permitted message body (and opening message), in bytes of UTF-8.
/// Log entries are permanent and replicated, so the length of a field any party
/// can write is a cost the whole community carries forever — the same reason a
/// [`listing`](crate::listing) bounds its title and description.
pub const MAX_MESSAGE_BYTES: usize = 4 * 1024;

/// The content address of an inquiry: the Blake3 hash of its
/// [`InquiryOpened`]'s canonical bytes.
#[derive(Clone, Copy, PartialEq, Eq, std::hash::Hash, Debug, Serialize, Deserialize)]
pub struct InquiryId(pub Hash);

impl InquiryId {
    /// The 32 raw hash bytes.
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

/// Bare hex, the form an inquiry id takes everywhere a person meets one — a CLI
/// argument, a wire field, an error message. `Debug` stays wrapped for panics;
/// error text uses this, since a leaked Rust type name is not for a member.
impl std::fmt::Display for InquiryId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

// A total order over the hash bytes, so an `InquiryId` can key a `BTreeMap`
// during replay. Content, not chronology: arbitrary but identical everywhere.
impl Ord for InquiryId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.0.to_bytes().cmp(&other.0.to_bytes())
    }
}

impl PartialOrd for InquiryId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl From<InquiryId> for CBOR {
    fn from(id: InquiryId) -> Self {
        CBOR::to_byte_string(id.0.to_bytes())
    }
}

impl TryFrom<CBOR> for InquiryId {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let bytes: [u8; 32] = cbor
            .try_into_byte_string()?
            .as_slice()
            .try_into()
            .map_err(|_| dcbor::Error::WrongType)?;
        Ok(InquiryId(Hash::from_bytes(bytes)))
    }
}

/// A buyer's opening of an inquiry against a listing.
///
/// Content-addressed: [`inquiry_id`](Self::inquiry_id) is the hash of every
/// *other* field, so it is omitted from the CBOR and recomputed on decode, and
/// two byte-identical opens are the same inquiry rather than two.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InquiryOpened {
    /// Content address: Blake3 of every *other* field's canonical bytes.
    pub inquiry_id: InquiryId,
    /// The listing being inquired about.
    pub listing_id: ListingId,
    /// The member opening the inquiry. Must equal the signer of the record.
    pub buyer: Address,
    /// The opening message. May be empty — a buyer accepting the listed price
    /// with no note is a real opening.
    pub initial_message: String,
    /// The buyer's opening offer in centicommons, or `None` to accept the
    /// listed price.
    pub initial_offer_centi: Option<i64>,
    /// Unix seconds the buyer opened the inquiry, from their own clock.
    pub opened_at: i64,
}

impl InquiryOpened {
    /// Builds an opening and computes its content-addressed
    /// [`inquiry_id`](Self::inquiry_id), refusing one that breaks its own rules.
    pub fn new(
        listing_id: ListingId,
        buyer: Address,
        initial_message: String,
        initial_offer_centi: Option<i64>,
        opened_at: i64,
    ) -> std::result::Result<Self, InquiryError> {
        let opened = Self::assembled(
            listing_id,
            buyer,
            initial_message,
            initial_offer_centi,
            opened_at,
        );
        opened.validate()?;
        Ok(opened)
    }

    /// Assembles an opening and computes its id *without* validating. Private:
    /// the only unvalidated path is decoding, which is structural by design.
    fn assembled(
        listing_id: ListingId,
        buyer: Address,
        initial_message: String,
        initial_offer_centi: Option<i64>,
        opened_at: i64,
    ) -> Self {
        let mut opened = Self {
            // Placeholder; overwritten immediately by `compute_id`, which hashes
            // every field *except* `inquiry_id`.
            inquiry_id: InquiryId(Hash::from_bytes([0u8; 32])),
            listing_id,
            buyer,
            initial_message,
            initial_offer_centi,
            opened_at,
        };
        opened.inquiry_id = opened.compute_id();
        opened
    }

    /// Recomputes the content address from the current field values.
    fn compute_id(&self) -> InquiryId {
        // `Into<CBOR>` omits `inquiry_id`, so this hashes only the content.
        InquiryId(Hash::of(&to_canonical_bytes(self.clone())))
    }

    /// Checks the opening's own rules — only the message length; qualification
    /// and listing state are the append path's, since they need context an
    /// opening does not carry.
    pub fn validate(&self) -> std::result::Result<(), InquiryError> {
        if self.initial_message.len() > MAX_MESSAGE_BYTES {
            return Err(InquiryError::MessageTooLong {
                bytes: self.initial_message.len(),
                max: MAX_MESSAGE_BYTES,
            });
        }
        Ok(())
    }
}

impl From<InquiryOpened> for CBOR {
    fn from(o: InquiryOpened) -> Self {
        let mut m = Map::new();
        // `inquiry_id` is deliberately omitted — it is the hash of these bytes.
        m.insert("kind", OPENED_KIND);
        m.insert("listing_id", o.listing_id);
        m.insert("buyer", o.buyer);
        m.insert("initial_message", o.initial_message);
        // Int-or-null rather than omitted: these fields are present since the
        // first version of the record, so the omit-when-`None` rule (which is
        // only for a field *added* to an already content-addressed record) does
        // not apply — the same call `Availability` makes.
        match o.initial_offer_centi {
            Some(offer) => m.insert("initial_offer_centi", offer),
            None => m.insert("initial_offer_centi", CBOR::null()),
        }
        m.insert("opened_at", o.opened_at);
        m.into()
    }
}

impl TryFrom<CBOR> for InquiryOpened {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != OPENED_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(Self::assembled(
            map.extract::<&str, ListingId>("listing_id")?,
            map.extract::<&str, Address>("buyer")?,
            map.extract::<&str, String>("initial_message")?,
            map.get::<&str, i64>("initial_offer_centi"),
            map.extract::<&str, i64>("opened_at")?,
        ))
    }
}

/// One signed message in an inquiry thread, optionally carrying a counter-offer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct InquiryMessage {
    /// The inquiry this message belongs to.
    pub inquiry_id: InquiryId,
    /// Who sent it. Must equal the signer, and be the buyer or the provider —
    /// no third party may speak in a thread.
    pub sender: Address,
    /// The message body. May be empty only if a `counter_offer_centi` is
    /// present (a bare offer is a real move; a bare empty message is noise on a
    /// permanent log).
    pub body: String,
    /// A revised price in centicommons, or `None` for a message that only says
    /// something.
    pub counter_offer_centi: Option<i64>,
    /// Unix seconds the message was sent, from the sender's own clock.
    pub sent_at: i64,
}

impl InquiryMessage {
    /// Checks the message's own rules — length, and that it says or offers
    /// something.
    pub fn validate(&self) -> std::result::Result<(), InquiryError> {
        if self.body.len() > MAX_MESSAGE_BYTES {
            return Err(InquiryError::MessageTooLong {
                bytes: self.body.len(),
                max: MAX_MESSAGE_BYTES,
            });
        }
        if self.body.trim().is_empty() && self.counter_offer_centi.is_none() {
            return Err(InquiryError::EmptyMessage);
        }
        Ok(())
    }
}

impl From<InquiryMessage> for CBOR {
    fn from(m: InquiryMessage) -> Self {
        let mut map = Map::new();
        map.insert("kind", MESSAGE_KIND);
        map.insert("inquiry_id", m.inquiry_id);
        map.insert("sender", m.sender);
        map.insert("body", m.body);
        match m.counter_offer_centi {
            Some(offer) => map.insert("counter_offer_centi", offer),
            None => map.insert("counter_offer_centi", CBOR::null()),
        }
        map.insert("sent_at", m.sent_at);
        map.into()
    }
}

impl TryFrom<CBOR> for InquiryMessage {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != MESSAGE_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(InquiryMessage {
            inquiry_id: map.extract::<&str, InquiryId>("inquiry_id")?,
            sender: map.extract::<&str, Address>("sender")?,
            body: map.extract::<&str, String>("body")?,
            counter_offer_centi: map.get::<&str, i64>("counter_offer_centi"),
            sent_at: map.extract::<&str, i64>("sent_at")?,
        })
    }
}

/// How an inquiry ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InquiryOutcome {
    /// Both sides agreed on a price. The value is what a transaction
    /// will be proposed for.
    Agreed {
        /// The agreed price in centicommons.
        final_price_centi: i64,
    },
    /// The buyer walked away.
    DeclinedByBuyer,
    /// The provider declined.
    DeclinedBySeller,
    /// The station closed it after [`INQUIRY_TTL_SECS`] of no activity.
    Expired,
}

impl InquiryOutcome {
    /// The wire discriminant carried in the `outcome` field.
    fn tag(self) -> &'static str {
        match self {
            InquiryOutcome::Agreed { .. } => "agreed",
            InquiryOutcome::DeclinedByBuyer => "declined_by_buyer",
            InquiryOutcome::DeclinedBySeller => "declined_by_seller",
            InquiryOutcome::Expired => "expired",
        }
    }

    /// Whether the station may sign this outcome. It may attest that an inquiry
    /// went quiet and expired (ADR-0005: it acts with no party present), but it
    /// may never agree or decline on someone's behalf.
    fn station_may_sign(self) -> bool {
        matches!(self, InquiryOutcome::Expired)
    }
}

impl From<InquiryOutcome> for CBOR {
    fn from(o: InquiryOutcome) -> Self {
        let mut m = Map::new();
        m.insert("outcome", o.tag());
        if let InquiryOutcome::Agreed { final_price_centi } = o {
            m.insert("final_price_centi", final_price_centi);
        }
        m.into()
    }
}

impl TryFrom<CBOR> for InquiryOutcome {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        match map.extract::<&str, String>("outcome")?.as_str() {
            "agreed" => Ok(InquiryOutcome::Agreed {
                final_price_centi: map.extract::<&str, i64>("final_price_centi")?,
            }),
            "declined_by_buyer" => Ok(InquiryOutcome::DeclinedByBuyer),
            "declined_by_seller" => Ok(InquiryOutcome::DeclinedBySeller),
            "expired" => Ok(InquiryOutcome::Expired),
            _ => Err(dcbor::Error::WrongType),
        }
    }
}

/// The record that ends an inquiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InquiryClosed {
    /// The inquiry being closed.
    pub inquiry_id: InquiryId,
    /// How it ended.
    pub outcome: InquiryOutcome,
    /// Unix seconds the close happened, from the signer's own clock.
    pub closed_at: i64,
}

impl From<InquiryClosed> for CBOR {
    fn from(c: InquiryClosed) -> Self {
        let mut m = Map::new();
        m.insert("kind", CLOSED_KIND);
        m.insert("inquiry_id", c.inquiry_id);
        m.insert("outcome", c.outcome);
        m.insert("closed_at", c.closed_at);
        m.into()
    }
}

impl TryFrom<CBOR> for InquiryClosed {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != CLOSED_KIND {
            return Err(dcbor::Error::WrongType);
        }
        Ok(InquiryClosed {
            inquiry_id: map.extract::<&str, InquiryId>("inquiry_id")?,
            outcome: map.extract::<&str, InquiryOutcome>("outcome")?,
            closed_at: map.extract::<&str, i64>("closed_at")?,
        })
    }
}

/// An [`InquiryOpened`] signed by the buyer.
pub type SignedInquiryOpened = SignedPayload<InquiryOpened>;
/// An [`InquiryMessage`] signed by its sender (buyer or provider).
pub type SignedInquiryMessage = SignedPayload<InquiryMessage>;
/// An [`InquiryClosed`] signed by the buyer, the provider, or the station.
pub type SignedInquiryClosed = SignedPayload<InquiryClosed>;

/// Whether a listing's requirements admit a particular buyer.
///
/// A pure comparison — the two facts about the buyer are *inputs*, so this crate
/// performs no reputation lookup.
///
/// - `buyer_capped_composite` is the **capped (public)** composite, never the
///   raw score, which exists only to make anchoring computable (ADR-0009).
/// - `buyer_in_listing_community` answers `community_member_only`; in Phase 1
///   the station treats any paired member as in `rrn-phase0`, which is what
///   every listing is stamped with.
pub fn check_requirements(
    reqs: &Requirements,
    listing_community: &str,
    buyer_capped_composite: f32,
    buyer_in_listing_community: bool,
) -> std::result::Result<(), RequirementUnmet> {
    if buyer_capped_composite < reqs.min_reputation {
        return Err(RequirementUnmet::ReputationTooLow {
            required: reqs.min_reputation,
            have: buyer_capped_composite,
        });
    }
    if reqs.community_member_only && !buyer_in_listing_community {
        return Err(RequirementUnmet::NotInCommunity {
            community: listing_community.to_string(),
        });
    }
    Ok(())
}

/// Every record on the log concerning one inquiry, in log order, together with
/// the listing it is about.
///
/// A key exists in a [`scan`]'s result only once a valid
/// [`InquiryOpened`] has been seen for an existing listing — so "no record
/// before a qualifying open counts" falls out of the structure, exactly as it
/// does for [`ListingRecords`](crate::lifecycle::ListingRecords).
#[derive(Clone, Debug)]
pub struct InquiryRecords {
    /// The opening record.
    pub opened: InquiryOpened,
    /// The listing as it read when the inquiry was opened: the provider, price
    /// and terms every later record in the thread is judged by.
    pub listing: Listing,
    /// Every message, in log order.
    pub messages: Vec<InquiryMessage>,
    /// The close, if it has happened. A yes taken back is replaced by the
    /// take-back.
    pub closed: Option<InquiryClosed>,
    /// The yes that the take-back in [`closed`](Self::closed) replaced.
    pub taken_back: Option<InquiryClosed>,
    /// What has become of the provider's yes, on a recurring service. `None`
    /// until there is one, and always for a one-off purchase.
    pub yes: Option<Yes>,
}

/// What has become of a provider's yes to a recurring service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Yes {
    /// No contract is signed on it.
    Unsigned {
        /// When the station admitted it (ADR-0022).
        admitted_at: i64,
    },
    /// A contract is signed on it.
    SignedUp,
    /// The provider took it back.
    TakenBack {
        /// When the station admitted the take-back (ADR-0022).
        admitted_at: i64,
    },
}

impl InquiryRecords {
    fn new(opened: InquiryOpened, listing: Listing) -> Self {
        Self {
            opened,
            listing,
            messages: Vec::new(),
            closed: None,
            taken_back: None,
            yes: None,
        }
    }

    /// The last moment the buyer can sign up, while no contract is signed on the
    /// provider's yes. Still answered once it has passed.
    pub fn sign_up_by(&self) -> Option<i64> {
        match self.yes? {
            Yes::Unsigned { admitted_at } => Some(admitted_at.saturating_add(SIGN_UP_WINDOW_SECS)),
            Yes::SignedUp | Yes::TakenBack { .. } => None,
        }
    }

    /// Whether a close with `outcome` from `signer` takes back a yes no contract
    /// is signed on: the one way a closed inquiry is closed again.
    fn takes_back(&self, outcome: InquiryOutcome, signer: &Address) -> bool {
        outcome == InquiryOutcome::DeclinedBySeller
            && *signer == self.provider()
            && matches!(self.yes, Some(Yes::Unsigned { .. }))
    }

    /// The buyer.
    pub fn buyer(&self) -> Address {
        self.opened.buyer
    }

    /// The provider (from the listing).
    pub fn provider(&self) -> Address {
        self.listing.provider
    }

    pub(crate) fn has_party(&self, who: &Address) -> bool {
        *who == self.buyer() || *who == self.provider()
    }

    /// Unix seconds of the latest activity — the open, or the last message.
    pub fn last_activity_at(&self) -> i64 {
        self.messages
            .last()
            .map(|m| m.sent_at)
            .unwrap_or(self.opened.opened_at)
            .max(self.opened.opened_at)
    }

    /// Whether the inquiry has gone quiet past [`INQUIRY_TTL_SECS`] and is not
    /// yet closed — what the station's expiry sweep looks for.
    pub fn is_stale(&self, now: i64) -> bool {
        // Saturating: both timestamps are party-asserted, so either can sit at
        // an extreme of `i64`.
        self.closed.is_none() && now.saturating_sub(self.last_activity_at()) > INQUIRY_TTL_SECS
    }

    /// Where the inquiry stands at `now`.
    pub fn state(&self, now: i64) -> InquiryState {
        if let Some(closed) = &self.closed {
            return InquiryState::Closed {
                outcome: closed.outcome,
                closed_at: closed.closed_at,
            };
        }
        if self.is_stale(now) {
            return InquiryState::ExpiredPending;
        }
        InquiryState::Open
    }
}

/// Where an inquiry stands, derived by replaying the log.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum InquiryState {
    /// Live: either party may message, offer, accept, or decline.
    Open,
    /// Past [`INQUIRY_TTL_SECS`] of no activity, but the station's sweep has not
    /// yet written the close. A real state, not a gap — a reader treats it as
    /// off, and the sweep converts it to a signed [`InquiryClosed`] eventually.
    ExpiredPending,
    /// Ended. Only a provider taking back an unsigned yes closes it again.
    Closed {
        /// How it ended.
        outcome: InquiryOutcome,
        /// When, from the closer's clock.
        closed_at: i64,
    },
}

impl InquiryState {
    /// The wire name of the state.
    pub fn tag(&self) -> &'static str {
        match self {
            InquiryState::Open => "open",
            InquiryState::ExpiredPending => "expired_pending",
            InquiryState::Closed { .. } => "closed",
        }
    }

    /// Whether the inquiry still accepts messages and offers.
    pub fn is_open(&self) -> bool {
        matches!(self, InquiryState::Open)
    }
}

/// Which inquiries a scan collects.
enum Scope<'a> {
    /// Just this one.
    One(&'a InquiryId),
    /// Every inquiry on the log.
    All,
}

impl Scope<'_> {
    fn wants(&self, id: &InquiryId) -> bool {
        match self {
            Scope::One(wanted) => *wanted == id,
            Scope::All => true,
        }
    }
}

/// Whether this signer may close the inquiry with this outcome: only the
/// provider may accept (grant) it, either party may decline their own side, and
/// the station may attest to expiry.
fn closer_is_entitled(
    outcome: InquiryOutcome,
    signer: &Address,
    buyer: &Address,
    provider: &Address,
    station: &PublicKey,
) -> bool {
    match outcome {
        // Only the provider grants an inquiry. The buyer opens it and sends
        // offers, but accepting the deal is the provider's to do — they own the
        // thing on offer — so a buyer can never "agree" with themselves. To take
        // a provider's counter, the buyer re-offers that price and the provider
        // grants it.
        InquiryOutcome::Agreed { .. } => signer == provider,
        InquiryOutcome::DeclinedByBuyer => signer == buyer,
        InquiryOutcome::DeclinedBySeller => signer == provider,
        InquiryOutcome::Expired => {
            *signer == Address::from_public_key(*station) && outcome.station_may_sign()
        }
    }
}

/// Whether a negotiated amount — an opening offer, a counter-offer, or an agreed
/// price — has a sign this listing allows (ADR-0010 "The three surfaces").
///
/// On Goods and Services an amount is never negative: a buyer offering a
/// negative price would be asking the provider to pay them. On Commons a
/// negative amount is a subsidy, but only the provider's own signed listing can
/// make it one — a Commons listing priced below zero negotiates over size in
/// either sign; one priced at or above zero negotiates like Goods. So a buyer
/// can never flip who pays whom.
///
/// Context-dependent on purpose: an [`InquiryOpened`] or [`InquiryMessage`] does
/// not carry its listing, so this runs on the append path and in [`scan`], not
/// in their own `validate`.
fn amount_sign_ok(listing: &Listing, amount_centi: i64) -> bool {
    amount_centi >= 0 || (listing.surface == Surface::Commons && listing.pricing.amount_centi < 0)
}

/// The error for an amount [`amount_sign_ok`] refuses.
fn negative_amount(listing: &Listing, amount_centi: i64) -> InquiryError {
    InquiryError::NegativeAmountNotAllowed {
        surface: listing.surface,
        amount_centi,
    }
}

/// Whether an `Agreed` price is one this listing will accept: it must have a
/// sign the listing allows ([`amount_sign_ok`]), and a non-negotiable listing
/// accepts only its listed price. Non-`Agreed` outcomes carry no price and
/// always pass.
fn agreed_price_ok(outcome: InquiryOutcome, listing: &Listing) -> bool {
    match outcome {
        InquiryOutcome::Agreed { final_price_centi } => {
            amount_sign_ok(listing, final_price_centi)
                && (listing.pricing.negotiable || final_price_centi == listing.pricing.amount_centi)
        }
        _ => true,
    }
}

/// The offer currently on the table, and whether the *buyer* is the one who made
/// it: the most recent counter (by either party), else the opening offer, else
/// the listed price — which the buyer, by inquiring, is in effect asking for.
///
/// This is the pivot of "the provider grants the inquiry": the provider may
/// accept only an offer the buyer is standing behind. Their own counter is not an
/// agreement until the buyer re-offers it, at which point the buyer owns that
/// number and the provider can grant it.
fn standing_offer(records: &InquiryRecords) -> (i64, bool) {
    for m in records.messages.iter().rev() {
        if let Some(centi) = m.counter_offer_centi {
            return (centi, m.sender == records.opened.buyer);
        }
    }
    match records.opened.initial_offer_centi {
        Some(centi) => (centi, true),
        None => (records.listing.pricing.amount_centi, true),
    }
}

/// Whether an `Agreed` names the buyer's standing offer. Only the provider signs
/// an `Agreed` (see [`closer_is_entitled`]); this is the other half of the rule —
/// the provider may grant only what the buyer currently asks, never impose their
/// own counter. Non-`Agreed` outcomes always pass.
fn agreed_is_buyers_offer(outcome: InquiryOutcome, records: &InquiryRecords) -> bool {
    match outcome {
        InquiryOutcome::Agreed { final_price_centi } => {
            let (standing, by_buyer) = standing_offer(records);
            by_buyer && final_price_centi == standing
        }
        _ => true,
    }
}

/// The inquiries in `scope` as they stand at the log position a replay has
/// reached.
///
/// Fed the log in order, so each record is judged by what came before it and
/// nothing later changes the verdict.
pub(crate) struct InquiriesSoFar<'a> {
    scope: Scope<'a>,
    listings: ListingsSoFar,
    found: BTreeMap<InquiryId, InquiryRecords>,
}

impl<'a> InquiriesSoFar<'a> {
    /// Every kind [`fold`](Self::fold) has to be shown.
    pub(crate) const KINDS: [&'static str; 7] = [
        ListingsSoFar::KINDS[0],
        ListingsSoFar::KINDS[1],
        ListingsSoFar::KINDS[2],
        OPENED_KIND,
        MESSAGE_KIND,
        CLOSED_KIND,
        CONTRACT_KIND,
    ];

    fn new(scope: Scope<'a>) -> Self {
        Self {
            scope,
            listings: ListingsSoFar::default(),
            found: BTreeMap::new(),
        }
    }

    pub(crate) fn all() -> Self {
        Self::new(Scope::All)
    }

    pub(crate) fn fold(
        &mut self,
        kind: &str,
        cbor: CBOR,
        signer: &Address,
        station: &PublicKey,
        admitted_at: i64,
    ) {
        match kind {
            OPENED_KIND => {
                if let Ok(opened) = InquiryOpened::try_from(cbor) {
                    self.fold_opened(opened, signer);
                }
            }
            MESSAGE_KIND => {
                if let Ok(message) = InquiryMessage::try_from(cbor) {
                    self.fold_message(message, signer);
                }
            }
            CLOSED_KIND => {
                if let Ok(close) = InquiryClosed::try_from(cbor) {
                    self.fold_closed(close, signer, station, admitted_at);
                }
            }
            CONTRACT_KIND => {
                if let Ok(contract) = ServiceContract::try_from(cbor) {
                    self.sign_up(&contract, signer);
                }
            }
            _ => self.listings.fold(kind, cbor, signer, station),
        }
    }

    fn fold_opened(&mut self, opened: InquiryOpened, signer: &Address) {
        if !self.scope.wants(&opened.inquiry_id) || *signer != opened.buyer {
            return;
        }
        let Some(listing) = self.listings.get(&opened.listing_id) else {
            return;
        };
        // `append_inquiry_opened` refuses these too; an entry can arrive without
        // passing through it.
        if opened.buyer == listing.provider
            || opened
                .initial_offer_centi
                .is_some_and(|offer| !amount_sign_ok(listing, offer))
        {
            return;
        }
        // First open wins; a duplicate id is the same inquiry stated twice, and
        // `append_inquiry_opened` refuses one.
        self.found
            .entry(opened.inquiry_id)
            .or_insert_with(|| InquiryRecords::new(opened, listing.clone()));
    }

    fn fold_message(&mut self, message: InquiryMessage, signer: &Address) {
        let Some(records) = self.found.get_mut(&message.inquiry_id) else {
            return;
        };
        if records.closed.is_none()
            && *signer == message.sender
            && (message.sender == records.opened.buyer
                || message.sender == records.listing.provider)
            && message.validate().is_ok()
            && message
                .counter_offer_centi
                .is_none_or(|offer| amount_sign_ok(&records.listing, offer))
        {
            records.messages.push(message);
        }
    }

    /// Marks the yes a contract is signed on and answers the listing it
    /// subscribes to, or `None` for a contract that does not hold up.
    pub(crate) fn sign_up(
        &mut self,
        contract: &ServiceContract,
        signer: &Address,
    ) -> Option<Listing> {
        let records = self.found.get_mut(&contract.inquiry_id)?;
        let listing = check_contract(contract, signer, Some(records)).ok()?;
        records.yes = Some(Yes::SignedUp);
        Some(listing)
    }

    fn fold_closed(
        &mut self,
        close: InquiryClosed,
        signer: &Address,
        station: &PublicKey,
        admitted_at: i64,
    ) {
        let Some(records) = self.found.get_mut(&close.inquiry_id) else {
            return;
        };
        if records.takes_back(close.outcome, signer) {
            records.taken_back = records.closed.replace(close);
            records.yes = Some(Yes::TakenBack { admitted_at });
        } else if records.closed.is_none()
            && closer_is_entitled(
                close.outcome,
                signer,
                &records.opened.buyer,
                &records.listing.provider,
                station,
            )
            && agreed_price_ok(close.outcome, &records.listing)
            && agreed_is_buyers_offer(close.outcome, records)
        {
            if matches!(close.outcome, InquiryOutcome::Agreed { .. })
                && records.listing.recurring.is_some()
            {
                records.yes = Some(Yes::Unsigned { admitted_at });
            }
            records.closed = Some(close);
        }
    }
}

/// Collects the records for every inquiry in `scope` in one pass over the log.
fn scan(
    log: &AppendLog,
    scope: Scope<'_>,
    station: &PublicKey,
) -> Result<BTreeMap<InquiryId, InquiryRecords>> {
    // Without an open there is no inquiry, and no listing worth reading.
    if log.iter_kinds(1, &[OPENED_KIND]).next().is_none() {
        return Ok(BTreeMap::new());
    }
    let mut so_far = InquiriesSoFar::new(scope);
    for entry in log.iter_kinds(1, &InquiriesSoFar::KINDS) {
        let entry = entry?;
        let Ok(KindedCbor {
            kind: Some(kind),
            cbor,
        }) = decode_kinded(&entry.payload.bytes)
        else {
            continue;
        };
        let signer = Address::from_public_key(entry.payload.signer);
        so_far.fold(&kind, cbor, &signer, station, entry.created_at);
    }
    Ok(so_far.found)
}

/// Collects every record for `inquiry_id` in one pass, or `None` if this log has
/// no qualifying open for it.
pub fn inquiry_records(
    log: &AppendLog,
    inquiry_id: &InquiryId,
    station: &PublicKey,
) -> Result<Option<InquiryRecords>> {
    Ok(scan(log, Scope::One(inquiry_id), station)?.remove(inquiry_id))
}

/// Every inquiry this log has seen, keyed by content address. What the station's
/// read views and its expiry sweep replay from.
pub fn all_inquiry_records(
    log: &AppendLog,
    station: &PublicKey,
) -> Result<BTreeMap<InquiryId, InquiryRecords>> {
    scan(log, Scope::All, station)
}

/// How many purchases of `listing` the provider agreed to sell `buyer` at
/// exactly `amount_centi` — the ceiling on units a payment from `buyer` to
/// `payee` at that amount may consume (ADR-0010 "Linking transactions to
/// listings"; the station attests the sale under its ADR-0005 authority, so it
/// attests only what the provider consented to).
///
/// Zero unless the payment is a purchase from the provider: a positive amount
/// (a payment request debits its receiver and is never a purchase), paid *to*
/// the listing's provider, by someone other than the provider. Otherwise, the
/// number of inquiries on this listing opened by `buyer` and closed
/// `Agreed` at exactly `amount_centi`. The caller subtracts the units such
/// agreements have already consumed.
pub fn purchases_entitled(
    inquiries: &BTreeMap<InquiryId, InquiryRecords>,
    listing: &Listing,
    buyer: &Address,
    payee: &Address,
    amount_centi: i64,
) -> usize {
    if amount_centi <= 0 || *payee != listing.provider || *buyer == listing.provider {
        return 0;
    }
    inquiries
        .values()
        .filter(|r| r.opened.listing_id == listing.id && r.buyer() == *buyer)
        .filter(|r| {
            matches!(
                r.closed.as_ref().map(|c| c.outcome),
                Some(InquiryOutcome::Agreed { final_price_centi }) if final_price_centi == amount_centi
            )
        })
        .count()
}

/// Where one inquiry stands at `now`, or `None` if this log has no qualifying
/// open for it.
pub fn compute_inquiry_state(
    log: &AppendLog,
    inquiry_id: &InquiryId,
    station: &PublicKey,
    now: i64,
) -> Result<Option<InquiryState>> {
    Ok(inquiry_records(log, inquiry_id, station)?.map(|r| r.state(now)))
}

/// Which inquiry a log payload concerns, or `None` for a payload that is not one
/// of the three inquiry kinds. For a caller maintaining a derived view
/// incrementally; see [`lifecycle::touched_listing`](crate::lifecycle::touched_listing)
/// on why the kind mapping lives in this crate.
pub fn touched_inquiry(payload_bytes: &[u8]) -> Option<InquiryId> {
    if let Ok(opened) = from_canonical_bytes::<InquiryOpened>(payload_bytes) {
        return Some(opened.inquiry_id);
    }
    if let Ok(message) = from_canonical_bytes::<InquiryMessage>(payload_bytes) {
        return Some(message.inquiry_id);
    }
    if let Ok(close) = from_canonical_bytes::<InquiryClosed>(payload_bytes) {
        return Some(close.inquiry_id);
    }
    None
}

/// Whether this buyer already opened this inquiry, for the duplicate check.
fn already_opened(log: &AppendLog, inquiry_id: &InquiryId) -> Result<bool> {
    for entry in log.iter_kinds(1, &[OPENED_KIND]) {
        let entry = entry?;
        let Ok(opened) = from_canonical_bytes::<InquiryOpened>(&entry.payload.bytes) else {
            continue;
        };
        if opened.inquiry_id == *inquiry_id
            && Address::from_public_key(entry.payload.signer) == opened.buyer
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Opens an inquiry: appends the buyer's signed [`InquiryOpened`] after checking
/// it against the listing's requirements.
///
/// The caller resolves `listing` (which must be the `Active` listing named by
/// the opening) and supplies the two buyer facts [`check_requirements`] needs —
/// so this crate performs no reputation lookup. Rejects an opening whose signer
/// is not its buyer, one about a different listing, one whose buyer does not
/// qualify, one that breaks its own rules, and a duplicate id.
pub fn append_inquiry_opened(
    log: &mut AppendLog,
    signed: SignedInquiryOpened,
    listing: &Listing,
    buyer_capped_composite: f32,
    buyer_in_listing_community: bool,
    now: i64,
) -> Result<LogEntry> {
    let opened = &signed.payload;
    let signer = Address::from_public_key(signed.signer);
    if signer != opened.buyer {
        return Err(InquiryError::SignerNotBuyer {
            signer,
            buyer: opened.buyer,
        }
        .into());
    }
    if opened.listing_id != listing.id {
        return Err(InquiryError::ListingMismatch {
            opened: opened.listing_id,
            listing: listing.id,
        }
        .into());
    }
    opened.validate()?;
    // Before the requirements gate, so the error names the real reason: an
    // inquiry against one's own listing is never a trade.
    if opened.buyer == listing.provider {
        return Err(InquiryError::BuyerIsProvider.into());
    }
    if let Some(offer) = opened.initial_offer_centi {
        if !amount_sign_ok(listing, offer) {
            return Err(negative_amount(listing, offer).into());
        }
    }
    check_requirements(
        &listing.requirements,
        &listing.community,
        buyer_capped_composite,
        buyer_in_listing_community,
    )
    .map_err(InquiryError::from)?;
    if already_opened(log, &opened.inquiry_id)? {
        return Err(InquiryError::AlreadyOpened(opened.inquiry_id).into());
    }
    Ok(log.append(signed, now)?)
}

/// Records a message from the buyer or the provider in an open inquiry.
///
/// A message this log already holds under the same signer answers with that
/// entry, even once the inquiry has closed.
pub fn append_inquiry_message(
    log: &mut AppendLog,
    signed: SignedInquiryMessage,
    station: &PublicKey,
    now: i64,
) -> Result<LogEntry> {
    let message = &signed.payload;
    let signer = Address::from_public_key(signed.signer);
    if signer != message.sender {
        return Err(InquiryError::SignerDisagreesWithContent {
            signer,
            claimed: message.sender,
        }
        .into());
    }
    message.validate()?;
    if let Some(held) = log.entry_signed_by(&signed.payload_hash(), &signed.signer)? {
        return Ok(held);
    }

    let Some(records) = inquiry_records(log, &message.inquiry_id, station)?
        .filter(|records| records.has_party(&signer))
    else {
        return Err(InquiryError::UnknownInquiry(message.inquiry_id).into());
    };
    if let Some(closed) = records.closed {
        return Err(InquiryError::AlreadyClosed {
            inquiry_id: message.inquiry_id,
            closed_at: closed.closed_at,
        }
        .into());
    }
    if let Some(offer) = message.counter_offer_centi {
        if !amount_sign_ok(&records.listing, offer) {
            return Err(negative_amount(&records.listing, offer).into());
        }
    }

    Ok(log.append(signed, now)?)
}

/// Closes an inquiry, signed by the buyer, the provider, or the station.
///
/// `station` is passed explicitly because "is this the station" is not something
/// the record can assert about itself. An `Agreed` close must respect the
/// listing's negotiability. A closed inquiry is closed again only by a provider
/// taking back a yes no contract is signed on.
pub fn append_inquiry_closed(
    log: &mut AppendLog,
    signed: SignedInquiryClosed,
    station: &PublicKey,
    now: i64,
) -> Result<LogEntry> {
    let close = signed.payload;
    let signer = Address::from_public_key(signed.signer);

    let Some(records) = inquiry_records(log, &close.inquiry_id, station)?
        .filter(|records| records.has_party(&signer) || signer.public_key() == station)
    else {
        return Err(InquiryError::UnknownInquiry(close.inquiry_id).into());
    };
    if records.takes_back(close.outcome, &signer) {
        return Ok(log.append(signed, now)?);
    }
    if let Some(existing) = records.closed {
        if records.yes == Some(Yes::SignedUp)
            && close.outcome == InquiryOutcome::DeclinedBySeller
            && signer == records.provider()
        {
            return Err(InquiryError::AlreadySignedUp(close.inquiry_id).into());
        }
        return Err(InquiryError::AlreadyClosed {
            inquiry_id: close.inquiry_id,
            closed_at: existing.closed_at,
        }
        .into());
    }
    if !closer_is_entitled(
        close.outcome,
        &signer,
        &records.buyer(),
        &records.provider(),
        station,
    ) {
        return Err(InquiryError::CloseNotPermitted {
            signer,
            outcome: close.outcome,
        }
        .into());
    }
    if let InquiryOutcome::Agreed { final_price_centi } = close.outcome {
        if !amount_sign_ok(&records.listing, final_price_centi) {
            return Err(negative_amount(&records.listing, final_price_centi).into());
        }
    }
    if !agreed_price_ok(close.outcome, &records.listing) {
        return Err(InquiryError::AgreedPriceNotAllowed {
            inquiry_id: close.inquiry_id,
            listed: records.listing.pricing.amount_centi,
        }
        .into());
    }
    if let InquiryOutcome::Agreed { final_price_centi } = close.outcome {
        let (expected, by_buyer) = standing_offer(&records);
        if !by_buyer || final_price_centi != expected {
            return Err(InquiryError::AgreedNotBuyersOffer {
                inquiry_id: close.inquiry_id,
                price: final_price_centi,
                expected,
            }
            .into());
        }
    }

    Ok(log.append(signed, now)?)
}

/// A listing requirement a buyer did not meet at open time. One variant per
/// check, so the buyer learns *which* — a silent drop would leave them unable to
/// tell "not for me" from "the station is broken".
#[derive(Clone, Debug, PartialEq, Error)]
pub enum RequirementUnmet {
    /// The buyer's capped composite is below what the listing demands.
    //
    // `have` is a computed composite, so round it to two places — a bare f32
    // prints as "1.0408456", which reads as a bug. `required` is a whole-number
    // floor (Anyone / Member+), so it needs no rounding.
    #[error("listing requires reputation {required}, but yours is {have:.2}")]
    ReputationTooLow {
        /// The listing's `min_reputation`.
        required: f32,
        /// The buyer's capped composite.
        have: f32,
    },
    /// The listing deals only with its own community, and the buyer is not in it.
    #[error("listing is limited to members of {community}")]
    NotInCommunity {
        /// The community the listing belongs to.
        community: String,
    },
}

/// An inquiry record the log would not accept. One variant per rule.
#[derive(Clone, Debug, PartialEq, Error)]
pub enum InquiryError {
    /// The envelope's signer is not the inquiry's buyer.
    #[error("inquiry signed by {signer}, but its buyer is {buyer}")]
    SignerNotBuyer {
        /// Who signed.
        signer: Address,
        /// Who was entitled to.
        buyer: Address,
    },
    /// The record's own `sender` disagrees with who actually signed it.
    #[error("message signed by {signer} claims to be from {claimed}")]
    SignerDisagreesWithContent {
        /// Who signed the envelope.
        signer: Address,
        /// Who the content says sent it.
        claimed: Address,
    },
    /// The opening names a listing other than the one it was checked against.
    #[error("inquiry names listing {opened}, but was checked against {listing}")]
    ListingMismatch {
        /// The listing the opening names.
        opened: ListingId,
        /// The listing the caller resolved.
        listing: ListingId,
    },
    /// The buyer did not meet the listing's requirements.
    #[error("{0}")]
    Requirement(#[from] RequirementUnmet),
    /// A message or opening body exceeds [`MAX_MESSAGE_BYTES`].
    #[error("message is {bytes} bytes, over the {max}-byte limit")]
    MessageTooLong {
        /// Actual length in bytes.
        bytes: usize,
        /// The limit.
        max: usize,
    },
    /// A message that neither says nor offers anything.
    #[error("message has no body and no offer")]
    EmptyMessage,
    /// An inquiry with this id is already open on the log.
    #[error("inquiry {0} is already open")]
    AlreadyOpened(InquiryId),
    /// No qualifying open for this id that the signer may message or close.
    #[error("no inquiry {0} on this log")]
    UnknownInquiry(InquiryId),
    /// The inquiry is already closed.
    #[error("inquiry {inquiry_id} was closed at {closed_at}")]
    AlreadyClosed {
        /// The inquiry.
        inquiry_id: InquiryId,
        /// When it was closed.
        closed_at: i64,
    },
    /// The provider tried to take back a yes the buyer has signed up to.
    #[error("inquiry {0}: the buyer has signed up, so the yes cannot be taken back")]
    AlreadySignedUp(InquiryId),
    /// This signer may not close the inquiry with this outcome.
    #[error("{signer} may not close an inquiry as {outcome:?}")]
    CloseNotPermitted {
        /// Who tried.
        signer: Address,
        /// The outcome they claimed.
        outcome: InquiryOutcome,
    },
    /// An `Agreed` price a non-negotiable listing will not accept.
    #[error("inquiry {inquiry_id} agreed a price other than the listed {listed}, which the listing does not negotiate")]
    AgreedPriceNotAllowed {
        /// The inquiry.
        inquiry_id: InquiryId,
        /// The listing's listed price.
        listed: i64,
    },
    /// The provider tried to grant a price that is not the buyer's standing
    /// offer — they may accept only what the buyer currently asks, not impose
    /// their own counter. The buyer must re-offer that price first.
    #[error("inquiry {inquiry_id} cannot be agreed at {price}: the buyer's standing offer is {expected}")]
    AgreedNotBuyersOffer {
        /// The inquiry.
        inquiry_id: InquiryId,
        /// The price the provider tried to grant.
        price: i64,
        /// The buyer's standing offer, the only price the provider may grant.
        expected: i64,
    },
    /// A negative opening offer, counter-offer, or agreed price on a listing
    /// whose surface and own price do not allow one — see the sign rule of
    /// ADR-0010 "The three surfaces".
    #[error("an amount of {amount_centi} centicommons is not allowed on this {surface:?} listing; only a subsidized Commons listing negotiates below zero")]
    NegativeAmountNotAllowed {
        /// The listing's surface.
        surface: Surface,
        /// The offending amount.
        amount_centi: i64,
    },
    /// The buyer is the listing's own provider — an inquiry against one's own
    /// listing is never a trade.
    #[error("you cannot open an inquiry on your own listing")]
    BuyerIsProvider,
}

rrn_reason::reasons! {
    InquiryError = "marketplace.inquiry";
    coded {
        MessageTooLong { bytes, max } => "message_too_long",
        AlreadyOpened => "already_opened",
        AlreadyClosed => "already_closed",
        AgreedNotBuyersOffer => "agreed_not_buyers_offer",
        AlreadySignedUp => "already_signed_up",
    }
    wraps { Requirement }
    unassigned {
        SignerNotBuyer, SignerDisagreesWithContent, ListingMismatch, EmptyMessage,
        UnknownInquiry, CloseNotPermitted, AgreedPriceNotAllowed,
        NegativeAmountNotAllowed, BuyerIsProvider,
    }
}

rrn_reason::reasons! {
    RequirementUnmet = "marketplace.requirement_unmet";
    unassigned { ReputationTooLow, NotInCommunity }
}

#[cfg(test)]
mod tests {
    /// Fixed admission time; nothing in these tests reads `created_at` (ADR-0022).
    const NOW: i64 = 1_800_000_000;
    use super::*;
    use crate::listing::{
        Availability, AvailabilityStatus, Listing, Pricing, PricingModel, Requirements, Surface,
    };
    use crate::Error;
    use rrn_crypto::keypair::Keypair;
    use rrn_storage::db::Database;
    use rrn_storage::migrations;

    const OPENED_AT: i64 = 1_800_000_000;
    const COMMUNITY: &str = "blue_ridge_collective";

    fn open_log_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    fn listing_of(provider: &Keypair, negotiable: bool) -> Listing {
        Listing::new(
            Address::from_public_key(provider.public_key()),
            COMMUNITY.into(),
            Surface::Services,
            "medical".into(),
            "General consultation".into(),
            "Thirty minutes.".into(),
            Pricing {
                amount_centi: 300,
                model: if negotiable {
                    PricingModel::Negotiable
                } else {
                    PricingModel::Fixed
                },
                negotiable,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: Some(4),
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
    }

    /// Publishes a listing so an inquiry has something real to be about — the
    /// scan resolves the listing from the log.
    fn publish(log: &mut AppendLog, provider: &Keypair, negotiable: bool) -> Listing {
        let listing = listing_of(provider, negotiable);
        crate::lifecycle::append_listing_created(
            log,
            SignedPayload::sign(listing.clone(), provider),
            NOW,
        )
        .unwrap();
        listing
    }

    fn opened_of(buyer: &Keypair, listing: &Listing, offer: Option<i64>) -> SignedInquiryOpened {
        let opened = InquiryOpened::new(
            listing.id,
            Address::from_public_key(buyer.public_key()),
            "Is this still available?".into(),
            offer,
            OPENED_AT,
        )
        .unwrap();
        SignedPayload::sign(opened, buyer)
    }

    fn message_of(
        sender: &Keypair,
        inquiry_id: InquiryId,
        body: &str,
        counter: Option<i64>,
        sent_at: i64,
    ) -> SignedInquiryMessage {
        SignedPayload::sign(
            InquiryMessage {
                inquiry_id,
                sender: Address::from_public_key(sender.public_key()),
                body: body.into(),
                counter_offer_centi: counter,
                sent_at,
            },
            sender,
        )
    }

    fn close_of(
        signer: &Keypair,
        inquiry_id: InquiryId,
        outcome: InquiryOutcome,
        closed_at: i64,
    ) -> SignedInquiryClosed {
        SignedPayload::sign(
            InquiryClosed {
                inquiry_id,
                outcome,
                closed_at,
            },
            signer,
        )
    }

    // --- content addressing + wire ---------------------------------------

    #[test]
    fn opened_names_itself_and_survives_a_roundtrip() {
        let buyer = Keypair::generate();
        let listing_id = ListingId(Hash::of(b"a listing"));
        let opened = InquiryOpened::new(
            listing_id,
            Address::from_public_key(buyer.public_key()),
            "hello".into(),
            Some(250),
            OPENED_AT,
        )
        .unwrap();

        let decoded: InquiryOpened =
            from_canonical_bytes(&to_canonical_bytes(opened.clone())).unwrap();
        assert_eq!(decoded, opened);
        // The id is the hash of the content, so a forged id decodes back to the
        // honest one.
        let mut forged = opened.clone();
        forged.inquiry_id = InquiryId(Hash::of(b"not this inquiry"));
        let decoded: InquiryOpened = from_canonical_bytes(&to_canonical_bytes(forged)).unwrap();
        assert_eq!(decoded.inquiry_id, opened.inquiry_id);
    }

    #[test]
    fn every_record_roundtrips_with_stable_tags() {
        let buyer = Keypair::generate();
        let listing_id = ListingId(Hash::of(b"a listing"));
        let opened = InquiryOpened::new(
            listing_id,
            Address::from_public_key(buyer.public_key()),
            String::new(),
            None,
            OPENED_AT,
        )
        .unwrap();

        let message = InquiryMessage {
            inquiry_id: opened.inquiry_id,
            sender: opened.buyer,
            body: "how about 2.50?".into(),
            counter_offer_centi: Some(250),
            sent_at: OPENED_AT + 10,
        };
        let cbor: CBOR = message.clone().into();
        assert_eq!(InquiryMessage::try_from(cbor).unwrap(), message);

        for outcome in [
            InquiryOutcome::Agreed {
                final_price_centi: 275,
            },
            InquiryOutcome::DeclinedByBuyer,
            InquiryOutcome::DeclinedBySeller,
            InquiryOutcome::Expired,
        ] {
            let close = InquiryClosed {
                inquiry_id: opened.inquiry_id,
                outcome,
                closed_at: OPENED_AT + 100,
            };
            let cbor: CBOR = close.into();
            assert_eq!(InquiryClosed::try_from(cbor).unwrap(), close);
        }
    }

    // --- requirements enforcement ----------------------------------------

    #[test]
    fn requirements_gate_on_reputation_and_community() {
        let reqs = Requirements {
            min_reputation: 2.0,
            community_member_only: true,
            federation_only: false,
        };
        // At or above the floor and in the community: admitted.
        assert!(check_requirements(&reqs, COMMUNITY, 2.0, true).is_ok());
        assert!(check_requirements(&reqs, COMMUNITY, 3.5, true).is_ok());

        // Below the floor: refused, and the error names the numbers.
        assert_eq!(
            check_requirements(&reqs, COMMUNITY, 1.9, true),
            Err(RequirementUnmet::ReputationTooLow {
                required: 2.0,
                have: 1.9,
            })
        );

        // In reach, but the wrong community.
        assert_eq!(
            check_requirements(&reqs, COMMUNITY, 2.0, false),
            Err(RequirementUnmet::NotInCommunity {
                community: COMMUNITY.into(),
            })
        );

        // An open listing admits anyone.
        let open = Requirements {
            min_reputation: 0.0,
            community_member_only: false,
            federation_only: false,
        };
        assert!(check_requirements(&open, COMMUNITY, 0.0, false).is_ok());
    }

    #[test]
    fn opening_is_refused_below_the_reputation_floor() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let mut listing = publish(&mut log, &provider, true);
        listing.requirements.min_reputation = 2.0;

        // The buyer's composite (1.0) is below the listing's floor (2.0).
        let err = append_inquiry_opened(
            &mut log,
            opened_of(&buyer, &listing, None),
            &listing,
            1.0,
            true,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::Requirement(
                RequirementUnmet::ReputationTooLow { .. }
            ))
        ));
        assert_eq!(log.iter_from(1).count(), 1); // only the listing

        // At the floor, it goes through.
        append_inquiry_opened(
            &mut log,
            opened_of(&buyer, &listing, None),
            &listing,
            2.0,
            true,
            NOW,
        )
        .unwrap();
        assert_eq!(log.iter_from(1).count(), 2);
    }

    #[test]
    fn opening_is_refused_from_another_community() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let mut listing = publish(&mut log, &provider, true);
        listing.requirements.community_member_only = true;

        let err = append_inquiry_opened(
            &mut log,
            opened_of(&buyer, &listing, None),
            &listing,
            3.0,
            false, // not a member of the listing's community
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::Requirement(
                RequirementUnmet::NotInCommunity { .. }
            ))
        ));
    }

    #[test]
    fn only_the_buyer_may_open_their_own_inquiry() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let impostor = Keypair::generate();
        let listing = publish(&mut log, &provider, true);

        // The opening names `buyer` but is signed by `impostor`.
        let opened = InquiryOpened::new(
            listing.id,
            Address::from_public_key(buyer.public_key()),
            "hi".into(),
            None,
            OPENED_AT,
        )
        .unwrap();
        let err = append_inquiry_opened(
            &mut log,
            SignedPayload::sign(opened, &impostor),
            &listing,
            3.0,
            true,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::SignerNotBuyer { .. })
        ));
    }

    #[test]
    fn a_duplicate_open_is_refused() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let listing = publish(&mut log, &provider, true);

        append_inquiry_opened(
            &mut log,
            opened_of(&buyer, &listing, None),
            &listing,
            3.0,
            true,
            NOW,
        )
        .unwrap();
        let err = append_inquiry_opened(
            &mut log,
            opened_of(&buyer, &listing, None),
            &listing,
            3.0,
            true,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::AlreadyOpened(_))
        ));
    }

    // --- thread membership + state machine -------------------------------

    #[test]
    fn buyer_and_provider_may_message_but_no_one_else() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let stranger = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider, true);
        let opened = opened_of(&buyer, &listing, Some(250));
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        // Buyer and provider both land.
        append_inquiry_message(
            &mut log,
            message_of(&buyer, inquiry_id, "still there?", None, OPENED_AT + 5),
            &station.public_key(),
            NOW,
        )
        .unwrap();
        append_inquiry_message(
            &mut log,
            message_of(&provider, inquiry_id, "yes", Some(275), OPENED_AT + 6),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        // A stranger cannot speak.
        let err = append_inquiry_message(
            &mut log,
            message_of(&stranger, inquiry_id, "me too", None, OPENED_AT + 7),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::UnknownInquiry(_))
        ));

        let records = inquiry_records(&log, &inquiry_id, &station.public_key())
            .unwrap()
            .unwrap();
        assert_eq!(records.messages.len(), 2);
        assert!(records.state(OPENED_AT + 10).is_open());
    }

    #[test]
    fn a_resent_message_is_one_record_even_after_the_close() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider, true);
        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();
        let message = message_of(&buyer, inquiry_id, "still there?", None, OPENED_AT + 5);
        let send = |log: &mut AppendLog| {
            append_inquiry_message(log, message.clone(), &station.public_key(), NOW)
                .unwrap()
                .seq
        };

        let first = send(&mut log);
        assert_eq!(send(&mut log), first);

        append_inquiry_closed(
            &mut log,
            close_of(
                &provider,
                inquiry_id,
                InquiryOutcome::DeclinedBySeller,
                OPENED_AT + 9,
            ),
            &station.public_key(),
            NOW,
        )
        .unwrap();
        assert_eq!(send(&mut log), first);
        let records = inquiry_records(&log, &inquiry_id, &station.public_key())
            .unwrap()
            .unwrap();
        assert_eq!(records.messages.len(), 1);
    }

    #[test]
    fn an_empty_message_with_no_offer_is_refused() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider, true);
        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        let err = append_inquiry_message(
            &mut log,
            message_of(&buyer, inquiry_id, "   ", None, OPENED_AT + 5),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Inquiry(InquiryError::EmptyMessage)));

        // A bare counter-offer with no words is a real move, and lands.
        append_inquiry_message(
            &mut log,
            message_of(&buyer, inquiry_id, "", Some(250), OPENED_AT + 6),
            &station.public_key(),
            NOW,
        )
        .unwrap();
    }

    #[test]
    fn an_inquiry_walks_from_open_through_messages_to_agreed() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = publish(&mut log, &provider, true);
        let opened = opened_of(&buyer, &listing, Some(250));
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        append_inquiry_message(
            &mut log,
            message_of(
                &provider,
                inquiry_id,
                "I can do 2.75",
                Some(275),
                OPENED_AT + 5,
            ),
            &station_key,
            NOW,
        )
        .unwrap();

        // To take the provider's counter, the buyer re-offers that price: only
        // then is 2.75 the buyer's standing offer, which the provider may grant.
        append_inquiry_message(
            &mut log,
            message_of(&buyer, inquiry_id, "Deal — 2.75", Some(275), OPENED_AT + 8),
            &station_key,
            NOW,
        )
        .unwrap();

        // The provider grants the inquiry at the buyer's standing offer.
        append_inquiry_closed(
            &mut log,
            close_of(
                &provider,
                inquiry_id,
                InquiryOutcome::Agreed {
                    final_price_centi: 275,
                },
                OPENED_AT + 10,
            ),
            &station_key,
            NOW,
        )
        .unwrap();

        let state = compute_inquiry_state(&log, &inquiry_id, &station_key, OPENED_AT + 20)
            .unwrap()
            .unwrap();
        assert_eq!(
            state,
            InquiryState::Closed {
                outcome: InquiryOutcome::Agreed {
                    final_price_centi: 275
                },
                closed_at: OPENED_AT + 10,
            }
        );

        // A message after the terminal close is refused.
        let err = append_inquiry_message(
            &mut log,
            message_of(&buyer, inquiry_id, "actually...", None, OPENED_AT + 30),
            &station_key,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::AlreadyClosed { .. })
        ));
    }

    #[test]
    fn a_non_negotiable_listing_only_agrees_at_its_listed_price() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = publish(&mut log, &provider, false); // not negotiable, 300
        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        // The provider agreeing at anything but the listed price is refused.
        let err = append_inquiry_closed(
            &mut log,
            close_of(
                &provider,
                inquiry_id,
                InquiryOutcome::Agreed {
                    final_price_centi: 250,
                },
                OPENED_AT + 10,
            ),
            &station_key,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::AgreedPriceNotAllowed { .. })
        ));

        // The listed price goes through.
        append_inquiry_closed(
            &mut log,
            close_of(
                &provider,
                inquiry_id,
                InquiryOutcome::Agreed {
                    final_price_centi: 300,
                },
                OPENED_AT + 11,
            ),
            &station_key,
            NOW,
        )
        .unwrap();
    }

    #[test]
    fn declines_are_scoped_to_their_side_and_expiry_to_the_station() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = publish(&mut log, &provider, true);
        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        // The buyer cannot decline "as the seller", and no party may sign Expired.
        for (signer, outcome) in [
            (&buyer, InquiryOutcome::DeclinedBySeller),
            (&provider, InquiryOutcome::DeclinedByBuyer),
            (&buyer, InquiryOutcome::Expired),
        ] {
            let err = append_inquiry_closed(
                &mut log,
                close_of(signer, inquiry_id, outcome, OPENED_AT + 10),
                &station_key,
                NOW,
            )
            .unwrap_err();
            assert!(matches!(
                err,
                Error::Inquiry(InquiryError::CloseNotPermitted { .. })
            ));
        }

        // The station may sign Expired.
        append_inquiry_closed(
            &mut log,
            close_of(
                &station,
                inquiry_id,
                InquiryOutcome::Expired,
                OPENED_AT + 10,
            ),
            &station_key,
            NOW,
        )
        .unwrap();
    }

    #[test]
    fn only_the_provider_grants_and_only_the_buyers_standing_offer() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let station_key = station.public_key();
        let listing = publish(&mut log, &provider, true); // negotiable
        let opened = opened_of(&buyer, &listing, Some(250));
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        // The buyer cannot accept their own inquiry — only the provider grants.
        let err = append_inquiry_closed(
            &mut log,
            close_of(
                &buyer,
                inquiry_id,
                InquiryOutcome::Agreed {
                    final_price_centi: 250,
                },
                OPENED_AT + 5,
            ),
            &station_key,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::CloseNotPermitted { .. })
        ));

        // The provider counters. Now they may grant neither their own counter
        // (2.75) nor the buyer's now-stale opening (2.50): the ball is in the
        // buyer's court until they re-offer.
        append_inquiry_message(
            &mut log,
            message_of(
                &provider,
                inquiry_id,
                "I can do 2.75",
                Some(275),
                OPENED_AT + 6,
            ),
            &station_key,
            NOW,
        )
        .unwrap();
        for price in [275, 250] {
            let err = append_inquiry_closed(
                &mut log,
                close_of(
                    &provider,
                    inquiry_id,
                    InquiryOutcome::Agreed {
                        final_price_centi: price,
                    },
                    OPENED_AT + 7,
                ),
                &station_key,
                NOW,
            )
            .unwrap_err();
            assert!(matches!(
                err,
                Error::Inquiry(InquiryError::AgreedNotBuyersOffer { .. })
            ));
        }

        // The buyer re-offers (taking the provider's number); now 2.75 is the
        // buyer's standing offer and the provider may grant it.
        append_inquiry_message(
            &mut log,
            message_of(&buyer, inquiry_id, "ok, 2.75", Some(275), OPENED_AT + 8),
            &station_key,
            NOW,
        )
        .unwrap();
        append_inquiry_closed(
            &mut log,
            close_of(
                &provider,
                inquiry_id,
                InquiryOutcome::Agreed {
                    final_price_centi: 275,
                },
                OPENED_AT + 9,
            ),
            &station_key,
            NOW,
        )
        .unwrap();
    }

    #[test]
    fn an_inquiry_goes_stale_after_the_ttl() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider, true);
        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        let records = inquiry_records(&log, &inquiry_id, &station.public_key())
            .unwrap()
            .unwrap();
        assert!(records.state(OPENED_AT + INQUIRY_TTL_SECS).is_open());
        assert_eq!(
            records.state(OPENED_AT + INQUIRY_TTL_SECS + 1),
            InquiryState::ExpiredPending
        );
    }

    #[test]
    fn is_stale_saturates_on_extreme_timestamps() {
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let listing = listing_of(&provider, true);

        // An opening dated at the far past: `now - opened_at` would overflow.
        let mut opened = opened_of(&buyer, &listing, None).payload;
        opened.opened_at = i64::MIN;
        let records = InquiryRecords::new(opened.clone(), listing.clone());
        assert!(records.is_stale(i64::MAX));
        assert!(records.is_stale(0));

        // A message dated at the far future: the gap is negative, never stale.
        let mut records = InquiryRecords::new(opened, listing);
        records
            .messages
            .push(message_of(&buyer, records.opened.inquiry_id, "hi", None, i64::MAX).payload);
        assert!(!records.is_stale(i64::MIN));
        assert!(!records.is_stale(i64::MAX));
    }

    // --- the sign rule and self-inquiry ------------------------------------

    /// A listing on `surface` at `amount_centi`, negotiable. Only the sign rule
    /// reads it, so its (now stale) id does not matter.
    fn priced_listing(provider: &Keypair, surface: Surface, amount_centi: i64) -> Listing {
        let mut listing = listing_of(provider, true);
        listing.surface = surface;
        listing.pricing.amount_centi = amount_centi;
        assert_eq!(listing.validate(), Ok(()));
        listing
    }

    #[test]
    fn the_sign_rule_follows_the_listing_surface_and_its_own_price() {
        let p = Keypair::generate();
        for surface in [Surface::Goods, Surface::Services] {
            let l = priced_listing(&p, surface, 300);
            assert!(amount_sign_ok(&l, 0));
            assert!(amount_sign_ok(&l, 300));
            assert!(!amount_sign_ok(&l, -1));
        }
        // A Commons listing at or above zero negotiates like Goods.
        let l = priced_listing(&p, Surface::Commons, 0);
        assert!(!amount_sign_ok(&l, -1));
        // A subsidized Commons listing allows either sign.
        let l = priced_listing(&p, Surface::Commons, -500);
        assert!(amount_sign_ok(&l, -300));
        assert!(amount_sign_ok(&l, 300));
    }

    #[test]
    fn replay_skips_negative_amounts_and_self_inquiries_a_gossiped_entry_could_carry() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider, true);
        let scan_one = |log: &AppendLog, id: &InquiryId| {
            inquiry_records(log, id, &station.public_key()).unwrap()
        };

        // A negative opening offer, appended raw: replay drops the open.
        let negative = opened_of(&buyer, &listing, Some(-2000));
        let negative_id = negative.payload.inquiry_id;
        log.append(negative, NOW).unwrap();
        assert!(scan_one(&log, &negative_id).is_none());

        // A self-inquiry, appended raw: replay drops it.
        let own = opened_of(&provider, &listing, None);
        let own_id = own.payload.inquiry_id;
        log.append(own, NOW).unwrap();
        assert!(scan_one(&log, &own_id).is_none());

        // A real inquiry; then a raw negative counter-offer and a raw negative
        // `Agreed`. Both are skipped, so the inquiry stays open with no messages.
        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();
        log.append(
            message_of(&buyer, inquiry_id, "how about this", Some(-2000), OPENED_AT),
            NOW,
        )
        .unwrap();
        log.append(
            close_of(
                &provider,
                inquiry_id,
                InquiryOutcome::Agreed {
                    final_price_centi: -2000,
                },
                OPENED_AT,
            ),
            NOW,
        )
        .unwrap();
        let records = scan_one(&log, &inquiry_id).unwrap();
        assert!(records.messages.is_empty());
        assert!(records.closed.is_none());
    }

    #[test]
    fn the_append_paths_refuse_negative_amounts_and_self_inquiries() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider, true);

        // Self-inquiry is named as such, ahead of any requirements verdict: a
        // reputation of 0 against an open listing would pass, so this is the
        // only reason.
        let err = append_inquiry_opened(
            &mut log,
            opened_of(&provider, &listing, None),
            &listing,
            0.0,
            false,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(err, Error::Inquiry(InquiryError::BuyerIsProvider)));

        let err = append_inquiry_opened(
            &mut log,
            opened_of(&buyer, &listing, Some(-1)),
            &listing,
            3.0,
            true,
            NOW,
        )
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            Error::Inquiry(InquiryError::NegativeAmountNotAllowed {
                surface: Surface::Services,
                amount_centi: -1,
            })
            .to_string()
        );

        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();
        // Neither party may counter below zero.
        for sender in [&buyer, &provider] {
            let err = append_inquiry_message(
                &mut log,
                message_of(sender, inquiry_id, "", Some(-1), OPENED_AT),
                &station.public_key(),
                NOW,
            )
            .unwrap_err();
            assert!(matches!(
                err,
                Error::Inquiry(InquiryError::NegativeAmountNotAllowed { .. })
            ));
        }
        let err = append_inquiry_closed(
            &mut log,
            close_of(
                &provider,
                inquiry_id,
                InquiryOutcome::Agreed {
                    final_price_centi: -1,
                },
                OPENED_AT,
            ),
            &station.public_key(),
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            Error::Inquiry(InquiryError::NegativeAmountNotAllowed { .. })
        ));
    }

    // --- replay safety ----------------------------------------------------

    #[test]
    fn replay_drops_messages_and_closes_no_one_was_entitled_to_write() {
        let db = open_log_db();
        let mut log = AppendLog::new(&db);
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let stranger = Keypair::generate();
        let station = Keypair::generate();
        let listing = publish(&mut log, &provider, true);
        let opened = opened_of(&buyer, &listing, None);
        let inquiry_id = opened.payload.inquiry_id;
        append_inquiry_opened(&mut log, opened, &listing, 3.0, true, NOW).unwrap();

        // Gossip a stranger's message and a stranger's decline.
        log.append(
            message_of(&stranger, inquiry_id, "hi", None, OPENED_AT + 5),
            0,
        )
        .unwrap();
        log.append(
            close_of(
                &stranger,
                inquiry_id,
                InquiryOutcome::DeclinedBySeller,
                OPENED_AT + 6,
            ),
            0,
        )
        .unwrap();

        let records = inquiry_records(&log, &inquiry_id, &station.public_key())
            .unwrap()
            .unwrap();
        assert!(records.messages.is_empty());
        assert!(records.closed.is_none());
    }

    #[test]
    fn touched_inquiry_names_each_record_kind_and_ignores_others() {
        let buyer = Keypair::generate();
        let listing_id = ListingId(Hash::of(b"a listing"));
        let opened = InquiryOpened::new(
            listing_id,
            Address::from_public_key(buyer.public_key()),
            "hi".into(),
            None,
            OPENED_AT,
        )
        .unwrap();
        let message = InquiryMessage {
            inquiry_id: opened.inquiry_id,
            sender: opened.buyer,
            body: "x".into(),
            counter_offer_centi: None,
            sent_at: OPENED_AT + 1,
        };
        let close = InquiryClosed {
            inquiry_id: opened.inquiry_id,
            outcome: InquiryOutcome::DeclinedByBuyer,
            closed_at: OPENED_AT + 2,
        };

        assert_eq!(
            touched_inquiry(&to_canonical_bytes(opened.clone())),
            Some(opened.inquiry_id)
        );
        assert_eq!(
            touched_inquiry(&to_canonical_bytes(message)),
            Some(opened.inquiry_id)
        );
        assert_eq!(
            touched_inquiry(&to_canonical_bytes(close)),
            Some(opened.inquiry_id)
        );
        assert_eq!(touched_inquiry(b"not cbor at all"), None);
    }

    // --- purchase entitlement ---------------------------------------------

    /// An inquiry record on `listing` by `buyer`, closed with `outcome` (or left
    /// open when `None`). `note` keeps two otherwise-identical opens distinct.
    fn inquiry_on(
        listing: &Listing,
        buyer: &Address,
        note: &str,
        outcome: Option<InquiryOutcome>,
    ) -> (InquiryId, InquiryRecords) {
        let opened = InquiryOpened::new(listing.id, *buyer, note.into(), None, OPENED_AT).unwrap();
        let id = opened.inquiry_id;
        let mut records = InquiryRecords::new(opened, listing.clone());
        records.closed = outcome.map(|outcome| InquiryClosed {
            inquiry_id: id,
            outcome,
            closed_at: OPENED_AT,
        });
        (id, records)
    }

    #[test]
    fn purchases_entitled_requires_provider_payee_positive_amount_and_agreement() {
        let provider = Keypair::generate();
        let listing = listing_of(&provider, true);
        let other_listing = listing_of(&Keypair::generate(), true);
        let p = listing.provider;
        let buyer = Address::from_public_key(Keypair::generate().public_key());
        let stranger = Address::from_public_key(Keypair::generate().public_key());
        let agreed = |price| {
            Some(InquiryOutcome::Agreed {
                final_price_centi: price,
            })
        };

        let one_agreed: BTreeMap<_, _> = [inquiry_on(&listing, &buyer, "a", agreed(400))].into();
        assert_eq!(
            purchases_entitled(&one_agreed, &listing, &buyer, &p, 400),
            1
        );
        // (a) a non-positive amount is a payment request, never a purchase.
        assert_eq!(purchases_entitled(&one_agreed, &listing, &buyer, &p, 0), 0);
        assert_eq!(
            purchases_entitled(&one_agreed, &listing, &buyer, &p, -400),
            0
        );
        // (b) paid to someone other than the provider.
        assert_eq!(
            purchases_entitled(&one_agreed, &listing, &buyer, &stranger, 400),
            0
        );
        // (c) the provider paying out cannot buy from themselves.
        let own: BTreeMap<_, _> = [inquiry_on(&listing, &p, "a", agreed(400))].into();
        assert_eq!(purchases_entitled(&own, &listing, &p, &p, 400), 0);
        // Another price, another listing, another buyer: nothing agreed.
        assert_eq!(
            purchases_entitled(&one_agreed, &listing, &buyer, &p, 399),
            0
        );
        assert_eq!(
            purchases_entitled(
                &one_agreed,
                &other_listing,
                &buyer,
                &other_listing.provider,
                400
            ),
            0
        );
        assert_eq!(
            purchases_entitled(&one_agreed, &listing, &stranger, &p, 400),
            0
        );

        // An open inquiry and a buyer-declined one are not agreements.
        let unagreed: BTreeMap<_, _> = [
            inquiry_on(&listing, &buyer, "open", None),
            inquiry_on(
                &listing,
                &buyer,
                "declined",
                Some(InquiryOutcome::DeclinedByBuyer),
            ),
        ]
        .into();
        assert_eq!(purchases_entitled(&unagreed, &listing, &buyer, &p, 400), 0);

        // Two agreements at the price entitle two units; a third party's does not count.
        let two: BTreeMap<_, _> = [
            inquiry_on(&listing, &buyer, "first", agreed(400)),
            inquiry_on(&listing, &buyer, "second", agreed(400)),
            inquiry_on(&listing, &stranger, "theirs", agreed(400)),
        ]
        .into();
        assert_eq!(purchases_entitled(&two, &listing, &buyer, &p, 400), 2);
    }
}
