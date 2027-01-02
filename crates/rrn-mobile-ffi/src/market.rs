//! Opening the market's signed records: what [`signed_record_open`] returns for
//! a listing, an inquiry's opening and a service contract, and
//! [`signed_followup_open`] for what came after them.
//!
//! A first record is the one its id names, so the phone checks it against the id
//! it will sign over. A later record has no id the phone holds: what is checked
//! is that it speaks of that listing, inquiry or contract and is signed by the
//! side entitled to write it.
//!
//! The order of the later records, and whether there are more, are the
//! station's word (ADR-0022). It can withhold one. A listing's edit carries no
//! time and does not name the edit before it, so a station that serves edits in
//! another order shows terms the provider never offered.
//!
//! [`signed_record_open`]: crate::signed_record_open

use std::collections::HashMap;

use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_identity::address::Address;
use rrn_marketplace::contract::{
    ContractTermination, ServiceContract, TerminatedBy, CONTRACT_KIND, TERMINATION_KIND,
};
use rrn_marketplace::inquiry::{
    InquiryClosed, InquiryMessage, InquiryOpened, InquiryOutcome, CLOSED_KIND, MESSAGE_KIND,
    OPENED_KIND,
};
use rrn_marketplace::lifecycle::{ExpiryPatch, ListingUpdated, UPDATED_KIND};
use rrn_marketplace::listing::{
    Availability, Frequency, Listing, Pricing, RecurringTerms, LISTING_KIND,
};

use crate::record::{decode_exact, RecordError, VerifiedRecord};

/// A price as signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PricingRecord {
    /// Centicommons.
    pub amount_centi: i64,
    /// `fixed` or `negotiable`.
    pub model: String,
    /// Whether the provider takes offers.
    pub negotiable: bool,
}

/// What a listing said it had to give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AvailabilityRecord {
    /// `available`, `limited_stock` or `unavailable`.
    pub status: String,
    /// Units left when it was signed, if counted.
    pub capacity: Option<u32>,
    /// The next bookable time the provider named, Unix seconds.
    pub next_slot: Option<i64>,
}

/// The cadence and notice of a recurring service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CadenceRecord {
    /// `daily`, `weekly`, `monthly` or `custom`.
    pub frequency: String,
    /// The length of one period in seconds.
    pub period_secs: i64,
    /// How many periods.
    pub duration_periods: u32,
    /// Days of notice to end it early.
    pub notice_period_days: u32,
    /// Centicommons owed for ending it early.
    pub early_termination_penalty_centi: i64,
}

/// A record written after a listing, an inquiry's opening or a contract, served
/// in the order the station admitted them.
///
/// An inquiry is judged by the listing as it read when the inquiry was opened
/// (ADR-0010). An edit whose served `seq` is above the opening's came after.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedFollowUp {
    /// A provider's edit of their listing. What is absent is unchanged.
    ListingEdit {
        /// The new price.
        pricing: Option<PricingRecord>,
        /// The new description.
        description: Option<String>,
        /// The new availability, replacing the old whole.
        availability: Option<AvailabilityRecord>,
        /// Whether the expiry changed, to `expires_at`.
        expiry_changed: bool,
        /// The new expiry; `None` with `expiry_changed` means it has none.
        expires_at: Option<i64>,
    },
    /// A message in an inquiry.
    InquiryMessage {
        /// Who wrote and signed it.
        sender: String,
        /// What they wrote.
        body: String,
        /// The price they offered, if any, in centicommons.
        counter_offer_centi: Option<i64>,
        /// Their clock — testimony (ADR-0022).
        sent_at: i64,
    },
    /// The close of an inquiry: a yes at a price, a no, or its expiry. A
    /// provider who takes back a yes closes it again, and the later one stands.
    InquiryClose {
        /// `agreed`, `declined_by_buyer`, `declined_by_seller` or `expired`.
        outcome: String,
        /// The agreed price, in centicommons.
        final_price_centi: Option<i64>,
        /// The signer's clock — testimony (ADR-0022).
        closed_at: i64,
    },
    /// One party ending a contract. There are two when a notice was running and
    /// a later one ended the contract at once, one side having been put out.
    ContractTermination {
        /// `buyer` or `provider`.
        terminated_by: String,
        /// Their clock — testimony (ADR-0022).
        requested_at: i64,
    },
}

/// A served record's body and what signs it.
pub(crate) struct Served<'a> {
    pub body: &'a [u8],
    pub signer: Option<PublicKey>,
    pub signature: Option<Signature>,
}

impl Served<'_> {
    /// Checks that the body is a record of `kind` read in full, and that the
    /// signature is over it. Returns the record and who signed.
    fn read<T>(&self, kind: &str) -> Result<(T, Address), RecordError>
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
        Ok((record, Address::from_public_key(signer)))
    }
}

fn signed_by(signer: Address, entitled: Address) -> Result<(), RecordError> {
    (signer == entitled)
        .then_some(())
        .ok_or(RecordError::SignerNotAuthor)
}

/// The kinds [`open_first`] takes.
pub(crate) const FIRST_KINDS: [&str; 3] = [LISTING_KIND, OPENED_KIND, CONTRACT_KIND];

/// Opens a listing, an inquiry's opening or a service contract whose id the
/// caller has checked. A listing is signed by its provider, the other two by the
/// buyer.
pub(crate) fn open_first(
    kind: &str,
    id: String,
    served: &Served<'_>,
) -> Result<VerifiedRecord, RecordError> {
    if kind == LISTING_KIND {
        let (listing, signer) = served.read::<Listing>(LISTING_KIND)?;
        signed_by(signer, listing.provider)?;
        listing.validate().map_err(|_| RecordError::Malformed)?;
        return Ok(VerifiedRecord::Listing {
            id,
            provider: listing.provider.to_string(),
            community: listing.community,
            surface: listing.surface.tag().to_string(),
            category: listing.category,
            title: listing.title,
            description: listing.description,
            pricing: pricing(listing.pricing),
            availability: availability(listing.availability),
            recurring: listing.recurring.map(cadence),
            created_at: listing.created_at,
            expires_at: listing.expires_at,
        });
    }
    if kind == OPENED_KIND {
        let (opened, signer) = served.read::<InquiryOpened>(OPENED_KIND)?;
        signed_by(signer, opened.buyer)?;
        return Ok(VerifiedRecord::Inquiry {
            id,
            listing_id: hex::encode(opened.listing_id.0.to_bytes()),
            buyer: opened.buyer.to_string(),
            message: opened.initial_message,
            offer_centi: opened.initial_offer_centi,
            opened_at: opened.opened_at,
        });
    }
    let (contract, signer) = served.read::<ServiceContract>(CONTRACT_KIND)?;
    signed_by(signer, contract.buyer)?;
    contract.validate().map_err(|_| RecordError::Malformed)?;
    let terms = contract.terms;
    Ok(VerifiedRecord::ServiceContract {
        id,
        inquiry_id: hex::encode(contract.inquiry_id.0.to_bytes()),
        listing_id: hex::encode(contract.listing_id.0.to_bytes()),
        buyer: contract.buyer.to_string(),
        provider: contract.provider.to_string(),
        cadence: cadence(RecurringTerms {
            frequency: terms.frequency,
            duration_periods: terms.duration_periods,
            notice_period_days: terms.notice_period_days,
            early_termination_penalty_centi: terms.early_termination_penalty_centi,
        }),
        per_period_centi: terms.commons_per_period_centi,
        performance_metrics: terms
            .performance_metrics
            .into_iter()
            .collect::<HashMap<_, _>>(),
        started_at: contract.started_at,
    })
}

/// Opens one of the records the station serves in `later`. Checks, in order:
/// `kind` is one of them; `body` is a record of that kind; `signature` verifies
/// over it; it speaks of `record_id`, the id of the listing, inquiry or contract
/// the caller asked for; its signer is the side entitled to write it; and a
/// message has text or an offer and is not too long. An offer's sign is judged
/// by the listing, which this does not see.
///
/// `provider` is the listing's, from a listing the caller has opened, and
/// `buyer` the inquiry's or contract's, which a listing edit does not need.
/// `station_key` is read only for an expiry close, which the station signs.
#[allow(clippy::too_many_arguments)]
pub fn signed_followup_open(
    kind: String,
    body: Vec<u8>,
    signer: Vec<u8>,
    signature: Vec<u8>,
    record_id: Vec<u8>,
    provider: String,
    buyer: Option<String>,
    station_key: Vec<u8>,
) -> Result<VerifiedFollowUp, RecordError> {
    let served = Served {
        body: &body,
        signer: public_key(&signer),
        signature: <[u8; 64]>::try_from(signature.as_slice())
            .ok()
            .and_then(|b| Signature::from_bytes(b).ok()),
    };
    let about = |id: [u8; 32]| {
        (id.as_slice() == record_id.as_slice())
            .then_some(())
            .ok_or(RecordError::OtherRecord)
    };
    let address = |text: &str| text.parse::<Address>().map_err(|_| RecordError::Malformed);
    let provider = address(&provider)?;
    let buyer = || address(buyer.as_deref().ok_or(RecordError::Malformed)?);

    match kind.as_str() {
        UPDATED_KIND => {
            let (update, signer) = served.read::<ListingUpdated>(UPDATED_KIND)?;
            about(update.listing_id.0.to_bytes())?;
            signed_by(signer, provider)?;
            signed_by(update.signed_by, provider)?;
            let (expiry_changed, expires_at) = match update.patch.expires_at {
                ExpiryPatch::Unchanged => (false, None),
                ExpiryPatch::Clear => (true, None),
                ExpiryPatch::Set(at) => (true, Some(at)),
            };
            Ok(VerifiedFollowUp::ListingEdit {
                pricing: update.patch.pricing.map(pricing),
                description: update.patch.description,
                availability: update.patch.availability.map(availability),
                expiry_changed,
                expires_at,
            })
        }
        MESSAGE_KIND => {
            let (message, signer) = served.read::<InquiryMessage>(MESSAGE_KIND)?;
            about(message.inquiry_id.0.to_bytes())?;
            signed_by(signer, message.sender)?;
            message.validate().map_err(|_| RecordError::Malformed)?;
            if message.sender != provider {
                signed_by(message.sender, buyer()?)?;
            }
            Ok(VerifiedFollowUp::InquiryMessage {
                sender: message.sender.to_string(),
                body: message.body,
                counter_offer_centi: message.counter_offer_centi,
                sent_at: message.sent_at,
            })
        }
        CLOSED_KIND => {
            let (close, signer) = served.read::<InquiryClosed>(CLOSED_KIND)?;
            about(close.inquiry_id.0.to_bytes())?;
            let (outcome, final_price_centi, closer) = match close.outcome {
                InquiryOutcome::Agreed { final_price_centi } => {
                    ("agreed", Some(final_price_centi), provider)
                }
                InquiryOutcome::DeclinedBySeller => ("declined_by_seller", None, provider),
                InquiryOutcome::DeclinedByBuyer => ("declined_by_buyer", None, buyer()?),
                InquiryOutcome::Expired => {
                    let station = public_key(&station_key).ok_or(RecordError::SignerNotStation)?;
                    ("expired", None, Address::from_public_key(station))
                }
            };
            signed_by(signer, closer)?;
            Ok(VerifiedFollowUp::InquiryClose {
                outcome: outcome.to_string(),
                final_price_centi,
                closed_at: close.closed_at,
            })
        }
        TERMINATION_KIND => {
            let (termination, signer) = served.read::<ContractTermination>(TERMINATION_KIND)?;
            about(termination.contract_id.0.to_bytes())?;
            let ender = match termination.terminated_by {
                TerminatedBy::Buyer => buyer()?,
                TerminatedBy::Provider => provider,
            };
            signed_by(signer, ender)?;
            Ok(VerifiedFollowUp::ContractTermination {
                terminated_by: termination.terminated_by.tag().to_string(),
                requested_at: termination.requested_at,
            })
        }
        _ => Err(RecordError::UnknownKind),
    }
}

fn public_key(bytes: &[u8]) -> Option<PublicKey> {
    <[u8; 32]>::try_from(bytes)
        .ok()
        .and_then(|b| PublicKey::from_bytes(b).ok())
}

fn pricing(p: Pricing) -> PricingRecord {
    PricingRecord {
        amount_centi: p.amount_centi,
        model: p.model.tag().to_string(),
        negotiable: p.negotiable,
    }
}

fn availability(a: Availability) -> AvailabilityRecord {
    AvailabilityRecord {
        status: a.status.tag().to_string(),
        capacity: a.capacity,
        next_slot: a.next_slot,
    }
}

fn cadence(terms: RecurringTerms) -> CadenceRecord {
    let frequency = match terms.frequency {
        Frequency::Daily => "daily",
        Frequency::Weekly => "weekly",
        Frequency::Monthly => "monthly",
        Frequency::Custom(_) => "custom",
    };
    CadenceRecord {
        frequency: frequency.to_string(),
        period_secs: terms.frequency.period_secs(),
        duration_periods: terms.duration_periods,
        notice_period_days: terms.notice_period_days,
        early_termination_penalty_centi: terms.early_termination_penalty_centi,
    }
}
