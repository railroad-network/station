//! Cross-platform market fixtures: what the phone makes of a listing, an inquiry
//! and a service contract, and of what came after each, before it signs over
//! them. The mobile repo runs the same vectors through its binding.
//!
//! Regenerate with RRN_REGEN=1 cargo test -p rrn-mobile-ffi --test it
//! cross_platform_market_records, then copy the JSON into the mobile repo.

use std::collections::BTreeMap;
use std::path::PathBuf;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_identity::address::Address;
use rrn_marketplace::contract::{
    ContractTermination, ContractTerms, ServiceContract, TerminatedBy,
};
use rrn_marketplace::inquiry::{InquiryClosed, InquiryMessage, InquiryOpened, InquiryOutcome};
use rrn_marketplace::lifecycle::{ExpiryPatch, ListingPatch, ListingUpdated};
use rrn_marketplace::listing::{
    Availability, AvailabilityStatus, Frequency, Listing, Pricing, PricingModel, RecurringTerms,
    Requirements, Surface,
};
use rrn_mobile_ffi::{
    signed_followup_open, signed_record_open, AvailabilityRecord, CadenceRecord, PricingRecord,
    VerifiedFollowUp, VerifiedRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const LISTING: &str = "rrn.marketplace.listing.v1";
const EDIT: &str = "rrn.marketplace.listing_updated.v1";
const OPENED: &str = "rrn.marketplace.inquiry_opened.v1";
const MESSAGE: &str = "rrn.marketplace.inquiry_message.v1";
const CLOSE: &str = "rrn.marketplace.inquiry_closed.v1";
const CONTRACT: &str = "rrn.marketplace.service_contract.v1";
const TERMINATION: &str = "rrn.marketplace.contract_termination.v1";

const AT: i64 = 1_760_400_000;

/// One `signed_record_open` call and what it must give.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct RecordVector {
    name: String,
    kind: String,
    body_hex: String,
    signer_hex: String,
    signature_hex: String,
    id_hex: String,
    opened: Option<Value>,
    error: Option<String>,
}

/// One `signed_followup_open` call and what it must give.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct FollowUpVector {
    name: String,
    kind: String,
    body_hex: String,
    signer_hex: String,
    signature_hex: String,
    record_id_hex: String,
    provider: String,
    buyer: Option<String>,
    station_key_hex: String,
    opened: Option<Value>,
    error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Fixture {
    #[serde(rename = "_comment")]
    comment: String,
    records: Vec<RecordVector>,
    follow_ups: Vec<FollowUpVector>,
}

fn keypair(label: &str) -> Keypair {
    let seed = Hash::of(format!("rrn-market-records-fixture:{label}").as_bytes());
    Keypair::from_secret(SecretKey::from_bytes(seed.to_bytes()))
}

fn address(label: &str) -> Address {
    Address::from_public_key(keypair(label).public_key())
}

fn listing() -> Listing {
    Listing::new(
        address("provider"),
        "commons".into(),
        Surface::Services,
        "education".into(),
        "Weekly house clean".into(),
        "Every Tuesday.".into(),
        Pricing {
            amount_centi: 500,
            model: PricingModel::Fixed,
            negotiable: false,
        },
        Availability {
            status: AvailabilityStatus::Available,
            capacity: Some(3),
            next_slot: Some(AT + 86_400),
        },
        Requirements {
            min_reputation: 0.0,
            community_member_only: false,
            federation_only: false,
        },
        1,
        false,
        AT,
        None,
    )
    .unwrap()
    .with_recurring(RecurringTerms {
        frequency: Frequency::Weekly,
        duration_periods: 4,
        notice_period_days: 7,
        early_termination_penalty_centi: 100,
    })
}

fn opening() -> InquiryOpened {
    InquiryOpened::new(
        listing().id,
        address("buyer"),
        "Sign me up.".into(),
        Some(450),
        AT + 60,
    )
    .unwrap()
}

fn contract() -> ServiceContract {
    ServiceContract::new(
        opening().inquiry_id,
        listing().id,
        address("buyer"),
        address("provider"),
        ContractTerms {
            frequency: Frequency::Weekly,
            duration_periods: 4,
            commons_per_period_centi: 500,
            performance_metrics: BTreeMap::from([("rooms".into(), "three".into())]),
            notice_period_days: 7,
            early_termination_penalty_centi: 100,
        },
        AT + 180,
    )
    .unwrap()
}

fn price(record: PricingRecord) -> Value {
    json!({
        "amount_centi": record.amount_centi.to_string(),
        "model": record.model,
        "negotiable": record.negotiable,
    })
}

fn available(record: AvailabilityRecord) -> Value {
    json!({
        "status": record.status,
        "capacity": record.capacity,
        "next_slot": record.next_slot.map(|at| at.to_string()),
    })
}

fn cadenced(record: CadenceRecord) -> Value {
    json!({
        "frequency": record.frequency,
        "period_secs": record.period_secs.to_string(),
        "duration_periods": record.duration_periods,
        "notice_period_days": record.notice_period_days,
        "early_termination_penalty_centi": record.early_termination_penalty_centi.to_string(),
    })
}

/// A record's fields as the TypeScript binding names them, wide integers as text.
fn opened_record(record: VerifiedRecord) -> Value {
    match record {
        VerifiedRecord::Listing {
            id,
            provider,
            community,
            surface,
            category,
            title,
            description,
            pricing,
            availability,
            recurring,
            created_at,
            expires_at,
        } => json!({
            "variant": "Listing",
            "id": id,
            "provider": provider,
            "community": community,
            "surface": surface,
            "category": category,
            "title": title,
            "description": description,
            "pricing": price(pricing),
            "availability": available(availability),
            "recurring": recurring.map(cadenced),
            "created_at": created_at.to_string(),
            "expires_at": expires_at.map(|at| at.to_string()),
        }),
        VerifiedRecord::Inquiry {
            id,
            listing_id,
            buyer,
            message,
            offer_centi,
            opened_at,
        } => json!({
            "variant": "Inquiry",
            "id": id,
            "listing_id": listing_id,
            "buyer": buyer,
            "message": message,
            "offer_centi": offer_centi.map(|c| c.to_string()),
            "opened_at": opened_at.to_string(),
        }),
        VerifiedRecord::ServiceContract {
            id,
            inquiry_id,
            listing_id,
            buyer,
            provider,
            cadence,
            per_period_centi,
            performance_metrics,
            started_at,
        } => json!({
            "variant": "ServiceContract",
            "id": id,
            "inquiry_id": inquiry_id,
            "listing_id": listing_id,
            "buyer": buyer,
            "provider": provider,
            "cadence": cadenced(cadence),
            "per_period_centi": per_period_centi.to_string(),
            "performance_metrics": BTreeMap::from_iter(performance_metrics),
            "started_at": started_at.to_string(),
        }),
        other => panic!("not a market record: {other:?}"),
    }
}

fn opened_follow_up(record: VerifiedFollowUp) -> Value {
    match record {
        VerifiedFollowUp::ListingEdit {
            pricing,
            description,
            availability,
            expiry_changed,
            expires_at,
        } => json!({
            "variant": "ListingEdit",
            "pricing": pricing.map(price),
            "description": description,
            "availability": availability.map(available),
            "expiry_changed": expiry_changed,
            "expires_at": expires_at.map(|at| at.to_string()),
        }),
        VerifiedFollowUp::InquiryMessage {
            sender,
            body,
            counter_offer_centi,
            sent_at,
        } => json!({
            "variant": "InquiryMessage",
            "sender": sender,
            "body": body,
            "counter_offer_centi": counter_offer_centi.map(|c| c.to_string()),
            "sent_at": sent_at.to_string(),
        }),
        VerifiedFollowUp::InquiryClose {
            outcome,
            final_price_centi,
            closed_at,
        } => json!({
            "variant": "InquiryClose",
            "outcome": outcome,
            "final_price_centi": final_price_centi.map(|c| c.to_string()),
            "closed_at": closed_at.to_string(),
        }),
        VerifiedFollowUp::ContractTermination {
            terminated_by,
            requested_at,
        } => json!({
            "variant": "ContractTermination",
            "terminated_by": terminated_by,
            "requested_at": requested_at.to_string(),
        }),
    }
}

fn record_vector(
    name: &str,
    kind: &str,
    body: Vec<u8>,
    signer: &str,
    id: [u8; 32],
) -> RecordVector {
    let signer = keypair(signer);
    let signature = signer.sign(&body).to_bytes().to_vec();
    let signer = signer.public_key().to_bytes().to_vec();
    let result = signed_record_open(
        kind.into(),
        body.clone(),
        signer.clone(),
        signature.clone(),
        id.to_vec(),
        vec![],
    );
    let (opened, error) = match result {
        Ok(record) => (Some(opened_record(record)), None),
        Err(e) => (None, Some(format!("{e:?}"))),
    };
    RecordVector {
        name: name.into(),
        kind: kind.into(),
        body_hex: hex::encode(body),
        signer_hex: hex::encode(signer),
        signature_hex: hex::encode(signature),
        id_hex: hex::encode(id),
        opened,
        error,
    }
}

fn follow_up_vector(
    name: &str,
    kind: &str,
    body: Vec<u8>,
    signer: &str,
    record_id: [u8; 32],
) -> FollowUpVector {
    let signer = keypair(signer);
    let signature = signer.sign(&body).to_bytes().to_vec();
    let signer = signer.public_key().to_bytes().to_vec();
    let provider = address("provider").to_string();
    let buyer = (kind != EDIT).then(|| address("buyer").to_string());
    let station_key = keypair("station").public_key().to_bytes().to_vec();
    let result = signed_followup_open(
        kind.into(),
        body.clone(),
        signer.clone(),
        signature.clone(),
        record_id.to_vec(),
        provider.clone(),
        buyer.clone(),
        station_key.clone(),
    );
    let (opened, error) = match result {
        Ok(record) => (Some(opened_follow_up(record)), None),
        Err(e) => (None, Some(format!("{e:?}"))),
    };
    FollowUpVector {
        name: name.into(),
        kind: kind.into(),
        body_hex: hex::encode(body),
        signer_hex: hex::encode(signer),
        signature_hex: hex::encode(signature),
        record_id_hex: hex::encode(record_id),
        provider,
        buyer,
        station_key_hex: hex::encode(station_key),
        opened,
        error,
    }
}

fn records() -> Vec<RecordVector> {
    let (listing, opening, contract) = (listing(), opening(), contract());
    let listing_body = to_canonical_bytes(listing.clone());
    let contract_body = to_canonical_bytes(contract.clone());
    let mut another_payee = contract.clone();
    another_payee.provider = address("stranger");
    // Signed as they stand, and dropped by every replay.
    let mut negative_price = listing.clone();
    negative_price.pricing.amount_centi = -500;
    let negative_price = to_canonical_bytes(negative_price);
    let mut no_periods = contract.clone();
    no_periods.terms.duration_periods = 0;
    let no_periods = to_canonical_bytes(no_periods);
    let id_of = |body: &[u8]| Hash::of(body).to_bytes();
    vec![
        record_vector(
            "a listing",
            LISTING,
            listing_body.clone(),
            "provider",
            listing.id.0.to_bytes(),
        ),
        record_vector(
            "a listing another key signed",
            LISTING,
            listing_body.clone(),
            "stranger",
            listing.id.0.to_bytes(),
        ),
        record_vector(
            "a listing asked for by another id",
            LISTING,
            listing_body,
            "provider",
            opening.inquiry_id.0.to_bytes(),
        ),
        record_vector(
            "an inquiry's opening",
            OPENED,
            to_canonical_bytes(opening.clone()),
            "buyer",
            opening.inquiry_id.0.to_bytes(),
        ),
        record_vector(
            "a contract",
            CONTRACT,
            contract_body,
            "buyer",
            contract.contract_id.0.to_bytes(),
        ),
        record_vector(
            "a contract that names another payee than the one asked for",
            CONTRACT,
            to_canonical_bytes(another_payee),
            "buyer",
            contract.contract_id.0.to_bytes(),
        ),
        record_vector(
            "a listing at a price below nothing",
            LISTING,
            negative_price.clone(),
            "provider",
            id_of(&negative_price),
        ),
        record_vector(
            "a contract for no periods",
            CONTRACT,
            no_periods.clone(),
            "buyer",
            id_of(&no_periods),
        ),
    ]
}

fn follow_ups() -> Vec<FollowUpVector> {
    let (listing, opening, contract) = (listing(), opening(), contract());
    let (listing_id, inquiry_id, contract_id) = (
        listing.id.0.to_bytes(),
        opening.inquiry_id.0.to_bytes(),
        contract.contract_id.0.to_bytes(),
    );
    let edit = to_canonical_bytes(ListingUpdated {
        listing_id: listing.id,
        patch: ListingPatch {
            pricing: Some(Pricing {
                amount_centi: 700,
                ..listing.pricing
            }),
            expires_at: ExpiryPatch::Set(AT + 1_000),
            ..ListingPatch::empty()
        },
        signed_by: address("provider"),
    });
    let message = |sender: &str| {
        to_canonical_bytes(InquiryMessage {
            inquiry_id: opening.inquiry_id,
            sender: address(sender),
            body: "Tuesdays suit.".into(),
            counter_offer_centi: Some(480),
            sent_at: AT + 90,
        })
    };
    let empty_message = to_canonical_bytes(InquiryMessage {
        inquiry_id: opening.inquiry_id,
        sender: address("buyer"),
        body: " ".into(),
        counter_offer_centi: None,
        sent_at: AT + 90,
    });
    let close = |outcome| {
        to_canonical_bytes(InquiryClosed {
            inquiry_id: opening.inquiry_id,
            outcome,
            closed_at: AT + 120,
        })
    };
    let agreed = close(InquiryOutcome::Agreed {
        final_price_centi: 500,
    });
    let termination = to_canonical_bytes(ContractTermination {
        contract_id: contract.contract_id,
        terminated_by: TerminatedBy::Provider,
        requested_at: AT + 240,
    });
    vec![
        follow_up_vector("an edit", EDIT, edit.clone(), "provider", listing_id),
        follow_up_vector(
            "an edit another key signed",
            EDIT,
            edit.clone(),
            "buyer",
            listing_id,
        ),
        follow_up_vector("another listing's edit", EDIT, edit, "provider", inquiry_id),
        follow_up_vector(
            "the buyer's message",
            MESSAGE,
            message("buyer"),
            "buyer",
            inquiry_id,
        ),
        follow_up_vector(
            "the provider's message",
            MESSAGE,
            message("provider"),
            "provider",
            inquiry_id,
        ),
        follow_up_vector(
            "a stranger's message in the thread",
            MESSAGE,
            message("stranger"),
            "stranger",
            inquiry_id,
        ),
        follow_up_vector(
            "a message that says nothing",
            MESSAGE,
            empty_message,
            "buyer",
            inquiry_id,
        ),
        follow_up_vector(
            "the provider's yes",
            CLOSE,
            agreed.clone(),
            "provider",
            inquiry_id,
        ),
        follow_up_vector("a yes the buyer signed", CLOSE, agreed, "buyer", inquiry_id),
        follow_up_vector(
            "the buyer's no",
            CLOSE,
            close(InquiryOutcome::DeclinedByBuyer),
            "buyer",
            inquiry_id,
        ),
        follow_up_vector(
            "an expiry the station signed",
            CLOSE,
            close(InquiryOutcome::Expired),
            "station",
            inquiry_id,
        ),
        follow_up_vector(
            "a termination",
            TERMINATION,
            termination.clone(),
            "provider",
            contract_id,
        ),
        follow_up_vector(
            "a termination the other side signed",
            TERMINATION,
            termination,
            "buyer",
            contract_id,
        ),
    ]
}

fn build_fixture() -> Fixture {
    Fixture {
        comment: "The market's signed records as `signed_record` serves them, and what \
            signed_record_open and signed_followup_open make of each. Keys are blake3-derived \
            seeds; regenerate with RRN_REGEN=1."
            .into(),
        records: records(),
        follow_ups: follow_ups(),
    }
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cross_platform_market_records.json")
}

#[test]
fn committed_fixture_is_in_sync() {
    let generated = serde_json::to_string_pretty(&build_fixture()).unwrap() + "\n";
    if std::env::var("RRN_REGEN").is_ok() {
        std::fs::write(fixture_path(), &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(fixture_path()).unwrap_or_default();
    assert_eq!(
        committed, generated,
        "fixture drift — regenerate with RRN_REGEN=1 cargo test -p rrn-mobile-ffi \
         --test it cross_platform_market_records, then copy the JSON into the mobile repo"
    );
}

#[test]
fn only_a_record_signed_by_the_side_entitled_to_it_opens() {
    let refused = |name: &str, error: &Option<String>| error.clone().map(|e| (name.to_string(), e));
    let records = records();
    let refusals: Vec<_> = records
        .iter()
        .filter_map(|v| refused(&v.name, &v.error))
        .chain(
            follow_ups()
                .iter()
                .filter_map(|v| refused(&v.name, &v.error)),
        )
        .collect();
    let want = [
        ("a listing another key signed", "SignerNotAuthor"),
        ("a listing asked for by another id", "IdMismatch"),
        (
            "a contract that names another payee than the one asked for",
            "IdMismatch",
        ),
        ("a listing at a price below nothing", "Malformed"),
        ("a contract for no periods", "Malformed"),
        ("an edit another key signed", "SignerNotAuthor"),
        ("another listing's edit", "OtherRecord"),
        ("a stranger's message in the thread", "SignerNotAuthor"),
        ("a message that says nothing", "Malformed"),
        ("a yes the buyer signed", "SignerNotAuthor"),
        ("a termination the other side signed", "SignerNotAuthor"),
    ];
    assert_eq!(
        refusals,
        want.map(|(name, error)| (name.to_string(), error.to_string()))
    );
}
