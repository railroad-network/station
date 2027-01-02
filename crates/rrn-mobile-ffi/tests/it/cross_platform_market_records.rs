//! Cross-platform market fixtures: what the phone makes of a listing, an inquiry
//! and a service contract, and of what came after each, before it signs over
//! them. The mobile repo runs the same vectors through its binding.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_identity::address::Address;
use rrn_marketplace::listing::{
    Availability, AvailabilityStatus, Listing, Pricing, PricingModel, Requirements, Surface,
};
use rrn_mobile_ffi::signed_record_open;

fn keypair(label: &str) -> Keypair {
    let seed = Hash::of(format!("rrn-market-records-fixture:{label}").as_bytes());
    Keypair::from_secret(SecretKey::from_bytes(seed.to_bytes()))
}

#[test]
fn the_phone_opens_a_listing() {
    let provider = keypair("provider");
    let listing = Listing::new(
        Address::from_public_key(provider.public_key()),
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
            capacity: None,
            next_slot: None,
        },
        Requirements {
            min_reputation: 0.0,
            community_member_only: false,
            federation_only: false,
        },
        1,
        false,
        1_760_400_000,
        None,
    )
    .unwrap();
    let body = to_canonical_bytes(listing.clone());
    let opened = signed_record_open(
        "rrn.marketplace.listing.v1".into(),
        body.clone(),
        provider.public_key().to_bytes().to_vec(),
        provider.sign(&body).to_bytes().to_vec(),
        listing.id.0.to_bytes().to_vec(),
        vec![],
    );
    assert!(opened.is_ok(), "{opened:?}");
}
