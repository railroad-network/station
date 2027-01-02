//! Sealed deliveries and answers (ADR-0047): properties of the wire form, and
//! the cross-platform vectors in `fixtures/cross_platform_sealed_delivery.json`.
//!
//! Sealing is randomized, so the two sealed samples in the fixture are kept from
//! the committed file and checked by opening them; the delivery id follows from
//! its sample. Everything else is deterministic. Regenerate with:
//!   RRN_REGEN=1 cargo test -p rrn-protocol --test it sealed_delivery
//! then copy the fixture into the mobile repo.

use std::path::PathBuf;

use dcbor::prelude::*;
use proptest::prelude::*;
use serde::{Deserialize, Serialize};

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_identity::sealed;
use rrn_protocol::bundle::{Bundle, EntryEnvelope, MAX_BUNDLE_ENTRIES};
use rrn_protocol::delivery::{
    DeliveryError, SealedAnswer, SealedDelivery, ANSWER_CONTEXT, DELIVERY_CONTEXT,
    DELIVERY_PAD_BYTES, MAX_ANSWER_BYTES, MAX_DELIVERY_BYTES,
};
use rrn_protocol::framing;
use rrn_protocol::outbox::OutboxEntry;
use rrn_protocol::receipt::{
    self, DeliveryReceipt, Disposition, Outcome, RefusalReason, SignedReceipt,
};

/// A stand-in application record, so the vectors are self-contained.
#[derive(Clone, Debug)]
struct Note(String);

impl From<Note> for CBOR {
    fn from(n: Note) -> Self {
        let mut m = Map::new();
        m.insert("kind", "rrn.test.record");
        m.insert("memo", n.0);
        m.into()
    }
}

const SLUGS: [&str; 40] = [
    "bad-signature",
    "nonce-gap",
    "debt-floor",
    "not-enrolled",
    "expired",
    "unroutable-kind",
    "outbox-fork",
    "duplicate",
    "tier-unsupported",
    "not-proposed",
    "tx-closed",
    "tier2-stake",
    "cert-misuse",
    "cert-unknown",
    "cert-returned",
    "cert-wrong-member",
    "cert-expired",
    "cert-overspent",
    "declaration-dead",
    "declaration-expired",
    "already-activated",
    "not-confirmed",
    "not-disputed",
    "dispute-closed",
    "text-too-long",
    "already-answered",
    "tx-confirmed",
    "voting-closed",
    "not-a-voter",
    "already-voted",
    "cosign-closed",
    "not-a-cosigner",
    "already-cosigned",
    "write-limit",
    "not-a-proposer",
    "too-many-open",
    "no-emergency",
    "charter-frozen",
    "charter-changed",
    "rejected",
];

fn keypair(label: &str) -> Keypair {
    let seed = Hash::of(format!("rrn-sealed-delivery-vector:{label}").as_bytes()).to_bytes();
    Keypair::from_secret(SecretKey::from_bytes(seed))
}

fn address(k: &Keypair) -> Address {
    Address::from_public_key(k.public_key())
}

fn entry(author: &Keypair, position: u64, memo: &str) -> EntryEnvelope {
    let record = SignedPayload::sign(Note(memo.to_string()), author);
    let entry = OutboxEntry::wrapping(
        address(author),
        position,
        Hash::from_bytes([0; 32]),
        &record,
        1_800_000_000,
    );
    EntryEnvelope::from_signed(&SignedPayload::sign(entry, author))
}

fn bundle(entries: Vec<EntryEnvelope>) -> Bundle {
    Bundle::new(entries, 1_800_000_000)
}

fn receipt(station: &Keypair, dispositions: &[Disposition]) -> SignedReceipt {
    let outcomes = dispositions
        .iter()
        .enumerate()
        .map(|(i, &disposition)| Outcome {
            record_hash: Hash::of(&i.to_be_bytes()),
            disposition,
        })
        .collect();
    SignedReceipt::sign(
        DeliveryReceipt {
            station: address(station),
            outcomes,
            received_at: 1_800_000_000,
        },
        station,
    )
}

fn refused(slug: &str) -> Disposition {
    Disposition::Refused {
        reason: RefusalReason::from_slug(slug).unwrap(),
    }
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// A box around `content` that `seal` would not build, under a version byte.
fn hand_sealed(content: &[u8], to: &Keypair, context: &str) -> Vec<u8> {
    let boxed = sealed::seal(&to.public_key(), content, context).unwrap();
    [&[1u8][..], &boxed.to_bytes()].concat()
}

fn open_delivery(bytes: Vec<u8>, key: &Keypair) -> Result<Bundle, DeliveryError> {
    Ok(SealedDelivery::parse(bytes)?.open(key.secret_key())?.bundle)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    #[test]
    fn a_delivery_opens_for_its_recipient_only_and_shows_nothing(
        memo in "[a-z ]{12,2000}",
        entries in 1u64..6,
    ) {
        let (member, station) = (keypair("member"), keypair("station"));
        let sent = bundle((0..entries).map(|i| entry(&member, i, &memo)).collect());
        let delivery = SealedDelivery::seal(&sent, &station.public_key()).unwrap();
        let bytes = delivery.as_bytes();

        prop_assert_eq!(bytes.len() % DELIVERY_PAD_BYTES, 0);
        prop_assert!(!contains(bytes, memo.as_bytes()));
        prop_assert!(!contains(bytes, &member.public_key().to_bytes()));
        prop_assert!(!contains(bytes, &station.public_key().to_bytes()));

        let opened = SealedDelivery::parse(bytes.to_vec())
            .unwrap()
            .open(station.secret_key())
            .unwrap();
        prop_assert_eq!(opened.bundle, sent);
        prop_assert_eq!(opened.author, member.public_key());

        let other = SealedDelivery::parse(bytes.to_vec()).unwrap().open(member.secret_key());
        prop_assert_eq!(other.unwrap_err(), DeliveryError::NotForThisKey);
    }

    #[test]
    fn one_changed_byte_is_refused(at in any::<prop::sample::Index>()) {
        let (member, station) = (keypair("member"), keypair("station"));
        let sent = bundle(vec![entry(&member, 0, "eggs")]);
        let mut bytes = SealedDelivery::seal(&sent, &station.public_key())
            .unwrap()
            .as_bytes()
            .to_vec();
        let at = at.index(bytes.len());
        bytes[at] ^= 1;
        prop_assert!(open_delivery(bytes, &station).is_err());
    }

    #[test]
    fn arbitrary_bytes_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..600)) {
        let key = keypair("station");
        let _ = open_delivery(bytes.clone(), &key);
        if let Ok(answer) = SealedAnswer::parse(bytes.clone()) {
            let _ = answer.open(key.secret_key(), &key.public_key());
        }
        // Arbitrary content inside a genuine seal.
        let _ = open_delivery(hand_sealed(&bytes, &key, DELIVERY_CONTEXT), &key);
    }
}

#[test]
fn what_is_not_a_sealed_delivery_says_why() {
    let (member, station) = (keypair("member"), keypair("station"));
    let plain = bundle(vec![entry(&member, 0, "eggs")]).encode();
    let refused = |bytes: Vec<u8>| SealedDelivery::parse(bytes).unwrap_err();

    assert_eq!(refused(plain), DeliveryError::NotSealed);
    assert_eq!(refused(vec![3; 240]), DeliveryError::UnknownVersion(3));
    assert_eq!(refused(vec![2; 240]), DeliveryError::WrongForm);
    assert_eq!(refused(vec![1; 40]), DeliveryError::TooShort);
    assert_eq!(refused(Vec::new()), DeliveryError::TooShort);
    assert!(matches!(
        refused(vec![1; MAX_DELIVERY_BYTES + 1]),
        DeliveryError::TooLarge { .. }
    ));

    let unpadded = hand_sealed(&[0; 100], &station, DELIVERY_CONTEXT);
    assert_eq!(
        open_delivery(unpadded, &station).unwrap_err(),
        DeliveryError::BadPadding
    );
}

/// A delivery is answered to one reader, so it carries one member's entries.
#[test]
fn a_delivery_carries_one_author() {
    let (alice, bob, station) = (keypair("alice"), keypair("bob"), keypair("station"));
    let two = bundle(vec![entry(&alice, 0, "eggs"), entry(&bob, 0, "jam")]);
    let none = bundle(Vec::new());
    let seal = |b: &Bundle| SealedDelivery::seal(b, &station.public_key()).unwrap_err();
    assert_eq!(seal(&two), DeliveryError::ManyAuthors);
    assert_eq!(seal(&none), DeliveryError::NoEntries);

    for (sent, error) in [
        (two, DeliveryError::ManyAuthors),
        (none, DeliveryError::NoEntries),
    ] {
        let mut content = sent.encode();
        content.push(0x80);
        let bytes = hand_sealed(&content, &station, DELIVERY_CONTEXT);
        assert_eq!(open_delivery(bytes, &station).unwrap_err(), error);
    }
}

#[test]
fn a_bundle_its_reader_would_refuse_is_not_sealed() {
    let (member, station) = (keypair("member"), keypair("station"));
    let many = bundle(
        (0..=MAX_BUNDLE_ENTRIES as u64)
            .map(|i| entry(&member, i, "x"))
            .collect(),
    );
    assert!(matches!(
        SealedDelivery::seal(&many, &station.public_key()).unwrap_err(),
        DeliveryError::Bundle(_)
    ));
}

#[test]
fn what_is_sealed_as_an_answer_does_not_open_as_a_delivery() {
    let (member, station) = (keypair("member"), keypair("station"));
    let mut content = bundle(vec![entry(&member, 0, "eggs")]).encode();
    content.push(0x80);
    let crossed = hand_sealed(&content, &station, ANSWER_CONTEXT);
    assert_eq!(
        open_delivery(crossed, &station).unwrap_err(),
        DeliveryError::NotForThisKey
    );
}

/// The tag a radio payload carrying a receipt starts with (`dtn-bundles.md`).
const RECEIPT_TAG: u8 = 2;

fn radio_frames(answer: &[u8]) -> usize {
    framing::chunk(&[&[RECEIPT_TAG][..], answer].concat(), 480)
        .unwrap()
        .len()
}

/// One outcome is one radio frame with one length, admitted or refused. Only the
/// three longest reasons spill into a longer answer.
#[test]
fn a_one_outcome_answer_fills_one_radio_frame() {
    let (member, station) = (keypair("member"), keypair("station"));
    let sealed = |d: Disposition| {
        SealedAnswer::seal(&receipt(&station, &[d]), &member.public_key(), None)
            .unwrap()
            .as_bytes()
            .to_vec()
    };
    let fits = sealed(Disposition::Admitted { seq: u64::MAX });
    assert_eq!(fits.len(), 403);
    assert_eq!(radio_frames(&fits), 1);
    assert_eq!(sealed(Disposition::Known { seq: 0 }).len(), fits.len());
    let two = receipt(&station, &[Disposition::Admitted { seq: 7 }; 2]);
    let two = SealedAnswer::seal(&two, &member.public_key(), None).unwrap();
    assert_eq!(two.as_bytes().len(), 499);

    let longer: Vec<&str> = SLUGS
        .into_iter()
        .filter(|slug| sealed(refused(slug)).len() != fits.len())
        .collect();
    assert_eq!(
        longer,
        [
            "cert-wrong-member",
            "declaration-expired",
            "already-activated"
        ]
    );
}

#[test]
fn an_answer_opens_for_its_author_and_names_its_delivery() {
    let (member, station) = (keypair("member"), keypair("station"));
    let signed = receipt(&station, &[refused("debt-floor")]);
    let bytes = receipt::encode_signed(&signed);
    let delivery = Hash::of(b"a delivery");
    let seal = |id| SealedAnswer::seal(&signed, &member.public_key(), id).unwrap();

    let answer = seal(Some(delivery));
    assert!(!contains(
        answer.as_bytes(),
        &signed.payload().outcomes[0].record_hash.to_bytes()
    ));
    assert!(!contains(
        answer.as_bytes(),
        &station.public_key().to_bytes()
    ));
    let parsed = SealedAnswer::parse(answer.as_bytes().to_vec()).unwrap();
    assert_eq!(parsed.delivery_id(), Some(delivery));
    assert_eq!(seal(None).delivery_id(), None);

    let opened = parsed
        .open(member.secret_key(), &station.public_key())
        .unwrap();
    assert_eq!(opened.receipt, signed);
    assert_eq!(opened.receipt_bytes, bytes);

    // Sealed again, the wire bytes differ and the receipt is the same one.
    let again = seal(Some(delivery));
    assert_ne!(again.as_bytes(), answer.as_bytes());
    let reopened = again
        .open(member.secret_key(), &station.public_key())
        .unwrap();
    assert_eq!(opened.receipt_id(), reopened.receipt_id());
    assert_eq!(opened.receipt_id(), Hash::of(&bytes));

    let stranger = keypair("stranger");
    assert_eq!(
        answer
            .open(stranger.secret_key(), &station.public_key())
            .unwrap_err(),
        DeliveryError::NotForThisKey
    );
}

/// Anyone can seal to a member, so the station's signature is what an answer
/// rests on.
#[test]
fn an_answer_not_signed_by_the_station_is_refused() {
    let (member, station, forger) = (keypair("member"), keypair("station"), keypair("forger"));
    let open = |signed: &SignedReceipt| {
        SealedAnswer::seal(signed, &member.public_key(), None)
            .unwrap()
            .open(member.secret_key(), &station.public_key())
            .unwrap_err()
    };
    let admitted = [Disposition::Admitted { seq: 1 }];

    assert_eq!(
        open(&receipt(&forger, &admitted)),
        DeliveryError::NotFromStation
    );

    let mut names_station = receipt(&station, &admitted).into_payload();
    names_station.station = address(&forger);
    let misnamed = SignedReceipt::sign(names_station, &station);
    assert_eq!(open(&misnamed), DeliveryError::NotFromStation);

    // The station's signature on one body, carried with another.
    let honest = receipt(&station, &admitted);
    let mut later = honest.payload().clone();
    later.received_at += 1;
    let mut envelope = match CBOR::try_from_data(receipt::encode_signed(&honest))
        .unwrap()
        .into_case()
    {
        CBORCase::Map(map) => map,
        _ => panic!("a receipt envelope is a map"),
    };
    envelope.insert("body", CBOR::to_byte_string(to_canonical_bytes(later)));
    let altered = receipt::decode_signed(&CBOR::from(envelope).to_cbor_data()).unwrap();
    assert_eq!(open(&altered), DeliveryError::NotFromStation);
}

/// The id of a receipt is the hash of its bytes, so only one form of them opens.
#[test]
fn a_receipt_padded_with_extra_fields_is_refused() {
    let (member, station) = (keypair("member"), keypair("station"));
    let signed = receipt(&station, &[Disposition::Admitted { seq: 1 }]);
    let mut envelope = match CBOR::try_from_data(receipt::encode_signed(&signed))
        .unwrap()
        .into_case()
    {
        CBORCase::Map(map) => map,
        _ => unreachable!(),
    };
    envelope.insert("extra", 1);
    let mut content = CBOR::from(envelope).to_cbor_data();
    content.push(0x80);
    let boxed = sealed::seal(&member.public_key(), &content, ANSWER_CONTEXT).unwrap();
    let bytes = [&[2u8][..], &[0; 32], &boxed.to_bytes()].concat();

    let error = SealedAnswer::parse(bytes)
        .unwrap()
        .open(member.secret_key(), &station.public_key())
        .unwrap_err();

    assert!(matches!(error, DeliveryError::Receipt(_)), "{error:?}");
}

/// The id of the delivery is outside the box and nothing signs it: changing it
/// does not stop the answer opening.
#[test]
fn an_answers_delivery_id_is_a_hint() {
    let (member, station) = (keypair("member"), keypair("station"));
    let signed = receipt(&station, &[Disposition::Admitted { seq: 1 }]);
    let mut bytes = SealedAnswer::seal(&signed, &member.public_key(), Some(Hash::of(b"one")))
        .unwrap()
        .as_bytes()
        .to_vec();
    bytes[1] ^= 1;
    let altered = SealedAnswer::parse(bytes).unwrap();
    assert_ne!(altered.delivery_id(), Some(Hash::of(b"one")));
    assert!(altered
        .open(member.secret_key(), &station.public_key())
        .is_ok());
}

/// Paper and radio name what they carry. A bare file does not, so the two forms
/// tell themselves apart.
#[test]
fn an_answer_is_not_taken_for_a_delivery_or_the_reverse() {
    let (member, station) = (keypair("member"), keypair("station"));
    let delivery = SealedDelivery::seal(
        &bundle(vec![entry(&member, 0, "eggs")]),
        &station.public_key(),
    )
    .unwrap();
    let signed = receipt(&station, &[Disposition::Admitted { seq: 1 }]);
    let answer = SealedAnswer::seal(&signed, &member.public_key(), None).unwrap();

    assert_ne!(answer.as_bytes()[0], delivery.as_bytes()[0]);
    assert_eq!(
        SealedDelivery::parse(answer.as_bytes().to_vec()).unwrap_err(),
        DeliveryError::WrongForm
    );
    assert_eq!(
        SealedAnswer::parse(delivery.as_bytes().to_vec()).unwrap_err(),
        DeliveryError::WrongForm
    );
}

#[test]
fn the_largest_receipt_fits_the_answer_cap() {
    let (member, station) = (keypair("member"), keypair("station"));
    let worst = vec![refused("declaration-expired"); MAX_BUNDLE_ENTRIES];
    let answer =
        SealedAnswer::seal(&receipt(&station, &worst), &member.public_key(), None).unwrap();
    assert!(answer.as_bytes().len() <= MAX_ANSWER_BYTES);
    assert!(SealedAnswer::parse(answer.as_bytes().to_vec()).is_ok());

    assert!(matches!(
        SealedAnswer::parse(vec![2; MAX_ANSWER_BYTES + 1]).unwrap_err(),
        DeliveryError::TooLarge { .. }
    ));
}

// ---------------------------------------------------------------------------
// Cross-platform vectors
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Vectors {
    delivery_context: String,
    answer_context: String,
    station_seed_hex: String,
    member_seed_hex: String,
    bundle_hex: String,
    sealed_delivery_hex: String,
    delivery_id_hex: String,
    signed_receipt_hex: String,
    receipt_id_hex: String,
    sealed_answer_hex: String,
}

/// A carrier puts one byte before a delivery to say what follows.
#[test]
fn the_largest_delivery_reassembles_behind_its_tag() {
    let payload = vec![7; MAX_DELIVERY_BYTES + 1];
    let mut reassembler = framing::Reassembler::new(framing::ReassemblerConfig::default());
    let mut whole = None;
    // Frames large enough that the chunk count is not the limit.
    for frame in framing::chunk(&payload, 4096).unwrap() {
        whole = reassembler.accept(&frame, 0).unwrap().or(whole);
    }
    assert!(whole == Some(payload));
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cross_platform_sealed_delivery.json")
}

fn seed_hex(label: &str) -> String {
    hex::encode(Hash::of(format!("rrn-sealed-delivery-vector:{label}").as_bytes()).to_bytes())
}

#[test]
fn cross_platform_vectors_are_committed_and_open() {
    let (member, station) = (keypair("member"), keypair("station"));
    let sent = bundle(vec![entry(&member, 0, "two loaves and eggs")]);
    let signed = receipt(&station, &[Disposition::Admitted { seq: 12 }]);
    let receipt_bytes = receipt::encode_signed(&signed);
    let committed: Option<Vectors> = std::fs::read_to_string(fixture_path())
        .ok()
        .map(|s| serde_json::from_str(&s).expect("parse fixture"));

    // A committed sample is kept while it still says what this vector says.
    let sealed_delivery = committed
        .as_ref()
        .map(|v| hex::decode(&v.sealed_delivery_hex).unwrap())
        .filter(|bytes| open_delivery(bytes.clone(), &station).is_ok_and(|b| b == sent))
        .unwrap_or_else(|| {
            SealedDelivery::seal(&sent, &station.public_key())
                .unwrap()
                .as_bytes()
                .to_vec()
        });
    let delivery_id = SealedDelivery::parse(sealed_delivery.clone()).unwrap().id();
    let open_answer = |bytes: Vec<u8>| {
        SealedAnswer::parse(bytes).and_then(|a| a.open(member.secret_key(), &station.public_key()))
    };
    let sealed_answer = committed
        .as_ref()
        .map(|v| hex::decode(&v.sealed_answer_hex).unwrap())
        .filter(|bytes| {
            open_answer(bytes.clone()).is_ok_and(|a| a.receipt_bytes == receipt_bytes)
                && SealedAnswer::parse(bytes.clone())
                    .is_ok_and(|a| a.delivery_id() == Some(delivery_id))
        })
        .unwrap_or_else(|| {
            SealedAnswer::seal(&signed, &member.public_key(), Some(delivery_id))
                .unwrap()
                .as_bytes()
                .to_vec()
        });

    let built = Vectors {
        delivery_context: DELIVERY_CONTEXT.to_string(),
        answer_context: ANSWER_CONTEXT.to_string(),
        station_seed_hex: seed_hex("station"),
        member_seed_hex: seed_hex("member"),
        bundle_hex: hex::encode(sent.encode()),
        sealed_delivery_hex: hex::encode(&sealed_delivery),
        delivery_id_hex: hex::encode(delivery_id.to_bytes()),
        signed_receipt_hex: hex::encode(&receipt_bytes),
        receipt_id_hex: hex::encode(Hash::of(&receipt_bytes).to_bytes()),
        sealed_answer_hex: hex::encode(&sealed_answer),
    };
    if std::env::var_os("RRN_REGEN").is_some() {
        let json = serde_json::to_string_pretty(&built).unwrap() + "\n";
        std::fs::write(fixture_path(), json).unwrap();
        return;
    }
    assert_eq!(
        committed.expect("fixture missing; run with RRN_REGEN=1"),
        built,
        "sealed delivery vectors drifted; regenerate with RRN_REGEN=1"
    );
    assert_eq!(sealed_delivery.len(), 720);
    assert_eq!(sealed_answer.len(), 403);
    assert_eq!(radio_frames(&sealed_answer), 1);
    assert_eq!(
        SealedAnswer::parse(sealed_answer).unwrap().delivery_id(),
        Some(delivery_id)
    );
}
