//! What a receipt reader accepts (ADR-0053): a signature over the body as it
//! arrived, keys it does not know, and slugs it does not know.

use dcbor::prelude::*;
use proptest::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey, Signature};
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_identity::address::Address;
use rrn_protocol::receipt::{self, DeliveryReceipt, Disposition, Outcome, RefusalReason};

fn station() -> Keypair {
    Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes([3; 32]))
}

/// `{signer, sig, body}` around `body`, signed by `signer` as it stands.
fn envelope(signer: &Keypair, body: &[u8], extra: Option<(&str, &str)>) -> Vec<u8> {
    let mut m = Map::new();
    m.insert(
        "signer",
        CBOR::to_byte_string(signer.public_key().to_bytes()),
    );
    m.insert("sig", CBOR::to_byte_string(signer.sign(body).to_bytes()));
    m.insert("body", CBOR::to_byte_string(body));
    if let Some((key, value)) = extra {
        m.insert(key, value);
    }
    CBOR::from(m).to_cbor_data()
}

/// The receipt a reader gets from `bytes` if it accepts them as `station`'s.
fn accepted(bytes: &[u8], station: &PublicKey) -> Option<DeliveryReceipt> {
    let signed = receipt::decode_signed(bytes).ok()?;
    let ours = signed.signer() == station && signed.payload().station.public_key() == station;
    (ours && signed.verify().is_ok()).then(|| signed.payload().clone())
}

fn sample(dispositions: &[Disposition], received_at: i64) -> DeliveryReceipt {
    DeliveryReceipt {
        station: Address::from_public_key(station().public_key()),
        outcomes: dispositions
            .iter()
            .enumerate()
            .map(|(i, &disposition)| Outcome {
                record_hash: Hash::of(&i.to_be_bytes()),
                disposition,
            })
            .collect(),
        received_at,
    }
}

/// `body` with one more key, as a later station might write it.
fn with_key(body: &[u8], key: &str) -> Vec<u8> {
    let CBORCase::Map(mut map) = CBOR::try_from_data(body).unwrap().into_case() else {
        panic!("a receipt body is a map");
    };
    map.insert(key, "later");
    CBOR::from(map).to_cbor_data()
}

/// The body of a one-refusal receipt whose reason is `slug`.
fn with_slug(slug: &str) -> Vec<u8> {
    let mut outcome = Map::new();
    outcome.insert("record_hash", CBOR::to_byte_string([7u8; 32]));
    outcome.insert("outcome", "refused");
    outcome.insert("reason", slug);
    let mut map = Map::new();
    map.insert("kind", "rrn.dtn.receipt");
    map.insert("station", Address::from_public_key(station().public_key()));
    map.insert("outcomes", vec![CBOR::from(outcome)]);
    map.insert("received_at", 1_800_000_000i64);
    CBOR::from(map).to_cbor_data()
}

#[test]
fn a_key_the_reader_does_not_know_is_ignored() {
    let station = station();
    let known = sample(&[Disposition::Admitted { seq: 1 }], 1);
    let body = with_key(&to_canonical_bytes(known.clone()), "later_key");

    let read = accepted(&envelope(&station, &body, None), &station.public_key());

    assert_eq!(read, Some(known));
}

#[test]
fn a_slug_the_reader_does_not_know_is_a_refusal_that_is_not_final() {
    let station = station();
    let bytes = envelope(&station, &with_slug("some-later-reason"), None);

    let read = accepted(&bytes, &station.public_key()).expect("the receipt is read");

    let disposition = read.outcomes[0].disposition;
    assert!(matches!(disposition, Disposition::Refused { .. }));
    assert!(!disposition.is_final());
}

#[test]
fn a_slug_that_is_not_a_slug_is_refused() {
    let station = station();
    for slug in ["", "Not A Slug", "esc\u{1b}[31m", &"x".repeat(65)] {
        let bytes = envelope(&station, &with_slug(slug), None);
        assert_eq!(accepted(&bytes, &station.public_key()), None, "{slug:?}");
    }
}

#[test]
fn nothing_may_ride_beside_the_signed_body() {
    let station = station();
    let body = to_canonical_bytes(sample(&[Disposition::Admitted { seq: 1 }], 1));

    let bytes = envelope(&station, &body, Some(("note", "unsigned")));

    assert!(receipt::decode_signed(&bytes).is_err());
}

#[test]
fn a_body_that_is_not_canonical_is_refused_though_signed() {
    let station = station();
    let mut body = to_canonical_bytes(sample(&[], 1));
    // `received_at` 1 written in two bytes where dCBOR writes one.
    let at = body.len() - 1;
    assert_eq!(body[at], 1);
    body.splice(at.., [0x18, 0x01]);

    assert!(receipt::decode_signed(&envelope(&station, &body, None)).is_err());
}

/// `body` with the one occurrence of `integer` replaced by `other`.
fn respelled(body: &[u8], integer: &[u8], other: &[u8]) -> Vec<u8> {
    let at: Vec<usize> = (0..body.len())
        .filter(|&i| body[i..].starts_with(integer))
        .collect();
    assert_eq!(at.len(), 1, "{at:?}");
    let mut respelled = body.to_vec();
    respelled.splice(at[0]..at[0] + integer.len(), other.iter().copied());
    respelled
}

/// 3 000 000 000 as dCBOR writes it, and as a float.
const THREE_BILLION: [u8; 5] = [0x1a, 0xb2, 0xd0, 0x5e, 0x00];
const THREE_BILLION_FLOAT: [u8; 5] = [0xfa, 0x4f, 0x32, 0xd0, 0x5e];

#[test]
fn a_whole_number_written_as_a_float_is_refused_wherever_it_is() {
    let station = station();
    let seq = to_canonical_bytes(sample(&[Disposition::Admitted { seq: 3_000_000_000 }], 1));
    let time = to_canonical_bytes(sample(&[], 3_000_000_000));
    let CBORCase::Map(mut map) = CBOR::try_from_data(to_canonical_bytes(sample(&[], 1)))
        .unwrap()
        .into_case()
    else {
        panic!("a receipt body is a map");
    };
    map.insert("later_key", 3_000_000_000u64);
    let unknown = CBOR::from(map).to_cbor_data();

    for body in [seq, time, unknown] {
        let float = respelled(&body, &THREE_BILLION, &THREE_BILLION_FLOAT);
        assert!(receipt::decode_signed(&envelope(&station, &body, None)).is_ok());
        assert!(receipt::decode_signed(&envelope(&station, &float, None)).is_err());
    }
}

#[test]
fn a_negative_sequence_is_refused() {
    let station = station();
    let mut outcome = Map::new();
    outcome.insert("record_hash", CBOR::to_byte_string([7u8; 32]));
    outcome.insert("outcome", "admitted");
    outcome.insert("seq", -1i64);
    let CBORCase::Map(mut map) = CBOR::try_from_data(to_canonical_bytes(sample(&[], 1)))
        .unwrap()
        .into_case()
    else {
        panic!("a receipt body is a map");
    };
    map.insert("outcomes", vec![CBOR::from(outcome)]);
    let body = CBOR::from(map).to_cbor_data();

    assert!(receipt::decode_signed(&envelope(&station, &body, None)).is_err());
}

#[test]
fn a_part_of_a_receipt_keeps_what_this_version_does_not_know() {
    let station = station();
    let mut later = with_slug("some-later-reason");
    let CBORCase::Map(mut map) = CBOR::try_from_data(&later).unwrap().into_case() else {
        panic!("a receipt body is a map");
    };
    map.insert("later_key", "later");
    later = CBOR::from(map).to_cbor_data();
    let whole = receipt::decode_signed(&envelope(&station, &later, None)).unwrap();

    let part = whole.keeping(&[true], &station).unwrap();

    // One outcome of one: the same body, so the same bytes and receipt id.
    assert_eq!(
        receipt::encode_signed(&part),
        receipt::encode_signed(&whole)
    );
    let none = whole.keeping(&[false], &station).unwrap();
    assert!(none.verify().is_ok());
    assert!(none.payload().outcomes.is_empty());
    let bytes = receipt::encode_signed(&none);
    assert!(bytes.windows(9).any(|w| w == b"later_key"));
}

#[test]
fn a_changed_bit_anywhere_is_refused() {
    let station = station();
    let receipt = sample(
        &[
            Disposition::Admitted { seq: 300 },
            Disposition::Refused {
                reason: RefusalReason::DebtFloor,
            },
        ],
        1_800_000_000,
    );
    for body in [
        to_canonical_bytes(receipt.clone()),
        with_key(&to_canonical_bytes(receipt), "later_key"),
    ] {
        let bytes = envelope(&station, &body, None);
        assert!(accepted(&bytes, &station.public_key()).is_some());
        for at in 0..bytes.len() {
            for bit in 0..8 {
                let mut changed = bytes.clone();
                changed[at] ^= 1 << bit;
                assert_eq!(
                    accepted(&changed, &station.public_key()),
                    None,
                    "byte {at}, bit {bit}"
                );
            }
        }
    }
}

/// The reader before ADR-0053: the signature over the re-encoding of what it
/// decoded, and no slug it did not know.
fn accepted_before(body: &[u8], signer: &PublicKey, sig: &Signature) -> Option<DeliveryReceipt> {
    let receipt: DeliveryReceipt = from_canonical_bytes(body).ok()?;
    let unknown = receipt.outcomes.iter().any(|o| {
        o.disposition
            == Disposition::Refused {
                reason: RefusalReason::Unrecognized,
            }
    });
    (!unknown
        && signer
            .verify(&to_canonical_bytes(receipt.clone()), sig)
            .is_ok())
    .then_some(receipt)
}

fn disposition() -> impl Strategy<Value = Disposition> {
    let slugs = [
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
    prop_oneof![
        any::<u64>().prop_map(|seq| Disposition::Admitted { seq }),
        any::<u64>().prop_map(|seq| Disposition::Known { seq }),
        proptest::sample::select(slugs.to_vec()).prop_map(|slug| Disposition::Refused {
            reason: RefusalReason::from_slug(slug).unwrap(),
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// For any body the reader accepted before, it gives the same receipt now,
    /// whatever was done to the body before the station signed it.
    #[test]
    fn what_was_accepted_before_reads_the_same(
        dispositions in proptest::collection::vec(disposition(), 0..6),
        received_at in any::<i64>(),
        change in proptest::option::of((any::<prop::sample::Index>(), any::<u8>())),
    ) {
        let station = station();
        let mut body = to_canonical_bytes(sample(&dispositions, received_at));
        if let Some((at, value)) = change {
            let at = at.index(body.len());
            body[at] = value;
        }
        let sig = station.sign(&body);

        if let Some(before) = accepted_before(&body, &station.public_key(), &sig) {
            let now = receipt::decode_signed(&envelope(&station, &body, None));
            let now = now.expect("still decodes");
            prop_assert!(now.verify().is_ok());
            prop_assert_eq!(now.payload(), &before);
            prop_assert_eq!(receipt::encode_signed(&now), envelope(&station, &body, None));
        } else if change.is_none() {
            prop_assert!(false, "an unchanged receipt must have been accepted");
        }
    }
}
