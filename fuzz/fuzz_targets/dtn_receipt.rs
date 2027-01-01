#![no_main]
//! Fuzz the receipt reader (ADR-0053). No bytes may panic it. A body the
//! station signed reads as it did before that decision, whenever the reader of
//! that time would have taken it, and no change of one bit is taken. Bodies are
//! the input itself and a real receipt edited by it, since random bytes seldom
//! form one.

use dcbor::prelude::*;
use libfuzzer_sys::fuzz_target;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_identity::address::Address;
use rrn_protocol::receipt::{self, DeliveryReceipt, Disposition, Outcome, RefusalReason};

fn envelope(station: &Keypair, body: &[u8]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("signer", CBOR::to_byte_string(station.public_key().to_bytes()));
    m.insert("sig", CBOR::to_byte_string(station.sign(body).to_bytes()));
    m.insert("body", CBOR::to_byte_string(body));
    CBOR::from(m).to_cbor_data()
}

fn taken(bytes: &[u8], station: &Keypair) -> bool {
    receipt::decode_signed(bytes)
        .is_ok_and(|r| *r.signer() == station.public_key() && r.verify().is_ok())
}

fn sample(station: &Keypair) -> Vec<u8> {
    let outcome = |name: &[u8], disposition| Outcome {
        record_hash: Hash::of(name),
        disposition,
    };
    let refused = Disposition::Refused {
        reason: RefusalReason::DebtFloor,
    };
    to_canonical_bytes(DeliveryReceipt {
        station: Address::from_public_key(station.public_key()),
        outcomes: vec![
            outcome(b"a", Disposition::Admitted { seq: 300 }),
            outcome(b"b", refused),
        ],
        received_at: 1_800_000_000,
    })
}

/// Sets, inserts or drops a byte of `body` for each three bytes of `edits`.
fn edited(mut body: Vec<u8>, edits: &[u8]) -> Vec<u8> {
    for edit in edits.chunks_exact(3).take(16) {
        if body.is_empty() {
            break;
        }
        let at = (usize::from(edit[1]) * 7) % body.len();
        match edit[0] % 3 {
            0 => body[at] = edit[2],
            1 => body.insert(at, edit[2]),
            _ => drop(body.remove(at)),
        }
    }
    body
}

fn check(station: &Keypair, body: &[u8]) {
    let bytes = envelope(station, body);
    let Ok(now) = receipt::decode_signed(&bytes) else {
        // The reader before decoded the body the same way.
        return;
    };
    assert!(now.verify().is_ok());
    assert_eq!(receipt::encode_signed(&now), bytes);
    // The reader before checked the signature over the re-encoding of what it
    // decoded, which verifies exactly when that is the body that was signed.
    let before = from_canonical_bytes::<DeliveryReceipt>(body).expect("the envelope decoded");
    if to_canonical_bytes(before.clone()) == body {
        assert_eq!(now.payload(), &before);
    }
    let at = body.iter().map(|&b| usize::from(b)).sum::<usize>() % bytes.len();
    let mut changed = bytes.clone();
    changed[at] ^= 1 << (body.len() % 8);
    assert!(!taken(&changed, station), "byte {at}");
}

fuzz_target!(|data: &[u8]| {
    if let Ok(signed) = receipt::decode_signed(data) {
        let _ = signed.verify();
        assert_eq!(receipt::encode_signed(&signed), data);
    }

    let station = Keypair::from_secret(SecretKey::from_bytes([7; 32]));
    check(&station, data);
    check(&station, &edited(sample(&station), data));
});
