#![no_main]
//! Fuzz opening a sealed delivery and a sealed answer (ADR-0047). Neither the
//! carried bytes nor whatever anyone holding the reader's public key seals
//! inside them may panic.

use libfuzzer_sys::fuzz_target;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_identity::sealed;
use rrn_protocol::delivery::{SealedAnswer, SealedDelivery, ANSWER_CONTEXT, DELIVERY_CONTEXT};

fn open(reader: &Keypair, bytes: Vec<u8>) {
    if let Ok(delivery) = SealedDelivery::parse(bytes.clone()) {
        let _ = delivery.open(reader.secret_key());
    }
    if let Ok(answer) = SealedAnswer::parse(bytes) {
        let _ = answer.delivery_id();
        let _ = answer.open(reader.secret_key(), &reader.public_key());
    }
}

fuzz_target!(|data: &[u8]| {
    let reader = Keypair::from_secret(SecretKey::from_bytes([7; 32]));
    open(&reader, data.to_vec());
    for (context, header) in [(DELIVERY_CONTEXT, &[1][..]), (ANSWER_CONTEXT, &[1; 33])] {
        // A genuine box around arbitrary content, then around the same content
        // with its padding marker, which is what reaches the decoders.
        for content in [data.to_vec(), [data, &[0x80]].concat()] {
            let boxed = sealed::seal(&reader.public_key(), &content, context).unwrap();
            open(&reader, [header, &boxed.to_bytes()].concat());
        }
    }
});
