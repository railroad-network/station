#![no_main]
//! Fuzz the encrypted-wallet decode + decrypt path: arbitrary bytes are
//! decoded as an `EncryptedWallet` (canonical CBOR) and, if that succeeds,
//! decrypted under an arbitrary passphrase. A wrong passphrase, tampered
//! ciphertext, unsupported version, or malformed CBOR are all expected
//! errors; the parser and AEAD path must never panic.

use libfuzzer_sys::fuzz_target;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_identity::wallet::EncryptedWallet;

fuzz_target!(|input: (Vec<u8>, String)| {
    let (bytes, passphrase) = input;
    if let Ok(wallet) = from_canonical_bytes::<EncryptedWallet>(&bytes) {
        let _ = wallet.decrypt(&passphrase);
    }
});
