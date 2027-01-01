//! Cross-platform dispute statement fixtures: what `dispute_statement_open`
//! makes of the signed records the station's `dispute` read serves. The mobile
//! repo runs the same vectors through its binding.

use std::path::PathBuf;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::dispute::{DisputeRecord, DisputeResponse};
use rrn_ledger::transaction::TransactionId;
use rrn_mobile_ffi::dispute_statement_open;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Vector {
    name: String,
    body_hex: String,
    signer_hex: String,
    signature_hex: String,
    tx_id_hex: String,
    opened: Option<Opened>,
    error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Opened {
    author: String,
    text: String,
    evidence_hash: Option<String>,
    signed_at: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Fixture {
    #[serde(rename = "_comment")]
    comment: String,
    vectors: Vec<Vector>,
}

fn keypair(label: &str) -> Keypair {
    Keypair::from_secret(SecretKey::from_bytes(Hash::of(label.as_bytes()).to_bytes()))
}

fn payment() -> TransactionId {
    TransactionId(Hash::of(b"the contested payment"))
}

fn signed<T: Clone + Into<dcbor::CBOR>>(record: T, by: &Keypair) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let signed = SignedPayload::sign(record, by);
    (
        to_canonical_bytes(signed.payload.clone()),
        signed.signer.to_bytes().to_vec(),
        signed.signature.to_bytes().to_vec(),
    )
}

fn vector(name: &str, parts: (Vec<u8>, Vec<u8>, Vec<u8>), tx_id: TransactionId) -> Vector {
    let (body, signer, signature) = parts;
    let tx_id = tx_id.to_bytes().to_vec();
    let result = dispute_statement_open(
        body.clone(),
        signer.clone(),
        signature.clone(),
        tx_id.clone(),
    );
    let (opened, error) = match result {
        Ok(s) => (
            Some(Opened {
                author: s.author,
                text: s.text,
                evidence_hash: s.evidence_hash,
                signed_at: s.signed_at.to_string(),
            }),
            None,
        ),
        Err(e) => (None, Some(format!("{e:?}"))),
    };
    Vector {
        name: name.into(),
        body_hex: hex::encode(body),
        signer_hex: hex::encode(signer),
        signature_hex: hex::encode(signature),
        tx_id_hex: hex::encode(tx_id),
        opened,
        error,
    }
}

fn build_fixture() -> Fixture {
    let payer = keypair("statement-payer");
    let seller = keypair("statement-seller");
    let address = |k: &Keypair| Address::from_public_key(k.public_key());
    let dispute = DisputeRecord {
        proposal_id: payment(),
        raiser: address(&payer),
        reason: "the crate never arrived".into(),
        evidence_hash: Some(Hash::of(b"a photo of the porch")),
        opened_at: 1_000,
    };
    let response = DisputeResponse {
        proposal_id: payment(),
        responder: address(&seller),
        statement: "I left it on the porch, café side 🚂".into(),
        evidence_hash: None,
        responded_at: 2_000,
    };
    let mut forged = signed(response.clone(), &seller);
    forged.2[0] ^= 1;
    let another = TransactionId(Hash::of(b"another payment"));

    Fixture {
        comment: "Dispute statements as the station's `dispute` read serves them, and what \
            dispute_statement_open makes of each. Bodies are canonical dCBOR \
            (rrn_crypto::serialize, ADR-0002). Deterministic (blake3 seeds, RFC 8032); \
            regenerate with RRN_REGEN=1."
            .into(),
        vectors: vec![
            vector("dispute", signed(dispute.clone(), &payer), payment()),
            vector("response", signed(response.clone(), &seller), payment()),
            vector("changed-signature", forged, payment()),
            vector("other-payment", signed(response.clone(), &seller), another),
            vector("signed-by-another", signed(response, &payer), payment()),
            vector(
                "not-a-statement",
                (
                    b"not cbor".to_vec(),
                    dispute.raiser.public_key().to_bytes().to_vec(),
                    vec![0; 64],
                ),
                payment(),
            ),
        ],
    }
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cross_platform_dispute_statements.json")
}

fn serialize(fixture: &Fixture) -> String {
    serde_json::to_string_pretty(fixture).unwrap() + "\n"
}

#[test]
fn committed_fixture_is_in_sync() {
    let generated = serialize(&build_fixture());
    if std::env::var("RRN_REGEN").is_ok() {
        std::fs::write(fixture_path(), &generated).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(fixture_path()).unwrap_or_default();
    assert_eq!(
        committed, generated,
        "fixture drift — regenerate with RRN_REGEN=1 cargo test -p rrn-mobile-ffi \
         --test it cross_platform_dispute_statements, then copy the JSON into the mobile repo"
    );
}

#[test]
fn only_a_signed_statement_about_this_payment_opens() {
    let fixture = build_fixture();
    let outcomes: Vec<(&str, Option<&str>, Option<&str>)> = fixture
        .vectors
        .iter()
        .map(|v| {
            (
                v.name.as_str(),
                v.opened.as_ref().map(|o| o.text.as_str()),
                v.error.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [
            ("dispute", Some("the crate never arrived"), None),
            (
                "response",
                Some("I left it on the porch, café side 🚂"),
                None
            ),
            ("changed-signature", None, Some("BadSignature")),
            ("other-payment", None, Some("OtherPayment")),
            ("signed-by-another", None, Some("SignerNotAuthor")),
            ("not-a-statement", None, Some("Malformed")),
        ]
    );
}
