//! Cross-platform governance fixtures: what the phone makes of the emergency
//! records and charter amendments it opens before signing. The mobile repo runs
//! the same vectors through its binding.

use std::path::PathBuf;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_governance::charter::{AmendmentRules, Charter, GovernanceStructure};
use rrn_governance::emergency::{EmergencyDeclaration, EmergencyLapse};
use rrn_governance::proposal::{Proposal, ProposalId, ProposalKind};
use rrn_identity::address::Address;
use rrn_mobile_ffi::{
    charter_amendment_open, signed_record_open, CharterAmendment, CharterEffect, CharterValue,
    VerifiedRecord,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const DECLARATION: &str = "rrn.gov.emergency_declaration";
const LAPSE: &str = "rrn.gov.emergency_lapse";
const PROPOSAL: &str = "rrn.gov.proposal";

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

/// One `charter_amendment_open` call and what it must give.
#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct AmendmentVector {
    name: String,
    proposal_body_hex: String,
    replaced_charter_body_hex: String,
    opened: Option<Value>,
    error: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq)]
struct Fixture {
    #[serde(rename = "_comment")]
    comment: String,
    records: Vec<RecordVector>,
    amendments: Vec<AmendmentVector>,
}

fn keypair(label: &str) -> Keypair {
    Keypair::from_secret(SecretKey::from_bytes(Hash::of(label.as_bytes()).to_bytes()))
}

fn address(label: &str) -> Address {
    Address::from_public_key(keypair(label).public_key())
}

/// `body` with a map key this build does not read added.
fn with_unknown_field(body: &[u8]) -> Vec<u8> {
    let mut map = match dcbor::CBOR::try_from_data(body).unwrap().into_case() {
        dcbor::CBORCase::Map(map) => map,
        other => panic!("not a map: {other:?}"),
    };
    map.insert("added_later", 1);
    dcbor::CBOR::from(map).to_cbor_data()
}

/// A record's fields as the TypeScript binding names them, integers as text.
fn opened_record(record: VerifiedRecord) -> Value {
    match record {
        VerifiedRecord::EmergencyDeclaration {
            id,
            community_id,
            author,
            reason,
            scope,
            duration_secs,
            created_at,
        } => json!({
            "variant": "EmergencyDeclaration",
            "id": id,
            "community_id": community_id,
            "author": author,
            "reason": reason,
            "scope": scope,
            "duration_secs": duration_secs.to_string(),
            "created_at": created_at.to_string(),
        }),
        VerifiedRecord::EmergencyLapse {
            id,
            declaration_id,
            author,
        } => json!({
            "variant": "EmergencyLapse",
            "id": id,
            "declaration_id": declaration_id,
            "author": author,
        }),
        VerifiedRecord::GovernanceProposal {
            id,
            kind,
            amends_charter_hash,
            new_charter_body,
            ..
        } => json!({
            "variant": "GovernanceProposal",
            "id": id,
            "kind": kind,
            "amends_charter_hash": amends_charter_hash,
            "new_charter_body_hex": new_charter_body.map(hex::encode),
        }),
        other => panic!("not a governance record: {other:?}"),
    }
}

fn record_vector(
    name: &str,
    kind: &str,
    body: Vec<u8>,
    signer: &Keypair,
    change: impl FnOnce(&mut Vec<u8>, &mut Vec<u8>),
) -> RecordVector {
    let mut signature = signer.sign(&body).to_bytes().to_vec();
    let mut id = Hash::of(&body).to_bytes().to_vec();
    change(&mut signature, &mut id);
    let signer = signer.public_key().to_bytes().to_vec();
    let result = signed_record_open(
        kind.into(),
        body.clone(),
        signer.clone(),
        signature.clone(),
        id.clone(),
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

fn charter_value(value: CharterValue) -> Value {
    match value {
        CharterValue::Count { value } => json!({ "Count": value.to_string() }),
        CharterValue::Words { value } => json!({ "Words": value }),
        CharterValue::Entries { values } => json!({ "Entries": values }),
    }
}

fn charter_effect(effect: CharterEffect) -> Value {
    match effect {
        CharterEffect::AsWritten => json!("AsWritten"),
        CharterEffect::InForce { from, to } => {
            json!({ "InForce": { "from": from.to_string(), "to": to.to_string() } })
        }
        CharterEffect::NoEffect { in_force } => {
            json!({ "NoEffect": { "in_force": in_force.to_string() } })
        }
        CharterEffect::FixedAtFounding => json!("FixedAtFounding"),
        CharterEffect::Reordered => json!("Reordered"),
    }
}

fn opened_amendment(amendment: CharterAmendment) -> Value {
    let changes: Vec<Value> = amendment
        .changes
        .into_iter()
        .map(|c| {
            json!({
                "field": c.field,
                "from": charter_value(c.from),
                "to": charter_value(c.to),
                "effect": charter_effect(c.effect),
            })
        })
        .collect();
    json!({ "can_take_effect": amendment.can_take_effect, "changes": changes })
}

fn founding() -> Charter {
    Charter {
        version: 1,
        community_id: "commons".into(),
        founding_principles: vec!["Mutual aid".into(), "One member, one vote".into()],
        rights_floor: vec!["Anyone may leave".into()],
        governance_structure: GovernanceStructure::default(),
        amendment_rules: AmendmentRules::default(),
        created_at: 1_000,
        founders: vec![address("founder")],
        previous_hash: None,
    }
}

/// A proposal body, encoded without `Proposal::new`'s checks: a station could
/// serve one that never passed them.
fn proposal(kind: ProposalKind) -> Vec<u8> {
    to_canonical_bytes(Proposal {
        proposal_id: ProposalId(Hash::from_bytes([0; 32])),
        author: address("author"),
        title: "Fix a spelling mistake".into(),
        body: "Only the spelling.".into(),
        kind,
        created_at: 2_000,
        voting_ends_at: 0,
        implementation_at: 0,
    })
}

fn untitled(body: Vec<u8>) -> Vec<u8> {
    let mut proposal: Proposal = from_canonical_bytes(&body).unwrap();
    proposal.title = String::new();
    to_canonical_bytes(proposal)
}

/// The founding charter amended by `edit`, as a proposal body.
fn amendment(edit: impl FnOnce(&mut Charter)) -> Vec<u8> {
    let old = founding();
    let mut new = old.clone();
    new.version = 2;
    new.previous_hash = Some(old.hash());
    edit(&mut new);
    proposal(ProposalKind::CharterAmendment { new_charter: new })
}

fn amendment_vector(name: &str, proposal_body: Vec<u8>, replaced: Vec<u8>) -> AmendmentVector {
    let (opened, error) = match charter_amendment_open(proposal_body.clone(), replaced.clone()) {
        Ok(a) => (Some(opened_amendment(a)), None),
        Err(e) => (None, Some(format!("{e:?}"))),
    };
    AmendmentVector {
        name: name.into(),
        proposal_body_hex: hex::encode(proposal_body),
        replaced_charter_body_hex: hex::encode(replaced),
        opened,
        error,
    }
}

fn records() -> Vec<RecordVector> {
    let author = keypair("author");
    let declaration = EmergencyDeclaration {
        community_id: "commons".into(),
        author: address("author"),
        reason: "the river is over the road".into(),
        scope: "flood".into(),
        duration_secs: 259_200,
        stated_renewal_index: 0,
        previous_declaration_hash: None,
        created_at: 2_000,
    };
    let lapse = to_canonical_bytes(EmergencyLapse {
        declaration_hash: declaration.hash(),
        author: address("author"),
    });
    let declaration = to_canonical_bytes(declaration);
    let keep = |_: &mut Vec<u8>, _: &mut Vec<u8>| {};
    vec![
        record_vector(
            "declaration",
            DECLARATION,
            declaration.clone(),
            &author,
            keep,
        ),
        record_vector("ending", LAPSE, lapse.clone(), &author, keep),
        record_vector(
            "declaration-with-an-unknown-field",
            DECLARATION,
            with_unknown_field(&declaration),
            &author,
            keep,
        ),
        record_vector(
            "ending-with-an-unknown-field",
            LAPSE,
            with_unknown_field(&lapse),
            &author,
            keep,
        ),
        record_vector(
            "ending-given-as-a-declaration",
            DECLARATION,
            lapse.clone(),
            &author,
            keep,
        ),
        record_vector(
            "declaration-signed-by-another",
            DECLARATION,
            declaration.clone(),
            &keypair("someone-else"),
            keep,
        ),
        record_vector(
            "changed-signature",
            LAPSE,
            lapse,
            &author,
            |signature, _| signature[0] ^= 1,
        ),
        record_vector("another-id", DECLARATION, declaration, &author, |_, id| {
            id[0] ^= 1
        }),
        record_vector(
            "amendment",
            PROPOSAL,
            amendment(|c| c.governance_structure.statute_quorum_pct = 1),
            &author,
            keep,
        ),
    ]
}

fn amendments() -> Vec<AmendmentVector> {
    let old = to_canonical_bytes(founding());
    let newer = with_unknown_field(&old);
    let mut naming_newer = founding();
    naming_newer.version = 2;
    naming_newer.previous_hash = Some(Hash::of(&newer));
    vec![
        amendment_vector(
            "quorum-and-approval-cut",
            amendment(|c| {
                c.governance_structure.statute_quorum_pct = 1;
                c.amendment_rules.charter_approval_pct = 50;
                c.founding_principles.remove(0);
            }),
            old.clone(),
        ),
        amendment_vector(
            "principles-reordered",
            amendment(|c| c.founding_principles.reverse()),
            old.clone(),
        ),
        amendment_vector(
            "a-letter-that-looks-the-same",
            amendment(|c| c.founding_principles[0] = "Mutual \u{430}id".into()),
            old.clone(),
        ),
        amendment_vector(
            "a-zero-width-space",
            amendment(|c| c.rights_floor[0] = "Anyone may\u{200B} leave".into()),
            old.clone(),
        ),
        amendment_vector(
            "emergency-bars-below-the-floor",
            amendment(|c| {
                c.governance_structure.emergency_threshold_pct = 1;
                c.governance_structure.emergency_quorum_pct = 1;
                c.governance_structure.emergency_declaration_pct = 1;
            }),
            old.clone(),
        ),
        amendment_vector(
            "founders-changed",
            amendment(|c| c.founders.push(address("author"))),
            old.clone(),
        ),
        amendment_vector(
            "a-proposal-with-no-title",
            untitled(amendment(|c| {
                c.governance_structure.statute_quorum_pct = 40
            })),
            old.clone(),
        ),
        amendment_vector(
            "a-value-no-charter-may-hold",
            amendment(|c| c.governance_structure.statute_quorum_pct = 0),
            old.clone(),
        ),
        amendment_vector(
            "nothing-to-list",
            amendment(|c| c.created_at += 1),
            old.clone(),
        ),
        amendment_vector(
            "another-charter",
            amendment(|c| c.governance_structure.statute_quorum_pct = 1),
            to_canonical_bytes(Charter {
                created_at: 999,
                ..founding()
            }),
        ),
        amendment_vector(
            "replaced-charter-with-an-unknown-field",
            proposal(ProposalKind::CharterAmendment {
                new_charter: naming_newer,
            }),
            newer,
        ),
        amendment_vector(
            "not-an-amendment",
            proposal(ProposalKind::Statute),
            old.clone(),
        ),
        amendment_vector("not-a-proposal", b"not cbor".to_vec(), old),
    ]
}

fn build_fixture() -> Fixture {
    Fixture {
        comment: "Governance records in the parts signed_record_open takes, as the station's \
            `signed_record` read answers them, with what it makes of each; and charter \
            amendments with what charter_amendment_open makes of them. Integers are text. \
            Bodies are canonical dCBOR (rrn_crypto::serialize, ADR-0002). Deterministic \
            (blake3 seeds, RFC 8032); regenerate with RRN_REGEN=1."
            .into(),
        records: records(),
        amendments: amendments(),
    }
}

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/cross_platform_governance_records.json")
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
         --test it cross_platform_governance_records, then copy the JSON into the mobile repo"
    );
}

#[test]
fn only_a_record_read_in_full_and_signed_by_its_author_opens() {
    let records = records();
    let outcomes: Vec<(&str, Option<&str>)> = records
        .iter()
        .map(|v| (v.name.as_str(), v.error.as_deref()))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("declaration", None),
            ("ending", None),
            ("declaration-with-an-unknown-field", Some("Malformed")),
            ("ending-with-an-unknown-field", Some("Malformed")),
            ("ending-given-as-a-declaration", Some("Malformed")),
            ("declaration-signed-by-another", Some("SignerNotAuthor")),
            ("changed-signature", Some("BadSignature")),
            ("another-id", Some("IdMismatch")),
            ("amendment", None),
        ]
    );
    let field = |record: usize, name: &str| records[record].opened.as_ref().unwrap()[name].clone();
    assert_eq!(field(0, "community_id"), "commons");
    assert_eq!(field(0, "author"), address("author").to_string());
    assert_eq!(field(0, "reason"), "the river is over the road");
    assert_eq!(field(0, "scope"), "flood");
    assert_eq!(field(0, "duration_secs"), "259200");
    assert_eq!(field(0, "created_at"), "2000");
    assert_eq!(field(1, "declaration_id"), records[0].id_hex);
    assert_eq!(
        field(8, "amends_charter_hash"),
        founding().hash().to_string()
    );
}

#[test]
fn an_amendment_opens_only_against_the_charter_its_author_named() {
    let amendments = amendments();
    let outcomes: Vec<(&str, Option<&str>)> = amendments
        .iter()
        .map(|v| (v.name.as_str(), v.error.as_deref()))
        .collect();
    assert_eq!(
        outcomes,
        [
            ("quorum-and-approval-cut", None),
            ("principles-reordered", None),
            ("a-letter-that-looks-the-same", None),
            ("a-zero-width-space", None),
            ("emergency-bars-below-the-floor", None),
            ("founders-changed", None),
            ("a-proposal-with-no-title", None),
            ("a-value-no-charter-may-hold", None),
            ("nothing-to-list", Some("NothingToShow")),
            ("another-charter", Some("WrongCharter")),
            (
                "replaced-charter-with-an-unknown-field",
                Some("UnreadableCharter")
            ),
            ("not-an-amendment", Some("NotAnAmendment")),
            ("not-a-proposal", Some("Malformed")),
        ]
    );
    let opened = |name: &str| {
        amendments
            .iter()
            .find(|v| v.name == name)
            .and_then(|v| v.opened.clone())
            .unwrap()
    };
    assert_eq!(
        opened("quorum-and-approval-cut")["changes"][1],
        json!({
            "field": "statute_quorum_pct",
            "from": { "Count": "30" },
            "to": { "Count": "1" },
            "effect": "AsWritten",
        })
    );
    assert_eq!(opened("quorum-and-approval-cut")["can_take_effect"], true);
    assert_eq!(opened("founders-changed")["can_take_effect"], false);
    assert_eq!(opened("a-proposal-with-no-title")["can_take_effect"], false);
    assert_eq!(
        opened("a-value-no-charter-may-hold")["can_take_effect"],
        false
    );
}
