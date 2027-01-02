//! What the proposal view says an amendment changes.

use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_governance::charter::{
    create_charter, store_charter, AmendmentRules, Charter, CharterParams, GovernanceStructure,
};
use rrn_governance::proposal::{append_proposal, Proposal, ProposalKind};
use rrn_identity::address::Address;
use rrn_station::governance_view::proposal_view;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;
use serde_json::json;

const NOW: i64 = 300 * 86_400;

/// The proposal view of an amendment that applies `edit` to a founding charter.
fn proposal_detail(edit: impl FnOnce(&mut Charter)) -> serde_json::Value {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    let station = Keypair::generate();
    let members = rrn_reputation::testutil::establish_members(&db, &station, 4, NOW);
    let signed = create_charter(
        CharterParams {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec!["Mutual aid".into(), "One member, one vote".into()],
            rights_floor: vec![],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            founders: members
                .iter()
                .map(|k| Address::from_public_key(k.public_key()))
                .collect(),
            created_at: NOW,
            previous_hash: None,
        },
        &members,
    )
    .unwrap();
    let old = signed.charter().clone();
    let mut log = AppendLog::new(&db);
    store_charter(&mut log, &db, &station, signed, NOW).unwrap();

    let mut new = old.clone();
    new.version = 2;
    new.previous_hash = Some(old.hash());
    edit(&mut new);
    let proposal = Proposal::new(
        Address::from_public_key(members[0].public_key()),
        "Fix a spelling mistake".into(),
        "Details.".into(),
        ProposalKind::CharterAmendment { new_charter: new },
        NOW,
    )
    .unwrap();
    let id = proposal.proposal_id;
    append_proposal(
        &mut log,
        SignedPayload::sign(proposal, &members[0]),
        &db,
        &station,
        &old,
        NOW,
    )
    .unwrap();

    let detail = proposal_view(&db, &id, NOW, &station.public_key(), None)
        .unwrap()
        .unwrap();
    serde_json::to_value(detail).unwrap()
}

fn rows_without_lineage(detail: &serde_json::Value) -> Vec<serde_json::Value> {
    detail["charter_changes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["field"] != "version" && c["field"] != "previous_hash")
        .cloned()
        .collect()
}

#[test]
fn a_limit_below_what_the_software_enforces_has_no_effect() {
    let detail = proposal_detail(|c| {
        c.governance_structure.emergency_threshold_pct = 1;
        c.governance_structure.emergency_quorum_pct = 1;
    });
    assert_eq!(
        rows_without_lineage(&detail),
        [
            json!({ "field": "emergency_threshold_pct", "from": 67, "to": 1,
                    "effect": { "kind": "no_effect", "in_force": 67 } }),
            json!({ "field": "emergency_quorum_pct", "from": 50, "to": 1,
                    "effect": { "kind": "no_effect", "in_force": 50 } }),
        ]
    );
}

#[test]
fn a_setting_fixed_at_founding_is_listed_as_having_no_effect() {
    let detail = proposal_detail(|c| {
        c.governance_structure.emergency_declaration_pct = 90;
        c.governance_structure.max_consecutive_renewals = 0;
    });
    assert_eq!(
        rows_without_lineage(&detail),
        [
            json!({ "field": "emergency_declaration_pct", "from": 67, "to": 90,
                    "effect": { "kind": "fixed_at_founding" } }),
            json!({ "field": "max_consecutive_renewals", "from": 2, "to": 0,
                    "effect": { "kind": "fixed_at_founding" } }),
        ]
    );
}

#[test]
fn a_reordered_list_is_said_to_be_reordered() {
    let detail = proposal_detail(|c| c.founding_principles.reverse());
    assert_eq!(
        rows_without_lineage(&detail),
        [json!({
            "field": "founding_principles",
            "from": ["Mutual aid", "One member, one vote"],
            "to": ["One member, one vote", "Mutual aid"],
            "effect": { "kind": "reordered" },
        })]
    );
}

#[test]
fn a_letter_that_only_looks_the_same_is_marked() {
    const CYRILLIC_A: char = '\u{430}';
    let detail = proposal_detail(|c| c.founding_principles[0] = format!("Mutual {CYRILLIC_A}id"));
    assert_eq!(
        rows_without_lineage(&detail),
        [json!({
            "field": "founding_principles",
            "from": ["Mutual aid", "One member, one vote"],
            "to": ["Mutual \u{27e8}U+0430\u{27e9}id", "One member, one vote"],
        })]
    );
}

#[test]
fn an_amendment_with_nothing_to_list_says_so() {
    let detail = proposal_detail(|c| c.created_at += 1);
    assert_eq!(detail["charter_changes_unshown"], true);
    assert!(rows_without_lineage(&detail).is_empty());
}
