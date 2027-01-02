//! What the proposal view says an amendment changes.

use std::time::{Duration, Instant};

use rrn_crypto::keypair::Keypair;
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_governance::charter::{
    create_charter, store_charter, AmendmentRules, Charter, CharterParams, GovernanceStructure,
};
use rrn_governance::proposal::{
    append_proposal, Proposal, ProposalKind, MAX_CHARTER_CLAUSES, MAX_CHARTER_CLAUSE_BYTES,
};
use rrn_identity::address::Address;
use rrn_station::governance_view::proposal_view;
use rrn_station::limits::MAX_MEMBER_RECORD_BYTES;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;
use serde_json::json;

const NOW: i64 = 300 * 86_400;

/// The proposal view of an amendment that applies `edit` to a founding charter.
fn proposal_detail(edit: impl FnOnce(&mut Charter)) -> serde_json::Value {
    let principles = vec!["Mutual aid".into(), "One member, one vote".into()];
    viewed(principles, vec![], edit).detail
}

struct Viewed {
    detail: serde_json::Value,
    /// The size of the record the author signs.
    record_bytes: usize,
    /// How long the view took.
    took: Duration,
}

fn viewed(
    founding_principles: Vec<String>,
    rights_floor: Vec<String>,
    edit: impl FnOnce(&mut Charter),
) -> Viewed {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    let station = Keypair::generate();
    let members = rrn_reputation::testutil::establish_members(&db, &station, 4, NOW);
    let signed = create_charter(
        CharterParams {
            version: 1,
            community_id: "commons".into(),
            founding_principles,
            rights_floor,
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
    let record_bytes = to_canonical_bytes(proposal.clone()).len();
    append_proposal(
        &mut log,
        SignedPayload::sign(proposal, &members[0]),
        &db,
        &station,
        &old,
        NOW,
    )
    .unwrap();

    let start = Instant::now();
    let detail = proposal_view(&db, &id, NOW, &station.public_key(), None)
        .unwrap()
        .unwrap();
    let took = start.elapsed();
    Viewed {
        detail: serde_json::to_value(detail).unwrap(),
        record_bytes,
        took,
    }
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

/// Any member may have the station work this view out, so its cost must stay in
/// step with the size of the amendment. The bound is far above what it takes,
/// and far below what comparing every clause with every other would.
const VIEW_BOUND: Duration = Duration::from_secs(10);

#[test]
fn the_longest_clauses_an_amendment_may_bring_are_viewed_in_time() {
    // A control character is written out at twelve times its own size.
    let clauses = |c: char| {
        let clause = String::from(c).repeat(MAX_CHARTER_CLAUSE_BYTES);
        vec![clause; MAX_CHARTER_CLAUSES]
    };
    let view = viewed(clauses('\u{1}'), clauses('\u{1}'), |c| {
        c.founding_principles = clauses('\u{2}');
        c.rights_floor = clauses('\u{2}');
    });
    assert!(view.record_bytes <= MAX_MEMBER_RECORD_BYTES);
    assert_eq!(rows_without_lineage(&view.detail).len(), 2);
    assert!(view.took < VIEW_BOUND, "{:?}", view.took);
}

/// An amendment may keep as many clauses as the charter it amends holds, so the
/// most clauses a member can submit is what fits in one record.
#[test]
fn the_most_clauses_a_member_can_submit_are_viewed_in_time() {
    let principles: Vec<String> = (0..21_000).map(|i| format!("{i:05}")).collect();
    let view = viewed(principles, vec![], |c| c.founding_principles.reverse());
    assert!(
        view.record_bytes <= MAX_MEMBER_RECORD_BYTES,
        "{}",
        view.record_bytes
    );
    assert!(view.record_bytes > MAX_MEMBER_RECORD_BYTES * 9 / 10);
    assert_eq!(
        rows_without_lineage(&view.detail)[0]["effect"],
        json!({ "kind": "reordered" })
    );
    assert!(view.took < VIEW_BOUND, "{:?}", view.took);
}
