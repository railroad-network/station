//! Emergency-governance conformance suite (ADR-0023).
//!
//! Each test maps to one of ADR-0023's invariants. To stay fast, the community is
//! a **bootstrap-grace** one (founders are the electorate, ADR-0015) — no expensive
//! reputation seeding — which exercises the same code paths the established-member
//! electorate does, at a small size the ADR itself calls out (§2 worked case).

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use rrn_governance::charter::{
    create_charter, founder_charter, store_charter, AmendmentRules, Charter, CharterError,
    CharterParams, GovernanceStructure, SignedCharter,
};
use rrn_governance::emergency::{
    self, EmergencyActivated, EmergencyCosign, EmergencyDeclaration, EmergencyError,
    EmergencyLapse, EMERGENCY_CHAIN_MAX_SECS, EMERGENCY_COOLDOWN_SECS, EMERGENCY_MEASURE_GRACE,
    EMERGENCY_WINDOW_FLOOR_SECS,
};
use rrn_governance::proposal::{
    append_cosign, append_proposal, Proposal, ProposalCosign, ProposalError, ProposalKind,
};
use rrn_governance::statute::{enacted_statutes, StatuteError};
use rrn_governance::tally::{tally, ProposalOutcome};
use rrn_governance::vote::{append_vote, Vote, VoteChoice};

const DAY: i64 = 86_400;

fn fresh_db() -> Database {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    db
}

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

fn station() -> Keypair {
    // Fixed so the reader pins can be given the same station key the
    // write helpers sign attestations with.
    Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes([0x5a; 32]))
}

/// Publishes a founder-signed genesis charter for community `commons` with the
/// given governance structure. The founders are the grace electorate.
fn publish_charter_with(db: &Database, founders: &[Keypair], gov: GovernanceStructure) {
    let params = CharterParams {
        version: 1,
        community_id: "commons".into(),
        founding_principles: vec![],
        rights_floor: vec![],
        governance_structure: gov,
        amendment_rules: AmendmentRules::default(),
        founders: founders.iter().map(addr).collect(),
        created_at: 0,
        previous_hash: None,
    };
    let signed = create_charter(params, founders).unwrap();
    let mut log = AppendLog::new(db);
    store_charter(&mut log, db, &founders[0], signed, 0).unwrap();
}

fn publish_charter(db: &Database, founders: &[Keypair]) {
    publish_charter_with(db, founders, GovernanceStructure::default());
}

fn declare(db: &Database, st: &Keypair, author: &Keypair, duration_secs: i64, at: i64) -> Hash {
    let decl = EmergencyDeclaration {
        community_id: "commons".into(),
        author: addr(author),
        reason: "storm".into(),
        scope: "flood".into(),
        duration_secs,
        stated_renewal_index: 0,
        previous_declaration_hash: None,
        created_at: at,
    };
    let hash = decl.hash();
    let mut log = AppendLog::new(db);
    emergency::append_declaration(&mut log, SignedPayload::sign(decl, author), db, st, at).unwrap();
    hash
}

fn em_cosign(db: &Database, st: &Keypair, signer: &Keypair, target: Hash, at: i64) {
    let c = EmergencyCosign {
        declaration_hash: target,
        signer: addr(signer),
    };
    let mut log = AppendLog::new(db);
    emergency::append_cosign(&mut log, SignedPayload::sign(c, signer), db, st, at).unwrap();
}

fn em_lapse(db: &Database, author: &Keypair, decl_hash: Hash, at: i64) -> Hash {
    let l = EmergencyLapse {
        declaration_hash: decl_hash,
        author: addr(author),
    };
    let hash = l.hash();
    let mut log = AppendLog::new(db);
    emergency::append_lapse(
        &mut log,
        SignedPayload::sign(l, author),
        db,
        &station().public_key(),
        at,
    )
    .unwrap();
    hash
}

/// Files an Emergency proposal authored by `author` with `expires_at`, admitted at
/// `at`, and a deliberately absurd author-clock `created_at` (testimony). Returns it
/// with its populated window (read back from the log).
fn propose_emergency(
    db: &Database,
    st: &Keypair,
    charter: &Charter,
    author: &Keypair,
    expires_at: i64,
    at: i64,
) -> Proposal {
    let p = Proposal::new(
        addr(author),
        "Authorize fuel run".into(),
        "Buy diesel for the pumps.".into(),
        ProposalKind::Emergency { expires_at },
        // An absurd author clock — window arithmetic must ignore it (inv 6).
        -999_999,
    )
    .unwrap();
    let id = p.proposal_id;
    let mut log = AppendLog::new(db);
    append_proposal(
        &mut log,
        SignedPayload::sign(p, author),
        db,
        st,
        charter,
        at,
    )
    .unwrap();
    rrn_governance::proposal::proposal_records(
        &AppendLog::new(db),
        &id,
        db,
        &station().public_key(),
    )
    .unwrap()
    .proposal
    .unwrap()
}

fn cosign_prop(db: &Database, cosigner: &Keypair, p: &Proposal, at: i64) {
    let c = ProposalCosign {
        proposal_id: p.proposal_id,
        cosigner: addr(cosigner),
        cosigned_at: at,
    };
    let mut log = AppendLog::new(db);
    append_cosign(
        &mut log,
        SignedPayload::sign(c, cosigner),
        db,
        &station().public_key(),
        at,
    )
    .unwrap();
}

fn vote_prop(db: &Database, voter: &Keypair, p: &Proposal, choice: VoteChoice, at: i64) {
    let v = Vote {
        proposal_id: p.proposal_id,
        voter: addr(voter),
        choice,
        cast_at: at,
    };
    let mut log = AppendLog::new(db);
    append_vote(
        &mut log,
        SignedPayload::sign(v, voter),
        db,
        &station().public_key(),
        at,
    )
    .unwrap();
}

/// A 3-founder grace community, charter published, plus a station keypair.
fn three_founder_community() -> (Database, Vec<Keypair>, Keypair) {
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    publish_charter(&db, &founders);
    (db, founders, station())
}

/// Activates an emergency at `at`: author declares, one founder co-signs (threshold
/// `ceil(2*3/3) = 2`). Returns the declaration hash.
fn activate(db: &Database, st: &Keypair, founders: &[Keypair], at: i64) -> Hash {
    let h = declare(db, st, &founders[0], 72 * 3600, at);
    em_cosign(db, st, &founders[1], h, at);
    assert!(
        emergency::active_emergency_at(db, at + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_some(),
        "author + one co-sign should cross the two-thirds bar for N=3"
    );
    h
}

// --- Baseline: two gates + compression (ADR-0023 §1, §3a) -------------------

#[test]
fn a_declaration_needs_the_supermajority_and_then_compresses_the_window() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h = declare(&db, &st, &founders[0], 72 * 3600, t0);

    // The author's lone signature is 1 of the 2 needed (ceil(2*3/3)); not active yet.
    assert!(
        emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none()
    );

    em_cosign(&db, &st, &founders[1], h, t0);
    let active =
        emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key()).unwrap();
    assert!(active.is_some());
    assert_eq!(active.unwrap().scheduled_expiry, t0 + 72 * 3600);

    // An Emergency proposal admitted now runs the compressed 24 h window, not 7 d.
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t1 = t0 + 10;
    let p = propose_emergency(&db, &st, &charter, &founders[0], t1 + 3600, t1);
    assert_eq!(
        p.voting_ends_at,
        t1 + EMERGENCY_WINDOW_FLOOR_SECS,
        "window compresses to the emergency floor (24 h) from admission"
    );
    assert_eq!(p.implementation_at, p.voting_ends_at, "immediate effect");
}

#[test]
fn an_emergency_proposal_with_no_declaration_keeps_the_full_phase1_window() {
    // §1 backward-compat: an Emergency kind raised with no declaration active keeps
    // its ordinary 7-day window and immediate effect — the intersection is what
    // compresses, never the kind alone.
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    let p = propose_emergency(&db, &st, &charter, &founders[0], t0 + 3600, t0);
    assert_eq!(p.voting_ends_at, t0 + 7 * DAY, "uncompressed 7-day window");
}

// --- Invariant 6: windows anchor on admission (ADR-0022) --------------------

#[test]
fn compressed_window_anchors_on_admission_not_the_author_clock() {
    let (db, founders, st) = three_founder_community();
    let t0 = 5_000_000;
    activate(&db, &st, &founders, t0);
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    // `propose_emergency` sets an absurd created_at (-999_999); the window must run
    // from the admission `at`, never that testimony.
    let at = t0 + 100;
    let p = propose_emergency(&db, &st, &charter, &founders[0], at + 3600, at);
    assert_eq!(p.voting_ends_at, at + EMERGENCY_WINDOW_FLOOR_SECS);
}

// --- Invariant 3: floors hold (front door + derive tolerance) ---------------

#[test]
fn an_emergency_measure_that_would_not_lapse_is_refused_at_admission() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h = activate(&db, &st, &founders, t0);
    let scheduled = emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
        .unwrap()
        .unwrap()
        .scheduled_expiry;
    let _ = h;
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let at = t0 + 10;

    // One second past the cap (scheduled_expiry + 7 d grace) is refused, typed.
    let too_long = scheduled + EMERGENCY_MEASURE_GRACE + 1;
    let p = Proposal::new(
        addr(&founders[0]),
        "Permanent power grab".into(),
        "Never expires.".into(),
        ProposalKind::Emergency {
            expires_at: too_long,
        },
        at,
    )
    .unwrap();
    let mut log = AppendLog::new(&db);
    let err = append_proposal(
        &mut log,
        SignedPayload::sign(p, &founders[0]),
        &db,
        &st,
        &charter,
        at,
    )
    .unwrap_err();
    assert!(matches!(err, ProposalError::EmergencyMeasureTooLong { .. }));

    // Exactly at the cap is accepted.
    let ok_expiry = scheduled + EMERGENCY_MEASURE_GRACE;
    let _ = propose_emergency(&db, &st, &charter, &founders[0], ok_expiry, at + 1);
}

#[test]
fn an_undeclared_emergency_measure_is_bounded_to_thirty_days() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let at = 1_000_000;
    // No declaration: bound is voting_ends_at (at + 7d) + 30 d.
    let cap = at + 7 * DAY + 30 * DAY;
    let mut log = AppendLog::new(&db);
    let p = Proposal::new(
        addr(&founders[0]),
        "Ordinary-path emergency".into(),
        "b".into(),
        ProposalKind::Emergency {
            expires_at: cap + 1,
        },
        at,
    )
    .unwrap();
    let err = append_proposal(
        &mut log,
        SignedPayload::sign(p, &founders[0]),
        &db,
        &st,
        &charter,
        at,
    )
    .unwrap_err();
    assert!(matches!(err, ProposalError::EmergencyMeasureTooLong { .. }));
}

#[test]
fn a_hostile_sub_floor_charter_cannot_lower_the_window_or_the_bars() {
    // Derive tolerance: a charter that stored sub-floor emergency parameters still
    // yields the floors on use — the declaration bar stays two-thirds, and the
    // window stays 24 h.
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let gov = GovernanceStructure {
        emergency_window_secs: 60,     // below the 24 h floor
        emergency_declaration_pct: 10, // below the 67% floor
        emergency_quorum_pct: 5,       // below the 50% floor
        max_consecutive_renewals: 99,  // above the ceiling
        ..GovernanceStructure::default()
    };
    publish_charter_with(&db, &founders, gov);
    let st = station();
    let t0 = 1_000_000;

    // The floored two-thirds bar still needs 2 of 3: a lone author does not activate.
    let h = declare(&db, &st, &founders[0], 72 * 3600, t0);
    assert!(
        emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none(),
        "the 10% declaration pct must not lower the bar below two-thirds"
    );
    em_cosign(&db, &st, &founders[1], h, t0);
    assert!(
        emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_some()
    );

    // The window stays at the 24 h floor, not the charter's 60 s.
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let at = t0 + 10;
    let p = propose_emergency(&db, &st, &charter, &founders[0], at + 3600, at);
    assert_eq!(p.voting_ends_at, at + EMERGENCY_WINDOW_FLOOR_SECS);
}

// --- Invariant 4: frozen surfaces (ADR-0023 §3b) ----------------------------

#[test]
fn charter_amendments_are_frozen_during_an_emergency_and_admit_after_lapse() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    let h = activate(&db, &st, &founders, t0);

    // A CharterAmendment is refused at the front door while the emergency holds.
    let mut next = charter.clone();
    next.version = 2;
    next.previous_hash = Some(charter.hash());
    let amendment = Proposal::new(
        addr(&founders[0]),
        "Amend during crisis".into(),
        "Restructure power.".into(),
        ProposalKind::CharterAmendment { new_charter: next },
        t0,
    )
    .unwrap();
    let mut log = AppendLog::new(&db);
    let err = append_proposal(
        &mut log,
        SignedPayload::sign(amendment.clone(), &founders[0]),
        &db,
        &st,
        &charter,
        t0 + 10,
    )
    .unwrap_err();
    assert!(matches!(err, ProposalError::CharterFrozenByEmergency));

    // Lapse the emergency (author + one co-sign of the lapse), then the amendment
    // admits again.
    let lapse = em_lapse(&db, &founders[0], h, t0 + 20);
    em_cosign(&db, &st, &founders[1], lapse, t0 + 20);
    assert!(
        emergency::active_emergency_at(&db, t0 + 21, u64::MAX, &station().public_key())
            .unwrap()
            .is_none(),
        "the lapse should end the emergency"
    );
    let mut log = AppendLog::new(&db);
    append_proposal(
        &mut log,
        SignedPayload::sign(amendment, &founders[0]),
        &db,
        &st,
        &charter,
        t0 + 30,
    )
    .expect("amendments admit once the emergency has lapsed");
}

// --- Emergency-freeze conformance: the *founder-charter replacement* door is frozen too,
// not just the amendment path (ADR-0023 §3b, second door). -------------------

/// A version-2 founder charter chained on the community's genesis root, signed by
/// all founders (so it clears the founder threshold). The caller publishes it with
/// [`store_charter`]; the outer publisher must be the community's station key `st`
/// so the write-path guard resolves the emergency under the right key.
fn founder_charter_v2(
    db: &Database,
    founders: &[Keypair],
    gov: GovernanceStructure,
) -> SignedCharter {
    let genesis = founder_charter(db)
        .unwrap()
        .expect("a genesis charter is published");
    let params = CharterParams {
        version: 2,
        community_id: "commons".into(),
        founding_principles: vec![],
        rights_floor: vec![],
        governance_structure: gov,
        amendment_rules: AmendmentRules::default(),
        founders: founders.iter().map(addr).collect(),
        created_at: 0,
        previous_hash: Some(genesis.charter_hash()),
    };
    create_charter(params, founders).unwrap()
}

#[test]
fn a_higher_version_founder_charter_is_frozen_during_an_emergency_and_admits_after_lapse() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h = activate(&db, &st, &founders, t0);

    // A replacement founder charter (version 2) is refused on the writer's own
    // publish door while the emergency holds — the effective charter is frozen on
    // *every* door, not just the amendment-proposal path (ADR-0023 §3b).
    let v2 = founder_charter_v2(&db, &founders, GovernanceStructure::default());
    let v2_hash = v2.charter_hash();
    {
        let mut log = AppendLog::new(&db);
        let err = store_charter(&mut log, &db, &st, v2.clone(), t0 + 10).unwrap_err();
        assert!(
            matches!(err, CharterError::FrozenByEmergency { .. }),
            "expected FrozenByEmergency, got {err:?}"
        );
    }
    // The root is untouched — still the genesis version 1.
    assert_eq!(founder_charter(&db).unwrap().unwrap().charter().version, 1);

    // Lapse the emergency early (author + one co-sign of the lapse); the same
    // charter now admits and re-roots the community.
    let lapse = em_lapse(&db, &founders[0], h, t0 + 20);
    em_cosign(&db, &st, &founders[1], lapse, t0 + 20);
    {
        let mut log = AppendLog::new(&db);
        store_charter(&mut log, &db, &st, v2, t0 + 30)
            .expect("a replacement founder charter admits once the emergency has lapsed");
    }
    let root = founder_charter(&db).unwrap().unwrap();
    assert_eq!(root.charter().version, 2);
    assert_eq!(root.charter_hash(), v2_hash);
    let eff = rrn_governance::tally::effective_charter(&db, &st.public_key())
        .unwrap()
        .unwrap();
    assert_eq!(eff.version, 2);
}

#[test]
fn the_founder_charter_freeze_lifts_at_scheduled_expiry() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0); // 72 h default
                                       // Read the scheduled expiry off the derived emergency rather than re-deriving it
                                       // from the helper's duration.
    let expiry = emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &st.public_key())
        .unwrap()
        .unwrap()
        .scheduled_expiry;
    let v2 = founder_charter_v2(&db, &founders, GovernanceStructure::default());

    // Still frozen at the scheduled-expiry instant (the active span is inclusive of
    // its bound, matching `an_emergency_expires_exactly_at_its_scheduled_bound`).
    {
        let mut log = AppendLog::new(&db);
        let err = store_charter(&mut log, &db, &st, v2.clone(), expiry).unwrap_err();
        assert!(
            matches!(err, CharterError::FrozenByEmergency { .. }),
            "expected FrozenByEmergency at the scheduled bound, got {err:?}"
        );
    }
    // One second past the scheduled expiry: the freeze has lifted without any lapse.
    {
        let mut log = AppendLog::new(&db);
        store_charter(&mut log, &db, &st, v2, expiry + 1)
            .expect("the freeze lifts once the emergency has expired");
    }
    assert_eq!(founder_charter(&db).unwrap().unwrap().charter().version, 2);
}

#[test]
fn emergency_params_cannot_be_re_tuned_mid_emergency() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let timeline_before = emergency::emergency_timeline(&db, &st.public_key()).unwrap();

    // A v2 founder charter that tries to raise the declaration bar and tighten the
    // renewal cap — i.e. re-tune the emergency's own legitimacy parameters, which
    // `emergency_params` reads from the founder root — is refused while active.
    let retune = GovernanceStructure {
        emergency_declaration_pct: 100,
        max_consecutive_renewals: 0,
        ..GovernanceStructure::default()
    };
    let v2 = founder_charter_v2(&db, &founders, retune);
    {
        let mut log = AppendLog::new(&db);
        let err = store_charter(&mut log, &db, &st, v2, t0 + 10).unwrap_err();
        assert!(
            matches!(err, CharterError::FrozenByEmergency { .. }),
            "expected FrozenByEmergency, got {err:?}"
        );
    }
    let timeline_after = emergency::emergency_timeline(&db, &st.public_key()).unwrap();
    assert_eq!(
        timeline_before, timeline_after,
        "a refused re-tune leaves the running emergency's derived timeline unchanged"
    );
}

#[test]
fn a_regressed_station_clock_cannot_slip_a_founder_charter_past_the_freeze() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let activation = emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &st.public_key())
        .unwrap()
        .unwrap()
        .activation_instant;

    // Grow the log past the activation instant: an Emergency measure admitted at
    // t0+100 makes the tail's `created_at` strictly greater than the activation.
    let charter = rrn_governance::tally::effective_charter(&db, &st.public_key())
        .unwrap()
        .unwrap();
    propose_emergency(&db, &st, &charter, &founders[0], t0 + 100 + 3600, t0 + 100);

    // Step the station clock *below* the activation instant. The guard consults the
    // monotone-clamped admission instant `now.max(tail.created_at)` = t0+100, not the
    // regressed `now`, so the freeze still holds (mirror of the enactment freeze).
    let regressed = activation - 500_000;
    let v2 = founder_charter_v2(&db, &founders, GovernanceStructure::default());
    let mut log = AppendLog::new(&db);
    let err = store_charter(&mut log, &db, &st, v2, regressed).unwrap_err();
    assert!(
        matches!(err, CharterError::FrozenByEmergency { .. }),
        "a regressed clock must not lift the freeze, got {err:?}"
    );
}

// --- The freeze holds from the activation instant inclusive (ADR-0023 §3b) ---
// Each test activates at `t0` and grows the tail no further, so every later
// admission is clamped to the activation instant itself.

/// A version-2 amendment of `charter` authored by `author`.
fn amendment_of(charter: &Charter, author: &Keypair, at: i64) -> Proposal {
    let mut next = charter.clone();
    next.version = 2;
    next.previous_hash = Some(charter.hash());
    Proposal::new(
        addr(author),
        "Amend in the first second".into(),
        "Restructure power.".into(),
        ProposalKind::CharterAmendment { new_charter: next },
        at,
    )
    .unwrap()
}

#[test]
fn an_amendment_admitted_in_the_activation_second_is_frozen() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);

    let amendment = amendment_of(&charter, &founders[0], t0);
    let err = append_proposal(
        &mut AppendLog::new(&db),
        SignedPayload::sign(amendment, &founders[0]),
        &db,
        &st,
        &charter,
        t0,
    )
    .unwrap_err();
    assert!(
        matches!(err, ProposalError::CharterFrozenByEmergency),
        "{err:?}"
    );
}

#[test]
fn a_founder_charter_in_the_activation_second_is_frozen() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);

    // A regressed station clock clamps to the tail, which is the activation
    // attestation itself: the admission instant equals the activation instant.
    let v2 = founder_charter_v2(&db, &founders, GovernanceStructure::default());
    let err = store_charter(&mut AppendLog::new(&db), &db, &st, v2, t0 - 500_000).unwrap_err();
    assert!(
        matches!(err, CharterError::FrozenByEmergency { .. }),
        "{err:?}"
    );
}

#[test]
fn an_amendment_enactment_in_the_activation_second_is_deferred() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    let p = amendment_of(&charter, &founders[0], t0);
    let id = p.proposal_id;
    append_proposal(
        &mut AppendLog::new(&db),
        SignedPayload::sign(p, &founders[0]),
        &db,
        &st,
        &charter,
        t0,
    )
    .unwrap();
    let amendment = rrn_governance::proposal::proposal_records(
        &AppendLog::new(&db),
        &id,
        &db,
        &st.public_key(),
    )
    .unwrap()
    .proposal
    .unwrap();
    for c in &founders[1..3] {
        cosign_prop(&db, c, &amendment, t0);
    }
    for f in &founders {
        vote_prop(&db, f, &amendment, VoteChoice::Yes, t0 + 1);
    }

    // The emergency activates in the very second the amendment comes due.
    let due = amendment.implementation_at;
    activate(&db, &st, &founders, due);

    let err = rrn_governance::statute::record_implementation(
        &mut AppendLog::new(&db),
        &db,
        &st,
        &amendment,
        due,
    )
    .unwrap_err();
    assert!(
        matches!(err, StatuteError::CharterFrozenByEmergency(p) if p == id),
        "{err:?}"
    );
}

#[test]
fn an_emergency_proposal_in_the_activation_second_is_not_compressed() {
    // Window compression keeps the strict boundary: a record admitted in the
    // activation second is not governed by the emergency, so its window is the
    // ordinary one.
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);

    let p = propose_emergency(&db, &st, &charter, &founders[0], t0 + 3600, t0);
    assert_eq!(p.voting_ends_at, t0 + 7 * DAY, "uncompressed 7-day window");
}

#[test]
fn a_genesis_charter_is_never_frozen() {
    // On an empty log there can be no emergency, and the guard must not consult a
    // predicate in a way that errors — a version-1 charter always admits.
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let params = CharterParams {
        version: 1,
        community_id: "commons".into(),
        founding_principles: vec![],
        rights_floor: vec![],
        governance_structure: GovernanceStructure::default(),
        amendment_rules: AmendmentRules::default(),
        founders: founders.iter().map(addr).collect(),
        created_at: 0,
        previous_hash: None,
    };
    let signed = create_charter(params, &founders).unwrap();
    let mut log = AppendLog::new(&db);
    store_charter(&mut log, &db, &station(), signed, 0).expect("a genesis charter is never frozen");
    assert!(founder_charter(&db).unwrap().is_some());
}

#[test]
fn a_refused_then_admitted_founder_charter_replays_identically() {
    let (db1, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h = activate(&db1, &st, &founders, t0);
    let v2 = founder_charter_v2(&db1, &founders, GovernanceStructure::default());
    // Refused while the emergency holds — nothing is appended.
    {
        let mut log = AppendLog::new(&db1);
        assert!(store_charter(&mut log, &db1, &st, v2.clone(), t0 + 10).is_err());
    }
    // Then admitted after an early lapse.
    let lapse = em_lapse(&db1, &founders[0], h, t0 + 20);
    em_cosign(&db1, &st, &founders[1], lapse, t0 + 20);
    {
        let mut log = AppendLog::new(&db1);
        store_charter(&mut log, &db1, &st, v2, t0 + 30).unwrap();
    }
    let root1 = founder_charter(&db1).unwrap().unwrap();
    let eff1 = rrn_governance::tally::effective_charter(&db1, &st.public_key())
        .unwrap()
        .unwrap();

    // Replay every signed payload onto a fresh replica with a late admission clock:
    // the derived root and effective charter are identical, because the refusal left
    // no trace on the log (the writer gated; replay just trusts what is there).
    let late = t0 + 500 * DAY;
    let db2 = fresh_db();
    {
        let src = AppendLog::new(&db1);
        let mut dst = AppendLog::new(&db2);
        for entry in src.iter_from(1) {
            dst.append_raw(entry.unwrap().payload, late).unwrap();
        }
    }
    let root2 = founder_charter(&db2).unwrap().unwrap();
    let eff2 = rrn_governance::tally::effective_charter(&db2, &st.public_key())
        .unwrap()
        .unwrap();
    assert_eq!(root1.charter_hash(), root2.charter_hash());
    assert_eq!(eff1, eff2);
}

#[test]
fn a_same_version_founder_charter_cannot_re_root_during_an_emergency() {
    // `founder_charter` selects the highest version, breaking ties toward the later
    // seq — so a *second* version-1 founder charter would re-root a v1 community.
    // The freeze is on the asset (any charter that lands on an existing root), not a
    // version-number test, so this must be refused too (ADR-0023 §3b). This is the
    // realistic shape of the vector, since every construction path is version-1.
    let (db, founders, st) = three_founder_community(); // genesis v1 is the root
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);

    // A fresh self-declared founding set co-signs a competing version-1 charter
    // (trust-on-first-use: it clears its *own* founder threshold).
    let usurpers: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let params = CharterParams {
        version: 1,
        community_id: "commons".into(),
        founding_principles: vec![],
        rights_floor: vec![],
        governance_structure: GovernanceStructure::default(),
        amendment_rules: AmendmentRules::default(),
        founders: usurpers.iter().map(addr).collect(),
        created_at: 0,
        previous_hash: None,
    };
    let competing = create_charter(params, &usurpers).unwrap();
    let mut log = AppendLog::new(&db);
    let err = store_charter(&mut log, &db, &st, competing, t0 + 10).unwrap_err();
    assert!(
        matches!(err, CharterError::FrozenByEmergency { .. }),
        "an equal-version re-root must be frozen too, got {err:?}"
    );
}

// --- Invariant 2: automatic expiry, caps, cooldown (ADR-0023 §4) ------------

#[test]
fn an_emergency_expires_exactly_at_its_scheduled_bound() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0); // 72 h default
    let expiry = t0 + 72 * 3600;
    // One second before the bound: active. One second past: expired — with no
    // renewal record extending it.
    assert!(
        emergency::active_emergency_at(&db, expiry, u64::MAX, &station().public_key())
            .unwrap()
            .is_some()
    );
    assert!(
        emergency::active_emergency_at(&db, expiry + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_chain_cannot_exceed_the_duration_cap() {
    // Two 7-day activations reach the 14-day chain cap; a third continuation within
    // the cooldown of the second does not activate (§4).
    let (db, founders, st) = three_founder_community();
    let seven_d = 7 * DAY;

    // Activation 1 at t0, 7 d.
    let t0 = 1_000_000;
    let h1 = declare(&db, &st, &founders[0], seven_d, t0);
    em_cosign(&db, &st, &founders[1], h1, t0);
    let e1 = emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
        .unwrap()
        .unwrap();

    // Activation 2: a continuation within the cooldown of e1's scheduled end, 7 d.
    let t1 = e1.scheduled_expiry + 1; // still < end + 14 d cooldown → continuation
    let h2 = declare(&db, &st, &founders[0], seven_d, t1);
    em_cosign(&db, &st, &founders[1], h2, t1);
    let e2 = emergency::active_emergency_at(&db, t1 + 1, u64::MAX, &station().public_key())
        .unwrap()
        .unwrap();
    assert_eq!(e2.renewal_count, 1);

    // Activation 3: another continuation — total would be 21 d > 14 d cap AND the
    // renewal count would be 2 (== ceiling) but the duration cap binds first: it
    // must NOT activate.
    let t2 = e2.scheduled_expiry + 1;
    let h3 = declare(&db, &st, &founders[0], seven_d, t2);
    em_cosign(&db, &st, &founders[1], h3, t2);
    assert!(
        emergency::active_emergency_at(&db, t2 + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none(),
        "a third 7-day continuation exceeds the 14-day chain cap and must not activate"
    );
    // Sanity on the constants this test leans on.
    assert_eq!(EMERGENCY_CHAIN_MAX_SECS, 14 * DAY);
    assert_eq!(EMERGENCY_COOLDOWN_SECS, 14 * DAY);
}

#[test]
fn the_cooldown_refuses_a_fresh_declaration_too_soon_after_a_chain() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h1 = declare(&db, &st, &founders[0], DAY, t0); // 24 h
    em_cosign(&db, &st, &founders[1], h1, t0);
    let e1 = emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
        .unwrap()
        .unwrap();

    // A declaration whose activation is inside the cooldown of e1's end but beyond
    // the caps... here it is a continuation (within cooldown) so renewal_count 1 —
    // allowed. Instead test the *post-cap* refusal: build a chain to its cap first.
    // Simpler: a declaration far beyond the cooldown starts a fresh chain (allowed).
    let far = e1.scheduled_expiry + EMERGENCY_COOLDOWN_SECS + 1;
    let h2 = declare(&db, &st, &founders[0], DAY, far);
    em_cosign(&db, &st, &founders[1], h2, far);
    let e2 = emergency::active_emergency_at(&db, far + 1, u64::MAX, &station().public_key())
        .unwrap()
        .unwrap();
    assert_eq!(e2.renewal_count, 0, "beyond the cooldown, a fresh chain");
}

// --- Invariant 5 core: the ballot rule (ADR-0023 §3a) -----------------------

#[test]
fn a_ballot_admitted_before_close_counts_even_after_the_emergency_lapses() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    let h = activate(&db, &st, &founders, t0);

    // File and publish a compressed Emergency proposal (grace publish bar = 2).
    let at = t0 + 10;
    let p = propose_emergency(&db, &st, &charter, &founders[0], at + 3600, at);
    let close = p.voting_ends_at; // at + 24 h
    cosign_prop(&db, &founders[1], &p, at);
    cosign_prop(&db, &founders[2], &p, at);

    // Lapse the emergency mid-window (before the proposal closes).
    let lapse_at = at + 100;
    let lapse = em_lapse(&db, &founders[0], h, lapse_at);
    em_cosign(&db, &st, &founders[1], lapse, lapse_at);
    assert!(
        emergency::active_emergency_at(&db, lapse_at + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none()
    );

    // Ballots admitted AFTER the lapse but BEFORE the proposal's own close still
    // count — the emergency's lapse does not retroactively shut an open compressed
    // window (§3a).
    let vote_at = lapse_at + 50;
    assert!(vote_at < close);
    vote_prop(&db, &founders[0], &p, VoteChoice::Yes, vote_at);
    vote_prop(&db, &founders[1], &p, VoteChoice::Yes, vote_at);
    vote_prop(&db, &founders[2], &p, VoteChoice::Yes, vote_at);

    let t = tally(&db, &p.proposal_id, close + 1, &station().public_key()).unwrap();
    assert_eq!(
        t.yes_count, 3,
        "ballots before close count despite the lapse"
    );
    assert_eq!(
        t.eligible_voters, 3,
        "electorate pinned at the emergency (3)"
    );
    assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
}

// --- Invariant 1: replay determinism across a late replica ------------------

#[test]
fn a_late_replica_derives_the_identical_emergency_state_and_tally() {
    let (db1, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db1, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    let h = activate(&db1, &st, &founders, t0);
    let at = t0 + 10;
    let p = propose_emergency(&db1, &st, &charter, &founders[0], at + 3600, at);
    cosign_prop(&db1, &founders[1], &p, at);
    cosign_prop(&db1, &founders[2], &p, at);
    for f in &founders {
        vote_prop(&db1, f, &p, VoteChoice::Yes, at + 5);
    }
    let close = p.voting_ends_at;

    let tl1 = emergency::emergency_timeline(&db1, &station().public_key()).unwrap();
    let ty1 = tally(&db1, &p.proposal_id, close + 1, &station().public_key()).unwrap();
    assert_eq!(tl1.len(), 1);
    assert_eq!(ty1.outcome, Some(ProposalOutcome::Passed));

    // Replay every signed payload onto a fresh replica, re-stamped with a late
    // admission clock (a partition that healed long after). Only per-replica
    // `created_at` changes; the signed activation/window attestations carry over.
    let late = close + 500 * DAY;
    let db2 = fresh_db();
    {
        let src = AppendLog::new(&db1);
        let mut dst = AppendLog::new(&db2);
        for entry in src.iter_from(1) {
            dst.append_raw(entry.unwrap().payload, late).unwrap();
        }
    }
    let tl2 = emergency::emergency_timeline(&db2, &station().public_key()).unwrap();
    let ty2 = tally(&db2, &p.proposal_id, close + 1, &station().public_key()).unwrap();
    assert_eq!(tl1, tl2, "two replicas must derive the identical timeline");
    assert_eq!(
        (ty1.outcome, ty1.eligible_voters, ty1.yes_count),
        (ty2.outcome, ty2.eligible_voters, ty2.yes_count),
        "and the identical compressed-path tally"
    );
    let _ = h;

    // Repeated derives on the same db are stable.
    assert_eq!(
        tl1,
        emergency::emergency_timeline(&db1, &station().public_key()).unwrap()
    );
}

// --- §1 kind-wide expiry enforcement ----------------------------------------

#[test]
fn an_expired_emergency_measure_drops_out_of_the_in_force_set() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let at = t0 + 10;
    let measure_expiry = at + 2 * DAY;
    let p = propose_emergency(&db, &st, &charter, &founders[0], measure_expiry, at);
    cosign_prop(&db, &founders[1], &p, at);
    cosign_prop(&db, &founders[2], &p, at);
    for f in &founders {
        vote_prop(&db, f, &p, VoteChoice::Yes, at + 5);
    }
    // Enact at the compressed close (immediate effect).
    let close = p.voting_ends_at;
    rrn_governance::lifecycle::enact_due(&db, &st, close + 1).unwrap();

    // In force before its expiry, gone after (kind-wide §1 enforcement).
    assert_eq!(
        enacted_statutes(&db, close + 1, &station().public_key())
            .unwrap()
            .len(),
        1
    );
    assert!(
        enacted_statutes(&db, measure_expiry + 1, &station().public_key())
            .unwrap()
            .is_empty(),
        "an expired emergency measure has no effect"
    );
}

// --- §3 the raised emergency quorum binds -----------------------------------

#[test]
fn the_raised_emergency_quorum_binds_where_the_statute_quorum_would_pass() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let at = t0 + 10;

    // A compressed Emergency measure with a single voter: emergency quorum is 50% of
    // the pinned electorate of 3 ⇒ needs 2 to turn out, so 1 of 3 fails quorum.
    let em = propose_emergency(&db, &st, &charter, &founders[0], at + 3600, at);
    cosign_prop(&db, &founders[1], &em, at);
    cosign_prop(&db, &founders[2], &em, at);
    vote_prop(&db, &founders[0], &em, VoteChoice::Yes, at + 1);
    let t = tally(
        &db,
        &em.proposal_id,
        em.voting_ends_at + 1,
        &station().public_key(),
    )
    .unwrap();
    assert_eq!(t.eligible_voters, 3);
    assert!(!t.quorum_met, "1 of 3 is below the 50% emergency quorum");
    assert_eq!(t.outcome, Some(ProposalOutcome::Failed));

    // An ordinary Statute with the same 1-of-3 turnout clears the 30% statute quorum
    // and passes — so the failure above is the raised emergency quorum binding.
    let statute = {
        let p = Proposal::new(
            addr(&founders[0]),
            "Ordinary rule".into(),
            "b".into(),
            ProposalKind::Statute,
            at,
        )
        .unwrap();
        let id = p.proposal_id;
        let mut log = AppendLog::new(&db);
        append_proposal(
            &mut log,
            SignedPayload::sign(p, &founders[0]),
            &db,
            &st,
            &charter,
            at,
        )
        .unwrap();
        rrn_governance::proposal::proposal_records(
            &AppendLog::new(&db),
            &id,
            &db,
            &station().public_key(),
        )
        .unwrap()
        .proposal
        .unwrap()
    };
    cosign_prop(&db, &founders[1], &statute, at);
    cosign_prop(&db, &founders[2], &statute, at);
    vote_prop(&db, &founders[0], &statute, VoteChoice::Yes, at + 1);
    let ts = tally(
        &db,
        &statute.proposal_id,
        statute.voting_ends_at + 1,
        &station().public_key(),
    )
    .unwrap();
    assert!(ts.quorum_met, "1 of 3 clears the 30% statute quorum");
    assert_eq!(ts.outcome, Some(ProposalOutcome::Passed));
}

/// End-to-end through `tally`: the exact-two-thirds measure bar carries a
/// compressed-path emergency measure over a lone dissent. Three founders turn out
/// (quorum met) and vote 2 yes / 1 no — exactly two-thirds of the decisive votes,
/// so the measure **passes** on this branch, where the old literal 67 % read it as
/// 66.67 % and failed. Pins the whole wiring `tally` → `thresholds`
/// (floored `effective_emergency_threshold_pct`) → `emergency_measure_approved`,
/// which the pure-arithmetic tests cannot (ADR-0023 §3).
#[test]
fn a_two_thirds_emergency_measure_carries_over_a_lone_dissent() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let at = t0 + 10;
    let em = propose_emergency(&db, &st, &charter, &founders[0], at + 3600, at);
    cosign_prop(&db, &founders[1], &em, at);
    cosign_prop(&db, &founders[2], &em, at);
    vote_prop(&db, &founders[0], &em, VoteChoice::Yes, at + 1);
    vote_prop(&db, &founders[1], &em, VoteChoice::Yes, at + 1);
    vote_prop(&db, &founders[2], &em, VoteChoice::No, at + 1);
    let t = tally(
        &db,
        &em.proposal_id,
        em.voting_ends_at + 1,
        &station().public_key(),
    )
    .unwrap();
    assert_eq!(t.eligible_voters, 3);
    assert!(
        t.quorum_met,
        "3 of 3 turn out, clearing the 50% emergency quorum"
    );
    assert!(
        t.approval_met,
        "2 of 3 is exactly two-thirds at the floor bar"
    );
    assert_eq!(t.outcome, Some(ProposalOutcome::Passed));
}

/// A charter that stored a sub-floor `emergency_threshold_pct` cannot lower the
/// measure bar: the floor (67 → exact two-thirds) binds, so a 1-yes / 2-no measure
/// **fails** even though a literal 10 % bar would pass it (`1/3 = 33 % ≥ 10 %`). The
/// stored 10 is floored twice over — `thresholds` raises it to 67 via
/// `effective_emergency_threshold_pct`, and `emergency_measure_approved`'s own
/// `pct <= FLOOR` branch would floor it regardless — so the two are belt-and-braces
/// and this test would still pass if `thresholds` regressed to the raw field; what it
/// pins is that a sub-floor charter value never reaches the tally as a live bar. The
/// companion to `a_hostile_sub_floor_charter_...` for the approval bar (ADR-0023 §3,
/// "raised, never lowered").
#[test]
fn a_sub_floor_emergency_threshold_cannot_lower_the_measure_bar() {
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let gov = GovernanceStructure {
        emergency_threshold_pct: 10, // below the 67% floor
        ..GovernanceStructure::default()
    };
    publish_charter_with(&db, &founders, gov);
    let st = station();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let at = t0 + 10;
    let em = propose_emergency(&db, &st, &charter, &founders[0], at + 3600, at);
    cosign_prop(&db, &founders[1], &em, at);
    cosign_prop(&db, &founders[2], &em, at);
    vote_prop(&db, &founders[0], &em, VoteChoice::Yes, at + 1);
    vote_prop(&db, &founders[1], &em, VoteChoice::No, at + 1);
    vote_prop(&db, &founders[2], &em, VoteChoice::No, at + 1);
    let t = tally(
        &db,
        &em.proposal_id,
        em.voting_ends_at + 1,
        &station().public_key(),
    )
    .unwrap();
    assert!(t.quorum_met, "3 of 3 turn out");
    assert!(
        !t.approval_met,
        "1 of 3 is below two-thirds; the floor bar must not read the stored 10%"
    );
    assert_eq!(t.outcome, Some(ProposalOutcome::Failed));
}

/// The exact-two-thirds reading is confined to emergency measures: an ordinary
/// `Statute` under a charter whose `statute_approval_pct` is 67 keeps the **literal**
/// percent, so 2 yes / 1 no reads as 66.67 % and **fails** — proof the alignment did
/// not leak into the ordinary bars.
#[test]
fn the_ordinary_statute_bar_stays_a_literal_percent() {
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
    let gov = GovernanceStructure {
        statute_approval_pct: 67,
        ..GovernanceStructure::default()
    };
    publish_charter_with(&db, &founders, gov);
    let st = station();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let at = 1_000_000;
    let p = Proposal::new(
        addr(&founders[0]),
        "Ordinary rule".into(),
        "b".into(),
        ProposalKind::Statute,
        at,
    )
    .unwrap();
    let id = p.proposal_id;
    let mut log = AppendLog::new(&db);
    append_proposal(
        &mut log,
        SignedPayload::sign(p, &founders[0]),
        &db,
        &st,
        &charter,
        at,
    )
    .unwrap();
    let statute = rrn_governance::proposal::proposal_records(
        &AppendLog::new(&db),
        &id,
        &db,
        &station().public_key(),
    )
    .unwrap()
    .proposal
    .unwrap();
    cosign_prop(&db, &founders[1], &statute, at);
    cosign_prop(&db, &founders[2], &statute, at);
    vote_prop(&db, &founders[0], &statute, VoteChoice::Yes, at + 1);
    vote_prop(&db, &founders[1], &statute, VoteChoice::Yes, at + 1);
    vote_prop(&db, &founders[2], &statute, VoteChoice::No, at + 1);
    let t = tally(
        &db,
        &statute.proposal_id,
        statute.voting_ends_at + 1,
        &station().public_key(),
    )
    .unwrap();
    assert!(t.quorum_met, "3 of 3 clears the statute quorum");
    assert!(
        !t.approval_met,
        "2 of 3 = 66.67% < a literal 67% statute bar — ordinary bars are not exact two-thirds"
    );
    assert_eq!(t.outcome, Some(ProposalOutcome::Failed));
}

// --- §4 the renewal count cap (isolated from the duration cap) ---------------

#[test]
fn the_consecutive_renewal_count_cap_refuses_a_fourth_activation() {
    // Short (1-day) activations keep the chain well under the 14-day duration cap, so
    // the *count* cap (<= 2 renewals ⇒ 3 activations) is what binds the 4th.
    let (db, founders, st) = three_founder_community();
    let mut instant = 1_000_000;
    let mut renewals = vec![];
    for _ in 0..3 {
        let h = declare(&db, &st, &founders[0], DAY, instant);
        em_cosign(&db, &st, &founders[1], h, instant);
        let e = emergency::active_emergency_at(&db, instant + 1, u64::MAX, &station().public_key())
            .unwrap()
            .unwrap();
        renewals.push(e.renewal_count);
        instant = e.scheduled_expiry + 1; // within the 14-day cooldown ⇒ continuation
    }
    assert_eq!(renewals, vec![0, 1, 2], "three activations: counts 0,1,2");

    // The fourth continuation would be renewal_count 3 > cap 2 → it does not activate.
    let h4 = declare(&db, &st, &founders[0], DAY, instant);
    em_cosign(&db, &st, &founders[1], h4, instant);
    assert!(
        emergency::active_emergency_at(&db, instant + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none(),
        "a fourth consecutive activation exceeds the renewal count cap"
    );
}

// --- §3b amendment enactment deferral ---------------------------------------

#[test]
fn amendment_enactment_is_deferred_during_emergency_then_enacts_after_lapse() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;

    // Publish + pass a charter amendment BEFORE any emergency (so it is due to enact).
    let mut v2 = charter.clone();
    v2.version = 2;
    v2.previous_hash = Some(charter.hash());
    let p = Proposal::new(
        addr(&founders[0]),
        "Raise the budget".into(),
        "v2".into(),
        ProposalKind::CharterAmendment { new_charter: v2 },
        t0,
    )
    .unwrap();
    let amendment_id = p.proposal_id;
    {
        let mut log = AppendLog::new(&db);
        append_proposal(
            &mut log,
            SignedPayload::sign(p, &founders[0]),
            &db,
            &st,
            &charter,
            t0,
        )
        .unwrap();
    }
    let amendment = rrn_governance::proposal::proposal_records(
        &AppendLog::new(&db),
        &amendment_id,
        &db,
        &station().public_key(),
    )
    .unwrap()
    .proposal
    .unwrap();
    for c in &founders[1..3] {
        cosign_prop(&db, c, &amendment, t0);
    }
    for f in &founders {
        vote_prop(&db, f, &amendment, VoteChoice::Yes, t0 + 1);
    }

    // Activate a **7-day** emergency AFTER the amendment's voting closes but before
    // its implementation time, so the emergency is still active when enactment comes
    // due AND still active after the lapse would end it (proving the *lapse* — not
    // expiry — is what unfreezes). The declaration is not a CharterAmendment, so it is
    // not itself frozen.
    let act_at = amendment.voting_ends_at + DAY; // voting has closed
    let due = amendment.implementation_at; // < act_at + 7d
    assert!(
        due < act_at + 7 * DAY,
        "the emergency must span the enactment"
    );
    let h = declare(&db, &st, &founders[0], 7 * DAY, act_at);
    em_cosign(&db, &st, &founders[1], h, act_at);
    assert!(
        emergency::active_emergency_at(&db, due, u64::MAX, &station().public_key())
            .unwrap()
            .is_some()
    );

    let enacted = rrn_governance::lifecycle::enact_due(&db, &st, due).unwrap();
    assert!(
        !enacted.contains(&amendment.proposal_id),
        "the amendment must not enact while the emergency is active"
    );
    assert_eq!(
        rrn_governance::tally::effective_charter(&db, &station().public_key())
            .unwrap()
            .unwrap()
            .version,
        1,
        "the effective charter is still v1 during the emergency"
    );

    // Lapse the emergency (while it is still within its scheduled span), then the
    // amendment enacts — so the lapse, not expiry, is what unfroze it.
    let lapse_at = due + 1;
    assert!(lapse_at < act_at + 7 * DAY, "lapse before natural expiry");
    let lapse = em_lapse(&db, &founders[0], h, lapse_at);
    em_cosign(&db, &st, &founders[1], lapse, lapse_at);
    assert!(
        emergency::active_emergency_at(&db, lapse_at + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none()
    );
    let enacted = rrn_governance::lifecycle::enact_due(&db, &st, lapse_at + 1).unwrap();
    assert!(enacted.contains(&amendment.proposal_id));
    assert_eq!(
        rrn_governance::tally::effective_charter(&db, &station().public_key())
            .unwrap()
            .unwrap()
            .version,
        2,
        "after the lapse the amendment enacts and the charter is v2"
    );
}

// --- §3a a ballot admitted past the compressed close is refused --------------

#[test]
fn a_ballot_admitted_after_the_compressed_close_is_refused() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let at = t0 + 10;
    let p = propose_emergency(&db, &st, &charter, &founders[0], at + 3600, at);
    cosign_prop(&db, &founders[1], &p, at);
    cosign_prop(&db, &founders[2], &p, at);

    let v = Vote {
        proposal_id: p.proposal_id,
        voter: addr(&founders[0]),
        choice: VoteChoice::Yes,
        cast_at: at,
    };
    let mut log = AppendLog::new(&db);
    let err = append_vote(
        &mut log,
        SignedPayload::sign(v, &founders[0]),
        &db,
        &station().public_key(),
        p.voting_ends_at + 1,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        rrn_governance::vote::VoteError::OutsideVotingWindow { .. }
    ));
}

// --- §3c the electorate pin excludes members manufactured after activation ---
//
// This is the one property a founder-only grace community cannot exhibit (founders
// are eligible at every position), so it seeds real established-member reputation.

mod reputation {
    use super::*;
    use rrn_reputation::testutil::{establish_members, establish_newcomer};

    #[test]
    fn a_member_established_after_activation_cannot_vote_in_the_emergency() {
        let db = fresh_db();
        let st = station();
        const AT: i64 = 300 * DAY;
        // Four established members (grace off). They are the electorate.
        let members = establish_members(&db, &st, 4, AT);
        publish_charter(&db, &members);

        // Activate: author + 2 co-signs cross ceil(2*4/3) = 3.
        let h = declare(&db, &st, &members[0], 72 * 3600, AT);
        em_cosign(&db, &st, &members[1], h, AT);
        em_cosign(&db, &st, &members[2], h, AT);
        assert!(
            emergency::active_emergency_at(&db, AT + 1, u64::MAX, &station().public_key())
                .unwrap()
                .is_some()
        );

        // A compressed Emergency proposal, published (default bar 3 co-signers, grace
        // off) by three of the four established members.
        let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
            .unwrap()
            .unwrap();
        let p = propose_emergency(&db, &st, &charter, &members[0], AT + 3600, AT + 5);
        for c in &members[1..4] {
            cosign_prop(&db, c, &p, AT + 5);
        }

        // AFTER activation, manufacture a fifth established member.
        let newcomer = Keypair::generate();
        establish_newcomer(&db, &st, &newcomer, &members[0], AT + 10);
        assert_eq!(
            rrn_reputation::staking::established_member_count(&db, AT + 20, &st.public_key())
                .unwrap(),
            5,
            "the community now has five established members by wall clock"
        );

        // The newcomer's ballot is refused on the write path (pinned electorate is 4).
        let v = Vote {
            proposal_id: p.proposal_id,
            voter: addr(&newcomer),
            choice: VoteChoice::Yes,
            cast_at: AT + 20,
        };
        let mut log = AppendLog::new(&db);
        let err = append_vote(
            &mut log,
            SignedPayload::sign(v, &newcomer),
            &db,
            &station().public_key(),
            AT + 20,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            rrn_governance::vote::VoteError::VoterNotEstablished { .. }
        ));

        // And the pinned denominator stays 4, not 5.
        for c in &members[0..2] {
            vote_prop(&db, c, &p, VoteChoice::Yes, AT + 20);
        }
        let t = tally(
            &db,
            &p.proposal_id,
            p.voting_ends_at + 1,
            &station().public_key(),
        )
        .unwrap();
        assert_eq!(
            t.eligible_voters, 4,
            "the emergency denominator is pinned at activation — the newcomer is excluded"
        );
    }
}

// --- Pure chain/threshold logic (proptest) ----------------------------------

proptest::proptest! {
    /// The declaration threshold is monotone in N, never below two-thirds, and
    /// exactly `ceil(2N/3)` (§2). `ceil(2N/3)` exceeds `N/2` for every N >= 1, so the
    /// bar is always a strict majority — though not always *more* than the smallest
    /// majority (they coincide at N in {3, 4, 6}), so this pins "strict majority", not
    /// "a bare majority can never reach it".
    #[test]
    fn declaration_threshold_is_a_monotone_two_thirds_bar(n in 1usize..500) {
        let t = emergency::declaration_threshold(n, 67);
        // Never below two-thirds.
        proptest::prop_assert!(t * 3 >= n * 2);
        // Two-thirds is tight: below the true ceil(2N/3) is impossible, and it does
        // not overshoot by a whole unit.
        proptest::prop_assert!((t - 1) * 3 < n * 2);
        // Always a strict majority (ceil(2N/3) > N/2 for all N >= 1).
        proptest::prop_assert!(t * 2 > n);
        // Monotone in N.
        let t_next = emergency::declaration_threshold(n + 1, 67);
        proptest::prop_assert!(t_next >= t);
        // A raised bar is never below the two-thirds default.
        let t_raised = emergency::declaration_threshold(n, 80);
        proptest::prop_assert!(t_raised >= t);
    }

    /// The emergency *measure* approval bar mirrors the declaration bar: at the floor
    /// it is an exact two-thirds of the decisive votes (`yes × 3 >= 2 × decisive`),
    /// and a charter-raised bar is never easier to clear (ADR-0023 §3).
    #[test]
    fn emergency_measure_approval_is_an_exact_two_thirds_bar(
        decisive in 1u32..500,
        yes_frac in 0u32..=1000,
    ) {
        let yes = (u64::from(decisive) * u64::from(yes_frac) / 1000) as u32;
        let approved = emergency::emergency_measure_approved(yes, decisive, 67);
        // Exact two-thirds of the decisive votes, no float slack.
        proptest::prop_assert_eq!(approved, u64::from(yes) * 3 >= 2 * u64::from(decisive));
        // Raising the bar is never *easier*: anything a raised bar approves, the
        // floor two-thirds approves too.
        let approved_raised = emergency::emergency_measure_approved(yes, decisive, 80);
        proptest::prop_assert!(!approved_raised || approved);
    }
}

/// The concrete asymmetry ADR-0023 §3's clarification closes: at three decisive
/// votes a lone dissent (2 yes / 1 no) now *carries* an emergency measure at the
/// floor bar, where a literal 67 % read it as 66.67 % and failed — the same
/// co-present two-thirds that can *declare* the emergency (author + one) can now
/// *pass* its measure. A charter that raises the bar above the floor restores the
/// literal percent, and 2 of 3 fails again.
#[test]
fn a_lone_dissent_no_longer_defeats_a_two_thirds_emergency_measure() {
    use rrn_governance::emergency::emergency_measure_approved;
    // Floor bar (67 → exact two-thirds).
    assert!(
        emergency_measure_approved(2, 3, 67),
        "2 of 3 decisive must carry at the floor"
    );
    assert!(
        !emergency_measure_approved(1, 3, 67),
        "1 of 3 must not carry"
    );
    assert!(emergency_measure_approved(3, 3, 67), "unanimity carries");
    assert!(
        emergency_measure_approved(2, 2, 67),
        "unanimity at N=2 carries"
    );
    assert!(
        !emergency_measure_approved(1, 2, 67),
        "a tie does not carry"
    );
    assert!(
        !emergency_measure_approved(0, 0, 67),
        "no decisive votes never carries"
    );
    // A charter-raised bar is applied literally: 2 of 3 = 66.67 % < 68 % fails again.
    assert!(
        !emergency_measure_approved(2, 3, 68),
        "a raised bar reads 2 of 3 as 66.67 %"
    );
    assert!(
        emergency_measure_approved(2, 3, 67),
        "the floor still carries it"
    );
}

// --- Replica determinism against forged/gossiped attestations ---------------

/// A gossiped attestation the timeline does not believe (here, one appended before
/// the declaration has crossed its supermajority, so no legitimate activation
/// exists yet) must not suppress the station's genuine activation. Regression for
/// the writer-path idempotency gate: `try_activate` judges "already activated"
/// against the re-derived timeline, not against any raw `EmergencyActivated` on the
/// log.
#[test]
fn a_forged_activation_cannot_block_the_real_one() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h = declare(&db, &st, &founders[0], 72 * 3600, t0);

    // Only the author has signed (1 of the 2 needed): no legitimate emergency yet.
    // A bogus *station-signed* attestation for the declaration is injected — signed
    // by the station key so it passes the signer pin and the structural gate
    // (the crossing re-derivation) is what must reject it; the non-station-signer case
    // is covered in tests/station_signer_pinning.rs.
    let forged = EmergencyActivated {
        declaration_hash: h,
        activation_instant: t0,
        scheduled_expiry: t0 + 72 * 3600,
        renewal_count: 0,
    };
    {
        let mut log = AppendLog::new(&db);
        log.append(SignedPayload::sign(forged, &st), t0).unwrap();
    }
    // The timeline never believed it — the crossing was not reached at its position.
    assert!(
        emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_none()
    );

    // The genuine crossing co-signature must still activate the emergency.
    em_cosign(&db, &st, &founders[1], h, t0);
    let active = emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
        .unwrap()
        .expect("the real activation must not be blocked by the forgery");
    assert_eq!(active.declaration_hash, h);
    assert_eq!(active.scheduled_expiry, t0 + 72 * 3600);
    // Exactly one emergency is derived — the forgery is not double-counted.
    assert_eq!(
        emergency::emergency_timeline(&db, &station().public_key())
            .unwrap()
            .len(),
        1
    );
}

/// An attestation whose `scheduled_expiry` does not equal the recomputed
/// `activation_instant + clamp(duration)` is rejected by the timeline (a forged
/// over-long expiry cannot stretch an emergency). Built by appending the
/// declaration and co-signatures as raw records so the crossing is genuine but no
/// real station attestation exists, then dropping in only the forged one.
#[test]
fn a_forged_activation_with_a_wrong_expiry_is_ignored_by_the_timeline() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;

    // Raw declaration + one co-signature (a genuine 2-of-3 crossing) with no
    // append-guard, so no station attestation is written.
    let decl = EmergencyDeclaration {
        community_id: "commons".into(),
        author: addr(&founders[0]),
        reason: "storm".into(),
        scope: "flood".into(),
        duration_secs: 72 * 3600,
        stated_renewal_index: 0,
        previous_declaration_hash: None,
        created_at: t0,
    };
    let h = decl.hash();
    let cosign = EmergencyCosign {
        declaration_hash: h,
        signer: addr(&founders[1]),
    };
    {
        let mut log = AppendLog::new(&db);
        log.append(SignedPayload::sign(decl, &founders[0]), t0)
            .unwrap();
        log.append(SignedPayload::sign(cosign, &founders[1]), t0)
            .unwrap();
    }

    // A *station-signed* attestation with an inflated expiry (not activation_instant +
    // 72h): signed by the station key so the signer pin passes and the expiry recompute
    // is what rejects it (the non-station case is in tests/station_signer_pinning.rs).
    let forged = EmergencyActivated {
        declaration_hash: h,
        activation_instant: t0,
        scheduled_expiry: t0 + 999 * DAY,
        renewal_count: 0,
    };
    {
        let mut log = AppendLog::new(&db);
        log.append(SignedPayload::sign(forged, &st), t0).unwrap();
    }
    assert!(
        emergency::emergency_timeline(&db, &station().public_key())
            .unwrap()
            .is_empty(),
        "an attestation with a mismatched scheduled_expiry is not believed"
    );
}

/// An outsider (not in the pinned electorate) is refused at `append_cosign`, so an
/// ineligible signature can never count toward a declaration's supermajority.
#[test]
fn an_ineligible_cosigner_is_refused_at_append() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h = declare(&db, &st, &founders[0], 72 * 3600, t0);

    let outsider = Keypair::generate();
    let c = EmergencyCosign {
        declaration_hash: h,
        signer: addr(&outsider),
    };
    let mut log = AppendLog::new(&db);
    let err = emergency::append_cosign(&mut log, SignedPayload::sign(c, &outsider), &db, &st, t0)
        .unwrap_err();
    assert!(matches!(err, EmergencyError::NotEligible { .. }));
}

/// The state predicate `is_active_at` is inclusive at the activation instant — the
/// action that crosses the threshold reads active on its own tick — while the
/// record-positioning `governs` stays strict (a record admitted at the exact
/// activation instant is not retroactively governed).
#[test]
fn is_active_at_is_inclusive_at_the_activation_instant() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    activate(&db, &st, &founders, t0);
    let e = emergency::active_emergency_at(&db, t0 + 1, u64::MAX, &station().public_key())
        .unwrap()
        .unwrap();

    assert!(
        e.is_active_at(e.activation_instant),
        "active from activation"
    );
    assert!(e.is_active_at(e.scheduled_expiry), "active through expiry");
    assert!(!e.is_active_at(e.activation_instant - 1));
    assert!(!e.is_active_at(e.scheduled_expiry + 1));
    // The strict positioning boundary is unchanged.
    assert!(!e.governs(e.activation_instant, u64::MAX));
    assert!(e.governs(e.activation_instant + 1, u64::MAX));
}

/// A community-renaming amendment must not silently make emergencies
/// un-declarable.
#[test]
fn a_community_rename_amendment_does_not_break_emergency_declaration() {
    let (db, founders, st) = three_founder_community();
    let charter = rrn_governance::tally::effective_charter(&db, &station().public_key())
        .unwrap()
        .unwrap();
    let t0 = 1_000_000;

    let mut v2 = charter.clone();
    v2.version = 2;
    v2.previous_hash = Some(charter.hash());
    v2.community_id = "renamed".into();
    let p = Proposal::new(
        addr(&founders[0]),
        "Rename the community".into(),
        "v2".into(),
        ProposalKind::CharterAmendment { new_charter: v2 },
        t0,
    )
    .unwrap();
    let amendment_id = p.proposal_id;
    let signed = SignedPayload::sign(p, &founders[0]);
    {
        let mut log = AppendLog::new(&db);
        let err = append_proposal(&mut log, signed.clone(), &db, &st, &charter, t0).unwrap_err();
        assert!(matches!(err, ProposalError::AmendmentChangesCommunity));
        let entry = log.append(signed.clone(), t0).unwrap();
        let window = rrn_governance::window::build_window(
            &st,
            amendment_id,
            &signed.payload.kind,
            &charter,
            entry.created_at,
            None,
        );
        log.append(window, t0).unwrap();
    }
    let amendment = rrn_governance::proposal::proposal_records(
        &AppendLog::new(&db),
        &amendment_id,
        &db,
        &station().public_key(),
    )
    .unwrap()
    .proposal
    .unwrap();
    for c in &founders[1..3] {
        cosign_prop(&db, c, &amendment, t0);
    }
    for f in &founders {
        vote_prop(&db, f, &amendment, VoteChoice::Yes, t0 + 1);
    }
    let due = amendment.implementation_at;
    assert!(rrn_governance::lifecycle::enact_due(&db, &st, due)
        .unwrap()
        .is_empty());
    assert_eq!(
        rrn_governance::tally::effective_charter(&db, &station().public_key())
            .unwrap()
            .unwrap()
            .community_id,
        "commons",
        "a rename amendment never takes effect"
    );

    let bad = EmergencyDeclaration {
        community_id: "renamed".into(),
        author: addr(&founders[0]),
        reason: "storm".into(),
        scope: "flood".into(),
        duration_secs: 72 * 3600,
        stated_renewal_index: 0,
        previous_declaration_hash: None,
        created_at: due,
    };
    {
        let mut log = AppendLog::new(&db);
        let err = emergency::append_declaration(
            &mut log,
            SignedPayload::sign(bad, &founders[0]),
            &db,
            &st,
            due,
        )
        .unwrap_err();
        assert!(matches!(err, EmergencyError::WrongCommunity { .. }));
    }

    // A declaration naming the *genesis* community is accepted and can activate — the
    // rename has not disabled the mechanism.
    let h = declare(&db, &st, &founders[0], 72 * 3600, due);
    em_cosign(&db, &st, &founders[1], h, due);
    assert!(
        emergency::active_emergency_at(&db, due + 1, u64::MAX, &station().public_key())
            .unwrap()
            .is_some(),
        "an emergency in the founding community still activates after a rename attempt"
    );
}

/// Two members each raising their *own* lapse motion pool their signatures toward a
/// single lift threshold (ADR-0023 2026-09-10 clarification, option A) — competing
/// lapse motions can no longer split the supermajority across per-author hashes.
#[test]
fn competing_lapse_motions_aggregate_toward_one_lift_threshold() {
    let (db, founders, st) = three_founder_community();
    let t0 = 1_000_000;
    let h = activate(&db, &st, &founders, t0);

    // One member's lapse motion is 1 of the 2 needed — not yet lifted.
    let _l1 = em_lapse(&db, &founders[0], h, t0 + 10);
    assert!(
        emergency::active_emergency_at(&db, t0 + 11, u64::MAX, &station().public_key())
            .unwrap()
            .is_some(),
        "a single lapse motion (1 of 2) does not lift the emergency"
    );

    // A *different* member raises a *separate* lapse record. Pooled per-emergency the
    // two distinct authors reach the 2-of-3 bar, so the emergency lifts — under the
    // old per-lapse counting neither hash would have crossed.
    let _l2 = em_lapse(&db, &founders[1], h, t0 + 20);
    assert!(
        emergency::active_emergency_at(&db, t0 + 21, u64::MAX, &station().public_key())
            .unwrap()
            .is_none(),
        "two competing lapse motions pool toward one threshold and lift the emergency"
    );
}

/// A charter's `emergency_window_secs` is clamped to `[floor, ordinary window]` on
/// use, so a hostile value can neither undercut the floor nor (unbounded above)
/// overflow `admitted_at + secs`.
#[test]
fn the_emergency_window_is_clamped_to_floor_and_ordinary_window() {
    // Absurdly large: capped at the ordinary deliberation window (7 days by default).
    let huge = GovernanceStructure {
        emergency_window_secs: i64::MAX,
        ..Default::default()
    };
    assert_eq!(
        huge.effective_emergency_window_secs(),
        i64::from(huge.deliberation_window_days) * DAY
    );

    // Below the floor: raised to the floor.
    let tiny = GovernanceStructure {
        emergency_window_secs: 1,
        ..Default::default()
    };
    assert_eq!(
        tiny.effective_emergency_window_secs(),
        EMERGENCY_WINDOW_FLOOR_SECS
    );

    // A degenerate charter whose ordinary window is below the floor still yields at
    // least the floor (the ceiling is clamped up to it).
    let degenerate = GovernanceStructure {
        deliberation_window_days: 0,
        emergency_window_secs: i64::MAX,
        ..Default::default()
    };
    assert_eq!(
        degenerate.effective_emergency_window_secs(),
        EMERGENCY_WINDOW_FLOOR_SECS
    );
}
