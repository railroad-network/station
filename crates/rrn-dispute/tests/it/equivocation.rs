//! End-to-end tests for the equivocation jury (ADR-0025): identity-keyed case
//! discovery, subject/payee recusal, the admission-anchored draw, the three
//! terminal states with a re-seatable lapse, neutralize-only overturn enactment
//! (and its reputation + certificate-gate effects), and cross-replica determinism.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
use rrn_ledger::escrow::{
    CertId, CertificateRequest, EquivocationBasis, EquivocationId, EquivocationRecord,
    EvidenceItem, HeadroomCertificate, VerdictDecision,
};
use rrn_ledger::state::LedgerSnapshot;
use rrn_ledger::transaction::TransactionProposal;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use rrn_dispute::equivocation::{
    append_equivocation_ballot, append_equivocation_reseat, equivocation_case_status,
    equivocation_case_statuses, equivocation_cases, preview_equivocation, resolve_equivocation,
    EquivCaseStatus, EquivResolution, EquivocationBallot, EquivocationReseat,
};
use rrn_dispute::panel::CalledJuror;
use rrn_dispute::{DisputeParams, Error};
use rrn_reputation::scoring::ReputationScorer;
use rrn_reputation::testutil::{earn_standing, establish, vouch};

const ANCHOR: &[u8] = b"commons";
/// Ten 30-day months in, so seeded standing is decay-free at scoring time.
const T: i64 = 10 * 30 * 86_400;
const CAP: i64 = 500;
const WINDOW: i64 = 1000;

fn fresh_db() -> Database {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    db
}

/// A deterministic keypair from a label, so two identical builds produce identical
/// logs (and identical juries) — the basis of the determinism test.
fn kp(label: &str) -> Keypair {
    Keypair::from_secret(SecretKey::from_bytes(Hash::of(label.as_bytes()).to_bytes()))
}

/// The one community station key every test in this file shares (the fixture's
/// own `kp("equiv:station")`): standing settlements, certificates, equivocation
/// records and every derivation pin against it, so station-signed records count
/// under the station-signer pin exactly as before (genuine path unchanged).
fn test_station() -> Keypair {
    kp("equiv:station")
}

fn addr(k: &Keypair) -> Address {
    Address::from_public_key(k.public_key())
}

fn params() -> DisputeParams {
    DisputeParams {
        window_seconds: WINDOW,
        juror_response_seconds: 1000,
        answer_seconds: 0,
        panel_size: 3,
        appeal_window_seconds: 0,
        escalation_window_seconds: 1000,
        escalation_quorum_pct: 30,
        escalation_approval_pct: 50,
    }
}

// --- equivocation setup -------------------------------------------------------

fn append_certificate(db: &Database, member: &Keypair, station: &Keypair, at: i64) -> CertId {
    let mut log = AppendLog::new(db);
    let req = CertificateRequest::new(addr(member), CAP, 100, at);
    let rid = req.request_id;
    log.append(SignedPayload::sign(req, member), 0).unwrap();
    let cert = HeadroomCertificate::new(addr(member), CAP, rid, at, at + 1_000_000);
    let cid = cert.cert_id;
    log.append(SignedPayload::sign(cert, station), 0).unwrap();
    cid
}

/// A `member`-signed cert-backed spend paying `receiver`, as an evidence item.
fn cert_spend(
    member: &Keypair,
    receiver: &Address,
    cert: CertId,
    amount: i64,
    nonce: u64,
) -> EvidenceItem {
    let p = TransactionProposal::new(
        addr(member),
        *receiver,
        amount,
        None,
        nonce,
        1,
        i64::MAX / 2,
    )
    .with_certificate(cert);
    EvidenceItem::from_signed(&SignedPayload::sign(p, member))
}

/// Appends a station-signed cert-overspend equivocation against `subject`, paying
/// `payee`, with the given `(amount, nonce)` spends (their sum must exceed CAP).
fn append_overspend(
    db: &Database,
    subject: &Keypair,
    station: &Keypair,
    payee: &Address,
    cert: CertId,
    spends: &[(i64, u64)],
    at: i64,
) -> EquivocationId {
    let evidence: Vec<EvidenceItem> = spends
        .iter()
        .map(|(amount, nonce)| cert_spend(subject, payee, cert, *amount, *nonce))
        .collect();
    let record = EquivocationRecord::new(
        addr(subject),
        EquivocationBasis::CertOverspend,
        Some(cert),
        evidence,
        at,
    );
    assert!(
        record.verify_evidence(Some(CAP)),
        "evidence must prove the overspend"
    );
    let id = record.equivocation_id;
    AppendLog::new(db)
        .append(SignedPayload::sign(record, station), at)
        .unwrap();
    id
}

fn cast(
    db: &Database,
    id: EquivocationId,
    juror: &Keypair,
    round: u64,
    decision: VerdictDecision,
    cast_at: i64,
    now: i64,
) -> Result<(), Error> {
    let signed = SignedPayload::sign(
        EquivocationBallot {
            equivocation_id: id,
            juror: addr(juror),
            round,
            decision,
            cast_at,
        },
        juror,
    );
    append_equivocation_ballot(
        db,
        &[],
        &params(),
        ANCHOR,
        signed,
        now,
        &test_station().public_key(),
    )
}

/// A five-member established community with a subject, a payee (both established),
/// a station, a cert on the log, and one cert-overspend equivocation. Returns the
/// members, subject, payee, station, and the equivocation id.
struct Fixture {
    db: Database,
    members: Vec<Keypair>,
    subject: Keypair,
    payee: Keypair,
    station: Keypair,
    id: EquivocationId,
}

fn setup() -> Fixture {
    let db = fresh_db();
    let station = kp("equiv:station");
    // A self-contained ring of five established jurors. The payee is members[1] (a
    // juror, recused as an injured party); the subject is a *separate* member,
    // anchored by members[0] — so zeroing the subject's reputation does not
    // de-anchor any juror (the anchoring cascade flows voucher → subject, ADR-0009).
    let members: Vec<Keypair> = (0..5).map(|i| kp(&format!("equiv:member:{i}"))).collect();
    establish(&db, &test_station(), &members, T);
    let subject = kp("equiv:subject");
    earn_standing(
        &db,
        &test_station(),
        &subject,
        &kp("equiv:partner:subject"),
        T,
    );
    vouch(&db, &members[0], &addr(&subject), T);
    let payee = members[1].clone();
    let cert = append_certificate(&db, &subject, &station, T);
    let id = append_overspend(
        &db,
        &subject,
        &station,
        &addr(&payee),
        cert,
        &[(300, 1), (300, 2)],
        T,
    );
    // With the subject recused (and zeroed) and the payee (members[1]) plus the
    // subject's voucher (members[0]) recused, the seated jury is members[2..5].
    Fixture {
        db,
        members,
        subject,
        payee,
        station,
        id,
    }
}

// --- tests --------------------------------------------------------------------

#[test]
fn case_opens_by_replay_with_the_right_subject() {
    let fx = setup();
    let cases = equivocation_cases(&fx.db, &fx.station.public_key()).unwrap();
    assert_eq!(cases.len(), 1);
    assert_eq!(cases[0].subject, addr(&fx.subject));
    assert_eq!(cases[0].basis, EquivocationBasis::CertOverspend);
    assert_eq!(cases[0].attached, vec![fx.id]);
    // The payee is recused as an injured party.
    assert!(cases[0].payees.contains(&addr(&fx.payee)));
}

#[test]
fn a_strangers_earlier_copy_of_the_record_does_not_anchor_the_case() {
    let db = fresh_db();
    let station = test_station();
    let subject = kp("equiv:subject");
    let cert = append_certificate(&db, &subject, &station, T);
    let payee = addr(&kp("equiv:partner:subject"));
    let spends = [(300, 1), (300, 2)];
    let evidence = spends
        .iter()
        .map(|(amount, nonce)| cert_spend(&subject, &payee, cert, *amount, *nonce))
        .collect();
    let record = EquivocationRecord::new(
        addr(&subject),
        EquivocationBasis::CertOverspend,
        Some(cert),
        evidence,
        T,
    );
    AppendLog::new(&db)
        .append(
            SignedPayload::sign(record, &kp("equiv:stranger")),
            T - 10_000,
        )
        .unwrap();
    append_overspend(&db, &subject, &station, &payee, cert, &spends, T);

    let case = &equivocation_cases(&db, &station.public_key()).unwrap()[0];
    let status =
        equivocation_case_status(&db, &[], case, &params(), ANCHOR, T, &station.public_key())
            .unwrap();
    assert_eq!(status.round_opened_at, T);
}

#[test]
fn a_cert_return_breach_is_its_own_case() {
    let fx = setup();
    let cert = equivocation_cases(&fx.db, &fx.station.public_key()).unwrap()[0]
        .cert_id
        .unwrap();
    let ret = rrn_ledger::escrow::CertificateReturn {
        member: addr(&fx.subject),
        cert_id: cert,
        returned_at: T,
        spent_centi: Some(100),
    };
    let evidence = vec![
        EvidenceItem::from_signed(&SignedPayload::sign(ret, &fx.subject)),
        cert_spend(&fx.subject, &addr(&fx.payee), cert, 150, 7),
    ];
    let record = EquivocationRecord::new(
        addr(&fx.subject),
        EquivocationBasis::CertReturn,
        Some(cert),
        evidence,
        T,
    );
    assert!(record.verify_evidence(None));
    AppendLog::new(&fx.db)
        .append(SignedPayload::sign(record, &fx.station), T)
        .unwrap();

    let cases = equivocation_cases(&fx.db, &fx.station.public_key()).unwrap();
    assert_eq!(cases.len(), 2);
    let breach = cases
        .iter()
        .find(|c| c.basis == EquivocationBasis::CertReturn)
        .expect("a cert-return case");
    assert_eq!(breach.subject, addr(&fx.subject));
    assert_eq!(breach.cert_id, Some(cert));
    assert!(breach.payees.contains(&addr(&fx.payee)));
}

#[test]
fn two_proofs_of_one_offence_are_one_case() {
    let fx = setup();
    // A second, distinct valid proof of the *same* (subject, cert) overspend
    // (different spend amounts ⇒ different content address). The honest station
    // dedups these; a raw append models a hostile log copy that did not.
    let cert = fx.the_cert();
    let id2 = append_overspend(
        &fx.db,
        &fx.subject,
        &fx.station,
        &addr(&fx.payee),
        cert,
        &[(400, 3), (400, 4)],
        T + 1,
    );
    assert_ne!(fx.id, id2);
    let cases = equivocation_cases(&fx.db, &fx.station.public_key()).unwrap();
    assert_eq!(cases.len(), 1, "two proofs of one offence are one case");
    assert_eq!(cases[0].attached.len(), 2);
}

#[test]
fn the_subject_and_payee_cannot_sit_on_the_jury() {
    let fx = setup();
    // members[2..5] are the only eligible jurors (subject + payee recused); they
    // can cast. The subject and payee are not seated.
    assert!(cast(
        &fx.db,
        fx.id,
        &fx.members[2],
        0,
        VerdictDecision::Confirm,
        T + 10,
        T + 10
    )
    .is_ok());
    assert!(matches!(
        cast(
            &fx.db,
            fx.id,
            &fx.subject,
            0,
            VerdictDecision::Confirm,
            T + 10,
            T + 10
        ),
        Err(Error::NotSeated)
    ));
    assert!(matches!(
        cast(
            &fx.db,
            fx.id,
            &fx.payee,
            0,
            VerdictDecision::Confirm,
            T + 10,
            T + 10
        ),
        Err(Error::NotSeated)
    ));
}

#[test]
fn a_majority_overturn_neutralizes_the_penalty_end_to_end() {
    let fx = setup();
    // Before any ruling the equivocation is active and blocks issuance, and the
    // penalty has zeroed the subject's trade reliability in scoring.
    let snap = LedgerSnapshot::derive(&AppendLog::new(&fx.db), &fx.station.public_key()).unwrap();
    assert!(snap.has_active_equivocation(&addr(&fx.subject)));
    let scorer = ReputationScorer::new(&fx.db, &fx.station.public_key());
    assert_eq!(
        scorer
            .score(&addr(&fx.subject), T + 5)
            .unwrap()
            .trade_reliability,
        0.0,
        "the equivocation zeroes trade reliability while it stands"
    );

    // A majority of the seated jury (members[2..5]) overturns.
    for m in &fx.members[2..5] {
        cast(
            &fx.db,
            fx.id,
            m,
            0,
            VerdictDecision::Overturn,
            T + 10,
            T + 10,
        )
        .unwrap();
    }
    let outcome = resolve_equivocation(
        &fx.db,
        &[],
        &fx.station,
        &equivocation_cases(&fx.db, &fx.station.public_key()).unwrap()[0],
        &params(),
        ANCHOR,
        T + 20,
    )
    .unwrap();
    assert_eq!(outcome, EquivResolution::Overturned);

    // The station-signed terminal Overturn neutralizes the record: no longer active,
    // and scoring restores the subject's trade reliability end-to-end.
    let snap = LedgerSnapshot::derive(&AppendLog::new(&fx.db), &fx.station.public_key()).unwrap();
    assert!(snap.is_equivocation_overturned(&fx.id));
    assert!(!snap.has_active_equivocation(&addr(&fx.subject)));
    assert!(
        scorer
            .score(&addr(&fx.subject), T + 30)
            .unwrap()
            .trade_reliability
            > 0.0,
        "an overturned equivocation levies no penalty, so standing returns"
    );

    // Idempotent: a second pass appends nothing new and still reports Overturned.
    let tail = AppendLog::new(&fx.db).tail().unwrap().unwrap().seq;
    let again = resolve_equivocation(
        &fx.db,
        &[],
        &fx.station,
        &equivocation_cases(&fx.db, &fx.station.public_key()).unwrap()[0],
        &params(),
        ANCHOR,
        T + 30,
    )
    .unwrap();
    assert_eq!(again, EquivResolution::Overturned);
    assert_eq!(AppendLog::new(&fx.db).tail().unwrap().unwrap().seq, tail);
}

#[test]
fn a_majority_confirm_is_final_and_leaves_the_penalty_standing() {
    let fx = setup();
    for m in &fx.members[2..5] {
        cast(
            &fx.db,
            fx.id,
            m,
            0,
            VerdictDecision::Confirm,
            T + 10,
            T + 10,
        )
        .unwrap();
    }
    let outcome = resolve_equivocation(
        &fx.db,
        &[],
        &fx.station,
        &equivocation_cases(&fx.db, &fx.station.public_key()).unwrap()[0],
        &params(),
        ANCHOR,
        T + 20,
    )
    .unwrap();
    assert_eq!(outcome, EquivResolution::Confirmed);
    let snap = LedgerSnapshot::derive(&AppendLog::new(&fx.db), &fx.station.public_key()).unwrap();
    // A confirm records finality but leaves the penalty (and the gate) standing.
    assert!(!snap.is_equivocation_overturned(&fx.id));
    assert!(snap.has_active_equivocation(&addr(&fx.subject)));
}

#[test]
fn an_unruled_case_lapses_then_can_be_reseated() {
    let fx = setup();
    let case = &equivocation_cases(&fx.db, &fx.station.public_key()).unwrap()[0];
    // Before its window closes: pending. After: lapsed (penalty stands).
    assert_eq!(
        preview_equivocation(
            &fx.db,
            &[],
            case,
            &params(),
            ANCHOR,
            T + 500,
            &fx.station.public_key()
        )
        .unwrap(),
        EquivResolution::Pending
    );
    assert_eq!(
        preview_equivocation(
            &fx.db,
            &[],
            case,
            &params(),
            ANCHOR,
            T + 1000,
            &fx.station.public_key()
        )
        .unwrap(),
        EquivResolution::Lapsed
    );

    // The subject may not re-seat their own case; an established juror may.
    let reseat_by = |who: &Keypair, round: u64, now: i64| {
        let signed = SignedPayload::sign(
            EquivocationReseat {
                equivocation_id: fx.id,
                requester: addr(who),
                round,
                requested_at: now,
            },
            who,
        );
        append_equivocation_reseat(
            &fx.db,
            &[],
            &params(),
            ANCHOR,
            signed,
            now,
            &fx.station.public_key(),
        )
    };
    assert!(matches!(
        reseat_by(&fx.subject, 1, T + 1000),
        Err(Error::SubjectCannotReseat)
    ));
    reseat_by(&fx.members[2], 1, T + 1000).unwrap();

    // Round 1 is open again; a fresh majority in round 1 confirms.
    let case = &equivocation_cases(&fx.db, &fx.station.public_key()).unwrap()[0];
    assert_eq!(
        preview_equivocation(
            &fx.db,
            &[],
            case,
            &params(),
            ANCHOR,
            T + 1100,
            &fx.station.public_key()
        )
        .unwrap(),
        EquivResolution::Pending
    );
    for m in &fx.members[2..5] {
        cast(
            &fx.db,
            fx.id,
            m,
            1,
            VerdictDecision::Confirm,
            T + 1100,
            T + 1100,
        )
        .unwrap();
    }
    let outcome = resolve_equivocation(
        &fx.db,
        &[],
        &fx.station,
        &equivocation_cases(&fx.db, &fx.station.public_key()).unwrap()[0],
        &params(),
        ANCHOR,
        T + 1200,
    )
    .unwrap();
    assert_eq!(outcome, EquivResolution::Confirmed);
}

#[test]
fn a_ballot_in_the_wrong_round_or_by_a_non_juror_is_refused() {
    let fx = setup();
    // Round 1 does not exist yet (case is in round 0).
    assert!(matches!(
        cast(
            &fx.db,
            fx.id,
            &fx.members[2],
            1,
            VerdictDecision::Confirm,
            T + 10,
            T + 10
        ),
        Err(Error::NotSeated)
    ));
    // A double vote by the same juror is refused.
    cast(
        &fx.db,
        fx.id,
        &fx.members[2],
        0,
        VerdictDecision::Confirm,
        T + 10,
        T + 10,
    )
    .unwrap();
    assert!(matches!(
        cast(
            &fx.db,
            fx.id,
            &fx.members[2],
            0,
            VerdictDecision::Overturn,
            T + 20,
            T + 20
        ),
        Err(Error::AlreadyVoted)
    ));
}

#[test]
fn two_identical_logs_reach_identical_outcomes() {
    // The whole path is a pure function of the log: two replicas built from the
    // same deterministic operations seat the same jury and reach the same verdict.
    let build = || {
        let fx = setup();
        // A post-anchor, back-dated anchoring vouch establishing a latecomer: inert
        // under round 0's bound on both replicas (its seq is past the round's anchor),
        // so it can neither desync the seated jury nor the outcome (ADR-0022 §5).
        let latecomer = kp("equiv:det:latecomer");
        earn_standing(
            &fx.db,
            &test_station(),
            &latecomer,
            &kp("equiv:partner:det-latecomer"),
            T,
        );
        vouch(&fx.db, &fx.members[0], &addr(&latecomer), T);
        for m in &fx.members[2..5] {
            cast(
                &fx.db,
                fx.id,
                m,
                0,
                VerdictDecision::Overturn,
                T + 10,
                T + 10,
            )
            .unwrap();
        }
        let case = equivocation_cases(&fx.db, &fx.station.public_key())
            .unwrap()
            .remove(0);
        let id = case.case_id;
        let outcome =
            resolve_equivocation(&fx.db, &[], &fx.station, &case, &params(), ANCHOR, T + 20)
                .unwrap();
        (id, outcome)
    };
    assert_eq!(build(), build());
}

#[test]
fn overturn_neutralizes_every_attached_proof() {
    let fx = setup();
    // A second, distinct proof of the same offence (hostile-copy shape). The case
    // attaches both; an Overturn must neutralize both (ADR-0025 §4).
    let id2 = append_overspend(
        &fx.db,
        &fx.subject,
        &fx.station,
        &addr(&fx.payee),
        fx.the_cert(),
        &[(400, 3), (400, 4)],
        T + 1,
    );
    for m in &fx.members[2..5] {
        cast(
            &fx.db,
            fx.id,
            m,
            0,
            VerdictDecision::Overturn,
            T + 10,
            T + 10,
        )
        .unwrap();
    }
    let case = equivocation_cases(&fx.db, &fx.station.public_key())
        .unwrap()
        .remove(0);
    assert_eq!(case.attached.len(), 2);
    resolve_equivocation(&fx.db, &[], &fx.station, &case, &params(), ANCHOR, T + 20).unwrap();

    // One terminal Overturn per attached record — both are neutralized.
    let snap = LedgerSnapshot::derive(&AppendLog::new(&fx.db), &fx.station.public_key()).unwrap();
    assert!(snap.is_equivocation_overturned(&fx.id));
    assert!(snap.is_equivocation_overturned(&id2));
    assert!(!snap.has_active_equivocation(&addr(&fx.subject)));
}

#[test]
fn a_tied_member_is_called_when_the_untied_cannot_fill_a_panel() {
    // A four-member ring; the payee is members[0] and members[1] is the subject's
    // voucher. Only members[2..4] are untied (2 < panel 3), so members[1] is
    // called with them.
    let db = fresh_db();
    // The community station is the shared one every settlement is signed by, so the
    // certificate and equivocation record this test writes pin consistently.
    let station = test_station();
    let members: Vec<Keypair> = (0..4).map(|i| kp(&format!("relax:member:{i}"))).collect();
    establish(&db, &test_station(), &members, T);
    let subject = kp("relax:subject");
    earn_standing(
        &db,
        &test_station(),
        &subject,
        &kp("equiv:partner:relaxsubject"),
        T,
    );
    vouch(&db, &members[1], &addr(&subject), T); // members[1] vouches the subject
    let cert = append_certificate(&db, &subject, &station, T);
    let id = append_overspend(
        &db,
        &subject,
        &station,
        &addr(&members[0]),
        cert,
        &[(300, 1), (300, 2)],
        T,
    );

    // The voucher (members[1]) is called after the untied two; the payee
    // (members[0]) is never called.
    assert!(cast(
        &db,
        id,
        &members[1],
        0,
        VerdictDecision::Confirm,
        T + 10,
        T + 10
    )
    .is_ok());
    assert!(matches!(
        cast(
            &db,
            id,
            &members[0],
            0,
            VerdictDecision::Confirm,
            T + 10,
            T + 10
        ),
        Err(Error::NotSeated)
    ));
}

// --- Position-bounded panel and re-seat eligibility (ADR-0022 §5) --------------

#[test]
fn a_juror_established_after_a_round_opens_is_not_on_its_panel() {
    // Invariant 3 (panel): a round's panel is drawn from the electorate as of the
    // round's anchoring seq. A juror established by a vouch admitted after round 0
    // opened is not seatable in round 0, and the original jury (and outcome) is
    // untouched.
    let fx = setup();
    let latecomer = kp("equiv:latecomer");
    earn_standing(
        &fx.db,
        &test_station(),
        &latecomer,
        &kp("equiv:partner:latecomer"),
        T,
    );
    // Anchored *after* the overspend (round 0's anchor), back-dated to T.
    vouch(&fx.db, &fx.members[0], &addr(&latecomer), T);

    // Round 0's panel excludes the latecomer, whatever the vouch's timestamp claims.
    assert!(matches!(
        cast(
            &fx.db,
            fx.id,
            &latecomer,
            0,
            VerdictDecision::Overturn,
            T + 10,
            T + 10
        ),
        Err(Error::NotSeated)
    ));
    // The latecomer really is an established member as of now (unbounded) — so their
    // exclusion from round 0 is the position bound, not a lack of standing.
    let composite = ReputationScorer::new(&fx.db, &fx.station.public_key())
        .score(&addr(&latecomer), T + 10)
        .unwrap()
        .composite();
    assert!(
        composite >= rrn_reputation::model::BAND_MEMBER_MIN,
        "the latecomer is established now; only round 0's anchor bound excludes them"
    );
    // The original seated jury (members[2..5]) is unaffected and can still rule.
    for m in &fx.members[2..5] {
        cast(
            &fx.db,
            fx.id,
            m,
            0,
            VerdictDecision::Overturn,
            T + 10,
            T + 10,
        )
        .unwrap();
    }
    let case = equivocation_cases(&fx.db, &fx.station.public_key())
        .unwrap()
        .remove(0);
    assert_eq!(
        resolve_equivocation(&fx.db, &[], &fx.station, &case, &params(), ANCHOR, T + 20).unwrap(),
        EquivResolution::Overturned
    );
}

#[test]
fn a_back_dated_vouch_cannot_retroactively_validate_a_reseat() {
    // Invariant 3 (re-seat): re-seat eligibility is judged over the prefix ending at
    // the re-seat's own admission position. A requester established only by a vouch
    // admitted *after* their re-seat record cannot re-seat, whatever the vouch's
    // timestamp claims. Two replicas differ only in the vouch/re-seat ordering:
    // vouch-after leaves the case lapsed (bounded out), vouch-before opens round 1 —
    // proving the machinery opens rounds when the requester is eligible at the bound.
    let build = |vouch_before_reseat: bool| {
        let fx = setup();
        // A requester with over-band raw standing but unanchored: not established
        // until an anchoring vouch reveals their composite.
        let newreq = kp("equiv:newreq");
        earn_standing(
            &fx.db,
            &test_station(),
            &newreq,
            &kp("equiv:partner:newreq"),
            T,
        );

        let vouch = |db: &Database| vouch(db, &fx.members[0], &addr(&newreq), T);
        let reseat = |db: &Database| {
            let signed = SignedPayload::sign(
                EquivocationReseat {
                    equivocation_id: fx.id,
                    requester: addr(&newreq),
                    round: 1,
                    requested_at: T + 1000,
                },
                &newreq,
            );
            // Raw append models a hostile log copy that bypassed the live front-door
            // gate; replay must still bound the requester's eligibility at this seq.
            AppendLog::new(db).append(signed, T + 1000).unwrap();
        };
        if vouch_before_reseat {
            vouch(&fx.db);
            reseat(&fx.db);
        } else {
            reseat(&fx.db);
            vouch(&fx.db);
        }
        let case = equivocation_cases(&fx.db, &fx.station.public_key())
            .unwrap()
            .remove(0);
        preview_equivocation(
            &fx.db,
            &[],
            &case,
            &params(),
            ANCHOR,
            T + 1100,
            &fx.station.public_key(),
        )
        .unwrap()
    };

    // Vouch admitted after the re-seat: bounded out, round 1 never opens, lapsed.
    assert_eq!(build(false), EquivResolution::Lapsed);
    // Vouch admitted before the re-seat: eligible at the bound, round 1 opens.
    assert_eq!(build(true), EquivResolution::Pending);
}

impl Fixture {
    /// Recomputes the subject's certificate id the same way `append_certificate`
    /// built it, for the test that adds a second proof of the same offence.
    fn the_cert(&self) -> CertId {
        let req = CertificateRequest::new(addr(&self.subject), CAP, 100, T);
        HeadroomCertificate::new(addr(&self.subject), CAP, req.request_id, T, T + 1_000_000).cert_id
    }
}

#[test]
fn a_future_dated_equivocation_ballot_is_refused() {
    let fx = setup();
    // A seated juror (members[2..5] sit) dates a ballot beyond the clock-skew
    // tolerance: refused (ADR-0022 §3)...
    assert!(matches!(
        cast(
            &fx.db,
            fx.id,
            &fx.members[2],
            0,
            VerdictDecision::Confirm,
            T + 10 + CLOCK_SKEW_TOLERANCE_SECS + 1,
            T + 10
        ),
        Err(Error::FutureDated)
    ));
    // ...while the same juror's honestly dated ballot is admitted.
    cast(
        &fx.db,
        fx.id,
        &fx.members[2],
        0,
        VerdictDecision::Confirm,
        T + 10,
        T + 10,
    )
    .unwrap();
}

/// The list read derives every case in one pass; each entry must equal what the
/// single-case read derives for it, in every state a case passes through.
#[test]
fn the_case_list_agrees_with_each_case_read() {
    let fx = setup();
    let station = fx.station.public_key();
    let other = kp("equiv:subject:2");
    earn_standing(&fx.db, &test_station(), &other, &kp("equiv:partner:2"), T);
    let cert = append_certificate(&fx.db, &other, &fx.station, T + 10);
    append_overspend(
        &fx.db,
        &other,
        &fx.station,
        &addr(&fx.payee),
        cert,
        &[(300, 1), (300, 2)],
        T + 10,
    );

    let agree = |now: i64| {
        let listed =
            equivocation_case_statuses(&fx.db, &[], &params(), ANCHOR, now, &station).unwrap();
        assert_eq!(listed.len(), 2);
        for (case, status) in &listed {
            let one = equivocation_case_status(&fx.db, &[], case, &params(), ANCHOR, now, &station)
                .unwrap();
            assert_eq!(format!("{status:?}"), format!("{one:?}"), "at {now}");
        }
        let (mine, theirs): (Vec<_>, Vec<_>) = listed
            .into_iter()
            .partition(|(case, _)| case.case_id == fx.id);
        (mine[0].1.clone(), theirs.into_iter().next().unwrap())
    };

    // Both pending; then the second case's seated jury confirms it.
    let (_, (second, status)) = agree(T + 500);
    let jurors: Vec<&Keypair> = fx
        .members
        .iter()
        .chain([&fx.subject])
        .filter(|k| call_of(&status, k).is_some())
        .collect();
    for juror in jurors {
        cast(
            &fx.db,
            second.case_id,
            juror,
            0,
            VerdictDecision::Confirm,
            T + 600,
            T + 600,
        )
        .unwrap();
    }
    let (_, (_, ruled)) = agree(T + 700);
    assert_eq!(ruled.resolution, EquivResolution::Confirmed);
    resolve_equivocation(
        &fx.db,
        &[],
        &fx.station,
        &second,
        &params(),
        ANCHOR,
        T + 700,
    )
    .unwrap();

    // The first lapses, is re-seated into round 1, and lapses again.
    assert_eq!(agree(T + 1000).0.resolution, EquivResolution::Lapsed);
    let reseat = SignedPayload::sign(
        EquivocationReseat {
            equivocation_id: fx.id,
            requester: addr(&fx.members[2]),
            round: 1,
            requested_at: T + 1000,
        },
        &fx.members[2],
    );
    append_equivocation_reseat(&fx.db, &[], &params(), ANCHOR, reseat, T + 1000, &station).unwrap();
    let (mine, _) = agree(T + 1100);
    assert_eq!((mine.round, mine.resolution), (1, EquivResolution::Pending));
    assert_eq!(agree(T + 2000).0.resolution, EquivResolution::Lapsed);
}

const CLOSE: i64 = T + WINDOW;
const RESPONSE: i64 = 300;
/// With every called juror silent, when the last members are called.
const LAST_CALL: i64 = T + 3 * RESPONSE;

fn short_response() -> DisputeParams {
    DisputeParams {
        juror_response_seconds: RESPONSE,
        ..params()
    }
}

struct LateFixture {
    db: Database,
    members: Vec<Keypair>,
    station: Keypair,
    id: EquivocationId,
}

fn late_setup() -> LateFixture {
    let db = fresh_db();
    let station = test_station();
    let members: Vec<Keypair> = (0..12)
        .map(|i| kp(&format!("equiv:late:member:{i}")))
        .collect();
    establish(&db, &station, &members, T);
    let subject = kp("equiv:late:subject");
    earn_standing(&db, &station, &subject, &kp("equiv:late:partner"), T);
    vouch(&db, &members[0], &addr(&subject), T);
    let cert = append_certificate(&db, &subject, &station, T);
    let id = append_overspend(
        &db,
        &subject,
        &station,
        &addr(&members[1]),
        cert,
        &[(300, 1), (300, 2)],
        T,
    );
    let fx = LateFixture {
        db,
        members,
        station,
        id,
    };
    assert_eq!(fx.status(T).eligible_pool_size, 11);
    let last_called = fx
        .status(CLOSE)
        .panel
        .called
        .iter()
        .filter(|c| c.called_at == LAST_CALL)
        .count();
    assert_eq!(last_called, 2, "the last called are awaited past the close");
    fx
}

fn call_of(status: &EquivCaseStatus, juror: &Keypair) -> Option<CalledJuror> {
    status
        .panel
        .called
        .iter()
        .find(|c| c.juror == addr(juror))
        .copied()
}

impl LateFixture {
    fn status(&self, now: i64) -> EquivCaseStatus {
        let station = self.station.public_key();
        let case = &equivocation_cases(&self.db, &station).unwrap()[0];
        equivocation_case_status(
            &self.db,
            &[],
            case,
            &short_response(),
            ANCHOR,
            now,
            &station,
        )
        .unwrap()
    }

    fn resolution(&self, now: i64) -> EquivResolution {
        self.status(now).resolution
    }

    fn verdict_of(&self, juror: &Keypair, now: i64) -> Option<bool> {
        call_of(&self.status(now), juror)
            .expect("juror was called")
            .ruling
    }

    fn called_last(&self, now: i64) -> Vec<&Keypair> {
        let status = self.status(now);
        let late: Vec<&Keypair> = self
            .members
            .iter()
            .filter(|m| {
                call_of(&status, m).is_some_and(|c| c.called_at == LAST_CALL && c.ruling.is_none())
            })
            .collect();
        assert_eq!(late.len(), 2, "two silent jurors from the last call");
        late
    }

    fn ballot(&self, juror: &Keypair, at: i64) -> SignedPayload<EquivocationBallot> {
        SignedPayload::sign(
            EquivocationBallot {
                equivocation_id: self.id,
                juror: addr(juror),
                round: 0,
                decision: VerdictDecision::Overturn,
                cast_at: at,
            },
            juror,
        )
    }

    fn cast(&self, juror: &Keypair, now: i64) -> Result<(), Error> {
        append_equivocation_ballot(
            &self.db,
            &[],
            &short_response(),
            ANCHOR,
            self.ballot(juror, now),
            now,
            &self.station.public_key(),
        )
    }

    fn append_ungated(&self, juror: &Keypair, at: i64) {
        AppendLog::new(&self.db)
            .append(self.ballot(juror, at), at)
            .unwrap();
    }

    fn reseat(&self, requester: &Keypair, round: u64, now: i64) -> Result<(), Error> {
        let signed = SignedPayload::sign(
            EquivocationReseat {
                equivocation_id: self.id,
                requester: addr(requester),
                round,
                requested_at: now,
            },
            requester,
        );
        append_equivocation_reseat(
            &self.db,
            &[],
            &short_response(),
            ANCHOR,
            signed,
            now,
            &self.station.public_key(),
        )
    }

    fn push_log_tail_to(&self, at: i64) {
        let bystander = kp("equiv:late:bystander");
        let request = CertificateRequest::new(addr(&bystander), CAP, 100, at);
        AppendLog::new(&self.db)
            .append(SignedPayload::sign(request, &bystander), at)
            .unwrap();
    }

    fn sweep(&self, now: i64) -> EquivResolution {
        let case = &equivocation_cases(&self.db, &self.station.public_key()).unwrap()[0];
        resolve_equivocation(
            &self.db,
            &[],
            &self.station,
            case,
            &short_response(),
            ANCHOR,
            now,
        )
        .unwrap()
    }

    fn log_len(&self) -> u64 {
        AppendLog::new(&self.db).tail().unwrap().unwrap().seq
    }
}

#[test]
fn a_ballot_admitted_after_the_round_closed_is_refused() {
    let fx = late_setup();
    assert_eq!(fx.resolution(CLOSE + 50), EquivResolution::Lapsed);
    for juror in fx.called_last(CLOSE + 50) {
        let refused = fx.cast(juror, CLOSE + 100);
        assert!(
            matches!(refused, Err(Error::WindowClosed)),
            "expected WindowClosed, got {refused:?}"
        );
    }
    assert_eq!(fx.resolution(CLOSE + 150), EquivResolution::Lapsed);
    let before = fx.log_len();
    assert_eq!(fx.sweep(CLOSE + 150), EquivResolution::Lapsed);
    assert_eq!(fx.log_len(), before);
}

#[test]
fn a_late_ballot_already_on_the_log_is_inert_on_replay() {
    let fx = late_setup();
    for juror in fx.called_last(CLOSE + 50) {
        fx.append_ungated(juror, CLOSE + 100);
    }
    assert_eq!(fx.resolution(CLOSE + 150), EquivResolution::Lapsed);
    let before = fx.log_len();
    assert_eq!(fx.sweep(CLOSE + 150), EquivResolution::Lapsed);
    assert_eq!(fx.log_len(), before);

    fx.reseat(&fx.members[5], 1, CLOSE + 200).unwrap();
    let status = fx.status(CLOSE + 250);
    assert_eq!(
        (status.round, status.resolution),
        (1, EquivResolution::Pending)
    );
}

#[test]
fn a_ballot_at_the_close_is_refused_and_one_a_second_before_counts() {
    let fx = late_setup();
    let late = fx.called_last(CLOSE - 1);
    fx.cast(late[0], CLOSE - 1).unwrap();
    let refused = fx.cast(late[1], CLOSE);
    assert!(
        matches!(refused, Err(Error::WindowClosed)),
        "expected WindowClosed, got {refused:?}"
    );
    assert_eq!(fx.verdict_of(late[0], CLOSE), Some(true));
    assert_eq!(fx.resolution(CLOSE), EquivResolution::Lapsed);
}

#[test]
fn the_round_close_is_judged_at_the_admission_instant() {
    let fx = late_setup();
    let juror = fx.called_last(CLOSE - 5)[0];
    fx.push_log_tail_to(CLOSE);
    let refused = fx.cast(juror, CLOSE - 5);
    assert!(
        matches!(refused, Err(Error::WindowClosed)),
        "expected WindowClosed, got {refused:?}"
    );
}

#[test]
fn a_raw_ballot_at_the_close_is_inert_and_one_a_second_before_counts() {
    let fx = late_setup();
    let late = fx.called_last(CLOSE - 1);
    fx.append_ungated(late[0], CLOSE - 1);
    fx.append_ungated(late[1], CLOSE);
    assert_eq!(fx.verdict_of(late[0], CLOSE), Some(true));
    assert_eq!(fx.verdict_of(late[1], CLOSE), None);
}

#[test]
fn late_ballots_in_a_reseated_round_are_refused() {
    let fx = late_setup();
    let late = fx.called_last(CLOSE + 50);
    fx.reseat(&fx.members[5], 1, CLOSE + 50).unwrap();
    for juror in late {
        let refused = fx.cast(juror, CLOSE + 100);
        assert!(
            matches!(refused, Err(Error::WindowClosed)),
            "expected WindowClosed, got {refused:?}"
        );
    }
    let status = fx.status(CLOSE + 150);
    assert_eq!(
        (status.round, status.resolution),
        (1, EquivResolution::Pending)
    );
}

#[test]
fn a_refused_equivocation_ballot_names_its_cause() {
    let fx = late_setup();
    let juror = fx.called_last(CLOSE - 5)[0];
    let ahead = CLOSE - 5 + CLOCK_SKEW_TOLERANCE_SECS + 1;
    let future_dated = append_equivocation_ballot(
        &fx.db,
        &[],
        &short_response(),
        ANCHOR,
        fx.ballot(juror, ahead),
        CLOSE - 5,
        &fx.station.public_key(),
    );
    assert_eq!(
        future_dated.unwrap_err().to_string(),
        "record is dated ahead of the station's clock; check this device's date and time"
    );
    assert_eq!(
        fx.cast(juror, CLOSE).unwrap_err().to_string(),
        "the window for this action has closed"
    );
}

#[test]
fn a_refused_reseat_names_its_cause() {
    let fx = setup();
    let reseat = |who: &Keypair, now: i64| {
        let signed = SignedPayload::sign(
            EquivocationReseat {
                equivocation_id: fx.id,
                requester: addr(who),
                round: 1,
                requested_at: now,
            },
            who,
        );
        append_equivocation_reseat(
            &fx.db,
            &[],
            &params(),
            ANCHOR,
            signed,
            now,
            &fx.station.public_key(),
        )
        .unwrap_err()
        .to_string()
    };
    assert_eq!(
        reseat(&fx.members[2], T + 10),
        "this equivocation case cannot be re-seated right now"
    );
    assert_eq!(
        reseat(&fx.subject, T + 1000),
        "the subject of a case cannot re-seat it"
    );
    assert_eq!(
        reseat(&kp("equiv:stranger"), T + 1000),
        "the requester is not an established member"
    );
}
