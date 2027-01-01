//! End-to-end tests for the sortition jury: deterministic draw, ties, verdict
//! gating, majority enactment (uphold voids / reject settles), reserves for silent
//! jurors, and the fail-open lapse.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, SecretKey};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::dispute::{DisputeRecord, SignedDispute};
use rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
use rrn_ledger::settlement::BalanceView;
use rrn_ledger::state::{CancelReason, LedgerSnapshot, TransactionState};
use rrn_ledger::transaction::{TransactionConfirmation, TransactionId, TransactionProposal};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use rrn_ledger::enrollment::EnrollmentBasis;
use rrn_reputation::testutil::{
    earn_standing, enroll, establish, establish_members, settle_trade, vouch,
};

use rrn_dispute::escalation::{
    escalation_ballots, escalation_electorate, escalation_of, EscalationBallot, EscalationReason,
    EscalationRecord, SignedEscalation, SignedEscalationBallot,
};
use rrn_dispute::panel::{resolve_panel, Ruling, Start};
use rrn_dispute::resolution::{
    append_escalation_ballot, append_verdict, find_disputed, open_escalation, resolve, Resolution,
};
use rrn_dispute::sortition::{
    calling_order, disputed_info, eligible_pool, sortition_seed, DisputedInfo, Pool,
};
use rrn_dispute::verdict::{verdicts, JurorVerdict, SignedVerdict};
use rrn_dispute::DisputeParams;

const ANCHOR: &[u8] = b"commons";
/// Ten 30-day months in, so seeded standing is decay-free at scoring time.
const T: i64 = 10 * 30 * 86_400;

fn fresh_db() -> Database {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    db
}

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

// --- Reputation seeding (the shared ADR-0038 helpers) ---------------------------

/// The one community station key every test in this file shares: standing-earning
/// settlements, the resolution settlement, and every derivation pin against the
/// same key, so station-signed records count under the station-signer pin exactly as
/// before (invariant 2 — the genuine path is unchanged).
fn test_station() -> Keypair {
    Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes([7u8; 32]))
}

// --- Dispute setup ------------------------------------------------------------

/// Appends proposal → confirmation → dispute so `sender`→`receiver` is Disputed,
/// admitting the dispute entry at `at`. The raiser's signed `opened_at` also reads
/// `at`, matching the admission time.
fn append_disputed(
    db: &Database,
    sender: &Keypair,
    receiver: &Keypair,
    amount: i64,
    at: i64,
) -> TransactionId {
    append_disputed_admitted(db, sender, receiver, amount, at, at)
}

/// Like [`append_disputed`], but lets the raiser's signed `opened_at`
/// (`party_opened_at`) diverge from the station's admission time (`admit_at`) for
/// the dispute entry. The sortition draw and resolution window must key on
/// `admit_at`, never on `party_opened_at` (ADR-0022).
fn append_disputed_admitted(
    db: &Database,
    sender: &Keypair,
    receiver: &Keypair,
    amount: i64,
    admit_at: i64,
    party_opened_at: i64,
) -> TransactionId {
    let mut log = AppendLog::new(db);
    let proposal = TransactionProposal::new(
        addr(sender),
        addr(receiver),
        amount,
        None,
        0,
        1,
        i64::MAX / 2,
    );
    let id = proposal.id;
    log.append(SignedPayload::sign(proposal, sender), 0)
        .unwrap();
    log.append(
        SignedPayload::sign(
            TransactionConfirmation {
                proposal_id: id,
                confirmer: addr(receiver),
                confirmed_at: admit_at,
            },
            receiver,
        ),
        0,
    )
    .unwrap();
    let dispute = DisputeRecord {
        proposal_id: id,
        raiser: addr(sender),
        reason: "goods never arrived".into(),
        evidence_hash: None,
        opened_at: party_opened_at,
    };
    log.append(SignedDispute::sign(dispute, sender), admit_at)
        .unwrap();
    id
}

fn params() -> DisputeParams {
    DisputeParams {
        window_seconds: 1000,
        juror_response_seconds: 500,
        answer_seconds: 0,
        panel_size: 3,
        // No appeal delay: these jury-only tests enact a ruling immediately.
        appeal_window_seconds: 0,
        escalation_window_seconds: 500,
    }
}

/// The deterministic calling order for a dispute.
fn sequence(db: &Database, tx_id: &TransactionId) -> Vec<Address> {
    let station = test_station().public_key();
    let info = disputed_info(db, tx_id, &station).unwrap();
    calling_order(db, &[], tx_id, &info, ANCHOR, &station).unwrap()
}

fn kp_for<'a>(members: &'a [Keypair], who: &Address) -> &'a Keypair {
    members
        .iter()
        .find(|m| &addr(m) == who)
        .expect("juror keypair")
}

fn signed_verdict(
    tx_id: &TransactionId,
    juror: &Keypair,
    uphold: bool,
    cast_at: i64,
) -> SignedVerdict {
    SignedVerdict::sign(
        JurorVerdict {
            proposal_id: *tx_id,
            juror: addr(juror),
            uphold,
            cast_at,
        },
        juror,
    )
}

/// `juror`'s ruling as `(uphold, admitted_at)`.
fn ruling_of(rulings: &[Ruling], juror: &Address) -> Option<(bool, i64)> {
    rulings
        .iter()
        .find(|r| r.juror == *juror)
        .map(|r| (r.uphold, r.admitted_at))
}

// --- Escalation setup ---------------------------------------------------------

/// Params with a real appeal window and escalation sub-window, both comfortably
/// inside a long overall window.
fn esc_params() -> DisputeParams {
    DisputeParams {
        window_seconds: 100_000,
        juror_response_seconds: 500,
        answer_seconds: 0,
        panel_size: 3,
        appeal_window_seconds: 1000,
        escalation_window_seconds: 5000,
    }
}

fn signed_escalation(
    tx_id: &TransactionId,
    initiator: &Keypair,
    reason: EscalationReason,
    opened_at: i64,
) -> SignedEscalation {
    SignedEscalation::sign(
        EscalationRecord {
            proposal_id: *tx_id,
            initiator: addr(initiator),
            reason,
            opened_at,
        },
        initiator,
    )
}

fn signed_ballot(
    tx_id: &TransactionId,
    voter: &Keypair,
    uphold: bool,
    cast_at: i64,
) -> SignedEscalationBallot {
    SignedEscalationBallot::sign(
        EscalationBallot {
            proposal_id: *tx_id,
            voter: addr(voter),
            uphold,
            cast_at,
        },
        voter,
    )
}

/// The disputed amount in [`cannot_seat_setup`]. Not the ring's 300: the
/// parties' first ring trade is `alice → bob` for 300 at nonce 0, the exact
/// proposal [`append_disputed`] would sign, so the dispute would share its
/// transaction id with a trade that has already settled.
const CANNOT_SEAT_TX_CENTI: i64 = 350;

/// A dispute whose jury pool is too small to seat a panel: three established
/// members, two of whom are the parties. Two more have been established since it
/// was raised, who can vote but were never in the pool. Returns the parties, the
/// one member who was, and the disputed transaction id.
fn cannot_seat_setup(db: &Database) -> (Keypair, Keypair, Keypair, TransactionId) {
    let members = establish_members(db, &test_station(), 3, T);
    let [alice, bob, lone] = <[Keypair; 3]>::try_from(members).ok().unwrap();
    let tx = append_disputed(db, &alice, &bob, CANNOT_SEAT_TX_CENTI, T);
    establish_members(db, &test_station(), 2, T);
    (alice, bob, lone, tx)
}

// --- Tests --------------------------------------------------------------------

#[test]
fn the_draw_is_deterministic_and_covers_the_pool() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);

    let seq1 = sequence(&db, &tx);
    let seq2 = sequence(&db, &tx);
    assert_eq!(seq1, seq2, "the draw must be a pure function of the log");
    // Every established member (none is a party) appears exactly once.
    assert_eq!(seq1.len(), members.len());
    for m in &members {
        assert!(seq1.contains(&addr(m)));
    }
}

#[test]
fn party_opened_at_is_ignored_for_the_pool_and_window() {
    // The raiser signs an `opened_at` far from the truth in both directions; the
    // station admits the dispute at the real time `T`. `disputed_info` must report
    // the admitted time, and the pool and its weights must be those of an honest
    // dispute admitted at the same instant — a lying party cannot shift who is
    // eligible or the resolution window (ADR-0022). The signed value is part of
    // the record, so it does change the digest the order is drawn from.
    for lie in [T - 5_000_000, T + 5_000_000] {
        let honest = fresh_db();
        let liar = fresh_db();
        let members: Vec<Keypair> = (0..5).map(|_| Keypair::generate()).collect();
        for db in [&honest, &liar] {
            establish(db, &test_station(), &members, T);
        }
        let (alice, bob) = (Keypair::generate(), Keypair::generate());

        // Same parties, same amount, same admission time; only the signed
        // `opened_at` differs between the two logs.
        let tx_honest = append_disputed(&honest, &alice, &bob, 300, T);
        let tx_liar = append_disputed_admitted(&liar, &alice, &bob, 300, T, lie);
        assert_eq!(tx_honest, tx_liar, "same parties/amount/nonce ⇒ same tx id");

        let info = disputed_info(&liar, &tx_liar, &test_station().public_key()).unwrap();
        assert_eq!(
            info.opened_at, T,
            "opened_at must be the admitted time, not the party's signed lie ({lie})"
        );

        let pool = |db: &Database, tx: &TransactionId| {
            let station = test_station().public_key();
            let info = disputed_info(db, tx, &station).unwrap();
            let pool = eligible_pool(db, &[], &info, info.opened_at, info.opened_seq, &station);
            sorted(pool.unwrap())
        };
        assert_eq!(
            pool(&liar, &tx_liar),
            pool(&honest, &tx_honest),
            "the pool must not depend on the party's signed opened_at ({lie})"
        );
    }
}

#[test]
fn a_partys_voucher_is_called_after_everyone_untied() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    // Make one established member a party, and have another vouch for that party.
    let alice = members[0].clone(); // sender is an established member
    let bob = Keypair::generate();
    vouch(&db, &members[1], &addr(&alice), T); // members[1] vouches for the party
    let tx = append_disputed(&db, &alice, &bob, 300, T);

    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    let pool = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();

    // The party (members[0]) is out; its voucher (members[1]) is tied.
    assert!(!pool_has(&pool, &addr(&alice)));
    assert_eq!(pool.tied.len(), 1);
    assert_eq!(pool.tied[0].0, addr(&members[1]));
    assert_eq!(pool.untied.len(), 3);
    assert_eq!(sequence(&db, &tx)[3], addr(&members[1]));
}

#[test]
fn a_panel_is_filled_from_the_tied_when_no_one_else_is_left() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 4, T);
    let alice = members[0].clone();
    let bob = Keypair::generate();
    // Everyone else vouches for the party, so nobody is untied.
    vouch(&db, &members[1], &addr(&alice), T);
    vouch(&db, &members[2], &addr(&alice), T);
    vouch(&db, &members[3], &addr(&alice), T);
    let tx = append_disputed(&db, &alice, &bob, 300, T);

    let order = sequence(&db, &tx);
    assert_eq!(order.len(), 3);
    assert!(!order.contains(&addr(&alice)));
}

#[test]
fn two_uphold_verdicts_void_the_transfer() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let seq = sequence(&db, &tx);
    let station = test_station();

    // The first two seated jurors uphold.
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[0]), true, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[1]), true, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();

    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 20).unwrap();
    assert_eq!(outcome, Resolution::Upheld);

    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(matches!(
        snapshot.get(&tx),
        Some(TransactionState::Cancelled {
            reason: CancelReason::DisputeUpheld,
            ..
        })
    ));
}

#[test]
fn two_reject_verdicts_settle_the_transaction() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let seq = sequence(&db, &tx);
    let station = test_station();

    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[0]), false, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[1]), false, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();

    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 20).unwrap();
    assert_eq!(outcome, Resolution::Rejected);

    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(matches!(
        snapshot.get(&tx),
        Some(TransactionState::Settled { .. })
    ));
    // The confirmed transfer moved: alice -300, bob +300.
    let balances = BalanceView::new(&db, test_station().public_key());
    assert_eq!(balances.balance_of(&addr(&alice)).unwrap(), -300);
    assert_eq!(balances.balance_of(&addr(&bob)).unwrap(), 300);
}

#[test]
fn a_silent_juror_stays_called_and_one_more_joins() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 6, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    // Short juror deadline so a no-show is quick; long overall window.
    let p = DisputeParams {
        window_seconds: 1000,
        juror_response_seconds: 10,
        answer_seconds: 0,
        panel_size: 3,
        appeal_window_seconds: 0,
        escalation_window_seconds: 500,
    };
    let seq = sequence(&db, &tx);

    // seq[0] votes in time; seq[1] and seq[2] go silent past their deadline.
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[0]), true, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();

    // After the deadline, one more is called for each of seq[1] and seq[2].
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    let existing = verdicts(&db, &tx, info.opened_seq).unwrap();
    let start = Start {
        at: T,
        after_seq: info.opened_seq,
    };
    let panel = resolve_panel(&seq, &existing, start, T + 1000, &p, T + 15);
    let called: Vec<Address> = panel.called.iter().map(|c| c.juror).collect();
    assert_eq!(called, seq[..5]);
    assert!(panel.may_rule(&seq[1]), "a late juror may still rule");

    // A juror called late rules, and a second uphold reaches the majority.
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[3]), true, T + 12),
        T + 12,
        &test_station().public_key(),
    )
    .unwrap();
    let station = test_station();
    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 15).unwrap();
    assert_eq!(outcome, Resolution::Upheld);
}

#[test]
fn an_unresolved_dispute_lapses_and_settles() {
    let db = fresh_db();
    let _members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let station = test_station();

    // No verdicts. Before the window closes: still pending.
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 500).unwrap(),
        Resolution::Pending
    );
    // A verdict can still be admitted at the window's last instant, so it is
    // still pending there.
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 1000).unwrap(),
        Resolution::Pending
    );
    // Past it: it lapses to the confirmed status quo.
    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 1001).unwrap();
    assert_eq!(outcome, Resolution::Lapsed);
    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(matches!(
        snapshot.get(&tx),
        Some(TransactionState::Settled { .. })
    ));
}

#[test]
fn a_non_juror_verdict_is_refused() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let seq = sequence(&db, &tx);

    // seq[3] is a reserve, not one of the first three, so before anyone's time
    // runs out it has not been called.
    let err = append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[3]), true, T + 1),
        T + 1,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::NotSeated)));

    // A party (never eligible) is likewise refused.
    let err = append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, &alice, true, T + 1),
        T + 1,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::NotSeated)));
}

#[test]
fn a_second_verdict_from_a_juror_is_refused() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let seq = sequence(&db, &tx);

    let j0 = kp_for(&members, &seq[0]);
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, j0, true, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();
    let err = append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, j0, false, T + 6),
        T + 6,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::AlreadyVoted)));
}

// --- Escalation & appeal (ADR-0014 §5, ADR-0045) ------------------------------

/// Opens a cannot-seat escalation as `initiator` at T+5 and casts `ballots` at
/// T+10.
fn cannot_seat_vote(
    db: &Database,
    tx: &TransactionId,
    initiator: &Keypair,
    ballots: &[(&Keypair, bool)],
) {
    let p = esc_params();
    open_escalation(
        db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(tx, initiator, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();
    for (voter, uphold) in ballots {
        append_escalation_ballot(
            db,
            &[],
            &p,
            signed_ballot(tx, voter, *uphold, T + 10),
            T + 10,
            &test_station().public_key(),
        )
        .unwrap();
    }
}

/// A log written before such a vote was refused still replays, and the vote
/// still cancels nothing.
#[test]
fn a_one_voter_vote_already_on_the_log_cancels_nothing() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 3, T);
    let [alice, bob, lone] = <[Keypair; 3]>::try_from(members).ok().unwrap();
    let tx = append_disputed(&db, &alice, &bob, CANNOT_SEAT_TX_CENTI, T);
    let p = esc_params();
    let station = test_station();
    let mut log = AppendLog::new(&db);
    log.append(
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
    )
    .unwrap();
    log.append(signed_ballot(&tx, &lone, true, T + 10), T + 10)
        .unwrap();

    // While the escalation window is open, it is pending.
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 100).unwrap(),
        Resolution::EscalationPending
    );
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 6000).unwrap(),
        Resolution::EscalationLapsed
    );
}

#[test]
fn members_established_since_can_cancel_what_no_jury_could_hear() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 3, T);
    let [alice, bob, lone] = <[Keypair; 3]>::try_from(members).ok().unwrap();
    let tx = append_disputed(&db, &alice, &bob, CANNOT_SEAT_TX_CENTI, T);
    let p = esc_params();
    let station = test_station();
    let since = establish_members(&db, &test_station(), 2, T);
    cannot_seat_vote(&db, &tx, &alice, &[(&lone, true), (&since[0], true)]);

    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 6000).unwrap(),
        Resolution::EscalationUpheld
    );
    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(matches!(
        snapshot.get(&tx),
        Some(TransactionState::Cancelled {
            reason: CancelReason::DisputeUpheld,
            ..
        })
    ));
}

#[test]
fn escalation_opened_at_is_ignored_for_the_window_and_electorate() {
    // The initiator signs an `opened_at` far in the past (T - 4000), but the station
    // admits the appeal at T + 20. Both the vote's window and the ballot-counting
    // window must run from the admission time, never the signed lie (ADR-0022 §5).
    //
    // The ballots are cast at T + 2000: inside the admission-anchored window
    // [T+20, T+20+5000], but OUTSIDE the window the lie would imply
    // ([T-4000, T-4000+5000] = [T-4000, T+1000]). If the escalation still keyed on
    // the signed `opened_at`, they would fall outside the window and the ruling
    // would stand; anchored on admission, they are counted and overturn it.
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = esc_params();
    let seq = sequence(&db, &tx);
    let station = test_station();
    for who in [0, 1] {
        append_verdict(
            &db,
            &[],
            &p,
            ANCHOR,
            signed_verdict(&tx, kp_for(&members, &seq[who]), true, T + 10),
            T + 10,
            &test_station().public_key(),
        )
        .unwrap();
    }

    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &bob, EscalationReason::Appeal, T - 4000),
        T + 20, // admission time
        &test_station().public_key(),
    )
    .unwrap();
    for m in &members[0..3] {
        append_escalation_ballot(
            &db,
            &[],
            &p,
            signed_ballot(&tx, m, false, T + 2000),
            T + 2000,
            &test_station().public_key(),
        )
        .unwrap();
    }

    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 6000).unwrap(),
        Resolution::EscalationRejected,
        "the ballots must be counted against the admission-anchored window, not the signed opened_at"
    );
}

#[test]
fn a_vote_against_cancelling_leaves_the_payment() {
    let db = fresh_db();
    let (alice, bob, lone, tx) = cannot_seat_setup(&db);
    let p = esc_params();
    let station = test_station();
    cannot_seat_vote(&db, &tx, &alice, &[(&lone, false)]);

    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 6000).unwrap();
    assert_eq!(outcome, Resolution::EscalationLapsed);
    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(matches!(
        snapshot.get(&tx),
        Some(TransactionState::Settled { .. })
    ));
    // The ring trades that established the parties net to zero, so the
    // balances are the disputed transfer alone.
    let balances = BalanceView::new(&db, test_station().public_key());
    assert_eq!(
        balances.balance_of(&addr(&alice)).unwrap(),
        -CANNOT_SEAT_TX_CENTI
    );
    assert_eq!(
        balances.balance_of(&addr(&bob)).unwrap(),
        CANNOT_SEAT_TX_CENTI
    );
}

#[test]
fn an_escalation_nobody_votes_in_lapses_open_and_settles() {
    let db = fresh_db();
    let (alice, _bob, _lone, tx) = cannot_seat_setup(&db);
    let p = esc_params();
    let station = test_station();

    // Escalated, but nobody votes.
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();

    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 6000).unwrap();
    assert_eq!(outcome, Resolution::EscalationLapsed);
    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(matches!(
        snapshot.get(&tx),
        Some(TransactionState::Settled { .. })
    ));
}

#[test]
fn a_party_appeals_a_jury_ruling_and_the_electorate_overturns_it() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = esc_params();
    let seq = sequence(&db, &tx);
    let station = test_station();

    // The jury upholds the dispute (2 of 3).
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[0]), true, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[1]), true, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();

    // Before enactment, the ruling sits in its appeal window.
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 20).unwrap(),
        Resolution::AwaitingAppeal
    );

    // The losing party (sender) appeals; the electorate rejects the dispute,
    // overturning the jury.
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::Appeal, T + 20),
        T + 20,
        &test_station().public_key(),
    )
    .unwrap();
    for m in &members[0..3] {
        append_escalation_ballot(
            &db,
            &[],
            &p,
            signed_ballot(&tx, m, false, T + 30),
            T + 30,
            &test_station().public_key(),
        )
        .unwrap();
    }

    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 6000).unwrap();
    assert_eq!(outcome, Resolution::EscalationRejected);
    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(
        matches!(snapshot.get(&tx), Some(TransactionState::Settled { .. })),
        "the electorate overturned the jury's uphold, so the transfer settles"
    );
}

#[test]
fn an_unappealed_jury_ruling_enacts_once_the_appeal_window_closes() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = esc_params();
    let seq = sequence(&db, &tx);
    let station = test_station();

    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[0]), true, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[1]), true, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();

    // Ruling at T+10; appeal window is 1000. Inside it: held. Past it: enacted.
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 500).unwrap(),
        Resolution::AwaitingAppeal
    );
    let outcome = resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 2000).unwrap();
    assert_eq!(outcome, Resolution::Upheld);
    let snapshot =
        LedgerSnapshot::derive(&AppendLog::new(&db), &test_station().public_key()).unwrap();
    assert!(matches!(
        snapshot.get(&tx),
        Some(TransactionState::Cancelled {
            reason: CancelReason::DisputeUpheld,
            ..
        })
    ));
}

#[test]
fn escalation_and_ballot_gates_refuse_the_illegitimate() {
    let db = fresh_db();
    // Five established members: the pool can seat a panel, so CannotSeat is invalid.
    let _members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = esc_params();

    // Escalate CannotSeat when the pool (5) can seat a panel: refused.
    let err = open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::NotEscalatable)));

    // Appeal with no jury ruling yet: refused.
    let err = open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::Appeal, T + 5),
        T + 5,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::NotEscalatable)));

    // A non-party cannot open an escalation.
    let stranger = Keypair::generate();
    let err = open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &stranger, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::NotAParty)));
}

#[test]
fn escalation_ballot_gate_refuses_ineligible_double_and_out_of_window() {
    let db = fresh_db();
    let (alice, _bob, lone, tx) = cannot_seat_setup(&db);
    let p = esc_params();

    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();

    // A non-established stranger is not in the electorate.
    let stranger = Keypair::generate();
    let err = append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &stranger, true, T + 10),
        T + 10,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::VoterNotEstablished)));

    // A ballot dated into the future beyond the clock-skew tolerance is refused;
    // its signed `cast_at` is testimony, bounded only from above (ADR-0022 §3).
    let err = append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &lone, true, T + 10 + CLOCK_SKEW_TOLERANCE_SECS + 1),
        T + 10,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::FutureDated)));

    // The lone member votes once, then a second ballot is refused.
    append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &lone, true, T + 10),
        T + 10,
        &test_station().public_key(),
    )
    .unwrap();
    let err = append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &lone, false, T + 11),
        T + 11,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::AlreadyVoted)));

    // A second escalation on the same dispute is refused.
    let err = open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 12),
        T + 12,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::AlreadyEscalated)));
}

#[test]
fn the_escalation_window_runs_in_full_past_the_disputes_window() {
    let db = fresh_db();
    let (alice, _bob, lone, tx) = cannot_seat_setup(&db);
    // The dispute's window closes at T+100; the vote opened at T+50 runs to
    // T+5050.
    let p = DisputeParams {
        window_seconds: 100,
        escalation_window_seconds: 5000,
        ..esc_params()
    };

    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 50),
        T + 50,
        &test_station().public_key(),
    )
    .unwrap();

    // A ballot at the vote's last instant is accepted...
    append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &lone, true, T + 5050),
        T + 5050,
        &test_station().public_key(),
    )
    .unwrap();
    // ...and one just after it is not.
    let err = append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &lone, true, T + 5051),
        T + 5051,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::WindowClosed)));
}

#[test]
fn find_disputed_lists_the_frozen_transaction() {
    let db = fresh_db();
    let _members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    assert_eq!(
        find_disputed(&db, &test_station().public_key()).unwrap(),
        vec![tx]
    );

    // No verdicts cast yet.
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    assert!(verdicts(&db, &tx, info.opened_seq).unwrap().is_empty());
}

// --- Bootstrap grace (ADR-0015) ---------------------------------------------

#[test]
fn grace_seats_founders_in_the_jury_pool() {
    // A brand-new community: no established members, so the jury pool would be
    // empty and every dispute would lapse — unless the founders are seated.
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let founder_addrs: Vec<Address> = founders.iter().map(addr).collect();

    // The two parties are not founders and are always recused.
    let (sender, receiver) = (Keypair::generate(), Keypair::generate());
    let info = DisputedInfo {
        sender: addr(&sender),
        receiver: addr(&receiver),
        raiser: addr(&sender),
        opened_at: T,
        // No real dispute entry in this synthetic case; the pool is bounded by the
        // explicit `max_seq` argument below, so a whole-log bound stands in.
        opened_seq: u64::MAX,
    };
    let p = params();

    // With founders supplied, the pool is exactly the four founders (none is a
    // party), enough to seat a panel of three.
    let pool = eligible_pool(
        &db,
        &founder_addrs,
        &info,
        T,
        u64::MAX,
        &test_station().public_key(),
    )
    .unwrap();
    let members: Vec<Address> = pool.iter().map(|(a, _)| *a).collect();
    assert_eq!(members.len(), 4);
    for f in &founder_addrs {
        assert!(members.contains(f));
    }
    assert!(pool.iter().count() >= p.panel_size);

    // Without founders (the steady-state call), the fresh community seats no one.
    let empty = eligible_pool(&db, &[], &info, T, u64::MAX, &test_station().public_key()).unwrap();
    assert_eq!(empty, Pool::default());
}

#[test]
fn grace_still_recuses_a_party_who_is_a_founder() {
    // A founder who is also a party to the dispute is never eligible on it.
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let founder_addrs: Vec<Address> = founders.iter().map(addr).collect();

    // Make founder[0] the sender.
    let receiver = Keypair::generate();
    let info = DisputedInfo {
        sender: addr(&founders[0]),
        receiver: addr(&receiver),
        raiser: addr(&founders[0]),
        opened_at: T,
        opened_seq: u64::MAX,
    };

    let pool = eligible_pool(
        &db,
        &founder_addrs,
        &info,
        T,
        u64::MAX,
        &test_station().public_key(),
    )
    .unwrap();
    let members: Vec<Address> = pool.iter().map(|(a, _)| *a).collect();
    assert_eq!(members.len(), 3);
    assert!(!members.contains(&addr(&founders[0])));
}

// --- Position-bounded pool, electorate, and weights (ADR-0022 §5) --------------
//
// The jury pool, its ties, and every draw weight are computed over the log
// prefix ending at the dispute's admission seq, never the whole log filtered by
// time. Nothing admitted after the dispute opened — whatever timestamp it back-dates
// to (ADR-0022 §3 makes arbitrarily-old testimony legal) — may enter the pool,
// recuse a candidate, or shift a weight. These port the governance regression
// (`a_back_dated_member_admitted_after_open_does_not_join_the_electorate`) to the
// three dispute-native derivations.

/// A deterministic keypair from a label, so two builds produce identical logs — the
/// basis of the cross-replica determinism test (mirrors `equivocation.rs::kp`).
fn kp(label: &str) -> Keypair {
    Keypair::from_secret(SecretKey::from_bytes(Hash::of(label.as_bytes()).to_bytes()))
}

fn pool_has(pool: &Pool, a: &Address) -> bool {
    pool.iter().any(|(x, _)| x == a)
}

fn pool_weight(pool: &Pool, a: &Address) -> u64 {
    pool.iter().find(|(x, _)| x == a).map(|(_, w)| *w).unwrap()
}

fn pool_size(pool: &Pool) -> usize {
    pool.iter().count()
}

/// The pool with each group in public-key order, to compare two of them.
fn sorted(mut pool: Pool) -> Pool {
    for group in [&mut pool.untied, &mut pool.tied, &mut pool.founders] {
        group.sort_by_key(|(a, _)| a.public_key().to_bytes());
    }
    pool
}

#[test]
fn a_back_dated_vouch_cannot_pack_the_jury_pool() {
    // Invariant 1: a member established by a vouch admitted *after* the dispute
    // opened — back-dated so its issued_at predates the open — must not join that
    // dispute's pool, and the drawn panel is byte-identical to the one drawn before
    // the vouch landed.
    let db = fresh_db();
    let jurors = establish_members(&db, &test_station(), 4, T);
    // A would-be juror with raw standing over the band but *unanchored* (nobody has
    // vouched for them): capped below the band, so not yet in the electorate.
    let newcomer = Keypair::generate();
    earn_standing(&db, &test_station(), &newcomer, &Keypair::generate(), T);

    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();

    let pool_before = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();
    let draw_before = sequence(&db, &tx);
    assert!(!pool_has(&pool_before, &addr(&newcomer)));
    assert_eq!(
        pool_size(&pool_before),
        4,
        "the four jurors; both parties recused"
    );

    // A back-dated anchoring vouch for the newcomer, admitted *after* the dispute's
    // seq: legal old testimony (ADR-0022 §3) that anchors them and reveals their
    // over-band raw composite.
    vouch(&db, &jurors[0], &addr(&newcomer), T);

    // Bounded at the dispute's admission seq, the pool and the draw are unchanged.
    let pool_after = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(!pool_has(&pool_after, &addr(&newcomer)));
    assert_eq!(pool_size(&pool_after), 4);
    assert_eq!(
        draw_before,
        sequence(&db, &tx),
        "the drawn panel is byte-identical after the back-dated vouch lands"
    );

    // The vector is real: without the bound (whole log) the newcomer packs the pool.
    let unbounded = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        u64::MAX,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(
        pool_has(&unbounded, &addr(&newcomer)),
        "the back-dated vouch anchors the newcomer in the unbounded pool"
    );
    assert_eq!(pool_size(&unbounded), 5);
}

#[test]
fn a_back_dated_settlement_does_not_shift_a_draw_weight() {
    // Invariant 4: a settlement admitted after the dispute opened must not change a
    // juror's draw weight for that dispute. In bootstrap grace the founders are
    // seated at the floor weight (1); a back-dated settlement raises a founder's raw
    // standing only in the unbounded view, never in the bounded pool.
    let db = fresh_db();
    let founders: Vec<Keypair> = (0..4).map(|_| Keypair::generate()).collect();
    let founder_addrs: Vec<Address> = founders.iter().map(addr).collect();
    // Enrolled, so the later trades are eligible events (ADR-0038 §8).
    enroll(
        &db,
        &test_station(),
        &founder_addrs[0],
        EnrollmentBasis::Pairing,
        0,
    );
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();

    let seed = sortition_seed(&tx, &Hash::of(b"a log"), ANCHOR);
    let pool_before = eligible_pool(
        &db,
        &founder_addrs,
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();
    let draw_before = pool_before.calling_order(seed);
    assert_eq!(
        pool_weight(&pool_before, &addr(&founders[0])),
        1,
        "a zero-standing founder is floored at weight 1"
    );

    // Back-dated settled trades for founders[0], admitted after the dispute seq.
    for nonce in 0..5 {
        // The settlement is signed by the community station so it counts under the
        // ledger station-signer pin; a non-station signer would be discarded and the
        // unbounded weight would never rise, hiding the vector this test proves bites.
        settle_trade(
            &db,
            &test_station(),
            &founders[0],
            &test_station(),
            nonce,
            T,
        );
    }

    let pool_after = eligible_pool(
        &db,
        &founder_addrs,
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();
    assert_eq!(
        pool_weight(&pool_after, &addr(&founders[0])),
        1,
        "the weight is bounded at the dispute seq — still the floor"
    );
    assert_eq!(
        draw_before,
        pool_after.calling_order(seed),
        "the draw is unchanged"
    );

    // Unbounded, the extra trades raise the weight — proof the bound bites.
    let unbounded = eligible_pool(
        &db,
        &founder_addrs,
        &info,
        info.opened_at,
        u64::MAX,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(
        pool_weight(&unbounded, &addr(&founders[0])) > 1,
        "the back-dated settlements raise the weight only in the unbounded view"
    );
}

#[test]
fn a_voucher_admitted_after_the_open_does_not_tie() {
    // Invariant 5: ties and pool agree on one prefix. A vouch from a juror for a
    // party, admitted after the dispute opened, must not tie that juror.
    let db = fresh_db();
    let jurors = establish_members(&db, &test_station(), 4, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();

    let pool_before = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(pool_has(&pool_before, &addr(&jurors[0])));

    // jurors[0] vouches for a party (alice) *after* the dispute opened, back-dated.
    vouch(&db, &jurors[0], &addr(&alice), T);

    // Bounded at the dispute seq, jurors[0] is still untied.
    let pool_after = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(
        pool_after.tied.is_empty(),
        "a vouch admitted after the open does not tie the voucher"
    );
    assert_eq!(pool_size(&pool_after), 4);

    // Unbounded, the same vouch ties jurors[0] (proof the bound bites).
    let unbounded = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        u64::MAX,
        &test_station().public_key(),
    )
    .unwrap();
    assert_eq!(unbounded.tied.len(), 1);
    assert_eq!(unbounded.tied[0].0, addr(&jurors[0]));
}

#[test]
fn two_replicas_with_post_open_back_dated_evidence_draw_the_same_panel() {
    // Invariant 6 (jury): the draw is a pure function of the bounded log, so two
    // replicas built from the same operations — including a vouch admitted after the
    // dispute opened — seat a byte-identical panel. Deterministic keypairs make the
    // two builds identical logs.
    let build = || {
        let db = fresh_db();
        let jurors: Vec<Keypair> = (0..4).map(|i| kp(&format!("juror:{i}"))).collect();
        establish(&db, &test_station(), &jurors, T);
        let newcomer = kp("newcomer");
        earn_standing(&db, &test_station(), &newcomer, &kp("partner:newcomer"), T);
        let (alice, bob) = (kp("alice"), kp("bob"));
        let tx = append_disputed(&db, &alice, &bob, 300, T);
        // Post-open, back-dated anchoring vouch — inert under the bound on both.
        vouch(&db, &jurors[0], &addr(&newcomer), T);
        sequence(&db, &tx)
    };
    let (a, b) = (build(), build());
    assert_eq!(a, b, "two identical chains draw the identical panel");
    assert!(!a.is_empty());
}

#[test]
fn a_back_dated_vouch_cannot_pack_the_escalation_electorate() {
    // Invariant 2: a member established by a vouch admitted after the escalation's
    // admission seq is neither in its electorate nor counted; their ballot is refused.
    let db = fresh_db();
    let (alice, _bob, lone, tx) = cannot_seat_setup(&db);
    let p = esc_params();

    // A valid cannot-seat escalation (the pool is too small to seat a panel).
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    let (_esc, esc_at, esc_seq) = escalation_of(&db, &tx, info.opened_seq).unwrap().unwrap();

    // The electorate is the three established members who are not parties.
    let before = escalation_electorate(
        &db,
        &[],
        &info,
        esc_at,
        esc_seq,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(before.contains(&addr(&lone)));
    assert_eq!(before.len(), 3);

    // A newcomer earns over-band raw standing, then is anchored by a back-dated vouch
    // admitted *after* the escalation opened.
    let newcomer = Keypair::generate();
    earn_standing(&db, &test_station(), &newcomer, &Keypair::generate(), T);
    vouch(&db, &lone, &addr(&newcomer), T);

    // Bounded at the escalation's seq the newcomer never joins the electorate.
    let after = escalation_electorate(
        &db,
        &[],
        &info,
        esc_at,
        esc_seq,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(!after.contains(&addr(&newcomer)));
    assert_eq!(
        after.len(),
        3,
        "the electorate is bounded at the escalation seq"
    );

    // Unbounded, the newcomer would join — proof the bound bites.
    let unbounded = escalation_electorate(
        &db,
        &[],
        &info,
        esc_at,
        u64::MAX,
        &test_station().public_key(),
    )
    .unwrap();
    assert!(unbounded.contains(&addr(&newcomer)));

    // And the newcomer's ballot is refused (not in the bounded electorate).
    let err = append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &newcomer, true, esc_at + 10),
        esc_at + 10,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::VoterNotEstablished)));
}

#[test]
fn a_tail_anchored_dispute_bounds_to_the_whole_log() {
    // Invariant 8: when the dispute entry is the current tail, the prefix [1, seq] is
    // the whole log, so the bounded pool, weights, and draw equal the unbounded
    // (time-only) computation — a guard against an off-by-one in the bound.
    let db = fresh_db();
    let _jurors = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T); // the dispute is the tail
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    // Nothing is admitted after the dispute, so opened_seq is exactly the tail.
    assert_eq!(
        info.opened_seq,
        AppendLog::new(&db).tail().unwrap().unwrap().seq
    );

    let bounded = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        info.opened_seq,
        &test_station().public_key(),
    )
    .unwrap();
    let whole = eligible_pool(
        &db,
        &[],
        &info,
        info.opened_at,
        u64::MAX,
        &test_station().public_key(),
    )
    .unwrap();

    // Same members, groups and weights (compared pubkey-sorted), so the same draw.
    assert_eq!(sorted(bounded.clone()), sorted(whole.clone()));
    assert_eq!(
        pool_size(&bounded),
        5,
        "the five jurors; both parties recused"
    );
}

// --- Admission-clock anchoring of verdicts and ballots (ADR-0022 §1, §3, §5) -----

/// Params for the late-juror tests: a 10-second juror deadline inside a long
/// overall window, no appeal delay.
fn late_juror_params() -> DisputeParams {
    DisputeParams {
        window_seconds: 1000,
        juror_response_seconds: 10,
        answer_seconds: 0,
        panel_size: 3,
        appeal_window_seconds: 0,
        escalation_window_seconds: 500,
    }
}

/// `seq[0]` upholds at T+5, `seq[1]` and `seq[2]` stay silent past T+10, and the
/// reserves `seq[3]` and `seq[4]` reject at T+12 and T+13: three rulings, a 2–1
/// rejection. Returns the members, the calling order, and the disputed
/// transaction.
fn reserves_fill_the_jury(
    db: &Database,
    p: &DisputeParams,
) -> (Vec<Keypair>, Vec<Address>, TransactionId) {
    let members = establish_members(db, &test_station(), 6, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(db, &alice, &bob, 300, T);
    let seq = sequence(db, &tx);
    for (who, uphold, at) in [(0, true, T + 5), (3, false, T + 12), (4, false, T + 13)] {
        append_verdict(
            db,
            &[],
            p,
            ANCHOR,
            signed_verdict(&tx, kp_for(&members, &seq[who]), uphold, at),
            at,
            &test_station().public_key(),
        )
        .unwrap();
    }
    (members, seq, tx)
}

#[test]
fn a_late_juror_cannot_backdate_a_verdict_ahead_of_the_jury() {
    let db = fresh_db();
    let p = late_juror_params();
    let (members, seq, tx) = reserves_fill_the_jury(&db, &p);

    // At T+15 seq[1] signs an uphold dated T+8, before the reserves ruled. The gate
    // judges the admission (T+15), by which time the jury has its three.
    let err = append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[1]), true, T + 8),
        T + 15,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::NotSeated)));

    // The replacements' 2–1 rejection stands.
    let station = test_station();
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 16).unwrap(),
        Resolution::Rejected
    );
}

#[test]
fn a_raw_appended_backdated_verdict_is_inert_on_replay() {
    let db = fresh_db();
    let p = late_juror_params();
    let (members, seq, tx) = reserves_fill_the_jury(&db, &p);

    // The same backdated verdict, put on the log directly (bypassing the gate, as a
    // hostile or buggy writer could). Replay reads its admission time, T+15.
    AppendLog::new(&db)
        .append(
            signed_verdict(&tx, kp_for(&members, &seq[1]), true, T + 8),
            T + 15,
        )
        .unwrap();
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    let cast = verdicts(&db, &tx, info.opened_seq).unwrap();
    assert_eq!(ruling_of(&cast, &seq[1]), Some((true, T + 15)));

    let station = test_station();
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 16).unwrap(),
        Resolution::Rejected
    );
}

#[test]
fn jurors_cannot_backdate_a_ruling_to_erase_the_appeal_window() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = esc_params();
    let seq = sequence(&db, &tx);
    let station = test_station();

    // Two jurors uphold, both dating their verdicts T+1, both admitted at T+400.
    for who in [0, 1] {
        append_verdict(
            &db,
            &[],
            &p,
            ANCHOR,
            signed_verdict(&tx, kp_for(&members, &seq[who]), true, T + 1),
            T + 400,
            &test_station().public_key(),
        )
        .unwrap();
    }

    // The ruling formed at its admission (T+400), so its appeal window runs to
    // T+1400 — not to T+1001, as the signed dates would have it.
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 1050).unwrap(),
        Resolution::AwaitingAppeal
    );
    // The losing party can still appeal.
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::Appeal, T + 1100),
        T + 1100,
        &test_station().public_key(),
    )
    .unwrap();
}

#[test]
fn a_late_voter_cannot_backdate_an_escalation_ballot() {
    let db = fresh_db();
    let (alice, _bob, lone, tx) = cannot_seat_setup(&db);
    // The escalation opens at T+50 and its vote closes at T+100.
    let p = DisputeParams {
        window_seconds: 100,
        escalation_window_seconds: 50,
        ..esc_params()
    };
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 50),
        T + 50,
        &test_station().public_key(),
    )
    .unwrap();

    // At T+150, past the close, the lone voter dates a ballot T+90.
    let err = append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &lone, true, T + 90),
        T + 150,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::WindowClosed)));

    // A raw-appended copy is not counted either: it was admitted at T+150.
    AppendLog::new(&db)
        .append(signed_ballot(&tx, &lone, true, T + 90), T + 150)
        .unwrap();
    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    let (_, _, esc_seq) = escalation_of(&db, &tx, info.opened_seq).unwrap().unwrap();
    assert_eq!(
        escalation_ballots(&db, &tx, esc_seq)
            .unwrap()
            .get(&addr(&lone)),
        Some(&(true, T + 150))
    );
    let station = test_station();
    assert_eq!(
        resolve(&db, &[], &station, &tx, &p, ANCHOR, T + 200).unwrap(),
        Resolution::EscalationLapsed
    );
}

#[test]
fn a_future_dated_verdict_is_refused_and_an_old_one_is_admitted() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let seq = sequence(&db, &tx);
    let now = T + 10;

    // Dated beyond the clock-skew tolerance: refused.
    let err = append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(
            &tx,
            kp_for(&members, &seq[0]),
            true,
            now + CLOCK_SKEW_TOLERANCE_SECS + 1,
        ),
        now,
        &test_station().public_key(),
    );
    assert!(matches!(err, Err(rrn_dispute::Error::FutureDated)));

    // Dated a day ago — before the dispute even opened — from a juror still seated:
    // admitted, because only the admission is windowed.
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[0]), true, now - 86_400),
        now,
        &test_station().public_key(),
    )
    .unwrap();
}

#[test]
fn a_verdict_entry_before_the_dispute_does_not_count() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    // The transaction id `append_disputed` will produce, known ahead of the dispute.
    let tx = TransactionProposal::new(addr(&alice), addr(&bob), 300, None, 0, 1, i64::MAX / 2).id;

    // Every member's uphold lands on the log before the dispute exists.
    for m in &members {
        AppendLog::new(&db)
            .append(signed_verdict(&tx, m, true, T), T)
            .unwrap();
    }
    assert_eq!(append_disputed(&db, &alice, &bob, 300, T), tx);

    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    assert_eq!(verdicts(&db, &tx, 0).unwrap().len(), members.len());
    assert!(verdicts(&db, &tx, info.opened_seq).unwrap().is_empty());

    // So a seated juror's verdict is their first, not a duplicate.
    let p = params();
    let seq = sequence(&db, &tx);
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, kp_for(&members, &seq[0]), true, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();
}

#[test]
fn a_verdict_signed_by_someone_other_than_the_named_juror_is_ignored() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let seq = sequence(&db, &tx);
    let (juror, forger) = (kp_for(&members, &seq[0]), kp_for(&members, &seq[1]));

    // A verdict naming `seq[0]` but signed by `seq[1]`, put on the log directly.
    let forged = SignedVerdict::sign(
        JurorVerdict {
            proposal_id: tx,
            juror: addr(juror),
            uphold: true,
            cast_at: T + 5,
        },
        forger,
    );
    AppendLog::new(&db).append(forged, T + 5).unwrap();

    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    assert!(verdicts(&db, &tx, info.opened_seq).unwrap().is_empty());
    // The named juror's own verdict is their first, not a duplicate.
    append_verdict(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_verdict(&tx, juror, false, T + 6),
        T + 6,
        &test_station().public_key(),
    )
    .unwrap();
    assert_eq!(
        ruling_of(&verdicts(&db, &tx, info.opened_seq).unwrap(), &seq[0]),
        Some((false, T + 6))
    );
}

#[test]
fn an_escalation_ballot_signed_by_someone_other_than_the_named_voter_is_ignored() {
    let db = fresh_db();
    let (alice, _bob, lone, tx) = cannot_seat_setup(&db);
    let p = esc_params();
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();

    // A ballot naming `lone`, signed by a stranger, put on the log directly.
    let forged = SignedEscalationBallot::sign(
        EscalationBallot {
            proposal_id: tx,
            voter: addr(&lone),
            uphold: true,
            cast_at: T + 10,
        },
        &Keypair::generate(),
    );
    AppendLog::new(&db).append(forged, T + 10).unwrap();

    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    let (_, _, esc_seq) = escalation_of(&db, &tx, info.opened_seq).unwrap().unwrap();
    assert!(escalation_ballots(&db, &tx, esc_seq).unwrap().is_empty());
    // `lone` can still cast their own ballot.
    append_escalation_ballot(
        &db,
        &[],
        &p,
        signed_ballot(&tx, &lone, false, T + 11),
        T + 11,
        &test_station().public_key(),
    )
    .unwrap();
}

#[test]
fn an_escalation_signed_by_someone_other_than_the_named_initiator_is_ignored() {
    let db = fresh_db();
    let (alice, _bob, _lone, tx) = cannot_seat_setup(&db);
    let p = esc_params();

    let forged = SignedEscalation::sign(
        EscalationRecord {
            proposal_id: tx,
            initiator: addr(&alice),
            reason: EscalationReason::CannotSeat,
            opened_at: T + 5,
        },
        &Keypair::generate(),
    );
    AppendLog::new(&db).append(forged, T + 5).unwrap();

    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    assert!(escalation_of(&db, &tx, info.opened_seq).unwrap().is_none());
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 6),
        T + 6,
        &test_station().public_key(),
    )
    .unwrap();
    let (esc, esc_at, _) = escalation_of(&db, &tx, info.opened_seq).unwrap().unwrap();
    assert_eq!((esc.initiator, esc_at), (addr(&alice), T + 6));
}

#[test]
fn an_escalation_entry_before_the_dispute_does_not_count() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 3, T);
    let [alice, bob, _lone] = <[Keypair; 3]>::try_from(members).ok().unwrap();
    let tx = TransactionProposal::new(
        addr(&alice),
        addr(&bob),
        CANNOT_SEAT_TX_CENTI,
        None,
        0,
        1,
        i64::MAX / 2,
    )
    .id;

    AppendLog::new(&db)
        .append(
            signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T),
            T,
        )
        .unwrap();
    assert_eq!(
        append_disputed(&db, &alice, &bob, CANNOT_SEAT_TX_CENTI, T),
        tx
    );
    establish_members(&db, &test_station(), 2, T);

    let info = disputed_info(&db, &tx, &test_station().public_key()).unwrap();
    assert!(escalation_of(&db, &tx, 0).unwrap().is_some());
    assert!(escalation_of(&db, &tx, info.opened_seq).unwrap().is_none());

    open_escalation(
        &db,
        &[],
        &esc_params(),
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();
}

const WINDOW_CLOSED: &str = "the window for this action has closed";
const FUTURE_DATED: &str =
    "record is dated ahead of the station's clock; check this device's date and time";

fn refusal<T: std::fmt::Debug>(result: Result<T, rrn_dispute::Error>) -> String {
    result.unwrap_err().to_string()
}

#[test]
fn a_refused_verdict_names_its_cause() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = params();
    let juror = kp_for(&members, &sequence(&db, &tx)[0]);
    let verdict = |cast_at: i64, now: i64| {
        refusal(append_verdict(
            &db,
            &[],
            &p,
            ANCHOR,
            signed_verdict(&tx, juror, true, cast_at),
            now,
            &test_station().public_key(),
        ))
    };
    let ahead = CLOCK_SKEW_TOLERANCE_SECS + 1;

    assert_eq!(verdict(T + 1001, T + 1001), WINDOW_CLOSED);
    assert_eq!(verdict(T + 1001 + ahead, T + 1001), WINDOW_CLOSED);
    assert_eq!(verdict(T + 10 + ahead, T + 10), FUTURE_DATED);
}

#[test]
fn a_refused_escalation_names_its_cause() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = esc_params();
    let open = |record: SignedEscalation, now: i64| {
        refusal(open_escalation(
            &db,
            &[],
            &p,
            ANCHOR,
            record,
            now,
            &test_station().public_key(),
        ))
    };
    let by_alice = |reason, opened_at| signed_escalation(&tx, &alice, reason, opened_at);
    let not_right_now = "the dispute cannot be escalated for the stated reason right now";

    let stranger = Keypair::generate();
    assert_eq!(
        open(
            signed_escalation(&tx, &stranger, EscalationReason::CannotSeat, T + 5),
            T + 5
        ),
        "only a party to the dispute may escalate it"
    );
    let signed_by_someone_else = SignedEscalation::sign(
        EscalationRecord {
            proposal_id: tx,
            initiator: addr(&alice),
            reason: EscalationReason::CannotSeat,
            opened_at: T + 5,
        },
        &bob,
    );
    assert_eq!(
        open(signed_by_someone_else, T + 5),
        "escalation signature is invalid or does not match the named initiator"
    );
    assert_eq!(
        open(
            by_alice(
                EscalationReason::CannotSeat,
                T + 6 + CLOCK_SKEW_TOLERANCE_SECS
            ),
            T + 5
        ),
        FUTURE_DATED
    );
    assert_eq!(
        open(by_alice(EscalationReason::CannotSeat, T + 5), T + 5),
        not_right_now
    );
    assert_eq!(
        open(by_alice(EscalationReason::Appeal, T + 5), T + 5),
        not_right_now
    );

    let seq = sequence(&db, &tx);
    for juror in &seq[..2] {
        append_verdict(
            &db,
            &[],
            &p,
            ANCHOR,
            signed_verdict(&tx, kp_for(&members, juror), true, T + 10),
            T + 10,
            &test_station().public_key(),
        )
        .unwrap();
    }
    assert_eq!(
        open(by_alice(EscalationReason::Appeal, T + 1011), T + 1011),
        WINDOW_CLOSED
    );
    assert_eq!(
        open(
            by_alice(EscalationReason::CannotSeat, T + 100_001),
            T + 100_001
        ),
        WINDOW_CLOSED
    );
}

#[test]
fn an_appeal_from_a_slightly_fast_clock_is_accepted_up_to_the_tolerance() {
    let db = fresh_db();
    let members = establish_members(&db, &test_station(), 5, T);
    let (alice, bob) = (Keypair::generate(), Keypair::generate());
    let tx = append_disputed(&db, &alice, &bob, 300, T);
    let p = esc_params();
    let seq = sequence(&db, &tx);
    for juror in &seq[..2] {
        append_verdict(
            &db,
            &[],
            &p,
            ANCHOR,
            signed_verdict(&tx, kp_for(&members, juror), true, T + 10),
            T + 10,
            &test_station().public_key(),
        )
        .unwrap();
    }
    let appeal = |opened_at: i64| {
        open_escalation(
            &db,
            &[],
            &p,
            ANCHOR,
            signed_escalation(&tx, &alice, EscalationReason::Appeal, opened_at),
            T + 20,
            &test_station().public_key(),
        )
    };
    let latest_allowed = T + 20 + CLOCK_SKEW_TOLERANCE_SECS;

    assert_eq!(refusal(appeal(latest_allowed + 1)), FUTURE_DATED);
    appeal(latest_allowed).unwrap();
}

#[test]
fn a_refused_escalation_ballot_names_its_cause() {
    let db = fresh_db();
    let (alice, _bob, lone, tx) = cannot_seat_setup(&db);
    let p = esc_params();
    open_escalation(
        &db,
        &[],
        &p,
        ANCHOR,
        signed_escalation(&tx, &alice, EscalationReason::CannotSeat, T + 5),
        T + 5,
        &test_station().public_key(),
    )
    .unwrap();
    let ballot = |voter: &Keypair, cast_at: i64, now: i64| {
        refusal(append_escalation_ballot(
            &db,
            &[],
            &p,
            signed_ballot(&tx, voter, true, cast_at),
            now,
            &test_station().public_key(),
        ))
    };
    let stranger = Keypair::generate();
    let after_close = T + 5 + p.escalation_window_seconds + 1;

    assert_eq!(
        ballot(&alice, T + 10, T + 10),
        "a party to the dispute may not vote on its escalation"
    );
    assert_eq!(
        ballot(&stranger, T + 10, T + 10),
        "voter was not an established member when the dispute was escalated"
    );
    assert_eq!(
        ballot(&lone, T + 10 + CLOCK_SKEW_TOLERANCE_SECS + 1, T + 10),
        FUTURE_DATED
    );
    for voter in [&lone, &alice, &stranger] {
        assert_eq!(ballot(voter, after_close, after_close), WINDOW_CLOSED);
    }
}
