//! [`LedgerCache`] against a fresh [`LedgerSnapshot::derive`] of the same log.
//!
//! The logs are the generated ones of `replay_dispatch_equivalence`, replayed
//! one entry at a time, so every prefix is a log the cache can be read at. Along
//! the way each case plants wrong-signer copies of earlier records, opens batches
//! that read through the cache and roll back, and reads at random steps.

use proptest::prelude::*;

use rrn_crypto::keypair::Keypair;
use rrn_crypto::serialize::{checked_from_data, to_canonical_bytes};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::cache::{ledger_to, LedgerCache};
use rrn_ledger::engine::Engine;
use rrn_ledger::enrollment::{
    sign_enrollment, EnrollmentAction, EnrollmentBasis, SignedEnrollment,
};
use rrn_ledger::escrow::{CertificateRequest, HeadroomCertificate};
use rrn_ledger::settlement::{SettlementConfig, Settler};
use rrn_ledger::state::LedgerSnapshot;
use rrn_ledger::transaction::{TransactionConfirmation, TransactionProposal};
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry, StoredPayload};
use rrn_storage::migrations;

use crate::replay_dispatch_equivalence::{build_log, plan_strategy};
use crate::support::{cases, enroll};

fn fresh_db() -> Database {
    let db = Database::open_in_memory().unwrap();
    migrations::run(&db).unwrap();
    db
}

fn addr(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

#[track_caller]
fn assert_fresh(cache: &LedgerCache, db: &Database, station: &Keypair) {
    let station = station.public_key();
    let cached = cache.snapshot(db, &station);
    let derived = LedgerSnapshot::derive(&AppendLog::new(db), &station);
    match (cached, derived) {
        (Ok(cached), Ok(derived)) => assert_eq!(*cached, derived),
        (Err(cached), Err(derived)) => assert_eq!(format!("{cached:?}"), format!("{derived:?}")),
        (cached, derived) => panic!("cache answered {cached:?}, a fresh derivation {derived:?}"),
    }
}

#[track_caller]
fn assert_prefix_fresh(db: &Database, station: &Keypair, pick: prop::sample::Index) {
    let station = station.public_key();
    let log = AppendLog::new(db);
    let tail = log.tail().unwrap().map_or(0, |entry| entry.seq);
    let max_seq = pick.index(tail as usize + 1) as u64;
    match (
        ledger_to(db, &station, max_seq),
        LedgerSnapshot::derive_to(&log, max_seq, &station),
    ) {
        (Ok(kept), Ok(derived)) => assert_eq!(*kept, derived, "up to {max_seq}"),
        (Err(kept), Err(derived)) => assert_eq!(format!("{kept:?}"), format!("{derived:?}")),
        (kept, derived) => panic!("the kept prefix answered {kept:?}, a replay {derived:?}"),
    }
}

fn reappendable(entry: &LogEntry) -> Option<SignedPayload<dcbor::CBOR>> {
    let payload = checked_from_data(&entry.payload.bytes).ok()?;
    (to_canonical_bytes(payload.clone()) == entry.payload.bytes).then_some(SignedPayload {
        payload,
        signer: entry.payload.signer,
        signature: entry.payload.signature,
    })
}

#[derive(Clone, Debug)]
struct Step {
    /// Read the cache after the append, or let entries pile up.
    read: bool,
    /// Append a copy of an earlier record signed by someone else.
    wrong_signer_copy: Option<prop::sample::Index>,
    /// Append these records in a batch, read through it, and roll it back.
    rolled_back: Vec<prop::sample::Index>,
    /// Roll back a batch holding a record that never lands and then this many of
    /// the entries that do, so that a later log ends the way the batch did.
    rolled_back_ahead: usize,
    prefix: prop::sample::Index,
}

fn step_strategy() -> impl Strategy<Value = Step> {
    (
        prop::bool::weighted(0.4),
        prop::option::weighted(0.15, any::<prop::sample::Index>()),
        prop_oneof![
            4 => Just(Vec::new()),
            1 => proptest::collection::vec(any::<prop::sample::Index>(), 1..4),
        ],
        prop_oneof![5 => Just(0usize), 1 => 2usize..5],
        any::<prop::sample::Index>(),
    )
        .prop_map(
            |(read, wrong_signer_copy, rolled_back, rolled_back_ahead, prefix)| Step {
                read,
                wrong_signer_copy,
                rolled_back,
                rolled_back_ahead,
                prefix,
            },
        )
}

fn enrollment(station: &Keypair, member: &Keypair) -> SignedEnrollment {
    sign_enrollment(
        station,
        addr(member),
        EnrollmentAction::Enroll,
        EnrollmentBasis::Pairing,
        0,
    )
    .unwrap()
}

fn read_in_a_rolled_back_batch<'a>(
    db: &Database,
    station: &Keypair,
    caches: [&LedgerCache; 2],
    first: Option<SignedEnrollment>,
    records: impl Iterator<Item = &'a LogEntry>,
) {
    let log = AppendLog::new(db);
    let mut batch = log.begin_batch().unwrap();
    if let Some(record) = first {
        batch.append(record, 0).unwrap();
    }
    for record in records.filter_map(reappendable) {
        batch.append(record, 0).unwrap();
        for cache in caches {
            assert_fresh(cache, db, station);
        }
    }
}

proptest! {
    #![proptest_config(cases(96))]

    #[test]
    fn the_cache_equals_a_fresh_derivation_at_every_prefix(
        (num_members, plan) in plan_strategy(),
        steps in proptest::collection::vec(step_strategy(), 1..40),
    ) {
        let station = Keypair::generate();
        let members: Vec<Keypair> = (0..num_members).map(|_| Keypair::generate()).collect();
        let source = fresh_db();
        build_log(&source, &members, &station, &plan);
        let entries: Vec<LogEntry> = AppendLog::new(&source)
            .iter_from(1)
            .collect::<Result<_, _>>()
            .unwrap();

        let mut db = fresh_db();
        db.keep_caches();
        let stranger = Keypair::generate();
        let (every, sometimes) = (LedgerCache::new(), LedgerCache::new());
        assert_fresh(&every, &db, &station);
        for (i, entry) in entries.iter().enumerate() {
            let step = &steps[i % steps.len()];
            if !step.rolled_back.is_empty() {
                let records = step
                    .rolled_back
                    .iter()
                    .map(|pick| &entries[pick.index(entries.len())]);
                read_in_a_rolled_back_batch(&db, &station, [&every, &sometimes], None, records);
            }
            if step.rolled_back_ahead > 0 {
                let never = enrollment(&station, &Keypair::generate());
                let coming = entries[i..].iter().skip(1).take(step.rolled_back_ahead);
                read_in_a_rolled_back_batch(&db, &station, [&every, &sometimes], Some(never), coming);
            }
            if let (Some(pick), true) = (&step.wrong_signer_copy, i > 0) {
                let bytes = entries[pick.index(i)].payload.bytes.clone();
                let copy = StoredPayload {
                    signature: stranger.sign(&bytes),
                    signer: stranger.public_key(),
                    bytes,
                };
                AppendLog::new(&db).append_raw(copy, entry.created_at).unwrap();
                assert_fresh(&every, &db, &station);
            }
            AppendLog::new(&db)
                .append_raw(entry.payload.clone(), entry.created_at)
                .unwrap();
            assert_fresh(&every, &db, &station);
            assert_prefix_fresh(&db, &station, step.prefix);
            if step.read {
                assert_fresh(&sometimes, &db, &station);
            }
        }
        assert_fresh(&sometimes, &db, &station);
    }
}

#[test]
fn a_read_inside_an_open_batch_keeps_nothing_that_rolls_back() {
    let station = Keypair::generate();
    let [b, c, x, y] = std::array::from_fn(|_| Keypair::generate());

    // The second round ends the log with the very entries the batch ended with,
    // so nothing about the last entry tells the two apart.
    for shared_tail in [&[][..], &[&x, &y][..]] {
        let db = fresh_db();
        let cache = LedgerCache::new();
        assert_fresh(&cache, &db, &station);

        let log = AppendLog::new(&db);
        let mut batch = log.begin_batch().unwrap();
        batch.append(enrollment(&station, &b), 0).unwrap();
        for member in shared_tail {
            batch.append(enrollment(&station, member), 0).unwrap();
        }
        let inside = cache.snapshot(&db, &station.public_key()).unwrap();
        assert!(inside.is_enrolled(&addr(&b)), "a batch sees its own writes");
        drop(batch);

        for member in std::iter::once(&&c).chain(shared_tail) {
            AppendLog::new(&db)
                .append(enrollment(&station, member), 0)
                .unwrap();
        }
        let after = cache.snapshot(&db, &station.public_key()).unwrap();
        assert!(!after.is_enrolled(&addr(&b)), "{}", shared_tail.len());
        assert!(after.is_enrolled(&addr(&c)), "{}", shared_tail.len());
        assert_fresh(&cache, &db, &station);
    }
}

/// Two logs that agree on the last entry's number, bytes and predecessor, and
/// differ only in what the named difference is. One cache read against both must
/// not answer the second with what it folded from the first.
#[test]
fn the_last_entry_is_known_by_more_than_its_number_and_bytes() {
    let station = Keypair::generate();
    let (sender, receiver, stranger) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let proposal = TransactionProposal::new(addr(&sender), addr(&receiver), 300, None, 0, 0, 100);
    let bytes = to_canonical_bytes(proposal);
    let signed_by = |kp: &Keypair| StoredPayload {
        bytes: bytes.clone(),
        signer: kp.public_key(),
        signature: kp.sign(&bytes),
    };
    let log_of = |signer: &Keypair, admitted_at: i64| {
        let db = fresh_db();
        enroll(&db, &station, &sender);
        AppendLog::new(&db)
            .append_raw(signed_by(signer), admitted_at)
            .unwrap();
        db
    };
    let genuine = log_of(&sender, 10);

    for (difference, other) in [
        ("signer", log_of(&stranger, 10)),
        ("admission time", log_of(&sender, 20)),
    ] {
        // Both enrollments must be byte-identical for the predecessors to match.
        let tails = [&genuine, &other].map(|db| AppendLog::new(db).tail().unwrap().unwrap());
        assert_eq!(tails[0].seq, tails[1].seq, "{difference}");
        assert_eq!(tails[0].prev_hash, tails[1].prev_hash, "{difference}");
        assert_eq!(tails[0].content_hash, tails[1].content_hash, "{difference}");

        let cache = LedgerCache::new();
        assert_fresh(&cache, &genuine, &station);
        assert_fresh(&cache, &other, &station);
    }
}

#[test]
fn another_station_key_is_answered_from_its_own_fold() {
    let db = fresh_db();
    let (station, other, member) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    enroll(&db, &station, &member);
    let cache = LedgerCache::new();
    assert_fresh(&cache, &db, &station);
    assert_fresh(&cache, &db, &other);
    assert_fresh(&cache, &db, &station);
}

#[test]
fn a_failed_fold_keeps_nothing_and_reports_the_fresh_error() {
    let db = fresh_db();
    let (station, member) = (Keypair::generate(), Keypair::generate());
    enroll(&db, &station, &member);
    let cache = LedgerCache::new();
    assert_fresh(&cache, &db, &station);

    let unlogged = CertificateRequest::new(addr(&member), 500, 0, 0);
    let certificate = HeadroomCertificate::new(addr(&member), 500, unlogged.request_id, 0, 100);
    AppendLog::new(&db)
        .append(SignedPayload::sign(certificate, &station), 0)
        .unwrap();
    assert!(cache.snapshot(&db, &station.public_key()).is_err());
    assert_fresh(&cache, &db, &station);
}

#[test]
fn engine_and_settler_fold_each_entry_once() {
    let mut db = fresh_db();
    db.keep_caches();
    let station = Keypair::generate();
    let (a, b) = (Keypair::generate(), Keypair::generate());
    enroll(&db, &station, &a);
    enroll(&db, &station, &b);

    for nonce in 0..5 {
        // Past the last settlement, which the admission clock never goes back behind.
        let now = 1_000 * (nonce as i64 + 1);
        let mut engine = Engine::new(&db, station.clone());
        let proposal =
            TransactionProposal::new(addr(&a), addr(&b), 100, None, nonce, now, now + 500);
        let id = proposal.id;
        engine
            .submit_proposal(SignedPayload::sign(proposal, &a), now)
            .unwrap();
        let confirmation = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&b),
            confirmed_at: now,
        };
        engine
            .submit_confirmation(SignedPayload::sign(confirmation, &b), now)
            .unwrap();
        Settler::new(&db, station.clone(), SettlementConfig::uniform(1))
            .sweep(now + 1)
            .unwrap();
    }
    let tail = AppendLog::new(&db).tail().unwrap().unwrap().seq;
    assert_eq!(tail, 17, "two enrollments and five settled payments");
    db.with_cache(|cache: &mut LedgerCache| {
        assert_fresh(cache, &db, &station);
        assert_eq!(cache.entries_folded(), tail);
    })
    .expect("the handle keeps caches");
}
