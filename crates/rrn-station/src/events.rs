//! Deriving a member's push events from the append-only log.
//!
//! The mobile long-poll (`/subscribe`) needs to answer one question: *what has
//! happened, relevant to this member, since the last thing it saw?* We answer it
//! straight from the log rather than maintaining a separate per-mobile queue: the
//! log already stores every proposal / confirmation / settlement / cancellation
//! as a numbered ([`seq`](rrn_storage::log::StoredEntry::seq)), originator-signed
//! entry that survives a restart, so "events since you last looked" is just "log
//! entries after your cursor that concern you". The mobile holds the cursor (a
//! log seq) and sends it each subscribe; the station stays delivery-stateless.
//! See ADR-0008 and the mobile-transport exit criterion.
//!
//! **Directional relevance, not merely party-hood.** A member is not notified of
//! their *own* action — the sender already knows they proposed. So:
//! `proposal_received` → the receiver; `confirmation_received` → the original
//! sender (the receiver did the confirming); `settlement` → both parties;
//! `cancellation` → the counterparty of whoever caused it (both, on expiry). The
//! display payload is the same member-relative [`TransactionRow`] the wallet
//! already renders (reusing [`transaction_view::row_for`]).

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_identity::address::Address;
use rrn_identity::attestation::Attestation;
use rrn_identity::vouch::{VouchBody, VouchKind};
use rrn_ledger::cache::ledger;
use rrn_ledger::settlement::SettlementRecord;
use rrn_ledger::state::{CancelReason, CancellationRecord, LedgerSnapshot, TransactionState};
use rrn_ledger::transaction::{TransactionConfirmation, TransactionId, TransactionProposal};
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry};
use serde::Serialize;

use crate::rpc::TransactionRow;
use crate::transaction_view::row_for;

/// The most events one reply carries.
pub const MAX_EVENTS_PER_REPLY: usize = 200;

/// The most event JSON one reply carries. An event larger than this still
/// travels, alone, so the cursor can always move.
pub const MAX_EVENT_PAGE_BYTES: usize = 1024 * 1024;

/// How many log entries one query reads while a reply is filled.
const EVENT_READ_ENTRIES: u32 = 256;

/// The kind of a push event. The full set is the wire contract so the
/// mobile router can handle a future type gracefully; only the first four have a
/// live ledger source today (the rest arrive with later milestones).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    /// A payment was proposed to this member (delivered to the receiver).
    ProposalReceived,
    /// This member's proposal was confirmed (delivered to the sender).
    ConfirmationReceived,
    /// A transaction this member is party to settled (delivered to both).
    Settlement,
    /// A proposal this member is party to was cancelled/expired (delivered to
    /// the counterparty of whoever caused it; to both on expiry).
    Cancellation,
    /// Someone vouched for this member (delivered to the subject).
    VouchReceived,
    /// The marketplace — no live source yet.
    ListingMatch,
    /// Governance — no live source yet.
    GovernanceProposal,
    /// Governance — no live source yet.
    VoteNeeded,
}

/// One push event: its id (the log seq), its kind, and the payload the wallet
/// renders — a transaction row for the ledger kinds, a vouch row for a vouch.
/// Exactly one of the two payload fields is present; the absent one is omitted
/// from the wire so the payment-event shape is unchanged.
#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// The event id — the log entry's seq. Monotonic; the mobile acks by sending
    /// the highest it has seen as its next `last_seen_event_id`.
    pub id: u64,
    /// What happened.
    pub kind: EventKind,
    /// The transaction, from `member`'s vantage point. Present
    /// for the four ledger kinds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transaction: Option<TransactionRow>,
    /// The vouch, for a `vouch_received` event.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vouch: Option<VouchRow>,
}

/// The display payload of a `vouch_received` event: who vouched, in which
/// community, with what statement and stake. Mirrors what `submit_vouch`
/// recorded; the `vouch_id` is the same content address it returned.
#[derive(Debug, Clone, Serialize)]
pub struct VouchRow {
    /// Content address: hex of the Blake3 hash of the signed canonical bytes.
    pub vouch_id: String,
    /// The voucher's bech32m `rrn1…` address (the log entry's signer).
    pub voucher_address: String,
    /// The community the vouch was stamped into.
    pub community: String,
    /// The voucher's free-text statement about the subject.
    pub statement: String,
    /// Reputation staked, in centipoints.
    pub stake_centi: u64,
    /// Unix seconds when the vouch was issued.
    pub issued_at: i64,
}

/// One reply's worth of a member's events, oldest first.
#[derive(Debug, Clone)]
pub struct EventPage {
    /// The events, at most [`MAX_EVENTS_PER_REPLY`] of them.
    pub events: Vec<Event>,
    /// The log seq the member's cursor may move to: everything relevant to them
    /// up to here is in this page or one before it. It stays at `after_seq` when
    /// nothing could be read.
    ///
    /// The exception is a cursor past the end of the log, as after a station is
    /// restored from an older backup: it comes back to the end, and what was
    /// appended between the restore and this read is not sent. The number alone
    /// cannot say where the restored log began.
    pub cursor: u64,
    /// Why the read fell short, if it did. Returned rather than logged because a
    /// parked subscriber reads again on every append.
    pub failure: Option<String>,
}

/// The first page of events after `after_seq` (exclusive) through `tail`
/// (inclusive) that are relevant to `member`. Bounds are log seqs; `after_seq`
/// is the mobile's cursor and `tail` the current log tail the caller already
/// observed.
pub fn events_since(
    db: &Database,
    member: &Address,
    after_seq: u64,
    tail: u64,
    station: &PublicKey,
) -> EventPage {
    let log = AppendLog::new(db);
    let mut page = EventPage {
        events: Vec::new(),
        cursor: after_seq,
        failure: None,
    };
    let snapshot = match ledger(db, station) {
        Ok(s) => s,
        Err(e) => {
            page.failure = Some(format!("could not derive snapshot: {e}"));
            return page;
        }
    };
    page.cursor = after_seq.min(tail);

    let mut bytes = 0;
    for entry in log.iter_paged(after_seq.saturating_add(1), EVENT_READ_ENTRIES) {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                page.failure = Some(format!("log read error: {e}"));
                break;
            }
        };
        if entry.seq > tail {
            break; // past the observed tail (iter is ascending)
        }
        if let Some(event) = event_in(&entry, member, &snapshot, station) {
            bytes += serde_json::to_vec(&event).map_or(0, |json| json.len());
            let full = page.events.len() >= MAX_EVENTS_PER_REPLY
                || (bytes > MAX_EVENT_PAGE_BYTES && !page.events.is_empty());
            if full {
                break;
            }
            page.events.push(event);
        }
        page.cursor = entry.seq;
    }
    page
}

/// The event `entry` is for `member`, if it is one.
fn event_in(
    entry: &LogEntry,
    member: &Address,
    snapshot: &LedgerSnapshot,
    station: &PublicKey,
) -> Option<Event> {
    let (bytes, signer) = (&entry.payload.bytes, &entry.payload.signer);
    if let Some((kind, tx_id)) = classify(bytes, signer, member, snapshot, station) {
        let row = snapshot
            .get(&tx_id)
            .and_then(|s| row_for(s, member, |_| None))?;
        return Some(Event {
            id: entry.seq,
            kind,
            transaction: Some(row),
            vouch: None,
        });
    }
    let row = classify_vouch(bytes, signer, member)?;
    Some(Event {
        id: entry.seq,
        kind: EventKind::VouchReceived,
        transaction: None,
        vouch: Some(row),
    })
}

/// Classifies one stored log payload into `(kind, transaction id)` **if** it is
/// a ledger event `member` should receive, applying the directional relevance
/// rules. Returns `None` for a non-ledger record (a vouch — see
/// [`classify_vouch`]) or a transition that does not target this member.
fn classify(
    bytes: &[u8],
    signer: &PublicKey,
    member: &Address,
    snapshot: &LedgerSnapshot,
    station: &PublicKey,
) -> Option<(EventKind, TransactionId)> {
    if let Ok(proposal) = from_canonical_bytes::<TransactionProposal>(bytes) {
        // The sender already knows they proposed; notify only the receiver.
        return (signer == proposal.sender.public_key() && member == &proposal.receiver)
            .then_some((EventKind::ProposalReceived, proposal.id));
    }
    if let Ok(confirmation) = from_canonical_bytes::<TransactionConfirmation>(bytes) {
        // The confirmer is the receiver; notify the original sender.
        let (sender, receiver) = parties(snapshot, &confirmation.proposal_id)?;
        return (signer == receiver.public_key()
            && confirmation.confirmer == receiver
            && member == &sender)
            .then_some((EventKind::ConfirmationReceived, confirmation.proposal_id));
    }
    if let Ok(settlement) = from_canonical_bytes::<SettlementRecord>(bytes) {
        // A settlement is station-signed; a forged one raises no event.
        if signer != station {
            return None;
        }
        return (member == &settlement.sender || member == &settlement.receiver)
            .then_some((EventKind::Settlement, settlement.proposal_id));
    }
    if let Ok(cancellation) = from_canonical_bytes::<CancellationRecord>(bytes) {
        // A cancellation is station-signed; a forged one raises no event.
        if signer != station {
            return None;
        }
        let (sender, receiver) = parties(snapshot, &cancellation.proposal_id)?;
        let targets_member = match cancellation.reason {
            CancelReason::WithdrawnBySender => member == &receiver,
            CancelReason::RejectedByReceiver => member == &sender,
            // Expiry and an upheld dispute both void the transfer for both
            // parties. (A richer dispute-specific event is a later, mobile task.)
            CancelReason::Expired | CancelReason::DisputeUpheld => {
                member == &sender || member == &receiver
            }
        };
        return targets_member.then_some((EventKind::Cancellation, cancellation.proposal_id));
    }
    None
}

/// Classifies one stored log payload into a [`VouchRow`] **if** it is a vouch
/// whose subject is `member`. The voucher already knows they vouched, so only
/// the subject is notified. The voucher's address comes from the entry's signer
/// (the attestation carries no issuer field — the signature envelope is the
/// issuer), and the `vouch_id` is the Blake3 hash of the stored canonical bytes,
/// matching what `submit_vouch` returned to the voucher.
fn classify_vouch(bytes: &[u8], signer: &PublicKey, member: &Address) -> Option<VouchRow> {
    let vouch = from_canonical_bytes::<Attestation<VouchKind, VouchBody>>(bytes).ok()?;
    if member != &vouch.subject {
        return None;
    }
    Some(VouchRow {
        vouch_id: Hash::of(bytes).to_hex(),
        voucher_address: Address::from_public_key(*signer).to_string(),
        community: vouch.body.community,
        statement: vouch.body.statement,
        stake_centi: vouch.body.reputation_stake_centi,
        issued_at: vouch.issued_at,
    })
}

/// The `(sender, receiver)` of the transaction `id` in the snapshot, if present.
fn parties(snapshot: &LedgerSnapshot, id: &TransactionId) -> Option<(Address, Address)> {
    let proposal = match snapshot.get(id)? {
        TransactionState::Proposed { proposal }
        | TransactionState::Confirmed { proposal, .. }
        | TransactionState::Settled { proposal, .. }
        | TransactionState::Cancelled { proposal, .. }
        | TransactionState::Disputed { proposal, .. } => &proposal.payload,
    };
    Some((proposal.sender, proposal.receiver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::signed::SignedPayload;
    use rrn_ledger::transaction::{SignedConfirmation, SignedProposal};
    use rrn_storage::log::StoredPayload;
    use rrn_storage::migrations;

    /// Include everything appended (the handler passes the real observed tail).
    const ALL: u64 = u64::MAX;

    fn fresh_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    fn addr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    fn append_proposal(
        db: &Database,
        sender: &Keypair,
        receiver: &Address,
        nonce: u64,
    ) -> TransactionId {
        let p = TransactionProposal::new(
            addr(sender),
            *receiver,
            500,
            Some("m".into()),
            nonce,
            1_000,
            1_000 + 86_400,
        );
        let id = p.id;
        AppendLog::new(db)
            .append(SignedProposal::sign(p, sender), 0)
            .unwrap();
        id
    }

    fn append_confirmation(db: &Database, receiver: &Keypair, proposal_id: TransactionId) {
        let c = TransactionConfirmation {
            proposal_id,
            confirmer: addr(receiver),
            confirmed_at: 1_100,
        };
        AppendLog::new(db)
            .append(SignedConfirmation::sign(c, receiver), 0)
            .unwrap();
    }

    fn append_settlement(
        db: &Database,
        station: &Keypair,
        sender: &Address,
        receiver: &Address,
        proposal_id: TransactionId,
    ) {
        let rec = SettlementRecord {
            proposal_id,
            sender: *sender,
            receiver: *receiver,
            amount_centi: 500,
            settled_at: 2_000,
        };
        AppendLog::new(db)
            .append(SignedPayload::sign(rec, station), 0)
            .unwrap();
    }

    fn append_cancellation(
        db: &Database,
        station: &Keypair,
        proposal_id: TransactionId,
        reason: CancelReason,
    ) {
        let rec = CancellationRecord {
            proposal_id,
            reason,
            cancelled_at: 1_500,
        };
        AppendLog::new(db)
            .append(SignedPayload::sign(rec, station), 0)
            .unwrap();
    }

    fn events_since(
        db: &Database,
        member: &Address,
        after_seq: u64,
        tail: u64,
        station: &PublicKey,
    ) -> Vec<Event> {
        super::events_since(db, member, after_seq, tail, station).events
    }

    fn kinds(events: &[Event]) -> Vec<EventKind> {
        events.iter().map(|e| e.kind).collect()
    }

    #[test]
    fn proposal_notifies_the_receiver_not_the_sender() {
        let db = fresh_db();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        append_proposal(&db, &alice, &addr(&bob), 0);

        let to_bob = events_since(&db, &addr(&bob), 0, ALL, &Keypair::generate().public_key());
        assert_eq!(kinds(&to_bob), vec![EventKind::ProposalReceived]);
        assert_eq!(to_bob[0].transaction.as_ref().unwrap().direction, "in");
        assert_eq!(to_bob[0].id, 1);

        // The sender is never told about their own proposal.
        assert!(events_since(
            &db,
            &addr(&alice),
            0,
            ALL,
            &Keypair::generate().public_key()
        )
        .is_empty());
    }

    #[test]
    fn a_strangers_copy_raises_no_event() {
        let db = fresh_db();
        let (alice, bob, mallory) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let station = Keypair::generate().public_key();
        let id = append_proposal(&db, &alice, &addr(&bob), 0);
        append_confirmation(&db, &bob, id);
        let seen = |member: &Keypair| events_since(&db, &addr(member), 0, ALL, &station).len();
        let before = (seen(&alice), seen(&bob));

        let mut log = AppendLog::new(&db);
        for seq in [1, 2] {
            let genuine = log.get(seq).unwrap().unwrap().payload;
            let copy = StoredPayload {
                signer: mallory.public_key(),
                signature: mallory.sign(&genuine.bytes),
                bytes: genuine.bytes,
            };
            assert!(log.append_raw(copy, 0).unwrap().is_some());
        }

        assert_eq!((seen(&alice), seen(&bob)), before);

        let unconfirmed = append_proposal(&db, &alice, &addr(&bob), 1);
        let seen_before = seen(&alice);
        let misnamed = TransactionConfirmation {
            proposal_id: unconfirmed,
            confirmer: addr(&mallory),
            confirmed_at: 1,
        };
        log.append(SignedPayload::sign(misnamed, &bob), 0).unwrap();
        assert_eq!(seen(&alice), seen_before);
    }

    #[test]
    fn a_maximal_cursor_returns_nothing_without_panicking() {
        // `after_seq` is the mobile's cursor; `u64::MAX + 1` must not overflow.
        let db = fresh_db();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        append_proposal(&db, &alice, &addr(&bob), 0);
        assert!(events_since(
            &db,
            &addr(&bob),
            u64::MAX,
            ALL,
            &Keypair::generate().public_key()
        )
        .is_empty());
    }

    #[test]
    fn confirmation_notifies_the_original_sender_not_the_confirmer() {
        let db = fresh_db();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        let id = append_proposal(&db, &alice, &addr(&bob), 0);
        append_confirmation(&db, &bob, id);

        let to_alice = events_since(
            &db,
            &addr(&alice),
            0,
            ALL,
            &Keypair::generate().public_key(),
        );
        assert_eq!(kinds(&to_alice), vec![EventKind::ConfirmationReceived]);
        assert_eq!(to_alice[0].transaction.as_ref().unwrap().state, "confirmed");
        assert_eq!(to_alice[0].id, 2);

        // Bob (the confirmer/receiver) only ever saw the proposal, not his own confirmation.
        assert_eq!(
            kinds(&events_since(
                &db,
                &addr(&bob),
                0,
                ALL,
                &Keypair::generate().public_key()
            )),
            vec![EventKind::ProposalReceived]
        );
    }

    #[test]
    fn settlement_notifies_both_parties() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let id = append_proposal(&db, &alice, &addr(&bob), 0);
        append_confirmation(&db, &bob, id);
        append_settlement(&db, &station, &addr(&alice), &addr(&bob), id);

        assert!(kinds(&events_since(
            &db,
            &addr(&alice),
            0,
            ALL,
            &station.public_key()
        ))
        .contains(&EventKind::Settlement));
        assert!(kinds(&events_since(
            &db,
            &addr(&bob),
            0,
            ALL,
            &station.public_key()
        ))
        .contains(&EventKind::Settlement));
    }

    #[test]
    fn rejection_notifies_the_sender_not_the_rejecting_receiver() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let id = append_proposal(&db, &alice, &addr(&bob), 0);
        append_cancellation(&db, &station, id, CancelReason::RejectedByReceiver);

        let to_alice = events_since(&db, &addr(&alice), 0, ALL, &station.public_key());
        assert_eq!(kinds(&to_alice), vec![EventKind::Cancellation]);
        assert_eq!(to_alice[0].transaction.as_ref().unwrap().state, "cancelled");

        // Bob rejected it, so he is not notified of the cancellation.
        assert!(!kinds(&events_since(
            &db,
            &addr(&bob),
            0,
            ALL,
            &station.public_key()
        ))
        .contains(&EventKind::Cancellation));
    }

    #[test]
    fn expiry_notifies_both_parties() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let id = append_proposal(&db, &alice, &addr(&bob), 0);
        append_cancellation(&db, &station, id, CancelReason::Expired);

        assert!(kinds(&events_since(
            &db,
            &addr(&alice),
            0,
            ALL,
            &station.public_key()
        ))
        .contains(&EventKind::Cancellation));
        assert!(kinds(&events_since(
            &db,
            &addr(&bob),
            0,
            ALL,
            &station.public_key()
        ))
        .contains(&EventKind::Cancellation));
    }

    #[test]
    fn the_cursor_excludes_already_seen_events() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let id = append_proposal(&db, &alice, &addr(&bob), 0); // seq 1
        append_confirmation(&db, &bob, id); // seq 2
        append_settlement(&db, &station, &addr(&alice), &addr(&bob), id); // seq 3

        // From the start, Bob sees the proposal (1) and the settlement (3).
        let all = events_since(&db, &addr(&bob), 0, ALL, &station.public_key());
        assert_eq!(all.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1, 3]);

        // With the cursor past seq 1, only the settlement remains.
        let after_one = events_since(&db, &addr(&bob), 1, ALL, &station.public_key());
        assert_eq!(after_one.iter().map(|e| e.id).collect::<Vec<_>>(), vec![3]);
    }

    #[test]
    fn the_tail_bound_excludes_newer_events() {
        let db = fresh_db();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        append_proposal(&db, &alice, &addr(&bob), 0); // seq 1
        append_proposal(&db, &alice, &addr(&bob), 1); // seq 2

        // Observing tail = 1 must not leak the seq-2 proposal.
        let bounded = events_since(&db, &addr(&bob), 0, 1, &Keypair::generate().public_key());
        assert_eq!(bounded.iter().map(|e| e.id).collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn a_cursor_walk_over_a_long_log_delivers_each_event_once_in_order() {
        let db = fresh_db();
        let (alice, bob, carol) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        // Bob's events sit at the odd seqs of a log many reads long.
        for n in 0..450 {
            append_proposal(&db, &alice, &addr(&bob), 2 * n);
            append_proposal(&db, &alice, &addr(&carol), 2 * n + 1);
        }
        let tail = 900;
        let station = Keypair::generate().public_key();
        let page = |member: &Keypair, after| {
            super::events_since(&db, &addr(member), after, tail, &station)
        };

        let mut seen = Vec::new();
        let mut cursor = 0;
        while cursor < tail {
            let reply = page(&bob, cursor);
            assert!(reply.failure.is_none());
            assert!(reply.events.len() <= MAX_EVENTS_PER_REPLY);
            assert!(reply.cursor > cursor, "the cursor must move");
            seen.extend(reply.events.iter().map(|e| e.id));
            cursor = reply.cursor;
        }
        assert_eq!(cursor, tail);
        assert_eq!(seen, (1..tail).step_by(2).collect::<Vec<_>>());

        let nothing_for_the_sender = page(&alice, 0);
        assert!(nothing_for_the_sender.events.is_empty());
        assert_eq!(nothing_for_the_sender.cursor, tail);

        for past_the_end in [tail, tail + 1, u64::MAX] {
            let reply = page(&bob, past_the_end);
            assert!(reply.events.is_empty());
            assert_eq!(reply.cursor, tail);
        }
    }

    #[test]
    fn a_vouch_notifies_the_subject_not_the_voucher() {
        let db = fresh_db();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        let vouch = rrn_identity::vouch::create_vouch(
            &alice,
            &addr(&bob),
            "rrn-phase0",
            "I know Bob in person",
            150,
        );
        let expected_id = vouch.payload_hash().to_hex();
        rrn_identity::vouch::append_vouch(&mut AppendLog::new(&db), vouch, 0).unwrap();

        let to_bob = events_since(&db, &addr(&bob), 0, ALL, &Keypair::generate().public_key());
        assert_eq!(kinds(&to_bob), vec![EventKind::VouchReceived]);
        assert!(to_bob[0].transaction.is_none());
        let row = to_bob[0].vouch.as_ref().unwrap();
        assert_eq!(row.vouch_id, expected_id);
        assert_eq!(row.voucher_address, addr(&alice).to_string());
        assert_eq!(row.community, "rrn-phase0");
        assert_eq!(row.statement, "I know Bob in person");
        assert_eq!(row.stake_centi, 150);

        // The voucher already knows they vouched; they are not notified.
        assert!(events_since(
            &db,
            &addr(&alice),
            0,
            ALL,
            &Keypair::generate().public_key()
        )
        .is_empty());
    }

    #[test]
    fn a_vouch_for_someone_else_is_not_delivered() {
        let db = fresh_db();
        let (alice, bob, carol) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let vouch = rrn_identity::vouch::create_vouch(&alice, &addr(&bob), "rrn-phase0", "", 0);
        rrn_identity::vouch::append_vouch(&mut AppendLog::new(&db), vouch, 0).unwrap();

        assert!(events_since(
            &db,
            &addr(&carol),
            0,
            ALL,
            &Keypair::generate().public_key()
        )
        .is_empty());
    }

    #[test]
    fn a_stranger_gets_nothing() {
        let db = fresh_db();
        let (alice, bob, carol, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let id = append_proposal(&db, &alice, &addr(&bob), 0);
        append_confirmation(&db, &bob, id);
        append_settlement(&db, &station, &addr(&alice), &addr(&bob), id);

        assert!(events_since(&db, &addr(&carol), 0, ALL, &station.public_key()).is_empty());
    }
}
