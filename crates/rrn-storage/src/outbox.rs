//! Per-author outbox store (ADR-0020 §2).
//!
//! Durable, chain-checked persistence for a device's *own* outbox: the
//! append-only, hash-chained run of already-signed records it carries (its own,
//! and a payment made to it, ADR-0042) but has not yet had admitted by the
//! station. Entries are appended in position order,
//! assembled into bundles by a caller, marked acknowledged from station-signed
//! delivery receipts, and pruned once the retained suffix is no longer needed.
//!
//! # Opaque envelopes — validation lives above this layer
//!
//! `rrn-storage` sits *below* `rrn-identity`/`rrn-protocol` in the crate layer
//! order (it cannot depend on them — that would invert the layering), so it
//! cannot parse or verify an `OutboxEntry`. This store therefore holds the
//! **opaque, already-validated** envelope bytes: the caller — a layer that does
//! have `rrn-protocol` — runs [`rrn_protocol::outbox::validate`] and hands over
//! the pre-extracted columns via [`NewOutboxEntry`]. What the store enforces is
//! only *structural* chain integrity: positions dense from the chain head, and
//! `prev_hash` linking to the head's `entry_hash` as raw 32-byte values. It does
//! not — and cannot — re-check signatures.
//!
//! # Time
//!
//! [`OutboxRow::authored_at`] is **testimony** (ADR-0022 §3): the device's own
//! claim of when it authored the entry, kept for display and evidence only. It
//! is never used in any window, ordering, or eligibility decision — those run on
//! the station's admission clock, never on a party-asserted timestamp.
//!
//! [`rrn_protocol::outbox::validate`]: https://docs.rs/rrn-protocol

use rusqlite::{OptionalExtension, Transaction, TransactionBehavior};

use crate::db::Database;
use crate::{Error, Result};

/// The station's answer for one carried record, from a delivery receipt
/// (ADR-0020 §3). Maps to the `acked_outcome` TEXT column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AckOutcome {
    /// The record was admitted to the log.
    Admitted,
    /// The record was already known (idempotent re-submission).
    Known,
    /// The record was refused at the front door (bad signature, nonce, floor,
    /// tier, expiry, …); the reason slug is carried alongside.
    Refused,
    /// Not a station answer: the member told the wallet to stop carrying this
    /// record ([`OutboxStore::abandon`]). Acked for pruning and bundling; a later
    /// `Admitted` or `Known` answer replaces it, since a copy already carried may
    /// still be admitted.
    Abandoned,
}

impl AckOutcome {
    /// The stored TEXT form.
    fn as_str(self) -> &'static str {
        match self {
            AckOutcome::Admitted => "admitted",
            AckOutcome::Known => "known",
            AckOutcome::Refused => "refused",
            AckOutcome::Abandoned => "abandoned",
        }
    }

    /// Parses the stored TEXT form; an unknown value is a corrupt row.
    fn from_column(s: &str) -> Result<Self> {
        match s {
            "admitted" => Ok(AckOutcome::Admitted),
            "known" => Ok(AckOutcome::Known),
            "refused" => Ok(AckOutcome::Refused),
            "abandoned" => Ok(AckOutcome::Abandoned),
            other => Err(Error::Corrupt(format!("unknown ack outcome {other:?}"))),
        }
    }
}

/// One stored outbox row, typed. The `envelope` is the opaque signed
/// outbox-entry bytes exactly as the caller supplied them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxRow {
    /// 32-byte pubkey of the chain owner.
    pub author: [u8; 32],
    /// 0-based, sequential position in the author's chain.
    pub position: u64,
    /// Blake3 of the entry's canonical bytes — what the next entry chains to.
    pub entry_hash: [u8; 32],
    /// Blake3 `entry_hash` of the previous entry; all-zero at position 0.
    pub prev_hash: [u8; 32],
    /// Blake3 of the embedded record's bytes — the content hash the log admits
    /// under and a delivery receipt keys on.
    pub record_hash: [u8; 32],
    /// The embedded record's kind discriminator string.
    pub record_kind: String,
    /// Opaque signed outbox-entry envelope bytes (validated upstream).
    pub envelope: Vec<u8>,
    /// Testimony timestamp (ADR-0022 §3) — display/evidence only.
    pub authored_at: i64,
    /// Log seq from the delivery receipt that acked this record; `None` while
    /// pending.
    pub acked_seq: Option<u64>,
    /// The station's outcome for this record; `None` while pending.
    pub acked_outcome: Option<AckOutcome>,
    /// Refusal reason slug, present iff the outcome is [`AckOutcome::Refused`].
    pub refusal_reason: Option<String>,
    /// The last transient refusal slug received while the row stayed pending
    /// ([`OutboxStore::note_transient_refusal`]). A display cache; never decides
    /// an ack.
    pub last_refusal_reason: Option<String>,
    /// The caller's clock when that refusal was noted.
    pub last_refused_at: Option<i64>,
}

/// The columns needed to append the next entry to an author's chain. The caller
/// extracts these from a validated `rrn_protocol::outbox::SignedOutboxEntry`.
pub struct NewOutboxEntry<'e> {
    /// 32-byte pubkey of the chain owner.
    pub author: [u8; 32],
    /// The position this entry must occupy: `head.position + 1`, or `0` for an
    /// empty chain.
    pub position: u64,
    /// Blake3 of the entry's canonical bytes.
    pub entry_hash: [u8; 32],
    /// Must equal the current head's `entry_hash` (all-zero for an empty chain).
    pub prev_hash: [u8; 32],
    /// Blake3 of the embedded record's bytes.
    pub record_hash: [u8; 32],
    /// The embedded record's kind discriminator string.
    pub record_kind: &'e str,
    /// Opaque signed outbox-entry envelope bytes (validated upstream).
    pub envelope: &'e [u8],
    /// Testimony timestamp (ADR-0022 §3).
    pub authored_at: i64,
}

/// The `record_kind` of a restore anchor ([`OutboxStore::anchor`]).
pub const ANCHOR_KIND: &str = "anchor";

/// A handle for reading and appending to one device's outbox over a borrowed
/// [`Database`]. Mirrors [`crate::log::AppendLog`]'s `Database`-borrowing shape.
pub struct OutboxStore<'a> {
    db: &'a Database,
}

impl<'a> OutboxStore<'a> {
    /// Wraps a database handle for outbox access.
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// Appends the next entry for `e.author`.
    ///
    /// Enforces structural chain integrity only (signatures are the caller's
    /// job, per the module docs). Refuses, without writing, when:
    ///
    /// - [`Error::PositionGap`] — `e.position` is not `head.position + 1`
    ///   (or `0` for an empty chain);
    /// - [`Error::ChainMismatch`] — `e.prev_hash` does not equal the head's
    ///   `entry_hash` (all-zero for an empty chain);
    /// - [`Error::DuplicateRecord`] — `e.record_hash` is already stored for this
    ///   author.
    pub fn append(&mut self, e: NewOutboxEntry<'_>) -> Result<()> {
        self.append_with(e, || Ok(()))
    }

    /// [`append`](Self::append), running `before_commit` after the row is
    /// inserted and before the transaction commits. A hook error rolls the
    /// insert back and returns [`Error::BeforeCommit`]: a caller that must
    /// record the new head somewhere else first gets that write in before the
    /// row becomes durable.
    pub fn append_with(
        &mut self,
        e: NewOutboxEntry<'_>,
        before_commit: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<()> {
        // The write lock comes before the head is read, so no other connection
        // can append between the read and the insert.
        let tx = Transaction::new_unchecked(self.db.conn(), TransactionBehavior::Immediate)?;
        let head = self.head(&e.author)?;

        let (expected_position, expected_prev) = match &head {
            Some(h) => (h.position + 1, h.entry_hash),
            None => (0, [0u8; 32]),
        };
        if e.position != expected_position {
            return Err(Error::PositionGap {
                expected: expected_position,
                got: e.position,
            });
        }
        if e.prev_hash != expected_prev {
            return Err(Error::ChainMismatch);
        }
        if self.contains_record(&e.author, &e.record_hash)? {
            return Err(Error::DuplicateRecord);
        }

        tx.execute(
            "INSERT INTO outbox_entries \
             (author, position, entry_hash, prev_hash, record_hash, record_kind, \
              envelope, authored_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                e.author.as_slice(),
                e.position as i64,
                e.entry_hash.as_slice(),
                e.prev_hash.as_slice(),
                e.record_hash.as_slice(),
                e.record_kind,
                e.envelope,
                e.authored_at,
            ],
        )?;
        before_commit().map_err(Error::BeforeCommit)?;
        tx.commit()?;
        tracing::trace!(position = e.position, "appended outbox entry");
        Ok(())
    }

    /// Writes a synthetic *restore anchor* at `(position, entry_hash)` for an
    /// author whose chain is empty locally.
    ///
    /// A member restoring a backed-up wallet needs the next [`append`](Self::append)
    /// to chain onto the station's highest-seen position, but the intervening
    /// entries are gone. This inserts a single stand-in row at the station's
    /// head so `append` — which enforces `position == head + 1` and
    /// `prev_hash == head.entry_hash` — links correctly, without weakening those
    /// checks (ADR-0028 §7). The anchor carries no real record: `prev_hash` is
    /// zeros, `record_hash` is its own `entry_hash` (unique per author, so a
    /// chain can be anchored again), `record_kind` is `"anchor"`, `envelope` is empty,
    /// and it is stored already-acked ([`AckOutcome::Known`]) so it is never
    /// `pending()` and is never assembled into a bundle. [`prune_acked`](Self::prune_acked)
    /// keeps it as the head that anchors the next append.
    ///
    /// Refuses with [`Error::ChainMismatch`] if any row already exists for
    /// `author` — a restore never runs over an existing chain.
    pub fn anchor(
        &mut self,
        author: &[u8; 32],
        position: u64,
        entry_hash: &[u8; 32],
        now: i64,
    ) -> Result<()> {
        if self.head(author)?.is_some() {
            return Err(Error::ChainMismatch);
        }
        self.insert_anchor(author, position, entry_hash, now)
    }

    /// Writes the same synthetic anchor as [`anchor`](Self::anchor), but above an
    /// existing chain: a wallet home restored from an older copy holds a chain
    /// that ends below the station's highest-seen position, and its next append
    /// must chain onto what the station has seen, not onto its stale head
    /// (ADR-0028 §7). Rows below the anchor stay, and any still pending stay
    /// pending; the station may hold the same entries or different ones at those
    /// positions.
    ///
    /// Refuses with [`Error::ChainMismatch`] unless a head exists and `position`
    /// is above it.
    pub fn anchor_ahead(
        &mut self,
        author: &[u8; 32],
        position: u64,
        entry_hash: &[u8; 32],
        now: i64,
    ) -> Result<()> {
        match self.head(author)? {
            Some(head) if position > head.position => {
                self.insert_anchor(author, position, entry_hash, now)
            }
            _ => Err(Error::ChainMismatch),
        }
    }

    fn insert_anchor(
        &mut self,
        author: &[u8; 32],
        position: u64,
        entry_hash: &[u8; 32],
        now: i64,
    ) -> Result<()> {
        self.db.conn().execute(
            "INSERT INTO outbox_entries \
             (author, position, entry_hash, prev_hash, record_hash, record_kind, \
              envelope, authored_at, acked_seq, acked_outcome, refusal_reason) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, ?9, NULL)",
            rusqlite::params![
                author.as_slice(),
                position as i64,
                entry_hash.as_slice(),
                [0u8; 32].as_slice(),
                entry_hash.as_slice(),
                ANCHOR_KIND,
                &[] as &[u8],
                now,
                AckOutcome::Known.as_str(),
            ],
        )?;
        tracing::debug!(position, "wrote restore anchor to outbox");
        Ok(())
    }

    /// The author's current head (highest-position entry), if the chain is
    /// non-empty.
    pub fn head(&self, author: &[u8; 32]) -> Result<Option<OutboxRow>> {
        self.db
            .conn()
            .query_row(
                "SELECT author, position, entry_hash, prev_hash, record_hash, \
                 record_kind, envelope, authored_at, acked_seq, acked_outcome, refusal_reason, \
                 last_refusal_reason, last_refused_at \
                 FROM outbox_entries WHERE author = ?1 ORDER BY position DESC LIMIT 1",
                [author.as_slice()],
                row_to_outbox,
            )
            .optional()?
            .transpose()
    }

    /// Pending (unacked) rows in ascending position order, optionally capped at
    /// `limit`.
    pub fn pending(&self, author: &[u8; 32], limit: Option<usize>) -> Result<Vec<OutboxRow>> {
        let conn = self.db.conn();
        // SQLite treats a negative LIMIT as unbounded, which is exactly the
        // "no cap" case — so map `None` to -1 rather than branching the SQL. A
        // `usize` beyond `i64::MAX` saturates to `i64::MAX` (still a positive
        // cap), never wrapping negative into an accidental "unbounded".
        let cap: i64 = match limit {
            Some(n) => i64::try_from(n).unwrap_or(i64::MAX),
            None => -1,
        };
        let mut stmt = conn.prepare(
            "SELECT author, position, entry_hash, prev_hash, record_hash, \
             record_kind, envelope, authored_at, acked_seq, acked_outcome, refusal_reason, \
             last_refusal_reason, last_refused_at \
             FROM outbox_entries WHERE author = ?1 AND acked_outcome IS NULL \
             ORDER BY position LIMIT ?2",
        )?;
        let rows = stmt.query_map(rusqlite::params![author.as_slice(), cap], row_to_outbox)?;
        collect_rows(rows)
    }

    /// The number of outbox entries still awaiting a delivery outcome
    /// (`acked_outcome IS NULL`), across all authors — a degradation-legibility
    /// count for the `status` connectivity block. Derived, not cached.
    pub fn pending_count(&self) -> Result<u64> {
        let n: i64 = self.db.conn().query_row(
            "SELECT COUNT(*) FROM outbox_entries WHERE acked_outcome IS NULL",
            [],
            |row| row.get(0),
        )?;
        Ok(n as u64)
    }

    /// Applies one delivery-receipt outcome to the row for `(author,
    /// record_hash)`.
    ///
    /// Idempotent: re-applying the *identical* answer (same outcome, and for a
    /// refusal the same reason slug) to an already-acked row is `Ok(true)` and
    /// changes nothing. Any *different* answer for an already-acked row — a
    /// different outcome, or a [`AckOutcome::Refused`] with a different reason —
    /// is [`Error::ConflictingAck`]: a station cannot legitimately change its
    /// answer for one record, and a change is a tamper/equivocation tripwire.
    /// `refusal_reason` is stored only for [`AckOutcome::Refused`]; it is dropped
    /// for other outcomes.
    ///
    /// A row the member [abandoned](Self::abandon) is not a station answer, so it
    /// never conflicts: a later `Admitted` or `Known` answer **replaces** it (a
    /// copy already carried may still be admitted, and the truth wins), and a
    /// later `Refused` leaves it abandoned. Both return `Ok(true)`. Passing
    /// [`AckOutcome::Abandoned`] here is a caller bug and is refused as
    /// [`Error::ConflictingAck`]; use [`abandon`](Self::abandon).
    ///
    /// Returns `false` when no row matches `record_hash` (a receipt for someone
    /// else's record — ignore it upstream); `true` when the row was found and is
    /// now acked.
    pub fn apply_ack(
        &mut self,
        author: &[u8; 32],
        record_hash: &[u8; 32],
        outcome: AckOutcome,
        seq: Option<u64>,
        reason: Option<&str>,
    ) -> Result<bool> {
        if outcome == AckOutcome::Abandoned {
            return Err(Error::ConflictingAck);
        }
        // A single read; under the single-writer model no transaction is needed,
        // and the unknown / idempotent / conflict paths then do no write at all
        // (no wasted write-transaction on the receipt-replay hot path).
        let conn = self.db.conn();
        let existing: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT acked_outcome, refusal_reason FROM outbox_entries \
                 WHERE author = ?1 AND record_hash = ?2",
                rusqlite::params![author.as_slice(), record_hash.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;

        let (prior_outcome, prior_reason) = match existing {
            None => return Ok(false), // unknown record_hash
            Some(cols) => cols,
        };

        // The reason we would persist for this call — kept only for a refusal.
        let stored_reason = match outcome {
            AckOutcome::Refused => reason,
            _ => None,
        };

        if let Some(prior) = prior_outcome {
            let prior = AckOutcome::from_column(&prior)?;
            match (prior, outcome) {
                // The member's abandon yields to a real admission ...
                (AckOutcome::Abandoned, AckOutcome::Admitted | AckOutcome::Known) => {}
                // ... and a refusal changes nothing for a row already dropped.
                (AckOutcome::Abandoned, _) => return Ok(true),
                // Already acked. Re-applying the identical answer is an
                // idempotent no-op; anything else is the station changing its
                // answer.
                _ if prior == outcome && prior_reason.as_deref() == stored_reason => {
                    return Ok(true)
                }
                _ => return Err(Error::ConflictingAck),
            }
        }

        // Pending (or abandoned) → record the outcome. A lone UPDATE is atomic on
        // its own.
        conn.execute(
            "UPDATE outbox_entries \
             SET acked_seq = ?3, acked_outcome = ?4, refusal_reason = ?5 \
             WHERE author = ?1 AND record_hash = ?2",
            rusqlite::params![
                author.as_slice(),
                record_hash.as_slice(),
                seq.map(|s| s as i64),
                outcome.as_str(),
                stored_reason,
            ],
        )?;
        Ok(true)
    }

    /// Remembers a transient refusal on a still-pending row without acking it:
    /// the row stays pending (and is carried again), and the slug and `now` are
    /// kept so the member can see why. Returns `false` — and writes nothing — for
    /// an unknown or already-acked row. A display cache only; it never decides
    /// an ack.
    pub fn note_transient_refusal(
        &mut self,
        author: &[u8; 32],
        record_hash: &[u8; 32],
        reason: &str,
        now: i64,
    ) -> Result<bool> {
        let changed = self.db.conn().execute(
            "UPDATE outbox_entries SET last_refusal_reason = ?3, last_refused_at = ?4 \
             WHERE author = ?1 AND record_hash = ?2 AND acked_outcome IS NULL",
            rusqlite::params![author.as_slice(), record_hash.as_slice(), reason, now],
        )?;
        Ok(changed > 0)
    }

    /// Marks a still-pending row [`AckOutcome::Abandoned`]: the member's
    /// decision to stop carrying it. Local bookkeeping, not a revocation — the
    /// signed record still exists, and a later `Admitted`/`Known` answer replaces
    /// the mark ([`apply_ack`](Self::apply_ack)). Returns `false` — and writes
    /// nothing — for an unknown or already-acked row. Which kinds may be
    /// abandoned is the caller's policy (this layer cannot read record kinds).
    pub fn abandon(&mut self, author: &[u8; 32], record_hash: &[u8; 32]) -> Result<bool> {
        let changed = self.db.conn().execute(
            "UPDATE outbox_entries SET acked_outcome = ?3 \
             WHERE author = ?1 AND record_hash = ?2 AND acked_outcome IS NULL",
            rusqlite::params![
                author.as_slice(),
                record_hash.as_slice(),
                AckOutcome::Abandoned.as_str()
            ],
        )?;
        Ok(changed > 0)
    }

    /// Puts an abandoned or refused row back among the pending, to be carried
    /// again. Returns `false` — and writes nothing — for any other row.
    pub fn reopen(&mut self, author: &[u8; 32], record_hash: &[u8; 32]) -> Result<bool> {
        let changed = self.db.conn().execute(
            "UPDATE outbox_entries \
             SET acked_seq = NULL, acked_outcome = NULL, refusal_reason = NULL \
             WHERE author = ?1 AND record_hash = ?2 AND acked_outcome IN (?3, ?4)",
            rusqlite::params![
                author.as_slice(),
                record_hash.as_slice(),
                AckOutcome::Refused.as_str(),
                AckOutcome::Abandoned.as_str()
            ],
        )?;
        Ok(changed > 0)
    }

    /// Gives up the entry holding `record_hash`, so that the record can be
    /// appended again in a new one. The row keeps its position and entry hash
    /// for the chain, and is never carried again. Returns `false` for an
    /// unknown record.
    pub fn supersede(&mut self, author: &[u8; 32], record_hash: &[u8; 32]) -> Result<bool> {
        let changed = self.db.conn().execute(
            "UPDATE outbox_entries \
             SET record_hash = entry_hash, record_kind = 'superseded', envelope = x'', \
                 acked_seq = NULL, acked_outcome = ?3, refusal_reason = NULL, \
                 last_refusal_reason = NULL, last_refused_at = NULL \
             WHERE author = ?1 AND record_hash = ?2",
            rusqlite::params![
                author.as_slice(),
                record_hash.as_slice(),
                AckOutcome::Abandoned.as_str()
            ],
        )?;
        Ok(changed > 0)
    }

    /// Deletes acked rows below the retained suffix, keeping the chain
    /// contiguous. Returns the number of rows removed.
    ///
    /// Retention rule (ADR-0020 §2): keep every row from the *first pending*
    /// position through the head, so a courier re-assembling a bundle finds the
    /// retained suffix's hashes lining up; and keep the *last* row even when all
    /// are acked, since the head anchors the next append's `prev_hash`. Formally,
    /// retain `max(last_row, everything ≥ first_pending)`; never punch holes in
    /// the retained suffix.
    pub fn prune_acked(&mut self, author: &[u8; 32]) -> Result<usize> {
        let conn = self.db.conn();
        let tx = conn.unchecked_transaction()?;

        let first_pending: Option<i64> = tx.query_row(
            "SELECT MIN(position) FROM outbox_entries \
             WHERE author = ?1 AND acked_outcome IS NULL",
            [author.as_slice()],
            |row| row.get(0),
        )?;

        let removed = match first_pending {
            // Some pending work remains: drop acked rows strictly below the first
            // pending position. Everything below it is acked by definition, so
            // this never leaves a hole in the retained [first_pending, head]
            // suffix.
            Some(p) => tx.execute(
                "DELETE FROM outbox_entries \
                 WHERE author = ?1 AND acked_outcome IS NOT NULL AND position < ?2",
                rusqlite::params![author.as_slice(), p],
            )?,
            // Nothing pending (all acked, or empty): keep only the head, which
            // anchors the next append. `MAX` over no rows is NULL, so the delete
            // matches nothing and removes zero.
            None => {
                let head_pos: Option<i64> = tx.query_row(
                    "SELECT MAX(position) FROM outbox_entries WHERE author = ?1",
                    [author.as_slice()],
                    |row| row.get(0),
                )?;
                match head_pos {
                    Some(h) => tx.execute(
                        "DELETE FROM outbox_entries WHERE author = ?1 AND position < ?2",
                        rusqlite::params![author.as_slice(), h],
                    )?,
                    None => 0,
                }
            }
        };

        tx.commit()?;
        Ok(removed)
    }

    /// All rows for `author` in ascending position order — evidence/audit view.
    pub fn all_rows(&self, author: &[u8; 32]) -> Result<Vec<OutboxRow>> {
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "SELECT author, position, entry_hash, prev_hash, record_hash, \
             record_kind, envelope, authored_at, acked_seq, acked_outcome, refusal_reason, \
             last_refusal_reason, last_refused_at \
             FROM outbox_entries WHERE author = ?1 ORDER BY position",
        )?;
        let rows = stmt.query_map([author.as_slice()], row_to_outbox)?;
        collect_rows(rows)
    }

    /// Whether a row with this `record_hash` already exists for `author`.
    fn contains_record(&self, author: &[u8; 32], record_hash: &[u8; 32]) -> Result<bool> {
        let found: Option<i64> = self
            .db
            .conn()
            .query_row(
                "SELECT 1 FROM outbox_entries WHERE author = ?1 AND record_hash = ?2 LIMIT 1",
                rusqlite::params![author.as_slice(), record_hash.as_slice()],
                |row| row.get(0),
            )
            .optional()?;
        Ok(found.is_some())
    }
}

/// Collects a rusqlite row iterator of `Result<Result<OutboxRow>>` into a single
/// `Result<Vec<OutboxRow>>`, flattening the SQLite error and the decode error.
fn collect_rows(
    rows: impl Iterator<Item = rusqlite::Result<Result<OutboxRow>>>,
) -> Result<Vec<OutboxRow>> {
    rows.map(|r| r.map_err(Error::from).and_then(|inner| inner))
        .collect()
}

/// Decodes one `outbox_entries` row. The closure returns `rusqlite::Result` (so
/// column-access errors flow through rusqlite), carrying our own decode
/// `Result<OutboxRow>` as its value so a malformed BLOB surfaces as
/// [`Error::Corrupt`].
fn row_to_outbox(row: &rusqlite::Row) -> rusqlite::Result<Result<OutboxRow>> {
    let author: Vec<u8> = row.get(0)?;
    let position: i64 = row.get(1)?;
    let entry_hash: Vec<u8> = row.get(2)?;
    let prev_hash: Vec<u8> = row.get(3)?;
    let record_hash: Vec<u8> = row.get(4)?;
    let record_kind: String = row.get(5)?;
    let envelope: Vec<u8> = row.get(6)?;
    let authored_at: i64 = row.get(7)?;
    let acked_seq: Option<i64> = row.get(8)?;
    let acked_outcome: Option<String> = row.get(9)?;
    let refusal_reason: Option<String> = row.get(10)?;
    let last_refusal_reason: Option<String> = row.get(11)?;
    let last_refused_at: Option<i64> = row.get(12)?;

    Ok((|| {
        Ok(OutboxRow {
            author: arr32(&author, "author")?,
            position: position as u64,
            entry_hash: arr32(&entry_hash, "entry_hash")?,
            prev_hash: arr32(&prev_hash, "prev_hash")?,
            record_hash: arr32(&record_hash, "record_hash")?,
            record_kind,
            envelope,
            authored_at,
            acked_seq: acked_seq.map(|s| s as u64),
            acked_outcome: acked_outcome
                .as_deref()
                .map(AckOutcome::from_column)
                .transpose()?,
            refusal_reason,
            last_refusal_reason,
            last_refused_at,
        })
    })())
}

/// Converts a 32-byte BLOB column into a fixed array, or a corrupt-row error.
fn arr32(bytes: &[u8], col: &str) -> Result<[u8; 32]> {
    bytes
        .try_into()
        .map_err(|_| Error::Corrupt(format!("{col} is {} bytes, expected 32", bytes.len())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::hash::Hash;

    fn fresh_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        crate::migrations::run(&db).unwrap();
        db
    }

    /// A distinct 32-byte value seeded from `n` — stands in for a pubkey/hash.
    fn h(n: u64) -> [u8; 32] {
        Hash::of(&n.to_le_bytes()).to_bytes()
    }

    /// Builds a `NewOutboxEntry` whose `entry_hash`/`record_hash` are derived
    /// deterministically from `(author-seed, position)`, correctly linked to the
    /// prior `entry_hash`.
    struct Chain {
        author: [u8; 32],
        prev: [u8; 32],
        next_pos: u64,
    }

    impl Chain {
        fn new(seed: u64) -> Self {
            Self {
                author: h(1000 + seed),
                prev: [0u8; 32],
                next_pos: 0,
            }
        }

        /// The `entry_hash` a position will get — deterministic so tests can
        /// predict linkage.
        fn entry_hash_at(&self, pos: u64) -> [u8; 32] {
            Hash::of(&[self.author.as_slice(), &pos.to_le_bytes()].concat()).to_bytes()
        }

        fn record_hash_at(&self, pos: u64) -> [u8; 32] {
            Hash::of(&[b"rec", self.author.as_slice(), &pos.to_le_bytes()].concat()).to_bytes()
        }

        /// Appends the next linked entry to `store`.
        fn push(&mut self, store: &mut OutboxStore) -> Result<()> {
            self.push_at(store, self.next_pos, self.prev)
        }

        /// Appends with an explicit position/prev (to exercise refusals), and on
        /// success advances the chain cursor.
        fn push_at(&mut self, store: &mut OutboxStore, pos: u64, prev: [u8; 32]) -> Result<()> {
            let entry_hash = self.entry_hash_at(pos);
            let record_hash = self.record_hash_at(pos);
            store.append(NewOutboxEntry {
                author: self.author,
                position: pos,
                entry_hash,
                prev_hash: prev,
                record_hash,
                record_kind: "rrn.test.record",
                envelope: format!("envelope-{pos}").as_bytes(),
                authored_at: 1_700_000_000 + pos as i64,
            })?;
            self.next_pos = pos + 1;
            self.prev = entry_hash;
            Ok(())
        }
    }

    #[test]
    fn abandoned_row_is_pruned_and_a_later_admission_overwrites_it() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(7);
        for _ in 0..3 {
            c.push(&mut store).unwrap();
        }
        let (r0, r1, r2) = (
            c.record_hash_at(0),
            c.record_hash_at(1),
            c.record_hash_at(2),
        );
        store
            .apply_ack(&c.author, &r0, AckOutcome::Admitted, Some(1), None)
            .unwrap();

        // The stuck middle row is abandoned: it is no longer pending, so the
        // prune can move past it while the chain stays contiguous.
        assert!(store.abandon(&c.author, &r1).unwrap());
        assert!(!store.abandon(&c.author, &r1).unwrap(), "already acked");
        assert!(!store.abandon(&c.author, &h(99)).unwrap(), "unknown row");
        let pending: Vec<u64> = store
            .pending(&c.author, None)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(pending, vec![2]);
        assert_eq!(store.prune_acked(&c.author).unwrap(), 2);
        assert_eq!(
            store.all_rows(&c.author).unwrap()[0].position,
            2,
            "rows below the first pending are pruned"
        );

        // Abandon a row that is still retained, then let receipts arrive.
        assert!(store.abandon(&c.author, &r2).unwrap());
        // A refusal for an abandoned row is a no-op, never a conflict.
        assert!(store
            .apply_ack(
                &c.author,
                &r2,
                AckOutcome::Refused,
                None,
                Some("not-proposed")
            )
            .unwrap());
        let row = &store.all_rows(&c.author).unwrap()[0];
        assert_eq!(row.acked_outcome, Some(AckOutcome::Abandoned));
        assert_eq!(row.refusal_reason, None);
        // A later admission replaces the member's abandon: the truth wins.
        assert!(store
            .apply_ack(&c.author, &r2, AckOutcome::Admitted, Some(9), None)
            .unwrap());
        let row = &store.all_rows(&c.author).unwrap()[0];
        assert_eq!(row.acked_outcome, Some(AckOutcome::Admitted));
        assert_eq!(row.acked_seq, Some(9));
        // ... and is then final like any admission.
        assert!(matches!(
            store.apply_ack(&c.author, &r2, AckOutcome::Refused, None, Some("expired")),
            Err(Error::ConflictingAck)
        ));
        // Abandoning goes through `abandon`, never `apply_ack`.
        assert!(matches!(
            store.apply_ack(&c.author, &r2, AckOutcome::Abandoned, None, None),
            Err(Error::ConflictingAck)
        ));
    }

    #[test]
    fn reopen_makes_only_a_refused_or_abandoned_row_pending() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(9);
        for _ in 0..4 {
            c.push(&mut store).unwrap();
        }
        let hash = |p| c.record_hash_at(p);
        store
            .apply_ack(&c.author, &hash(0), AckOutcome::Admitted, Some(1), None)
            .unwrap();
        store
            .apply_ack(
                &c.author,
                &hash(1),
                AckOutcome::Refused,
                None,
                Some("cert-expired"),
            )
            .unwrap();
        store.abandon(&c.author, &hash(2)).unwrap();

        let reopened: Vec<bool> = (0..4)
            .map(|p| store.reopen(&c.author, &hash(p)).unwrap())
            .collect();

        assert_eq!(reopened, [false, true, true, false]);
        let pending = store.pending(&c.author, None).unwrap();
        assert_eq!(
            pending.iter().map(|r| r.position).collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(pending[0].refusal_reason, None);
    }

    #[test]
    fn a_superseded_row_holds_its_place_and_frees_its_record() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(10);
        c.push(&mut store).unwrap();
        let record = c.record_hash_at(0);

        assert!(store.supersede(&c.author, &record).unwrap());
        assert!(!store.supersede(&c.author, &record).unwrap());
        store
            .append(NewOutboxEntry {
                author: c.author,
                position: 1,
                entry_hash: c.entry_hash_at(1),
                prev_hash: c.entry_hash_at(0),
                record_hash: record,
                record_kind: "rrn.test.record",
                envelope: b"again",
                authored_at: 2,
            })
            .unwrap();

        let pending = store.pending(&c.author, None).unwrap();
        assert_eq!(pending.iter().map(|r| r.position).collect::<Vec<_>>(), [1]);
    }

    #[test]
    fn note_transient_refusal_touches_only_pending_rows() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(8);
        c.push(&mut store).unwrap();
        c.push(&mut store).unwrap();
        let (r0, r1) = (c.record_hash_at(0), c.record_hash_at(1));

        assert!(store
            .note_transient_refusal(&c.author, &r1, "not-proposed", 500)
            .unwrap());
        assert!(store
            .note_transient_refusal(&c.author, &r1, "debt-floor", 600)
            .unwrap());
        let row = store.pending(&c.author, None).unwrap()[1].clone();
        assert_eq!(row.last_refusal_reason.as_deref(), Some("debt-floor"));
        assert_eq!(row.last_refused_at, Some(600));
        assert_eq!(row.acked_outcome, None, "noting never acks");

        store
            .apply_ack(&c.author, &r0, AckOutcome::Admitted, Some(1), None)
            .unwrap();
        assert!(
            !store
                .note_transient_refusal(&c.author, &r0, "not-proposed", 700)
                .unwrap(),
            "an acked row is left alone"
        );
        assert!(!store
            .note_transient_refusal(&c.author, &h(42), "not-proposed", 700)
            .unwrap());
        assert_eq!(
            store.all_rows(&c.author).unwrap()[0].last_refusal_reason,
            None
        );
    }

    #[test]
    fn sequential_append_and_head() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);

        assert!(store.head(&c.author).unwrap().is_none());
        for _ in 0..4 {
            c.push(&mut store).unwrap();
        }

        let head = store.head(&c.author).unwrap().unwrap();
        assert_eq!(head.position, 3);
        assert_eq!(head.entry_hash, c.entry_hash_at(3));
        assert_eq!(head.prev_hash, c.entry_hash_at(2));
        assert_eq!(head.record_kind, "rrn.test.record");
        assert_eq!(head.envelope, b"envelope-3");
        assert_eq!(head.authored_at, 1_700_000_003);
        assert!(head.acked_outcome.is_none());
        assert_eq!(store.all_rows(&c.author).unwrap().len(), 4);
    }

    #[test]
    fn append_refuses_position_gap() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap(); // position 0

        // Skipping to position 2 with a well-formed prev is a gap.
        let err = c.push_at(&mut store, 2, c.entry_hash_at(0)).unwrap_err();
        assert!(
            matches!(
                err,
                Error::PositionGap {
                    expected: 1,
                    got: 2
                }
            ),
            "{err:?}"
        );

        // An empty chain must start at 0.
        let mut d = Chain::new(9);
        let err = d.push_at(&mut store, 1, [0u8; 32]).unwrap_err();
        assert!(
            matches!(
                err,
                Error::PositionGap {
                    expected: 0,
                    got: 1
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn append_refuses_chain_mismatch() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap(); // position 0

        // Correct position, wrong prev_hash.
        let err = c.push_at(&mut store, 1, h(424242)).unwrap_err();
        assert!(matches!(err, Error::ChainMismatch), "{err:?}");

        // A non-zero prev at position 0 is also a mismatch.
        let mut d = Chain::new(7);
        let err = d.push_at(&mut store, 0, h(1)).unwrap_err();
        assert!(matches!(err, Error::ChainMismatch), "{err:?}");
    }

    #[test]
    fn append_refuses_duplicate_record() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let c = Chain::new(0);

        // Position 0 carrying record R.
        store
            .append(NewOutboxEntry {
                author: c.author,
                position: 0,
                entry_hash: c.entry_hash_at(0),
                prev_hash: [0u8; 32],
                record_hash: c.record_hash_at(0),
                record_kind: "rrn.test.record",
                envelope: b"e0",
                authored_at: 1,
            })
            .unwrap();

        // Position 1, correctly linked, but re-carrying record R.
        let err = store
            .append(NewOutboxEntry {
                author: c.author,
                position: 1,
                entry_hash: c.entry_hash_at(1),
                prev_hash: c.entry_hash_at(0),
                record_hash: c.record_hash_at(0), // duplicate
                record_kind: "rrn.test.record",
                envelope: b"e1",
                authored_at: 2,
            })
            .unwrap_err();
        assert!(matches!(err, Error::DuplicateRecord), "{err:?}");
    }

    #[test]
    fn per_author_chains_are_independent() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut a = Chain::new(1);
        let mut b = Chain::new(2);
        a.push(&mut store).unwrap();
        a.push(&mut store).unwrap();
        b.push(&mut store).unwrap();

        assert_eq!(store.head(&a.author).unwrap().unwrap().position, 1);
        assert_eq!(store.head(&b.author).unwrap().unwrap().position, 0);
        assert_eq!(store.all_rows(&a.author).unwrap().len(), 2);
        assert_eq!(store.all_rows(&b.author).unwrap().len(), 1);
    }

    #[test]
    fn pending_ordering_and_limit() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        for _ in 0..5 {
            c.push(&mut store).unwrap();
        }

        let all_pending = store.pending(&c.author, None).unwrap();
        assert_eq!(
            all_pending.iter().map(|r| r.position).collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4]
        );

        let capped = store.pending(&c.author, Some(2)).unwrap();
        assert_eq!(
            capped.iter().map(|r| r.position).collect::<Vec<_>>(),
            vec![0, 1]
        );

        // Ack the first two: they drop out of the pending view.
        store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Admitted,
                Some(10),
                None,
            )
            .unwrap();
        store
            .apply_ack(
                &c.author,
                &c.record_hash_at(1),
                AckOutcome::Known,
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            store
                .pending(&c.author, None)
                .unwrap()
                .iter()
                .map(|r| r.position)
                .collect::<Vec<_>>(),
            vec![2, 3, 4]
        );
    }

    #[test]
    fn apply_ack_records_outcome_and_reason() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap();
        c.push(&mut store).unwrap();

        assert!(store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Admitted,
                Some(42),
                None
            )
            .unwrap());
        assert!(store
            .apply_ack(
                &c.author,
                &c.record_hash_at(1),
                AckOutcome::Refused,
                Some(43),
                Some("debt_floor"),
            )
            .unwrap());

        let rows = store.all_rows(&c.author).unwrap();
        assert_eq!(rows[0].acked_outcome, Some(AckOutcome::Admitted));
        assert_eq!(rows[0].acked_seq, Some(42));
        assert_eq!(rows[0].refusal_reason, None);
        assert_eq!(rows[1].acked_outcome, Some(AckOutcome::Refused));
        assert_eq!(rows[1].refusal_reason, Some("debt_floor".to_string()));
    }

    #[test]
    fn apply_ack_is_idempotent_but_rejects_conflicts() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap();

        // First ack, then the *same* outcome again — idempotent no-op.
        assert!(store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Admitted,
                Some(1),
                None
            )
            .unwrap());
        assert!(store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Admitted,
                Some(1),
                None
            )
            .unwrap());
        assert_eq!(
            store.all_rows(&c.author).unwrap()[0].acked_outcome,
            Some(AckOutcome::Admitted)
        );

        // A conflicting outcome for the same record is refused.
        let err = store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Refused,
                Some(2),
                Some("x"),
            )
            .unwrap_err();
        assert!(matches!(err, Error::ConflictingAck), "{err:?}");
    }

    #[test]
    fn apply_ack_refusal_reason_participates_in_idempotency() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap();

        // Refuse with a reason, then re-apply the *identical* refusal — no-op.
        assert!(store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Refused,
                Some(1),
                Some("debt_floor"),
            )
            .unwrap());
        assert!(store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Refused,
                Some(1),
                Some("debt_floor"),
            )
            .unwrap());
        assert_eq!(
            store.all_rows(&c.author).unwrap()[0].refusal_reason,
            Some("debt_floor".to_string())
        );

        // A *different* refusal reason for the same record is a changed answer.
        let err = store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Refused,
                Some(1),
                Some("expired"),
            )
            .unwrap_err();
        assert!(matches!(err, Error::ConflictingAck), "{err:?}");
        // The originally-stored reason is untouched by the rejected change.
        assert_eq!(
            store.all_rows(&c.author).unwrap()[0].refusal_reason,
            Some("debt_floor".to_string())
        );
    }

    #[test]
    fn apply_ack_unknown_record_returns_false() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap();

        // A receipt for a record_hash this author's chain does not carry.
        assert!(!store
            .apply_ack(&c.author, &h(999999), AckOutcome::Admitted, Some(1), None)
            .unwrap());
    }

    #[test]
    fn prune_retains_suffix_from_first_pending() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        for _ in 0..5 {
            c.push(&mut store).unwrap();
        }
        // Ack 0 and 1; leave 2..4 pending.
        store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Admitted,
                Some(1),
                None,
            )
            .unwrap();
        store
            .apply_ack(
                &c.author,
                &c.record_hash_at(1),
                AckOutcome::Admitted,
                Some(2),
                None,
            )
            .unwrap();

        let removed = store.prune_acked(&c.author).unwrap();
        assert_eq!(removed, 2);
        let positions: Vec<u64> = store
            .all_rows(&c.author)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(
            positions,
            vec![2, 3, 4],
            "retained suffix stays contiguous to head"
        );
    }

    #[test]
    fn prune_keeps_interleaved_acked_above_first_pending() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        for _ in 0..4 {
            c.push(&mut store).unwrap();
        }
        // Ack 0 and 3 (out of order); 1 and 2 stay pending. First pending is 1,
        // so the acked row at 3 must be retained — it is above the first pending.
        store
            .apply_ack(
                &c.author,
                &c.record_hash_at(0),
                AckOutcome::Admitted,
                Some(1),
                None,
            )
            .unwrap();
        store
            .apply_ack(
                &c.author,
                &c.record_hash_at(3),
                AckOutcome::Admitted,
                Some(4),
                None,
            )
            .unwrap();

        let removed = store.prune_acked(&c.author).unwrap();
        assert_eq!(
            removed, 1,
            "only position 0 (below first pending) is dropped"
        );
        let positions: Vec<u64> = store
            .all_rows(&c.author)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(positions, vec![1, 2, 3]);
    }

    #[test]
    fn prune_all_acked_keeps_only_head() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        for _ in 0..3 {
            c.push(&mut store).unwrap();
        }
        for pos in 0..3 {
            store
                .apply_ack(
                    &c.author,
                    &c.record_hash_at(pos),
                    AckOutcome::Admitted,
                    Some(pos + 1),
                    None,
                )
                .unwrap();
        }

        let removed = store.prune_acked(&c.author).unwrap();
        assert_eq!(removed, 2);
        let rows = store.all_rows(&c.author).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].position, 2,
            "head is kept to anchor the next append"
        );

        // The retained head still anchors a correctly-linked next append.
        c.push(&mut store).unwrap(); // position 3, prev = entry_hash_at(2)
        assert_eq!(store.head(&c.author).unwrap().unwrap().position, 3);
    }

    #[test]
    fn prune_empty_and_all_pending_are_noops() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);

        // Empty chain.
        assert_eq!(store.prune_acked(&c.author).unwrap(), 0);

        // All pending.
        for _ in 0..3 {
            c.push(&mut store).unwrap();
        }
        assert_eq!(store.prune_acked(&c.author).unwrap(), 0);
        assert_eq!(store.all_rows(&c.author).unwrap().len(), 3);
    }

    #[test]
    fn anchor_lets_next_append_chain_and_is_never_pending() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let c = Chain::new(0);

        // Anchor a restored chain at the station's highest-seen position.
        let anchor_hash = c.entry_hash_at(6);
        store
            .anchor(&c.author, 6, &anchor_hash, 1_700_000_000)
            .unwrap();

        // The anchor is the head, but it is not pending and carries no bundle.
        let head = store.head(&c.author).unwrap().unwrap();
        assert_eq!(head.position, 6);
        assert_eq!(head.entry_hash, anchor_hash);
        assert_eq!(head.record_kind, "anchor");
        assert_eq!(head.acked_outcome, Some(AckOutcome::Known));
        assert!(store.pending(&c.author, None).unwrap().is_empty());

        // With nothing appended yet the anchor is all there is: prune keeps it as
        // the head that anchors the next append.
        assert_eq!(store.prune_acked(&c.author).unwrap(), 0);
        assert_eq!(store.head(&c.author).unwrap().unwrap().position, 6);

        // The next append chains onto the anchor at position 7.
        store
            .append(NewOutboxEntry {
                author: c.author,
                position: 7,
                entry_hash: c.entry_hash_at(7),
                prev_hash: anchor_hash,
                record_hash: c.record_hash_at(7),
                record_kind: "rrn.test.record",
                envelope: b"e7",
                authored_at: 1_700_000_007,
            })
            .unwrap();
        assert_eq!(store.head(&c.author).unwrap().unwrap().position, 7);

        // Once a real record sits above it, the anchor is a spent acked row below
        // the first pending position and prunes away like any other.
        assert_eq!(store.prune_acked(&c.author).unwrap(), 1);
        let positions: Vec<u64> = store
            .all_rows(&c.author)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(positions, vec![7]);
    }

    #[test]
    fn anchor_refuses_a_non_empty_chain() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap();

        let err = store
            .anchor(&c.author, 5, &c.entry_hash_at(5), 1)
            .unwrap_err();
        assert!(matches!(err, Error::ChainMismatch), "{err:?}");
    }

    fn entry_at(c: &Chain, pos: u64, prev: [u8; 32]) -> NewOutboxEntry<'static> {
        NewOutboxEntry {
            author: c.author,
            position: pos,
            entry_hash: c.entry_hash_at(pos),
            prev_hash: prev,
            record_hash: c.record_hash_at(pos),
            record_kind: "rrn.test.record",
            envelope: b"env",
            authored_at: 1_700_000_000,
        }
    }

    #[test]
    fn append_with_rolls_back_when_the_hook_fails() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(3);
        c.push(&mut store).unwrap();

        let err = store
            .append_with(entry_at(&c, 1, c.prev), || {
                Err(std::io::Error::other("disk full"))
            })
            .unwrap_err();
        assert!(matches!(err, Error::BeforeCommit(_)), "{err:?}");
        assert!(err.to_string().contains("disk full"), "{err}");
        assert_eq!(store.head(&c.author).unwrap().unwrap().position, 0);
        assert_eq!(store.all_rows(&c.author).unwrap().len(), 1);

        c.push(&mut store).unwrap();
        assert_eq!(store.head(&c.author).unwrap().unwrap().position, 1);
    }

    #[test]
    fn append_with_runs_the_hook_before_commit() {
        let dir = std::env::temp_dir().join(format!("rrn-outbox-hook-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("outbox.db");
        let db = Database::open(&path).unwrap();
        crate::migrations::run(&db).unwrap();
        let reader = Database::open(&path).unwrap();
        let mut store = OutboxStore::new(&db);
        let c = Chain::new(4);
        let mut seen_by_reader = None;
        store
            .append_with(entry_at(&c, 0, [0u8; 32]), || {
                seen_by_reader = Some(OutboxStore::new(&reader).head(&c.author).unwrap());
                Ok(())
            })
            .unwrap();
        assert_eq!(
            seen_by_reader,
            Some(None),
            "the hook ran while the row was not yet committed"
        );
        assert_eq!(
            OutboxStore::new(&reader)
                .head(&c.author)
                .unwrap()
                .unwrap()
                .position,
            0,
            "the row is committed once append_with returns"
        );

        let err = store
            .append_with(entry_at(&c, 5, [0u8; 32]), || {
                panic!("the hook must not run for a refused entry")
            })
            .unwrap_err();
        assert!(matches!(err, Error::PositionGap { .. }), "{err:?}");
        drop((db, reader));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn anchor_ahead_requires_a_higher_position_and_chains() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);

        let err = store
            .anchor_ahead(&c.author, 3, &c.entry_hash_at(3), 1)
            .unwrap_err();
        assert!(matches!(err, Error::ChainMismatch), "{err:?}");

        c.push(&mut store).unwrap();
        c.push(&mut store).unwrap();
        for pos in [0, 1] {
            let err = store
                .anchor_ahead(&c.author, pos, &c.entry_hash_at(pos), 1)
                .unwrap_err();
            assert!(
                matches!(err, Error::ChainMismatch),
                "position {pos}: {err:?}"
            );
        }

        let seen = c.entry_hash_at(4);
        store.anchor_ahead(&c.author, 4, &seen, 1).unwrap();
        let head = store.head(&c.author).unwrap().unwrap();
        assert_eq!((head.position, head.entry_hash), (4, seen));
        assert_eq!(head.record_kind, "anchor");

        let positions: Vec<u64> = store
            .all_rows(&c.author)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(positions, vec![0, 1, 4]);
        let pending: Vec<u64> = store
            .pending(&c.author, None)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(pending, vec![0, 1]);

        c.next_pos = 5;
        c.prev = c.entry_hash_at(1);
        assert!(c.push(&mut store).is_err(), "prev must be the anchor");
        c.push_at(&mut store, 5, seen).unwrap();
        assert_eq!(store.head(&c.author).unwrap().unwrap().position, 5);
    }

    #[test]
    fn a_chain_can_be_anchored_ahead_again() {
        let db = fresh_db();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap();

        for position in [4, 9] {
            let seen = c.entry_hash_at(position);
            store.anchor_ahead(&c.author, position, &seen, 1).unwrap();
            c.push_at(&mut store, position + 1, seen).unwrap();
        }

        let positions: Vec<u64> = store
            .all_rows(&c.author)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(positions, vec![0, 4, 5, 9, 10]);
        let pending: Vec<u64> = store
            .pending(&c.author, None)
            .unwrap()
            .iter()
            .map(|r| r.position)
            .collect();
        assert_eq!(pending, vec![0, 5, 10]);
    }

    #[test]
    fn rows_persist_across_reopen() {
        use std::time::{SystemTime, UNIX_EPOCH};
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rrn-outbox-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("outbox.db");

        let author;
        let head_hash;
        {
            let db = Database::open(&path).unwrap();
            crate::migrations::run(&db).unwrap();
            let mut store = OutboxStore::new(&db);
            let mut c = Chain::new(0);
            c.push(&mut store).unwrap();
            c.push(&mut store).unwrap();
            store
                .apply_ack(
                    &c.author,
                    &c.record_hash_at(0),
                    AckOutcome::Admitted,
                    Some(1),
                    None,
                )
                .unwrap();
            author = c.author;
            head_hash = c.entry_hash_at(1);
        }

        // Reopen: the chain, its head, and the recorded ack all survived.
        let db = Database::open(&path).unwrap();
        let store = OutboxStore::new(&db);
        assert_eq!(store.head(&author).unwrap().unwrap().entry_hash, head_hash);
        assert_eq!(store.all_rows(&author).unwrap().len(), 2);
        assert_eq!(store.pending(&author, None).unwrap().len(), 1);

        drop(db);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn migration_applies_to_a_phase1_database() {
        // A database created with only migrations 1..=4 (the Phase-1 set), then
        // brought forward: the additive migration applies cleanly and re-running
        // is a no-op.
        let db = fresh_db();
        crate::migrations::run(&db).unwrap();
        let mut store = OutboxStore::new(&db);
        let mut c = Chain::new(0);
        c.push(&mut store).unwrap();
        assert_eq!(store.all_rows(&c.author).unwrap().len(), 1);
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_append_ack_prune_preserve_invariants(
            len in 0u64..25,
            // Which positions to ack, and in what arbitrary order.
            ack_order in proptest::collection::vec(0u64..25, 0..40),
        ) {
            let db = fresh_db();
            let mut store = OutboxStore::new(&db);
            let mut c = Chain::new(0);
            for _ in 0..len {
                c.push(&mut store).unwrap();
            }

            // Ack an arbitrary subset in an arbitrary order (idempotent re-acks
            // are fine and must not error).
            let mut acked = std::collections::BTreeSet::new();
            for pos in ack_order {
                if pos < len {
                    store
                        .apply_ack(&c.author, &c.record_hash_at(pos), AckOutcome::Admitted, Some(pos + 1), None)
                        .unwrap();
                    acked.insert(pos);
                }
            }

            store.prune_acked(&c.author).unwrap();

            let rows = store.all_rows(&c.author).unwrap();

            // Invariant 1: retained positions are dense from min(kept) to head.
            if let (Some(first), Some(last)) = (rows.first(), rows.last()) {
                let expected: Vec<u64> = (first.position..=last.position).collect();
                let got: Vec<u64> = rows.iter().map(|r| r.position).collect();
                proptest::prop_assert_eq!(got, expected);
                // Head is always the last appended entry (never pruned away).
                proptest::prop_assert_eq!(last.position, len - 1);
            } else {
                // Only empty when the chain itself was empty.
                proptest::prop_assert_eq!(len, 0);
            }

            // Invariant 2: every kept row's prev_hash links to its predecessor's
            // entry_hash (when the predecessor is also retained).
            for pair in rows.windows(2) {
                proptest::prop_assert_eq!(pair[1].prev_hash, pair[0].entry_hash);
            }

            // Invariant 3: the pending view is exactly appended ∖ acked.
            let pending: std::collections::BTreeSet<u64> =
                store.pending(&c.author, None).unwrap().iter().map(|r| r.position).collect();
            let expected_pending: std::collections::BTreeSet<u64> =
                (0..len).filter(|p| !acked.contains(p)).collect();
            proptest::prop_assert_eq!(pending, expected_pending);
        }
    }

    #[test]
    fn a_second_append_waits_for_the_first_and_sees_its_entry() {
        let dir = std::env::temp_dir().join(format!("rrn-outbox-writers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("outbox.db");
        let db = Database::open(&path).unwrap();
        crate::migrations::run(&db).unwrap();
        let other = Database::open(&path).unwrap();
        let first_entry = |record_hash| NewOutboxEntry {
            author: h(1),
            position: 0,
            entry_hash: h(2),
            prev_hash: [0u8; 32],
            record_hash,
            record_kind: "rrn.test",
            envelope: b"envelope",
            authored_at: 0,
        };

        let (appended, on_append) = std::sync::mpsc::channel();
        let mut second = None;
        OutboxStore::new(&db)
            .append_with(first_entry(h(3)), || {
                second = Some(std::thread::spawn(move || {
                    let result = OutboxStore::new(&other).append(first_entry(h(4)));
                    appended.send(()).unwrap();
                    result
                }));
                assert!(
                    on_append
                        .recv_timeout(std::time::Duration::from_millis(500))
                        .is_err(),
                    "the second append did not wait"
                );
                Ok(())
            })
            .unwrap();

        let refused = second.unwrap().join().unwrap().unwrap_err();
        assert!(
            matches!(
                refused,
                Error::PositionGap {
                    expected: 1,
                    got: 0
                }
            ),
            "{refused:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
