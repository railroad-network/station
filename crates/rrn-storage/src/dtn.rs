//! Station-role DTN state: seen remote chains, fork evidence, issued receipts
//! (ADR-0020 §3-§4).
//!
//! This is the *station's* view of delay-tolerant submission, the counterpart to
//! [`crate::outbox`] (a *device's* own outbox). It persists three things the
//! station needs across restarts:
//!
//! - **Seen remote chains** — for each remote author, every `(position,
//!   entry_hash)` the station has received, and a cache of that author's highest
//!   *contiguously* seen position (its head). A gap does not advance the head;
//!   filling the gap later does (ADR-0020 §2).
//! - **Fork evidence** — when two validly-signed entries from one author claim
//!   the same position with different content (an outbox fork / equivocation,
//!   ADR-0021), both raw envelopes are kept verbatim as equivocation proof.
//! - **Issued receipts** — keyed by a bundle's *presentation hash* (the
//!   station derives it from the exact entry envelopes presented), so a
//!   re-ingest of a byte-identical presentation finds the receipt it was given.
//!   The station re-issues it verbatim only when every outcome in it is final;
//!   otherwise it re-evaluates and [`DtnStore::put_receipt`] replaces it
//!   (ADR-0020 Clarification, receipt idempotency).
//!
//! # Layering
//!
//! `rrn-storage` sits below `rrn-protocol`, so this store cannot parse an outbox
//! entry or a receipt. Exactly as [`crate::outbox::OutboxStore`] does, it holds
//! **opaque, already-validated** bytes plus pre-extracted scalar columns; the
//! station layer (which has `rrn-protocol`) validates each entry, decides
//! fresh/duplicate/fork, and supplies the columns. The store enforces only the
//! structural bookkeeping: recording a position once, comparing hashes to detect
//! a fork, and advancing the contiguous head.
//!
//! None of this is community-log state: it is never signed, never replayed, and
//! a replica re-derives nothing from it (ADR-0020 §1).

use rusqlite::OptionalExtension;

use crate::db::Database;
use crate::{Error, Result};

/// An author's highest *contiguously seen* outbox position and that entry's
/// hash — the head of the run received without a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeenHead {
    /// The highest contiguous position (0-based).
    pub position: u64,
    /// Blake3 of the entry at that position.
    pub entry_hash: [u8; 32],
}

/// What [`DtnStore::note_entry`] found when recording a seen entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoteOutcome {
    /// This `(author, position)` had not been seen before; it was recorded (and
    /// the contiguous head advanced as far as the recorded positions allow).
    Fresh,
    /// This exact `(author, position, entry_hash)` was already recorded — the
    /// same entry carried again. Nothing changed.
    Duplicate,
    /// A *different* entry already sits at this `(author, position)`: an outbox
    /// fork. Carries the stored (earlier-seen) side so the caller can persist
    /// evidence via [`DtnStore::record_fork`]. Nothing was recorded for the
    /// incoming entry — the position stays owned by the stored side.
    Fork {
        /// Blake3 of the stored (earlier) entry.
        stored_entry_hash: [u8; 32],
        /// The stored entry's raw envelope bytes.
        stored_envelope: Vec<u8>,
    },
}

/// How much longer an *unconfirmed* delivery row is kept than a confirmed one:
/// a courier may take weeks to carry a receipt home, so a receipt no author has
/// picked up survives `retention_secs` × this multiplier before it is pruned
/// ([`DtnStore::prune_delivered`]).
pub const RETENTION_UNCONFIRMED_MULTIPLIER: i64 = 4;

/// One queued receipt-delivery row ([`DtnStore::delivery_of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryRow {
    /// The attested author of the entry that presented the record (32-byte
    /// public key). Rows are per `(record_hash, author)`.
    pub author: [u8; 32],
    /// The presentation hash of the receipt that reported this record.
    pub receipt_presentation: [u8; 32],
    /// How many times a receipt for this record has been handed out.
    pub fetched_count: i64,
    /// Whether the record's own author has confirmed delivery.
    pub confirmed_delivered: bool,
    /// Whether the outcome the receipt reported for this record is one
    /// re-presentation cannot change. A non-final row is re-pointed (and
    /// re-armed) when the presentation is re-evaluated.
    pub outcome_final: bool,
}

/// The key of one receipt-delivery row: `(record_hash, author)`, where `author`
/// is the presenting entry's attested author.
pub type DeliveryKey = ([u8; 32], [u8; 32]);

/// A receipt as the station stored it ([`DtnStore::receipt_for`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReceipt {
    /// The `SignedReceipt` envelope (`rrn_protocol::receipt`), an opaque blob to
    /// this layer. It answers every entry of the presentation.
    pub envelope: Vec<u8>,
    /// For each outcome in the receipt, in order, the author of its entry; all
    /// zero where the entry's signature did not verify.
    pub outcome_authors: Vec<[u8; 32]>,
    /// The delivery it answered, Blake3 of the delivery's bytes.
    pub delivery_id: Option<[u8; 32]>,
}

/// One receipt owed to one author.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReceipt {
    /// The author it is owed to.
    pub author: [u8; 32],
    /// The stored receipt that answers their records. It may answer other
    /// authors' too, which the caller leaves out before handing it over.
    pub receipt: StoredReceipt,
}

/// A page of pending delivery receipts for one fetch ([`DtnStore::pending_receipts_for`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReceipts {
    /// One for each receipt and author, oldest first, at most the requested
    /// `limit`.
    pub receipts: Vec<PendingReceipt>,
    /// The delivery rows this fetch acted on — the `(record_hash, author)` keys
    /// (matching the author filter) covered by the returned receipts. The caller
    /// bumps or confirms exactly these, so a receipt truncated out by `limit` is
    /// untouched.
    pub rows: Vec<DeliveryKey>,
    /// Whether more distinct pending receipts existed than `limit` returned.
    pub truncated: bool,
}

/// One persisted outbox-fork evidence row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkRow {
    /// The equivocating author's 32-byte public key.
    pub author: [u8; 32],
    /// The shared position.
    pub position: u64,
    /// Blake3 of the earlier-seen (stored) entry.
    pub entry_hash_a: [u8; 32],
    /// Blake3 of the later-arriving (refused) entry.
    pub entry_hash_b: [u8; 32],
    /// The earlier entry's envelope bytes.
    pub envelope_a: Vec<u8>,
    /// The later entry's envelope bytes.
    pub envelope_b: Vec<u8>,
    /// Admission-clock reading at detection (testimony).
    pub detected_at: i64,
}

/// Station-role DTN persistence over the `seen_outbox_*`, `outbox_forks`, and
/// `issued_receipts` tables (migration 0006).
pub struct DtnStore<'a> {
    db: &'a Database,
}

impl<'a> DtnStore<'a> {
    /// Opens the store over a database handle.
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// Records that `entry_hash` was seen at `(author, position)`, returning
    /// whether it was fresh, a duplicate, or one side of a fork.
    ///
    /// On [`NoteOutcome::Fresh`] the entry is persisted and the author's
    /// contiguous head is advanced as far as the recorded positions now allow
    /// (so a previously-gapped position that this call fills lets the head jump
    /// forward). A [`NoteOutcome::Duplicate`] or [`NoteOutcome::Fork`] records
    /// nothing new and leaves the head untouched — the position is already owned.
    pub fn note_entry(
        &mut self,
        author: &[u8; 32],
        position: u64,
        entry_hash: &[u8; 32],
        envelope: &[u8],
        now: i64,
    ) -> Result<NoteOutcome> {
        if let Some((stored_hash, stored_envelope)) = self.entry_at(author, position)? {
            return Ok(if &stored_hash == entry_hash {
                NoteOutcome::Duplicate
            } else {
                NoteOutcome::Fork {
                    stored_entry_hash: stored_hash,
                    stored_envelope,
                }
            });
        }
        // Fresh: record the position, then re-derive the contiguous head.
        self.db.conn().execute(
            "INSERT INTO seen_outbox_entries \
             (author, position, entry_hash, envelope, seen_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                author.as_slice(),
                position as i64,
                entry_hash.as_slice(),
                envelope,
                now
            ],
        )?;
        self.advance_head(author, now)?;
        Ok(NoteOutcome::Fresh)
    }

    /// The author's current contiguous head, if any position has been seen from
    /// position 0 onward.
    pub fn head(&self, author: &[u8; 32]) -> Result<Option<SeenHead>> {
        self.db
            .conn()
            .query_row(
                "SELECT position, entry_hash FROM seen_outbox_heads WHERE author = ?1",
                [author.as_slice()],
                |row| {
                    let position: i64 = row.get(0)?;
                    let entry_hash: Vec<u8> = row.get(1)?;
                    Ok((position, entry_hash))
                },
            )
            .optional()?
            .map(|(position, entry_hash)| {
                Ok(SeenHead {
                    position: position as u64,
                    entry_hash: to_hash("seen_outbox_heads.entry_hash", entry_hash)?,
                })
            })
            .transpose()
    }

    /// The author's highest *seen* position and that entry's hash, regardless of
    /// gaps below it — the counterpart to [`head`](Self::head), which stops at
    /// the first gap.
    ///
    /// A restored wallet re-anchors on this, not on the contiguous head: chaining
    /// onto anything below a gap-ahead entry would let a later append re-use a
    /// position the station already saw a different entry at — a self-fork
    /// (ADR-0028 §7). Reads directly from `seen_outbox_entries`.
    pub fn highest_seen(&self, author: &[u8; 32]) -> Result<Option<SeenHead>> {
        self.db
            .conn()
            .query_row(
                "SELECT position, entry_hash FROM seen_outbox_entries \
                 WHERE author = ?1 ORDER BY position DESC LIMIT 1",
                [author.as_slice()],
                |row| {
                    let position: i64 = row.get(0)?;
                    let entry_hash: Vec<u8> = row.get(1)?;
                    Ok((position, entry_hash))
                },
            )
            .optional()?
            .map(|(position, entry_hash)| {
                Ok(SeenHead {
                    position: position as u64,
                    entry_hash: to_hash("seen_outbox_entries.entry_hash", entry_hash)?,
                })
            })
            .transpose()
    }

    /// Persists outbox-fork evidence for `(author, position)`. Idempotent: a
    /// second detection of the same fork leaves the first row intact.
    #[allow(clippy::too_many_arguments)]
    pub fn record_fork(
        &mut self,
        author: &[u8; 32],
        position: u64,
        entry_hash_a: &[u8; 32],
        envelope_a: &[u8],
        entry_hash_b: &[u8; 32],
        envelope_b: &[u8],
        now: i64,
    ) -> Result<()> {
        self.db.conn().execute(
            "INSERT OR IGNORE INTO outbox_forks \
             (author, position, entry_hash_a, entry_hash_b, envelope_a, envelope_b, detected_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            rusqlite::params![
                author.as_slice(),
                position as i64,
                entry_hash_a.as_slice(),
                entry_hash_b.as_slice(),
                envelope_a,
                envelope_b,
                now
            ],
        )?;
        Ok(())
    }

    /// The persisted fork evidence for `(author, position)`, if any.
    pub fn fork_at(&self, author: &[u8; 32], position: u64) -> Result<Option<ForkRow>> {
        self.db
            .conn()
            .query_row(
                "SELECT entry_hash_a, entry_hash_b, envelope_a, envelope_b, detected_at \
                 FROM outbox_forks WHERE author = ?1 AND position = ?2",
                rusqlite::params![author.as_slice(), position as i64],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?
            .map(|(a, b, ea, eb, detected_at)| {
                Ok(ForkRow {
                    author: *author,
                    position,
                    entry_hash_a: to_hash("outbox_forks.entry_hash_a", a)?,
                    entry_hash_b: to_hash("outbox_forks.entry_hash_b", b)?,
                    envelope_a: ea,
                    envelope_b: eb,
                    detected_at,
                })
            })
            .transpose()
    }

    /// The stored receipt for a bundle's presentation hash, if the station has
    /// already answered that presentation.
    pub fn receipt_for(&self, presentation_hash: &[u8; 32]) -> Result<Option<StoredReceipt>> {
        let row = self
            .db
            .conn()
            .query_row(
                "SELECT receipt_envelope, outcome_authors, delivery_id FROM issued_receipts \
                 WHERE presentation_hash = ?1",
                [presentation_hash.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Option<Vec<u8>>>(2)?,
                    ))
                },
            )
            .optional()?;
        row.map(|(envelope, authors, delivery_id)| {
            Ok(StoredReceipt {
                envelope,
                outcome_authors: authors
                    .chunks(32)
                    .map(|a| to_hash("issued_receipts.outcome_authors", a.to_vec()))
                    .collect::<Result<_>>()?,
                delivery_id: delivery_id
                    .map(|id| to_hash("issued_receipts.delivery_id", id))
                    .transpose()?,
            })
        })
        .transpose()
    }

    /// Persists an issued receipt under its presentation hash, **replacing** any
    /// receipt already stored for it. The caller serves a stored receipt
    /// verbatim when it is final and only re-evaluates (and so only re-puts) a
    /// presentation whose stored receipt carried an answer that can change, so
    /// the replacement is the newer answer to the same bytes.
    pub fn put_receipt(
        &mut self,
        presentation_hash: &[u8; 32],
        receipt: &StoredReceipt,
        now: i64,
    ) -> Result<()> {
        self.db.conn().execute(
            "INSERT INTO issued_receipts \
             (presentation_hash, receipt_envelope, issued_at, outcome_authors, delivery_id) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(presentation_hash) DO UPDATE SET \
             receipt_envelope = excluded.receipt_envelope, issued_at = excluded.issued_at, \
             outcome_authors = excluded.outcome_authors, delivery_id = excluded.delivery_id",
            rusqlite::params![
                presentation_hash.as_slice(),
                receipt.envelope,
                now,
                receipt.outcome_authors.concat(),
                receipt.delivery_id.as_ref().map(|id| id.as_slice()),
            ],
        )?;
        Ok(())
    }

    // --- receipt delivery tracking (ADR-0020 §3) ---------------------------
    //
    // The outbound counterpart of the ingest state above: once a receipt is
    // issued (`put_receipt`), one row per reported record is queued here so the
    // receipt can travel back to each record's author by the same dumb carriers.

    /// Queues a delivery row for `record_hash` as presented by `author` (the
    /// presenting entry's attested author), pointing at the `issued_receipts`
    /// row keyed by `presentation_hash`. Rows are per `(record_hash, author)`:
    /// a record re-wrapped by someone else gets that presenter its own row and
    /// never takes over the author's.
    ///
    /// On an existing row: if its stored outcome is **final**, nothing changes —
    /// a record re-carried later keeps its delivery progress (`fetched_count`,
    /// `confirmed_delivered`). If it is **not final** (a transient refusal), the
    /// row is re-pointed at this receipt, takes `outcome_final`, and is re-armed
    /// (`confirmed_delivered = 0`, `first_issued_at = now`): a changed answer
    /// must be delivered again, and it sorts and ages as the receipt it now
    /// points at. The referenced `issued_receipts` row must exist (the caller
    /// persists the receipt first; ADR-0020 §3).
    pub fn record_receipt_delivery(
        &mut self,
        record_hash: &[u8; 32],
        author: &[u8; 32],
        presentation_hash: &[u8; 32],
        outcome_final: bool,
        now: i64,
    ) -> Result<()> {
        self.db.conn().execute(
            "INSERT INTO receipt_deliveries \
             (record_hash, author, receipt_presentation, first_issued_at, outcome_final) \
             VALUES (?1, ?2, ?3, ?4, ?5) \
             ON CONFLICT(record_hash, author) DO UPDATE SET \
             receipt_presentation = excluded.receipt_presentation, \
             outcome_final = excluded.outcome_final, \
             confirmed_delivered = 0, \
             first_issued_at = excluded.first_issued_at \
             WHERE receipt_deliveries.outcome_final = 0",
            rusqlite::params![
                record_hash.as_slice(),
                author.as_slice(),
                presentation_hash.as_slice(),
                now,
                i64::from(outcome_final)
            ],
        )?;
        Ok(())
    }

    /// The pending (not-yet-confirmed) receipts covering records authored by any
    /// of `authors`, one for each receipt and author, oldest first, capped at
    /// `limit`.
    ///
    /// An empty `authors` slice means *all* authors — the bulk-courier fetch. A
    /// `since` bound (exclusive, on `first_issued_at`) lets a caller page past
    /// receipts it has already carried. Because a single receipt covers a whole
    /// bundle — possibly records from several authors — the returned
    /// [`PendingReceipts::rows`] are exactly the delivery rows this
    /// fetch acted on (matching the author filter and belonging to a returned
    /// receipt); the caller passes them to [`bump_fetched`](Self::bump_fetched)
    /// (courier) or [`mark_confirmed`](Self::mark_confirmed) (the author's own
    /// device). Rows truncated out by `limit` are not among them, so they are
    /// neither counted nor confirmed until a later fetch returns them.
    pub fn pending_receipts_for(
        &self,
        authors: &[[u8; 32]],
        since: Option<i64>,
        limit: usize,
    ) -> Result<PendingReceipts> {
        // Pull the candidate rows in a stable oldest-first order, then group into
        // distinct receipts in Rust — the author filter and the per-receipt cap
        // are simpler to express there than in dynamic SQL, and at pilot scale the
        // pending queue is small (it is swept on the retention timer).
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "SELECT record_hash, author, receipt_presentation, first_issued_at \
             FROM receipt_deliveries \
             WHERE confirmed_delivered = 0 AND first_issued_at > ?1 \
             ORDER BY first_issued_at ASC, record_hash ASC",
        )?;
        let rows = stmt.query_map([since.unwrap_or(i64::MIN)], |row| {
            Ok((
                row.get::<_, Vec<u8>>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
            ))
        })?;

        let wants = |author: &[u8; 32]| authors.is_empty() || authors.contains(author);

        // Each receipt and author in first-seen (oldest) order, and the delivery
        // rows that fall under it.
        let mut order: Vec<([u8; 32], [u8; 32])> = Vec::new();
        let mut grouped: std::collections::HashMap<([u8; 32], [u8; 32]), Vec<DeliveryKey>> =
            std::collections::HashMap::new();
        for row in rows {
            let (record_hash, author, presentation) = row?;
            let author = to_hash("receipt_deliveries.author", author)?;
            if !wants(&author) {
                continue;
            }
            let record_hash = to_hash("receipt_deliveries.record_hash", record_hash)?;
            let presentation = to_hash("receipt_deliveries.receipt_presentation", presentation)?;
            let owed = (presentation, author);
            if !grouped.contains_key(&owed) {
                order.push(owed);
            }
            grouped.entry(owed).or_default().push((record_hash, author));
        }

        let truncated = order.len() > limit;
        let mut receipts = Vec::new();
        let mut keys = Vec::new();
        for owed in order.into_iter().take(limit) {
            let (presentation, author) = owed;
            let receipt = self.receipt_for(&presentation)?.ok_or_else(|| {
                // A queued delivery row must reference a stored receipt (FK), so a
                // missing envelope is corruption, not an empty result.
                Error::Corrupt(format!(
                    "receipt_deliveries references a missing issued_receipts row {}",
                    hex_short(&presentation)
                ))
            })?;
            receipts.push(PendingReceipt { author, receipt });
            if let Some(mut rows) = grouped.remove(&owed) {
                keys.append(&mut rows);
            }
        }
        Ok(PendingReceipts {
            receipts,
            rows: keys,
            truncated,
        })
    }

    /// Bumps `fetched_count` on each named delivery row (a courier picked up a
    /// receipt). Never confirms — a courier is not the author (ADR-0020 §3).
    pub fn bump_fetched(&mut self, rows: &[DeliveryKey], _now: i64) -> Result<()> {
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "UPDATE receipt_deliveries SET fetched_count = fetched_count + 1 \
             WHERE record_hash = ?1 AND author = ?2",
        )?;
        for (record_hash, author) in rows {
            stmt.execute([record_hash.as_slice(), author.as_slice()])?;
        }
        Ok(())
    }

    /// Marks each named delivery row confirmed-delivered (the record's own author
    /// fetched its receipt). Also bumps `fetched_count`, since a confirm is a
    /// fetch. Returns how many rows were newly confirmed. Idempotent: a row
    /// already confirmed is left as-is and not recounted.
    pub fn mark_confirmed(&mut self, rows: &[DeliveryKey], _now: i64) -> Result<usize> {
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "UPDATE receipt_deliveries \
             SET confirmed_delivered = 1, fetched_count = fetched_count + 1 \
             WHERE record_hash = ?1 AND author = ?2 AND confirmed_delivered = 0",
        )?;
        let mut changed = 0;
        for (record_hash, author) in rows {
            changed += stmt.execute([record_hash.as_slice(), author.as_slice()])?;
        }
        Ok(changed)
    }

    /// Prunes delivered-receipt rows the station no longer needs to keep: a
    /// confirmed row older than `retention_secs`, or an *unconfirmed* row older
    /// than `retention_secs` × [`RETENTION_UNCONFIRMED_MULTIPLIER`] (a courier may
    /// take weeks to carry a receipt home, so unconfirmed rows are kept far
    /// longer). Returns the number of rows removed.
    ///
    /// Then removes every stored receipt no delivery row points to: no fetch can
    /// hand it out, and each new re-presentation of known records stores another.
    /// A byte-identical re-ingest of one is evaluated again, which admits nothing
    /// twice (ADR-0020 §3).
    pub fn prune_delivered(&mut self, now: i64, retention_secs: i64) -> Result<usize> {
        let confirmed_cutoff = now.saturating_sub(retention_secs);
        let unconfirmed_cutoff =
            now.saturating_sub(retention_secs.saturating_mul(RETENTION_UNCONFIRMED_MULTIPLIER));
        let removed = self.db.conn().execute(
            "DELETE FROM receipt_deliveries WHERE \
             (confirmed_delivered = 1 AND first_issued_at < ?1) OR \
             (confirmed_delivered = 0 AND first_issued_at < ?2)",
            rusqlite::params![confirmed_cutoff, unconfirmed_cutoff],
        )?;
        self.db.conn().execute(
            "DELETE FROM issued_receipts WHERE presentation_hash NOT IN \
             (SELECT receipt_presentation FROM receipt_deliveries)",
            [],
        )?;
        Ok(removed)
    }

    /// The number of delivery-receipt rows still pending confirmation
    /// (`confirmed_delivered = 0`) — receipts the station is holding to hand to a
    /// courier or whose delivery the author has not yet acked. A
    /// degradation-legibility count for the `status` connectivity block.
    /// Derived, not cached.
    pub fn pending_receipt_count(&self) -> Result<u64> {
        let n: i64 = self.db.conn().query_row(
            "SELECT COUNT(*) FROM receipt_deliveries WHERE confirmed_delivered = 0",
            [],
            |row| row.get(0),
        )?;
        Ok(n as u64)
    }

    /// The queued [`DeliveryRow`] for `record_hash` as presented by `author`, if
    /// any. Test/introspection helper.
    pub fn delivery_of(
        &self,
        record_hash: &[u8; 32],
        author: &[u8; 32],
    ) -> Result<Option<DeliveryRow>> {
        self.db
            .conn()
            .query_row(
                "SELECT author, receipt_presentation, fetched_count, confirmed_delivered, \
                 outcome_final FROM receipt_deliveries WHERE record_hash = ?1 AND author = ?2",
                [record_hash.as_slice(), author.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, i64>(4)?,
                    ))
                },
            )
            .optional()?
            .map(
                |(author, presentation, fetched, confirmed, outcome_final)| {
                    Ok(DeliveryRow {
                        author: to_hash("receipt_deliveries.author", author)?,
                        receipt_presentation: to_hash(
                            "receipt_deliveries.receipt_presentation",
                            presentation,
                        )?,
                        fetched_count: fetched,
                        confirmed_delivered: confirmed != 0,
                        outcome_final: outcome_final != 0,
                    })
                },
            )
            .transpose()
    }

    /// The `(entry_hash, envelope)` recorded at `(author, position)`, if seen.
    fn entry_at(&self, author: &[u8; 32], position: u64) -> Result<Option<([u8; 32], Vec<u8>)>> {
        self.db
            .conn()
            .query_row(
                "SELECT entry_hash, envelope FROM seen_outbox_entries \
                 WHERE author = ?1 AND position = ?2",
                rusqlite::params![author.as_slice(), position as i64],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?
            .map(|(hash, envelope)| {
                Ok((to_hash("seen_outbox_entries.entry_hash", hash)?, envelope))
            })
            .transpose()
    }

    /// Re-derives the author's contiguous head from `seen_outbox_entries` and
    /// writes it to `seen_outbox_heads`. Walks upward from the position after the
    /// current head (or 0) while consecutive positions are present, so filling a
    /// gap advances the head across every position already seen beyond it.
    fn advance_head(&mut self, author: &[u8; 32], now: i64) -> Result<()> {
        let mut next = match self.head(author)? {
            Some(head) => head.position + 1,
            None => 0,
        };
        let mut furthest: Option<(u64, [u8; 32])> = None;
        while let Some((hash, _)) = self.entry_at(author, next)? {
            furthest = Some((next, hash));
            next = match next.checked_add(1) {
                Some(n) => n,
                None => break,
            };
        }
        if let Some((position, entry_hash)) = furthest {
            self.db.conn().execute(
                "INSERT INTO seen_outbox_heads (author, position, entry_hash, updated_at) \
                 VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(author) DO UPDATE SET \
                 position = excluded.position, entry_hash = excluded.entry_hash, \
                 updated_at = excluded.updated_at",
                rusqlite::params![
                    author.as_slice(),
                    position as i64,
                    entry_hash.as_slice(),
                    now
                ],
            )?;
        }
        Ok(())
    }
}

/// A station-originated outbound DTN push row (`dtn_pushes`, migration 0008).
/// Local delivery metadata the outbound loop tracks until a matching receipt is
/// correlated — never signed, never replayed (ADR-0020 §1). The bytes here are
/// opaque to this layer, exactly as elsewhere in the module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PushRow {
    /// The bundle's record-list hash (Blake3 over the ordered record hashes) —
    /// the primary key and the receipt-correlation id.
    pub push_id: [u8; 32],
    /// The carrier destination the push was sent to (opaque Endpoint hex).
    pub peer: String,
    /// The 32-byte address key the push was addressed to, when resolved from a
    /// transport binding; `None` for a bare-endpoint push.
    pub expected_station: Option<[u8; 32]>,
    /// The encoded bundle bytes, re-sent verbatim on retransmit.
    pub bundle: Vec<u8>,
    /// The presented record hashes concatenated (32·n, in presented order).
    pub record_hashes: Vec<u8>,
    /// The airtime class the bundle is paced at (Economic=0/Governance=1/Bulk=2).
    pub priority: i64,
    /// Admission-clock reading when first queued (testimony).
    pub queued_at: i64,
    /// Admission-clock reading when the loop last (re-)sent it, or `None`.
    pub last_sent_at: Option<i64>,
    /// How many times the loop has (re-)sent this push.
    pub attempts: i64,
    /// Admission-clock reading when a matching receipt was correlated, or `None`.
    pub delivered_at: Option<i64>,
    /// The correlated signed-receipt envelope bytes, or `None` while pending.
    pub receipt: Option<Vec<u8>>,
    /// Admission-clock reading when the row was abandoned past its TTL, or `None`.
    pub abandoned_at: Option<i64>,
}

impl PushRow {
    /// Whether this push is still awaiting a receipt (neither delivered nor
    /// abandoned) — the rows the outbound loop re-sends.
    pub fn is_pending(&self) -> bool {
        self.delivered_at.is_none() && self.abandoned_at.is_none()
    }
}

/// Persistence for station-originated outbound DTN pushes (`dtn_pushes`,
/// migration 0008). Sibling of [`DtnStore`] over the same database;
/// pure local delivery metadata (see [`PushRow`]). Policy — when to re-send,
/// when to abandon — lives in the station layer, which has the clock and the
/// config; this store is thin CRUD.
pub struct PushStore<'a> {
    db: &'a Database,
}

impl<'a> PushStore<'a> {
    /// Opens the store over a database handle.
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// Inserts a new push row, or leaves an existing row with this `push_id`
    /// untouched (idempotent — a re-push of an identical presentation to the same
    /// peer is one row, keeping its delivery progress). Returns whether a new row
    /// was inserted.
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        push_id: &[u8; 32],
        peer: &str,
        expected_station: Option<&[u8; 32]>,
        bundle: &[u8],
        record_hashes: &[u8],
        priority: i64,
        now: i64,
    ) -> Result<bool> {
        let changed = self.db.conn().execute(
            "INSERT INTO dtn_pushes \
             (push_id, peer, expected_station, bundle, record_hashes, priority, queued_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
             ON CONFLICT(push_id) DO NOTHING",
            rusqlite::params![
                push_id.as_slice(),
                peer,
                expected_station.map(|s| s.as_slice()),
                bundle,
                record_hashes,
                priority,
                now
            ],
        )?;
        Ok(changed > 0)
    }

    /// The push row for `push_id`, if any.
    pub fn get(&self, push_id: &[u8; 32]) -> Result<Option<PushRow>> {
        self.db
            .conn()
            .query_row(
                "SELECT push_id, peer, expected_station, bundle, record_hashes, priority, \
                 queued_at, last_sent_at, attempts, delivered_at, receipt, abandoned_at \
                 FROM dtn_pushes WHERE push_id = ?1",
                [push_id.as_slice()],
                row_to_push,
            )
            .optional()?
            .transpose()
    }

    /// All pending pushes (neither delivered nor abandoned), highest-priority
    /// then oldest first — the rows the outbound loop re-sends.
    pub fn pending(&self) -> Result<Vec<PushRow>> {
        self.query_rows(
            "SELECT push_id, peer, expected_station, bundle, record_hashes, priority, \
             queued_at, last_sent_at, attempts, delivered_at, receipt, abandoned_at \
             FROM dtn_pushes WHERE delivered_at IS NULL AND abandoned_at IS NULL \
             ORDER BY priority ASC, queued_at ASC",
        )
    }

    /// Every push row, newest first — the `rrn dtn status` view.
    pub fn all(&self) -> Result<Vec<PushRow>> {
        self.query_rows(
            "SELECT push_id, peer, expected_station, bundle, record_hashes, priority, \
             queued_at, last_sent_at, attempts, delivered_at, receipt, abandoned_at \
             FROM dtn_pushes ORDER BY queued_at DESC, push_id ASC",
        )
    }

    /// Records that the loop just (re-)sent this push: sets `last_sent_at` and
    /// bumps `attempts`. A no-op for an already-delivered/abandoned row.
    pub fn mark_sent(&mut self, push_id: &[u8; 32], now: i64) -> Result<()> {
        self.db.conn().execute(
            "UPDATE dtn_pushes SET last_sent_at = ?2, attempts = attempts + 1 \
             WHERE push_id = ?1 AND delivered_at IS NULL AND abandoned_at IS NULL",
            rusqlite::params![push_id.as_slice(), now],
        )?;
        Ok(())
    }

    /// Marks the push delivered and stores the correlated receipt. Idempotent:
    /// only a still-pending row is changed. Returns whether it was newly
    /// delivered (so a re-sent receipt after a lost ack is a no-op, not an error).
    pub fn mark_delivered(&mut self, push_id: &[u8; 32], receipt: &[u8], now: i64) -> Result<bool> {
        let changed = self.db.conn().execute(
            "UPDATE dtn_pushes SET delivered_at = ?2, receipt = ?3 \
             WHERE push_id = ?1 AND delivered_at IS NULL AND abandoned_at IS NULL",
            rusqlite::params![push_id.as_slice(), now, receipt],
        )?;
        Ok(changed > 0)
    }

    /// Marks a still-pending push abandoned (past its TTL with no receipt). The
    /// row is kept and surfaced by `rrn dtn status`, never dropped.
    pub fn mark_abandoned(&mut self, push_id: &[u8; 32], now: i64) -> Result<()> {
        self.db.conn().execute(
            "UPDATE dtn_pushes SET abandoned_at = ?2 \
             WHERE push_id = ?1 AND delivered_at IS NULL AND abandoned_at IS NULL",
            rusqlite::params![push_id.as_slice(), now],
        )?;
        Ok(())
    }

    fn query_rows(&self, sql: &str) -> Result<Vec<PushRow>> {
        let conn = self.db.conn();
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], row_to_push)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }
}

/// Maps a `dtn_pushes` result row to a [`PushRow`] (or a corruption error on a
/// mis-sized hash BLOB). The outer `rusqlite::Result` wraps the inner
/// [`Result`] so a decode error surfaces without a panic.
fn row_to_push(row: &rusqlite::Row) -> rusqlite::Result<Result<PushRow>> {
    let push_id: Vec<u8> = row.get(0)?;
    let peer: String = row.get(1)?;
    let expected_station: Option<Vec<u8>> = row.get(2)?;
    let bundle: Vec<u8> = row.get(3)?;
    let record_hashes: Vec<u8> = row.get(4)?;
    let priority: i64 = row.get(5)?;
    let queued_at: i64 = row.get(6)?;
    let last_sent_at: Option<i64> = row.get(7)?;
    let attempts: i64 = row.get(8)?;
    let delivered_at: Option<i64> = row.get(9)?;
    let receipt: Option<Vec<u8>> = row.get(10)?;
    let abandoned_at: Option<i64> = row.get(11)?;
    Ok((|| {
        Ok(PushRow {
            push_id: to_hash("dtn_pushes.push_id", push_id)?,
            peer,
            expected_station: expected_station
                .map(|s| to_hash("dtn_pushes.expected_station", s))
                .transpose()?,
            bundle,
            record_hashes,
            priority,
            queued_at,
            last_sent_at,
            attempts,
            delivered_at,
            receipt,
            abandoned_at,
        })
    })())
}

/// Converts a stored BLOB into a 32-byte hash, or [`Error::Corrupt`].
fn to_hash(col: &str, bytes: Vec<u8>) -> Result<[u8; 32]> {
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| Error::Corrupt(format!("{col} is {len} bytes, expected 32")))
}

/// A short hex prefix of a hash, for diagnostic messages only.
fn hex_short(hash: &[u8; 32]) -> String {
    hash[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::migrations;

    fn store_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    fn h(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn fresh_then_duplicate_then_fork() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let author = h(1);

        assert_eq!(
            s.note_entry(&author, 0, &h(10), b"env0", 100).unwrap(),
            NoteOutcome::Fresh
        );
        // The same entry again: a benign duplicate.
        assert_eq!(
            s.note_entry(&author, 0, &h(10), b"env0", 101).unwrap(),
            NoteOutcome::Duplicate
        );
        // A different entry at the same position: a fork carrying the stored side.
        assert_eq!(
            s.note_entry(&author, 0, &h(20), b"env0b", 102).unwrap(),
            NoteOutcome::Fork {
                stored_entry_hash: h(10),
                stored_envelope: b"env0".to_vec(),
            }
        );
    }

    #[test]
    fn head_advances_contiguously_and_jumps_when_a_gap_fills() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let author = h(2);

        // No head before anything is seen.
        assert_eq!(s.head(&author).unwrap(), None);

        // Position 0 seen → head 0.
        s.note_entry(&author, 0, &h(0), b"e0", 1).unwrap();
        assert_eq!(
            s.head(&author).unwrap(),
            Some(SeenHead {
                position: 0,
                entry_hash: h(0)
            })
        );

        // Position 2 seen (gap at 1) → head stays 0.
        s.note_entry(&author, 2, &h(2), b"e2", 2).unwrap();
        assert_eq!(s.head(&author).unwrap().unwrap().position, 0);

        // Position 1 fills the gap → head jumps to 2.
        s.note_entry(&author, 1, &h(1), b"e1", 3).unwrap();
        assert_eq!(
            s.head(&author).unwrap(),
            Some(SeenHead {
                position: 2,
                entry_hash: h(2)
            })
        );
    }

    #[test]
    fn highest_seen_reports_above_a_gap_while_head_stays_below() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let author = h(2);

        assert_eq!(s.highest_seen(&author).unwrap(), None);

        // Positions 0 and 2 seen (gap at 1): contiguous head is 0, highest is 2.
        s.note_entry(&author, 0, &h(0), b"e0", 1).unwrap();
        s.note_entry(&author, 2, &h(2), b"e2", 2).unwrap();
        assert_eq!(s.head(&author).unwrap().unwrap().position, 0);
        assert_eq!(
            s.highest_seen(&author).unwrap(),
            Some(SeenHead {
                position: 2,
                entry_hash: h(2)
            })
        );

        // A leading gap (only position 5 seen) still has a highest, but no head.
        let other = h(3);
        s.note_entry(&other, 5, &h(5), b"e5", 3).unwrap();
        assert_eq!(s.head(&other).unwrap(), None);
        assert_eq!(s.highest_seen(&other).unwrap().unwrap().position, 5);
    }

    #[test]
    fn head_does_not_advance_from_a_leading_gap() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let author = h(3);
        // First seen position is 5 (no 0): the chain has no contiguous head yet.
        s.note_entry(&author, 5, &h(5), b"e5", 1).unwrap();
        assert_eq!(s.head(&author).unwrap(), None);
    }

    #[test]
    fn fork_evidence_persists_and_is_idempotent() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let author = h(4);
        s.record_fork(&author, 7, &h(70), b"A", &h(71), b"B", 500)
            .unwrap();
        // A second detection does not overwrite the first.
        s.record_fork(&author, 7, &h(70), b"A", &h(99), b"B2", 600)
            .unwrap();
        let row = s.fork_at(&author, 7).unwrap().unwrap();
        assert_eq!(
            row,
            ForkRow {
                author,
                position: 7,
                entry_hash_a: h(70),
                entry_hash_b: h(71),
                envelope_a: b"A".to_vec(),
                envelope_b: b"B".to_vec(),
                detected_at: 500,
            }
        );
        assert_eq!(s.fork_at(&author, 8).unwrap(), None);
    }

    /// A stored receipt with `envelope` and nothing known of its authors.
    fn stored(envelope: &[u8]) -> StoredReceipt {
        StoredReceipt {
            envelope: envelope.to_vec(),
            outcome_authors: Vec::new(),
            delivery_id: None,
        }
    }

    fn envelopes(pending: &PendingReceipts) -> Vec<Vec<u8>> {
        pending
            .receipts
            .iter()
            .map(|p| p.receipt.envelope.clone())
            .collect()
    }

    #[test]
    fn a_re_put_receipt_replaces_the_stored_one() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let ph = h(9);
        assert_eq!(s.receipt_for(&ph).unwrap(), None);
        s.put_receipt(&ph, &stored(b"receipt-bytes"), 10).unwrap();
        assert_eq!(s.receipt_for(&ph).unwrap(), Some(stored(b"receipt-bytes")));
        // A second put for the same presentation is a re-evaluation's newer
        // answer: it replaces the first (the caller only re-puts a
        // presentation whose stored receipt was not final).
        let newer = StoredReceipt {
            envelope: b"different".to_vec(),
            outcome_authors: vec![h(0xA), h(0)],
            delivery_id: Some(h(7)),
        };
        s.put_receipt(&ph, &newer, 11).unwrap();
        assert_eq!(s.receipt_for(&ph).unwrap(), Some(newer));
    }

    // --- receipt delivery tracking -----------------------------------------

    /// Persists a receipt and queues a delivery row for `record_hash` by `author`
    /// against it, in one step (the receipt must exist first for the FK).
    fn queue(
        s: &mut DtnStore,
        presentation: [u8; 32],
        record_hash: [u8; 32],
        author: [u8; 32],
        at: i64,
    ) {
        let receipt = stored(&[b"rcpt-", &presentation[..1]].concat());
        s.put_receipt(&presentation, &receipt, at).unwrap();
        s.record_receipt_delivery(&record_hash, &author, &presentation, true, at)
            .unwrap();
    }

    #[test]
    fn delivery_is_queued_and_idempotent_on_record_hash() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        queue(&mut s, h(1), h(10), h(100), 500);
        let row = s.delivery_of(&h(10), &h(100)).unwrap().unwrap();
        assert_eq!(row.author, h(100));
        assert_eq!(row.receipt_presentation, h(1));
        assert_eq!(row.fetched_count, 0);
        assert!(!row.confirmed_delivered);
        assert!(row.outcome_final);

        // Re-carrying the same record in a *later* presentation keeps the first
        // delivery row (and any progress on it) — no reset, no second row.
        s.bump_fetched(&[(h(10), h(100))], 501).unwrap();
        s.put_receipt(&h(2), &stored(b"rcpt-2"), 600).unwrap();
        s.record_receipt_delivery(&h(10), &h(100), &h(2), true, 600)
            .unwrap();
        let row = s.delivery_of(&h(10), &h(100)).unwrap().unwrap();
        assert_eq!(row.receipt_presentation, h(1), "first receipt kept");
        assert_eq!(
            row.fetched_count, 1,
            "fetched_count preserved across re-ingest"
        );
    }

    #[test]
    fn delivery_rows_are_per_author_and_final_rows_keep_progress() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let (record, alice, mallory) = (h(10), h(0xA), h(0xD));

        // Mallory presents the record first, under her own entry; Alice's own
        // presentation afterwards gets a row of its own, not a no-op.
        queue(&mut s, h(1), record, mallory, 100);
        s.put_receipt(&h(2), &stored(b"rcpt-alice"), 200).unwrap();
        s.record_receipt_delivery(&record, &alice, &h(2), false, 200)
            .unwrap();
        assert_eq!(
            s.delivery_of(&record, &mallory)
                .unwrap()
                .unwrap()
                .receipt_presentation,
            h(1)
        );
        let a = s.delivery_of(&record, &alice).unwrap().unwrap();
        assert_eq!(a.receipt_presentation, h(2));
        assert!(!a.outcome_final);
        let alice_pending = s.pending_receipts_for(&[alice], None, 256).unwrap();
        assert_eq!(envelopes(&alice_pending), vec![b"rcpt-alice".to_vec()]);
        assert_eq!(alice_pending.rows, vec![(record, alice)]);

        // Alice's transient row: a confirmed delivery, then a re-evaluation with
        // a final answer re-points and re-arms it.
        assert_eq!(s.mark_confirmed(&[(record, alice)], 210).unwrap(), 1);
        s.put_receipt(&h(3), &stored(b"rcpt-alice-2"), 300).unwrap();
        s.record_receipt_delivery(&record, &alice, &h(3), true, 300)
            .unwrap();
        let a = s.delivery_of(&record, &alice).unwrap().unwrap();
        assert_eq!(a.receipt_presentation, h(3), "re-pointed at the new answer");
        assert!(a.outcome_final);
        assert!(
            !a.confirmed_delivered,
            "a changed answer is delivered again"
        );
        assert_eq!(a.fetched_count, 1, "fetch history kept");

        // Now final: a later presentation never resets its progress.
        assert_eq!(s.mark_confirmed(&[(record, alice)], 310).unwrap(), 1);
        s.put_receipt(&h(4), &stored(b"rcpt-alice-3"), 400).unwrap();
        s.record_receipt_delivery(&record, &alice, &h(4), false, 400)
            .unwrap();
        let a = s.delivery_of(&record, &alice).unwrap().unwrap();
        assert_eq!(a.receipt_presentation, h(3));
        assert!(a.outcome_final);
        assert!(a.confirmed_delivered);

        // Confirming Alice's row never touched Mallory's.
        assert!(
            !s.delivery_of(&record, &mallory)
                .unwrap()
                .unwrap()
                .confirmed_delivered
        );
    }

    #[test]
    fn migration_preserves_existing_delivery_rows() {
        let db = Database::open_in_memory().unwrap();
        migrations::run_through(&db, 10).unwrap();
        // Rows as the pre-change schema held them, one confirmed.
        db.conn()
            .execute_batch(
                "INSERT INTO issued_receipts (presentation_hash, receipt_envelope, issued_at) \
                 VALUES (x'01', x'aa', 5);
                 INSERT INTO receipt_deliveries \
                 (record_hash, author, receipt_presentation, first_issued_at, \
                  fetched_count, confirmed_delivered) \
                 VALUES (x'0a', x'0b', x'01', 5, 3, 1), (x'0c', x'0d', x'01', 6, 0, 0);",
            )
            .unwrap();
        migrations::run(&db).unwrap();

        type Row = (Vec<u8>, Vec<u8>, Vec<u8>, i64, i64, i64, i64);
        let rows: Vec<Row> = db
            .conn()
            .prepare(
                "SELECT record_hash, author, receipt_presentation, first_issued_at, \
                 fetched_count, confirmed_delivered, outcome_final \
                 FROM receipt_deliveries ORDER BY record_hash",
            )
            .unwrap()
            .query_map([], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                ))
            })
            .unwrap()
            .collect::<std::result::Result<_, _>>()
            .unwrap();
        assert_eq!(
            rows,
            vec![
                (vec![0x0a], vec![0x0b], vec![0x01], 5, 3, 1, 1),
                (vec![0x0c], vec![0x0d], vec![0x01], 6, 0, 0, 1),
            ]
        );
        // The rebuilt table keeps its foreign key into issued_receipts.
        assert!(db
            .conn()
            .execute(
                "INSERT INTO receipt_deliveries \
                 (record_hash, author, receipt_presentation, first_issued_at) \
                 VALUES (x'0e', x'0f', x'ff', 7)",
                [],
            )
            .is_err());
    }

    #[test]
    fn pending_for_author_filters_and_confirm_excludes() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        // Receipt 1 covers records by authors A and B; receipt 2 by C only.
        queue(&mut s, h(1), h(10), h(0xA), 100);
        s.record_receipt_delivery(&h(11), &h(0xB), &h(1), true, 100)
            .unwrap();
        queue(&mut s, h(2), h(20), h(0xC), 200);

        // A bulk (empty authors) fetch sees each author's receipts, oldest
        // first: receipt 1 is owed to A and to B.
        let all = s.pending_receipts_for(&[], None, 256).unwrap();
        assert_eq!(
            all.receipts.iter().map(|p| p.author).collect::<Vec<_>>(),
            [h(0xA), h(0xB), h(0xC)]
        );
        assert!(!all.truncated);

        // A fetch scoped to author A returns only receipt 1, and only A's row.
        let a = s.pending_receipts_for(&[h(0xA)], None, 256).unwrap();
        assert_eq!(a.receipts.len(), 1);
        assert_eq!(a.rows, vec![(h(10), h(0xA))]);

        // An author with no pending receipts gets nothing.
        let none = s.pending_receipts_for(&[h(0xF)], None, 256).unwrap();
        assert!(none.receipts.is_empty());
        assert!(none.rows.is_empty());

        // Confirming A's record leaves B's still pending on the same receipt.
        assert_eq!(s.mark_confirmed(&[(h(10), h(0xA))], 300).unwrap(), 1);
        let a_again = s.pending_receipts_for(&[h(0xA)], None, 256).unwrap();
        assert!(a_again.receipts.is_empty(), "A's row now confirmed");
        let b = s.pending_receipts_for(&[h(0xB)], None, 256).unwrap();
        assert_eq!(
            b.rows,
            vec![(h(11), h(0xB))],
            "B still pending on receipt 1"
        );
    }

    #[test]
    fn pending_caps_and_reports_truncation_by_receipt() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        // Three distinct receipts, one record each, ascending issue time.
        queue(&mut s, h(1), h(11), h(0xA), 100);
        queue(&mut s, h(2), h(22), h(0xA), 200);
        queue(&mut s, h(3), h(33), h(0xA), 300);

        let page = s.pending_receipts_for(&[], None, 2).unwrap();
        assert_eq!(page.receipts.len(), 2, "capped at the limit");
        assert!(page.truncated, "a third receipt was held back");
        // Oldest first: the two returned rows are the earliest presentations, and
        // the truncated one is not among the acted-on record hashes.
        assert_eq!(page.rows, vec![(h(11), h(0xA)), (h(22), h(0xA))]);

        // `since` pages past the receipts already carried.
        let rest = s.pending_receipts_for(&[], Some(200), 256).unwrap();
        assert_eq!(rest.rows, vec![(h(33), h(0xA))]);
        assert!(!rest.truncated);
    }

    #[test]
    fn bump_fetched_counts_without_confirming() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        queue(&mut s, h(1), h(10), h(0xA), 100);
        s.bump_fetched(&[(h(10), h(0xA))], 150).unwrap();
        s.bump_fetched(&[(h(10), h(0xA))], 160).unwrap();
        let row = s.delivery_of(&h(10), &h(0xA)).unwrap().unwrap();
        assert_eq!(row.fetched_count, 2);
        assert!(!row.confirmed_delivered, "a courier fetch never confirms");
        // Still pending after courier fetches.
        assert_eq!(
            s.pending_receipts_for(&[h(0xA)], None, 256)
                .unwrap()
                .receipts
                .len(),
            1
        );
    }

    #[test]
    fn prune_keeps_unconfirmed_far_longer_than_confirmed() {
        let db = store_db();
        let mut s = DtnStore::new(&db);
        let retention = 100;
        // A confirmed row and an unconfirmed row, both issued at t=0.
        queue(&mut s, h(1), h(10), h(0xA), 0);
        queue(&mut s, h(2), h(20), h(0xB), 0);
        s.mark_confirmed(&[(h(10), h(0xA))], 0).unwrap();

        // Just past the confirmed retention but well within unconfirmed×4: the
        // confirmed row is pruned, the unconfirmed one kept.
        assert_eq!(s.prune_delivered(retention + 1, retention).unwrap(), 1);
        assert!(
            s.delivery_of(&h(10), &h(0xA)).unwrap().is_none(),
            "confirmed pruned"
        );
        assert!(
            s.delivery_of(&h(20), &h(0xB)).unwrap().is_some(),
            "unconfirmed kept"
        );

        // Past retention×4 the unconfirmed row is finally pruned too.
        let past = retention * RETENTION_UNCONFIRMED_MULTIPLIER + 1;
        assert_eq!(s.prune_delivered(past, retention).unwrap(), 1);
        assert!(
            s.delivery_of(&h(20), &h(0xB)).unwrap().is_none(),
            "unconfirmed pruned"
        );
    }

    // --- PushStore (outbound push tracking) ---------------------------------

    #[test]
    fn push_insert_is_idempotent_and_preserves_progress() {
        let db = store_db();
        let mut s = PushStore::new(&db);
        let id = h(1);
        assert!(s
            .insert(&id, "peerhex", Some(&h(9)), b"bundle", &[0u8; 32], 0, 100)
            .unwrap());
        // Re-inserting the same push_id does nothing and reports "not new".
        assert!(!s
            .insert(&id, "peerhex", Some(&h(9)), b"bundle", &[0u8; 32], 0, 200)
            .unwrap());
        let row = s.get(&id).unwrap().unwrap();
        assert_eq!(row.queued_at, 100, "first queued_at kept");
        assert_eq!(row.peer, "peerhex");
        assert_eq!(row.expected_station, Some(h(9)));
        assert!(row.is_pending());
        assert_eq!(row.attempts, 0);
        assert!(row.last_sent_at.is_none());
    }

    #[test]
    fn push_mark_sent_bumps_attempts() {
        let db = store_db();
        let mut s = PushStore::new(&db);
        let id = h(2);
        s.insert(&id, "p", None, b"b", &[0u8; 32], 0, 10).unwrap();
        s.mark_sent(&id, 20).unwrap();
        s.mark_sent(&id, 30).unwrap();
        let row = s.get(&id).unwrap().unwrap();
        assert_eq!(row.attempts, 2);
        assert_eq!(row.last_sent_at, Some(30));
        assert_eq!(row.expected_station, None);
    }

    #[test]
    fn push_mark_delivered_is_idempotent() {
        let db = store_db();
        let mut s = PushStore::new(&db);
        let id = h(3);
        s.insert(&id, "p", None, b"b", &[0u8; 32], 0, 10).unwrap();
        assert!(s.mark_delivered(&id, b"receipt", 50).unwrap(), "first wins");
        // A second (re-sent) receipt is a no-op, not an error, and does not
        // overwrite the stored receipt/timestamp.
        assert!(!s.mark_delivered(&id, b"other", 60).unwrap());
        let row = s.get(&id).unwrap().unwrap();
        assert_eq!(row.delivered_at, Some(50));
        assert_eq!(row.receipt.as_deref(), Some(&b"receipt"[..]));
        assert!(!row.is_pending());
    }

    #[test]
    fn push_pending_excludes_delivered_and_abandoned_and_orders_by_priority() {
        let db = store_db();
        let mut s = PushStore::new(&db);
        // Bulk (2) queued first, economic (0) second: economic must come first.
        s.insert(&h(1), "p", None, b"b", &[0u8; 32], 2, 10).unwrap();
        s.insert(&h(2), "p", None, b"b", &[0u8; 32], 0, 20).unwrap();
        let delivered = h(3);
        s.insert(&delivered, "p", None, b"b", &[0u8; 32], 0, 5)
            .unwrap();
        s.mark_delivered(&delivered, b"r", 6).unwrap();
        let abandoned = h(4);
        s.insert(&abandoned, "p", None, b"b", &[0u8; 32], 0, 5)
            .unwrap();
        s.mark_abandoned(&abandoned, 6).unwrap();

        let pending = s.pending().unwrap();
        assert_eq!(pending.len(), 2, "delivered and abandoned excluded");
        assert_eq!(pending[0].push_id, h(2), "economic first");
        assert_eq!(pending[1].push_id, h(1), "bulk last");
        // `all` still shows every row.
        assert_eq!(s.all().unwrap().len(), 4);
    }

    #[test]
    fn push_abandoned_row_cannot_be_delivered() {
        let db = store_db();
        let mut s = PushStore::new(&db);
        let id = h(5);
        s.insert(&id, "p", None, b"b", &[0u8; 32], 0, 10).unwrap();
        s.mark_abandoned(&id, 40).unwrap();
        assert!(
            !s.mark_delivered(&id, b"r", 50).unwrap(),
            "an abandoned push is terminal"
        );
        let row = s.get(&id).unwrap().unwrap();
        assert_eq!(row.abandoned_at, Some(40));
        assert!(row.delivered_at.is_none());
    }
}
