//! Append-only, hash-chained signed log.
//!
//! The tamper-evident source of truth: every permanent record (attestations,
//! vouches, transactions, governance decisions) is appended here, each entry
//! chained to the Blake3 `content_hash` of the previous one. Altering, dropping,
//! or reordering any entry breaks the chain, which [`AppendLog::verify_chain`]
//! detects. CRDT state is *derived* from this log (see `replay`), never the
//! other way around.
//!
//! # What is stored, and why not `SignedPayload<Vec<u8>>`
//!
//! Each entry is a signed value. A [`rrn_crypto::signed::SignedPayload<T>`]
//! signs the *canonical CBOR of `T`* — so re-wrapping the already-canonical
//! bytes in a `SignedPayload<Vec<u8>>` (as an earlier draft of the spec
//! suggested) would sign `CBOR(CBOR(T))` and fail to verify against the original
//! signature. Instead an entry stores the exact bytes that were signed, the
//! signer, and the signature ([`StoredPayload`]); verification checks the
//! signature against those bytes directly, matching how it was produced.
//!
//! The on-disk `payload` BLOB is `signer(32) ‖ signature(64) ‖ canonical_bytes`,
//! so the single `payload` column carries the whole signed envelope without
//! needing extra schema columns.

use std::collections::HashMap;

use dcbor::CBOR;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::serialize::{decode_kinded, to_canonical_bytes, KindedCbor};
use rrn_crypto::signed::SignedPayload;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior};

use crate::db::Database;
use crate::{Error, Result};

/// Length of the fixed header in a stored payload blob: signer ‖ signature.
const SIGNER_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
const HEADER_LEN: usize = SIGNER_LEN + SIGNATURE_LEN;

/// The signed content of a log entry: the exact canonical bytes that were
/// signed, plus the signer and signature over those bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredPayload {
    /// The canonical CBOR bytes of the original signed value.
    pub bytes: Vec<u8>,
    /// The public key that signed [`bytes`](Self::bytes).
    pub signer: PublicKey,
    /// The signature over [`bytes`](Self::bytes).
    pub signature: Signature,
}

impl StoredPayload {
    /// Verifies the signature against the stored bytes.
    pub fn verify(&self) -> std::result::Result<(), rrn_crypto::keypair::VerifyError> {
        self.signer.verify(&self.bytes, &self.signature)
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.bytes.len());
        out.extend_from_slice(&self.signer.to_bytes());
        out.extend_from_slice(&self.signature.to_bytes());
        out.extend_from_slice(&self.bytes);
        out
    }

    fn decode(blob: &[u8]) -> Result<Self> {
        if blob.len() < HEADER_LEN {
            return Err(Error::Corrupt(format!(
                "log payload {} bytes, shorter than {HEADER_LEN}-byte header",
                blob.len()
            )));
        }
        let signer = PublicKey::from_bytes(blob[..SIGNER_LEN].try_into().expect("32-byte slice"))
            .map_err(|e| Error::Corrupt(format!("log payload signer: {e}")))?;
        let signature = Signature::from_bytes(
            blob[SIGNER_LEN..HEADER_LEN]
                .try_into()
                .expect("64-byte slice"),
        )
        .map_err(|e| Error::Corrupt(format!("log payload signature: {e}")))?;
        Ok(Self {
            bytes: blob[HEADER_LEN..].to_vec(),
            signer,
            signature,
        })
    }
}

/// One entry in the append-only log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// 1-based sequence number (SQLite rowid).
    pub seq: u64,
    /// `content_hash` of the previous entry, or the all-zero hash for `seq == 1`.
    pub prev_hash: Hash,
    /// Blake3 of the signed canonical bytes.
    pub content_hash: Hash,
    /// The signed content.
    pub payload: StoredPayload,
    /// The admitting station's clock (Unix seconds) at admission — the
    /// *admission time* (ADR-0022 §1). Clamped monotone non-decreasing in log
    /// order (§6). This is station-local, unsigned metadata: it is never part
    /// of signed content and is never replicated as authoritative — a replica
    /// re-stamps it locally on [`AppendLog::append_raw`], so only the admitting
    /// station's reading is load-bearing for that station's window decisions.
    pub created_at: i64,
}

/// A handle for reading and appending to the log over a borrowed [`Database`].
pub struct AppendLog<'a> {
    db: &'a Database,
}

impl<'a> AppendLog<'a> {
    /// Wraps a database handle for log access.
    pub fn new(db: &'a Database) -> Self {
        Self { db }
    }

    /// Appends a signed value as the next entry and returns it.
    ///
    /// The signature is verified *before* anything is written — an entry that
    /// does not verify is never persisted. The bound is `Clone + Into<CBOR>`
    /// (not `Serialize`): the signature covers the canonical CBOR of the value,
    /// per ADR-0002, so that is the trait the log needs.
    ///
    /// `now` is the admitting station's injected clock reading (Unix seconds);
    /// library code threads it from its own `now` parameter, the daemon edge
    /// from `clock.rs`. The stored [`created_at`](LogEntry::created_at) is `now`
    /// clamped monotone non-decreasing against the current tail (ADR-0022 §6),
    /// so a backwards clock step cannot reorder admission times against log
    /// order. It is station-local, unsigned metadata — never signed content,
    /// never replicated as authoritative.
    pub fn append<T: Clone + Into<CBOR>>(
        &mut self,
        signed: SignedPayload<T>,
        now: i64,
    ) -> Result<LogEntry> {
        let mut batch = self.begin_batch()?;
        let entry = batch.append(signed, now)?;
        batch.commit()?;
        Ok(entry)
    }

    /// Begins a [`LogBatch`]: a single SQLite transaction into which several
    /// payloads can be appended and then committed atomically (ADR-0027).
    ///
    /// The transaction takes SQLite's write lock before the tail is read, so no
    /// other connection can append between the read and the insert.
    ///
    /// `append` commits one transaction per call; some records must land
    /// **together or not at all** — the crossing declaration/co-sign record and
    /// its station marker, or a declaration and its admission anchor — so that a
    /// crash can never leave a markerless crossing that a later append would
    /// revive. SQLite does not nest transactions, so this opens one and hands
    /// back a guard the caller appends into.
    ///
    /// While the batch is open, reads on the **same** [`Database`] connection
    /// observe the not-yet-committed entries (SQLite always shows a connection
    /// its own writes), so a writer can append a crossing co-sign and then
    /// evaluate the crossing over a log that already contains it, all before the
    /// single commit. The guard rolls the whole batch back on drop unless
    /// [`commit`](LogBatch::commit) is called; a mid-batch failure therefore
    /// leaves the log exactly as it was.
    ///
    /// The chain invariants are preserved across the batch just as `append`
    /// preserves them per call: monotone `seq`, `prev_hash` chained entry to
    /// entry, and `created_at = now.max(prev.created_at)` clamped against the
    /// running tail (§6).
    pub fn begin_batch(&self) -> Result<LogBatch<'a>> {
        let tx = Transaction::new_unchecked(self.db.conn(), TransactionBehavior::Immediate)?;
        let (prev_hash, prev_created_at) = match self.tail()? {
            Some(prev) => (prev.content_hash, Some(prev.created_at)),
            None => (zero_hash(), None),
        };
        Ok(LogBatch {
            tx,
            prev_hash,
            prev_created_at,
        })
    }

    /// Appends a pre-signed [`StoredPayload`] received from a peer, verbatim.
    ///
    /// Replication (the gossip layer) hands over the exact bytes another
    /// replica signed, not a typed `T` — so this path takes a [`StoredPayload`]
    /// and stores its `bytes` unchanged, rather than re-encoding through
    /// `Into<CBOR>` (which would only round-trip for types we can name). The
    /// signature is verified before anything is written.
    ///
    /// A payload whose bytes this log already holds under the same signer is
    /// skipped and `Ok(None)` is returned; any other is appended (chained to
    /// *this* replica's current tail) and returned as `Ok(Some(entry))`. The
    /// signer counts because [`content_hash`](LogEntry::content_hash) covers
    /// the bytes alone, and a copy signed by someone else must not keep the
    /// genuine record out.
    ///
    /// A replica's chain links entries in the order it received them and holds
    /// one of each, so it can differ from the chain it pulled from.
    ///
    /// `now` is this replica's own injected clock at the moment it admits the
    /// entry (the daemon threads it from `clock.rs`). Replicas re-stamp
    /// [`created_at`](LogEntry::created_at) locally rather than inheriting the
    /// origin's admission time — only the admitting station's reading bears on
    /// its own window decisions (ADR-0022 §1). The same monotone clamp (§6)
    /// applies against this replica's tail.
    pub fn append_raw(&mut self, payload: StoredPayload, now: i64) -> Result<Option<LogEntry>> {
        payload.verify().map_err(|_| Error::InvalidSignature)?;

        let mut batch = self.begin_batch()?;
        if self
            .entry_signed_by(&Hash::of(&payload.bytes), &payload.signer)?
            .is_some()
        {
            return Ok(None);
        }
        let entry = batch.insert(payload.bytes, payload.signer, payload.signature, now)?;
        batch.commit()?;
        Ok(Some(entry))
    }

    /// The earliest entry holding the bytes that hash to `content_hash` under
    /// `signer`'s key, if any. The signature is not compared: one signer over
    /// the same bytes is the same record.
    pub fn entry_signed_by(
        &self,
        content_hash: &Hash,
        signer: &PublicKey,
    ) -> Result<Option<LogEntry>> {
        let raw = self
            .db
            .conn()
            .query_row(
                "SELECT seq, prev_hash, content_hash, payload, created_at \
                 FROM log_entries \
                 WHERE content_hash = ?1 AND substr(payload, 1, 32) = ?2 \
                 ORDER BY seq LIMIT 1",
                [
                    content_hash.to_bytes().as_slice(),
                    signer.to_bytes().as_slice(),
                ],
                row_to_raw,
            )
            .optional()?;
        raw.map(decode_entry).transpose()
    }

    /// Admission metadata of the earliest entry holding `content_hash`, whoever
    /// signed it: `(seq, created_at)`. Where the signer matters, use
    /// [`entry_signed_by`](Self::entry_signed_by). `created_at` is this
    /// station's admission-clock reading for that entry (ADR-0022).
    pub fn admission_of(&self, content_hash: &Hash) -> Result<Option<(u64, i64)>> {
        let row: Option<(i64, i64)> = self
            .db
            .conn()
            .query_row(
                // ORDER BY seq: content_hash is not UNIQUE, so pin the result to
                // the earliest rather than whichever row the planner picks.
                "SELECT seq, created_at FROM log_entries WHERE content_hash = ?1 \
                 ORDER BY seq LIMIT 1",
                [content_hash.to_bytes().as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(seq, created_at)| (seq as u64, created_at)))
    }

    /// The highest `seq` whose entry was admitted at or before `t` — i.e. the
    /// right boundary of the log prefix admitted by time `t`. `0` when no entry
    /// was admitted that early (an empty prefix; `seq` starts at 1).
    ///
    /// Because admission times are clamped monotone non-decreasing on append
    /// ([`append`](Self::append)/[`append_raw`](Self::append_raw)), the set of
    /// entries with `created_at <= t` is exactly the contiguous prefix
    /// `[1, bound]` — so this seq bound and a `created_at <= t` filter select the
    /// same entries. That equivalence is what lets governance pin an electorate
    /// "as of a window instant" by **log position** (ADR-0022 §5, "ordering is
    /// log order") rather than by wall-clock time, closing the back-dated-evidence
    /// vector. The query is `MAX(seq) WHERE created_at <= t` so it stays
    /// correct even if monotonicity were ever to regress.
    pub fn last_seq_admitted_by(&self, t: i64) -> Result<u64> {
        let seq: Option<i64> = self.db.conn().query_row(
            "SELECT MAX(seq) FROM log_entries WHERE created_at <= ?1",
            [t],
            |row| row.get(0),
        )?;
        Ok(seq.unwrap_or(0) as u64)
    }

    /// Blake3 over the `content_hash` of every entry in `[1, seq]`, in log
    /// order: one value that changes with any record admitted up to `seq`.
    ///
    /// A replica links entries in the order it received them and can hold a
    /// different set, so its digest can differ (see
    /// [`append_raw`](Self::append_raw)).
    ///
    /// A handle that [keeps caches](Database::keep_caches) reads each hash once.
    pub fn digest_through(&self, seq: u64) -> Result<Hash> {
        let to = i64::try_from(seq).unwrap_or(i64::MAX);
        if !self.db.in_transaction() {
            let found = self
                .db
                .with_cache(|kept: &mut ContentHashes| kept.digest(self, to));
            if let Some(digest) = found.transpose()?.flatten() {
                return Ok(digest);
            }
        }
        let mut fresh = ContentHashes::default();
        fresh.read(self, to)?;
        Ok(Hash::of(fresh.hashes.as_flattened()))
    }

    /// Fetches the entry at `seq`, if present.
    pub fn get(&self, seq: u64) -> Result<Option<LogEntry>> {
        let raw = self
            .db
            .conn()
            .prepare_cached(
                "SELECT seq, prev_hash, content_hash, payload, created_at \
                 FROM log_entries WHERE seq = ?1",
            )?
            .query_row([seq as i64], row_to_raw)
            .optional()?;
        raw.map(decode_entry).transpose()
    }

    /// Fetches the most recent entry, if the log is non-empty.
    pub fn tail(&self) -> Result<Option<LogEntry>> {
        let raw = self
            .db
            .conn()
            .query_row(
                "SELECT seq, prev_hash, content_hash, payload, created_at \
                 FROM log_entries ORDER BY seq DESC LIMIT 1",
                [],
                row_to_raw,
            )
            .optional()?;
        raw.map(decode_entry).transpose()
    }

    /// Iterates entries with `seq >= from_seq`, in ascending order. Entries are
    /// loaded eagerly (Phase 0 logs are small), so the iterator borrows nothing.
    pub fn iter_from(&self, from_seq: u64) -> impl Iterator<Item = Result<LogEntry>> {
        self.collect_from(from_seq).into_iter()
    }

    /// [`iter_from`](Self::iter_from), reading `page` entries at a time as the
    /// iterator is advanced, for a caller that may stop long before the tail.
    /// A row that cannot be read may be the last thing it yields.
    pub fn iter_paged(
        &self,
        from_seq: u64,
        page: u32,
    ) -> impl Iterator<Item = Result<LogEntry>> + '_ {
        let mut next = Some(from_seq);
        std::iter::from_fn(move || {
            let entries = self.collect_page(next?, i64::from(page));
            next = match entries.last() {
                Some(Ok(last)) => last.seq.checked_add(1),
                _ => None,
            };
            (!entries.is_empty()).then_some(entries)
        })
        .flatten()
    }

    /// The entries from `from_seq` on whose record `kind` is one of `kinds`, in
    /// ascending order, and possibly others: a caller still checks what it
    /// decodes. A handle that [keeps caches](Database::keep_caches) answers from
    /// an index that parses each entry once. Any other handle, an open
    /// transaction, and a log the index cannot read are answered with every
    /// entry, as [`iter_from`](Self::iter_from) gives them.
    pub fn iter_kinds(
        &self,
        from_seq: u64,
        kinds: &[&str],
    ) -> impl Iterator<Item = Result<LogEntry>> {
        let indexed = if self.db.in_transaction() {
            None
        } else {
            self.db
                .with_cache(|index: &mut KindIndex| index.entries(self, from_seq, kinds))
                .flatten()
        };
        indexed
            .unwrap_or_else(|| self.collect_from(from_seq))
            .into_iter()
    }

    /// The entries with `from_seq <= seq <= to_seq`, ascending, at most `limit`
    /// of them — one bounded SQL page (`LIMIT` in the query), unlike
    /// [`iter_from`](Self::iter_from), which loads everything to the tail.
    pub fn range(&self, from_seq: u64, to_seq: u64, limit: u32) -> Result<Vec<LogEntry>> {
        self.range_within(from_seq, to_seq, limit, usize::MAX)
    }

    /// [`range`](Self::range), additionally stopping before the entry that would
    /// take the sum of signed payload bytes (`payload.bytes.len()`) past
    /// `max_payload_bytes`. The first entry is always included, so a single
    /// entry larger than the budget is still returned alone. Rows are stepped
    /// one at a time, so at most one row past the budget is ever read.
    pub fn range_within(
        &self,
        from_seq: u64,
        to_seq: u64,
        limit: u32,
        max_payload_bytes: usize,
    ) -> Result<Vec<LogEntry>> {
        // Seqs are SQLite integers (`i64`): a lower bound past `i64::MAX`
        // matches nothing, an upper bound past it matches to the tail.
        let Ok(from) = i64::try_from(from_seq) else {
            return Ok(Vec::new());
        };
        let to = i64::try_from(to_seq).unwrap_or(i64::MAX);
        if from > to || limit == 0 {
            return Ok(Vec::new());
        }
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "SELECT seq, prev_hash, content_hash, payload, created_at \
             FROM log_entries WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = stmt.query_map(rusqlite::params![from, to, i64::from(limit)], row_to_raw)?;
        let mut out = Vec::new();
        let mut bytes = 0usize;
        for row in rows {
            let entry = decode_entry(row?)?;
            let len = entry.payload.bytes.len();
            if !out.is_empty() && bytes.saturating_add(len) > max_payload_bytes {
                break;
            }
            bytes = bytes.saturating_add(len);
            out.push(entry);
        }
        Ok(out)
    }

    /// Re-reads the whole log and checks every link: `seq` must count up from 1
    /// with no gap, each entry's stored `content_hash` must equal the Blake3 of
    /// its payload bytes, and its `prev_hash` must equal the previous entry's
    /// `content_hash` (zero for the first). Returns the last verified `seq`, or
    /// errors at the first break. O(N) hashes, streamed one row at a time.
    ///
    /// Signatures are not checked here; see
    /// [`verify_chain_deep`](Self::verify_chain_deep).
    pub fn verify_chain(&self) -> Result<u64> {
        self.verify_from(WalkStart::FirstEntry, SignatureCheck::Skip)
    }

    /// [`verify_chain`](Self::verify_chain) plus every entry's signature over
    /// its stored bytes. O(N) Ed25519 verifications, so this is for a restore
    /// or an audit, not for every start.
    pub fn verify_chain_deep(&self) -> Result<u64> {
        self.verify_from(WalkStart::FirstEntry, SignatureCheck::Verify)
    }

    /// Checks the last `n` entries: contiguous `seq`, content hashes, links and
    /// signatures. The first entry of the window is linked against the stored
    /// `content_hash` of the entry before it. Returns the tail `seq`.
    pub fn verify_tail_signatures(&self, n: u64) -> Result<u64> {
        let tail: Option<i64> =
            self.db
                .conn()
                .query_row("SELECT MAX(seq) FROM log_entries", [], |row| row.get(0))?;
        let tail = tail.unwrap_or(0).max(0) as u64;
        let before = tail.saturating_sub(n);
        if before == 0 {
            return self.verify_from(WalkStart::FirstEntry, SignatureCheck::Verify);
        }
        let stored: Option<Vec<u8>> = self
            .db
            .conn()
            .query_row(
                "SELECT content_hash FROM log_entries WHERE seq = ?1",
                [before as i64],
                |row| row.get(0),
            )
            .optional()?;
        let Some(stored) = stored else {
            return Err(Error::ChainBroken {
                seq: before + 1,
                reason: "sequence gap".into(),
            });
        };
        self.verify_from(
            WalkStart::After {
                seq: before,
                content_hash: hash_from_col(&stored, "content_hash")?,
            },
            SignatureCheck::Verify,
        )
    }

    fn verify_from(&self, start: WalkStart, signatures: SignatureCheck) -> Result<u64> {
        let (prev_seq, prev_hash, lowest_row) = match start {
            WalkStart::FirstEntry => (0, zero_hash(), i64::MIN),
            WalkStart::After { seq, content_hash } => (seq, content_hash, seq as i64 + 1),
        };
        let conn = self.db.conn();
        let mut stmt = conn.prepare(
            "SELECT seq, prev_hash, content_hash, payload, created_at \
             FROM log_entries WHERE seq >= ?1 ORDER BY seq",
        )?;
        let rows = stmt.query_map([lowest_row], row_to_raw)?;
        let mut last_seq = prev_seq;
        let mut expected_prev = prev_hash;
        for row in rows {
            let entry = decode_entry(row?)?;
            let broken = |reason: &str| Error::ChainBroken {
                seq: entry.seq,
                reason: reason.into(),
            };
            if entry.seq != last_seq + 1 {
                return Err(broken("sequence gap"));
            }
            if Hash::of(&entry.payload.bytes) != entry.content_hash {
                return Err(broken("content_hash does not match payload"));
            }
            if entry.prev_hash != expected_prev {
                return Err(broken("prev_hash does not match previous entry"));
            }
            if signatures == SignatureCheck::Verify && entry.payload.verify().is_err() {
                return Err(broken("signature does not verify"));
            }
            expected_prev = entry.content_hash;
            last_seq = entry.seq;
        }
        Ok(last_seq)
    }

    /// Eagerly loads entries `seq >= from_seq` as `Result`s.
    fn collect_from(&self, from_seq: u64) -> Vec<Result<LogEntry>> {
        // SQLite reads a negative `LIMIT` as none.
        self.collect_page(from_seq, -1)
    }

    /// Loads at most `limit` entries with `seq >= from_seq` as `Result`s.
    fn collect_page(&self, from_seq: u64, limit: i64) -> Vec<Result<LogEntry>> {
        // Seqs are SQLite integers (`i64`); no entry can sit past `i64::MAX`. Cast
        // with `as`, a larger caller-supplied cursor would wrap negative and
        // match the whole log.
        let Ok(from_seq) = i64::try_from(from_seq) else {
            return Vec::new();
        };
        let conn = self.db.conn();
        let mut stmt = match conn.prepare(
            "SELECT seq, prev_hash, content_hash, payload, created_at \
             FROM log_entries WHERE seq >= ?1 ORDER BY seq LIMIT ?2",
        ) {
            Ok(stmt) => stmt,
            Err(e) => return vec![Err(e.into())],
        };
        let rows = match stmt.query_map([from_seq, limit], row_to_raw) {
            Ok(rows) => rows,
            Err(e) => return vec![Err(e.into())],
        };
        rows.map(|r| r.map_err(Error::from).and_then(decode_entry))
            .collect()
    }
}

#[derive(Default)]
struct ContentHashes {
    data_version: i64,
    /// Each entry's `seq` and content hash, in `seq` order.
    seqs: Vec<i64>,
    hashes: Vec<[u8; 32]>,
}

impl ContentHashes {
    fn digest(&mut self, log: &AppendLog, to: i64) -> Result<Option<Hash>> {
        let data_version = log.db.data_version()?;
        if data_version != self.data_version || !self.last_is_in_place(log)? {
            *self = Self {
                data_version,
                ..Self::default()
            };
        }
        if let Err(e) = self.read(log, to) {
            *self = Self::default();
            return Err(e);
        }
        if log.db.data_version()? != data_version {
            *self = Self::default();
            return Ok(None);
        }
        let count = self.seqs.partition_point(|&seq| seq <= to);
        Ok(Some(Hash::of(self.hashes[..count].as_flattened())))
    }

    fn last_is_in_place(&self, log: &AppendLog) -> Result<bool> {
        let Some(&seq) = self.seqs.last() else {
            return Ok(true);
        };
        let stored: Option<Vec<u8>> = log
            .db
            .conn()
            .prepare_cached("SELECT content_hash FROM log_entries WHERE seq = ?1")?
            .query_row([seq], |row| row.get(0))
            .optional()?;
        Ok(stored.as_deref() == self.hashes.last().map(|hash| hash.as_slice()))
    }

    fn read(&mut self, log: &AppendLog, to: i64) -> Result<()> {
        let after = self.seqs.last().copied();
        if after.is_some_and(|after| after >= to) {
            return Ok(());
        }
        let mut stmt = log.db.conn().prepare_cached(
            "SELECT seq, content_hash FROM log_entries WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq",
        )?;
        let from = after.map_or(i64::MIN, |after| after.saturating_add(1));
        let mut rows = stmt.query([from, to])?;
        while let Some(row) = rows.next()? {
            let column: Vec<u8> = row.get(1)?;
            self.hashes
                .push(hash_from_col(&column, "content_hash")?.to_bytes());
            self.seqs.push(row.get(0)?);
        }
        Ok(())
    }
}

/// Which entries hold which record `kind`, kept by a [`Database`] for
/// [`AppendLog::iter_kinds`]. A cache and nothing more.
#[derive(Default)]
struct KindIndex {
    /// [`Database::data_version`] when the index read the log. The log's own
    /// writers only append, so a change to an entry already indexed can only
    /// come from another connection.
    data_version: i64,
    /// The last entry indexed.
    last: Option<LogEntry>,
    seqs: HashMap<String, Vec<u64>>,
}

impl KindIndex {
    /// `None`, with the index emptied, when it cannot answer from one view of a
    /// readable log.
    fn entries(
        &mut self,
        log: &AppendLog,
        from_seq: u64,
        kinds: &[&str],
    ) -> Option<Vec<Result<LogEntry>>> {
        let entries = self.read(log, from_seq, kinds);
        if entries.is_none() {
            *self = Self::default();
        }
        entries
    }

    fn read(
        &mut self,
        log: &AppendLog,
        from_seq: u64,
        kinds: &[&str],
    ) -> Option<Vec<Result<LogEntry>>> {
        let data_version = log.db.data_version().ok()?;
        if data_version != self.data_version || !self.advance(log)? {
            *self = Self {
                data_version,
                ..Self::default()
            };
            self.advance(log)?;
        }
        let mut wanted: Vec<u64> = kinds
            .iter()
            .filter_map(|kind| self.seqs.get(*kind))
            .flat_map(|seqs| &seqs[seqs.partition_point(|&seq| seq < from_seq)..])
            .copied()
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        let entries = wanted
            .into_iter()
            .map(|seq| log.get(seq).ok().flatten().map(Ok))
            .collect::<Option<Vec<_>>>()?;
        // A commit by another connection since the version was read may have
        // changed what was indexed or fetched.
        (log.db.data_version().ok()? == data_version).then_some(entries)
    }

    /// Indexes the entries after `self.last`. `Some(false)`, with nothing
    /// indexed, when that entry is no longer where it was; `None` when an entry
    /// cannot be read.
    fn advance(&mut self, log: &AppendLog) -> Option<bool> {
        let from = self.last.as_ref().map_or(1, |entry| entry.seq);
        let mut entries = log.iter_from(from);
        if let Some(last) = &self.last {
            match entries.next().transpose().ok()? {
                Some(entry) if entry == *last => {}
                _ => return Some(false),
            }
        }
        for entry in entries {
            let entry = entry.ok()?;
            if let Ok(KindedCbor {
                kind: Some(kind), ..
            }) = decode_kinded(&entry.payload.bytes)
            {
                self.seqs.entry(kind).or_default().push(entry.seq);
            }
            self.last = Some(entry);
        }
        Some(true)
    }
}

/// Where a chain walk begins.
enum WalkStart {
    /// At the first entry. The walk reads every row, so one planted at `seq`
    /// zero or below is met first and fails the contiguity check.
    FirstEntry,
    /// After an entry taken on trust, linking the next one to its stored hash.
    After { seq: u64, content_hash: Hash },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SignatureCheck {
    Skip,
    Verify,
}

/// A set of appends committed to the log in a single SQLite transaction
/// (ADR-0027). Opened by [`AppendLog::begin_batch`].
///
/// Each [`append`](Self::append) stamps and inserts one entry inside the open
/// transaction, chaining `prev_hash`/`created_at` across the batch exactly as
/// sequential [`AppendLog::append`] calls would. Nothing is durable until
/// [`commit`](Self::commit); dropping the guard without committing rolls the
/// whole batch back, so a failure part-way through leaves no partial write.
pub struct LogBatch<'a> {
    tx: rusqlite::Transaction<'a>,
    prev_hash: Hash,
    /// `created_at` of the running tail (the last entry appended in this batch,
    /// or the log tail at batch start), or `None` if the log was empty and this
    /// batch has appended nothing yet.
    prev_created_at: Option<i64>,
}

impl LogBatch<'_> {
    /// Appends one signed value as the next entry in the open transaction and
    /// returns it. The signature is verified before the row is inserted; an
    /// entry that does not verify errors without inserting (and, since the batch
    /// has not committed, rolls back anything appended before it on drop).
    ///
    /// `now` is clamped monotone non-decreasing against the running tail, so all
    /// entries in one batch share a single admission instant when `now` does not
    /// advance between calls — the same clamp `append` applies (ADR-0022 §6).
    pub fn append<T: Clone + Into<CBOR>>(
        &mut self,
        signed: SignedPayload<T>,
        now: i64,
    ) -> Result<LogEntry> {
        signed.verify().map_err(|_| Error::InvalidSignature)?;
        let bytes = to_canonical_bytes(signed.payload.clone());
        self.insert(bytes, signed.signer, signed.signature, now)
    }

    fn insert(
        &mut self,
        bytes: Vec<u8>,
        signer: PublicKey,
        signature: Signature,
        now: i64,
    ) -> Result<LogEntry> {
        let content_hash = Hash::of(&bytes);
        let prev_hash = self.prev_hash;
        let created_at = match self.prev_created_at {
            Some(prev) => now.max(prev),
            None => now,
        };
        let payload = StoredPayload {
            bytes,
            signer,
            signature,
        };
        self.tx.execute(
            "INSERT INTO log_entries (prev_hash, content_hash, payload, created_at) \
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![
                prev_hash.to_bytes().as_slice(),
                content_hash.to_bytes().as_slice(),
                payload.encode(),
                created_at,
            ],
        )?;
        let seq = self.tx.last_insert_rowid() as u64;
        self.prev_hash = content_hash;
        self.prev_created_at = Some(created_at);
        tracing::trace!(seq, %content_hash, "appended log entry");
        Ok(LogEntry {
            seq,
            prev_hash,
            content_hash,
            payload,
            created_at,
        })
    }

    /// Commits the batch, making every appended entry durable in one atomic
    /// transaction. Without this call the guard rolls the batch back on drop.
    pub fn commit(self) -> Result<()> {
        self.tx.commit()?;
        Ok(())
    }
}

/// Raw columns of a `log_entries` row, before decoding into a [`LogEntry`].
type RawEntry = (i64, Vec<u8>, Vec<u8>, Vec<u8>, i64);

fn row_to_raw(row: &rusqlite::Row) -> rusqlite::Result<RawEntry> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
    ))
}

fn decode_entry((seq, prev, content, payload, created_at): RawEntry) -> Result<LogEntry> {
    Ok(LogEntry {
        seq: seq as u64,
        prev_hash: hash_from_col(&prev, "prev_hash")?,
        content_hash: hash_from_col(&content, "content_hash")?,
        payload: StoredPayload::decode(&payload)?,
        created_at,
    })
}

fn hash_from_col(bytes: &[u8], col: &str) -> Result<Hash> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Error::Corrupt(format!("{col} is {} bytes, expected 32", bytes.len())))?;
    Ok(Hash::from_bytes(arr))
}

/// The all-zero hash used as `prev_hash` of the first entry.
fn zero_hash() -> Hash {
    Hash::from_bytes([0u8; 32])
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// A fixed admission time for tests that do not exercise the clock.
    const NOW: i64 = 1_000;

    /// A minimal signed value: `Into<CBOR>` is all the log requires.
    #[derive(Clone)]
    struct Note(u64);

    impl From<Note> for CBOR {
        fn from(n: Note) -> Self {
            n.0.into()
        }
    }

    fn fresh_log_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        crate::migrations::run(&db).unwrap();
        db
    }

    /// Appends a note at the fixed [`NOW`]; used where admission time is
    /// incidental to what the test asserts.
    fn append_note(log: &mut AppendLog, kp: &Keypair, n: u64) -> LogEntry {
        append_note_at(log, kp, n, NOW)
    }

    fn append_note_at(log: &mut AppendLog, kp: &Keypair, n: u64, now: i64) -> LogEntry {
        log.append(SignedPayload::sign(Note(n), kp), now).unwrap()
    }

    #[test]
    fn append_chains_and_verifies() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);

        let e1 = append_note(&mut log, &kp, 10);
        let e2 = append_note(&mut log, &kp, 20);
        let e3 = append_note(&mut log, &kp, 30);

        assert_eq!((e1.seq, e2.seq, e3.seq), (1, 2, 3));
        assert_eq!(e1.prev_hash, zero_hash());
        assert_eq!(e2.prev_hash, e1.content_hash);
        assert_eq!(e3.prev_hash, e2.content_hash);
        assert_eq!(log.verify_chain().unwrap(), 3);

        // Each stored entry's signature verifies against its bytes.
        assert!(log.get(2).unwrap().unwrap().payload.verify().is_ok());
        assert_eq!(log.tail().unwrap().unwrap().seq, 3);
        assert_eq!(log.iter_from(2).count(), 2);
    }

    #[test]
    fn a_digest_covers_the_entries_up_to_its_position() {
        let kp = Keypair::generate();
        let log_of = |notes: &[u64]| {
            let db = fresh_log_db();
            for &n in notes {
                append_note(&mut AppendLog::new(&db), &kp, n);
            }
            db
        };
        let digest = |db: &Database, seq| AppendLog::new(db).digest_through(seq).unwrap();
        let (a, b) = (log_of(&[1, 2, 3]), log_of(&[9, 2, 3]));

        let first_two =
            [1u64, 2].map(|seq| AppendLog::new(&a).get(seq).unwrap().unwrap().content_hash);
        let joined: Vec<u8> = first_two.iter().flat_map(|h| h.to_bytes()).collect();
        assert_eq!(digest(&a, 2), Hash::of(&joined));
        // An earlier record changes it, though the later ones match.
        assert_ne!(digest(&a, 3), digest(&b, 3));
        assert_eq!(digest(&a, 3), digest(&a, u64::MAX));

        let before = digest(&a, 3);
        append_note(&mut AppendLog::new(&a), &kp, 4);
        assert_eq!(digest(&a, 3), before);
    }

    /// A signed map carrying a record `kind`.
    #[derive(Clone)]
    struct Kinded(&'static str, u64);

    impl From<Kinded> for CBOR {
        fn from(k: Kinded) -> Self {
            let mut map = dcbor::Map::new();
            map.insert("kind", k.0);
            map.insert("n", k.1);
            map.into()
        }
    }

    fn append_kinded(db: &Database, kind: &'static str, n: u64) {
        let signed = SignedPayload::sign(Kinded(kind, n), &Keypair::generate());
        AppendLog::new(db).append(signed, NOW).unwrap();
    }

    fn seqs_of(db: &Database, from_seq: u64, kinds: &[&str]) -> Vec<u64> {
        AppendLog::new(db)
            .iter_kinds(from_seq, kinds)
            .map(|entry| entry.unwrap().seq)
            .collect()
    }

    fn overwrite_payload(db: &Database, seq: u64) {
        db.conn()
            .execute(
                "UPDATE log_entries SET payload = x'00' WHERE seq = ?1",
                [seq as i64],
            )
            .unwrap();
    }

    #[test]
    fn iter_kinds_gives_the_entries_of_those_kinds_as_the_log_grows() {
        let mut db = fresh_log_db();
        db.keep_caches();
        for (n, kind) in ["a", "b", "a", "c"].into_iter().enumerate() {
            append_kinded(&db, kind, n as u64);
        }
        assert_eq!(seqs_of(&db, 1, &["a"]), [1, 3]);
        assert_eq!(seqs_of(&db, 1, &["c", "a", "a"]), [1, 3, 4]);
        assert_eq!(seqs_of(&db, 2, &["a"]), [3]);
        assert!(seqs_of(&db, 1, &["d"]).is_empty());

        append_kinded(&db, "a", 4);
        append_raw_note(&db, 5);
        append_kinded(&db, "d", 6);
        assert_eq!(seqs_of(&db, 1, &["a"]), [1, 3, 5]);
        assert_eq!(seqs_of(&db, 4, &["a", "d"]), [5, 7]);
    }

    fn append_raw_note(db: &Database, n: u64) {
        append_note(&mut AppendLog::new(db), &Keypair::generate(), n);
    }

    #[test]
    fn iter_paged_gives_what_iter_from_gives_whatever_the_page() {
        let db = fresh_log_db();
        for n in 0..7 {
            append_kinded(&db, "a", n);
        }
        let log = AppendLog::new(&db);
        let seqs = |entries: &mut dyn Iterator<Item = Result<LogEntry>>| -> Vec<u64> {
            entries.map(|e| e.unwrap().seq).collect()
        };
        for from in [0, 1, 4, 7, 8, u64::MAX] {
            for page in [1, 2, 3, 7, 100] {
                assert_eq!(
                    seqs(&mut log.iter_paged(from, page)),
                    seqs(&mut log.iter_from(from)),
                    "from {from} by {page}"
                );
            }
        }

        // The rows before one that cannot be read still come first.
        overwrite_payload(&db, 5);
        for page in [1, 2, 3, 100] {
            let readable: Vec<u64> = log
                .iter_paged(1, page)
                .map_while(Result::ok)
                .map(|e| e.seq)
                .collect();
            assert_eq!(readable, [1, 2, 3, 4], "by {page}");
            assert!(log.iter_paged(1, page).any(|e| e.is_err()), "by {page}");
        }
    }

    #[test]
    fn a_kept_digest_equals_a_fresh_one_in_any_order() {
        let mut kept = Database::open_in_memory().unwrap();
        kept.keep_caches();
        crate::migrations::run(&kept).unwrap();
        let fresh = Database::open_in_memory().unwrap();
        crate::migrations::run(&fresh).unwrap();
        let signer = Keypair::generate();
        let push = |db: &Database, n: u64| {
            append_note(&mut AppendLog::new(db), &signer, n);
        };

        let same = |seq| {
            assert_eq!(
                AppendLog::new(&kept).digest_through(seq).unwrap(),
                AppendLog::new(&fresh).digest_through(seq).unwrap(),
                "through {seq}"
            );
        };
        same(0);
        for n in 1..=5 {
            push(&kept, n);
            push(&fresh, n);
        }
        for seq in [3, 5, 1, 9, 0] {
            same(seq);
        }
        push(&kept, 6);
        push(&fresh, 6);
        for seq in [6, 2, u64::MAX] {
            same(seq);
        }
    }

    #[test]
    fn iter_kinds_without_caches_gives_every_entry() {
        let db = fresh_log_db();
        append_kinded(&db, "a", 0);
        append_kinded(&db, "b", 1);
        assert_eq!(seqs_of(&db, 1, &["a"]), [1, 2]);
    }

    #[test]
    fn iter_kinds_parses_each_entry_once() {
        let mut db = fresh_log_db();
        db.keep_caches();
        for (n, kind) in ["a", "b", "a"].into_iter().enumerate() {
            append_kinded(&db, kind, n as u64);
        }
        assert_eq!(seqs_of(&db, 1, &["a"]), [1, 3]);

        // A row of another kind, behind the tail, is not read again.
        overwrite_payload(&db, 2);
        assert_eq!(seqs_of(&db, 1, &["a"]), [1, 3]);
        assert!(AppendLog::new(&db).iter_from(1).any(|e| e.is_err()));
    }

    #[test]
    fn iter_kinds_gives_what_a_full_read_gives_for_a_log_it_cannot_read() {
        let mut db = fresh_log_db();
        db.keep_caches();
        append_kinded(&db, "a", 0);
        append_kinded(&db, "b", 1);
        overwrite_payload(&db, 2);
        let read: Vec<bool> = AppendLog::new(&db)
            .iter_kinds(1, &["a"])
            .map(|e| e.is_ok())
            .collect();
        assert_eq!(read, [true, false]);
    }

    #[test]
    fn iter_kinds_sees_an_open_batch_and_keeps_nothing_of_it() {
        let mut db = fresh_log_db();
        db.keep_caches();
        append_kinded(&db, "a", 0);
        assert_eq!(seqs_of(&db, 1, &["a"]), [1]);
        {
            let mut batch = AppendLog::new(&db).begin_batch().unwrap();
            let signed = SignedPayload::sign(Kinded("a", 1), &Keypair::generate());
            batch.append(signed, NOW).unwrap();
            assert_eq!(seqs_of(&db, 1, &["a"]), [1, 2]);
        }
        append_kinded(&db, "b", 2);
        assert_eq!(seqs_of(&db, 1, &["a"]), [1]);
    }

    #[test]
    fn iter_kinds_keeps_nothing_of_a_batch_whose_tail_is_later_committed() {
        let mut db = fresh_log_db();
        db.keep_caches();
        let writer = Keypair::generate();
        let sign = |kind, n| SignedPayload::sign(Kinded(kind, n), &writer);
        assert!(seqs_of(&db, 1, &["b"]).is_empty());
        {
            let mut batch = AppendLog::new(&db).begin_batch().unwrap();
            for signed in [sign("a", 0), sign("x", 1), sign("x", 2)] {
                batch.append(signed, NOW).unwrap();
            }
            // Inside the batch every entry is given, and none of it is kept.
            assert_eq!(seqs_of(&db, 1, &["a"]), [1, 2, 3]);
        }
        // The committed log ends in the very entry the batch ended in.
        for signed in [sign("b", 3), sign("x", 1), sign("x", 2)] {
            AppendLog::new(&db).append(signed, NOW).unwrap();
        }
        assert_eq!(seqs_of(&db, 1, &["b"]), [1]);
    }

    #[test]
    fn iter_kinds_indexes_again_after_another_connection_commits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.db");
        let mut db = Database::open(&path).unwrap();
        db.keep_caches();
        crate::migrations::run(&db).unwrap();
        append_kinded(&db, "a", 0);
        append_kinded(&db, "b", 1);
        assert_eq!(seqs_of(&db, 1, &["a"]), [1]);

        // An old row takes another row's content: only a full reindex sees it.
        Database::open(&path)
            .unwrap()
            .conn()
            .execute(
                "UPDATE log_entries SET payload = \
                 (SELECT payload FROM log_entries WHERE seq = 1) WHERE seq = 2",
                [],
            )
            .unwrap();
        append_kinded(&db, "c", 2);
        assert_eq!(seqs_of(&db, 1, &["a"]), [1, 2]);
    }

    #[test]
    fn range_is_bounded_in_sql() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);
        for n in 1..=10 {
            append_note(&mut log, &kp, n);
        }
        // An inverted range is empty.
        assert!(log.range(5, 3, 10).unwrap().is_empty());
        // `limit` caps the page.
        let seqs: Vec<u64> = log.range(1, 10, 4).unwrap().iter().map(|e| e.seq).collect();
        assert_eq!(seqs, vec![1, 2, 3, 4]);
        // The upper bound caps it too; out-of-range bounds clamp, never wrap.
        let seqs: Vec<u64> = log
            .range(8, u64::MAX, 100)
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(seqs, vec![8, 9, 10]);
        assert!(log.range(u64::MAX, u64::MAX, 100).unwrap().is_empty());
        assert!(log.range(1, 10, 0).unwrap().is_empty());
        // A payload-byte budget stops the page early but always serves one.
        let one = log.get(1).unwrap().unwrap().payload.bytes.len();
        let seqs: Vec<u64> = log
            .range_within(1, 10, 10, one * 2)
            .unwrap()
            .iter()
            .map(|e| e.seq)
            .collect();
        assert_eq!(seqs, vec![1, 2]);
        assert_eq!(log.range_within(3, 10, 10, 0).unwrap().len(), 1);
    }

    #[test]
    fn iter_from_past_i64_max_is_empty() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);
        append_note(&mut log, &kp, 10);
        append_note(&mut log, &kp, 20);
        assert_eq!(log.iter_from(i64::MAX as u64).count(), 0);
        assert_eq!(log.iter_from(i64::MAX as u64 + 1).count(), 0);
        assert_eq!(log.iter_from(u64::MAX).count(), 0);
    }

    #[test]
    fn empty_log_verifies_to_zero() {
        let db = fresh_log_db();
        let log = AppendLog::new(&db);
        assert_eq!(log.verify_chain().unwrap(), 0);
        assert!(log.tail().unwrap().is_none());
        assert!(log.get(1).unwrap().is_none());
    }

    /// Two connections to one database file, as two processes would hold.
    #[test]
    fn a_second_writer_waits_for_a_batch_and_chains_onto_it() {
        let dir = std::env::temp_dir().join(format!("rrn-log-writers-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.db");
        let db = Database::open(&path).unwrap();
        crate::migrations::run(&db).unwrap();
        let other = Database::open(&path).unwrap();
        let kp = Keypair::generate();

        let mut batch = AppendLog::new(&db).begin_batch().unwrap();
        let (appended, on_append) = std::sync::mpsc::channel();
        let second = std::thread::spawn({
            let kp = Keypair::from_secret(kp.secret_key().clone());
            move || {
                append_note(&mut AppendLog::new(&other), &kp, 2);
                appended.send(()).unwrap();
            }
        });
        assert!(
            on_append
                .recv_timeout(std::time::Duration::from_millis(500))
                .is_err(),
            "a second writer appended while a batch held the log"
        );
        batch
            .append(SignedPayload::sign(Note(1), &kp), NOW)
            .unwrap();
        batch.commit().unwrap();
        second.join().unwrap();

        assert_eq!(AppendLog::new(&db).verify_chain().unwrap(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn concurrent_writers_keep_one_chain() {
        let dir = std::env::temp_dir().join(format!("rrn-log-race-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.db");
        let db = Database::open(&path).unwrap();
        crate::migrations::run(&db).unwrap();

        std::thread::scope(|scope| {
            for writer in 0..2u64 {
                let path = &path;
                scope.spawn(move || {
                    let db = Database::open(path).unwrap();
                    let mut log = AppendLog::new(&db);
                    let kp = Keypair::generate();
                    for n in 0..50 {
                        let note = SignedPayload::sign(Note(writer * 1000 + n), &kp);
                        if writer == 0 {
                            log.append(note, NOW).unwrap();
                        } else {
                            let payload = StoredPayload {
                                bytes: to_canonical_bytes(note.payload.clone()),
                                signer: note.signer,
                                signature: note.signature,
                            };
                            log.append_raw(payload, NOW).unwrap();
                        }
                    }
                });
            }
        });

        assert_eq!(AppendLog::new(&db).verify_chain().unwrap(), 100);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn log_persists_across_reopen() {
        // A unique temp file so the test can close and reopen the database,
        // simulating a daemon restart.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rrn-log-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log.db");
        let kp = Keypair::generate();

        let want_hash = {
            let db = Database::open(&path).unwrap();
            crate::migrations::run(&db).unwrap();
            let mut log = AppendLog::new(&db);
            append_note(&mut log, &kp, 1);
            append_note(&mut log, &kp, 2).content_hash
            // db dropped here → connection closed.
        };

        // Reopen the same file and confirm the chain survived intact.
        let db = Database::open(&path).unwrap();
        let log = AppendLog::new(&db);
        assert_eq!(log.verify_chain().unwrap(), 2);
        let e2 = log.get(2).unwrap().unwrap();
        assert_eq!(e2.content_hash, want_hash);
        assert!(e2.payload.verify().is_ok());

        drop(db);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn tampering_with_payload_breaks_chain() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        {
            let mut log = AppendLog::new(&db);
            append_note(&mut log, &kp, 1);
            append_note(&mut log, &kp, 2);
            append_note(&mut log, &kp, 3);
        }
        // Flip the last byte of entry 2's payload (in the signed-bytes region),
        // so its recomputed content_hash no longer matches.
        let mut blob: Vec<u8> = db
            .conn()
            .query_row("SELECT payload FROM log_entries WHERE seq = 2", [], |r| {
                r.get(0)
            })
            .unwrap();
        *blob.last_mut().unwrap() ^= 0x01;
        db.conn()
            .execute(
                "UPDATE log_entries SET payload = ?1 WHERE seq = 2",
                rusqlite::params![blob],
            )
            .unwrap();

        let err = AppendLog::new(&db).verify_chain().unwrap_err();
        assert!(matches!(err, Error::ChainBroken { seq: 2, .. }), "{err:?}");
    }

    #[test]
    fn tampering_with_prev_hash_breaks_chain() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        {
            let mut log = AppendLog::new(&db);
            append_note(&mut log, &kp, 1);
            append_note(&mut log, &kp, 2);
            append_note(&mut log, &kp, 3);
        }
        // Replace entry 2's prev_hash with a different (valid-length) hash.
        db.conn()
            .execute(
                "UPDATE log_entries SET prev_hash = ?1 WHERE seq = 2",
                [Hash::of(b"not the real prev").to_bytes().as_slice()],
            )
            .unwrap();

        let err = AppendLog::new(&db).verify_chain().unwrap_err();
        assert!(matches!(err, Error::ChainBroken { seq: 2, .. }), "{err:?}");
    }

    fn three_note_log() -> Database {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);
        for n in 1..=3 {
            append_note(&mut log, &kp, n);
        }
        db
    }

    fn forge_signature(db: &Database, seq: i64) {
        let mut blob: Vec<u8> = db
            .conn()
            .query_row(
                "SELECT payload FROM log_entries WHERE seq = ?1",
                [seq],
                |r| r.get(0),
            )
            .unwrap();
        blob[SIGNER_LEN] ^= 0x01;
        db.conn()
            .execute(
                "UPDATE log_entries SET payload = ?1 WHERE seq = ?2",
                rusqlite::params![blob, seq],
            )
            .unwrap();
    }

    #[test]
    fn verify_chain_detects_a_relinked_sequence_gap() {
        let db = three_note_log();
        let first_hash = AppendLog::new(&db).get(1).unwrap().unwrap().content_hash;
        db.conn()
            .execute("DELETE FROM log_entries WHERE seq = 2", [])
            .unwrap();
        db.conn()
            .execute(
                "UPDATE log_entries SET prev_hash = ?1 WHERE seq = 3",
                [first_hash.to_bytes().as_slice()],
            )
            .unwrap();

        let err = AppendLog::new(&db).verify_chain().unwrap_err();
        assert!(
            matches!(&err, Error::ChainBroken { seq: 3, reason } if reason == "sequence gap"),
            "{err:?}"
        );
    }

    #[test]
    fn verify_chain_refuses_a_row_below_the_first_sequence_number() {
        let db = three_note_log();
        db.conn()
            .execute(
                "INSERT INTO log_entries (seq, prev_hash, content_hash, payload, created_at) \
                 SELECT 0, prev_hash, content_hash, payload, created_at FROM log_entries \
                 WHERE seq = 3",
                [],
            )
            .unwrap();
        let err = AppendLog::new(&db).verify_chain().unwrap_err();
        assert!(
            matches!(&err, Error::ChainBroken { seq: 0, reason } if reason == "sequence gap"),
            "{err:?}"
        );
    }

    #[test]
    fn verify_chain_deep_catches_a_forged_signature_the_hash_chain_misses() {
        let db = three_note_log();
        forge_signature(&db, 2);

        let log = AppendLog::new(&db);
        assert_eq!(log.verify_chain().unwrap(), 3);
        let err = log.verify_chain_deep().unwrap_err();
        assert!(
            matches!(&err, Error::ChainBroken { seq: 2, reason } if reason == "signature does not verify"),
            "{err:?}"
        );
    }

    #[test]
    fn verify_tail_signatures_bounds_the_window() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        {
            let mut log = AppendLog::new(&db);
            for n in 1..=5 {
                append_note(&mut log, &kp, n);
            }
        }
        forge_signature(&db, 1);

        let log = AppendLog::new(&db);
        assert_eq!(log.verify_tail_signatures(2).unwrap(), 5);
        assert_eq!(log.verify_tail_signatures(0).unwrap(), 5);
        let err = log.verify_tail_signatures(5).unwrap_err();
        assert!(matches!(err, Error::ChainBroken { seq: 1, .. }), "{err:?}");
        assert!(log.verify_tail_signatures(u64::MAX).is_err());
    }

    #[test]
    fn verify_tail_signatures_links_the_window_to_its_predecessor() {
        let db = three_note_log();
        db.conn()
            .execute(
                "UPDATE log_entries SET prev_hash = ?1 WHERE seq = 3",
                [Hash::of(b"not the real prev").to_bytes().as_slice()],
            )
            .unwrap();
        let err = AppendLog::new(&db).verify_tail_signatures(1).unwrap_err();
        assert!(matches!(err, Error::ChainBroken { seq: 3, .. }), "{err:?}");
    }

    #[test]
    fn verify_tail_signatures_on_an_empty_log_is_zero() {
        let db = fresh_log_db();
        assert_eq!(AppendLog::new(&db).verify_tail_signatures(8).unwrap(), 0);
    }

    #[test]
    fn append_rejects_invalid_signature_without_writing() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);

        let mut signed = SignedPayload::sign(Note(7), &kp);
        signed.payload = Note(8); // mutate after signing → signature no longer valid

        let err = log.append(signed, NOW).unwrap_err();
        assert!(matches!(err, Error::InvalidSignature), "{err:?}");
        // Nothing was written.
        assert!(log.tail().unwrap().is_none());
    }

    #[test]
    fn append_raw_replicates_dedupes_and_rechains() {
        // Source replica writes two entries.
        let src_db = fresh_log_db();
        let kp = Keypair::generate();
        let (s1, s2) = {
            let mut src = AppendLog::new(&src_db);
            (
                append_note(&mut src, &kp, 11).payload,
                append_note(&mut src, &kp, 22).payload,
            )
        };

        // A second replica that already holds an unrelated entry at seq 1.
        let dst_db = fresh_log_db();
        let mut dst = AppendLog::new(&dst_db);
        append_note(&mut dst, &kp, 99);

        // Replicate the source payloads verbatim. They land at seq 2, 3 and are
        // re-chained to *this* replica's tail, not the source's.
        let e2 = dst
            .append_raw(s1.clone(), NOW)
            .unwrap()
            .expect("newly appended");
        let e3 = dst
            .append_raw(s2.clone(), NOW)
            .unwrap()
            .expect("newly appended");
        assert_eq!((e2.seq, e3.seq), (2, 3));
        assert_eq!(e3.prev_hash, e2.content_hash);
        assert_eq!(dst.verify_chain().unwrap(), 3);

        // Re-replicating an already-held payload is a no-op (dedup by content).
        assert!(dst.append_raw(s1, NOW).unwrap().is_none());
        assert!(dst.append_raw(s2, NOW).unwrap().is_none());
        assert_eq!(dst.tail().unwrap().unwrap().seq, 3);
    }

    #[test]
    fn append_raw_keeps_the_same_bytes_under_each_signer() {
        let db = fresh_log_db();
        let mut log = AppendLog::new(&db);
        let (author, stranger) = (Keypair::generate(), Keypair::generate());
        let copy = SignedPayload::sign(Note(1), &stranger);
        let genuine = SignedPayload::sign(Note(1), &author);
        let raw = |signed: &SignedPayload<Note>| StoredPayload {
            bytes: to_canonical_bytes(signed.payload.clone()),
            signer: signed.signer,
            signature: signed.signature,
        };

        assert!(log.append_raw(raw(&copy), NOW).unwrap().is_some());
        assert!(log.append_raw(raw(&genuine), NOW).unwrap().is_some());
        assert!(log.append_raw(raw(&genuine), NOW).unwrap().is_none());
        assert_eq!(log.tail().unwrap().unwrap().seq, 2);
    }

    #[test]
    fn append_raw_rejects_invalid_signature_without_writing() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);

        // A payload whose signature does not match its bytes.
        let good = SignedPayload::sign(Note(7), &kp);
        let tampered = StoredPayload {
            bytes: to_canonical_bytes(Note(8)),
            signer: good.signer,
            signature: good.signature,
        };
        let err = log.append_raw(tampered, NOW).unwrap_err();
        assert!(matches!(err, Error::InvalidSignature), "{err:?}");
        assert!(log.tail().unwrap().is_none());
    }

    #[test]
    fn append_stamps_injected_time() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);

        let e = append_note_at(&mut log, &kp, 1, 1_000);
        assert_eq!(e.created_at, 1_000);
        assert_eq!(log.get(1).unwrap().unwrap().created_at, 1_000);
    }

    #[test]
    fn admission_time_is_clamped_monotone() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);

        // First entry stamps its injected time verbatim.
        assert_eq!(append_note_at(&mut log, &kp, 1, 1_000).created_at, 1_000);
        // A backwards clock step cannot lower the admission time below the tail:
        // it is clamped up to the previous entry's.
        assert_eq!(append_note_at(&mut log, &kp, 2, 900).created_at, 1_000);
        // A forwards step advances normally.
        assert_eq!(append_note_at(&mut log, &kp, 3, 1_100).created_at, 1_100);
    }

    #[test]
    fn last_seq_admitted_by_bounds_the_prefix() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);

        // Empty log: no prefix, bound is 0.
        assert_eq!(log.last_seq_admitted_by(9_999).unwrap(), 0);

        append_note_at(&mut log, &kp, 1, 1_000); // seq 1 @ 1000
        append_note_at(&mut log, &kp, 2, 1_000); // seq 2 @ 1000 (equal ts)
        append_note_at(&mut log, &kp, 3, 2_000); // seq 3 @ 2000

        // Before the first admission: still empty.
        assert_eq!(log.last_seq_admitted_by(999).unwrap(), 0);
        // At an equal-timestamp boundary: both seq 1 and 2 are included.
        assert_eq!(log.last_seq_admitted_by(1_000).unwrap(), 2);
        // Between the two distinct times: the prefix stops at seq 2.
        assert_eq!(log.last_seq_admitted_by(1_999).unwrap(), 2);
        // At/after the last admission: the whole log.
        assert_eq!(log.last_seq_admitted_by(2_000).unwrap(), 3);
        assert_eq!(log.last_seq_admitted_by(5_000).unwrap(), 3);

        // Equivalence with a created_at filter: the bound is the prefix boundary,
        // so every entry with seq <= bound has created_at <= t and no later one
        // does (relies on the monotone clamp).
        let t = 1_000;
        let bound = log.last_seq_admitted_by(t).unwrap();
        for seq in 1..=3 {
            let admitted = log.get(seq).unwrap().unwrap().created_at;
            assert_eq!(admitted <= t, seq <= bound);
        }
    }

    #[test]
    fn append_raw_clamps_admission_time_monotone() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let src_db = fresh_log_db();
        let payload = {
            let mut src = AppendLog::new(&src_db);
            append_note_at(&mut src, &kp, 7, 500).payload
        };
        let mut dst = AppendLog::new(&db);
        append_note_at(&mut dst, &kp, 1, 2_000);
        // The replica re-stamps at its own clock, clamped to its tail — it does
        // not inherit the origin's admission time (ADR-0022 §1).
        let e = dst.append_raw(payload, 1_500).unwrap().expect("appended");
        assert_eq!(e.created_at, 2_000);
    }

    #[test]
    fn batch_stamping_equals_sequential_stamping() {
        // A batch of three appends must produce byte-identical chain state to
        // three sequential `append`s at the same `now`: same seqs, prev_hashes,
        // content_hashes, and clamped created_at.
        let kp = Keypair::generate();

        let seq_db = fresh_log_db();
        let sequential: Vec<LogEntry> = {
            let mut log = AppendLog::new(&seq_db);
            vec![
                append_note_at(&mut log, &kp, 1, 1_000),
                append_note_at(&mut log, &kp, 2, 1_000),
                append_note_at(&mut log, &kp, 3, 1_000),
            ]
        };

        let batch_db = fresh_log_db();
        let batched: Vec<LogEntry> = {
            let log = AppendLog::new(&batch_db);
            let mut batch = log.begin_batch().unwrap();
            let e1 = batch
                .append(SignedPayload::sign(Note(1), &kp), 1_000)
                .unwrap();
            let e2 = batch
                .append(SignedPayload::sign(Note(2), &kp), 1_000)
                .unwrap();
            let e3 = batch
                .append(SignedPayload::sign(Note(3), &kp), 1_000)
                .unwrap();
            batch.commit().unwrap();
            vec![e1, e2, e3]
        };

        for (s, b) in sequential.iter().zip(&batched) {
            assert_eq!(s.seq, b.seq);
            assert_eq!(s.prev_hash, b.prev_hash);
            assert_eq!(s.content_hash, b.content_hash);
            assert_eq!(s.created_at, b.created_at);
        }
        assert_eq!(AppendLog::new(&batch_db).verify_chain().unwrap(), 3);
    }

    #[test]
    fn batch_chains_onto_a_nonempty_tail_and_clamps() {
        // A batch opened over a non-empty log chains onto its tail, and a
        // backwards `now` is clamped up to the tail's created_at across the batch.
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let tail = {
            let mut log = AppendLog::new(&db);
            append_note_at(&mut log, &kp, 1, 2_000)
        };
        let log = AppendLog::new(&db);
        let mut batch = log.begin_batch().unwrap();
        let e2 = batch
            .append(SignedPayload::sign(Note(2), &kp), 900)
            .unwrap();
        let e3 = batch
            .append(SignedPayload::sign(Note(3), &kp), 900)
            .unwrap();
        batch.commit().unwrap();

        assert_eq!((e2.seq, e3.seq), (2, 3));
        assert_eq!(e2.prev_hash, tail.content_hash);
        assert_eq!(e3.prev_hash, e2.content_hash);
        // Clamped up to the tail's 2_000, not the injected 900.
        assert_eq!((e2.created_at, e3.created_at), (2_000, 2_000));
        assert_eq!(AppendLog::new(&db).verify_chain().unwrap(), 3);
    }

    #[test]
    fn a_mid_batch_failure_rolls_the_whole_batch_back() {
        // Append one good entry into a batch, then an entry whose signature does
        // not verify. The second `append` errors, the batch is dropped without a
        // commit, and nothing — not even the first, already-inserted entry — is
        // persisted.
        let db = fresh_log_db();
        let kp = Keypair::generate();
        {
            let log = AppendLog::new(&db);
            let mut batch = log.begin_batch().unwrap();
            batch
                .append(SignedPayload::sign(Note(1), &kp), NOW)
                .unwrap();

            let mut bad = SignedPayload::sign(Note(7), &kp);
            bad.payload = Note(8); // mutate after signing → signature invalid
            let err = batch.append(bad, NOW).unwrap_err();
            assert!(matches!(err, Error::InvalidSignature), "{err:?}");
            // `batch` dropped here without commit → rollback.
        }
        // The good entry that was inserted mid-batch was rolled back with it.
        assert!(AppendLog::new(&db).tail().unwrap().is_none());
    }

    #[test]
    fn a_dropped_batch_without_commit_persists_nothing() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        {
            let log = AppendLog::new(&db);
            let mut batch = log.begin_batch().unwrap();
            batch
                .append(SignedPayload::sign(Note(1), &kp), NOW)
                .unwrap();
            batch
                .append(SignedPayload::sign(Note(2), &kp), NOW)
                .unwrap();
            // No commit.
        }
        assert!(AppendLog::new(&db).tail().unwrap().is_none());
    }

    #[test]
    fn a_single_element_batch_matches_append() {
        let kp = Keypair::generate();

        let a_db = fresh_log_db();
        let via_append = {
            let mut log = AppendLog::new(&a_db);
            append_note_at(&mut log, &kp, 5, 1_234)
        };

        let b_db = fresh_log_db();
        let via_batch = {
            let log = AppendLog::new(&b_db);
            let mut batch = log.begin_batch().unwrap();
            let e = batch
                .append(SignedPayload::sign(Note(5), &kp), 1_234)
                .unwrap();
            batch.commit().unwrap();
            e
        };

        assert_eq!(via_append.seq, via_batch.seq);
        assert_eq!(via_append.prev_hash, via_batch.prev_hash);
        assert_eq!(via_append.content_hash, via_batch.content_hash);
        assert_eq!(via_append.created_at, via_batch.created_at);
    }

    #[test]
    fn reads_on_the_same_connection_see_uncommitted_batch_entries() {
        // The property the emergency writer relies on: while a batch is open,
        // a read through a separate AppendLog over the same Database observes
        // the entries appended into the batch but not yet committed.
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let log = AppendLog::new(&db);
        let mut batch = log.begin_batch().unwrap();
        let e1 = batch
            .append(SignedPayload::sign(Note(1), &kp), NOW)
            .unwrap();

        // A fresh handle over the same db sees the uncommitted entry.
        let seen = AppendLog::new(&db).tail().unwrap().expect("tail visible");
        assert_eq!(seen.seq, e1.seq);
        assert_eq!(seen.content_hash, e1.content_hash);

        batch.commit().unwrap();
    }

    #[test]
    fn admission_of_finds_entries_and_misses_unknowns() {
        let db = fresh_log_db();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&db);

        let e1 = append_note_at(&mut log, &kp, 10, 1_000);
        let e2 = append_note_at(&mut log, &kp, 20, 1_200);

        assert_eq!(
            log.admission_of(&e1.content_hash).unwrap(),
            Some((1, 1_000))
        );
        assert_eq!(
            log.admission_of(&e2.content_hash).unwrap(),
            Some((2, 1_200))
        );
        assert_eq!(
            log.admission_of(&Hash::of(b"never appended")).unwrap(),
            None
        );
    }
}
