//! The ledger snapshot kept between reads.
//!
//! [`LedgerSnapshot::derive`] is a left fold over the log, so a snapshot that
//! remembers the last entry it folded needs only the entries after that one.
//! [`LedgerCache`] holds such a snapshot. It answers what a fresh derivation of
//! the same log under the same station key would, short of a change made to the
//! database file beneath SQLite.

use std::cell::{Cell, RefCell};
use std::sync::Arc;

use rrn_crypto::keypair::PublicKey;
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry};

use crate::state::LedgerSnapshot;
use crate::Result;

/// A [`LedgerSnapshot`] that folds each log entry once.
///
/// A cache and nothing more: dropping it loses no data, and the next read
/// derives the ledger again from the log. Each [`Database`] handle that [keeps
/// caches](Database::keep_caches) has one of its own, which [`ledger`] reads
/// through.
#[derive(Default)]
pub struct LedgerCache {
    kept: RefCell<Option<Folded>>,
    entries_folded: Cell<u64>,
}

struct Folded {
    station: PublicKey,
    /// [`Database::data_version`] when the fold read the log. The log's own
    /// writers only append, so a change to an entry already folded can only come
    /// from another connection.
    data_version: i64,
    last: Option<LogEntry>,
    snapshot: Arc<LedgerSnapshot>,
}

impl LedgerCache {
    /// An empty cache. Its first read derives the whole log.
    pub fn new() -> Self {
        Self::default()
    }

    /// The ledger as `db`'s log stands now, under the `station` key pin.
    ///
    /// The handle is cheap to take. One still held when the log has grown makes
    /// the next read copy the whole snapshot, so drop it before appending and
    /// reading again.
    ///
    /// Inside an open transaction the log may hold entries that will be rolled
    /// back, so the answer is derived afresh and the cache is left alone.
    pub fn snapshot(&self, db: &Database, station: &PublicKey) -> Result<Arc<LedgerSnapshot>> {
        self.snapshot_to(db, station, u64::MAX)
    }

    fn snapshot_to(
        &self,
        db: &Database,
        station: &PublicKey,
        max_seq: u64,
    ) -> Result<Arc<LedgerSnapshot>> {
        let afresh =
            || LedgerSnapshot::derive_to(&AppendLog::new(db), max_seq, station).map(Arc::new);
        if db.in_transaction() {
            return afresh();
        }
        let data_version = db.data_version()?;
        // Out of the cache while it changes, so a fold that fails or unwinds
        // part-way leaves nothing behind.
        let kept = self
            .kept
            .take()
            .filter(|folded| folded.station == *station && folded.data_version == data_version)
            .filter(|folded| folded.last.as_ref().is_none_or(|last| last.seq <= max_seq));
        let resumed = kept.and_then(|mut folded| {
            matches!(self.advance(&mut folded, db, max_seq), Ok(true)).then_some(folded)
        });
        let folded = match resumed {
            Some(folded) => folded,
            None => {
                let mut folded = Folded {
                    station: *station,
                    data_version,
                    last: None,
                    snapshot: Arc::new(LedgerSnapshot::empty(station)),
                };
                self.advance(&mut folded, db, max_seq)?;
                folded
            }
        };
        // A commit by another connection between the version read and the log
        // read can leave old entries folded beside new ones. One query reads a
        // single view of the log, so a fresh derivation cannot.
        if db.data_version()? != data_version {
            return afresh();
        }
        let snapshot = Arc::clone(&folded.snapshot);
        *self.kept.borrow_mut() = Some(folded);
        Ok(snapshot)
    }

    fn position(&self) -> u64 {
        self.kept
            .borrow()
            .as_ref()
            .and_then(|folded| folded.last.as_ref())
            .map_or(0, |entry| entry.seq)
    }

    #[doc(hidden)]
    pub fn entries_folded(&self) -> u64 {
        self.entries_folded.get()
    }

    fn advance(&self, folded: &mut Folded, db: &Database, max_seq: u64) -> Result<bool> {
        // The last entry folded is read with what follows it. Over the whole log
        // that is one query, so both come from the same view of it.
        let from = folded.last.as_ref().map_or(1, |entry| entry.seq);
        let log = AppendLog::new(db);
        let mut entries: Box<dyn Iterator<Item = rrn_storage::Result<LogEntry>> + '_> =
            if max_seq == u64::MAX {
                Box::new(log.iter_from(from))
            } else {
                Box::new(entries_between(log, from, max_seq))
            };
        if let Some(last) = &folded.last {
            match entries.next().transpose()? {
                // The whole entry: a sequence number does not name one, and
                // the content hash covers neither signer nor admission time.
                Some(entry) if entry == *last => {}
                _ => return Ok(false),
            }
        }
        for entry in entries {
            let entry = entry?;
            Arc::make_mut(&mut folded.snapshot).apply(&entry, &folded.station)?;
            self.entries_folded.set(self.entries_folded.get() + 1);
            folded.last = Some(entry);
        }
        Ok(true)
    }
}

const PAGE: u32 = 4096;

fn entries_between(
    log: AppendLog<'_>,
    from: u64,
    to: u64,
) -> impl Iterator<Item = rrn_storage::Result<LogEntry>> + '_ {
    let mut next = Some(from);
    std::iter::from_fn(move || {
        let page = log.range(next?, to, PAGE);
        next = match &page {
            Ok(entries) if entries.len() == PAGE as usize => {
                entries.last().and_then(|entry| entry.seq.checked_add(1))
            }
            _ => None,
        };
        match page {
            Ok(entries) if entries.is_empty() => None,
            Ok(entries) => Some(entries.into_iter().map(Ok).collect()),
            Err(e) => Some(vec![Err(e)]),
        }
    })
    .flatten()
}

/// The ledger as `db`'s log stands now, under the `station` key pin: from the
/// handle's [`LedgerCache`] when it keeps caches, derived afresh when it does
/// not.
pub fn ledger(db: &Database, station: &PublicKey) -> Result<Arc<LedgerSnapshot>> {
    db.with_cache(|cache: &mut LedgerCache| cache.snapshot(db, station))
        .unwrap_or_else(|| LedgerSnapshot::derive(&AppendLog::new(db), station).map(Arc::new))
}

const PREFIXES: usize = 2;

#[derive(Default)]
struct PrefixCaches(Vec<LedgerCache>);

impl PrefixCaches {
    fn take(&mut self, max_seq: u64) -> LedgerCache {
        let behind = self
            .0
            .iter()
            .enumerate()
            .filter(|(_, cache)| cache.position() <= max_seq)
            .max_by_key(|(_, cache)| cache.position())
            .map(|(i, _)| i);
        match behind {
            Some(i) => self.0.remove(i),
            None if self.0.len() < PREFIXES => LedgerCache::new(),
            None => self.0.remove(0),
        }
    }
}

/// The ledger as it stood after log position `max_seq`, under the `station` key
/// pin. A handle that keeps caches folds it forward from an earlier position it
/// was asked for, so positions asked for in rising order cost one replay between
/// them.
pub fn ledger_to(db: &Database, station: &PublicKey, max_seq: u64) -> Result<Arc<LedgerSnapshot>> {
    db.with_cache(|caches: &mut PrefixCaches| {
        let cache = caches.take(max_seq);
        let snapshot = cache.snapshot_to(db, station, max_seq);
        caches.0.push(cache);
        snapshot
    })
    .unwrap_or_else(|| {
        LedgerSnapshot::derive_to(&AppendLog::new(db), max_seq, station).map(Arc::new)
    })
}
