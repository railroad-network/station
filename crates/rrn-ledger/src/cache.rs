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
        if db.in_transaction() {
            return LedgerSnapshot::derive(&AppendLog::new(db), station).map(Arc::new);
        }
        let data_version = db.data_version()?;
        // Out of the cache while it changes, so a fold that fails or unwinds
        // part-way leaves nothing behind.
        let kept = self
            .kept
            .take()
            .filter(|folded| folded.station == *station && folded.data_version == data_version);
        let resumed = kept.and_then(|mut folded| {
            matches!(self.advance(&mut folded, db), Ok(true)).then_some(folded)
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
                self.advance(&mut folded, db)?;
                folded
            }
        };
        // A commit by another connection between the version read and the log
        // read can leave old entries folded beside new ones. One query reads a
        // single view of the log, so a fresh derivation cannot.
        if db.data_version()? != data_version {
            return LedgerSnapshot::derive(&AppendLog::new(db), station).map(Arc::new);
        }
        let snapshot = Arc::clone(&folded.snapshot);
        *self.kept.borrow_mut() = Some(folded);
        Ok(snapshot)
    }

    #[doc(hidden)]
    pub fn entries_folded(&self) -> u64 {
        self.entries_folded.get()
    }

    /// Folds the entries after `folded.last`. `false`, with nothing folded,
    /// when that entry is no longer where it was.
    fn advance(&self, folded: &mut Folded, db: &Database) -> Result<bool> {
        // One query reads the last entry and everything after it, so both come
        // from the same view of the log.
        let from = folded.last.as_ref().map_or(1, |entry| entry.seq);
        let mut entries = AppendLog::new(db).iter_from(from);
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

/// The ledger as `db`'s log stands now, under the `station` key pin: from the
/// handle's [`LedgerCache`] when it keeps caches, derived afresh when it does
/// not.
pub fn ledger(db: &Database, station: &PublicKey) -> Result<Arc<LedgerSnapshot>> {
    db.with_cache(|cache: &mut LedgerCache| cache.snapshot(db, station))
        .unwrap_or_else(|| LedgerSnapshot::derive(&AppendLog::new(db), station).map(Arc::new))
}
