//! SQLite connection management.
//!
//! [`Database`] wraps a single [`rusqlite::Connection`] configured for our
//! access pattern: WAL journaling (concurrent readers alongside one writer,
//! crash-safe), enforced foreign keys (off by default in SQLite — it must be
//! turned on for every connection), and temporary tables and indices kept in
//! memory, so sorts and `VACUUM` never spill plaintext into a temp file outside
//! the data directory.
//!
//! Every operation is traced at `trace` level so a full session can be replayed
//! from logs when debugging.

use std::any::{Any, TypeId};
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;

use rusqlite::Connection;

use crate::Result;

/// A handle to the local SQLite database.
///
/// Owns one connection. `Connection` is `!Sync`, so `Database` inherits that:
/// it must not be shared across threads without external synchronization. This
/// is the intended single-writer model for Phase 0.
pub struct Database {
    conn: Connection,
    /// One value per type of cache, once the handle [keeps
    /// them](Database::keep_caches).
    caches: Option<RefCell<HashMap<TypeId, Box<dyn Any + Send>>>>,
}

impl Database {
    /// Opens (creating if absent) the database file at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        tracing::trace!(path = %path.display(), "opening database");
        let conn = Connection::open(path)?;
        Self::from_conn(conn)
    }

    /// Opens a private, in-memory database — used by tests and ephemeral state.
    ///
    /// Note: SQLite ignores WAL mode for in-memory databases (journaling stays
    /// `memory`); `foreign_keys` is still honored.
    pub fn open_in_memory() -> Result<Self> {
        tracing::trace!("opening in-memory database");
        let conn = Connection::open_in_memory()?;
        Self::from_conn(conn)
    }

    /// Applies the standard PRAGMA configuration to a freshly opened connection.
    fn from_conn(conn: Connection) -> Result<Self> {
        tracing::trace!(
            "configuring connection: journal_mode=WAL, foreign_keys=ON, temp_store=MEMORY"
        );
        // `foreign_keys` and `temp_store` are connection-level settings — they
        // must be set on every connection, not just at create time.
        conn.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA temp_store = MEMORY;",
        )?;
        Ok(Self { conn, caches: None })
    }

    /// Keeps what readers derive from the log with this handle, so that a later
    /// read folds only the entries appended since. A handle that is not asked to
    /// derives everything afresh on each read, with the same answers.
    ///
    /// The caches see appends through this handle and commits by other
    /// connections. They do not see this connection rewriting a row it has
    /// already appended, which no writer here does.
    pub fn keep_caches(&mut self) {
        self.caches.get_or_insert_default();
    }

    /// Lends this handle's `T` to `f`, making it on first use. `None`, with `f`
    /// not run, when the handle keeps no caches.
    pub fn with_cache<T, R>(&self, f: impl FnOnce(&mut T) -> R) -> Option<R>
    where
        T: Any + Default + Send,
    {
        let caches = self.caches.as_ref()?;
        // Out of the map while `f` runs, so `f` may use the other caches, and one
        // that unwinds part-way is dropped.
        let kept = caches.borrow_mut().remove(&TypeId::of::<T>());
        let mut cache = kept
            .and_then(|cache| cache.downcast::<T>().ok())
            .unwrap_or_default();
        let out = f(&mut cache);
        caches.borrow_mut().insert(TypeId::of::<T>(), cache);
        Some(out)
    }

    /// Borrows the underlying connection for query execution by sibling modules.
    ///
    /// Transactions are opened from a shared borrow too, with rusqlite's
    /// unchecked forms.
    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Whether a transaction is open on this connection, so that a read here can
    /// see rows that may yet be rolled back.
    pub fn in_transaction(&self) -> bool {
        !self.conn.is_autocommit()
    }

    /// A number that changes when another connection has committed to the
    /// database since this one last asked. This connection's own writes leave it
    /// alone.
    pub fn data_version(&self) -> Result<i64> {
        let version = self
            .conn
            .query_row("PRAGMA data_version", [], |row| row.get(0))?;
        Ok(version)
    }

    /// Returns the active journal mode (e.g. `"wal"` for file DBs, `"memory"`
    /// for in-memory). Primarily for verifying configuration in tests.
    pub fn journal_mode(&self) -> Result<String> {
        let mode = self
            .conn
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?;
        Ok(mode)
    }

    /// Returns whether foreign-key enforcement is enabled on this connection.
    pub fn foreign_keys(&self) -> Result<bool> {
        let on = self
            .conn
            .query_row("PRAGMA foreign_keys", [], |row| row.get::<_, bool>(0))?;
        Ok(on)
    }

    /// Returns the connection's `temp_store` setting (`2` is `MEMORY`).
    pub fn temp_store(&self) -> Result<i64> {
        let mode = self
            .conn
            .query_row("PRAGMA temp_store", [], |row| row.get::<_, i64>(0))?;
        Ok(mode)
    }
}

/// Writes a consistent snapshot of the database at `src` to a fresh file at
/// `dest`, using SQLite's `VACUUM INTO`.
///
/// This is safe to run against a *live* database — including one a running
/// station holds open — because the database is in WAL mode: `VACUUM INTO`
/// reads from a separate connection at a single consistent point and never
/// takes the writer's lock, so no daemon downtime is required. The snapshot it
/// produces is a single defragmented file with no `-wal`/`-shm` sidecars, which
/// is exactly what a backup wants to carry.
///
/// `dest` must not already exist (`VACUUM INTO` refuses to overwrite).
pub fn snapshot_to(src: &Path, dest: &Path) -> Result<()> {
    tracing::trace!(
        src = %src.display(),
        dest = %dest.display(),
        "snapshotting database via VACUUM INTO"
    );
    let conn = snapshot_source(src)?;
    conn.execute("VACUUM INTO ?1", [dest.to_string_lossy().as_ref()])?;
    Ok(())
}

/// The connection [`snapshot_to`] reads through. A plain connection, not
/// `Database::open`: opening through `from_conn` would re-assert
/// `journal_mode = WAL`, a write against a file another process may hold.
fn snapshot_source(src: &Path) -> Result<Connection> {
    let conn = Connection::open(src)?;
    conn.execute_batch("PRAGMA temp_store = MEMORY;")?;
    Ok(conn)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_in_memory_succeeds() {
        assert!(Database::open_in_memory().is_ok());
    }

    #[test]
    fn in_memory_enforces_foreign_keys() {
        let db = Database::open_in_memory().unwrap();
        assert!(db.foreign_keys().unwrap(), "foreign_keys must be ON");
        // In-memory databases ignore WAL and report `memory`.
        assert_eq!(db.journal_mode().unwrap(), "memory");
    }

    #[test]
    fn file_db_uses_wal_and_foreign_keys() {
        let dir = std::env::temp_dir().join(format!("rrn-storage-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("test.db");
        let db = Database::open(&path).unwrap();
        assert_eq!(db.journal_mode().unwrap(), "wal");
        assert!(db.foreign_keys().unwrap());
        drop(db);
        // WAL leaves -wal/-shm sidecar files; clean the whole dir.
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn temp_store_is_memory() {
        let dir = std::env::temp_dir().join(format!("rrn-storage-temp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Database::open(&dir.join("test.db")).unwrap();
        assert_eq!(db.temp_store().unwrap(), 2, "temp_store must be MEMORY");
        drop(db);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn snapshot_reads_with_temp_store_in_memory() {
        let dir = std::env::temp_dir().join(format!("rrn-storage-snaptemp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("live.db");
        drop(Database::open(&src).unwrap());
        let conn = snapshot_source(&src).unwrap();
        let mode: i64 = conn
            .query_row("PRAGMA temp_store", [], |row| row.get(0))
            .unwrap();
        drop(conn);
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(
            mode, 2,
            "the snapshot connection's temp_store must be MEMORY"
        );
    }

    #[test]
    fn snapshot_copies_data_to_a_standalone_file() {
        let dir = std::env::temp_dir().join(format!("rrn-storage-snap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("live.db");

        // Seed the source with a row, keeping the connection open so the
        // snapshot is taken against a still-live WAL database.
        let db = Database::open(&src).unwrap();
        db.conn()
            .execute_batch("CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('kept');")
            .unwrap();

        let dest = dir.join("snapshot.db");
        snapshot_to(&src, &dest).unwrap();
        assert!(dest.exists(), "snapshot file must be written");

        // The snapshot is a standalone file: no WAL sidecars, and it carries the
        // committed row when reopened on its own.
        assert!(!dir.join("snapshot.db-wal").exists());
        let copy = Database::open(&dest).unwrap();
        let v: String = copy
            .conn()
            .query_row("SELECT v FROM t", [], |row| row.get(0))
            .unwrap();
        assert_eq!(v, "kept");

        drop(db);
        drop(copy);
        std::fs::remove_dir_all(&dir).ok();
    }
}
