//! Schema migrations.
//!
//! Migrations are embedded SQL files applied in version order. Each is run once,
//! inside a transaction, and recorded in the `_migrations` table together with a
//! Blake3 checksum of the SQL text. Re-running is a no-op: already-applied
//! versions are skipped. Migrations are immutable once shipped — fixing a
//! mistake means writing a new migration, never editing an old one.

use std::time::{SystemTime, UNIX_EPOCH};

use rrn_crypto::hash::Hash;
use rusqlite::OptionalExtension;

use crate::db::Database;
use crate::{Error, Result};

/// One embedded migration: a version number and its SQL text.
struct Migration {
    version: i64,
    name: &'static str,
    sql: &'static str,
}

/// All migrations, in ascending version order. Append new entries; never modify
/// or reorder existing ones.
const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial",
        sql: include_str!("../migrations/0001_initial.sql"),
    },
    Migration {
        version: 2,
        name: "reputation_snapshots",
        sql: include_str!("../migrations/0002_reputation_snapshots.sql"),
    },
    Migration {
        version: 3,
        name: "listings_index",
        sql: include_str!("../migrations/0003_listings_index.sql"),
    },
    Migration {
        version: 4,
        name: "log_content_hash_index",
        sql: include_str!("../migrations/0004_log_content_hash_index.sql"),
    },
    Migration {
        version: 5,
        name: "outbox_entries",
        sql: include_str!("../migrations/0005_outbox_entries.sql"),
    },
    Migration {
        version: 6,
        name: "dtn_station_state",
        sql: include_str!("../migrations/0006_dtn_station_state.sql"),
    },
    Migration {
        version: 7,
        name: "receipt_deliveries",
        sql: include_str!("../migrations/0007_receipt_deliveries.sql"),
    },
    Migration {
        version: 8,
        name: "dtn_pushes",
        sql: include_str!("../migrations/0008_dtn_pushes.sql"),
    },
    Migration {
        version: 9,
        name: "wallet_meta",
        sql: include_str!("../migrations/0009_wallet_meta.sql"),
    },
    Migration {
        version: 10,
        name: "retire_ledger_balances",
        sql: include_str!("../migrations/0010_retire_ledger_balances.sql"),
    },
    Migration {
        version: 11,
        name: "receipt_deliveries_per_author",
        sql: include_str!("../migrations/0011_receipt_deliveries_per_author.sql"),
    },
    Migration {
        version: 12,
        name: "outbox_transient_refusals",
        sql: include_str!("../migrations/0012_outbox_transient_refusals.sql"),
    },
    Migration {
        version: 13,
        name: "receipt_deliveries_by_receipt",
        sql: include_str!("../migrations/0013_receipt_deliveries_by_receipt.sql"),
    },
    Migration {
        version: 14,
        name: "receipt_owners",
        sql: include_str!("../migrations/0014_receipt_owners.sql"),
    },
    Migration {
        version: 15,
        name: "push_record_hashes",
        sql: include_str!("../migrations/0015_push_record_hashes.sql"),
    },
    Migration {
        version: 16,
        name: "measures_and_the_activation_second",
        sql: include_str!("../migrations/0016_measures_and_the_activation_second.sql"),
    },
    Migration {
        version: 17,
        name: "ended_keys_off_the_market",
        sql: include_str!("../migrations/0017_ended_keys_off_the_market.sql"),
    },
    Migration {
        version: 18,
        name: "proposal_close",
        sql: include_str!("../migrations/0018_proposal_close.sql"),
    },
    Migration {
        version: 19,
        name: "stock_as_last_stated",
        sql: include_str!("../migrations/0019_stock_as_last_stated.sql"),
    },
];

/// The newest schema version this build has.
pub fn newest_known() -> i64 {
    MIGRATIONS.last().map_or(0, |m| m.version)
}

/// The newest schema version `db` records.
pub fn recorded_version(db: &Database) -> Result<i64> {
    let version: Option<i64> =
        db.conn()
            .query_row("SELECT MAX(version) FROM _migrations", [], |row| row.get(0))?;
    Ok(version.unwrap_or(0))
}

/// Applies every migration that has not yet been recorded, in order.
///
/// Idempotent: a second call with no new migrations does nothing. Each migration
/// runs in its own transaction, so a failure leaves the database at the last
/// fully-applied version rather than half-migrated. A database that records a
/// later version than this build's is refused with [`Error::NewerBuild`] and
/// left as it was.
pub fn run(db: &Database) -> Result<()> {
    run_through(db, i64::MAX)
}

/// Applies every unrecorded migration whose version is at most `max_version`.
/// [`run`] is this with no bound; tests use a bound to stage data under an
/// older schema before a later migration rewrites it.
pub(crate) fn run_through(db: &Database, max_version: i64) -> Result<()> {
    let conn = db.conn();
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS _migrations (
            version    INTEGER PRIMARY KEY,
            applied_at INTEGER NOT NULL,
            checksum   BLOB NOT NULL
        ) STRICT;",
    )?;

    let (found, known) = (recorded_version(db)?, newest_known());
    if found > known {
        return Err(Error::NewerBuild { found, known });
    }

    for m in MIGRATIONS.iter().take_while(|m| m.version <= max_version) {
        let already: Option<i64> = conn
            .query_row(
                "SELECT version FROM _migrations WHERE version = ?1",
                [m.version],
                |row| row.get(0),
            )
            .optional()?;
        if already.is_some() {
            tracing::trace!(
                version = m.version,
                name = m.name,
                "migration already applied"
            );
            continue;
        }

        let tx = conn.unchecked_transaction()?;
        tx.execute_batch(m.sql)?;
        let checksum = Hash::of(m.sql.as_bytes());
        tx.execute(
            "INSERT INTO _migrations (version, applied_at, checksum) VALUES (?1, ?2, ?3)",
            rusqlite::params![m.version, now(), checksum.to_bytes().as_slice()],
        )?;
        tx.commit()?;
        tracing::info!(version = m.version, name = m.name, "applied migration");
    }
    Ok(())
}

/// Current Unix time in seconds. Migrations are operational (not ledger) code,
/// so reading the system clock here is appropriate; before the epoch is
/// impossible in practice and saturates to 0.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Names of objects created by migration 0001 (excludes the internal
    /// `_migrations` bookkeeping table and SQLite's own `sqlite_*` objects).
    fn schema_objects(db: &Database) -> (BTreeSet<String>, BTreeSet<String>) {
        let conn = db.conn();
        let collect = |kind: &str| -> BTreeSet<String> {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT name FROM sqlite_master WHERE type = '{kind}' \
                     AND name NOT LIKE 'sqlite_%' AND name != '_migrations' ORDER BY name"
                ))
                .unwrap();
            stmt.query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        };
        (collect("table"), collect("index"))
    }

    #[test]
    fn creates_expected_tables_and_indexes() {
        let db = Database::open_in_memory().unwrap();
        run(&db).unwrap();
        let (tables, indexes) = schema_objects(&db);

        let expected_tables: BTreeSet<String> = [
            "attestations",
            "balances",
            "dtn_pushes",
            "identities",
            "issued_receipts",
            "kv",
            "listings_index",
            "log_entries",
            "outbox_entries",
            "outbox_forks",
            "receipt_deliveries",
            "reputation_snapshots",
            "seen_outbox_entries",
            "seen_outbox_heads",
            "transactions",
            "wallet_meta",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(tables, expected_tables);

        let expected_indexes: BTreeSet<String> = [
            "dtn_pushes_pending",
            "idx_attestations_signer",
            "idx_log_entries_content_hash",
            "idx_outbox_pending",
            "idx_outbox_record",
            "idx_transactions_receiver",
            "idx_transactions_sender",
            "idx_transactions_state",
            "receipt_deliveries_author_pending",
            "receipt_deliveries_by_receipt",
            "listings_index_browse",
            "listings_index_expiry",
            "listings_index_provider",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(indexes, expected_indexes);
    }

    #[test]
    fn rerun_is_a_noop() {
        let db = Database::open_in_memory().unwrap();
        run(&db).unwrap();
        let count_applied = |db: &Database| -> i64 {
            db.conn()
                .query_row("SELECT COUNT(*) FROM _migrations", [], |r| r.get(0))
                .unwrap()
        };
        assert_eq!(count_applied(&db), MIGRATIONS.len() as i64);

        // A second run records nothing new.
        run(&db).unwrap();
        assert_eq!(count_applied(&db), MIGRATIONS.len() as i64);
    }

    #[test]
    fn a_database_a_newer_build_wrote_is_refused_untouched() {
        let db = Database::open_in_memory().unwrap();
        run_through(&db, 14).unwrap();
        db.conn()
            .execute(
                "INSERT INTO _migrations (version, applied_at, checksum) VALUES (999, 0, x'')",
                [],
            )
            .unwrap();
        let refusal = run(&db).unwrap_err().to_string();
        assert!(refusal.contains("newer build"), "{refusal}");
        assert!(refusal.contains("999"), "{refusal}");
        let migration_15: i64 = db
            .conn()
            .query_row(
                "SELECT COUNT(*) FROM _migrations WHERE version = 15",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(migration_15, 0, "a refused database is not migrated");
    }

    #[test]
    fn schema_matches_golden() {
        let db = Database::open_in_memory().unwrap();
        run(&db).unwrap();

        // The CREATE statements SQLite actually stored, each collapsed to a
        // single whitespace-normalized line, one per line, tables before
        // indexes (type DESC) then by name. Compared against a committed golden
        // file so any unintended schema drift trips this test.
        let actual = dump_schema(&db);
        let golden = include_str!("../tests/schema.golden.sql").trim();
        assert_eq!(
            actual.trim(),
            golden,
            "schema drifted from tests/schema.golden.sql; regenerate it from this output"
        );
    }

    #[test]
    fn an_unsealed_push_still_waiting_is_dropped() {
        let db = Database::open_in_memory().unwrap();
        run_through(&db, 14).unwrap();
        // A plain bundle starts with a CBOR map, a sealed delivery with 0x01.
        for (id, bundle, answer) in [
            (1, [0xa3_u8], None),
            (2, [0xa3], Some([2_u8])),
            (3, [0x01], None),
        ] {
            db.conn()
                .execute(
                    "INSERT INTO dtn_pushes \
                     (push_id, peer, bundle, record_hashes, priority, queued_at, receipt) \
                     VALUES (?1, 'p', ?2, x'', 0, 0, ?3)",
                    rusqlite::params![[id as u8; 32], bundle, answer],
                )
                .unwrap();
        }
        run(&db).unwrap();
        let mut left = db
            .conn()
            .prepare("SELECT push_id FROM dtn_pushes ORDER BY push_id")
            .unwrap();
        let left: Vec<Vec<u8>> = left
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(left, [vec![2; 32], vec![3; 32]]);
    }

    /// Regenerates `tests/schema.golden.sql` from the live schema. Run with
    /// `cargo test -p rrn-storage regenerate_golden -- --ignored` after an
    /// intentional schema change, then review the diff.
    #[test]
    #[ignore = "writes a source-tree file; run manually to refresh the golden"]
    fn regenerate_golden() {
        let db = Database::open_in_memory().unwrap();
        run(&db).unwrap();
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/schema.golden.sql");
        std::fs::write(path, format!("{}\n", dump_schema(&db))).unwrap();
    }

    /// Renders the live schema as normalized CREATE statements, one per line.
    fn dump_schema(db: &Database) -> String {
        let conn = db.conn();
        let mut stmt = conn
            .prepare(
                "SELECT sql FROM sqlite_master \
                 WHERE sql IS NOT NULL AND name NOT LIKE 'sqlite_%' AND name != '_migrations' \
                 ORDER BY type DESC, name",
            )
            .unwrap();
        stmt.query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|r| r.unwrap().split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join("\n")
    }
}
