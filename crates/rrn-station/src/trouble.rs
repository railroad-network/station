//! What is wrong with the machine the station runs on, in the words `status`,
//! the start-up log and a failed start print.

use std::path::Path;

use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::clock::utc;
use crate::rpc_envelope::TIMESTAMP_SKEW_SECS;

const MIB: u64 = 1024 * 1024;

/// Free room under which `status` says the disk is nearly full.
pub const LITTLE_ROOM_BYTES: u64 = 256 * MIB;

/// The warning while a restore still holds members out.
pub const RESTORE_NOT_REVIEWED: &str =
    "restored from a backup and not yet reviewed: members are refused until you run `station \
     restore-review` and confirm it.";

/// The warnings that hold now, for a station whose ledger is `db`, kept in
/// `ledger_dir`. A ledger that cannot be read has no newest record to compare
/// with.
pub fn standing(db: &Database, now: i64, ledger_dir: &Path) -> Vec<String> {
    let newest = AppendLog::new(db).tail().ok().flatten();
    [
        newest.and_then(|entry| clock_behind_newest_record(now, entry.created_at)),
        free_bytes(ledger_dir).and_then(|free| little_room(free, ledger_dir)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

fn clock_behind_newest_record(now: i64, newest_record: i64) -> Option<String> {
    if newest_record.saturating_sub(now) <= TIMESTAMP_SKEW_SECS {
        return None;
    }
    let (now, newest) = (utc(now), utc(newest_record));
    Some(format!(
        "station clock {now} is behind the newest record, dated {newest}. If the clock is wrong, \
         set it: until then phones with the right time are refused. If it is right, that record \
         was written while the clock was ahead, and what is recorded before {newest} is dated \
         {newest}, so its waiting times run from then."
    ))
}

fn little_room(free: u64, ledger_dir: &Path) -> Option<String> {
    (free < LITTLE_ROOM_BYTES).then(|| {
        format!(
            "only {} MiB free for the ledger in {}. Free some room: when it runs out, members are \
             refused and the station cannot start.",
            free / MIB,
            ledger_dir.display()
        )
    })
}

/// The warning for a write that failed at `at` for lack of room.
pub fn failed_write(at: i64) -> String {
    format!(
        "a write failed for lack of disk space at {}, and what asked for it was refused. Free \
         some room, then restart the station to clear this line.",
        utc(at)
    )
}

/// Whether `error` is a write that found no room, as the system or SQLite words
/// it.
pub fn is_out_of_room(error: &str) -> bool {
    [
        "No space left on device",
        "quota exceeded",
        "database or disk is full",
    ]
    .iter()
    .any(|words| error.contains(words))
}

/// A failed start, saying first that it is the disk when it is. SQLite reports a
/// full disk in more than one way, so a volume with under 1 MiB left counts
/// whatever the error says.
pub fn blame_the_disk(error: anyhow::Error, ledger_dir: &Path) -> anyhow::Error {
    let full = is_out_of_room(&format!("{error:#}"))
        || free_bytes(ledger_dir).is_some_and(|free| free < MIB);
    if !full {
        return error;
    }
    error.context(format!(
        "the disk is full, so the station cannot start. Free some room on the volume holding {} \
         and start it again",
        ledger_dir.display()
    ))
}

// The two counts are narrower than 64 bits on some systems.
#[allow(clippy::unnecessary_cast)]
fn free_bytes(dir: &Path) -> Option<u64> {
    let volume = nix::sys::statvfs::statvfs(dir).ok()?;
    Some((volume.blocks_available() as u64).saturating_mul(volume.fragment_size() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn little_room_is_said_below_the_line_only() {
        let dir = Path::new("/var/lib/rrn");
        assert_eq!(little_room(LITTLE_ROOM_BYTES, dir), None);
        let said = little_room(40 * MIB, dir).unwrap();
        assert!(said.contains("40 MiB free"), "{said}");
    }

    #[test]
    fn a_start_that_failed_for_lack_of_room_says_so_first() {
        let dir = tempfile::tempdir().unwrap();
        let cause = anyhow::anyhow!("No space left on device (os error 28)").context("open wallet");
        let said = format!("{:#}", blame_the_disk(cause, dir.path()));
        assert!(said.starts_with("the disk is full"), "{said}");

        let other = anyhow::anyhow!("wrong passphrase");
        let said = format!("{:#}", blame_the_disk(other, dir.path()));
        assert_eq!(said, "wrong passphrase");
    }
}
