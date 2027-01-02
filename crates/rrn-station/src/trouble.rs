//! What is wrong with the machine the station runs on, in the words `status`,
//! the start-up log and a failed start print.

use std::path::{Path, PathBuf};

use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::clock::utc;
use crate::config::StationRole;
use crate::rpc_envelope::TIMESTAMP_SKEW_SECS;

const MIB: u64 = 1024 * 1024;

/// Free room under which `status` says the disk is nearly full.
pub const LITTLE_ROOM_BYTES: u64 = 256 * MIB;

/// Free room under which a volume can be why a start failed. A full APFS volume
/// still reports a MiB or two.
const NEARLY_FULL_BYTES: u64 = 4 * MIB;

/// The warning while a restore still holds members out.
pub const RESTORE_NOT_REVIEWED: &str =
    "restored from a backup and not yet reviewed: members are refused until you run `station \
     restore-review` and confirm it.";

/// The warnings that hold now, for a station whose ledger is `db`. `dirs` are
/// the directories whose volumes it writes to; under the encrypted profile the
/// ledger's container has a size of its own inside the volume that holds it. A
/// ledger that cannot be read has no newest record to compare with.
pub fn standing(db: &Database, now: i64, role: StationRole, dirs: &[PathBuf]) -> Vec<String> {
    let newest = AppendLog::new(db).tail().ok().flatten();
    [
        newest.and_then(|entry| clock_behind_newest_record(now, entry.created_at, role)),
        tightest(dirs).and_then(|(free, dir)| little_room(free, dir)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The station cannot tell a slow clock from a record written while the clock
/// was fast, so the warning says what each means. A replica times nothing by its
/// records.
fn clock_behind_newest_record(now: i64, newest_record: i64, role: StationRole) -> Option<String> {
    if newest_record.saturating_sub(now) <= TIMESTAMP_SKEW_SECS {
        return None;
    }
    let (now, newest) = (utc(now), utc(newest_record));
    let behind = format!("station clock {now} is behind the newest record, dated {newest}.");
    Some(if role.admits() {
        format!(
            "{behind} If the clock is wrong, set it: until then phones with the right time are \
             refused. If it is right, that record was written while the clock was ahead: what is \
             recorded before {newest} is dated {newest}, so waiting times run from then, and a \
             vote or jury ruling due before then is already closed."
        )
    } else {
        format!("{behind} If the clock is wrong, set it: until then phones with the right time are refused.")
    })
}

fn little_room(free: u64, ledger_dir: &Path) -> Option<String> {
    (free < LITTLE_ROOM_BYTES).then(|| {
        format!(
            "only {} MiB free on the volume holding {}. Free some room: when it runs out, members \
             are refused and the station cannot start.",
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

/// A failed start, saying first that it is the disk when it is.
pub fn blame_the_disk(error: anyhow::Error, dirs: &[PathBuf]) -> anyhow::Error {
    let full = tightest(dirs)
        .filter(|(free, _)| *free < NEARLY_FULL_BYTES)
        .map(|(_, dir)| dir);
    let Some(dir) = at_fault(&format!("{error:#}"), full, dirs.last()) else {
        return error;
    };
    let dir = dir.display();
    error.context(format!(
        "the disk is full, so the station cannot start. Free some room on the volume holding \
         {dir} and start it again"
    ))
}

/// The directory whose full volume stopped a start that failed with `error`.
/// `full` is nearly full, which alone proves nothing: a station starts on far
/// less than it needs to run, and can fail there for any other reason.
fn at_fault<'a>(
    error: &str,
    full: Option<&'a PathBuf>,
    ledger: Option<&'a PathBuf>,
) -> Option<&'a PathBuf> {
    if is_out_of_room(error) {
        return full.or(ledger);
    }
    // SQLite reports a full volume in these words too.
    ["unable to open database file", "disk I/O error"]
        .iter()
        .any(|words| error.contains(words))
        .then_some(full)
        .flatten()
}

/// The directory in `dirs` with the least free room on its volume.
fn tightest(dirs: &[PathBuf]) -> Option<(u64, &PathBuf)> {
    dirs.iter()
        .filter_map(|dir| Some((free_bytes(dir)?, dir)))
        .min_by_key(|(free, _)| *free)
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
    fn a_failed_start_is_blamed_on_the_disk_only_when_it_can_be() {
        let ledger = PathBuf::from("/ledger");
        let blamed = |error, full| at_fault(error, full, Some(&ledger)).is_some();

        assert!(blamed("No space left on device (os error 28)", None));
        assert!(blamed(
            "sqlite: unable to open database file",
            Some(&ledger)
        ));
        assert!(blamed("sqlite: disk I/O error", Some(&ledger)));
        assert!(!blamed("sqlite: disk I/O error", None));
        assert!(!blamed("wrong passphrase", Some(&ledger)));
        assert!(!blamed(
            "another station process is using it",
            Some(&ledger)
        ));
    }
}
