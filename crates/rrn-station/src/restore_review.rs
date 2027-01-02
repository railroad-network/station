//! What the operator reviews after a restore (ADR-0016). A backup does not hold
//! what happened after it was taken, so a key unpaired or ended since then can
//! act again. While [`RESTORE_REVIEW_FILE`] is present the station refuses
//! members' phones and carried deliveries; the operator reads the list, ends
//! what has to be ended again, and removes the file with [`confirm`].

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use rrn_crypto::serialize::from_canonical_bytes;
use rrn_governance::charter::root_founder_charter;
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::enrollment::{EnrollmentRecord, ENROLLMENT_KIND};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::clock::utc;
use crate::enrollment_view::{ended, Ending};
use crate::paired::PairedMobiles;
use crate::station::DB_FILE;

/// Present from a restore until the operator confirms who can act.
pub const RESTORE_REVIEW_FILE: &str = "restore_review.json";

/// How far past the backup's time a device's own clock may put its last request.
const DEVICE_CLOCK_SLACK_SECS: i64 = 600;

#[derive(Serialize, Deserialize)]
struct Review {
    station: String,
    backup_taken_at: Option<i64>,
    newest_record_at: Option<i64>,
    shut_out_before: BTreeMap<String, ShutOut>,
}

#[derive(Default, Serialize, Deserialize)]
struct ShutOut {
    unpaired: bool,
    ended: Option<Ending>,
}

impl ShutOut {
    fn merge(&mut self, other: ShutOut) {
        self.unpaired |= other.unpaired;
        self.ended = other.ended.or(self.ended);
    }
}

struct ActingKey {
    founder: bool,
    ended: bool,
    paired: bool,
    last_seen: Option<i64>,
}

/// Whether a restore into `state_dir` still awaits the operator's review. A
/// directory that cannot be looked into counts as awaiting it.
pub fn is_pending(state_dir: &Path) -> bool {
    !matches!(state_dir.join(RESTORE_REVIEW_FILE).try_exists(), Ok(false))
}

/// The review file for a restore of the files in `staging` over `dest`. Call it
/// before anything in `dest` is replaced: it reads what `dest` had shut out.
pub(crate) fn prepare(
    dest: &Path,
    staging: &Path,
    station: Address,
    backup_taken_at: Option<i64>,
) -> Result<Vec<u8>> {
    let db = Database::open(&staging.join(DB_FILE)).context("open the restored ledger")?;
    let newest_record_at = AppendLog::new(&db).tail()?.map(|entry| entry.created_at);

    let mut review = Review {
        station: station.to_string(),
        backup_taken_at,
        newest_record_at,
        shut_out_before: BTreeMap::new(),
    };
    match load(dest) {
        Ok(Some(earlier)) => review.shut_out_before = earlier.shut_out_before,
        Ok(None) => {}
        Err(e) => tracing::warn!("the earlier review could not be read: {e:#}"),
    }
    review.add_shut_out_by(dest, station);
    Ok(serde_json::to_vec_pretty(&review)?)
}

impl Review {
    fn mark(&mut self, address: &str, seen: ShutOut) {
        self.shut_out_before
            .entry(address.to_string())
            .or_default()
            .merge(seen);
    }

    /// Marks every key the station files now in `dir` have unpaired or ended,
    /// whether or not the ledger being restored knows it: a later restore of a
    /// newer archive may. A file that cannot be read may be why the operator
    /// restores, so it does not stop the restore.
    fn add_shut_out_by(&mut self, dir: &Path, station: Address) {
        match PairedMobiles::load(dir) {
            Ok(paired) => {
                for address in paired.unpaired() {
                    self.mark(
                        address,
                        ShutOut {
                            unpaired: true,
                            ended: None,
                        },
                    );
                }
            }
            Err(e) => tracing::warn!("the replaced paired list could not be read: {e:#}"),
        }
        let db_path = dir.join(DB_FILE);
        if !db_path.exists() {
            return;
        }
        let mut read = || -> Result<()> {
            let db = Database::open(&db_path)?;
            let snapshot = ledger(&db, station.public_key())?;
            for entry in AppendLog::new(&db).iter_kinds(1, &[ENROLLMENT_KIND]) {
                let Ok(record) = from_canonical_bytes::<EnrollmentRecord>(&entry?.payload.bytes)
                else {
                    continue;
                };
                let Some(ending) = ended(snapshot.enrollments(), &record.member) else {
                    continue;
                };
                let ended = Some(if ending.how == "revoked_fake" {
                    Ending::RevokeFake
                } else {
                    Ending::Retire
                });
                self.mark(
                    &record.member.to_string(),
                    ShutOut {
                        unpaired: false,
                        ended,
                    },
                );
            }
            Ok(())
        };
        if let Err(e) = read() {
            tracing::warn!("the replaced ledger could not be read: {e:#}");
        }
    }
}

fn keys(
    db: &Database,
    paired: &PairedMobiles,
    station: Address,
    backup_taken_at: Option<i64>,
) -> Result<BTreeMap<String, ActingKey>> {
    let snapshot = ledger(db, station.public_key())?;
    let founders: HashSet<Address> = root_founder_charter(db)?
        .map(|charter| charter.charter().founders.iter().copied().collect())
        .unwrap_or_default();

    let mut keys = BTreeMap::new();
    let mut add = |address: Address| {
        keys.entry(address.to_string())
            .or_insert_with(|| ActingKey {
                founder: founders.contains(&address),
                ended: ended(snapshot.enrollments(), &address).is_some(),
                paired: false,
                last_seen: None,
            });
    };
    for (address, _, _) in snapshot.enrolled() {
        add(*address);
    }
    // A ledger from before enrollment records has founders the station enrolls
    // at its first start.
    for founder in &founders {
        if *founder != station && snapshot.enrollments().events(founder).is_empty() {
            add(*founder);
        }
    }
    for mobile in paired.list() {
        match mobile.address.parse() {
            Ok(address) => add(address),
            Err(e) => tracing::warn!("a paired entry is not an address: {e}"),
        }
    }

    for entry in AppendLog::new(db).iter_from(1) {
        let entry = entry?;
        let signer = Address::from_public_key(entry.payload.signer);
        if let Some(key) = keys.get_mut(&signer.to_string()) {
            key.last_seen = key.last_seen.max(Some(entry.created_at));
        }
    }
    for mobile in paired.list() {
        let Some(key) = keys.get_mut(&mobile.address) else {
            continue;
        };
        key.paired = true;
        key.last_seen = key.last_seen.max(Some(mobile.paired_at));
        let latest =
            backup_taken_at.map_or(i64::MAX, |t| t.saturating_add(DEVICE_CLOCK_SLACK_SECS));
        key.last_seen = key.last_seen.max(mobile.last_request_at(latest));
    }
    Ok(keys)
}

fn load(state_dir: &Path) -> Result<Option<Review>> {
    let path = state_dir.join(RESTORE_REVIEW_FILE);
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("read {}", path.display())),
    };
    serde_json::from_slice(&bytes)
        .map(Some)
        .with_context(|| format!("parse {}", path.display()))
}

/// What the operator must read before letting members in, or `None` when no
/// review is pending. It is built from the station's files, so it shows what
/// has been ended since the restore too. `station` is how the operator invokes
/// the daemon binary, for the commands it names.
pub fn report(state_dir: &Path, station: &str) -> Result<Option<String>> {
    let Some(review) = load(state_dir)? else {
        return Ok(None);
    };
    let db = Database::open(&state_dir.join(DB_FILE)).context("open database")?;
    let keys = keys(
        &db,
        &PairedMobiles::load(state_dir)?,
        review
            .station
            .parse()
            .context("the station address does not parse")?,
        review.backup_taken_at,
    )?;
    let dated = |at: Option<i64>| at.map_or_else(|| "a time not recorded".into(), utc);

    let mut out = String::new();
    writeln!(out, "Before members connect, check who can act.\n")?;
    writeln!(
        out,
        "The backup was taken at {}. The newest record in it is from {}.",
        dated(review.backup_taken_at),
        dated(review.newest_record_at)
    )?;
    writeln!(
        out,
        "Every unpairing, and every key retired or revoked as fake, after the backup was\n\
         taken is undone: a lost or stolen key you shut out can act again. Phones, radio,\n\
         SMS and carried deliveries are refused until you confirm.\n"
    )?;

    writeln!(out, "Keys that can act now ({}):", keys.len())?;
    for (address, key) in &keys {
        writeln!(
            out,
            "  {address}   {:<15}  {:<12}  last seen {}",
            if key.ended {
                "ended"
            } else if key.founder {
                "charter founder"
            } else {
                "member"
            },
            if key.paired { "paired" } else { "not paired" },
            key.last_seen.map_or_else(|| "not known".into(), utc),
        )?;
        let Some(before) = review.shut_out_before.get(address) else {
            continue;
        };
        let unpair = before.unpaired && key.paired;
        let end = before.ended.filter(|_| !key.ended);
        let was = [
            unpair.then_some("unpaired"),
            end.map(|how| match how {
                Ending::Retire => "retired",
                Ending::RevokeFake => "revoked as fake",
            }),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        if was.is_empty() {
            continue;
        }
        writeln!(
            out,
            "      The files this restore replaced show it was {}. Shut it out again:",
            was.join(" and ")
        )?;
        if unpair {
            writeln!(out, "        {station} unpair {address}")?;
        }
        if let Some(how) = end {
            let flag = match how {
                Ending::Retire => "--retire-key",
                Ending::RevokeFake => "--revoke-fake",
            };
            writeln!(out, "        {station} enroll {address} {flag}")?;
        }
    }

    writeln!(
        out,
        "\nA key with no mark may still be one you shut out: a restore can mark only what\n\
         station files it replaced had recorded, and could read."
    )?;

    writeln!(
        out,
        "\nTo finish:\n  \
         1. Start the station: {station} run\n  \
         2. Shut out again every key you shut out since the backup was taken:\n       \
              {station} unpair <address>\n       \
              {station} enroll <address> --retire-key    a real person's finished key\n       \
              {station} enroll <address> --revoke-fake   not a real, separate person\n  \
         3. Let members in: {station} restore-review --confirm\n\n\
         `{station} restore-review` shows this list again."
    )?;
    Ok(Some(out))
}

/// Ends the review: members' phones and deliveries are taken again.
pub fn confirm(state_dir: &Path) -> Result<()> {
    // Confirming would drop the marks the restore still has to carry over.
    crate::backup::refuse_interrupted_restore(state_dir)?;
    let path = state_dir.join(RESTORE_REVIEW_FILE);
    std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    crate::fsutil::fsync_dir(state_dir).with_context(|| format!("sync {}", state_dir.display()))
}
