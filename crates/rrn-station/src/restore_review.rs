//! What the operator reviews after a restore (ADR-0016). A backup does not hold
//! what happened after it was taken, so a key unpaired or ended since then can
//! act again, and a dispute raised since then is gone. While
//! [`RESTORE_REVIEW_FILE`] is present the station refuses members' phones and
//! carried deliveries, settles nothing, resolves no dispute and charges no
//! service. The operator reads the list, ends what has to be ended again, and
//! lets members in with [`confirm`], from which the windows of the payments
//! still waiting start again (ADR-0055).

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::path::Path;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use rrn_crypto::serialize::from_canonical_bytes;
use rrn_dispute::resolution::{find_disputed, preview, Resolution};
use rrn_governance::charter::root_founder_charter;
use rrn_governance::tally::effective_charter;
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::enrollment::{EnrollmentBasis, EnrollmentRecord, ENROLLMENT_KIND};
use rrn_ledger::state::TransactionState;
use rrn_ledger::transaction::TransactionId;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::clock::utc;
use crate::core::{dispute_anchor, dispute_params, settles};
use crate::enrollment_view::{ended, Ending};
use crate::paired::PairedMobiles;
use crate::station::DB_FILE;

/// Present from a restore until the operator confirms who can act.
pub const RESTORE_REVIEW_FILE: &str = "restore_review.json";

/// Holds when the operator last confirmed a restore.
pub const RESTORE_CONFIRMED_FILE: &str = "restore_confirmed.json";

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
    /// Paired, but for its money only: a full pairing would be more.
    #[serde(default)]
    money_only: bool,
    /// When each of the above last happened. A pairing or enrollment made
    /// later answers it, so a time nobody recorded is the latest there is.
    #[serde(default = "not_recorded")]
    unpaired_at: i64,
    #[serde(default = "not_recorded")]
    ended_at: i64,
    #[serde(default = "not_recorded")]
    money_only_at: i64,
}

fn not_recorded() -> i64 {
    i64::MAX
}

impl ShutOut {
    fn merge(&mut self, other: ShutOut) {
        self.unpaired |= other.unpaired;
        self.money_only |= other.money_only;
        self.unpaired_at = self.unpaired_at.max(other.unpaired_at);
        self.ended_at = self.ended_at.max(other.ended_at);
        self.money_only_at = self.money_only_at.max(other.money_only_at);
        // A restore brings back the retirement under a fake revocation, and
        // the files it leaves then show only that.
        if !matches!(self.ended, Some(Ending::RevokeFake)) {
            self.ended = other.ended.or(self.ended);
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Confirmation {
    confirmed_at: i64,
}

struct ActingKey {
    founder: bool,
    ended: bool,
    fake: bool,
    paired: bool,
    money_only: bool,
    paired_at: i64,
    /// The latest enrollment, unless ended since or a founder's.
    enrolled: Option<(EnrollmentBasis, i64)>,
    last_seen: Option<i64>,
}

impl ActingKey {
    /// Whether somebody chose to enroll this key later than `at`. A station
    /// also enrolls a paired key by itself, as paired, when its ledger has no
    /// enrollment for it; the pairing's own time then says how old the choice
    /// is.
    fn enrolled_by_choice_since(&self, at: i64) -> bool {
        self.enrolled
            .is_some_and(|(basis, enrolled_at)| match basis {
                EnrollmentBasis::Pairing => self.paired && enrolled_at.min(self.paired_at) > at,
                EnrollmentBasis::Founder | EnrollmentBasis::Operator => enrolled_at > at,
            })
    }
}

/// Marks `state_dir` as awaiting review, with `review` from [`prepare`]. Any
/// earlier confirmation goes: it was for an earlier restore.
pub(crate) fn begin(state_dir: &Path, review: &[u8]) -> Result<()> {
    crate::fsutil::write_private_atomic(&state_dir.join(RESTORE_REVIEW_FILE), review)
        .context("record that the restore awaits review")?;
    let confirmed = state_dir.join(RESTORE_CONFIRMED_FILE);
    match std::fs::remove_file(&confirmed) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("remove {}", confirmed.display()))
        }
        _ => Ok(()),
    }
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
                for (address, at) in paired.unpaired() {
                    self.mark(
                        address,
                        ShutOut {
                            unpaired: true,
                            unpaired_at: at.unwrap_or_else(not_recorded),
                            ..ShutOut::default()
                        },
                    );
                }
                for mobile in paired.list().into_iter().filter(|m| m.money_only) {
                    self.mark(
                        &mobile.address,
                        ShutOut {
                            money_only: true,
                            money_only_at: mobile.paired_at,
                            ..ShutOut::default()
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
                let how = Some(if ending.how == "revoked_fake" {
                    Ending::RevokeFake
                } else {
                    Ending::Retire
                });
                // After whatever it ended, even from a clock that was behind.
                let ended_at = snapshot
                    .enrollments()
                    .events(&record.member)
                    .iter()
                    .map(|event| event.recorded_at)
                    .fold(ending.at, i64::max);
                self.mark(
                    &record.member.to_string(),
                    ShutOut {
                        ended: how,
                        ended_at,
                        ..ShutOut::default()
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
        keys.entry(address.to_string()).or_insert_with(|| {
            let ending = ended(snapshot.enrollments(), &address);
            ActingKey {
                founder: founders.contains(&address),
                ended: ending.is_some(),
                fake: ending
                    .as_ref()
                    .is_some_and(|ending| ending.how == "revoked_fake"),
                paired: false,
                money_only: false,
                paired_at: 0,
                enrolled: snapshot
                    .enrollments()
                    .events(&address)
                    .last()
                    .filter(|last| ending.is_none() && last.basis != EnrollmentBasis::Founder)
                    .map(|last| (last.basis, last.recorded_at)),
                last_seen: None,
            }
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
        key.money_only = mobile.money_only;
        key.paired_at = mobile.paired_at;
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

pub(crate) struct ClosingDispute {
    pub(crate) tx: TransactionId,
    pub(crate) payer: Address,
    pub(crate) payee: Address,
    pub(crate) amount_centi: u64,
    pub(crate) goes_through: bool,
}

pub(crate) fn closing_disputes(
    db: &Database,
    station: Address,
    now: i64,
) -> Result<Vec<ClosingDispute>> {
    let key = station.public_key();
    let founders = effective_charter(db, key)?
        .map(|charter| charter.founders)
        .unwrap_or_default();
    let snapshot = ledger(db, key)?;
    let mut closing = Vec::new();
    for id in find_disputed(db, key)? {
        let outcome = match preview(
            db,
            &founders,
            &id,
            &dispute_params(),
            &dispute_anchor(),
            now,
            key,
        ) {
            Ok(
                Resolution::Pending | Resolution::AwaitingAppeal | Resolution::EscalationPending,
            ) => continue,
            Ok(outcome) => outcome,
            Err(e) => {
                tracing::warn!(tx = ?id, "a dispute could not be read: {e}");
                continue;
            }
        };
        let Some(TransactionState::Disputed { proposal, .. }) = snapshot.get(&id) else {
            continue;
        };
        let p = &proposal.payload;
        let (payer, payee) = if p.amount_centi < 0 {
            (p.receiver, p.sender)
        } else {
            (p.sender, p.receiver)
        };
        closing.push(ClosingDispute {
            tx: id,
            payer,
            payee,
            amount_centi: p.amount_centi.unsigned_abs(),
            goes_through: settles(outcome),
        });
    }
    Ok(closing)
}

/// What the operator must read before letting members in, or `None` when no
/// review is pending. It is built from the station's files, so it shows what
/// has been ended since the restore too. `station` is how the operator invokes
/// the daemon binary, for the commands it names.
pub fn report(state_dir: &Path, station: &str, now: i64) -> Result<Option<String>> {
    let Some(review) = load(state_dir)? else {
        return Ok(None);
    };
    let db = Database::open(&state_dir.join(DB_FILE)).context("open database")?;
    let address = review
        .station
        .parse()
        .context("the station address does not parse")?;
    let keys = keys(
        &db,
        &PairedMobiles::load(state_dir)?,
        address,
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
         SMS and carried deliveries are refused until you confirm, nothing settles, no\n\
         dispute closes and no service is charged. Once you confirm, each payment still\n\
         waiting gets its whole window again, to settle and to be disputed, and service\n\
         charges wait one window too.\n"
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
            match (key.paired, key.money_only) {
                (true, true) => "money only",
                (true, false) => "paired",
                (false, _) => "not paired",
            },
            key.last_seen.map_or_else(|| "not known".into(), utc),
        )?;
        let Some(before) = review.shut_out_before.get(address) else {
            continue;
        };
        let unpaired = before.unpaired && key.paired_at <= before.unpaired_at;
        let more_than_money =
            before.money_only && !key.money_only && key.paired_at <= before.money_only_at;
        let unpair = key.paired && (unpaired || more_than_money);
        // A fake stays one: a restore that only brings back the retirement
        // still loses it.
        let end = before
            .ended
            .filter(|how| !key.ended || (matches!(how, Ending::RevokeFake) && !key.fake))
            .filter(|_| !key.enrolled_by_choice_since(before.ended_at));
        let was = [
            unpair.then_some(if unpaired {
                "unpaired"
            } else {
                "paired for its money only"
            }),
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

    let closing = closing_disputes(&db, address, now)?;
    if !closing.is_empty() {
        writeln!(
            out,
            "\nDisputes whose time ran out, which close as soon as members are let in ({}):\n{}\n\
             Tell those members. Nobody can act in these any more; the two can agree a\n\
             payment back.",
            closing.len(),
            closing
                .iter()
                .map(|d| format!(
                    "  {}\n      {} pays {} {}.{:02} Commons: the payment {}",
                    d.tx.0,
                    d.payer,
                    d.payee,
                    d.amount_centi / 100,
                    d.amount_centi % 100,
                    if d.goes_through {
                        "goes through"
                    } else {
                        "is cancelled"
                    },
                ))
                .collect::<Vec<_>>()
                .join("\n")
        )?;
    }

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

/// When the operator last confirmed a restore in `state_dir`. A file that
/// cannot be read says nothing, which leaves every window as it was.
pub fn confirmed_at(state_dir: &Path) -> Option<i64> {
    let path = state_dir.join(RESTORE_CONFIRMED_FILE);
    let read = match std::fs::read(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        read => read
            .map_err(anyhow::Error::from)
            .and_then(|bytes| Ok(serde_json::from_slice::<Confirmation>(&bytes)?)),
    };
    read.inspect_err(|e| tracing::warn!("{} could not be read: {e:#}", path.display()))
        .ok()
        .map(|confirmation| confirmation.confirmed_at)
}

/// The station's time at the newest record in `state_dir`'s ledger.
pub fn newest_record_at(state_dir: &Path) -> Result<Option<i64>> {
    let db = Database::open(&state_dir.join(DB_FILE)).context("open database")?;
    let tail = AppendLog::new(&db).tail()?;
    Ok(tail.map(|entry| entry.created_at))
}

/// Ends the review at `now`: members' phones and deliveries are taken again,
/// and the payments still waiting have their windows counted from `now`.
pub fn confirm(state_dir: &Path, now: i64) -> Result<()> {
    // Confirming would drop the marks the restore still has to carry over.
    crate::backup::refuse_interrupted_restore(state_dir)?;
    let confirmed = serde_json::to_vec(&Confirmation { confirmed_at: now })?;
    let record = state_dir.join(RESTORE_CONFIRMED_FILE);
    crate::fsutil::write_private_atomic(&record, &confirmed)
        .context("record when members were let in")?;
    // Confirmed with sudo, the file would be one the station cannot open, and
    // it would settle as if there were none.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{lchown, MetadataExt};
        let owner = std::fs::metadata(state_dir)?.uid();
        // Not `chown`: as root it would follow a link put where the file was.
        lchown(&record, Some(owner), None)
            .with_context(|| format!("give {} to the station's user", record.display()))?;
    }
    let path = state_dir.join(RESTORE_REVIEW_FILE);
    std::fs::remove_file(&path).with_context(|| format!("remove {}", path.display()))?;
    crate::fsutil::fsync_dir(state_dir).with_context(|| format!("sync {}", state_dir.display()))
}
