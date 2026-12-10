//! The chain-head guard: this machine's record of each member key's outbox
//! head, kept outside every wallet home (ADR-0028 §7).
//!
//! Everything a restore can roll back lives in the restored files, so a home
//! cannot tell on its own that it is older than the copy that signed last. The
//! guard is state that advances with the chain but is never inside a home and
//! is marked to stay out of backups, so a home restored or copied over itself
//! disagrees with it. A lost guard costs one `sync`; a guard restored together
//! with the home (a whole-machine snapshot rollback) is not caught.

use std::cell::Cell;
use std::ffi::OsString;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use rrn_identity::address::Address;
use rrn_station::core::{hex, unhex};
use serde::{Deserialize, Serialize};

/// Overrides the guard directory (tests, the demo, unusual layouts). It names
/// a dedicated directory: the wallet restricts it to its owner and marks it to
/// stay out of backups.
pub(crate) const GUARD_DIR_ENV: &str = "RRN_WALLET_GUARD_DIR";

/// The line a cache-directory tag must start with.
const CACHEDIR_SIGNATURE: &str = "Signature: 8a477f597d28d172789f06886806bc55";

/// The rest of the standard cache-directory tag
/// (<https://bford.info/cachedir/>). borg and restic skip a directory holding
/// it only when run with `--exclude-caches`, as does GNU tar.
const CACHEDIR_NOTE: &str = "\n\
# This file is a cache directory tag created by rrn wallet.\n\
# It keeps the wallet guard out of backups on purpose: a guard restored\n\
# together with a wallet home cannot catch that restore.\n";

/// The platform conventions the guard directory follows.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum TargetOs {
    MacOs,
    /// Linux and every other unix: the XDG state directory.
    Unix,
    /// Everything else: the local (never roaming) application-data directory.
    Other,
}

impl TargetOs {
    fn current() -> Self {
        if cfg!(target_os = "macos") {
            TargetOs::MacOs
        } else if cfg!(unix) {
            TargetOs::Unix
        } else {
            TargetOs::Other
        }
    }
}

/// Where the guard directory is for `os`, from the environment alone.
///
/// macOS uses `Application Support`, not `Caches`, which the system purges
/// under disk pressure: a purge before a market day would block offline
/// signing until a `sync`.
fn guard_dir_path(env: impl Fn(&str) -> Option<OsString>, os: TargetOs) -> Result<PathBuf> {
    let var = |key: &str| env(key).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(dir) = var(GUARD_DIR_ENV) {
        if !dir.is_absolute() {
            bail!(
                "{GUARD_DIR_ENV} must be an absolute path, not {}",
                dir.display()
            );
        }
        return Ok(dir);
    }
    let base = match os {
        TargetOs::MacOs => var("HOME").map(|h| h.join("Library").join("Application Support")),
        TargetOs::Unix => var("XDG_STATE_HOME")
            .filter(|p| p.is_absolute())
            .or_else(|| var("HOME").map(|h| h.join(".local").join("state"))),
        TargetOs::Other => var("LOCALAPPDATA"),
    };
    base.map(|b| b.join("rrn").join("wallet-guard"))
        .ok_or_else(|| {
            anyhow!(
                "cannot place the wallet guard: no home directory is set; set {GUARD_DIR_ENV} \
                 to a dedicated directory outside every wallet home"
            )
        })
}

/// The directory holding every member key's guard and lock on this machine.
pub(crate) struct GuardDir(PathBuf);

impl GuardDir {
    /// Resolves the guard directory for this platform and creates it if
    /// needed. Refuses one equal to, inside or above `home`, by path or by
    /// file identity: marking the guard dir for exclusion from backups would
    /// drop a home inside it from backups too.
    pub(crate) fn resolve(home: &Path) -> Result<Self> {
        let os = TargetOs::current();
        Self::open(guard_dir_path(|k| std::env::var_os(k), os)?, home, os)
    }

    fn open(dir: PathBuf, home: &Path, os: TargetOs) -> Result<Self> {
        let home = std::fs::canonicalize(home).context("resolve the wallet home")?;
        let planned = planned_canonical(&dir)?;
        if planned.starts_with(&home)
            || home.starts_with(&planned)
            || overlaps_by_identity(&planned, &home)?
        {
            bail!("the wallet guard must live outside the wallet home, and must not contain it");
        }
        match std::fs::metadata(&dir) {
            Ok(m) if m.is_dir() => {}
            Ok(_) => bail!("the wallet guard path {} is not a directory", dir.display()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                create_private_dir_all(&dir)
                    .with_context(|| format!("create the wallet guard dir {}", dir.display()))?;
            }
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("read the wallet guard dir {}", dir.display()))
            }
        }
        restrict_to_owner(&dir)?;
        exclude_from_backups(&dir, os)?;
        Ok(Self(
            std::fs::canonicalize(&dir).context("resolve the wallet guard dir")?,
        ))
    }

    fn file(&self, member: &Address, ext: &str) -> PathBuf {
        self.0
            .join(format!("{}.{ext}", hex(&member.public_key().to_bytes())))
    }
}

/// `path` made absolute with every existing ancestor's symlinks resolved, so a
/// directory not created yet still compares against a canonical home.
pub(crate) fn planned_canonical(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path).context("resolve the wallet guard dir")?;
    let mut existing = absolute.as_path();
    let mut rest = Vec::new();
    loop {
        match std::fs::canonicalize(existing) {
            Ok(resolved) => return Ok(rest.iter().rev().fold(resolved, |p, c| p.join(c))),
            Err(_) => {
                rest.push(
                    existing
                        .file_name()
                        .ok_or_else(|| anyhow!("cannot resolve {}", path.display()))?,
                );
                existing = existing
                    .parent()
                    .ok_or_else(|| anyhow!("cannot resolve {}", path.display()))?;
            }
        }
    }
}

/// Whether the guard dir at `planned` would equal, contain or sit inside the
/// canonical `home`, comparing `(dev, ino)` up both ancestor chains. Two
/// spellings of one directory that `realpath` leaves apart, such as a macOS
/// `/System/Volumes/Data` firmlink or a Linux bind mount, differ as paths.
#[cfg(unix)]
fn overlaps_by_identity(planned: &Path, home: &Path) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let id = |p: &Path| std::fs::metadata(p).ok().map(|m| (m.dev(), m.ino()));
    let home_id = id(home).context("resolve the wallet home")?;
    let Some((existing, existing_id)) = planned.ancestors().find_map(|a| Some((a, id(a)?))) else {
        return Ok(false);
    };
    let contains_home = existing == planned && home.ancestors().any(|a| id(a) == Some(existing_id));
    Ok(contains_home || existing.ancestors().any(|a| id(a) == Some(home_id)))
}

#[cfg(not(unix))]
fn overlaps_by_identity(_planned: &Path, _home: &Path) -> Result<bool> {
    Ok(false)
}

fn create_private_dir_all(dir: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(dir)
}

/// Tightens a guard dir created or loosened by something else to `0700`.
fn restrict_to_owner(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir)
            .with_context(|| format!("read the wallet guard dir {}", dir.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).with_context(
                || {
                    format!(
                        "restrict the wallet guard dir {} to its owner",
                        dir.display()
                    )
                },
            )?;
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Marks the guard dir for exclusion from backups. Runs on every open, so a
/// tag or exclusion that was removed or never set on a dir made by hand, or a
/// tag that lost its signature line, is put back.
fn exclude_from_backups(dir: &Path, os: TargetOs) -> Result<()> {
    if os == TargetOs::Other {
        return Ok(());
    }
    let tag = dir.join("CACHEDIR.TAG");
    if !std::fs::read(&tag).is_ok_and(|b| b.starts_with(CACHEDIR_SIGNATURE.as_bytes())) {
        std::fs::write(&tag, [CACHEDIR_SIGNATURE, CACHEDIR_NOTE].concat())
            .context("write CACHEDIR.TAG in the wallet guard dir")?;
    }
    if os == TargetOs::MacOs && !excluded_from_time_machine(dir) {
        if let Err(why) = exclude_from_time_machine(dir) {
            eprintln!(
                "could not exclude the wallet guard {} from Time Machine ({why}); exclude it by \
                 hand so a restored backup cannot carry it",
                dir.display()
            );
        }
    }
    Ok(())
}

/// Time Machine's sticky exclusion attribute, the one `tmutil addexclusion`
/// sets.
#[cfg(target_os = "macos")]
const TIME_MACHINE_EXCLUSION: &str = "com.apple.metadata:com_apple_backup_excludeItem";

/// The value `tmutil addexclusion` writes: a binary plist of the string
/// `com.apple.backupd`. Writing it directly takes milliseconds, where the
/// command took about 11 seconds per dir.
#[cfg(target_os = "macos")]
const TIME_MACHINE_EXCLUSION_VALUE: &[u8] =
    b"bplist00_\x10\x11com.apple.backupd\x08\0\0\0\0\0\0\x01\x01\0\0\0\0\0\0\0\x01\
      \0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x1c";

fn exclude_from_time_machine(dir: &Path) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    return rustix::fs::setxattr(
        dir,
        TIME_MACHINE_EXCLUSION,
        TIME_MACHINE_EXCLUSION_VALUE,
        rustix::fs::XattrFlags::empty(),
    )
    .map_err(io::Error::from);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = dir;
        Ok(())
    }
}

fn excluded_from_time_machine(dir: &Path) -> bool {
    #[cfg(target_os = "macos")]
    return rustix::fs::getxattr_query(dir, TIME_MACHINE_EXCLUSION).is_ok();
    #[cfg(not(target_os = "macos"))]
    {
        let _ = dir;
        false
    }
}

fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
}

/// One `rrn wallet` command per member key per machine, whatever home it
/// opens. The OS releases the lock when the process exits, however it exits.
pub(crate) struct KeyLock {
    _file: File,
}

impl KeyLock {
    pub(crate) fn acquire(dir: &GuardDir, member: &Address) -> Result<Self> {
        let path = dir.file(member, "lock");
        let file = private_file_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .with_context(|| format!("open {}", path.display()))?;
        match file.try_lock() {
            Ok(()) => Ok(Self { _file: file }),
            Err(TryLockError::WouldBlock) => bail!(
                "another `rrn wallet` command is using this member key (possibly from another \
                 wallet home); wait for it to finish"
            ),
            Err(TryLockError::Error(e)) => {
                Err(e).with_context(|| format!("lock {}", path.display()))
            }
        }
    }
}

/// An outbox chain head: the highest position and its entry hash.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChainHead {
    pub(crate) position: u64,
    pub(crate) entry_hash: [u8; 32],
}

/// What the guard says about a member key's chain.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum Recorded {
    /// No guard file.
    Missing,
    /// A guard file that does not parse, or names another member.
    Unreadable,
    /// The head this machine last recorded; `None` is an empty chain.
    Head(Option<ChainHead>),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GuardRecord {
    v: u32,
    member: String,
    position: Option<u64>,
    entry_hash: Option<String>,
}

/// The guard of one member key.
pub(crate) struct Guard {
    path: PathBuf,
    member: Address,
}

impl Guard {
    pub(crate) fn new(dir: &GuardDir, member: Address) -> Self {
        Self {
            path: dir.file(&member, "guard"),
            member,
        }
    }

    pub(crate) fn member(&self) -> &Address {
        &self.member
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn read(&self) -> io::Result<Recorded> {
        let bytes = match std::fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Recorded::Missing),
            Err(e) => return Err(e),
        };
        Ok(self
            .parse(&bytes)
            .map_or(Recorded::Unreadable, Recorded::Head))
    }

    fn parse(&self, bytes: &[u8]) -> Option<Option<ChainHead>> {
        let record: GuardRecord = serde_json::from_slice(bytes).ok()?;
        if record.v != 1 || record.member != self.member.to_string() {
            return None;
        }
        match (record.position, record.entry_hash) {
            (None, None) => Some(None),
            (Some(position), Some(h)) => {
                let entry_hash = <[u8; 32]>::try_from(unhex(&h)?).ok()?;
                Some(Some(ChainHead {
                    position,
                    entry_hash,
                }))
            }
            _ => None,
        }
    }

    /// Replaces the guard atomically: a temp file in the guard dir, flushed,
    /// renamed over the guard, then the dir flushed.
    pub(crate) fn write(&self, head: Option<ChainHead>) -> io::Result<()> {
        let record = GuardRecord {
            v: 1,
            member: self.member.to_string(),
            position: head.map(|h| h.position),
            entry_hash: head.map(|h| hex(&h.entry_hash)),
        };
        let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
        let tmp = self.path.with_extension("guard.tmp");
        let mut file = private_file_options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        let dir = self.path.parent().unwrap_or(Path::new("."));
        #[cfg(unix)]
        File::open(dir)?.sync_all()?;
        #[cfg(not(unix))]
        let _ = dir;
        Ok(())
    }

    /// Runs `append`, handing it a hook that records `next` as the head before
    /// the append commits. If `append` fails after the hook ran, the guard
    /// goes back to `before`, so a rolled-back append leaves no guarded
    /// position the home never signed. The guard is read rather than trusting
    /// the hook's result: a write can fail after its rename has landed.
    pub(crate) fn advance_during<E>(
        &self,
        before: Option<ChainHead>,
        next: ChainHead,
        append: impl FnOnce(&dyn Fn() -> io::Result<()>) -> std::result::Result<(), E>,
    ) -> Result<()>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        let started = Cell::new(false);
        let hook = || {
            started.set(true);
            self.write(Some(next))
        };
        let Err(e) = append(&hook) else {
            return Ok(());
        };
        let e = anyhow::Error::new(e);
        if started.get() && !matches!(self.read(), Ok(Recorded::Head(h)) if h == before) {
            if let Err(restore) = self.write(before) {
                return Err(e.context(format!(
                    "restoring the wallet guard also failed ({restore}), so run `rrn wallet \
                     sync` once before signing"
                )));
            }
        }
        Err(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use std::collections::HashMap;

    fn resolve(vars: &[(&str, &str)], os: TargetOs) -> Result<PathBuf> {
        let env: HashMap<String, OsString> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), OsString::from(v)))
            .collect();
        guard_dir_path(|k| env.get(k).cloned(), os)
    }

    fn member() -> Address {
        Address::from_public_key(Keypair::generate().public_key())
    }

    #[test]
    fn resolves_per_os_from_env() {
        let all = [TargetOs::MacOs, TargetOs::Unix, TargetOs::Other];
        for os in all {
            assert_eq!(
                resolve(&[(GUARD_DIR_ENV, "/x/guard"), ("HOME", "/h")], os).unwrap(),
                PathBuf::from("/x/guard"),
                "{os:?}: the override wins"
            );
            let err = resolve(&[], os).unwrap_err();
            assert!(err.to_string().contains(GUARD_DIR_ENV), "{os:?}: {err}");
            let err = resolve(&[(GUARD_DIR_ENV, "rel/guard"), ("HOME", "/h")], os).unwrap_err();
            assert!(
                err.to_string().contains(GUARD_DIR_ENV),
                "{os:?}: a relative override is refused: {err}"
            );
        }
        let tail = |p: &str| PathBuf::from(p).join("rrn").join("wallet-guard");

        assert_eq!(
            resolve(&[("HOME", "/h"), ("XDG_STATE_HOME", "/s")], TargetOs::Unix).unwrap(),
            tail("/s")
        );
        assert_eq!(
            resolve(&[("HOME", "/h"), ("XDG_STATE_HOME", "rel")], TargetOs::Unix).unwrap(),
            tail("/h/.local/state"),
            "a relative XDG_STATE_HOME is ignored"
        );
        assert_eq!(
            resolve(&[("HOME", "/h"), ("XDG_STATE_HOME", "")], TargetOs::Unix).unwrap(),
            tail("/h/.local/state")
        );
        let err = resolve(&[("XDG_STATE_HOME", "rel")], TargetOs::Unix).unwrap_err();
        assert!(err.to_string().contains(GUARD_DIR_ENV), "{err}");

        assert_eq!(
            resolve(&[("HOME", "/h"), ("XDG_STATE_HOME", "/s")], TargetOs::MacOs).unwrap(),
            tail("/h/Library/Application Support")
        );
        assert_eq!(
            resolve(&[("HOME", "/h"), ("LOCALAPPDATA", "/l")], TargetOs::Other).unwrap(),
            tail("/l")
        );
        assert!(resolve(&[("HOME", "/h")], TargetOs::Other).is_err());
    }

    #[test]
    fn refuses_a_guard_dir_inside_the_home() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();

        for inside in [home.clone(), home.join("guard"), home.join("a").join("b")] {
            let err = GuardDir::open(inside.clone(), &home, TargetOs::Unix)
                .err()
                .unwrap_or_else(|| panic!("{} was accepted", inside.display()));
            assert!(
                err.to_string()
                    .contains("the wallet guard must live outside the wallet home"),
                "{err}"
            );
        }
        assert!(!home.join("guard").exists(), "a refused dir is not created");

        #[cfg(unix)]
        {
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&home, &link).unwrap();
            assert!(GuardDir::open(link.join("guard"), &home, TargetOs::Unix).is_err());
        }

        let outside = tmp.path().join("state").join("guard");
        GuardDir::open(outside.clone(), &home, TargetOs::Unix).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&outside).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn refuses_a_guard_dir_that_contains_the_home() {
        let tmp = tempfile::tempdir().unwrap();
        let rail = tmp.path().join("rail");
        let home = rail.join("wallet");
        std::fs::create_dir_all(&home).unwrap();
        let mut above_home = vec![rail.clone(), tmp.path().to_path_buf()];
        #[cfg(unix)]
        {
            let link = tmp.path().join("link");
            std::os::unix::fs::symlink(&rail, &link).unwrap();
            above_home.push(link);
        }

        for above in above_home {
            let err = GuardDir::open(above.clone(), &home, TargetOs::current())
                .err()
                .unwrap_or_else(|| panic!("{} was accepted", above.display()));
            assert!(
                err.to_string().contains("must not contain it"),
                "{}: {err}",
                above.display()
            );
        }
        assert!(
            !rail.join("CACHEDIR.TAG").exists(),
            "a refused dir is not marked"
        );

        GuardDir::open(tmp.path().join("guard"), &home, TargetOs::Unix).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn refuses_a_guard_dir_that_reaches_the_home_through_a_firmlink() {
        let tmp = tempfile::tempdir().unwrap();
        let tmp_path = std::fs::canonicalize(tmp.path()).unwrap();
        let rail = tmp_path.join("rail");
        let home = rail.join("wallet");
        std::fs::create_dir_all(&home).unwrap();
        let firmlink =
            |p: &Path| Path::new("/System/Volumes/Data").join(p.strip_prefix("/").unwrap());
        if !firmlink(&home).is_dir() {
            return;
        }

        for guard in [firmlink(&rail), firmlink(&home), firmlink(&home.join("g"))] {
            let err = GuardDir::open(guard.clone(), &home, TargetOs::current())
                .err()
                .unwrap_or_else(|| panic!("{} was accepted", guard.display()));
            assert!(
                err.to_string()
                    .contains("the wallet guard must live outside the wallet home"),
                "{}: {err}",
                guard.display()
            );
        }
        assert!(!home.join("g").exists(), "a refused dir is not created");
        assert!(
            !rail.join("CACHEDIR.TAG").exists(),
            "a refused dir is not marked"
        );

        GuardDir::open(
            firmlink(&tmp_path.join("rail-guard")),
            &home,
            TargetOs::Unix,
        )
        .unwrap();
    }

    #[test]
    fn cachedir_tag_is_written_once() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let dir = tmp.path().join("guard");
        let tag = dir.join("CACHEDIR.TAG");

        GuardDir::open(dir.clone(), &home, TargetOs::Unix).unwrap();
        let written = std::fs::read_to_string(&tag).unwrap();
        assert!(written.starts_with("Signature: 8a477f597d28d172789f06886806bc55"));

        let edited = "Signature: 8a477f597d28d172789f06886806bc55\nedited";
        std::fs::write(&tag, edited).unwrap();
        GuardDir::open(dir.clone(), &home, TargetOs::Unix).unwrap();
        assert_eq!(std::fs::read_to_string(&tag).unwrap(), edited);

        for damaged in ["", "Signature: 8a47"] {
            std::fs::write(&tag, damaged).unwrap();
            GuardDir::open(dir.clone(), &home, TargetOs::Unix).unwrap();
            assert_eq!(
                std::fs::read_to_string(&tag).unwrap(),
                written,
                "{damaged:?} is repaired"
            );
        }

        let other = tmp.path().join("other-guard");
        GuardDir::open(other.clone(), &home, TargetOs::Other).unwrap();
        assert!(!other.join("CACHEDIR.TAG").exists());
    }

    #[test]
    fn an_existing_loose_guard_dir_is_tightened_and_excluded_on_open() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let dir = tmp.path().join("guard");
        std::fs::create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }

        let os = TargetOs::current();
        GuardDir::open(dir.clone(), &home, os).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
            let tag = std::fs::read_to_string(dir.join("CACHEDIR.TAG")).unwrap();
            assert!(tag.starts_with("Signature: 8a477f597d28d172789f06886806bc55"));
        }
        #[cfg(target_os = "macos")]
        {
            assert!(
                excluded_from_time_machine(&dir),
                "the existing dir carries the exclusion attribute"
            );
            let tmutil = Path::new("/usr/bin/tmutil");
            if tmutil.exists() {
                let out = std::process::Command::new(tmutil)
                    .arg("isexcluded")
                    .arg(&dir)
                    .output()
                    .unwrap();
                let stdout = String::from_utf8_lossy(&out.stdout);
                assert!(stdout.contains("[Excluded]"), "tmutil isexcluded: {stdout}");
            }
        }
    }

    #[test]
    fn guard_round_trips_and_refuses_a_foreign_or_malformed_record() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let dir = GuardDir::open(tmp.path().join("guard"), &home, TargetOs::Other).unwrap();
        let guard = Guard::new(&dir, member());

        assert_eq!(guard.read().unwrap(), Recorded::Missing);
        guard.write(None).unwrap();
        assert_eq!(guard.read().unwrap(), Recorded::Head(None));
        let head = ChainHead {
            position: 7,
            entry_hash: [9u8; 32],
        };
        guard.write(Some(head)).unwrap();
        assert_eq!(guard.read().unwrap(), Recorded::Head(Some(head)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&guard.path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let foreign = Guard {
            path: guard.path.clone(),
            member: member(),
        };
        assert_eq!(
            foreign.read().unwrap(),
            Recorded::Unreadable,
            "another member's record"
        );

        for bad in [
            "not json".to_string(),
            format!(
                r#"{{"v":2,"member":"{}","position":null,"entry_hash":null}}"#,
                guard.member
            ),
            format!(
                r#"{{"v":1,"member":"{}","position":3,"entry_hash":null}}"#,
                guard.member
            ),
            format!(
                r#"{{"v":1,"member":"{}","position":3,"entry_hash":"abcd"}}"#,
                guard.member
            ),
        ] {
            std::fs::write(&guard.path, bad.as_bytes()).unwrap();
            assert_eq!(guard.read().unwrap(), Recorded::Unreadable, "{bad}");
        }
    }

    #[test]
    fn a_failed_append_puts_the_guard_back() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let dir = GuardDir::open(tmp.path().join("guard"), &home, TargetOs::Other).unwrap();
        let guard = Guard::new(&dir, member());
        let before = Some(ChainHead {
            position: 2,
            entry_hash: [2u8; 32],
        });
        let next = ChainHead {
            position: 3,
            entry_hash: [3u8; 32],
        };
        guard.write(before).unwrap();

        let err = guard
            .advance_during(before, next, |hook| {
                hook()?;
                assert_eq!(guard.read()?, Recorded::Head(Some(next)), "the hook wrote");
                Err(io::Error::other("commit failed"))
            })
            .unwrap_err();
        assert_eq!(format!("{err:#}"), "commit failed");
        assert_eq!(guard.read().unwrap(), Recorded::Head(before));

        let tmp_path = guard.path.with_extension("guard.tmp");
        std::fs::create_dir(&tmp_path).unwrap();
        let err = guard
            .advance_during(before, next, |hook| hook())
            .unwrap_err();
        assert!(
            !format!("{err:#}").contains("restoring"),
            "the hook failed before touching the guard, so nothing was restored: {err:#}"
        );
        assert_eq!(guard.read().unwrap(), Recorded::Head(before));
        std::fs::remove_dir(&tmp_path).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let set_mode = |mode| {
                std::fs::set_permissions(&dir.0, std::fs::Permissions::from_mode(mode)).unwrap()
            };
            // Writable and searchable but not readable: the rename lands and
            // the dir flush after it fails.
            set_mode(0o300);
            let result = guard.advance_during(before, next, |hook| {
                hook()?;
                Err(io::Error::other("commit failed"))
            });
            let after = guard.read();
            set_mode(0o700);
            result.unwrap_err();
            assert_eq!(
                after.unwrap(),
                Recorded::Head(before),
                "a guard write that failed after its rename is put back"
            );
        }

        let err = guard
            .advance_during(before, next, |hook| {
                hook()?;
                std::fs::remove_file(&guard.path)?;
                std::fs::create_dir(&guard.path)?;
                Err(io::Error::other("commit failed"))
            })
            .unwrap_err();
        assert!(
            format!("{err:#}").contains("restoring the wallet guard also failed"),
            "{err:#}"
        );
        std::fs::remove_dir(&guard.path).unwrap();

        guard.advance_during(before, next, |hook| hook()).unwrap();
        assert_eq!(guard.read().unwrap(), Recorded::Head(Some(next)));
    }

    #[test]
    fn an_append_that_fails_before_the_hook_leaves_the_guard_alone() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let dir = GuardDir::open(tmp.path().join("guard"), &home, TargetOs::Other).unwrap();
        let guard = Guard::new(&dir, member());
        let held = Some(ChainHead {
            position: 9,
            entry_hash: [9u8; 32],
        });
        let before = Some(ChainHead {
            position: 2,
            entry_hash: [2u8; 32],
        });
        let next = ChainHead {
            position: 3,
            entry_hash: [3u8; 32],
        };
        guard.write(held).unwrap();
        let stamp = std::fs::metadata(&guard.path).unwrap().modified().unwrap();

        let err = guard
            .advance_during(before, next, |_hook| {
                Err(io::Error::other("refused before the hook"))
            })
            .unwrap_err();
        assert_eq!(format!("{err:#}"), "refused before the hook");
        assert_eq!(
            guard.read().unwrap(),
            Recorded::Head(held),
            "a guard ahead of the home is not rolled back to it"
        );
        assert_eq!(
            std::fs::metadata(&guard.path).unwrap().modified().unwrap(),
            stamp,
            "the guard file is not rewritten"
        );
    }

    #[test]
    fn a_second_lock_on_one_key_is_refused_until_the_first_is_dropped() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let dir = GuardDir::open(tmp.path().join("guard"), &home, TargetOs::Other).unwrap();
        let key = member();
        let first = KeyLock::acquire(&dir, &key).unwrap();
        let err = KeyLock::acquire(&dir, &key).err().unwrap();
        assert!(
            err.to_string().contains("another `rrn wallet` command"),
            "{err}"
        );
        KeyLock::acquire(&dir, &member()).unwrap();
        drop(first);
        KeyLock::acquire(&dir, &key).unwrap();
    }
}
