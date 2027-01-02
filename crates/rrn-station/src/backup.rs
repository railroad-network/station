//! Encrypted, station-signed backup and verified restore (ADR-0016).
//!
//! A backup is a single encrypted archive of the irreplaceable contents of a
//! station's data directory:
//!
//! - `station.db` — captured as a **consistent live snapshot** via
//!   [`rrn_storage::db::snapshot_to`] (`VACUUM INTO`). Because the database is
//!   in WAL mode this needs no exclusive lock, so a running station can be
//!   backed up without downtime.
//! - `wallet.rrnwallet` — copied verbatim (it is already passphrase-encrypted).
//! - `paired_mobiles.json` and `config.toml` — if present.
//!
//! The derived `marketplace_index/` is deliberately excluded; a restored
//! station rebuilds it from the log on first run.
//!
//! The whole bundle is sealed in a [`DualWrapEnvelope`]: encrypted under a fresh
//! random data-encryption key whose key is wrapped both under the passphrase and
//! to the station's own public key. The passphrase path is used by
//! [`restore_backup`] here; the public-key path is what the
//! recovery ceremony uses to open a backup after a lost passphrase. See
//! [ADR-0016](../../../docs/adr/0016-station-backup-and-key-recovery.md).
//!
//! # Authentication
//!
//! The envelope keeps an archive confidential, but its public-key wrap is an
//! anonymous sealed box: anyone who knows the station's address can make one.
//! So the bundle also carries a [`BackupManifest`] signed by the station key,
//! naming every file with its length and BLAKE3 digest and the tail of the
//! log. A restore verifies that signature, the file set and the digests in
//! memory, then verifies the ledger's chain and every entry's signature in a
//! staging directory, and only then swaps the files into place by rename
//! ([`StagedRestore::commit`]).

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use dcbor::prelude::*;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey, SecretKey, Signature};
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_identity::envelope::DualWrapEnvelope;
use rrn_identity::recovery::flow::RecoveryPackage;
use rrn_identity::wallet::{EncryptedWallet, WalletContents};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::fsutil;
use crate::recovery::RECOVERY_FILE;
use crate::rpc::LastBackup;
use crate::station::{CONFIG_FILE, DB_FILE, PAIRED_FILE, WALLET_FILE};

/// File extension for a written backup archive.
pub const BACKUP_EXTENSION: &str = "rrnbak";

/// `kind` discriminator of a [`BackupManifest`].
pub const BACKUP_MANIFEST_KIND: &str = "rrn.station.backup_manifest";

const BUNDLE_VERSION_UNSIGNED: u32 = 1;

/// Bundle format that carries a station-signed [`BackupManifest`].
pub const BUNDLE_VERSION_SIGNED: u32 = 2;

/// Name an archived `config.toml` is written under when it is not adopted.
pub const RESTORED_CONFIG_FILE: &str = "config.toml.restored";

/// Empty file that marks a restore whose swap into the data dir has started
/// and not finished. A station refuses to start while it exists.
pub const RESTORE_MARKER_FILE: &str = ".restore-in-progress";

/// Name prefix of the owner-only directory a restore stages its files in,
/// inside the destination.
pub const STAGING_PREFIX: &str = ".rrn-restore-";
/// Name prefix of the owner-only directory a backup snapshots the ledger into,
/// inside the data dir.
pub const SNAPSHOT_PREFIX: &str = ".rrn-snap-";

const ALLOWED_FILES: [&str; 4] = [DB_FILE, WALLET_FILE, PAIRED_FILE, CONFIG_FILE];

/// SQLite sidecars of the ledger. A stale one beside a restored database would
/// be replayed into it.
const DB_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// File in the data dir where `deploy/linux/backup.sh` records the last backup
/// it finished: the Unix time on one line, then the second place the archive was
/// copied to, or an empty line if it never left this machine.
pub const LAST_BACKUP_FILE: &str = "last-backup";

pub(crate) fn last_backup(path: &Path, now: i64) -> Option<LastBackup> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let at: i64 = lines.next()?.parse().ok()?;
    Some(LastBackup {
        at,
        age_secs: now.saturating_sub(at),
        copied_to: lines.next().filter(|l| !l.is_empty()).map(str::to_string),
    })
}

/// Removes the nightly backup record in `dir`. A restore does this, because the
/// record speaks of the ledger the restore replaced.
pub fn forget_last_backup(dir: &Path) -> Result<()> {
    remove_if_present(&dir.join(LAST_BACKUP_FILE))
}

/// Refuses to go on when a restore into `dir` started its swap and did not
/// finish, because the files there may then come from two different stations.
pub fn refuse_interrupted_restore(dir: &Path) -> Result<()> {
    if dir.join(RESTORE_MARKER_FILE).exists() {
        bail!(
            "a restore into {} was interrupted ({RESTORE_MARKER_FILE} is present), so its files \
             may come from two different stations — run the restore again with --force to \
             finish it",
            dir.display()
        );
    }
    Ok(())
}

/// Length and BLAKE3 digest of one archived file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDigest {
    /// Length in bytes.
    pub len: u64,
    /// BLAKE3 of the bytes.
    pub blake3: Hash,
}

impl FileDigest {
    fn of(bytes: &[u8]) -> Self {
        Self {
            len: bytes.len() as u64,
            blake3: Hash::of(bytes),
        }
    }
}

/// What a station signs about an archive it makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupManifest {
    /// The station key the archive belongs to.
    pub station: PublicKey,
    /// The station's clock when the backup was taken. Testimony shown to the
    /// operator; no check reads it.
    pub created_at: i64,
    /// `seq` of the last log entry in the archived ledger, `0` if it is empty.
    pub log_seq: u64,
    /// `content_hash` of that entry, all-zero if the ledger is empty.
    pub log_head: Hash,
    /// Every archived file by name.
    pub files: BTreeMap<String, FileDigest>,
}

impl From<BackupManifest> for CBOR {
    fn from(m: BackupManifest) -> Self {
        let mut files = Map::new();
        for (name, digest) in m.files {
            let mut entry = Map::new();
            entry.insert("len", digest.len);
            entry.insert("blake3", CBOR::to_byte_string(digest.blake3.to_bytes()));
            files.insert(name, entry);
        }
        let mut map = Map::new();
        map.insert("kind", BACKUP_MANIFEST_KIND);
        map.insert("v", BUNDLE_VERSION_SIGNED);
        map.insert("station", CBOR::to_byte_string(m.station.to_bytes()));
        map.insert("created_at", m.created_at);
        map.insert("log_seq", m.log_seq);
        map.insert("log_head", CBOR::to_byte_string(m.log_head.to_bytes()));
        map.insert("files", files);
        map.into()
    }
}

fn into_map(cbor: CBOR) -> core::result::Result<Map, dcbor::Error> {
    match cbor.into_case() {
        CBORCase::Map(map) => Ok(map),
        _ => Err(dcbor::Error::WrongType),
    }
}

fn extract_bytes<const N: usize>(
    map: &Map,
    key: &str,
) -> core::result::Result<[u8; N], dcbor::Error> {
    map.extract::<&str, CBOR>(key)?
        .try_into_byte_string()?
        .as_slice()
        .try_into()
        .map_err(|_| dcbor::Error::WrongType)
}

impl TryFrom<CBOR> for BackupManifest {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> core::result::Result<Self, Self::Error> {
        let map = into_map(cbor)?;
        if map.extract::<&str, String>("kind")? != BACKUP_MANIFEST_KIND
            || map.extract::<&str, u32>("v")? != BUNDLE_VERSION_SIGNED
        {
            return Err(dcbor::Error::WrongType);
        }
        let mut files = BTreeMap::new();
        for (name, entry) in into_map(map.extract::<&str, CBOR>("files")?)?.iter() {
            let entry = into_map(entry.clone())?;
            files.insert(
                name.clone().try_into()?,
                FileDigest {
                    len: entry.extract::<&str, u64>("len")?,
                    blake3: Hash::from_bytes(extract_bytes(&entry, "blake3")?),
                },
            );
        }
        Ok(Self {
            station: PublicKey::from_bytes(extract_bytes(&map, "station")?)
                .map_err(|_| dcbor::Error::WrongType)?,
            created_at: map.extract::<&str, i64>("created_at")?,
            log_seq: map.extract::<&str, u64>("log_seq")?,
            log_head: Hash::from_bytes(extract_bytes(&map, "log_head")?),
            files,
        })
    }
}

enum BundleAuth {
    Unsigned,
    Signed {
        manifest_bytes: Vec<u8>,
        signature: Signature,
    },
}

struct BackupBundle {
    files: BTreeMap<String, Vec<u8>>,
    auth: BundleAuth,
}

impl From<BackupBundle> for CBOR {
    fn from(b: BackupBundle) -> Self {
        let mut files = Map::new();
        for (name, bytes) in b.files {
            files.insert(name, CBOR::to_byte_string(bytes));
        }
        let mut m = Map::new();
        m.insert("files", CBOR::from(files));
        match b.auth {
            BundleAuth::Unsigned => m.insert("v", BUNDLE_VERSION_UNSIGNED),
            BundleAuth::Signed {
                manifest_bytes,
                signature,
            } => {
                m.insert("v", BUNDLE_VERSION_SIGNED);
                m.insert("manifest", CBOR::to_byte_string(manifest_bytes));
                m.insert("manifest_sig", CBOR::to_byte_string(signature.to_bytes()));
            }
        }
        m.into()
    }
}

impl BackupBundle {
    fn decode(plaintext: &[u8]) -> Result<Self> {
        let cbor = rrn_crypto::serialize::checked_from_data(plaintext)
            .context("parse decrypted backup bundle")?;
        Self::from_cbor(cbor).context("parse decrypted backup bundle")
    }

    fn from_cbor(cbor: CBOR) -> Result<Self> {
        let map = into_map(cbor)?;
        let mut files = BTreeMap::new();
        for (name, bytes) in into_map(map.extract::<&str, CBOR>("files")?)?.iter() {
            let name: String = name.clone().try_into()?;
            let bytes = bytes.clone().try_into_byte_string()?.as_slice().to_vec();
            files.insert(name, bytes);
        }
        let auth = match map.extract::<&str, u32>("v")? {
            BUNDLE_VERSION_UNSIGNED => BundleAuth::Unsigned,
            BUNDLE_VERSION_SIGNED => BundleAuth::Signed {
                manifest_bytes: map
                    .extract::<&str, CBOR>("manifest")?
                    .try_into_byte_string()?
                    .as_slice()
                    .to_vec(),
                signature: Signature::from_bytes(extract_bytes(&map, "manifest_sig")?)
                    .map_err(|e| anyhow::anyhow!("manifest signature: {e}"))?,
            },
            other => bail!(
                "unsupported backup bundle version {other} (this build supports \
                 {BUNDLE_VERSION_UNSIGNED} and {BUNDLE_VERSION_SIGNED})"
            ),
        };
        Ok(Self { files, auth })
    }

    fn seal(self, passphrase: &str, station: &PublicKey) -> Result<Vec<u8>> {
        let envelope = DualWrapEnvelope::seal(&to_canonical_bytes(self), passphrase, station)
            .context("seal backup archive")?;
        Ok(to_canonical_bytes(envelope))
    }
}

#[derive(Clone, Copy)]
enum ChainCheck {
    Hashes,
    HashesAndSignatures,
}

#[derive(PartialEq, Eq)]
struct LogTip {
    seq: u64,
    head: Hash,
}

/// The `log_head` recorded for a ledger with no entries.
fn empty_log_head() -> Hash {
    Hash::from_bytes([0u8; 32])
}

impl BackupManifest {
    fn log_tip(&self) -> LogTip {
        LogTip {
            seq: self.log_seq,
            head: self.log_head,
        }
    }
}

fn verified_log_tip(db_path: &Path, check: ChainCheck) -> Result<LogTip> {
    let db = Database::open(db_path).context("open the ledger")?;
    let log = AppendLog::new(&db);
    let seq = match check {
        ChainCheck::Hashes => log.verify_chain(),
        ChainCheck::HashesAndSignatures => log.verify_chain_deep(),
    }
    .context("the ledger does not verify")?;
    let head = log
        .tail()
        .context("read the ledger tail")?
        .map_or_else(empty_log_head, |entry| entry.content_hash);
    Ok(LogTip { seq, head })
}

fn remove_stranded_snapshots(data_dir: &Path) -> Result<()> {
    let entries = std::fs::read_dir(data_dir)
        .with_context(|| format!("look for old snapshots in {}", data_dir.display()))?;
    for entry in entries.flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with(SNAPSHOT_PREFIX)
        {
            if let Err(e) = std::fs::remove_dir_all(entry.path()) {
                tracing::warn!(
                    "could not remove the old snapshot {}: {e}",
                    entry.path().display()
                );
            }
        }
    }
    Ok(())
}

/// A backup's scratch directory and its hold on the data directory. The fields
/// drop in this order, so the directory is gone before the hold is.
struct Scratch {
    dir: tempfile::TempDir,
    _in_use: Hold,
}

struct Hold(std::fs::File);

impl Drop for Hold {
    fn drop(&mut self) {
        // Closing is not enough: a child that another thread is starting holds
        // a copy of the file, and with it the lock, until it execs.
        let _ = self.0.unlock();
    }
}

/// Makes a scratch directory inside `data_dir`, holding a shared lock on
/// `data_dir` itself: a lock file would belong to whoever first ran a backup.
fn scratch_dir(data_dir: &Path) -> Result<Scratch> {
    let in_use =
        std::fs::File::open(data_dir).with_context(|| format!("open {}", data_dir.display()))?;
    if in_use.try_lock().is_ok() {
        remove_stranded_snapshots(data_dir)?;
        in_use
            .unlock()
            .with_context(|| format!("unlock {}", data_dir.display()))?;
    }
    in_use
        .lock_shared()
        .with_context(|| format!("lock {}", data_dir.display()))?;

    let mut builder = tempfile::Builder::new();
    builder.prefix(SNAPSHOT_PREFIX);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    let dir = builder
        .tempdir_in(data_dir)
        .with_context(|| format!("create temp dir for db snapshot in {}", data_dir.display()))?;
    Ok(Scratch {
        dir,
        _in_use: Hold(in_use),
    })
}

/// Writes an encrypted, station-signed backup of the station at `data_dir` to
/// `out_path`.
///
/// `passphrase` must be the station wallet's passphrase: it is verified by
/// opening the wallet (a wrong passphrase fails here, before anything is
/// written), and it protects the archive. `now` is the station's clock, recorded
/// in the manifest for the operator to read at restore. A ledger whose chain
/// does not verify is not archived. Returns the path written.
pub fn create_backup(
    data_dir: &Path,
    passphrase: &str,
    out_path: &Path,
    now: i64,
) -> Result<PathBuf> {
    refuse_interrupted_restore(data_dir)?;

    let wallet = WalletContents::load_from_file(&data_dir.join(WALLET_FILE), passphrase)
        .context("open wallet (wrong passphrase, or not a station data dir)")?;
    let station = Keypair::from_secret(wallet.secret_key.clone());

    let db_path = data_dir.join(DB_FILE);
    if !db_path.exists() {
        bail!(
            "no database at {} — not a station data dir",
            db_path.display()
        );
    }

    let mut files = BTreeMap::new();

    // Consistent live snapshot of the ledger into a throwaway temp dir *inside
    // `data_dir`*, read into the bundle, then dropped. This is deliberate, not a
    // convenience: under the encrypted at-rest profile `data_dir` is the mounted
    // container (callers route backup through the state dir), so the plaintext
    // snapshot lands on the encrypted volume and never on a persistent plaintext
    // partition (ADR-0024). A `/dev/shm` tmpfs would satisfy that too but caps the
    // snapshot at available RAM and silently fell back to `/tmp` — on a Pi, the SD
    // card — when `/dev/shm` was unavailable, defeating the invariant. Under the
    // plaintext profile the database already lives here unencrypted, so a transient
    // sibling snapshot leaks nothing new.
    let scratch = scratch_dir(data_dir)?;
    let snap_path = scratch.dir.path().join("snapshot.db");
    rrn_storage::db::snapshot_to(&db_path, &snap_path).context("snapshot database")?;
    let tip = verified_log_tip(&snap_path, ChainCheck::Hashes)
        .context("refusing to archive this ledger")?;
    let db_bytes = std::fs::read(&snap_path).context("read database snapshot")?;
    files.insert(DB_FILE.to_string(), db_bytes);

    // Wallet verbatim (already encrypted).
    let wallet_bytes = std::fs::read(data_dir.join(WALLET_FILE)).context("read wallet file")?;
    files.insert(WALLET_FILE.to_string(), wallet_bytes);

    // Optional smaller files.
    for name in [PAIRED_FILE, CONFIG_FILE] {
        let path = data_dir.join(name);
        if path.exists() {
            let bytes = std::fs::read(&path).with_context(|| format!("read {name}"))?;
            files.insert(name.to_string(), bytes);
        }
    }

    let signed = SignedPayload::sign(
        BackupManifest {
            station: station.public_key(),
            created_at: now,
            log_seq: tip.seq,
            log_head: tip.head,
            files: files
                .iter()
                .map(|(name, bytes)| (name.clone(), FileDigest::of(bytes)))
                .collect(),
        },
        &station,
    );
    let bundle = BackupBundle {
        files,
        auth: BundleAuth::Signed {
            manifest_bytes: to_canonical_bytes(signed.payload),
            signature: signed.signature,
        },
    };
    let archive_bytes = bundle.seal(passphrase, &station.public_key())?;

    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    fsutil::write_private_atomic(out_path, &archive_bytes)
        .with_context(|| format!("write backup to {}", out_path.display()))?;

    Ok(out_path.to_path_buf())
}

/// Refuses a backup destination on the filesystem of `boot_dir` or of `/`
/// (ADR-0024). Judged by the nearest existing ancestor of `out_path`'s
/// directory, where the archive is written: a symlink at `out_path` is
/// replaced, not followed. A path with `..` is refused, because the missing
/// directories before it would let it climb out of the filesystem it was
/// judged by. Another partition of the same physical medium is not detected.
pub fn check_destination_off_boot_media(boot_dir: &Path, out_path: &Path) -> Result<()> {
    if out_path
        .components()
        .any(|c| c == std::path::Component::ParentDir)
    {
        bail!(
            "the backup path {} contains `..` — pass it without `..`",
            out_path.display()
        );
    }
    let absolute = if out_path.is_absolute() {
        out_path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("read the working directory")?
            .join(out_path)
    };
    let existing = absolute
        .ancestors()
        .skip(1)
        .find(|p| p.exists())
        .context("no part of the backup path exists")?;
    for disk in [boot_dir, Path::new("/")] {
        if fsutil::same_filesystem(existing, disk)
            .with_context(|| format!("compare {} with {}", existing.display(), disk.display()))?
        {
            bail!(
                "under the encrypted profile a backup must not go to the boot directory's \
                 filesystem or the root filesystem ({}) — pass --out on a mounted USB stick or \
                 other separate media",
                out_path.display()
            );
        }
    }
    Ok(())
}

/// How a restore treats its destination.
#[derive(Clone, Copy, Debug)]
pub struct RestoreOptions {
    /// Overwrite a destination that already holds a wallet or a database.
    pub force: bool,
    /// Install the archived `config.toml` as the live config. When `false` it is
    /// written beside as [`RESTORED_CONFIG_FILE`] for the operator to review.
    pub adopt_config: bool,
}

/// What a verified archive says about itself, for the operator to read before
/// the restore replaces anything.
#[derive(Clone, Debug)]
pub struct RestoreSummary {
    /// The station the archive belongs to.
    pub address: Address,
    /// The station's clock when the backup was taken. `None` for a format-1
    /// archive, which records none.
    pub created_at: Option<i64>,
    /// `seq` of the last entry in the verified ledger.
    pub log_seq: u64,
    /// Bundle format: [`BUNDLE_VERSION_SIGNED`], or `1` for an unsigned archive.
    pub format: u32,
    /// The name the archived `config.toml` will be written under: `config.toml`
    /// when adopted, [`RESTORED_CONFIG_FILE`] when not. `None` if the archive
    /// carried no config.
    pub config_written_as: Option<&'static str>,
}

/// A fully verified archive, unpacked into a staging directory inside its
/// destination and waiting to be swapped in.
///
/// Nothing in the destination has changed yet. Dropping this value removes the
/// staging directory and leaves the destination as it was.
pub struct StagedRestore {
    dest: PathBuf,
    staging: tempfile::TempDir,
    summary: RestoreSummary,
    has_paired: bool,
    has_wallet: bool,
}

enum Unlock<'a> {
    Passphrase(&'a str),
    Secret(&'a SecretKey),
}

/// Verifies the archive at `archive_path` with the station passphrase and
/// stages it for `dest`.
///
/// Refuses a destination that already holds a wallet or database unless
/// `options.force` is set, so a restore cannot silently clobber a live station.
pub fn stage_with_passphrase(
    archive_path: &Path,
    dest: &Path,
    passphrase: &str,
    options: RestoreOptions,
) -> Result<StagedRestore> {
    stage(archive_path, dest, Unlock::Passphrase(passphrase), options)
}

/// Verifies the archive at `archive_path` with the station's **secret key** and
/// stages it for `dest` — the path taken after a lost passphrase, once the key
/// has been reconstructed from a threshold of holders.
///
/// This path cannot rely on the passphrase to authenticate the archive, so it
/// accepts only a manifest signed by `secret`'s own key and refuses unsigned
/// format-1 archives. The archived wallet is not staged (it is locked under
/// the lost passphrase); the caller supplies a re-keyed one with
/// [`StagedRestore::put_wallet`]. The archived `config.toml` is never adopted.
pub fn stage_with_secret(
    archive_path: &Path,
    dest: &Path,
    secret: &SecretKey,
    force: bool,
) -> Result<StagedRestore> {
    let options = RestoreOptions {
        force,
        adopt_config: false,
    };
    stage(archive_path, dest, Unlock::Secret(secret), options)
}

/// Restores an encrypted backup archive into `dest_dir` with the passphrase:
/// [`stage_with_passphrase`], then [`StagedRestore::commit`]. Returns the
/// restored station's address.
pub fn restore_backup(
    archive_path: &Path,
    dest_dir: &Path,
    passphrase: &str,
    options: RestoreOptions,
) -> Result<Address> {
    stage_with_passphrase(archive_path, dest_dir, passphrase, options)?.commit()
}

/// What vouches for a verified archive.
enum ArchiveAuth {
    /// A manifest signed by the station key.
    StationManifest(BackupManifest),
    /// Only the passphrase wrap, an AEAD that a passphrase holder alone can
    /// make. This is all an unsigned format-1 archive has.
    PassphraseWrap,
}

impl ArchiveAuth {
    fn manifest(&self) -> Option<&BackupManifest> {
        match self {
            Self::StationManifest(manifest) => Some(manifest),
            Self::PassphraseWrap => None,
        }
    }
}

struct VerifiedArchive {
    address: Address,
    auth: ArchiveAuth,
    files: BTreeMap<String, Vec<u8>>,
}

fn open_and_verify(archive_path: &Path, unlock: &Unlock<'_>) -> Result<VerifiedArchive> {
    let archive_bytes = std::fs::read(archive_path)
        .with_context(|| format!("read archive {}", archive_path.display()))?;
    let envelope: DualWrapEnvelope =
        from_canonical_bytes(&archive_bytes).context("parse backup archive")?;
    let station = PublicKey::from_bytes(envelope.recipient_public_key())
        .map_err(|e| anyhow::anyhow!("archive carried an invalid station key: {e}"))?;
    let address = Address::from_public_key(station);

    let plaintext = match unlock {
        Unlock::Passphrase(passphrase) => envelope
            .open_with_passphrase(passphrase)
            .context("decrypt backup (wrong passphrase, or corrupt archive)")?,
        Unlock::Secret(secret) => {
            if Keypair::from_secret((*secret).clone()).public_key() != station {
                bail!("backup archive was not made for the recovered station key");
            }
            envelope
                .open_with_secret_key(secret)
                .context("open backup with the recovered key")?
        }
    };
    let bundle = BackupBundle::decode(&plaintext)?;

    let auth = match (bundle.auth, unlock) {
        (
            BundleAuth::Signed {
                manifest_bytes,
                signature,
            },
            _,
        ) => ArchiveAuth::StationManifest(verify_manifest(&manifest_bytes, signature, station)?),
        (BundleAuth::Unsigned, Unlock::Passphrase(_)) => ArchiveAuth::PassphraseWrap,
        // The key wrap is a sealed box anyone can make for the station's
        // public key, so nothing vouches for this archive.
        (BundleAuth::Unsigned, Unlock::Secret(_)) => {
            bail!("unsigned (format 1) archives cannot be restored without the passphrase")
        }
    };
    check_files(&bundle.files, auth.manifest())?;
    if let Unlock::Passphrase(passphrase) = unlock {
        check_archived_wallet(&bundle.files[WALLET_FILE], passphrase, &address)?;
    }
    Ok(VerifiedArchive {
        address,
        auth,
        files: bundle.files,
    })
}

fn stage(
    archive_path: &Path,
    dest: &Path,
    unlock: Unlock<'_>,
    options: RestoreOptions,
) -> Result<StagedRestore> {
    let archive = open_and_verify(archive_path, &unlock)?;

    let occupied = dest.join(WALLET_FILE).exists() || dest.join(DB_FILE).exists();
    if occupied && !options.force {
        bail!(
            "{} already contains a station (wallet or database present); \
             pass --force to overwrite",
            dest.display()
        );
    }
    if options.force {
        refuse_if_armed_for_another_station(dest, &archive.address)?;
    }

    let created_dest = !dest.exists();
    let staged = unpack_and_verify_ledger(archive, dest, &unlock, options.adopt_config);
    if staged.is_err() && created_dest {
        remove_dir_if_empty(dest);
    }
    staged
}

fn unpack_and_verify_ledger(
    archive: VerifiedArchive,
    dest: &Path,
    unlock: &Unlock<'_>,
    adopt_config: bool,
) -> Result<StagedRestore> {
    fsutil::create_private_dir_all(dest).with_context(|| format!("create {}", dest.display()))?;
    remove_stale_staging(dest)?;
    let staging = new_staging_dir(dest)?;

    let stage_wallet = matches!(unlock, Unlock::Passphrase(_));
    let config_name = if adopt_config {
        CONFIG_FILE
    } else {
        RESTORED_CONFIG_FILE
    };
    for (name, bytes) in &archive.files {
        let staged_name = match name.as_str() {
            WALLET_FILE if !stage_wallet => continue,
            CONFIG_FILE => config_name,
            other => other,
        };
        write_staged(staging.path(), staged_name, bytes)?;
    }

    let tip = verified_log_tip(
        &staging.path().join(DB_FILE),
        ChainCheck::HashesAndSignatures,
    )
    .context("verify the archived ledger")?;
    if let ArchiveAuth::StationManifest(manifest) = &archive.auth {
        if tip != manifest.log_tip() {
            bail!("the archived ledger does not end where its manifest says");
        }
    }
    for suffix in ["-wal", "-shm"] {
        if staging.path().join(format!("{DB_FILE}{suffix}")).exists() {
            bail!("the archived ledger left a {suffix} file after verification");
        }
    }

    Ok(StagedRestore {
        dest: dest.to_path_buf(),
        summary: RestoreSummary {
            address: archive.address,
            created_at: archive.auth.manifest().map(|m| m.created_at),
            log_seq: tip.seq,
            format: match archive.auth {
                ArchiveAuth::PassphraseWrap => BUNDLE_VERSION_UNSIGNED,
                ArchiveAuth::StationManifest(_) => BUNDLE_VERSION_SIGNED,
            },
            config_written_as: archive
                .files
                .contains_key(CONFIG_FILE)
                .then_some(config_name),
        },
        has_paired: archive.files.contains_key(PAIRED_FILE),
        has_wallet: stage_wallet,
        staging,
    })
}

fn verify_manifest(
    manifest_bytes: &[u8],
    signature: Signature,
    station: PublicKey,
) -> Result<BackupManifest> {
    const NOT_SIGNED: &str = "backup manifest is not signed by this station";
    let payload: BackupManifest = from_canonical_bytes(manifest_bytes).context(NOT_SIGNED)?;
    let signed = SignedPayload {
        payload,
        signer: station,
        signature,
    };
    if signed.verify().is_err() || signed.payload.station != station {
        bail!(NOT_SIGNED);
    }
    Ok(signed.payload)
}

fn check_files(files: &BTreeMap<String, Vec<u8>>, manifest: Option<&BackupManifest>) -> Result<()> {
    if let Some(manifest) = manifest {
        if !files.keys().eq(manifest.files.keys()) {
            bail!("backup archive file set does not match its manifest");
        }
    }
    for required in [DB_FILE, WALLET_FILE] {
        if !files.contains_key(required) {
            bail!("backup archive is missing {required}");
        }
    }
    if let Some(name) = files.keys().find(|n| !ALLOWED_FILES.contains(&n.as_str())) {
        bail!("backup archive carries an unexpected file {name:?}");
    }
    if let Some(manifest) = manifest {
        for (name, bytes) in files {
            if manifest.files[name] != FileDigest::of(bytes) {
                bail!("backup file digest mismatch for {name}");
            }
        }
    }
    Ok(())
}

fn check_archived_wallet(wallet_bytes: &[u8], passphrase: &str, station: &Address) -> Result<()> {
    let wallet = from_canonical_bytes::<EncryptedWallet>(wallet_bytes)
        .context("parse the archived wallet")?
        .decrypt(passphrase)
        .context("open the archived wallet with the passphrase")?;
    if wallet.address != *station {
        bail!("the archived wallet does not hold the archive's station key");
    }
    Ok(())
}

fn refuse_if_armed_for_another_station(dest: &Path, station: &Address) -> Result<()> {
    let path = dest.join(RECOVERY_FILE);
    if !path.exists() {
        return Ok(());
    }
    let armed_for = RecoveryPackage::load_from_file(&path)
        .with_context(|| format!("read {}", path.display()))?
        .recovery_metadata
        .original_address;
    if armed_for != *station {
        bail!(
            "refusing to restore over a directory armed for a different station \
             ({armed_for}; the archive is {station})"
        );
    }
    Ok(())
}

fn remove_stale_staging(dest: &Path) -> Result<()> {
    for entry in std::fs::read_dir(dest).with_context(|| format!("list {}", dest.display()))? {
        let entry = entry?;
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with(STAGING_PREFIX)
        {
            continue;
        }
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        }
        .with_context(|| format!("remove stale {}", path.display()))?;
    }
    Ok(())
}

/// A fresh owner-only staging directory inside `dest`, so it is on the same
/// filesystem and every move out of it is a `rename(2)`.
fn new_staging_dir(dest: &Path) -> Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(STAGING_PREFIX);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder
        .tempdir_in(dest)
        .with_context(|| format!("create a staging directory in {}", dest.display()))
}

fn write_staged(staging: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    if name.contains('/') || name.contains('\\') || name.contains("..") {
        bail!("refusing to restore suspicious filename {name:?}");
    }
    let path = staging.join(name);
    let mut file =
        fsutil::create_private_file(&path).with_context(|| format!("create {}", path.display()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .with_context(|| format!("write {}", path.display()))
}

fn remove_dir_if_empty(path: &Path) {
    let _ = std::fs::remove_dir(path);
}

/// Creates the marker as a new file. One left by an interrupted restore is
/// replaced, and a symlink planted under its name is never written through.
fn write_fresh_marker(marker: &Path) -> Result<()> {
    remove_if_present(marker)?;
    fsutil::create_private_file(marker)
        .and_then(|file| file.sync_all())
        .with_context(|| format!("write {}", marker.display()))
}

fn remove_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

impl StagedRestore {
    /// What the verified archive holds.
    pub fn summary(&self) -> &RestoreSummary {
        &self.summary
    }

    /// Stages `wallet`, encrypted under `passphrase`, as the wallet this
    /// restore installs. It must hold the archive's station key.
    pub fn put_wallet(&mut self, wallet: &WalletContents, passphrase: &str) -> Result<()> {
        if wallet.address != self.summary.address {
            bail!("the wallet does not hold the archive's station key");
        }
        wallet
            .save_to_file(&self.staging.path().join(WALLET_FILE), passphrase)
            .context("stage the wallet")?;
        self.has_wallet = true;
        Ok(())
    }

    /// Swaps the staged files into the destination and returns the restored
    /// station's address.
    ///
    /// Every move is a rename within one filesystem, made under
    /// [`RESTORE_MARKER_FILE`]. If this is interrupted the marker stays, a
    /// station refuses to start on the half-swapped directory, and running the
    /// restore again completes it.
    pub fn commit(self) -> Result<Address> {
        if !self.has_wallet {
            bail!("no wallet was staged for this restore");
        }
        let dest = self.dest.as_path();
        let staged = self.staging.path();
        let install = |name: &str| {
            std::fs::rename(staged.join(name), dest.join(name))
                .with_context(|| format!("move {name} into {}", dest.display()))
        };
        let sync_dest =
            || fsutil::fsync_dir(dest).with_context(|| format!("sync {}", dest.display()));

        let review = crate::restore_review::prepare(
            dest,
            staged,
            self.summary.address,
            self.summary.created_at,
        )?;

        let marker = dest.join(RESTORE_MARKER_FILE);
        write_fresh_marker(&marker)?;
        let swap = || -> Result<()> {
            fsutil::write_private_atomic(
                &dest.join(crate::restore_review::RESTORE_REVIEW_FILE),
                &review,
            )
            .context("record that the restore awaits review")?;
            sync_dest()?;

            forget_last_backup(dest)?;
            for suffix in DB_SIDECAR_SUFFIXES {
                remove_if_present(&dest.join(format!("{DB_FILE}{suffix}")))?;
            }
            install(DB_FILE)?;
            if self.has_paired {
                install(PAIRED_FILE)?;
            } else {
                remove_if_present(&dest.join(PAIRED_FILE))?;
            }
            if let Some(config_name) = self.summary.config_written_as {
                install(config_name)?;
            }
            install(WALLET_FILE)?;

            sync_dest()?;
            std::fs::remove_file(&marker).with_context(|| format!("remove {}", marker.display()))
        };
        swap().with_context(|| {
            format!(
                "the restore into {} stopped partway, so the directory is marked as an \
                 interrupted restore ({RESTORE_MARKER_FILE}) and a station will refuse to start \
                 there until a restore completes — fix the cause that follows and run the \
                 restore again with --force",
                dest.display()
            )
        })?;
        sync_dest()?;
        Ok(self.summary.address)
    }
}

/// The station address recorded (in the clear) in an archive's envelope.
fn envelope_address(envelope: &DualWrapEnvelope) -> Result<Address> {
    let public = PublicKey::from_bytes(envelope.recipient_public_key())
        .map_err(|e| anyhow::anyhow!("archive carried an invalid station key: {e}"))?;
    Ok(Address::from_public_key(public))
}

/// Reads which station an archive belongs to without decrypting it — the
/// envelope records the station's public key in the clear. Used by recovery to
/// learn the target address before the key has been reconstructed.
pub fn archive_address(archive_path: &Path) -> Result<Address> {
    let archive_bytes = std::fs::read(archive_path)
        .with_context(|| format!("read archive {}", archive_path.display()))?;
    let envelope: DualWrapEnvelope =
        from_canonical_bytes(&archive_bytes).context("parse backup archive")?;
    envelope_address(&envelope)
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    #[derive(Clone)]
    struct Note(u64);

    impl From<Note> for CBOR {
        fn from(n: Note) -> Self {
            n.0.into()
        }
    }

    pub(crate) fn seed_ledger(db_path: &Path, signer: &Keypair, entries: u64) {
        let db = Database::open(db_path).unwrap();
        rrn_storage::migrations::run(&db).unwrap();
        let mut log = AppendLog::new(&db);
        for n in 0..entries {
            log.append(SignedPayload::sign(Note(n), signer), 1_000)
                .unwrap();
        }
    }

    pub(crate) fn ledger_bytes(signer: &Keypair, entries: u64) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(DB_FILE);
        seed_ledger(&path, signer, entries);
        std::fs::read(path).unwrap()
    }

    pub(crate) fn forge_entry_signature(db_path: &Path, seq: i64) {
        let conn = rusqlite::Connection::open(db_path).unwrap();
        let mut blob: Vec<u8> = conn
            .query_row(
                "SELECT payload FROM log_entries WHERE seq = ?1",
                [seq],
                |row| row.get(0),
            )
            .unwrap();
        blob[32] ^= 0x01;
        conn.execute(
            "UPDATE log_entries SET payload = ?1 WHERE seq = ?2",
            rusqlite::params![blob, seq],
        )
        .unwrap();
    }

    pub(crate) fn wallet_bytes(wallet: &WalletContents, passphrase: &str) -> Vec<u8> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(WALLET_FILE);
        wallet.save_to_file(&path, passphrase).unwrap();
        std::fs::read(path).unwrap()
    }

    pub(crate) fn manifest_for(
        files: &BTreeMap<String, Vec<u8>>,
        station: PublicKey,
    ) -> BackupManifest {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join(DB_FILE);
        std::fs::write(&db_path, &files[DB_FILE]).unwrap();
        let tail = AppendLog::new(&Database::open(&db_path).unwrap())
            .tail()
            .unwrap();
        BackupManifest {
            station,
            created_at: 1_700_000_000,
            log_seq: tail.as_ref().map_or(0, |entry| entry.seq),
            log_head: tail.map_or(Hash::from_bytes([0u8; 32]), |entry| entry.content_hash),
            files: files
                .iter()
                .map(|(name, bytes)| (name.clone(), FileDigest::of(bytes)))
                .collect(),
        }
    }

    pub(crate) fn seal_bundle_for_test(
        files: BTreeMap<String, Vec<u8>>,
        manifest: Option<(Vec<u8>, Signature)>,
        passphrase: &str,
        recipient: &PublicKey,
    ) -> Vec<u8> {
        let auth = match manifest {
            None => BundleAuth::Unsigned,
            Some((manifest_bytes, signature)) => BundleAuth::Signed {
                manifest_bytes,
                signature,
            },
        };
        BackupBundle { files, auth }
            .seal(passphrase, recipient)
            .unwrap()
    }

    pub(crate) fn seal_signed(
        files: BTreeMap<String, Vec<u8>>,
        manifest: BackupManifest,
        signer: &Keypair,
        passphrase: &str,
        recipient: &PublicKey,
    ) -> Vec<u8> {
        let signed = SignedPayload::sign(manifest, signer);
        seal_bundle_for_test(
            files,
            Some((to_canonical_bytes(signed.payload), signed.signature)),
            passphrase,
            recipient,
        )
    }

    pub(crate) fn write_archive(bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("archive.rrnbak");
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    pub(crate) fn dir_contents(dir: &Path) -> BTreeMap<String, Option<Vec<u8>>> {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return BTreeMap::new();
        };
        entries
            .map(|entry| {
                let entry = entry.unwrap();
                let bytes = entry
                    .file_type()
                    .unwrap()
                    .is_file()
                    .then(|| std::fs::read(entry.path()).unwrap());
                (entry.file_name().to_string_lossy().into_owned(), bytes)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;
    use crate::restore_review::RESTORE_REVIEW_FILE;

    #[test]
    fn a_scratch_directory_holds_the_data_directory_while_it_exists() {
        let data = tempfile::tempdir().unwrap();
        let scratch = scratch_dir(data.path()).unwrap();
        let other = std::fs::File::open(data.path()).unwrap();
        assert!(other.try_lock().is_err(), "a second backup could sweep");

        let made = scratch.dir.path().to_path_buf();
        drop(scratch);
        assert!(!made.exists());
        other.try_lock().unwrap();
    }

    const NOW: i64 = 1_700_000_000;
    const PASS: &str = "pw123";

    const ADOPT: RestoreOptions = RestoreOptions {
        force: false,
        adopt_config: true,
    };
    const FORCE: RestoreOptions = RestoreOptions {
        force: true,
        adopt_config: true,
    };

    fn seed_data_dir(dir: &Path, passphrase: &str) -> Keypair {
        let wallet = WalletContents::create_new();
        wallet
            .save_to_file(&dir.join(WALLET_FILE), passphrase)
            .unwrap();
        let station = Keypair::from_secret(wallet.secret_key.clone());
        seed_ledger(&dir.join(DB_FILE), &station, 3);
        std::fs::write(dir.join(PAIRED_FILE), b"{\"mobiles\":[]}").unwrap();
        std::fs::write(dir.join(CONFIG_FILE), b"# config\n").unwrap();
        station
    }

    fn address_of(keypair: &Keypair) -> Address {
        Address::from_public_key(keypair.public_key())
    }

    fn station_files(passphrase: &str) -> (Keypair, BTreeMap<String, Vec<u8>>) {
        let wallet = WalletContents::create_new();
        let station = Keypair::from_secret(wallet.secret_key.clone());
        let files = BTreeMap::from([
            (DB_FILE.to_string(), ledger_bytes(&station, 3)),
            (WALLET_FILE.to_string(), wallet_bytes(&wallet, passphrase)),
            (PAIRED_FILE.to_string(), b"{\"mobiles\":[]}".to_vec()),
            (CONFIG_FILE.to_string(), b"# config\n".to_vec()),
        ]);
        (station, files)
    }

    fn assert_refused(archive: &[u8], phrase: &str) {
        let (_guard, path) = write_archive(archive);
        let parent = tempfile::tempdir().unwrap();
        let dest = parent.path().join("dest");
        let err = restore_backup(&path, &dest, PASS, ADOPT).unwrap_err();
        assert!(format!("{err:#}").contains(phrase), "{err:#}");
        assert!(dir_contents(&dest).is_empty(), "nothing written");
    }

    #[test]
    fn manifest_round_trips_and_checks_kind_and_version() {
        let (station, files) = station_files(PASS);
        let manifest = manifest_for(&files, station.public_key());
        assert_eq!(manifest.log_seq, 3);
        let bytes = to_canonical_bytes(manifest.clone());
        assert_eq!(
            from_canonical_bytes::<BackupManifest>(&bytes).unwrap(),
            manifest
        );

        let with = |key: &str, value: CBOR| {
            let mut map = into_map(CBOR::from(manifest.clone())).unwrap();
            map.insert(key, value);
            to_canonical_bytes(CBOR::from(map))
        };
        for bytes in [
            with("kind", "rrn.station.other".into()),
            with("v", 3.into()),
        ] {
            assert!(from_canonical_bytes::<BackupManifest>(&bytes).is_err());
        }
    }

    #[test]
    fn backup_then_restore_round_trips() {
        let src = tempfile::tempdir().unwrap();
        let addr = address_of(&seed_data_dir(src.path(), PASS));

        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), PASS, &archive, NOW).unwrap();
        assert!(archive.exists());

        let dest = tempfile::tempdir().unwrap();
        let staged = stage_with_passphrase(&archive, dest.path(), PASS, ADOPT).unwrap();
        let summary = staged.summary().clone();
        assert_eq!(summary.address, addr);
        assert_eq!(summary.created_at, Some(NOW));
        assert_eq!(summary.log_seq, 3);
        assert_eq!(summary.format, BUNDLE_VERSION_SIGNED);
        assert_eq!(summary.config_written_as, Some(CONFIG_FILE));
        assert_eq!(staged.commit().unwrap(), addr);

        let restored = dir_contents(dest.path());
        assert_eq!(
            restored.keys().map(String::as_str).collect::<Vec<_>>(),
            [
                CONFIG_FILE,
                PAIRED_FILE,
                RESTORE_REVIEW_FILE,
                DB_FILE,
                WALLET_FILE
            ],
            "the four files and the pending review: no marker, no staging directory"
        );
        let w = WalletContents::load_from_file(&dest.path().join(WALLET_FILE), PASS).unwrap();
        assert_eq!(w.address, addr);
        let db = Database::open(&dest.path().join(DB_FILE)).unwrap();
        assert_eq!(AppendLog::new(&db).verify_chain_deep().unwrap(), 3);
    }

    #[test]
    fn wrong_passphrase_cannot_create_or_restore() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), "right");
        let archive = src.path().join("out.rrnbak");

        // Wrong passphrase is caught up front, before writing.
        assert!(create_backup(src.path(), "wrong", &archive, NOW).is_err());

        create_backup(src.path(), "right", &archive, NOW).unwrap();
        let dest = tempfile::tempdir().unwrap();
        assert!(restore_backup(&archive, dest.path(), "wrong", ADOPT).is_err());
        assert!(dir_contents(dest.path()).is_empty(), "nothing written");
    }

    #[test]
    fn restore_refuses_to_clobber_without_force() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), "pw");
        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), "pw", &archive, NOW).unwrap();

        // Destination already holds a station.
        let dest = tempfile::tempdir().unwrap();
        seed_data_dir(dest.path(), "pw");
        assert!(
            restore_backup(&archive, dest.path(), "pw", ADOPT).is_err(),
            "must refuse without --force"
        );
        assert!(
            restore_backup(&archive, dest.path(), "pw", FORCE).is_ok(),
            "--force overwrites"
        );
    }

    #[cfg(unix)]
    #[test]
    fn archive_is_written_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        let out = tempfile::tempdir().unwrap();
        let archive = out.path().join("b.rrnbak");
        let stale = out.path().join("b.rrnbak.tmp");
        std::fs::write(&stale, b"left by a crash").unwrap();
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();

        create_backup(src.path(), PASS, &archive, NOW).unwrap();

        let mode = std::fs::metadata(&archive).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "mode was {mode:o}");
        assert!(!stale.exists());
    }

    #[test]
    fn destination_on_the_boot_filesystem_is_refused() {
        let boot = tempfile::tempdir().unwrap();
        for out in [
            boot.path().join("x.rrnbak"),
            boot.path().join("not/yet/made/x.rrnbak"),
        ] {
            let err = check_destination_off_boot_media(boot.path(), &out).unwrap_err();
            assert!(
                format!("{err:#}")
                    .contains("the boot directory's filesystem or the root filesystem"),
                "{err:#}"
            );
        }
    }

    /// `/dev` is a filesystem of its own, and the missing directory under it
    /// makes every ancestor past it look absent, so judging this path by its
    /// nearest existing ancestor would accept it and write into the boot dir.
    #[test]
    fn a_destination_climbing_back_with_dot_dot_is_refused() {
        let boot = tempfile::tempdir().unwrap();
        let boot_abs = std::fs::canonicalize(boot.path()).unwrap();
        let out = Path::new("/dev/rrn-missing/../..")
            .join(boot_abs.strip_prefix("/").unwrap())
            .join("x.rrnbak");
        let err = check_destination_off_boot_media(boot.path(), &out).unwrap_err();
        assert!(format!("{err:#}").contains("contains `..`"), "{err:#}");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_destination_is_judged_by_its_directory() {
        let boot = tempfile::tempdir().unwrap();
        let out = boot.path().join("x.rrnbak");
        std::os::unix::fs::symlink("/dev/null", &out).unwrap();
        let err = check_destination_off_boot_media(boot.path(), &out).unwrap_err();
        assert!(
            format!("{err:#}").contains("the boot directory's filesystem or the root filesystem"),
            "{err:#}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn destination_on_another_filesystem_is_accepted() {
        let boot = tempfile::tempdir().unwrap();
        check_destination_off_boot_media(boot.path(), Path::new("/dev/shm/rrn-test.rrnbak"))
            .unwrap();
    }

    #[test]
    fn create_backup_refuses_a_half_restored_directory() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        std::fs::write(src.path().join(RESTORE_MARKER_FILE), b"").unwrap();

        let archive = src.path().join("out.rrnbak");
        let err = create_backup(src.path(), PASS, &archive, NOW).unwrap_err();
        assert!(format!("{err:#}").contains("was interrupted"), "{err:#}");
        assert!(!archive.exists());
    }

    #[cfg(unix)]
    #[test]
    fn commit_does_not_write_through_a_symlink_planted_as_the_marker() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), PASS, &archive, NOW).unwrap();

        let dest = tempfile::tempdir().unwrap();
        let target = src.path().join("target");
        std::fs::write(&target, b"not to be truncated").unwrap();
        std::os::unix::fs::symlink(&target, dest.path().join(RESTORE_MARKER_FILE)).unwrap();

        restore_backup(&archive, dest.path(), PASS, ADOPT).unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"not to be truncated");
        assert!(dest
            .path()
            .join(RESTORE_MARKER_FILE)
            .symlink_metadata()
            .is_err());
    }

    #[test]
    fn a_failed_swap_leaves_the_marker_and_says_how_to_finish() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), PASS, &archive, NOW).unwrap();

        let dest = tempfile::tempdir().unwrap();
        std::fs::create_dir(dest.path().join(PAIRED_FILE)).unwrap();

        let err = format!(
            "{:#}",
            restore_backup(&archive, dest.path(), PASS, ADOPT).unwrap_err()
        );
        assert!(err.contains("interrupted restore"), "{err}");
        assert!(err.contains("--force"), "{err}");
        assert!(err.contains(PAIRED_FILE), "{err}");
        assert!(dest.path().join(RESTORE_MARKER_FILE).exists());
        assert!(refuse_interrupted_restore(dest.path()).is_err());

        std::fs::remove_dir(dest.path().join(PAIRED_FILE)).unwrap();
        restore_backup(&archive, dest.path(), PASS, FORCE).unwrap();
        assert!(!dest.path().join(RESTORE_MARKER_FILE).exists());
    }

    #[test]
    fn create_backup_refuses_a_ledger_whose_chain_is_broken() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        rusqlite::Connection::open(src.path().join(DB_FILE))
            .unwrap()
            .execute("DELETE FROM log_entries WHERE seq = 2", [])
            .unwrap();

        let archive = src.path().join("out.rrnbak");
        let err = create_backup(src.path(), PASS, &archive, NOW).unwrap_err();
        assert!(format!("{err:#}").contains("sequence gap"), "{err:#}");
        assert!(!archive.exists());
    }

    #[test]
    fn archive_signed_by_another_key_is_refused_on_the_passphrase_path() {
        let (station, files) = station_files(PASS);
        let other = Keypair::generate();
        let phrase = "backup manifest is not signed by this station";

        let manifest = manifest_for(&files, station.public_key());
        let archive = seal_signed(files.clone(), manifest, &other, PASS, &station.public_key());
        assert_refused(&archive, phrase);

        let manifest = manifest_for(&files, other.public_key());
        let archive = seal_signed(files, manifest, &other, PASS, &station.public_key());
        assert_refused(&archive, phrase);
    }

    #[test]
    fn tampered_file_and_unexpected_name_and_missing_file_are_refused() {
        let (station, files) = station_files(PASS);
        let station_pub = station.public_key();
        let truthful = manifest_for(&files, station_pub);

        let mut tampered = files.clone();
        tampered.get_mut(PAIRED_FILE).unwrap().push(b' ');
        assert_refused(
            &seal_signed(tampered, truthful.clone(), &station, PASS, &station_pub),
            "backup file digest mismatch",
        );

        let mut missing = files.clone();
        missing.remove(PAIRED_FILE);
        assert_refused(
            &seal_signed(missing, truthful.clone(), &station, PASS, &station_pub),
            "backup archive file set does not match its manifest",
        );

        let mut added = files.clone();
        added.insert("station.db-wal".to_string(), b"junk".to_vec());
        assert_refused(
            &seal_signed(added.clone(), truthful, &station, PASS, &station_pub),
            "backup archive file set does not match its manifest",
        );

        let manifest = manifest_for(&added, station_pub);
        assert_refused(
            &seal_signed(added, manifest, &station, PASS, &station_pub),
            "backup archive carries an unexpected file",
        );

        let mut manifest = manifest_for(&files, station_pub);
        manifest.files.remove(DB_FILE);
        let mut no_ledger = files;
        no_ledger.remove(DB_FILE);
        assert_refused(
            &seal_signed(no_ledger, manifest, &station, PASS, &station_pub),
            "backup archive is missing station.db",
        );
    }

    #[test]
    fn format_1_archive_still_restores_with_the_passphrase() {
        let (station, files) = station_files(PASS);
        let archive = seal_bundle_for_test(files.clone(), None, PASS, &station.public_key());
        let (_guard, path) = write_archive(&archive);

        let dest = tempfile::tempdir().unwrap();
        let staged = stage_with_passphrase(&path, dest.path(), PASS, ADOPT).unwrap();
        assert_eq!(staged.summary().format, 1);
        assert_eq!(staged.summary().created_at, None);
        assert_eq!(staged.summary().log_seq, 3);
        assert_eq!(staged.commit().unwrap(), address_of(&station));

        let mut extra = files;
        extra.insert("evil.sh".to_string(), b"#!/bin/sh\n".to_vec());
        assert_refused(
            &seal_bundle_for_test(extra, None, PASS, &station.public_key()),
            "backup archive carries an unexpected file",
        );
    }

    #[test]
    fn wallet_that_does_not_match_the_archive_station_is_refused() {
        let (station, mut files) = station_files(PASS);
        files.insert(
            WALLET_FILE.to_string(),
            wallet_bytes(&WalletContents::create_new(), PASS),
        );
        let manifest = manifest_for(&files, station.public_key());
        assert_refused(
            &seal_signed(files, manifest, &station, PASS, &station.public_key()),
            "the archived wallet does not hold the archive's station key",
        );
    }

    #[test]
    fn restore_removes_stale_sidecars_and_writes_private_files() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), PASS, &archive, NOW).unwrap();

        let dest = tempfile::tempdir().unwrap();
        seed_data_dir(dest.path(), "another station");
        let sidecars = ["station.db-wal", "station.db-shm"].map(|name| dest.path().join(name));
        for sidecar in &sidecars {
            std::fs::write(sidecar, b"left over from the station that was here").unwrap();
        }

        restore_backup(&archive, dest.path(), PASS, FORCE).unwrap();

        for sidecar in &sidecars {
            assert!(!sidecar.exists(), "{} removed", sidecar.display());
        }
        #[cfg(unix)]
        for name in [WALLET_FILE, DB_FILE, PAIRED_FILE] {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dest.path().join(name))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "{name} is owner-only");
        }
        let db = Database::open(&dest.path().join(DB_FILE)).unwrap();
        assert_eq!(AppendLog::new(&db).verify_chain_deep().unwrap(), 3);
    }

    #[test]
    fn a_restore_whose_chain_fails_leaves_the_destination_untouched() {
        let (station, mut files) = station_files(PASS);
        let scratch = tempfile::tempdir().unwrap();
        let forged_db = scratch.path().join(DB_FILE);
        seed_ledger(&forged_db, &station, 3);
        forge_entry_signature(&forged_db, 2);
        files.insert(DB_FILE.to_string(), std::fs::read(&forged_db).unwrap());
        let manifest = manifest_for(&files, station.public_key());
        let archive = seal_signed(files, manifest, &station, PASS, &station.public_key());
        let (_guard, path) = write_archive(&archive);

        let dest = tempfile::tempdir().unwrap();
        seed_data_dir(dest.path(), "another station");
        let before = dir_contents(dest.path());

        let err = restore_backup(&path, dest.path(), PASS, FORCE).unwrap_err();
        assert!(
            format!("{err:#}").contains("signature does not verify"),
            "{err:#}"
        );
        assert_eq!(dir_contents(dest.path()), before);

        let fresh = dest.path().join("fresh");
        assert!(restore_backup(&path, &fresh, PASS, ADOPT).is_err());
        assert!(!fresh.exists());
        assert_eq!(dir_contents(dest.path()), before);
    }

    #[test]
    fn a_ledger_that_ends_elsewhere_than_its_manifest_says_is_refused() {
        let (station, files) = station_files(PASS);
        let mut manifest = manifest_for(&files, station.public_key());
        manifest.log_seq += 1;
        assert_refused(
            &seal_signed(files, manifest, &station, PASS, &station.public_key()),
            "does not end where its manifest says",
        );
    }

    #[test]
    fn an_archive_without_pairings_removes_the_destination_pairings() {
        let (station, mut files) = station_files(PASS);
        files.remove(PAIRED_FILE);
        let manifest = manifest_for(&files, station.public_key());
        let archive = seal_signed(files, manifest, &station, PASS, &station.public_key());
        let (_guard, path) = write_archive(&archive);

        let dest = tempfile::tempdir().unwrap();
        seed_data_dir(dest.path(), "another station");
        restore_backup(&path, dest.path(), PASS, FORCE).unwrap();
        assert!(!dest.path().join(PAIRED_FILE).exists());
    }

    #[test]
    fn config_is_written_beside_unless_adopted() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), PASS, &archive, NOW).unwrap();

        let dest = tempfile::tempdir().unwrap();
        std::fs::write(dest.path().join(CONFIG_FILE), b"# mine\n").unwrap();
        let beside = RestoreOptions {
            force: false,
            adopt_config: false,
        };
        restore_backup(&archive, dest.path(), PASS, beside).unwrap();
        assert_eq!(
            std::fs::read(dest.path().join(CONFIG_FILE)).unwrap(),
            b"# mine\n"
        );
        assert_eq!(
            std::fs::read(dest.path().join(RESTORED_CONFIG_FILE)).unwrap(),
            b"# config\n"
        );
    }

    #[test]
    fn a_stale_staging_directory_is_removed_by_the_next_restore() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), PASS, &archive, NOW).unwrap();

        let dest = tempfile::tempdir().unwrap();
        let stale = dest.path().join(".rrn-restore-stale");
        std::fs::create_dir(&stale).unwrap();
        std::fs::write(stale.join(DB_FILE), b"half a ledger").unwrap();
        let stale_file = dest.path().join(".rrn-restore-not-a-directory");
        std::fs::write(&stale_file, b"").unwrap();
        std::fs::write(dest.path().join(RESTORE_MARKER_FILE), b"").unwrap();

        restore_backup(&archive, dest.path(), PASS, ADOPT).unwrap();
        assert!(!stale.exists());
        assert!(!stale_file.exists());
        assert!(!dest.path().join(RESTORE_MARKER_FILE).exists());
    }

    #[test]
    fn restore_refuses_over_a_directory_armed_for_another_station() {
        let src = tempfile::tempdir().unwrap();
        seed_data_dir(src.path(), PASS);
        let archive = src.path().join("out.rrnbak");
        create_backup(src.path(), PASS, &archive, NOW).unwrap();

        let dest = tempfile::tempdir().unwrap();
        seed_data_dir(dest.path(), "other");
        let holders: Vec<String> = (0..2)
            .map(|_| address_of(&Keypair::generate()).to_string())
            .collect();
        crate::recovery::setup(dest.path(), "other", &holders, 2).unwrap();
        let before = dir_contents(dest.path());

        let err = restore_backup(&archive, dest.path(), PASS, FORCE).unwrap_err();
        assert!(
            format!("{err:#}")
                .contains("refusing to restore over a directory armed for a different station"),
            "{err:#}"
        );
        assert_eq!(dir_contents(dest.path()), before);

        crate::recovery::setup(src.path(), PASS, &holders, 2).unwrap();
        let own = tempfile::tempdir().unwrap();
        seed_data_dir(own.path(), "other");
        std::fs::copy(
            src.path().join(RECOVERY_FILE),
            own.path().join(RECOVERY_FILE),
        )
        .unwrap();
        restore_backup(&archive, own.path(), PASS, FORCE).unwrap();
    }
}
