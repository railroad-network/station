//! Operator orchestration for the encrypted at-rest profile (ADR-0024): the
//! `station status`, `encrypt-in-place`, `unlock`, and `vmk refresh` flows.
//!
//! The cross-platform ceremony logic lives in [`vmk`]; the root-privileged block
//! operations live in [`volume`] behind the [`MountHelper`](volume::MountHelper)
//! seam and are Linux-only. Every encrypted-profile entry point here refuses cleanly
//! on a non-Linux host via [`volume::ensure_platform_supported`], so nothing here
//! silently degrades to plaintext.

use std::path::Path;

use anyhow::{bail, Context, Result};

use crate::config::{AtRestProfile, EncryptedSection, StationConfig, StorageSection};
use crate::recovery::HolderShard;
use crate::station::CONFIG_FILE;
use crate::storage::layout::{Layout, CONTAINER_FILE, STATE_DIR_NAME};
use crate::storage::vmk::{self, UnlockSession, VmkDescriptor};
use crate::storage::volume;

/// Reads `config.toml` from `data_dir` **without creating it** — so read-only
/// operations like `status` never write a config into an empty directory. A missing
/// file yields the default (plaintext) config.
pub(crate) fn load_config(data_dir: &Path) -> Result<StationConfig> {
    let path = data_dir.join(CONFIG_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(StationConfig::parse(&text, &path)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(StationConfig::default_config()),
        Err(e) => Err(anyhow::Error::from(e).context(format!("read {}", path.display()))),
    }
}

/// A `station status` report (offline — reads on-disk config and the boot-dir
/// descriptor; needs no running daemon and no unlock).
pub struct StatusReport {
    /// `"plaintext"` or `"encrypted"`.
    pub profile: &'static str,
    /// Encrypted-profile detail, when `profile == "encrypted"`.
    pub encrypted: Option<EncryptedStatus>,
}

/// The encrypted-profile portion of a [`StatusReport`].
pub struct EncryptedStatus {
    /// The VMK's derived `rrn1…` address (from the boot-dir descriptor), if armed.
    pub vmk_address: Option<String>,
    /// `K`/`N` from the descriptor, if armed.
    pub threshold: Option<u8>,
    /// `N` from the descriptor, if armed.
    pub total: Option<u8>,
    /// The configured state-dir (mount point).
    pub state_dir: String,
    /// Whether the state volume is a live `dm-crypt` mount right now.
    pub mounted: bool,
}

/// Resolves the configured (or default) state dir for the encrypted profile without
/// the platform guard, so `status` can report on any host.
fn encrypted_state_dir(data_dir: &Path, config: &StationConfig) -> std::path::PathBuf {
    config
        .storage
        .encrypted
        .as_ref()
        .and_then(|e| e.state_dir.clone())
        .map(std::path::PathBuf::from)
        // A relative config path resolves against the boot dir, exactly as
        // `Layout::resolve` does — otherwise `status`/`ops_dir`/`vmk refresh` would
        // resolve it against the process cwd and disagree with `run`/`unlock` about
        // where the volume is (e.g. under systemd `WorkingDirectory=/`).
        .map(|p| if p.is_relative() { data_dir.join(p) } else { p })
        .unwrap_or_else(|| data_dir.join(STATE_DIR_NAME))
}

/// Reports the at-rest profile and, under the encrypted profile, whether the volume
/// is mounted and the VMK descriptor's parameters. Works on any platform.
pub fn status(data_dir: &Path) -> Result<StatusReport> {
    let config = load_config(data_dir)?;
    crate::storage::layout::refuse_encrypted_artifacts_without_profile(data_dir, &config)?;
    match config.storage.at_rest {
        AtRestProfile::Plaintext => Ok(StatusReport {
            profile: "plaintext",
            encrypted: None,
        }),
        AtRestProfile::Encrypted => {
            let state_dir = encrypted_state_dir(data_dir, &config);
            let descriptor = VmkDescriptor::load_from_file(
                &data_dir.join(crate::storage::layout::VMK_DESCRIPTOR_FILE),
            )
            .ok();
            let mounted = volume::state_dir_is_live_mount(&state_dir)?;
            Ok(StatusReport {
                profile: "encrypted",
                encrypted: Some(EncryptedStatus {
                    vmk_address: descriptor.as_ref().map(|d| d.vmk_address.to_string()),
                    threshold: descriptor.as_ref().map(|d| d.threshold),
                    total: descriptor.as_ref().map(|d| d.total),
                    state_dir: state_dir.display().to_string(),
                    mounted,
                }),
            })
        }
    }
}

/// The current VMK holder set, read from the package inside the (mounted) container.
/// Errors if the volume is not mounted or the station is not encrypted.
pub fn vmk_holders(data_dir: &Path) -> Result<Vec<String>> {
    let config = load_config(data_dir)?;
    if config.storage.at_rest != AtRestProfile::Encrypted {
        bail!("this station is not running the encrypted profile");
    }
    let state_dir = encrypted_state_dir(data_dir, &config);
    if !volume::state_dir_is_live_mount(&state_dir)? {
        bail!("the state volume is not mounted");
    }
    let pkg_path = state_dir.join(crate::storage::layout::VMK_PACKAGE_FILE);
    let package = rrn_identity::recovery::flow::RecoveryPackage::load_from_file(&pkg_path)
        .context("read the VMK package from inside the container")?;
    Ok(package
        .shards
        .iter()
        .map(|s| s.holder.to_string())
        .collect())
}

/// The configured VMK threshold `K` for `data_dir`: the `[storage.encrypted]
/// threshold` when set, else the default (3). Used as the default when the operator
/// omits `--threshold`, so the config value is authoritative rather than write-only.
pub fn configured_vmk_threshold(data_dir: &Path) -> u8 {
    load_config(data_dir)
        .ok()
        .and_then(|c| c.storage.encrypted.map(|e| e.threshold))
        .unwrap_or_else(|| EncryptedSection::default().threshold)
}

/// Reads the station passphrase from the file at `path` (`RRN_PASSPHRASE_FILE`).
///
/// One trailing newline (`\n` or `\r\n`) is stripped and an empty passphrase is
/// refused. On Unix the file must be an owner-only regular file, not a symlink,
/// and every check runs on the one open handle that is read. The open does not
/// block, so a FIFO at the path is refused rather than waited on. Under the
/// encrypted profile the file must sit inside the mounted state volume
/// (ADR-0024).
pub fn read_passphrase_file(data_dir: &Path, path: &Path) -> Result<String> {
    use std::io::Read as _;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        #[cfg(unix)]
        Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => {
            bail!(
                "the passphrase file {} is a symlink or its path loops (refused)",
                path.display()
            )
        }
        Err(e) => {
            return Err(e).with_context(|| format!("open the passphrase file {}", path.display()))
        }
    };
    let meta = file
        .metadata()
        .with_context(|| format!("read the passphrase file {}", path.display()))?;
    if !meta.is_file() {
        bail!(
            "the passphrase file {} is not a regular file",
            path.display()
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            bail!(
                "passphrase file must be mode 0600 ({} is {mode:o})",
                path.display()
            );
        }
    }
    let config = load_config(data_dir)?;
    if config.storage.at_rest == AtRestProfile::Encrypted {
        let state_dir = encrypted_state_dir(data_dir, &config);
        let mapping =
            Layout::encrypted(data_dir, &state_dir, data_dir.join(CONTAINER_FILE)).mapping_name();
        let inside = volume::state_dir_is_crypt_mount(&state_dir, &mapping)?
            && same_device(&meta, &state_dir)?;
        if !inside {
            bail!(
                "under the encrypted profile the passphrase file must live inside the mounted \
                 state volume ({})",
                state_dir.display()
            );
        }
    }
    let mut text = zeroize::Zeroizing::new(String::with_capacity(meta.len() as usize + 1));
    file.read_to_string(&mut text)
        .with_context(|| format!("read the passphrase file {}", path.display()))?;
    let passphrase = text
        .strip_suffix('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line))
        .unwrap_or(&text);
    if passphrase.is_empty() {
        bail!("the passphrase file {} is empty", path.display());
    }
    Ok(passphrase.to_string())
}

/// Whether the opened file's metadata names the filesystem `dir` is on.
fn same_device(file: &std::fs::Metadata, dir: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Ok(file.dev() == std::fs::metadata(dir)?.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, dir);
        Ok(false)
    }
}

/// Plaintext station files and directories that must never sit on the
/// (unencrypted) boot dir under the encrypted profile, including stranded
/// backup-snapshot (`.rrn-snap-*`) and restore-staging (`.rrn-restore-*`)
/// entries. Only entries directly in the boot dir are checked.
///
/// A non-empty result means an operation on the boot dir was interrupted before
/// its plaintext was erased. [`Station::open`](crate::station::Station::open)
/// refuses to run while any remain.
pub fn boot_dir_plaintext_leftovers(boot_dir: &Path) -> Vec<std::path::PathBuf> {
    use crate::backup::{RESTORE_MARKER_FILE, SNAPSHOT_PREFIX, STAGING_PREFIX};
    use crate::station::{DB_FILE, LISTING_INDEX_DIR, PAIRED_FILE, WALLET_FILE};
    use crate::storage::layout::{RECOVERY_FILE, RETICULUM_DIR, VMK_PACKAGE_FILE};
    let names = [
        WALLET_FILE.to_string(),
        format!("{WALLET_FILE}.tmp"),
        DB_FILE.to_string(),
        format!("{DB_FILE}-wal"),
        format!("{DB_FILE}-shm"),
        format!("{DB_FILE}-journal"),
        PAIRED_FILE.to_string(),
        format!("{PAIRED_FILE}.tmp"),
        RECOVERY_FILE.to_string(),
        VMK_PACKAGE_FILE.to_string(),
        RETICULUM_DIR.to_string(),
        LISTING_INDEX_DIR.to_string(),
        RESTORE_MARKER_FILE.to_string(),
    ];
    let mut found: Vec<_> = names
        .into_iter()
        .map(|n| boot_dir.join(n))
        .filter(|p| p.exists())
        .collect();
    if let Ok(entries) = std::fs::read_dir(boot_dir) {
        let mut stranded: Vec<_> = entries
            .flatten()
            .filter(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with(SNAPSHOT_PREFIX) || name.starts_with(STAGING_PREFIX)
            })
            .map(|e| e.path())
            .collect();
        stranded.sort();
        found.extend(stranded);
    }
    found
}

/// Container size for a fresh migration: room for the ledger to grow well past its
/// current size, floored at 512 MiB. A sparse file, so the nominal size is a ceiling
/// on growth, not disk actually consumed up front.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn container_size_bytes(db_bytes: u64) -> u64 {
    const FLOOR: u64 = 512 * 1024 * 1024;
    (db_bytes.saturating_mul(4).saturating_add(256 * 1024 * 1024)).max(FLOOR)
}

/// A freshly armed VMK split, as [`encrypt_in_place`] hands it to the holders.
pub struct ArmedVmk<'a> {
    /// The VMK's derived `rrn1…` address, as the boot-dir descriptor records it.
    pub vmk_address: String,
    /// `K` — holders required to reconstruct.
    pub threshold: u8,
    /// One shard QR payload per holder.
    pub shards: &'a [HolderShard],
}

/// `station encrypt-in-place` — migrate a plaintext station to the encrypted profile
/// (ADR-0024 "Migration"): provision a keyslot-less container, move a consistent DB
/// snapshot inside (never onto the plaintext root), re-encrypt the wallet inside
/// under `new_passphrase`, arm the VMK split among `holders`, write the boot-dir
/// descriptor, hand the shares to `confirm_shares`, flip the config to the
/// encrypted profile, and securely erase the plaintext originals.
///
/// `confirm_shares` must return `Ok` only once every holder has recorded their
/// shard: from the config flip on, the shards are the only way to open the
/// station. An `Err` from it aborts the migration with the plaintext station
/// unchanged.
///
/// Linux only. The volume is left **mounted** on success so the operator can start
/// the daemon immediately; a later reboot needs a `station unlock` ceremony.
pub fn encrypt_in_place(
    data_dir: &Path,
    passphrase: &str,
    new_passphrase: &str,
    holders: &[String],
    threshold: u8,
    confirm_shares: &mut dyn FnMut(&ArmedVmk) -> Result<()>,
) -> Result<()> {
    if new_passphrase.is_empty() {
        bail!("the new station passphrase must not be empty");
    }
    if new_passphrase == passphrase {
        bail!(
            "the new station passphrase must differ from the current one: the current one may \
             have been stored on this unencrypted disk"
        );
    }
    volume::ensure_platform_supported()?;
    #[cfg(target_os = "linux")]
    {
        linux::encrypt_in_place(
            data_dir,
            passphrase,
            new_passphrase,
            holders,
            threshold,
            confirm_shares,
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            data_dir,
            passphrase,
            new_passphrase,
            holders,
            threshold,
            confirm_shares,
        );
        unreachable!("guarded by ensure_platform_supported")
    }
}

/// Begins a boot ceremony for `station unlock` / `vmk refresh`: loads the boot-dir
/// descriptor and returns the session, the `rrnrecover-req:` request QR string, and
/// the ceremony fingerprint to read aloud. Cross-platform (the ceremony is pure key
/// material); mounting happens later in [`finish_unlock_and_mount`].
pub fn begin_unlock(data_dir: &Path) -> Result<(UnlockSession, String, String, VmkDescriptor)> {
    let descriptor =
        VmkDescriptor::load_from_file(&data_dir.join(crate::storage::layout::VMK_DESCRIPTOR_FILE))
            .context("read the VMK descriptor (is this an encrypted-profile station?)")?;
    let (session, qr, fingerprint) = vmk::begin_unlock(&descriptor);
    Ok((session, qr, fingerprint, descriptor))
}

/// Finishes `station unlock`: reconstructs the VMK from the gathered holder
/// responses and opens+mounts the container. The VMK is zeroized as this returns —
/// from then on the volume key lives only in the kernel.
pub fn finish_unlock_and_mount(
    data_dir: &Path,
    session: &UnlockSession,
    responses: &[String],
) -> Result<()> {
    volume::ensure_platform_supported()?;
    let vmk = vmk::finish_unlock(session, responses)?;
    #[cfg(target_os = "linux")]
    {
        linux::open_and_mount(data_dir, &vmk)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir, &vmk);
        unreachable!("guarded by ensure_platform_supported")
    }
}

/// Finishes `vmk refresh`: reconstructs the VMK from holder responses and re-splits
/// it to `new_holders` at `new_threshold`; old shards are not revoked. Requires the
/// volume to be **mounted** (the full package lives inside it). Returns the new
/// per-holder shard QR payloads. Cross-platform (no block operations — only the
/// package and the boot-dir descriptor are rewritten).
pub fn finish_refresh(
    data_dir: &Path,
    session: &UnlockSession,
    responses: &[String],
    new_holders: &[String],
    new_threshold: u8,
) -> Result<Vec<HolderShard>> {
    let mut config = load_config(data_dir)?;
    if config.storage.at_rest != AtRestProfile::Encrypted {
        bail!("this station is not running the encrypted profile");
    }
    let state_dir = encrypted_state_dir(data_dir, &config);
    if !volume::state_dir_is_live_mount(&state_dir)? {
        bail!("the state volume is not mounted — run `station unlock` before `vmk refresh`");
    }
    let vmk = vmk::finish_unlock(session, responses)?;
    let pkg_path = state_dir.join(crate::storage::layout::VMK_PACKAGE_FILE);
    let package = rrn_identity::recovery::flow::RecoveryPackage::load_from_file(&pkg_path)
        .context("read the current VMK package from inside the container")?;
    let (refreshed, descriptor, shards) = vmk::refresh(&vmk, &package, new_holders, new_threshold)?;
    refreshed
        .save_to_file(&pkg_path)
        .context("persist the refreshed VMK package")?;
    descriptor
        .save_to_file(&data_dir.join(crate::storage::layout::VMK_DESCRIPTOR_FILE))
        .context("write the updated VMK descriptor")?;
    // Keep `config.toml`'s recorded threshold in step with the new descriptor, so the
    // config value never drifts from the K the ceremony now enforces. Insert the
    // section if it is absent (a hand-written `at_rest = "encrypted"` with no
    // `[storage.encrypted]` block), so the recorded threshold cannot stay stale.
    let enc = config
        .storage
        .encrypted
        .get_or_insert_with(EncryptedSection::default);
    if enc.threshold != new_threshold {
        enc.threshold = new_threshold;
        config
            .save(&data_dir.join(CONFIG_FILE))
            .context("update the recorded threshold in config.toml after refresh")?;
    }
    Ok(shards)
}

/// Writes the encrypted-profile config to `config.toml` after a successful
/// migration: `at_rest = "encrypted"` plus the `[storage.encrypted]` block.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn write_encrypted_config(
    data_dir: &Path,
    mut config: StationConfig,
    layout: &Layout,
    threshold: u8,
) -> Result<()> {
    // Note: the holder set is deliberately NOT written here — it lives only in the
    // VMK package inside the container, never on the unencrypted boot dir (ADR-0024).
    config.storage = StorageSection {
        at_rest: AtRestProfile::Encrypted,
        encrypted: Some(EncryptedSection {
            container_path: Some(layout.container_path().display().to_string()),
            state_dir: Some(layout.state_dir().display().to_string()),
            threshold,
        }),
    };
    // Atomic and fsynced: the migration erases the plaintext originals right
    // after this, so the flip must be on disk before they go.
    let text = toml::to_string_pretty(&config).context("serialize encrypted-profile config")?;
    crate::fsutil::write_private_atomic(&data_dir.join(CONFIG_FILE), text.as_bytes())
        .context("write encrypted-profile config")?;
    Ok(())
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::storage::layout::RETICULUM_DIR;
    use crate::storage::vmk::Vmk;
    use crate::storage::volume::{MountHelper, SudoCryptsetupHelper};
    use zeroize::Zeroizing;

    /// The migration proper (see [`super::encrypt_in_place`]).
    pub fn encrypt_in_place(
        data_dir: &Path,
        passphrase: &str,
        new_passphrase: &str,
        holders: &[String],
        threshold: u8,
        confirm_shares: &mut dyn FnMut(&ArmedVmk) -> Result<()>,
    ) -> Result<()> {
        let _lock = crate::station::DataDirLock::acquire(data_dir)?;
        let config = load_config(data_dir)?;
        if config.storage.at_rest == AtRestProfile::Encrypted {
            bail!("this station is already running the encrypted profile");
        }

        crate::backup::refuse_interrupted_restore(data_dir)?;
        if crate::restore_review::is_pending(data_dir) {
            bail!(
                "a restore is waiting to be reviewed, and migrating would drop the review: run \
                 `station restore-review --confirm` before `station encrypt-in-place`"
            );
        }

        // Source (plaintext) and destination (encrypted) layouts. Build the encrypted
        // layout on the *canonical* (absolute) data dir so the `state_dir`/
        // `container_path` written into config.toml are absolute: `Layout::resolve` at
        // `station run` resolves a relative config path against the boot dir, so a
        // relative path here (e.g. `--data-dir st`) would be re-joined to `st/st/state`
        // and the mount guard would never find the volume.
        let plain = Layout::plaintext(data_dir);
        let boot = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        let state_dir = boot.join(STATE_DIR_NAME);
        let container = boot.join(crate::storage::layout::CONTAINER_FILE);
        let enc = Layout::encrypted(&boot, &state_dir, &container);

        // Validate the source is a plaintext station and the destination is clear.
        if !plain.wallet_path().exists() || !plain.db_path().exists() {
            bail!(
                "{} is not a plaintext station data dir (no wallet/database to migrate)",
                data_dir.display()
            );
        }
        if container.exists() || state_dir.exists() {
            bail!(
                "an encrypted container ({}) or state dir ({}) already exists: a previous \
                 `encrypt-in-place` was interrupted, and the plaintext station here is intact — \
                 keep it. {}",
                container.display(),
                state_dir.display(),
                crate::storage::layout::interrupted_migration_teardown(&boot)
            );
        }

        // Verify the passphrase up front by opening the wallet (and prove it is a
        // real station wallet) before doing anything destructive.
        let wallet =
            rrn_identity::wallet::WalletContents::load_from_file(&plain.wallet_path(), passphrase)
                .context("open wallet (wrong passphrase, or not a station data dir)")?;

        // Validate the holder set/threshold BEFORE any block operation: a bad
        // `--holder`/`--threshold` must fail here, not after `provision` has mounted a
        // container under a VMK that then leaves memory forever (an unrecoverable
        // orphan). This is the same check `vmk::arm` runs below.
        vmk::validate_holders(holders, threshold)?;

        // Provision the keyslot-less container with a fresh VMK, then mount it.
        let vmk = Vmk::generate();
        let helper = SudoCryptsetupHelper;
        let db_bytes = std::fs::metadata(plain.db_path())
            .map(|m| m.len())
            .unwrap_or(0);
        {
            let key = vmk.key_bytes();
            helper
                .provision(
                    &container,
                    container_size_bytes(db_bytes),
                    &key,
                    &enc.mapping_name(),
                    &state_dir,
                )
                .context("provision the encrypted container")?;
            // key (Zeroizing) drops here.
        }

        // Everything past `provision` has mounted a container and attached a loop
        // device; a failure here would otherwise leave that orphan behind and the
        // "already exists" guard would refuse the retry. Tear the orphan down on
        // error, but only while config.toml still selects the plaintext profile:
        // once the switch has landed, the container is the station.
        let Err(err) = migrate_after_provision(
            data_dir,
            &plain,
            &enc,
            config,
            &wallet,
            new_passphrase,
            holders,
            threshold,
            &vmk,
            confirm_shares,
        ) else {
            return Ok(());
        };
        match load_config(data_dir).map(|c| c.storage.at_rest) {
            Ok(AtRestProfile::Plaintext) => {
                cleanup_orphan_container(&enc);
                Err(err)
            }
            Ok(AtRestProfile::Encrypted) => Err(err.context(format!(
                "{} selects the encrypted profile, so the container at {} is left in place",
                data_dir.join(CONFIG_FILE).display(),
                enc.container_path().display()
            ))),
            Err(read) => Err(err.context(format!(
                "config.toml cannot be read ({read:#}), so the encrypted container {} is left \
                 in place",
                enc.container_path().display()
            ))),
        }
    }

    /// The migration steps that run *after* the container is provisioned and mounted:
    /// move state inside, arm the VMK, verify the migrated ledger, have the holders
    /// confirm their shares, flip the config, then securely erase the plaintext
    /// originals. Split out so [`encrypt_in_place`] can tear down the mounted orphan
    /// if any of it fails before the flip.
    #[allow(clippy::too_many_arguments)]
    fn migrate_after_provision(
        data_dir: &Path,
        plain: &Layout,
        enc: &Layout,
        config: StationConfig,
        wallet: &rrn_identity::wallet::WalletContents,
        new_passphrase: &str,
        holders: &[String],
        threshold: u8,
        vmk: &Vmk,
        confirm_shares: &mut dyn FnMut(&ArmedVmk) -> Result<()>,
    ) -> Result<()> {
        // Move state INSIDE the container — never onto the plaintext root.
        // 1. A consistent DB snapshot straight into the container (VACUUM INTO).
        rrn_storage::db::snapshot_to(&plain.db_path(), &enc.db_path())
            .context("snapshot the ledger into the encrypted container")?;
        // 2. The wallet, re-encrypted under the new passphrase (ADR-0024,
        //    Clarification 2026-12-07).
        wallet
            .save_to_file(&enc.wallet_path(), new_passphrase)
            .context("re-encrypt the wallet inside the container")?;
        // 3. Optional companions.
        if plain.paired_path().exists() {
            copy_private(&plain.paired_path(), &enc.paired_path()).context("move paired list")?;
        }
        let confirmed = data_dir.join(crate::restore_review::RESTORE_CONFIRMED_FILE);
        if confirmed.exists() {
            copy_private(
                &confirmed,
                &enc.state_dir()
                    .join(crate::restore_review::RESTORE_CONFIRMED_FILE),
            )
            .context("move the restore confirmation")?;
        }
        if plain.recovery_path().exists() {
            copy_private(&plain.recovery_path(), &enc.recovery_path())
                .context("move station recovery package")?;
        }
        let plain_reticulum = data_dir.join(RETICULUM_DIR);
        if plain_reticulum.exists() {
            copy_dir_recursive(&plain_reticulum, &enc.reticulum_dir())
                .context("move Reticulum directory inside")?;
        }

        // Arm the VMK split; the full package lives inside the container, the
        // descriptor on the boot dir.
        let (package, descriptor, shards) = vmk::arm(vmk, holders, threshold)?;
        package
            .save_to_file(&enc.vmk_package_path())
            .context("persist the VMK package inside the container")?;
        descriptor
            .save_to_file(&enc.vmk_descriptor_path())
            .context("write the VMK descriptor to the boot dir")?;

        // VERIFY the migrated ledger against the source BEFORE flipping the config or
        // erasing the only other copy (ADR-0024 "…VACUUM INTO across, verify, then
        // securely erase"). If this fails the config is still plaintext and the
        // originals are intact, so the guard's teardown leaves a clean plaintext
        // station.
        verify_migrated_ledger(plain, enc)?;

        sync_container(enc).context("flush the encrypted container to disk before erase")?;

        // The flip below makes the shards the only key to the station, so the
        // holders must have them first (ADR-0024, Clarification 2026-12-07 on the
        // holder shares). Until the flip, a crash or a decline leaves the plaintext
        // station authoritative.
        confirm_shares(&ArmedVmk {
            vmk_address: descriptor.vmk_address.to_string(),
            threshold,
            shards: &shards,
        })?;
        // The confirmation can take minutes, and meanwhile `station status` in
        // another terminal tells the operator to tear down an interrupted
        // migration. Switching onto a container that is gone would leave no
        // station at all.
        ensure_still_built(plain, enc, &descriptor.vmk_address).context(
            "the encrypted station changed while the key shares were being confirmed, so \
             nothing was switched: the plaintext station is intact",
        )?;

        // Only now — the migrated copy is verified good and the shares are held —
        // flip the config to the encrypted profile (holder set NOT persisted here).
        // A crash between here and the end of the erase below leaves a verified,
        // mounted encrypted station but the still-un-erased plaintext originals (the
        // whole ledger and wallet) on the boot dir — NOT harmless. `Station::open`
        // detects that leftover on the next boot and refuses to run until the
        // operator shreds it (see `boot_dir_plaintext_leftovers`).
        if let Err(err) = write_encrypted_config(data_dir, config, enc, threshold) {
            let switched =
                load_config(data_dir).is_ok_and(|c| c.storage.at_rest == AtRestProfile::Encrypted);
            if !switched {
                return Err(err);
            }
            return Err(err.context(format!(
                "the switch to the encrypted profile may not be on disk yet, and the holders \
                 confirmed their key shares: the container is left mounted at {}. Run `sync`, \
                 then check that {} still selects the encrypted profile before you securely \
                 erase the plaintext station files left on the boot dir {} (e.g. `shred -u`)",
                enc.state_dir().display(),
                data_dir.join(CONFIG_FILE).display(),
                enc.boot_dir().display()
            )));
        }

        // Erase exactly what the leftover check names, so a finished migration never
        // trips `Station::open`'s refusal. Secure erase is unreliable on
        // wear-levelled flash/SD; the caller must warn.
        for path in boot_dir_plaintext_leftovers(data_dir) {
            let is_link = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_symlink());
            if is_link {
                let _ = std::fs::remove_file(&path);
            } else if path.is_dir() {
                secure_erase_dir(&path);
            } else {
                secure_erase(&path);
            }
        }

        Ok(())
    }

    /// Fails unless the migrated ledger's hash chain verifies and holds exactly
    /// as many entries as the plaintext original's.
    fn verify_migrated_ledger(plain: &Layout, enc: &Layout) -> Result<()> {
        let src = rrn_storage::db::Database::open(&plain.db_path())?;
        let src_n = rrn_storage::log::AppendLog::new(&src)
            .verify_chain()
            .context("verify the source ledger before erase")?;
        drop(src);
        let dst = rrn_storage::db::Database::open(&enc.db_path())?;
        let dst_n = rrn_storage::log::AppendLog::new(&dst)
            .verify_chain()
            .context("verify the migrated ledger before erase")?;
        drop(dst);
        if src_n != dst_n {
            bail!(
                "migrated ledger has {dst_n} entries but the source has {src_n}; refusing to \
                 erase the plaintext original (the container is mounted at {} — investigate)",
                enc.state_dir().display()
            );
        }
        Ok(())
    }

    /// Fails unless the encrypted station whose shares were just confirmed is
    /// still in place: the state dir mounted from this container's own crypt
    /// mapping, the container file, a descriptor naming `vmk_address`, and a
    /// ledger that still matches the source.
    fn ensure_still_built(
        plain: &Layout,
        enc: &Layout,
        vmk_address: &rrn_identity::address::Address,
    ) -> Result<()> {
        // Checked first: opening the ledger on an unmounted state dir would
        // create an empty database on the plaintext root.
        if !volume::state_dir_is_crypt_mount(enc.state_dir(), &enc.mapping_name())? {
            bail!(
                "{} is no longer mounted from the encrypted container",
                enc.state_dir().display()
            );
        }
        if !enc.container_path().is_file() {
            bail!("the container {} is gone", enc.container_path().display());
        }
        let descriptor = VmkDescriptor::load_from_file(&enc.vmk_descriptor_path())?;
        if descriptor.vmk_address != *vmk_address {
            bail!(
                "the VMK descriptor {} names another VMK",
                enc.vmk_descriptor_path().display()
            );
        }
        verify_migrated_ledger(plain, enc)
    }

    /// Flushes the mounted filesystem and then the container file it lives in,
    /// so a power loss after the erase that follows cannot take the encrypted
    /// copy with it. The container's entry in the boot dir is flushed last.
    fn sync_container(enc: &Layout) -> Result<()> {
        use std::os::fd::AsRawFd as _;
        let state_dir = std::fs::File::open(enc.state_dir())?;
        nix::unistd::syncfs(state_dir.as_raw_fd())?;
        std::fs::File::open(enc.container_path())?.sync_all()?;
        crate::fsutil::fsync_dir(enc.boot_dir())?;
        Ok(())
    }

    /// Best-effort teardown of a half-migrated container: unmount, close the crypt
    /// mapping, detach the loop device, and remove the container file and state dir so
    /// a re-run of `encrypt-in-place` is not refused by the "already exists" guard.
    fn cleanup_orphan_container(enc: &Layout) {
        let helper = SudoCryptsetupHelper;
        let _ = helper.close(&enc.mapping_name(), enc.container_path(), enc.state_dir());
        // Roll back the boot-dir descriptor arming may have written, so a failed
        // migration does not leave a stale VMK descriptor on a still-plaintext station.
        let _ = std::fs::remove_file(enc.vmk_descriptor_path());
        // Only remove the container and mount point if the volume actually unmounted;
        // if `close` could not unmount (e.g. a shell is `cd`'d into it), removing the
        // dir would delete into the live mount and the container is still in use, so
        // leave them for the operator to clear by hand rather than corrupt them.
        if !volume::state_dir_is_live_mount(enc.state_dir()).unwrap_or(true) {
            let _ = std::fs::remove_file(enc.container_path());
            let _ = std::fs::remove_dir_all(enc.state_dir());
        }
    }

    /// Opens and mounts the already-provisioned container with a reconstructed VMK
    /// (the `station unlock` completion), enforcing the zero-keyslot precondition and
    /// the live-mount check via [`volume::DmCryptVolume`].
    pub fn open_and_mount(data_dir: &Path, vmk: &Vmk) -> Result<()> {
        let config = load_config(data_dir)?;
        let layout = Layout::resolve(data_dir, &config)?;
        if !layout.is_encrypted() {
            bail!("this station is not running the encrypted profile");
        }
        if volume::state_dir_is_live_mount(layout.state_dir())? {
            // Already unlocked (e.g. a concurrent unlock) — nothing to do.
            return Ok(());
        }
        let vol = volume::DmCryptVolume::new(
            layout.container_path().to_path_buf(),
            layout.mapping_name(),
            layout.state_dir().to_path_buf(),
        );
        let key: Zeroizing<[u8; 32]> = vmk.key_bytes();
        vol.open(&key)
            .context("open and mount the encrypted volume")
    }

    /// Best-effort secure erase of a plaintext file: `shred -u` then remove.
    fn secure_erase(path: &Path) {
        if !path.exists() {
            return;
        }
        let _ = std::process::Command::new("shred")
            .args(["-u", "-z"])
            .arg(path)
            .output();
        let _ = std::fs::remove_file(path);
    }

    /// Best-effort secure erase of a directory tree: [`secure_erase`] every file
    /// (depth-first) before removing the directories, so secret files (e.g. the
    /// Reticulum adapter identity key) are shredded rather than merely unlinked.
    fn secure_erase_dir(dir: &Path) {
        if !dir.exists() {
            return;
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                match entry.file_type() {
                    Ok(ty) if ty.is_dir() => secure_erase_dir(&path),
                    _ => secure_erase(&path),
                }
            }
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Copies `src` to a new owner-only file at `dst`. `std::fs::copy` would carry
    /// the source's (possibly world-readable) mode over.
    fn copy_private(src: &Path, dst: &Path) -> std::io::Result<()> {
        crate::fsutil::write_private_atomic(dst, &std::fs::read(src)?)
    }

    /// A minimal recursive directory copy, owner-only like [`copy_private`].
    fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
        crate::fsutil::create_private_dir_all(dst)?;
        for entry in std::fs::read_dir(src)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let to = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &to)?;
            } else {
                copy_private(&entry.path(), &to)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_reports_plaintext_for_a_default_station() {
        let dir = tempfile::tempdir().unwrap();
        // A default config (plaintext profile).
        StationConfig::default_config()
            .save(&dir.path().join(CONFIG_FILE))
            .unwrap();
        let report = status(dir.path()).unwrap();
        assert_eq!(report.profile, "plaintext");
        assert!(report.encrypted.is_none());
    }

    #[test]
    fn status_reports_encrypted_and_unmounted_when_configured() {
        let dir = tempfile::tempdir().unwrap();
        let text = "[network]\nlisten = \"127.0.0.1:7411\"\n[storage]\nat_rest = \"encrypted\"\n\
                    [storage.encrypted]\nthreshold = 3\n";
        std::fs::write(dir.path().join(CONFIG_FILE), text).unwrap();
        let report = status(dir.path()).unwrap();
        assert_eq!(report.profile, "encrypted");
        let enc = report.encrypted.expect("encrypted status");
        // No descriptor written yet, and nothing is mounted.
        assert!(enc.vmk_address.is_none());
        assert!(!enc.mounted);
        assert!(enc.state_dir.ends_with("state"));
    }

    #[cfg(unix)]
    #[test]
    fn passphrase_file_rules() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("station.passphrase");
        let write = |text: &str, mode: u32| {
            std::fs::write(&file, text).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let refusal = || format!("{:#}", read_passphrase_file(dir.path(), &file).unwrap_err());

        write("hunter2\n", 0o644);
        assert!(refusal().contains("must be mode 0600"), "{}", refusal());

        write("hunter2\n", 0o600);
        assert_eq!(read_passphrase_file(dir.path(), &file).unwrap(), "hunter2");
        write("hunter2\r\n", 0o600);
        assert_eq!(read_passphrase_file(dir.path(), &file).unwrap(), "hunter2");
        write("two trailing\n\n", 0o600);
        assert_eq!(
            read_passphrase_file(dir.path(), &file).unwrap(),
            "two trailing\n"
        );

        write("\n", 0o600);
        assert!(refusal().contains("is empty"), "{}", refusal());

        let target = dir.path().join("elsewhere");
        std::fs::write(&target, "hunter2\n").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        let link = dir.path().join("linked.passphrase");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = format!("{:#}", read_passphrase_file(dir.path(), &link).unwrap_err());
        assert!(
            err.contains("is a symlink or its path loops (refused)"),
            "{err}"
        );

        let missing = dir.path().join("missing.passphrase");
        let err = format!(
            "{:#}",
            read_passphrase_file(dir.path(), &missing).unwrap_err()
        );
        assert!(
            err.contains("open the passphrase file") && !err.contains("symlink"),
            "{err}"
        );

        let fifo = dir.path().join("fifo.passphrase");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::S_IRUSR).unwrap();
        let err = format!("{:#}", read_passphrase_file(dir.path(), &fifo).unwrap_err());
        assert!(err.contains("is not a regular file"), "{err}");

        write("hunter2\n", 0o600);
        let text = "[network]\nlisten = \"127.0.0.1:7411\"\n[storage]\nat_rest = \"encrypted\"\n";
        std::fs::write(dir.path().join(CONFIG_FILE), text).unwrap();
        assert!(
            refusal().contains("must live inside the mounted state volume"),
            "{}",
            refusal()
        );
    }

    /// After a reboot the half-built container is no longer mounted, and the
    /// retry must still say the plaintext station is intact and how to clear it.
    #[cfg(target_os = "linux")]
    #[test]
    fn rerun_after_an_interrupted_migration_names_the_teardown() {
        let dir = tempfile::tempdir().unwrap();
        crate::station::Station::init(dir.path(), "old-pass").unwrap();
        std::fs::write(dir.path().join("state.img"), b"").unwrap();
        std::fs::create_dir(dir.path().join(STATE_DIR_NAME)).unwrap();

        let holders = vec!["rrn1unused".to_string(); 3];
        let err = encrypt_in_place(dir.path(), "old-pass", "new-pass", &holders, 2, &mut |_| {
            Ok(())
        })
        .expect_err("a rerun over a half-built container is refused");
        let msg = format!("{err:#}");
        assert!(msg.contains("was interrupted"), "{msg}");
        assert!(msg.contains("plaintext station here is intact"), "{msg}");
        assert!(msg.contains("cryptsetup close rrnstate-"), "{msg}");
        assert!(msg.contains("rerun `station encrypt-in-place`"), "{msg}");
    }

    #[test]
    fn leftover_detection_covers_snapshots_journals_and_companions() {
        let files = [
            "wallet.rrnwallet",
            "wallet.rrnwallet.tmp",
            "station.db",
            "station.db-wal",
            "station.db-shm",
            "station.db-journal",
            "paired_mobiles.json",
            "paired_mobiles.json.tmp",
            "recovery.rrnrecovery",
            "vmk.rrnrecovery",
            ".restore-in-progress",
            ".rrn-restore-not-a-directory",
        ];
        let dirs = [
            "reticulum",
            "marketplace_index",
            ".rrn-snap-abc",
            ".rrn-restore-xyz",
        ];
        for name in files.iter().chain(&dirs) {
            let boot = tempfile::tempdir().unwrap();
            for keep in ["config.toml", "state.img", "vmk.descriptor", "station.sock"] {
                std::fs::write(boot.path().join(keep), b"").unwrap();
            }
            std::fs::create_dir(boot.path().join("state")).unwrap();
            assert!(boot_dir_plaintext_leftovers(boot.path()).is_empty());

            let path = boot.path().join(name);
            if dirs.contains(name) {
                std::fs::create_dir(&path).unwrap();
            } else {
                std::fs::write(&path, b"plaintext").unwrap();
            }
            assert_eq!(
                boot_dir_plaintext_leftovers(boot.path()),
                vec![path],
                "{name} must be reported"
            );
        }
    }

    #[test]
    fn encrypt_in_place_refuses_an_empty_or_unchanged_new_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        for (new, phrase) in [("", "must not be empty"), ("old", "must differ")] {
            let Err(err) = encrypt_in_place(dir.path(), "old", new, &[], 2, &mut |_| Ok(())) else {
                panic!("a new passphrase of {new:?} must be refused");
            };
            assert!(format!("{err:#}").contains(phrase), "{err:#}");
        }
    }

    #[test]
    fn container_size_has_a_floor_and_grows_with_db() {
        assert_eq!(container_size_bytes(0), 512 * 1024 * 1024);
        // A big DB pushes the size above the floor.
        let big = 400 * 1024 * 1024;
        assert!(container_size_bytes(big) > 512 * 1024 * 1024);
    }
}
