//! Encrypted-at-rest integration tests (ADR-0024) — **Linux, dm-crypt, root**.
//!
//! These exercise the real kernel block-encryption path: provisioning a
//! keyslot-less LUKS2 container, the brick property on raw bytes, the boot ceremony
//! reconstructing the volume key, ledger durability across an unmount/remount cycle,
//! and the `Station::open` mount guard. None of this can run on the macOS dev host, so the
//! module is gated `#[cfg(target_os = "linux")]` (on its declaration in `tests/it/main.rs`)
//! and every test is `#[ignore]`d:
//! `--ignored` is the opt-in. There is no "skip if unavailable" fallback —
//! [`require_dmcrypt`] **panics** with a clear message if the prerequisites
//! (cryptsetup, loop devices, passwordless sudo, the `dm_crypt` module) are missing,
//! so a run that was asked for cannot silently pass by doing nothing.
//!
//! Run them (on a Linux host / the `at-rest-dmcrypt` CI lane):
//!
//! ```sh
//! sudo modprobe dm_crypt
//! cargo test -p rrn-station --test it -- --ignored --nocapture at_rest_dmcrypt::
//! ```

use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine as _;
use dcbor::prelude::*;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_identity::recovery::ceremony::{self, RecoveryRequest};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use rrn_station::config::AtRestProfile;
use rrn_station::core::{hex, unhex};
use rrn_station::recovery::{HolderShard, REQUEST_QR_PREFIX, RESPONSE_PREFIX, SHARD_QR_PREFIX};
use rrn_station::storage::vmk::{self, Vmk};
use rrn_station::storage::volume::{self, DmCryptVolume, MountHelper, SudoCryptsetupHelper};
use zeroize::Zeroizing;

/// A minimal signed value for populating a real hash-chained log.
#[derive(Clone)]
struct Note(u64);
impl From<Note> for CBOR {
    fn from(n: Note) -> Self {
        n.0.into()
    }
}

/// Panics unless the host can actually run dm-crypt. Asked-for runs must fail loudly
/// on a misconfigured host, never silently skip.
fn require_dmcrypt() {
    fn ok(cmd: &str, args: &[&str]) -> bool {
        Command::new(cmd)
            .args(args)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    assert!(ok("sudo", &["-n", "true"]), "passwordless sudo required");
    assert!(
        ok("sudo", &["-n", "cryptsetup", "--version"]),
        "cryptsetup not installed"
    );
    assert!(
        ok("sudo", &["-n", "losetup", "-f"]),
        "no free loop device (losetup -f failed)"
    );
    // Ensure the dm_crypt module is available (load it; ignore already-loaded).
    let _ = Command::new("sudo")
        .args(["-n", "modprobe", "dm_crypt"])
        .output();
}

/// Owns a provisioned container and tears it down (umount, close, detach) on drop,
/// so a failing assertion never leaves a dangling mapping or loop device.
struct TestVolume {
    _work: tempfile::TempDir,
    boot_dir: PathBuf,
    container: PathBuf,
    state_dir: PathBuf,
    mapping: String,
}

impl TestVolume {
    /// Provisions a fresh keyslot-less container with `vmk`, mounted at `state_dir`.
    ///
    /// The dm-crypt mapping name is derived from the (unique per-test) boot dir with
    /// the same formula `Layout::mapping_name` uses, so (a) concurrently-running tests
    /// never collide on a mapping name, and (b) `Station::open`'s strict crypt-mount
    /// guard, which recomputes the name from the boot dir, matches this mount.
    fn provision(vmk: &Vmk) -> Self {
        let work = tempfile::tempdir().unwrap();
        let boot_dir = work.path().to_path_buf();
        let vol = Self::at(work, boot_dir);
        let helper = SudoCryptsetupHelper;
        helper
            .provision(
                &vol.container,
                64 * 1024 * 1024,
                &vmk.key_bytes(),
                &vol.mapping,
                &vol.state_dir,
            )
            .expect("provision container");
        vol
    }

    /// The default-layout volume of the boot dir `boot_dir` inside `work`,
    /// whether or not anything has provisioned it yet.
    fn at(work: tempfile::TempDir, boot_dir: PathBuf) -> Self {
        // Canonicalize the boot dir before hashing, exactly as `Layout::mapping_name`
        // does, so this mount's mapping equals the one `Station::open`'s strict guard
        // recomputes even when TMPDIR resolves through a symlink.
        let canonical = std::fs::canonicalize(&boot_dir).unwrap_or_else(|_| boot_dir.clone());
        let mapping = format!(
            "rrnstate-{}",
            &Hash::of(canonical.to_string_lossy().as_bytes()).to_hex()[..12]
        );
        TestVolume {
            _work: work,
            container: boot_dir.join("state.img"),
            state_dir: boot_dir.join("state"),
            boot_dir,
            mapping,
        }
    }

    fn close(&self) {
        // Retry the umount until the mount is actually gone. A station that has just
        // shut down can briefly keep the mount busy while the tokio runtime's SQLite
        // handles finish closing on worker threads; a single best-effort umount would
        // then silently fail and leave the *decrypted* volume mounted, so a later
        // at-rest sweep would read plaintext. Escalate to a lazy umount as a fallback,
        // which detaches the mount from the namespace even if a handle lingers.
        for attempt in 0..50 {
            let _ = Command::new("sudo")
                .args(["-n", "umount"])
                .arg(&self.state_dir)
                .output();
            if !volume::state_dir_is_live_mount(&self.state_dir).unwrap_or(false) {
                break;
            }
            if attempt == 25 {
                // The lazy umount is a safety net; if we ever reach it, a caller left
                // the mount busy longer than 2.5 s (e.g. a Station::shutdown that did
                // not release its DB handles). Make that visible rather than silent.
                eprintln!(
                    "WARNING: {} still busy after 2.5s; escalating to `umount -l` \
                     (possible shutdown-ordering regression)",
                    self.state_dir.display()
                );
                let _ = Command::new("sudo")
                    .args(["-n", "umount", "-l"])
                    .arg(&self.state_dir)
                    .output();
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = Command::new("sudo")
            .args(["-n", "cryptsetup", "close", &self.mapping])
            .output();
        for d in loop_devices(&self.container) {
            let _ = Command::new("sudo")
                .args(["-n", "losetup", "-d", &d])
                .output();
        }
    }
}

impl Drop for TestVolume {
    fn drop(&mut self) {
        self.close();
    }
}

/// The loop devices backing `container` that are not already marked to go. A
/// marked one can be another test's by the time it is detached.
fn loop_devices(container: &Path) -> Vec<String> {
    let out = Command::new("sudo")
        .args(["-n", "losetup", "--list", "--noheadings"])
        .args(["-O", "NAME,AUTOCLEAR", "-j"])
        .arg(container)
        .output();
    match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|line| {
                let mut fields = line.split_whitespace();
                let name = fields.next()?;
                (fields.next()? == "0").then(|| name.to_string())
            })
            .collect(),
        Err(_) => Vec::new(),
    }
}

fn holder_set(n: usize) -> (Vec<Keypair>, Vec<String>) {
    let kps: Vec<Keypair> = (0..n).map(|_| Keypair::generate()).collect();
    let addrs = kps
        .iter()
        .map(|k| Address::from_public_key(k.public_key()).to_string())
        .collect();
    (kps, addrs)
}

fn responses_for(
    request_qr: &str,
    shards: &[HolderShard],
    who: &[(usize, &Keypair)],
) -> Vec<String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let req = RecoveryRequest::from_bytes(
        &b64.decode(request_qr.strip_prefix(REQUEST_QR_PREFIX).unwrap())
            .unwrap(),
    )
    .unwrap();
    who.iter()
        .map(|(i, kp)| {
            let stored = b64
                .decode(shards[*i].qr_payload.strip_prefix(SHARD_QR_PREFIX).unwrap())
                .unwrap();
            let resp = ceremony::build_response(&stored, kp.secret_key(), &req).unwrap();
            format!("{RESPONSE_PREFIX}{}", b64.encode(resp))
        })
        .collect()
}

/// Writes N chained, signed log entries into a station.db under `dir`.
fn seed_log(dir: &Path, n: u64) {
    let db = Database::open(&dir.join("station.db")).unwrap();
    rrn_storage::migrations::run(&db).unwrap();
    let kp = Keypair::generate();
    let mut log = AppendLog::new(&db);
    for i in 0..n {
        log.append(SignedPayload::sign(Note(i), &kp), 1_000 + i as i64)
            .unwrap();
    }
}

fn verify_log(dir: &Path) -> u64 {
    let db = Database::open(&dir.join("station.db")).unwrap();
    let log = AppendLog::new(&db);
    log.verify_chain().expect("hash chain verifies")
}

// ---------------------------------------------------------------------------

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn brick_property_no_plaintext_at_rest_with_positive_control() {
    require_dmcrypt();
    let marker = format!("MEMBER-MEMO-{}", std::process::id());

    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);
    // Plant known plaintext inside the mounted (decrypted) volume.
    let marker_file = vol.state_dir.join("memo.txt");
    std::fs::write(&marker_file, marker.as_bytes()).unwrap();
    // Sanity: it is readable while mounted.
    assert!(std::fs::read_to_string(&marker_file)
        .unwrap()
        .contains(&marker));

    // Power off: unmount + close the mapping, leaving only the container brick.
    vol.close();
    assert!(
        !volume::state_dir_is_live_mount(&vol.state_dir).unwrap(),
        "state dir must be unmounted after close"
    );

    // Sweep the raw container bytes and the whole boot dir: the marker must be gone.
    let container_bytes = std::fs::read(&vol.container).unwrap();
    assert!(
        !contains(&container_bytes, marker.as_bytes()),
        "plaintext marker LEAKED into the container bytes — not a brick"
    );
    assert!(
        container_bytes.len() > 1024,
        "container should be a non-trivial LUKS image"
    );
    assert!(
        !dir_contains_marker(&vol.boot_dir, &marker, Some(&vol.container)),
        "plaintext marker LEAKED onto the unencrypted boot dir"
    );

    // Positive control: the identical sweep DOES find the marker in a plaintext dir,
    // proving the sweep can detect plaintext at all.
    let control = tempfile::tempdir().unwrap();
    std::fs::write(control.path().join("memo.txt"), marker.as_bytes()).unwrap();
    assert!(
        dir_contains_marker(control.path(), &marker, None),
        "positive control failed — the sweep cannot detect plaintext"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn provisioning_leaves_zero_keyslots() {
    require_dmcrypt();
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);
    let helper = SudoCryptsetupHelper;
    let slots = MountHelper::keyslot_count(&helper, &vol.container).unwrap();
    assert_eq!(
        slots, 0,
        "a real brick has zero keyslots (no wrapped key on disk)"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn provisioning_is_private_and_leaves_no_keyslot_passphrase() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    require_dmcrypt();
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);

    let container = std::fs::metadata(&vol.container).unwrap();
    assert_eq!(container.permissions().mode() & 0o777, 0o600, "state.img");
    let state = std::fs::metadata(&vol.state_dir).unwrap();
    assert_eq!(
        state.permissions().mode() & 0o777,
        0o700,
        "mounted state dir"
    );
    assert_eq!(
        state.uid(),
        nix::unistd::geteuid().as_raw(),
        "state dir owner"
    );

    // Other lane tests provision in parallel and hold their own pass dir for a
    // moment, so wait for /dev/shm to drain; a leaked dir never does.
    let leftovers = || -> Vec<String> {
        std::fs::read_dir("/dev/shm")
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("rrn-vmk-"))
            .collect()
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while !leftovers().is_empty() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert_eq!(
        leftovers(),
        Vec::<String>::new(),
        "keyslot passphrase dir left in /dev/shm"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn passphrase_file_must_live_inside_the_mounted_volume() {
    use std::os::unix::fs::PermissionsExt;
    require_dmcrypt();
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);
    let cfg = format!(
        "[network]\nlisten = \"127.0.0.1:0\"\n[storage]\nat_rest = \"encrypted\"\n\
         [storage.encrypted]\nstate_dir = \"{}\"\ncontainer_path = \"{}\"\n",
        vol.state_dir.display(),
        vol.container.display()
    );
    std::fs::write(vol.boot_dir.join("config.toml"), cfg).unwrap();
    let write_secret = |path: &Path| {
        std::fs::write(path, "pw\n").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };

    let inside = vol.state_dir.join("station.passphrase");
    write_secret(&inside);
    assert_eq!(
        rrn_station::storage::admin::read_passphrase_file(&vol.boot_dir, &inside).unwrap(),
        "pw"
    );

    let outside = vol.boot_dir.join("station.passphrase");
    write_secret(&outside);
    let err =
        rrn_station::storage::admin::read_passphrase_file(&vol.boot_dir, &outside).unwrap_err();
    assert!(
        format!("{err:#}").contains(&format!(
            "under the encrypted profile the passphrase file must live inside the mounted state \
             volume ({})",
            vol.state_dir.display()
        )),
        "{err:#}"
    );
}

/// A boot dir whose config names another station's mounted volume as its state
/// dir: the mount is live dm-crypt, but not this boot dir's mapping, so a
/// passphrase file on it is refused exactly as `Station::open` would refuse
/// the volume.
#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn passphrase_file_on_another_mapping_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    require_dmcrypt();
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);
    let other_boot = tempfile::tempdir().unwrap();
    let cfg = format!(
        "[network]\nlisten = \"127.0.0.1:0\"\n[storage]\nat_rest = \"encrypted\"\n\
         [storage.encrypted]\nstate_dir = \"{}\"\ncontainer_path = \"{}\"\n",
        vol.state_dir.display(),
        vol.container.display()
    );
    std::fs::write(other_boot.path().join("config.toml"), cfg).unwrap();
    let secret = vol.state_dir.join("station.passphrase");
    std::fs::write(&secret, "pw\n").unwrap();
    std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();

    let err =
        rrn_station::storage::admin::read_passphrase_file(other_boot.path(), &secret).unwrap_err();
    assert!(
        format!("{err:#}").contains("must live inside the mounted state volume"),
        "{err:#}"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn boot_ceremony_reconstructs_the_key_and_opens_the_volume() {
    require_dmcrypt();
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);
    // Plant content, then power off.
    std::fs::write(vol.state_dir.join("marker"), b"hello").unwrap();
    vol.close();

    // Arm the VMK among 3 holders (2-of-3) and run the wallet-free ceremony.
    let (kps, addrs) = holder_set(3);
    let (_pkg, descriptor, shards) = vmk::arm(&vmk, &addrs, 2).unwrap();
    let (session, req_qr, _fp) = vmk::begin_unlock(&descriptor);
    let responses = responses_for(&req_qr, &shards, &[(0, &kps[0]), (2, &kps[2])]);
    let recovered = vmk::finish_unlock(&session, &responses).unwrap();

    // The reconstructed key opens the container and the planted content is back.
    let dmv = DmCryptVolume::new(
        vol.container.clone(),
        vol.mapping.clone(),
        vol.state_dir.clone(),
    );
    dmv.open(&recovered.key_bytes())
        .expect("reconstructed VMK opens the volume");
    assert!(volume::state_dir_is_live_mount(&vol.state_dir).unwrap());
    assert_eq!(
        std::fs::read_to_string(vol.state_dir.join("marker")).unwrap(),
        "hello"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn remount_cycle_preserves_and_verifies_the_chain() {
    require_dmcrypt();
    // Loop a few seeds: write a hash-chained log inside the container, unmount and
    // close the dm-crypt mapping, then re-open with the same VMK and confirm the
    // chain still verifies with every entry. This proves the ledger survives the
    // full close/re-attach cycle (a daemon restart while the host stays up) with no
    // corruption or lost entries. It is a *clean* unmount, not a kill-9 during
    // writes: SQLite checkpoints its WAL when `seed_log` drops the connection, so
    // there is no open WAL at unmount. True power-loss-mid-write consistency rests on
    // ext4 ordered journaling under dm-crypt plus SQLite WAL recovery, exercised by
    // the manual field procedure in the runbook rather than in-process (an open DB
    // handle would make the `umount` fail with "target is busy").
    for seed in 0..3u64 {
        let vmk = Vmk::generate();
        let vol = TestVolume::provision(&vmk);
        let n = 8 + seed;
        seed_log(&vol.state_dir, n);
        assert_eq!(
            verify_log(&vol.state_dir),
            n,
            "seed {seed}: chain before unmount"
        );

        // Unmount + close the mapping (a daemon stop / host-up restart).
        vol.close();

        // Re-open the same container with the same VMK and verify the chain survived
        // intact — no corruption, no lost entries.
        let dmv = DmCryptVolume::new(
            vol.container.clone(),
            vol.mapping.clone(),
            vol.state_dir.clone(),
        );
        dmv.open(&vmk.key_bytes()).expect("re-open after remount");
        assert_eq!(
            verify_log(&vol.state_dir),
            n,
            "seed {seed}: chain after remount"
        );
    }
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn station_open_refuses_an_unmounted_state_dir_and_writes_nothing() {
    require_dmcrypt();
    // Mis-ordered restart: encrypted profile, but the state volume is NOT mounted.
    // Station::open must refuse *before touching any file* — no plaintext station.db
    // may appear on the (unencrypted) state dir.
    let work = tempfile::tempdir().unwrap();
    let boot = work.path();
    let state = boot.join("state");
    std::fs::create_dir_all(&state).unwrap(); // a plain directory, not a mount
    let cfg = format!(
        "[network]\nlisten = \"127.0.0.1:0\"\n[storage]\nat_rest = \"encrypted\"\n\
         [storage.encrypted]\nstate_dir = \"{}\"\nthreshold = 3\n",
        state.display()
    );
    std::fs::write(boot.join("config.toml"), cfg).unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let res = rt.block_on(async {
        rrn_station::Station::open(rrn_station::StationParams {
            data_dir: boot.to_path_buf(),
            passphrase: "pw".into(),
            clock: rrn_station::Clock::system(),
        })
        .await
    });
    assert!(
        res.is_err(),
        "Station::open must refuse an unmounted encrypted volume"
    );
    assert!(
        !state.join("station.db").exists(),
        "no plaintext station.db may be created on an unmounted state dir"
    );
    assert!(!state.join("wallet.rrnwallet").exists());
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn station_open_refuses_plaintext_leftovers_on_the_boot_dir() {
    require_dmcrypt();
    // A migration interrupted after the config flip but before the erase leaves the
    // plaintext originals on the boot dir beside a good, mounted container. Station
    // must refuse to serve until they are shredded, rather than run with the ledger
    // in the clear.
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk); // mounted at vol.state_dir
    let cfg = format!(
        "[network]\nlisten = \"127.0.0.1:0\"\n[storage]\nat_rest = \"encrypted\"\n\
         [storage.encrypted]\nstate_dir = \"{}\"\ncontainer_path = \"{}\"\n",
        vol.state_dir.display(),
        vol.container.display()
    );
    std::fs::write(vol.boot_dir.join("config.toml"), cfg).unwrap();
    // Stray plaintext ledger left on the (unencrypted) boot dir.
    std::fs::write(vol.boot_dir.join("station.db"), b"leftover ledger").unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    let res = rt.block_on(async {
        rrn_station::Station::open(rrn_station::StationParams {
            data_dir: vol.boot_dir.clone(),
            passphrase: "pw".into(),
            clock: rrn_station::Clock::system(),
        })
        .await
    });
    drop(rt);
    // `Station` is not `Debug`, so match rather than `expect_err`.
    let err = match res {
        Ok(_) => panic!("must refuse to run with plaintext leftovers on the boot dir"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("plaintext station files remain"),
        "unexpected error: {err}"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn station_runs_on_the_encrypted_volume_and_leaves_no_plaintext_at_rest() {
    require_dmcrypt();
    // Invariant 1 as specified: run a station under the encrypted profile, stop it,
    // then sweep every byte at rest for a planted member memo — it must be absent.
    let marker = format!("MEMBER-MEMO-RUN-{}", std::process::id());

    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);

    // Seed a real station INSIDE the mounted container: wallet, migrated DB with a
    // log entry whose bytes carry the marker (via a memo-ish note is not enough, so
    // also drop a paired-list file carrying the marker, which Station::open loads).
    rrn_identity::wallet::WalletContents::create_new()
        .save_to_file(&vol.state_dir.join("wallet.rrnwallet"), "pw")
        .unwrap();
    seed_log(&vol.state_dir, 5);
    std::fs::write(
        vol.state_dir.join("paired_mobiles.json"),
        format!("{{\"mobiles\":[],\"note\":\"{marker}\"}}").as_bytes(),
    )
    .unwrap();

    // Config on the (unencrypted) boot dir selects the encrypted profile at this
    // container/state dir. A random loopback port avoids collisions on the CI host.
    let cfg = format!(
        "[network]\nlisten = \"127.0.0.1:0\"\n[mobile]\nlisten = \"127.0.0.1:0\"\nadvertise = false\n\
         [storage]\nat_rest = \"encrypted\"\n[storage.encrypted]\nstate_dir = \"{}\"\ncontainer_path = \"{}\"\n",
        vol.state_dir.display(),
        vol.container.display()
    );
    std::fs::write(vol.boot_dir.join("config.toml"), cfg).unwrap();

    // Station::open must succeed against the live mount, and its socket lands on the
    // boot dir while the index is built inside the container.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let station = rrn_station::Station::open(rrn_station::StationParams {
            data_dir: vol.boot_dir.clone(),
            passphrase: "pw".into(),
            clock: rrn_station::Clock::system(),
        })
        .await
        .expect("station opens on the mounted encrypted volume");
        assert!(
            vol.boot_dir.join("station.sock").exists(),
            "socket on boot dir"
        );
        assert!(
            vol.state_dir.join("marketplace_index").exists(),
            "index built inside the container"
        );
        station.shutdown().await;
    });
    // Drop the runtime before unmounting so its worker threads are joined and every
    // SQLite handle is released — otherwise the umount in `close` could still be busy.
    drop(rt);

    // Power off and sweep: the marker must be nowhere at rest.
    vol.close();
    let container_bytes = std::fs::read(&vol.container).unwrap();
    assert!(
        !contains(&container_bytes, marker.as_bytes()),
        "planted memo LEAKED into the container bytes"
    );
    assert!(
        !dir_contains_marker(&vol.boot_dir, &marker, Some(&vol.container)),
        "planted memo LEAKED onto the unencrypted boot dir (incl. any WAL/SHM leftovers)"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn a_running_encrypted_station_holds_its_boot_and_state_dirs() {
    use crate::data_dir_lock::{assert_refused, station, PASSPHRASE};
    require_dmcrypt();
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);
    rrn_identity::wallet::WalletContents::create_new()
        .save_to_file(&vol.state_dir.join("wallet.rrnwallet"), PASSPHRASE)
        .unwrap();
    seed_log(&vol.state_dir, 1);
    let cfg = format!(
        "[network]\nlisten = \"127.0.0.1:0\"\n[mobile]\nlisten = \"127.0.0.1:0\"\nadvertise = false\n\
         [storage]\nat_rest = \"encrypted\"\n[storage.encrypted]\nstate_dir = \"{}\"\ncontainer_path = \"{}\"\n",
        vol.state_dir.display(),
        vol.container.display()
    );
    std::fs::write(vol.boot_dir.join("config.toml"), cfg).unwrap();

    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let running = rrn_station::Station::open(rrn_station::StationParams {
            data_dir: vol.boot_dir.clone(),
            passphrase: PASSPHRASE.into(),
            clock: rrn_station::Clock::system(),
        })
        .await
        .expect("station opens on the mounted encrypted volume");

        assert_refused(station(&vol.boot_dir, &["run"]), &vol.boot_dir);
        assert_refused(
            station(&vol.boot_dir, &["restore", "no-archive", "--force"]),
            &vol.boot_dir,
        );
        assert_refused(station(&vol.state_dir, &["run"]), &vol.state_dir);
        assert!(!vol.state_dir.join("config.toml").exists());
        running.shutdown().await;
    });
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn strict_guard_matches_only_this_containers_mapping() {
    require_dmcrypt();
    // A live dm-crypt mount is present at the state dir. The loose guard accepts it,
    // and the strict guard accepts it *only* under this container's own mapping name —
    // a different mapping (e.g. another station's, or a plaintext dm-linear volume
    // that happened to mount here) must be rejected, or `Station::open` could serve
    // the wrong volume.
    let vmk = Vmk::generate();
    let vol = TestVolume::provision(&vmk);

    assert!(
        volume::state_dir_is_live_mount(&vol.state_dir).unwrap(),
        "loose guard sees the live mount"
    );
    assert!(
        volume::state_dir_is_crypt_mount(&vol.state_dir, &vol.mapping).unwrap(),
        "strict guard accepts this container's own mapping"
    );
    assert!(
        !volume::state_dir_is_crypt_mount(&vol.state_dir, "rrnstate-000000000000").unwrap(),
        "strict guard rejects a different mapping name at the same mount point"
    );
}

/// The prompt `station encrypt-in-place` shows before it switches the config.
const CONFIRM_PROMPT: &str = "type the last 6 characters of the VMK address";

/// Runs `station encrypt-in-place` on a fresh plaintext station with `answer`
/// as its whole stdin, and checks that it failed and left that station as it
/// was. Returns the command's stderr.
fn unconfirmed_migration_stderr(answer: &[u8]) -> String {
    use std::io::Write as _;
    require_dmcrypt();
    let (_kps, holders) = holder_set(3);
    let work = tempfile::tempdir().unwrap();
    let boot = work.path().join("boot");
    rrn_station::Station::init(&boot, "old-pass").unwrap();
    let vol = TestVolume::at(work, boot.clone());

    let mut child = Command::new(env!("CARGO_BIN_EXE_station"))
        .arg("--data-dir")
        .arg(&boot)
        .arg("encrypt-in-place")
        .args(holders.iter().flat_map(|h| ["--holder", h.as_str()]))
        .args(["--threshold", "2"])
        .env("RRN_PASSPHRASE", "old-pass")
        .env("RRN_NEW_PASSPHRASE", "new-pass")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(answer).unwrap();
    let out = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();

    assert!(!out.status.success(), "{stderr}");
    assert!(stderr.contains(CONFIRM_PROMPT), "{stderr}");
    assert!(
        stderr.contains("the key shares were not confirmed"),
        "{stderr}"
    );
    let config = std::fs::read_to_string(boot.join("config.toml")).unwrap();
    assert!(!config.contains("at_rest = \"encrypted\""), "{config}");
    assert!(boot.join("wallet.rrnwallet").exists(), "{stderr}");
    assert!(boot.join("station.db").exists(), "{stderr}");
    for gone in [&vol.container, &vol.state_dir, &boot.join("vmk.descriptor")] {
        assert!(
            !gone.exists(),
            "{} must be torn down\n{stderr}",
            gone.display()
        );
    }
    stderr
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn encrypt_in_place_refuses_to_switch_when_stdin_closes_unanswered() {
    unconfirmed_migration_stderr(b"");
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn encrypt_in_place_asks_again_after_a_wrong_confirmation() {
    let stderr = unconfirmed_migration_stderr(b"zzzzzz\n");
    assert!(
        stderr.contains("That is not the end of the VMK address"),
        "{stderr}"
    );
}

/// Kills `station encrypt-in-place` at each of its secure-erase calls in turn
/// (a `shred` stand-in first on PATH) until one run finishes. ADR-0024: a
/// station whose config selects the encrypted profile must have shown every
/// holder share and had the operator confirm them, or no holder can unlock it.
#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn a_killed_migration_never_selects_the_encrypted_profile_with_unconfirmed_shares() {
    use std::io::{BufRead as _, Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::process::ExitStatusExt as _;
    require_dmcrypt();
    let station = env!("CARGO_BIN_EXE_station");
    let (_kps, holders) = holder_set(3);

    for kill_at in 1..=20 {
        let work = tempfile::tempdir().unwrap();
        let boot = work.path().join("boot");
        let fake = work.path().join("fake");
        std::fs::create_dir(&fake).unwrap();
        let init = Command::new(station)
            .arg("--data-dir")
            .arg(&boot)
            .arg("init")
            .env("RRN_PASSPHRASE", "old-pass")
            .output()
            .unwrap();
        assert!(init.status.success(), "init: {init:?}");
        let vol = TestVolume::at(work, boot.clone());

        let shred = fake.join("shred");
        std::fs::write(
            &shred,
            format!(
                "#!/bin/sh\n\
                 c=$(cat {count} 2>/dev/null || echo 0); c=$((c+1)); echo $c > {count}\n\
                 if [ $c -ge {kill_at} ]; then kill -9 $PPID; sleep 5; exit 1; fi\n\
                 exec /usr/bin/shred \"$@\"\n",
                count = fake.join("count").display(),
            ),
        )
        .unwrap();
        std::fs::set_permissions(&shred, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut child = Command::new(station)
            .arg("--data-dir")
            .arg(&boot)
            .arg("encrypt-in-place")
            .args(holders.iter().flat_map(|h| ["--holder", h.as_str()]))
            .args(["--threshold", "2"])
            .env("RRN_PASSPHRASE", "old-pass")
            .env("RRN_NEW_PASSPHRASE", "new-pass")
            .env(
                "PATH",
                format!("{}:{}", fake.display(), std::env::var("PATH").unwrap()),
            )
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = child.stdout.take().unwrap();
        let drain_stdout = std::thread::spawn(move || {
            let mut out = String::new();
            let _ = stdout.read_to_string(&mut out);
        });
        let mut stderr = String::new();
        let mut asked = false;
        for line in std::io::BufReader::new(child.stderr.take().unwrap()).lines() {
            let line = line.unwrap();
            if let Some(address) = line.strip_prefix("VMK address: ") {
                let tail = &address[address.len() - 6..];
                let _ = writeln!(stdin, "{tail}");
            }
            asked |= line.contains(CONFIRM_PROMPT);
            stderr.push_str(&line);
            stderr.push('\n');
        }
        drop(stdin);
        drain_stdout.join().unwrap();
        let status = child.wait().unwrap();

        let config = std::fs::read_to_string(boot.join("config.toml")).unwrap();
        let shares_shown = stderr.matches(SHARD_QR_PREFIX).count();
        if config.contains("at_rest = \"encrypted\"") {
            assert!(
                shares_shown == holders.len() && asked,
                "killed at shred call {kill_at}: config.toml selects the encrypted profile \
                 but {shares_shown} of {} shares were shown, confirmation asked = {asked}\n{stderr}",
                holders.len()
            );
        } else {
            assert!(boot.join("wallet.rrnwallet").exists(), "{stderr}");
            assert!(boot.join("station.db").exists(), "{stderr}");
        }
        drop(vol);
        if status.signal().is_none() {
            assert!(status.success(), "{stderr}");
            assert!(kill_at > 1, "the migration erased nothing");
            return;
        }
    }
    panic!("the migration was still being killed after 20 erase calls");
}

/// The holders get their shares while config.toml still selects the plaintext
/// profile, and only a confirmation lets the migration switch it (ADR-0024).
#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn encrypt_in_place_switches_the_config_only_after_the_shares_are_confirmed() {
    use rrn_station::storage::admin;
    require_dmcrypt();
    let (_kps, holders) = holder_set(3);
    let work = tempfile::tempdir().unwrap();
    let boot = work.path().join("boot");
    rrn_station::Station::init(&boot, "old-pass").unwrap();
    std::fs::write(
        boot.join("restore_confirmed.json"),
        r#"{"confirmed_at":1234}"#,
    )
    .unwrap();
    let _vol = TestVolume::at(work, boot.clone());
    let profile = || {
        let path = boot.join("config.toml");
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        rrn_station::config::StationConfig::parse(&text, &path)
            .unwrap()
            .storage
            .at_rest
    };

    let mut seen = None;
    admin::encrypt_in_place(&boot, "old-pass", "new-pass", &holders, 2, &mut |armed| {
        seen = Some((
            profile(),
            armed.vmk_address.clone(),
            armed.threshold,
            armed.shards.len(),
        ));
        Ok(())
    })
    .unwrap();

    let descriptor = vmk::VmkDescriptor::load_from_file(&boot.join("vmk.descriptor")).unwrap();
    assert_eq!(
        seen,
        Some((
            AtRestProfile::Plaintext,
            descriptor.vmk_address.to_string(),
            2,
            3
        )),
        "the shares are shown before the switch"
    );
    assert_eq!(profile(), AtRestProfile::Encrypted);
    let report = admin::status(&boot).unwrap();
    let encrypted = report.encrypted.unwrap();
    assert_eq!(encrypted.total, Some(3));
    assert_eq!(
        rrn_station::restore_review::confirmed_at(Path::new(&encrypted.state_dir)),
        Some(1234),
        "the windows a restore restarted stay restarted"
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn declining_the_shares_leaves_the_plaintext_station_unchanged() {
    use rrn_station::storage::admin;
    require_dmcrypt();
    let (_kps, holders) = holder_set(3);
    let work = tempfile::tempdir().unwrap();
    let boot = work.path().join("boot");
    rrn_station::Station::init(&boot, "old-pass").unwrap();
    let vol = TestVolume::at(work, boot.clone());

    let err = admin::encrypt_in_place(&boot, "old-pass", "new-pass", &holders, 2, &mut |_| {
        anyhow::bail!("a holder is missing")
    })
    .unwrap_err();
    assert!(
        format!("{err:#}").contains("a holder is missing"),
        "{err:#}"
    );

    let report = admin::status(&boot).unwrap();
    assert_eq!(report.profile, "plaintext");
    assert!(report.encrypted.is_none(), "no custody claim");
    rrn_identity::wallet::WalletContents::load_from_file(
        &boot.join("wallet.rrnwallet"),
        "old-pass",
    )
    .expect("the plaintext wallet opens with the old passphrase");
    assert!(boot.join("station.db").exists());
    let mapping = Path::new("/dev/mapper").join(&vol.mapping);
    for gone in [
        &vol.container,
        &vol.state_dir,
        &boot.join("vmk.descriptor"),
        &mapping,
    ] {
        assert!(!gone.exists(), "{} must be torn down", gone.display());
    }
}

/// While the confirmation prompt waits, `station status` tells an operator in
/// another terminal to tear the half-built container down. Confirming after
/// that must not switch the config onto a container that no longer exists.
#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn confirming_after_the_container_was_torn_down_switches_nothing() {
    use rrn_station::storage::admin;
    require_dmcrypt();
    let (_kps, holders) = holder_set(3);
    // Each tamper returns the loop devices it orphaned, for the test to detach.
    type Tamper = fn(&TestVolume) -> Vec<String>;
    let tampers: [(&str, Tamper); 3] = [
        ("the whole teardown", |vol| {
            vol.close();
            std::fs::remove_file(&vol.container).unwrap();
            std::fs::remove_file(vol.boot_dir.join("vmk.descriptor")).unwrap();
            std::fs::remove_dir(&vol.state_dir).unwrap();
            Vec::new()
        }),
        // A busy `umount` the operator skipped past: the volume stays mounted.
        ("the container file alone", |vol| {
            let loops = loop_devices(&vol.container);
            std::fs::remove_file(&vol.container).unwrap();
            loops
        }),
        ("the descriptor alone", |vol| {
            std::fs::remove_file(vol.boot_dir.join("vmk.descriptor")).unwrap();
            Vec::new()
        }),
    ];
    for (what, tamper) in tampers {
        let work = tempfile::tempdir().unwrap();
        let boot = work.path().join("boot");
        rrn_station::Station::init(&boot, "old-pass").unwrap();
        let vol = TestVolume::at(work, boot.clone());

        let mut orphaned = Vec::new();
        let result =
            admin::encrypt_in_place(&boot, "old-pass", "new-pass", &holders, 2, &mut |_| {
                orphaned = tamper(&vol);
                Ok(())
            });
        for dev in &orphaned {
            let _ = Command::new("sudo")
                .args(["-n", "losetup", "-d", dev])
                .output();
        }
        let err = result.expect_err(what);
        assert!(
            format!("{err:#}").contains("nothing was switched"),
            "{what}: {err:#}"
        );

        let config = std::fs::read_to_string(boot.join("config.toml")).unwrap();
        assert!(
            !config.contains("at_rest = \"encrypted\""),
            "{what}: {config}"
        );
        rrn_identity::wallet::WalletContents::load_from_file(
            &boot.join("wallet.rrnwallet"),
            "old-pass",
        )
        .unwrap_or_else(|e| panic!("{what}: the plaintext wallet must open: {e:#}"));
        assert!(boot.join("station.db").exists(), "{what}");
    }
}

// ---------------------------------------------------------------------------

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Whether any file under `dir` (except `skip`) contains `marker` in its bytes.
fn dir_contains_marker(dir: &Path, marker: &str, skip: Option<&Path>) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match std::fs::read_dir(&d) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if skip == Some(path.as_path()) {
                continue;
            }
            if path.is_dir() {
                stack.push(path);
            } else if let Ok(bytes) = std::fs::read(&path) {
                if contains(&bytes, marker.as_bytes()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Debian's login shells give an account other than root no `sbin` folder on its
/// `PATH`, so the station reaches every privileged tool through `sudo`.
#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn the_volume_reopens_with_no_sbin_on_the_path() {
    require_dmcrypt();
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture"])
        .arg("at_rest_dmcrypt::remount_cycle_preserves_and_verifies_the_chain")
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

const REOPEN_CONTAINER: &str = "RRN_TEST_REOPEN_CONTAINER";
const REOPEN_STATE_DIR: &str = "RRN_TEST_REOPEN_STATE_DIR";
const REOPEN_MAPPING: &str = "RRN_TEST_REOPEN_MAPPING";
const REOPEN_KEY: &str = "RRN_TEST_REOPEN_KEY";

/// `losetup -d` on a held device only marks it to go once it is released.
struct LoopDeviceHolder {
    pid_file: PathBuf,
    sudo: std::process::Child,
}

impl LoopDeviceHolder {
    fn of(device: &str, dir: &Path) -> LoopDeviceHolder {
        let pid_file = dir.join("holder.pid");
        let sudo = Command::new("sudo")
            .args(["-n", "sh", "-c"])
            .arg(format!(
                "echo $$ > {}; exec sleep 300 < {device}",
                pid_file.display()
            ))
            .spawn()
            .unwrap();
        let holder = LoopDeviceHolder { pid_file, sudo };
        for _ in 0..100 {
            if std::fs::read_to_string(&holder.pid_file).is_ok_and(|pid| pid.ends_with('\n')) {
                return holder;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("the holder never started");
    }

    fn pid(&self) -> String {
        std::fs::read_to_string(&self.pid_file)
            .unwrap()
            .trim()
            .to_string()
    }
}

impl Drop for LoopDeviceHolder {
    fn drop(&mut self) {
        if let Ok(pid) = std::fs::read_to_string(&self.pid_file) {
            let _ = Command::new("sudo")
                .args(["-n", "kill", pid.trim()])
                .output();
        }
        let _ = self.sudo.wait();
    }
}

/// Writes a `sudo` into `dir` that lets `holder` go after any listing of the
/// devices of `container`.
fn sudo_that_releases_after_listing(dir: &Path, container: &Path, holder: &LoopDeviceHolder) {
    use std::os::unix::fs::PermissionsExt as _;
    let sudo = dir.join("sudo");
    std::fs::write(
        &sudo,
        format!(
            "#!/bin/sh\n\
             /usr/bin/sudo \"$@\"\n\
             status=$?\n\
             case \"$*\" in *losetup*{container}*) /usr/bin/sudo kill {pid}; sleep 1 ;; esac\n\
             exit $status\n",
            container = container.display(),
            pid = holder.pid(),
        ),
    )
    .unwrap();
    std::fs::set_permissions(&sudo, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// A listed loop device can be on its way out. Here one is released between the
/// moment the station could list it and its next command.
#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn a_loop_device_on_its_way_out_does_not_stop_a_reopen() {
    require_dmcrypt();
    let helper = SudoCryptsetupHelper;
    if let Ok(container) = std::env::var(REOPEN_CONTAINER) {
        let container = Path::new(&container);
        let state_dir = PathBuf::from(std::env::var(REOPEN_STATE_DIR).unwrap());
        let mapping = std::env::var(REOPEN_MAPPING).unwrap();
        let key = unhex(&std::env::var(REOPEN_KEY).unwrap()).unwrap();
        let key = Zeroizing::new(<[u8; 32]>::try_from(key).unwrap());
        assert_eq!(helper.keyslot_count(container).unwrap(), 0);
        helper.open(container, &key, &mapping, &state_dir).unwrap();
        helper.close(&mapping, container, &state_dir).unwrap();
        return;
    }

    let work = tempfile::tempdir().unwrap();
    let boot = work.path().join("boot");
    std::fs::create_dir(&boot).unwrap();
    let vol = TestVolume::at(work, boot);
    let vmk = Vmk::generate();
    helper
        .provision(
            &vol.container,
            64 * 1024 * 1024,
            &vmk.key_bytes(),
            &vol.mapping,
            &vol.state_dir,
        )
        .unwrap();
    let device = loop_devices(&vol.container).remove(0);
    let work = vol.boot_dir.parent().unwrap();
    let holder = LoopDeviceHolder::of(&device, work);
    helper
        .close(&vol.mapping, &vol.container, &vol.state_dir)
        .unwrap();

    let fake = work.join("fake");
    std::fs::create_dir(&fake).unwrap();
    sudo_that_releases_after_listing(&fake, &vol.container, &holder);
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "--nocapture"])
        .arg("at_rest_dmcrypt::a_loop_device_on_its_way_out_does_not_stop_a_reopen")
        .env(REOPEN_CONTAINER, &vol.container)
        .env(REOPEN_STATE_DIR, &vol.state_dir)
        .env(REOPEN_MAPPING, &vol.mapping)
        .env(REOPEN_KEY, hex(&vmk.key_bytes()[..]))
        .env(
            "PATH",
            format!("{}:{}", fake.display(), std::env::var("PATH").unwrap()),
        )
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && said.contains("1 passed"),
        "{said}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "needs dm-crypt + loop + passwordless sudo; run in the at-rest-dmcrypt CI lane"]
fn a_restore_awaiting_review_is_migrated_and_still_awaits_it() {
    use rrn_station::restore_review::{is_pending, RESTORE_REVIEW_FILE};
    use rrn_station::storage::admin;
    require_dmcrypt();
    let (_kps, holders) = holder_set(3);
    let work = tempfile::tempdir().unwrap();
    let boot = work.path().join("boot");
    rrn_station::Station::init(&boot, "old-pass").unwrap();
    std::fs::write(boot.join(RESTORE_REVIEW_FILE), b"{}").unwrap();
    let _vol = TestVolume::at(work, boot.clone());

    admin::encrypt_in_place(&boot, "old-pass", "new-pass", &holders, 2, &mut |_| Ok(())).unwrap();

    let encrypted = admin::status(&boot).unwrap().encrypted.unwrap();
    assert!(
        is_pending(Path::new(&encrypted.state_dir)),
        "members would be let in before the review"
    );
    assert!(
        !boot.join(RESTORE_REVIEW_FILE).exists(),
        "the list of members' keys stayed outside the volume"
    );
}
