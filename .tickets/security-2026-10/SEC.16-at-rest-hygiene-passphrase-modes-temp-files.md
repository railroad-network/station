# SEC.16 — At-rest hygiene: no backup passphrase on the plaintext root, file/socket modes, temp files inside the container

**Repo:** station
**Fixes:** RRN-A-032 (Medium), RRN-A-046 (Low; closes August RRN-A-006), RRN-A-049 (Low).
**Crates / paths:** `rrn-station` (`src/main.rs`, `src/station.rs`, `src/fsutil.rs`, `src/backup.rs`,
`src/paired.rs`, `src/server.rs`, `src/storage/{admin,layout,volume,vmk}.rs`, `Cargo.toml`),
`rrn-identity` (`src/wallet.rs`, `src/recovery/flow.rs`), `rrn-storage` (`src/db.rs`),
`crates/rrn-station/tests/it/`, `scripts/drill-seizure-recovery.sh`, docs.
**Depends on:** SEC.15 merged (it adds `fsutil`, the restore staging dir and marker this ticket
lists as leftovers, and moves `create_backup`). ADR-0024 gets a dated **Clarification**; no new
ADR, no wire or fixture change, no mobile handoff.
**Branch:** `fix/at-rest-hygiene`
**PR title:** `fix(station): keep the backup passphrase off the plaintext root, create private files with their mode, keep SQLite temp files in memory`

> **Provenance.** Traced by reading at `791db58`. RRN-A-032: ADR-0024 (`:110-116`) promises "no
> station passphrase on the plaintext boot medium", but the runbook's unit file
> (`docs/community-setup.md:213-223`) reads `RRN_PASSPHRASE` from `/etc/railroad/station.env` on
> the unencrypted root; every archive is sealed under that passphrase (`backup.rs:147`) and the
> wallet `encrypt-in-place` copies verbatim (`storage/admin.rs:440`) still opens under it; the
> runbook writes the pre-migration archive to the node's own disk (`:619`). RRN-A-046: the wallet
> temp file is created then chmod'ed (`wallet.rs:421-432`); `RecoveryPackage::save_to_file`
> (`flow.rs:200-204`), `PairedMobiles::save` (`paired.rs:87-97`) and the archive write use the
> default mode; data/state dirs are 0755; the socket is bound then chmod'ed (`server.rs:24-32`);
> provisioning creates `state.img` world-readable (`volume.rs:339-342`) and writes the throwaway
> keyslot passphrase into a 0755 `tempfile` dir under `/dev/shm`, falling back to `/tmp`
> (`volume.rs:355-369`; tempfile 3.27 creates dirs `0777 & ~umask`). RRN-A-049: bundled SQLite is
> built with the default `SQLITE_TEMP_STORE=1` (files) and `db.rs:45-51` sets no `temp_store`;
> `boot_dir_plaintext_leftovers` (`admin.rs:145-157`) checks four names and misses an interrupted
> backup's `.rrn-snap-*` snapshot; a missing `config.toml` beside a container means plaintext.

## Goal

Under the encrypted profile the passphrase that opens the wallet and every archive is never read
from the unencrypted root: it comes from a file inside the mounted volume or the operator's
keyboard, the migration re-keys the wallet so a passphrase that ever sat on the root opens nothing
written afterwards, and `station backup` refuses the node's own unencrypted disk. Every file and
directory the station writes is created private (no chmod-after-create window), the socket is never
reachable by another user, provisioning never exposes the container or the throwaway keyslot
passphrase, SQLite temporary storage stays in memory, the leftover check covers every plaintext
artifact a crash can strand, and an encrypted container without its config fails closed.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Passphrase file.** `read_run_passphrase` (`main.rs:730-735`) precedence: `RRN_PASSPHRASE_FILE`
   → `RRN_PASSPHRASE` → prompt. The file is read by new library fn
   `storage::admin::read_passphrase_file(data_dir, path) -> Result<String>`: strip one trailing
   `\n` / `\r\n`; refuse empty; unix: refuse `mode & 0o077 != 0` ("passphrase file must be mode
   0600"); under the encrypted profile refuse unless the state volume is mounted and the file is on
   it (`fsutil::same_filesystem(file, state_dir)`, `st_dev`): `"under the encrypted profile the
   passphrase file must live inside the mounted state volume ({state_dir})"`. Applies to every verb
   that calls `read_run_passphrase`. `RRN_PASSPHRASE` under the encrypted profile is still accepted
   (ADR-0024 "supplied as today") with one stderr line: `"warning: the passphrase came from the
   environment; if it is stored on the unencrypted root it opens every backup — use
   RRN_PASSPHRASE_FILE inside the volume (ADR-0024)"`.
2. **`encrypt-in-place` re-keys the wallet.** `admin::encrypt_in_place(data_dir, passphrase,
   new_passphrase, holders, threshold)`; the CLI reads it with `read_new_passphrase`
   (`main.rs:695-706`). Refuse empty or `new == old` before provisioning. `migrate_after_provision`
   replaces `std::fs::copy(wallet)` (`admin.rs:440`) with load-under-old +
   `save_to_file(enc.wallet_path(), new_passphrase)`. Rationale: the plaintext-profile unit put the
   old passphrase on this disk; without a re-key every post-migration archive opens under it.
3. **Backups refuse the boot media.** New `backup::check_destination_off_boot_media(boot_dir,
   out_path) -> Result<()>`: take the nearest existing ancestor of `out_path`; refuse if its `st_dev`
   equals that of `boot_dir` or of `/`: `"under the encrypted profile a backup must go to removable
   or off-node media, not the node's unencrypted disk ({path}) — pass --out on a mounted USB stick"`.
   `cmd_backup` calls it only under the encrypted profile (so the default cwd path is refused there).
4. **Umask.** `station`'s `main` (`main.rs:180`) calls `nix::sys::stat::umask(0o077)` first thing on
   unix; add feature `"fs"` to the existing `nix` dependency (`Cargo.toml:82`). Library code does
   not rely on it (tests run without it) — pre-decisions 5–8 hold under any umask.
5. **Private files, created with their mode.** In `fsutil` (from SEC.15) add
   `write_private_atomic(path, bytes)`: remove a stale `<path>.tmp`, `create_private_file` it,
   write, `sync_all`, `rename`, `fsync_dir(parent)`. Use it for: the archive in `create_backup`,
   `PairedMobiles::save`, `VmkDescriptor::save_to_file` (`vmk.rs:156`). In `rrn-identity`, move
   `write_private`/`tmp_path` (`wallet.rs:410-432`) to a new `pub(crate)` module `private_file.rs`;
   `write_private` becomes remove-stale + `OpenOptions::new().write(true).create_new(true)
   .mode(0o600)` (unix); `RecoveryPackage::save_to_file` uses the same atomic path (fix its
   "no special permissions required" doc comment). Covers the `backup_export` RPC output too.
6. **Private directories.** `.rrn-snap-` snapshot dir in `create_backup`:
   `.permissions(Permissions::from_mode(0o700))`. `Station::init` creates the data dir with
   `fsutil::create_private_dir_all`. New `fsutil::tighten_dir(path) -> io::Result<bool>`: if owned
   by the current uid and `mode & 0o077 != 0`, chmod 0700 and return `true`. `Station::open` calls
   it on the boot dir and the state dir **before** `server::bind` and logs `warn!` when it changed
   anything; a dir owned by someone else is left alone with a `warn!`.
7. **Socket.** With the boot dir 0700 before `bind` (6) and the 077 umask (4), no other user can
   reach the socket in the bind→chmod gap; keep the `0o600` chmod. No code change in `server.rs`
   beyond a comment stating the dir invariant.
8. **Provisioning (`volume.rs` `provision`, Linux).** Create the throwaway pass dir **first**, before
   the container: `tempfile::Builder::new().prefix("rrn-vmk-").permissions(0o700)
   .tempdir_in("/dev/shm")` with **no fallback** — refuse `"cannot provision: /dev/shm (tmpfs) is
   unavailable; the throwaway keyslot passphrase must never touch persistent storage"`. Write the
   pass file with `create_private_file`. Create `state.img` with `create_private_file` then
   `set_len`. After the `chown` (`:476-490`) set the state dir 0700.
9. **SQLite temp storage in memory.** `Database::from_conn` (`db.rs:45-51`) adds
   `PRAGMA temp_store = MEMORY;`; `snapshot_to` (`db.rs:90-102`) sets it on its plain connection
   before `VACUUM INTO`. New accessor `Database::temp_store() -> Result<i64>` for the test. Logs are
   small; a Pi has the RAM. (Android already compiles `SQLITE_TEMP_STORE=3`.)
10. **Leftover detection.** `boot_dir_plaintext_leftovers` additionally reports, directly in the
    boot dir: `station.db-journal`, `wallet.rrnwallet.tmp`, `paired_mobiles.json` and its
    `.json.tmp`, `recovery.rrnrecovery`, `vmk.rrnrecovery`, the `reticulum/` and
    `marketplace_index/` dirs, SEC.15's `.restore-in-progress`, and every entry whose name starts
    `.rrn-snap-` or `.rrn-restore-`. Update its doc comment ("only the four fixed filenames").
    `migrate_after_provision`'s erase block (`admin.rs:500-523`) also secure-erases any
    `.rrn-snap-*`/`.rrn-restore-*` dir, `station.db-journal` and the `.tmp` names it finds.
11. **Encrypted artifacts without the profile fail closed.** New
    `storage::layout::encrypted_artifacts_without_profile(boot_dir, &config) -> Option<PathBuf>`:
    the first of `state.img` / `vmk.descriptor` present while the profile is plaintext.
    `Station::open` checks it **before** `load_or_create` when `config.toml` is absent (so no
    default config is written) and after loading otherwise; `Station::init` and `admin::status`
    (hence `ops_dir`) check it too. Message: `"{path} exists but config.toml does not select the
    encrypted profile — put back the boot-dir config.toml before starting; refusing to fall back
    to the plaintext profile"`. Interplay with a failed migration: `cleanup_orphan_container`
    (`admin.rs:527-541`) already removes the descriptor and, when unmounted, the container, so a
    cleanly rolled-back station still starts; one whose container could not be removed is refused,
    which is correct (it is half-migrated). Add a test-level note, no code change there.
12. **No change** to `rrn wallet`'s file handling (SEC.21) or to the sidecar environment (SEC.22).

## Read first

- ADR-0024 `:88-143` (two-root layout, "no station passphrase on the plaintext boot medium"),
  `:205-224` (boot step 5), `:263-295` (sharp edges), `:297-321` (migration); its README row.
- SEC.15 as merged: `fsutil.rs`, `RESTORE_MARKER_FILE`, the `.rrn-restore-` staging prefix.
- `crates/rrn-station/src/main.rs:180-215, 268-290, 433-449, 467-484, 564-585, 695-735`;
  `station.rs:86-127` (`init`), `:131-194, 330-336` (`open` → `bind`); `server.rs:21-44`;
  `paired.rs:84-97`; `backup.rs` `create_backup` (snapshot dir + final write);
  `storage/admin.rs:20-104, 140-157, 311-523`; `storage/layout.rs:28-42, 93-130`;
  `storage/volume.rs:330-492`; `storage/vmk.rs:150-185`.
- `crates/rrn-identity/src/wallet.rs:285-300, 405-432, 519-528`; `recovery/flow.rs:195-210`;
  `crates/rrn-storage/src/db.rs:26-102`.
- `crates/rrn-station/tests/it/at_rest_dmcrypt.rs:1-20, 80-165` (lane conventions: `#[ignore]`,
  `require_dmcrypt` panics, the `provision` helper); `.github/workflows/ci.yml:241-277`.
- Runbook `docs/community-setup.md:187-238, 562-722`; `scripts/drill-seizure-recovery.sh:122-200`.

## Design (implement exactly)

### Step 1 — storage and identity (cross-platform)
Pre-decisions 5 (`rrn-identity`) and 9. Check: `cargo test -p rrn-identity -p rrn-storage`.

### Step 2 — `fsutil`, files, dirs, umask
Pre-decisions 4–7 in `rrn-station`. Check: `cargo test -p rrn-station --lib` and the `ipc`/`pairing`
integration modules (socket still reachable by the owner).

### Step 3 — the passphrase, backups, migration
Pre-decisions 1–3 and 2's CLI wiring; drill: `export RRN_NEW_PASSPHRASE=drill-new-passphrase`.
Check: plaintext drill green; `cargo build -p rrn-station` on macOS (the Linux-only paths stay
behind `cfg(target_os = "linux")`).

### Step 4 — provisioning, leftovers, missing config
Pre-decisions 8, 10, 11. Check: the at-rest lane (CI) green.

### Step 5 — drill, tests, docs
`drill_encrypted`, while the volume is mounted: `station backup --out "$BOOT/x.rrnbak"` must
**fail**; `station backup --out /dev/shm/rrn-drill.rrnbak` with `RRN_PASSPHRASE=$RRN_NEW_PASSPHRASE`
must succeed and with the old passphrase must fail (the re-key); remove the archive.

## Tests (must exist and pass)

**Where they run.** The volume code is Linux-only. Tests marked *(all)* run in the normal `test`
job and on the macOS dev host (mode assertions `#[cfg(unix)]`); *(linux)* are
`#[cfg(target_os = "linux")]` in the normal job (no root); *(lane)* are `#[ignore]`d tests in
`tests/it/at_rest_dmcrypt.rs`, run only by the `at-rest-dmcrypt` CI job with `--ignored` (dm-crypt,
loop devices, passwordless sudo) — they cannot run on macOS, so a macOS session relies on CI for them.

- *(all)* `rrn-identity` `wallet::stale_world_readable_temp_file_is_replaced_owner_only` — a
  pre-existing 0644 `id.rrnwallet.tmp` with junk: after `save_to_file` the wallet is 0600 and no
  `.tmp` remains. `flow::recovery_package_is_saved_owner_only`.
- *(all)* `rrn-storage` `db::temp_store_is_memory` — a file database reports `temp_store == 2`.
- *(all)* `fsutil::` — `create_private_file` is 0600 and refuses an existing path;
  `create_private_dir_all` leaf 0700; `tighten_dir` narrows 0755→0700 and reports it;
  `write_private_atomic` replaces a stale 0644 `.tmp`.
- *(all)* `paired::saved_list_is_owner_only`; `backup::archive_is_written_owner_only`.
- *(all)* `admin::leftover_detection_covers_snapshots_journals_and_companions` — one case per name
  in pre-decision 10, including a `.rrn-snap-abc` dir (the RRN-A-049 regression: **fails on `main`**).
- *(all)* `admin::passphrase_file_rules` — 0644 refused, trailing newline stripped, empty refused;
  under an encrypted config with the volume unmounted, refused.
- *(all)* `backup::destination_on_the_boot_filesystem_is_refused` — `--out` under the boot tempdir.
- *(linux)* `backup::destination_on_another_filesystem_is_accepted` — `--out` in `/dev/shm`.
- *(all)* new `it` module `at_rest_hygiene`: `station_open_tightens_dirs_and_the_socket` (data dir
  pre-set 0755 → 0700 after open; socket 0600); `encrypted_artifacts_without_the_profile_fail_closed`
  (a `state.img` in a dir with no `config.toml`: `Station::open`, `Station::init` and
  `admin::status` all refuse, and no `config.toml` was written — **fails on `main`**).
- *(lane)* `provisioning_is_private_and_leaves_no_keyslot_passphrase` — `state.img` 0600, the
  mounted state dir 0700 and owned by the uid, no `/dev/shm/rrn-vmk-*` remains.
- *(lane)* `passphrase_file_must_live_inside_the_mounted_volume` — in the state dir accepted; in the
  boot dir refused with the pre-decision 1 message.
- *(lane, via the drill)* the backup-refusal and re-key steps of Step 5.

## Docs

- `docs/community-setup.md` §1.4 (`:211-238`): label the unit "plaintext profile"; add "Under the
  encrypted profile (§4.4) the passphrase must not live on this disk — see there."
- §4.4: replace `:619` with `station backup --out /media/<usb>/before-encrypt.rrnbak   # removable
  media — never the node's own disk`; after the `encrypt-in-place` block add: "`encrypt-in-place`
  asks for a **new** station passphrase: the old one may have sat in `/etc/railroad/station.env`
  on this disk, and it still opens every archive made before the migration. Keep the
  pre-migration archive only until your first post-migration backup restores in a drill, then
  destroy it." New paragraph **"Where the passphrase lives"**: once, with the volume unlocked,
  `( umask 077; systemd-ask-password "Station passphrase:" > <state-dir>/station.passphrase )`;
  in the unit replace `EnvironmentFile=…` with
  `Environment=RRN_PASSPHRASE_FILE=<state-dir>/station.passphrase`; `sudo shred -u
  /etc/railroad/station.env` if it exists; "`station run` refuses a passphrase file outside the
  mounted volume, and `station backup` refuses to write onto the node's own disk." Change the
  rotate block (`:671`) to `--out /media/<usb>/rotate.rrnbak`; in the `:683-686` note add the
  backup refusal; in the systemd heads-up (`:714-719`) note the unit fails until unlock because
  the passphrase file is inside the volume — expected.
- `docs/adr/0024-station-at-rest-encryption-key-ceremony.md`: append **"Clarification (<date>) —
  the station passphrase and plaintext temporaries"**: under this profile the passphrase is
  supplied from a file inside the mounted volume or typed after unlock (a file elsewhere is
  refused); `encrypt-in-place` re-encrypts the wallet under a new passphrase; `station backup`
  refuses the node's unencrypted disk; SQLite temp storage is in memory; the leftover check names
  every artifact; a container without its config fails closed. *Residual:* the pre-migration
  wallet and any passphrase file once kept on the root can survive on wear-levelled flash — only a
  fresh medium removes them. Cite RRN-A-032/046/049. (SEC.26 must not re-add this item.)
- `docs/threat-model.md`: at-rest "Not covered" (`:3999-4008`) — add temp storage in memory, the
  leftover list, the passphrase location and its residual; `rrn-station` Spoofing (`:1707-1709`):
  the socket is created inside an owner-only data dir under a 077 umask, so no window; `rrn-identity`
  wallet file permissions (`:596-598`): the temp file is created 0600 (`create_new`), no window.
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-032, RRN-A-046 (say
  August RRN-A-006 is closed) and RRN-A-049.

## Acceptance

- Full gate green on the dev host; CI `at-rest-dmcrypt` green with the new lane tests counted;
  both drills green.
- `git grep -n 'tempfile::tempdir()' crates/rrn-station/src/storage/volume.rs` is empty;
  `git grep -nE 'fs::write\(' crates/rrn-station/src/{backup,paired}.rs crates/rrn-identity/src/recovery/flow.rs` is empty.
- PR body: pre-decisions 1–12 as resolutions, the which-tests-ran-where list, and the re-key UX change.

## Out of scope

- Archive authentication, restore staging, chain checks — **SEC.15** (merged first).
- `RRN_PASSPHRASE` inherited by `rnsd`/the adapter — **SEC.22**. `rrn wallet` passphrase and file
  handling — **SEC.21**. Data-dir lock — **SEC.24**. A general passphrase-change verb — not assigned.

## Reviewer prompt must include

1. No file the station or `rrn-identity` writes (wallet temp, recovery package, archive, paired
   list, descriptor, restore/snapshot dirs, container, keyslot passphrase) passes through a mode
   wider than 0600/0700 at any instant, independent of the umask.
2. Under the encrypted profile a passphrase file off the mounted volume is refused on every verb,
   `station backup` refuses the boot/root filesystem, and `encrypt-in-place` writes the wallet
   inside under the new passphrase only (old passphrase no longer opens it).
3. Provisioning has no `/tmp` fallback and fails before creating any container when `/dev/shm` is
   missing; `temp_store = MEMORY` is set on every connection including `snapshot_to`'s.
4. `encrypted_artifacts_without_profile` runs before `load_or_create` writes a default config.
5. Each test is in the lane the ticket assigns; nothing Linux-only is left un-gated.
