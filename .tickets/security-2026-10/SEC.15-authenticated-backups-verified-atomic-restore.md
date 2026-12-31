# SEC.15 — Authenticated backup archives, verified atomic restore, chain verification at startup and restore

**Repo:** station
**Fixes:** RRN-A-031 (Medium), RRN-A-047 (Low; closes August RRN-A-005 and the restore half of its file-mode note).
**Crates / paths:** `rrn-station` (`src/backup.rs`, `src/recovery.rs`, `src/station.rs`, `src/main.rs`,
new `src/fsutil.rs`), `rrn-storage` (`src/log.rs`), `crates/rrn-station/tests/it/` (new module),
`crates/rrn-station/tests/fixtures/` (new fixture), `scripts/drill-seizure-recovery.sh`, docs.
**Depends on:** none. ADR-0016 gets a dated **Clarification** (narrows/implements; no new ADR).
**Backup-format change, not a wire change:** bundle format 1 → 2, inside the archive's ciphertext;
the `DualWrapEnvelope` (ADR-0016's locked object) is untouched; no mobile consumer, no `SEC.M` ticket.
**Branch:** `fix/authenticated-backup-verified-restore`
**PR title:** `fix(station): sign backup archives, verify and swap restores atomically, check the log chain at startup`

> **Provenance.** Traced by reading at `791db58`. Wrap (2) of a `DualWrapEnvelope` is an anonymous
> sealed box to the station's *public* key (`envelope.rs:158`, opened `:197-206`), so anyone who
> knows the station's address can build an archive that `open_with_secret_key` accepts.
> `station recovery restore --from-backup` takes that path (`recovery.rs:298-304` →
> `backup.rs:202-227`), and `write_bundle` (`backup.rs:232-260`) writes every bundled name except
> the wallet into the data dir — ledger, `paired_mobiles.json`, `config.toml` (which names the
> adapter executable, `config.rs:290-294`, spawned at `reticulum.rs:130`) and any extra file — with
> no allow-list, no chain check, in place, beside stale `-wal`/`-shm`, at the default mode.
> `verify_chain` (`log.rs:372`) runs only inside `encrypt-in-place` (`storage/admin.rs:467-487`);
> it checks hashes, not signatures or seq contiguity, and loads the whole log into a `Vec`.

## Goal

Every archive carries a manifest signed by the station key; both restore paths verify it (against
the archive's station key, and on the lost-passphrase path against the reconstructed key) before
anything is written; only the four ADR-0016 files are accepted; the restored ledger is verified —
hash chain, seq contiguity and every entry's signature — in a staging directory on the destination
filesystem, then swapped in by rename under an interrupted-restore marker, with stale SQLite
sidecars removed and restored files owner-only. On the lost-passphrase path a restored
`config.toml` is never adopted. `Station::open` verifies the whole hash chain and the signatures of
the log's tail before serving, and refuses a broken chain or an interrupted restore.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Scheme: a station-signed manifest, not a passphrase MAC.** A MAC under a passphrase-derived
   key is unavailable in the scenario the secret-key path exists for (lost passphrase); the station
   key is available at both ends (`create_backup` already opens the wallet, `backup.rs:95-97`;
   recovery reconstructs it, `recovery.rs:293`). Signing goes through
   `rrn_crypto::signed::SignedPayload<BackupManifest>`.
2. **`BackupManifest`** (new, `backup.rs`), canonical dCBOR map, every key required:
   `kind = "rrn.station.backup_manifest"` (`pub const BACKUP_MANIFEST_KIND`), `v = 2`,
   `station` (32-byte public key), `created_at` (i64, the station clock at backup — testimony,
   shown to the operator, enters no check), `log_seq` (u64, tail seq of the snapshot, 0 if empty),
   `log_head` (32 bytes, tail `content_hash`, all-zero if empty), `files` (map name →
   `{len: u64, blake3: 32 bytes}`). `TryFrom<CBOR>` checks `kind` and `v`.
3. **Bundle format 2:** `{v: 2, files: {name: bytes}, manifest: <canonical manifest bytes>,
   manifest_sig: <64 bytes>}`. `BUNDLE_VERSION_SIGNED = 2`; format 1 (`{v: 1, files}`) still decodes.
4. **Verification, in this order, before any write to the destination:** (a) open the envelope;
   (b) v2: decode the manifest from `manifest` and verify `SignedPayload { payload, signer: S,
   signature }` where `S` = the envelope's `recipient_public_key()`; manifest `station` must equal
   `S`; on the secret path `S` must also equal the public key of the reconstructed secret;
   (c) the bundle's file-name set must equal the manifest's exactly, must contain `station.db` and
   `wallet.rrnwallet`, and must be a subset of the allow-list `[DB_FILE, WALLET_FILE, PAIRED_FILE,
   CONFIG_FILE]` (any other name refuses the whole archive, so the old `/`, `\`, `..` check becomes
   redundant but stays); (d) each file's length and BLAKE3 must match; (e) passphrase path only:
   the bundled wallet must open under the passphrase and its address must equal `S`.
   Errors are `anyhow` with these exact phrases (tests match them): `"backup manifest is not
   signed by this station"`, `"backup archive file set does not match its manifest"`,
   `"backup archive carries an unexpected file"`, `"backup file digest mismatch"`,
   `"unsigned (format 1) archives cannot be restored without the passphrase"`.
5. **Format-1 policy.** Passphrase path: accepted (the passphrase-wrap AEAD authenticates it
   against anyone without the passphrase), with a stderr warning, and every later check (allow-list,
   staging, chain) still applies. Secret path: **refused** with the phrase above — that path is
   exactly the forgery. Pre-pilot, no real-value archives exist; the runbook tells operators to take
   a fresh backup after upgrading. Record this compat break in the PR body and the Clarification.
6. **`config.toml` adoption.** `RestoreOptions { force: bool, adopt_config: bool }`. `station
   restore` passes `adopt_config = true` only under the plaintext profile (under the encrypted
   profile the restore target is the state dir, where config is never read). The secret path always
   passes `false`. When not adopted, the archived config is written as `config.toml.restored`
   (`pub const RESTORED_CONFIG_FILE`) and the CLI prints one line telling the operator to review it.
7. **Staging + atomic swap.** Staging dir: `tempfile::Builder::new().prefix(".rrn-restore-")
   .permissions(0o700).tempdir_in(dest)` — same filesystem as `dest`, so every move is `rename(2)`.
   `dest` itself is created 0700. Stale `.rrn-restore-*` dirs in `dest` are removed first. Staged
   files are created with `fsutil::create_private_file` (`create_new` + mode 0600). Commit order:
   write `dest/.restore-in-progress` (`pub const RESTORE_MARKER_FILE`, empty, fsync file + dir);
   remove `station.db-wal`, `station.db-shm`, `station.db-journal` in `dest`; rename `station.db`,
   then `paired_mobiles.json` (or remove `dest`'s copy when the archive has none — the archive is
   authoritative), then config per pre-decision 6, then the wallet (bundled one on the passphrase
   path; the re-keyed one on the secret path, staged via `put_wallet`); fsync `dest`; remove the
   marker; fsync `dest`. The occupied/`--force` guard is unchanged. With `--force`, if `dest` holds
   a `recovery.rrnrecovery` whose `original_address` differs from `S`, refuse
   (`"refusing to restore over a directory armed for a different station"`).
8. **Chain check on the staged ledger:** open it with `Database::open`, run
   `AppendLog::verify_chain_deep`, require the verified tail to equal (`log_seq`, `log_head`) for v2,
   drop the handle, then refuse if a `-wal`/`-shm` remains in staging. Do not run migrations here
   (`station run` does). Any failure drops the `TempDir` — `dest` is untouched.
9. **`rrn-storage` verification API (`log.rs`), all streaming over one prepared statement — no
   `collect_from`:** `verify_chain` keeps its signature and return value and additionally requires
   `seq == previous + 1` from 1; `verify_chain_deep(&self) -> Result<u64>` = `verify_chain` plus
   `payload.verify()` on every entry; `verify_tail_signatures(&self, n: u64) -> Result<u64>` checks
   signatures, content hashes and links over the last `n` entries (the first link against its
   predecessor's stored hash). All failures are the existing `Error::ChainBroken { seq, reason }`
   with reasons `"sequence gap"` / `"signature does not verify"`. No new variant.
10. **Startup check.** `Station::open`, after `migrations::run` (`station.rs:194`): refuse if
    `state_dir/.restore-in-progress` exists (checked before `Database::open`); then
    `verify_chain()` over the whole log and `verify_tail_signatures(STARTUP_SIGNATURE_TAIL)` with
    `pub const STARTUP_SIGNATURE_TAIL: u64 = 1024`; log `entries` and `elapsed_ms` at `info`. On
    failure bail: `"the log does not verify at seq {seq} ({reason}); refusing to serve a tampered
    or corrupted ledger — restore from a backup or a replica"`. Full signature verification runs on
    restore, not at every boot (it is O(N) Ed25519). Writer and replica alike.
11. **Cost bound.** Measure startup verification on a 100k-entry log in a release build (an
    `#[ignore]`d test, below) and put the number in the PR body. If it exceeds 3 s, STOP and surface
    it (the fallback is a tail-only hash check plus a full check on restore) rather than shipping.
12. **Backup side.** `create_backup(data_dir, passphrase, out_path, now: i64)` (injected clock; the
    CLI edge passes wall time). After the `VACUUM INTO` snapshot it opens the snapshot, runs
    `verify_chain` (refuse to archive a broken chain), reads the tail, drops the handle, then reads
    the bytes it digests. The archive's own file mode is SEC.16's.
13. **Restore refuses under a live daemon.** Move the socket probe at `storage/admin.rs:326` into
    `pub fn station::daemon_socket_live(boot_dir: &Path) -> bool` and call it from `cmd_restore`,
    `cmd_recovery_restore` and `encrypt_in_place`.
14. **API shape.** `backup::stage_with_passphrase` / `stage_with_secret` → `StagedRestore` with
    `summary()` (address, `created_at`, `log_seq`, format), `put_wallet(&WalletContents, &str)`
    and `commit(self) -> Result<Address>`. `restore_backup` / `restore_with_secret` stay as
    stage+commit wrappers taking `RestoreOptions`. `finish_restore` stages, puts the re-keyed
    wallet, commits — so the wallet lands under the marker too. The CLI prints the summary to stderr
    before committing; no interactive prompt (the drill stays non-interactive).
15. **Fixture.** `crates/rrn-station/tests/fixtures/backup_manifest.json`: signer seed, manifest
    canonical hex, signature hex, following the `RRN_REGEN` pattern of
    `tests/it/cross_platform_pairing.rs:241-290`. Station-only (no mobile copy).
16. **Dev-dependency:** `rusqlite = { version = "0.40", features = ["bundled"] }` under
    `rrn-station` `[dev-dependencies]` (same spec as `rrn-storage`), for tamper tests only.

## Read first

- ADR-0016 Decision + Restore safety (`docs/adr/0016-station-backup-and-key-recovery.md:58-121`),
  its 2026-09-17 Clarification (format to copy); ADR-0024 "Migration and re-bootstrap" (`:297-321`).
- `crates/rrn-station/src/backup.rs` (whole file, 364 lines); `recovery.rs:225-323`;
  `main.rs` `cmd_backup` 564-574, `cmd_restore` 576-585, `cmd_recovery_restore` 637-691,
  `ops_dir` 467-484; `station.rs:45-58` (file consts), `:131-194` (`open` up to migrations).
- `crates/rrn-identity/src/envelope.rs:118-215`; `crates/rrn-storage/src/log.rs:332-416`
  (`get`/`tail`/`verify_chain`/`collect_from`) and tamper tests `:634-686`; `rrn-storage/src/lib.rs:44`.
- `crates/rrn-station/src/storage/admin.rs:311-330, 423-487`; `scripts/drill-seizure-recovery.sh:83-119`.
- Audit: RRN-A-031, RRN-A-047, RRN-A-053 bullet 1; August RRN-A-005 (`audit-2026-08.md:230-254`).

## Design (implement exactly)

### Step 1 — `rrn-storage` verification
Pre-decision 9, with the three new `log.rs` tests. Check: `cargo test -p rrn-storage log::`; every
existing `verify_chain` caller (`git grep -n verify_chain`) still compiles and passes.

### Step 2 — `fsutil` and the manifest
New `crates/rrn-station/src/fsutil.rs` (`pub mod fsutil` in `lib.rs`): `create_private_file(path)
-> io::Result<File>` (unix: `OpenOptions::new().write(true).create_new(true).mode(0o600)`),
`create_private_dir_all(path)` (0700 on the leaf), `fsync_dir(path)`. Non-unix: plain equivalents.
`BackupManifest` + bundle v2 encode/decode in `backup.rs`; `create_backup` per pre-decision 12.
Generate the fixture. Check: round-trip unit tests; `cargo test -p rrn-station --test it backup_archive`.

### Step 3 — staged, verified restore
Pre-decisions 4–8, 14. Replace `write_bundle` with staging + commit. Check: the backup.rs tests below.

### Step 4 — recovery path and CLI
`finish_restore` per 14; `cmd_restore` / `cmd_recovery_restore` gain the daemon probe (13), print
the summary, pass `RestoreOptions` (6); `cmd_backup` passes `now`. Check: `recovery::` tests.

### Step 5 — startup check
Pre-decisions 10–11 in `Station::open`. Check: the whole station `it` binary stays green (every
test that opens a station now verifies its log).

### Step 6 — drill and docs
`drill_plaintext` additionally asserts, after the restore, that `station.db-wal`,
`.restore-in-progress` and any `.rrn-restore-*` are absent in `$dest`. Then the Docs section.

## Tests (must exist and pass)

`rrn-storage` (`log.rs` `mod tests`):
- `verify_chain_detects_a_relinked_sequence_gap` — delete seq 2, set seq 3's `prev_hash` to seq 1's
  hash: the old check passed this; now `ChainBroken { seq: 3, .. }` "sequence gap".
- `verify_chain_deep_catches_a_forged_signature_the_hash_chain_misses` — overwrite entry 2's
  signature bytes (blob bytes 32..96): `verify_chain` is `Ok(3)`, `verify_chain_deep` fails at 2.
- `verify_tail_signatures_bounds_the_window` — bad signature at seq 1 of 5: tail 2 is `Ok`, tail 5 fails.

`rrn-station` (`backup.rs` / `recovery.rs` `mod tests`; `BackupBundle` is private, so add a
`#[cfg(test)] pub(crate) fn seal_bundle_for_test(version, files, manifest: Option<(Vec<u8>,
Signature)>, passphrase, recipient) -> Vec<u8>` in `backup.rs` for the forgery cases):
- **`forged_archive_is_refused_on_the_lost_passphrase_path_and_writes_nothing`** — the RRN-A-031
  regression, **fails on `main`**: an attacker seals a format-1 bundle (`station.db` of their own,
  `config.toml` with `adapter_python = "/tmp/evil"`, an extra `evil.sh`) to the victim's public key
  under the attacker's passphrase; drive the real ceremony (`arm`, `begin_restore(Some(archive))`,
  holder responses, `finish_restore`): `Err` with the format-1 phrase; `dest` has no `config.toml`,
  `config.toml.restored`, `station.db`, `evil.sh`, wallet, marker or `.rrn-restore-*`. A second
  case does the same with a format-2 bundle whose manifest the attacker signed: "not signed by this station".
- `archive_signed_by_another_key_is_refused_on_the_passphrase_path`.
- `tampered_file_and_unexpected_name_and_missing_file_are_refused` — one case per phrase in 4(c)/(d).
- `format_1_archive_still_restores_with_the_passphrase`.
- `wallet_that_does_not_match_the_archive_station_is_refused`.
- **`restore_removes_stale_sidecars_and_writes_private_files`** — RRN-A-047 regression, **fails on
  `main`**: `--force` over a seeded station with junk `station.db-wal`/`-shm`: both gone, the db
  opens and `verify_chain_deep` passes; `#[cfg(unix)]` wallet/db/paired modes are 0600.
- `a_restore_whose_chain_fails_leaves_the_destination_untouched` — sign (test key) a manifest over a
  db whose entry signature was overwritten via `rusqlite`; refused; every pre-existing `dest` file
  byte-identical; no marker, no staging dir.
- `recovery_restore_writes_config_beside_and_never_adopts_it`.
- `restore_refuses_over_a_directory_armed_for_another_station`.

`rrn-station` `it` binary, new module `backup_archive` (wire in `tests/it/main.rs`):
- `backup_manifest_fixture` — canonical bytes and signature match the committed fixture.
- `station_open_refuses_a_broken_chain` — init, append three entries via `AppendLog`, corrupt one
  payload byte with `rusqlite`, `Station::open` errs with "does not verify at seq"; no socket file.
- `station_open_refuses_an_interrupted_restore` — marker present → refused before the db is opened.
- `startup_verification_cost_100k` — `#[ignore]`; seeds 100k entries, times `verify_chain` +
  `verify_tail_signatures(1024)`, prints the figure (pre-decision 11).

Existing: `backup::` round-trip / wrong-passphrase / clobber tests, `recovery::` ceremony tests,
`backup_recover::`, the at-rest lane, and `drill-seizure-recovery.sh --profile plaintext` stay green.

## Docs

- `docs/adr/0016-station-backup-and-key-recovery.md`: append **"Clarification (<date>) — archives
  are authenticated, not only encrypted"**: the Decision's "security of the archive is unchanged
  from a single-wrap design" holds for confidentiality only — wrap (2) is an anonymous sealed box
  anyone can make for the station's public key; from bundle format 2 every archive carries a
  station-signed manifest (fields per pre-decision 2) verified on both restore paths before any
  write; only the four named files are accepted; the ledger's chain and signatures are verified in
  staging and swapped in by rename under an interrupted-restore marker; the lost-passphrase path
  never adopts `config.toml` (written as `config.toml.restored`) and refuses unsigned format-1
  archives; residual: a genuine *older* archive can be substituted (rollback), visible to the
  operator only as its creation time and log length. Cite RRN-A-031/047.
- `docs/community-setup.md` §4.1 (`:445-478`): after "safe to copy anywhere convenient" add:
  "Restore checks that the archive was signed by this station's key and verifies every ledger entry
  before it replaces anything; a forged or damaged archive is refused and the directory is left as
  it was." §4.2 (`:518-531`): "`--from-backup` restores the ledger and pairings; the archived
  `config.toml` is written beside as `config.toml.restored` for you to review — it is never adopted
  automatically. Archives made before this release are unsigned and the lost-passphrase path refuses
  them: take a fresh backup after upgrading." Add to §1.4: "`station run` checks the whole ledger's
  hash chain at every start and refuses to serve one that does not verify."
- `docs/threat-model.md`: in `rrn-storage` "Tampering — database file and log chain" (`:374-385`)
  replace "detected by `AppendLog::verify_chain`" with what now runs (full chain + contiguity at
  every start, tail signatures at start, everything on restore) and add *Residual:* "`prev_hash`
  and `seq` are unsigned, so an attacker with write access can excise an entry and renumber and
  re-link the rest; admission times are outside the chain; only members' receipts or a replica
  detect that." New `rrn-station` subsection **"Tampering — backup archives and restore"** after
  `:1729`: assets, the forgery (wrap 2 is unauthenticated), the mitigations above, residuals
  (rollback to a genuine older archive; a passphrase holder can sign as the station).
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-031 and RRN-A-047
  (say file modes beyond restored files are SEC.16's — name it "the at-rest hygiene change").

## Acceptance

- Full gate green, plus `scripts/drill-seizure-recovery.sh --profile plaintext`.
- The two bold regressions fail on `main` and pass on the branch.
- `git grep -n "fn write_bundle" crates/rrn-station` is empty; `git grep -n "collect_from(1)"
  crates/rrn-storage/src/log.rs` shows no verification caller.
- PR body: pre-decisions 1–16 as resolutions; the format-1 compat break; the measured 100k figure.

## Out of scope

- File/dir modes outside restore, the umask, the socket, the archive's own mode, temp files,
  leftover detection, the passphrase on the plaintext root — **SEC.16**.
- Replay re-verifying member-signed kinds and dispute envelope signers (RRN-A-053) — **SEC.24**.
- Balance caches inside a restored db (RRN-A-020) — **SEC.6**. Data-dir lock (RRN-A-051) — **SEC.24**.
- Rollback detection and signing `prev_hash`/admission time — Phase 3 anchoring; document only.

## Reviewer prompt must include

1. On both paths, nothing is written to `dest` (not even the marker) before signature, file set,
   allow-list, digests, wallet address (passphrase path) and the staged chain have all verified.
2. The secret path verifies against the reconstructed key, not only the archive's clear-text key,
   and refuses format 1; `config.toml` is never written as `config.toml` on that path.
3. Commit is renames on one filesystem under the marker, removes stale sidecars before the db
   rename, and `Station::open` refuses while the marker exists.
4. `verify_chain*` stream (no full-log `Vec`), check contiguity, and every existing caller keeps
   its return value; startup does full hash chain + 1024-entry signature tail, nothing more.
5. The manifest is a distinct `kind`, signed via `SignedPayload`, with a committed fixture; no
   ticket or finding id in source.
