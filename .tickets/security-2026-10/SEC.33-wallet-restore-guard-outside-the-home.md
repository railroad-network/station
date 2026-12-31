# SEC.33 — Wallet restore guard outside the home; `rrn wallet backup`

**Repo:** station
**Fixes:** RRN-A-028 residual (Medium; same-path restore detection, PR #106 review).
**Crates / paths:** `rrn-cli` (`src/wallet.rs`, new `src/wallet_guard.rs`, `src/main.rs` mod line,
`tests/it/wallet_e2e.rs`), `rrn-storage` (`src/outbox.rs`, `src/lib.rs` error variant),
`scripts/demo-phase-2-wallet.sh`, `docs/community-setup.md`, `docs/threat-model.md`,
`docs/adr/0028-non-mobile-member-wallet.md` (dated Clarification), audit report.
**Depends on:** PR #106 merged (SEC.21: instance binding, `unknown_reason`, `anchor_ahead`,
history-unknown certificates). ADR-0028 gets an appended Clarification (implements §7; no
rule change). **No wire, CBOR or fixture change; no station code change; no mobile ticket.**
**Pilot gate:** lands before the first laptop wallet is enrolled.
**Branch:** `fix/wallet-guard-outside-the-home`
**PR title:** `fix(wallet): keep a chain-head guard outside the wallet home and add rrn wallet backup`

> **Provenance.** PR #106 (SEC.21) binds a home to its path and `wallet.db`'s (dev, inode).
> Its own test `in_place_overwrite_restore_is_not_detected_known_gap` (`wallet_e2e.rs:1983`
> on #106 head `e5a8c38`) shows backup files copied over the home keep the inode, so the
> binding matches and the next `pay` can fork. The #106 audit reproduced inode reuse on FAT
> after `rm -rf home; mkdir home; cp backup/* home/`; ext4 is believed to reuse too (not run).
> Every state a restore can roll back lives inside the restored files. A static marker or a
> random instance id would be copied into the backup with them, so detection needs state
> **outside the home that advances with the chain**.

## Goal

1. A home whose outbox head is not the head this machine last recorded for its member key
   (an in-place overwrite, a restore onto a reused inode, a second copy of the home that
   another copy has signed past) lands in `unknown (guard-mismatch)` at open and signs
   nothing until one `sync`.
2. That `sync` never re-signs a position the guard says some copy on this machine used.
3. `rrn wallet backup <dir>` writes a copy already marked `unknown (restored)`, and the
   runbook backs up with it.
4. Still not caught, and documented: a whole-machine snapshot rollback (guard rolled back
   with the home). Sync-before-signing after any restore stays the runbook's first step.

## Pre-decisions (maintainer-recorded; implement as written)

1. **The guard record.** One file per member key: `<guard_dir>/<member pubkey hex>.guard`,
   JSON `{"v":1,"member":"rrn1…","position":<u64>|null,"entry_hash":"<hex>"|null}` (null =
   empty chain). It mirrors `OutboxStore::head(author)` (`outbox.rs:284`); only `append`,
   `anchor` and `anchor_ahead` move the head (`abandon`, `prune_acked` keep it). Written
   atomically: temp file in `guard_dir`, `sync_all`, rename, `sync_dir`. Dir `0700`, file
   `0600`. An unparsable file counts as a mismatch. Code lives in new `src/wallet_guard.rs`
   (`wallet.rs` is already 3 100 lines): `GuardDir::resolve`, `KeyLock::acquire`,
   `Guard::{read, write}`.
2. **Where the guard lives.** Outside every wallet home, and kept out of backups by
   default. A guard restored with the home is the same blind spot as a snapshot rollback.
   A lost guard costs one `sync`.
   - Linux and other unix: `$XDG_STATE_HOME/rrn/wallet-guard/` (absolute values only, per
     the XDG spec), else `$HOME/.local/state/rrn/wallet-guard/`. On creation, write a
     standard `CACHEDIR.TAG` (`Signature: 8a477f597d28d172789f06886806bc55`) so borg, restic
     and `tar --exclude-caches` skip it.
   - macOS: `$HOME/Library/Application Support/rrn/wallet-guard/` (not `Caches`, which
     macOS purges under disk pressure: a purge before a market day would block offline
     signing). On creation run `/usr/bin/tmutil addexclusion <dir>` (sticky exclusion, no
     root). On failure, print one stderr line and continue.
   - Other targets: `%LOCALAPPDATA%\rrn\wallet-guard\` (Local, never Roaming). No exclusion.
   - **No keychain.** The login keychain lives in `~/Library/Keychains` and is restored
     with the user's home, iCloud Keychain would copy it between machines, and it adds a
     prompt surface.
   - `RRN_WALLET_GUARD_DIR` overrides (tests, the demo, unusual layouts). A guard dir equal
     to or inside the canonical home is refused: `the wallet guard must live outside the
     wallet home`. No `HOME` and no override → error naming `RRN_WALLET_GUARD_DIR`.
3. **One command per member key per machine.** `KeyLock` takes `std::fs::File::try_lock`
   (stable since 1.89, toolchain 1.96) on `<guard_dir>/<hex>.lock` right after `HomeLock`
   (`wallet.rs:439-440`), for every verb that opens a home, held until exit. The OS releases
   it on process death, so no stale-lock cleanup is needed. Contention →
   `another \`rrn wallet\` command is using this member key (possibly from another wallet
   home); wait for it to finish`. Under the lock, check-at-open plus write-before-commit
   has no race between two homes of one key.
4. **Check at open.** `Wallet::check_guard()` runs after `check_instance()` (`:441`). It
   compares the guard to the db head for `self.author()`.
   - Equal → nothing.
   - Missing, and the chain is `fresh` with no outbox rows → write it silently (a
     never-signed home, as `check_instance` treats a missing binding).
   - Missing otherwise, unparsable, or different → new `UnknownReason::GuardMismatch`
     (`"guard-mismatch"`). Stderr: missing → `this machine has no record of this wallet's
     chain (restored, copied from another machine, or the guard was cleared); run \`rrn
     wallet sync\` once before signing`. Different → `this wallet home's chain head is not
     the one this machine last recorded for this key (restored over, rolled back, or
     another copy signed since); run \`rrn wallet sync\` once before signing`. Every held
     certificate is marked history-unknown at once (`cert_history_state:<id>`), as
     `mark_signable` (`:1070`) already does on the way out of `unknown`.
   - **A demotion applies only to a signable chain.** An `unknown` chain keeps its reason
     and gets no stderr line. The same rule now governs `check_instance`. A backup then
     shows `unknown (restored)`, and a moved `behind-station` home keeps the reason that
     names its pending records (a #106 residual).
5. **Write before each append commits.** New `OutboxStore::append_with(e, before_commit:
   impl FnOnce() -> std::io::Result<()>)`. Validation as today, then INSERT, then the hook,
   then commit. A hook error rolls back and returns new `rrn_storage::Error::BeforeCommit(
   std::io::Error)` (`"outbox append aborted before commit: {0}"`). `append` becomes
   `append_with(e, || Ok(()))`. `Wallet::append_record` (`:1136`) passes a hook that writes
   the guard as `(position, entry_hash)` of the new entry. It refuses (no write) if the
   keypair's author differs from the author the guard check opened. If commit fails after
   the hook wrote, rewrite the guard to the pre-append head before returning the error.
   Also write the guard at the end of every `sync` that ends `fresh` or `anchored`, beside
   `write_instance_binding` (`:1399-1402`). Nothing else writes it. `init` and `recover`
   never write or delete a guard.
6. **`sync` treats the guard as a second witness; it never lowers it.** Read the guard at
   sync start. When it is ahead of the local head, define `W` = its `(position,
   entry_hash)`. When the station's `outbox_head` position is null or below `W.position`,
   the arms at `:1251-1352` use `W` as the seen head: no local chain → `anchor(W)`, local
   head below `W` → `anchor_ahead(W)` (the sync started `unknown`, as every guard demotion
   does). A station answer at or above `W.position` governs as today. A guard at the local
   head's position with a different hash is blocked like the station arm at `:1312-1321`:
   `another copy of this key on this machine signed a different record at position {p}.
   Signing now would fork; do not sign. Keep the home that signed last.` A guard below the
   local head is ignored. The writer-only exit from `unknown` (#106) still applies.
   `--start-new-chain` is refused while the guard names a position. Why: a copy that signed
   past the station's head and has not delivered is invisible to the station, so "one sync
   repairs it" must not re-anchor below the guard. Residual: a crash between the guard
   rename and the SQLite commit leaves the guard one ahead. The sync then anchors on an
   entry nobody holds, and that position stays empty (the ADR-0028 §7 "gap below" edge; the
   existing hole warning fires).
7. **Keep the instance binding** (recommendation, recorded as the decision). The guard
   subsumes it for in-place overwrites, inode reuse and copies on one machine. The binding
   still catches one case the guard cannot: a whole-user-home copy or restore that brings
   the guard dir along (rsync of `$HOME`, a tool that ignores the exclusions) and lands on
   new inodes after further use. It is shipped and tested, and a false positive costs one
   `sync`. Because it stays, the ext4 inode-reuse test below is required. If the operator
   overrules before the session starts, delete `instance_binding`, `check_instance`, the
   `moved-or-restored` reason and their tests, and drop the ext4 test.
8. **`rrn wallet backup <dir>`.** New `WalletCmd::Backup { out: PathBuf }`. Runs under both
   locks and needs no unlock. Refuses a non-empty `out` and an `out` equal to or inside the
   canonical home. Creates `out` with mode `0700`. Copies `member.rrnwallet` (mode `0600`).
   Copies `wallet.db` with `rrn_storage::db::snapshot_to` (`db.rs:105`, `VACUUM INTO`, a
   consistent copy with no WAL files). In the copy, sets `chain_state=unknown` and
   `unknown_reason=restored` and deletes `instance_binding`. Then `sync_all` the files and
   the dir. Never copies `wallet.lock`. Text: `wallet backed up to <dir>; a wallet restored
   from it signs nothing until \`rrn wallet sync\` reaches the writer`. JSON:
   `{"backup": "<dir>", "chain_state": "unknown", "unknown_reason": "restored"}`. To
   restore, copy the folder to the home path (or pass it with `--home`).

## Read first

- PR #106 body, section "Operator decisions" (`gh pr view 106 -R railroad-network/station`);
  SEC.21 Pre-decisions 1, 2, 4, 5, 8.
- `crates/rrn-cli/src/wallet.rs` at #106 head (re-grep after merge): `UnknownReason` 103-130,
  `cmd_wallet` 412-505, `resolve_home` 514, `HomeLock` 562-593, `Wallet::open` 968,
  `mark_unknown`/`mark_signable`/`check_instance`/`require_signable` 1062-1131,
  `append_record` 1136-1176, `cmd_sync` 1205-1478, `held_cert_ids` 2597, `instance_binding`
  2794, `sync_dir` 2870.
- `crates/rrn-storage/src/outbox.rs` `append` 157-200, `anchor`/`anchor_ahead` 216-282,
  `head` 284; `db.rs` `snapshot_to` 105.
- `wallet_e2e.rs`: `run_wallet` 115, `run_recover` 1113, `copy_home`/`restore_home`
  1402-1418, `in_place_overwrite_restore_is_not_detected_known_gap` 1983,
  `home_written_before_the_binding_is_bound_or_demoted` 2012,
  `restoring_only_the_key_restarts_at_zero_and_forks_with_a_late_abandoned_record` 2138,
  `station_recorded_fork` 2256.
- ADR-0028 §2, §7 and Clarification (2026-12-08) (a), (b), (e); ADR-0020 §2.

## Design (implement exactly)

### Step 1 — storage hook (Pre-decision 5, storage half)
`append_with` + `Error::BeforeCommit`. Check: `cargo test -p rrn-storage outbox`.
### Step 2 — `wallet_guard.rs`: dir resolution, exclusion markers, lock, read/write (1–3)
Check: `cargo test -p rrn-cli wallet_guard`.
### Step 3 — check at open, the reason, the demotion rule, append hook, sync witness (4–6)
Set `RRN_WALLET_GUARD_DIR=<home's parent>/guard` in every test helper that spawns `rrn`
(`run_wallet`, `run_recover`, any other). A test that simulates another machine puts that
home under a different parent. Check: `cargo test -p rrn-cli --test it wallet_e2e`.
### Step 4 — `rrn wallet backup` (8)
### Step 5 — demo and docs
`scripts/demo-phase-2-wallet.sh` exports `RRN_WALLET_GUARD_DIR="$WORKDIR/guard"` (`:38`).
Run it.

## Tests (must exist and pass)

- **`wallet_e2e::in_place_overwrite_restore_is_caught_by_the_guard`** (regression; replaces
  the `…_known_gap` test, whose body is the reproduction): after the overwrite, `status` is
  `unknown`/`guard-mismatch`, `pay` fails naming `sync`, `sync` re-anchors, `pay` + `submit`
  admit, `!station_recorded_fork`. Fails on #106 head.
- **`wallet_e2e::a_recreated_home_that_reuses_the_inode_is_caught`** (`#[cfg(target_os =
  "linux")]`; runs on the ubuntu `test` job's ext4 `/tmp`). Init, pair, sync, pay, submit.
  Record `wallet.db`'s inode, copy the home aside, pay and submit again. Then up to 32
  times: `remove_dir_all`, `create_dir`, copy `wallet.db` first, until the inode repeats.
  Print `fs=<stat -f -c %T> inode_reused=<bool> attempts=<n>`. Always assert
  `guard-mismatch`, a refused `pay`, a clean re-anchor and no fork. When the inode was
  reused, also assert stderr lacks `copied, moved or restored`: the binding missed it and
  the guard caught it.
- `wallet_e2e::two_homes_of_one_key_on_one_machine_never_fork`. A and B start as copies. A
  pays offline (no submit). B is `guard-mismatch`. B's `sync` anchors on the guard above
  the station's head. B pays. A is `guard-mismatch`, and its `sync` anchors on B's entry.
  Both submit. `!station_recorded_fork`.
- `wallet_e2e::a_second_command_on_one_key_waits_for_the_first`: the test holds the
  `.lock` with `File::lock`; `status` fails naming another command.
- `wallet_e2e::a_signed_home_without_a_guard_is_unknown_until_sync` (and a never-signed
  home gets one silently).
- `wallet_e2e::a_guard_one_ahead_after_a_crash_reanchors_and_warns`: hand-write the guard at
  head+1 with a random hash. `sync` anchors there and prints the hole warning. `pay`
  admits at head+2.
- `wallet_e2e::wallet_backup_restores_as_unknown_restored`: `backup`, pay further, replace
  the home with the backup. `status` reads `unknown (restored)` (not `guard-mismatch`).
  `sync` re-anchors with no fork. Held certificates are history-unknown.
- `wallet_e2e::backup_refuses_a_non_empty_target_or_one_inside_the_home`.
- `wallet_e2e::start_new_chain_is_refused_while_the_guard_names_a_position`.
- Update `restoring_only_the_key_restarts_at_zero_and_forks_with_a_late_abandoned_record`:
  on the same machine (guard present) the key-only restore anchors on the guard and the late
  record does **not** fork. Keep the fork pin for a home under another guard dir (another
  machine), renamed `…_on_another_machine…`.
- `wallet_guard::tests::{resolves_per_os_from_env, refuses_a_guard_dir_inside_the_home,
  cachedir_tag_is_written_once}` (pure fn over an env map for resolution);
  `outbox::tests::{append_with_rolls_back_when_the_hook_fails, append_with_runs_the_hook_before_commit}`.
- Every other `wallet_e2e` test stays green with the guard env set.

## Docs

- **ADR-0028**, append `## Clarification (<date>) — a chain-head guard outside the home, and
  backups`. (a) The wallet records each member key's outbox head outside every home and
  advances it before each append commits. A home whose head disagrees is a restored wallet
  under §7. This replaces the "not caught" sentence of Clarification 2026-12-08 (a) for
  in-place overwrites, inode reuse and copies on one machine. (b) A re-anchor never goes
  below a guarded position. (c) `rrn wallet backup` writes a copy that is already restored
  (§7). (d) Clarification 2026-12-08 (e) now excepts only a whole-machine snapshot
  rollback and records still in carriage. Status stays Accepted.
- `docs/community-setup.md` (#106 text ≈444-470): "back up the whole wallet home" →
  `rrn wallet backup <folder>`, and restore by copying that folder to the home. Keep "After
  any restore, sync before signing". Replace the "A restore at the same path can go
  unnoticed" paragraph with the two remaining gaps, and say the guard dir is excluded from
  backups on purpose.
- `docs/threat-model.md` CLI member wallet (#106 ≈1791-1825). *Mitigation:* the guard, the
  key lock and the backup verb. *Residual:* a whole-machine snapshot rollback; a home
  restored from a whole-home copy that carried the guard (the binding is the only layer
  left there); a crash between the guard write and the commit leaves one empty position;
  records in carriage.
- `docs/security/audit-2026-10.md` under RRN-A-028: **Update (<date>, PR #N)**. The
  same-path residual is closed except a whole-machine snapshot rollback.
- PR body: re-run the docs site's `scripts/gen-reference.sh` after merge (new verb).

## Acceptance

- Gate green. The regression fails on `main` (with #106) and passes here.
- `git grep -n "known_gap" crates/rrn-cli/tests` is empty.
- The ubuntu CI `test` log shows `a_recreated_home_that_reuses_the_inode_is_caught` ran
  (not skipped) and its `fs=` / `inode_reused=` line. Quote it in the PR body.
- `./scripts/demo-phase-2-wallet.sh` green. `$HOME/.local/state/rrn` and
  `~/Library/Application Support/rrn` are not created by the test suite or the demo.
- No change under any `tests/fixtures/` or in `rrn-station`.

## Out of scope

- Whole-machine snapshot rollback (residual; sync-before-signing covers it).
- Concurrent use of one key on two machines (ADR-0028 §2 policy residual).
- What a return declares for a history-unknown certificate (SEC.8 D1 amendment (b)).
- Station-side detection; the phone (no outbox); Windows ACLs on the guard dir.

## Reviewer prompt must include

1. Every verb that opens a home takes `KeyLock` and runs `check_guard` before dispatch. A
   demotion by the guard or the binding happens only from a signable chain and never
   rewrites an existing reason.
2. The guard is written only inside `append_with`'s hook and at the end of a sync that ends
   `fresh`/`anchored`. A failed commit restores the prior value. `init`, `recover` and
   `backup` never write it.
3. `sync` never anchors below a guard position that is ahead of the local head. The
   writer-only rule still gates every exit from `unknown`. `--start-new-chain` is refused
   while the guard names a position.
4. The guard dir is outside the canonical home, `0700`/`0600`, written by temp + fsync +
   rename + dir fsync, and excluded from backups (`CACHEDIR.TAG`; `tmutil addexclusion` on
   macOS). No test or demo writes to the real user state dir.
5. `backup` output comes from `snapshot_to`, is marked `unknown`/`restored` with no
   binding, omits `wallet.lock`, and no restore of it signs before a writer `sync`.
6. The ext4 test ran on CI and asserts the guard, not the binding, caught the reused inode.

## Operator decision (2026-12-09), amends Pre-decision 6

`--start-new-chain` is refused only while the guard is **ahead of** the local head (the W
case). A guard at the local head (an abandoned-only chain, ADR-0028 Clarification
2026-12-08 (c)) does not block it; a guard below the local head is ignored. Reason: the
literal rule refused exactly what ADR-0028 (c) allows and broke
`an_upgraded_home_with_only_abandoned_records_can_start_a_new_chain` and
`a_moved_home_with_only_abandoned_records_can_start_a_new_chain`. Reviewer check 3 reads
"…refused while the guard is ahead of the local head".
