# SEC.32 — Show and confirm the VMK shares before `encrypt-in-place` switches the config

**Repo:** station
**Fixes:** no audit finding id; found in review of PR #101 (2026-12-07). Data loss in the ADR-0024 migration.
Cite ADR-0024 in commits and the PR body.
**Crates / paths:** `rrn-station` (`src/storage/admin.rs` `migrate_after_provision`, `src/main.rs` `print_holder_shards`
and the `encrypt-in-place` command), `docs/adr/0024-*.md` (dated Clarification), `docs/community-setup.md`, `docs/threat-model.md`.
**Depends on:** PR #101 merged (it rewrote the migration's durability and the interrupted-migration messages this builds on).
**Branch:** `fix/vmk-shares-before-config-switch`
**PR title:** `fix(station): show and confirm the key shares before encrypt-in-place switches the config`

## The defect (confirmed by a run on PR #101 head 0379bfd and on main dd9830b, identical)
`migrate_after_provision` (`admin.rs` ~579-638 at 0379bfd) does: `vmk::arm` (split) → verify the ledger copy →
`sync_container` → `write_encrypted_config` (config switch) → erase the plaintext originals → return the shares.
`main.rs` prints the shares only after it returns. A crash after the switch but before the shares print leaves an
encrypted station no holder can unlock:
- Killed at the first erase call: `at_rest = "encrypted"`, 0 shard payloads printed. While still mounted, `run` says
  "The mounted volume is authoritative; securely erase these leftovers … boot/wallet.rrnwallet, boot/station.db" — the
  only copy whose key anyone holds. After a reboot `unlock` ends "no responses collected".
- Killed at the second erase call: the plaintext wallet is already gone; after a reboot the station's identity is lost
  for good unless the operator copies files out of the still-mounted volume first, and no message says so.
- In that state `status` reports "VMK custody: 2-of-3 holders" though no holder has anything.
Reproduction: a `shred` stand-in on PATH that SIGKILLs the migration on its Nth call (reviewer's
script, kept beside this ticket as `SEC.32-crash-repro.sh`).

## Fix (smallest correct, per the reviewer; no new ADR, a dated Clarification)
1. `migrate_after_provision` takes a confirmation callback, called after `sync_container` and before
   `write_encrypted_config`. The CLI callback prints the holder shares (QR + text) and requires the operator to type a
   confirmation (e.g. the last characters of the VMK address) that the holders have recorded them.
2. If the callback fails, is declined, or the process dies, the existing error path tears the container down → the
   pre-switch state, whose PR #101 message ("plaintext wallet and ledger are intact … keep them" + teardown steps) is
   already proven correct by a run.
3. Reword "its key shares were never shown" to say any shares printed are useless once the container is removed.
4. ADR-0024 Clarification: "no config switch until the shares are shown and confirmed". Runbook: holders must be
   present for the whole command.
5. `status` must not claim holder custody before the shares were confirmed (or say "shares not yet confirmed").
Rejected alternative: make the leftover check withhold its shred advice until shares are confirmed — needs a new
persistent confirmation flag; larger.

## Fold in (nits from the PR #101 re-review)
- `admin.rs` ~151-156: the passphrase-file open error always adds "(a symlink is refused)", even for ENOENT/EACCES
  (e.g. a root-owned file, the mistake the runbook's `sudo -u railroad` guards against). Report the real cause. A FIFO at
  the path blocks in `open` before the regular-file check: open with `O_NONBLOCK` (then clear it, or just read).
- `docs/community-setup.md` ~846: add the btrfs-subvolume caveat the ADR and threat model carry.
- `write_encrypted_config`: if the directory fsync fails after the rename, the error path tears the container down while
  config says encrypted (plaintext survives; operator stuck at "run `station unlock`" with no descriptor). Make the
  post-rename failure leave a state whose message is correct.

## Tests (must fail before the fix)
- A migration killed between the switch and the erase is impossible without a confirmed share print: the callback runs
  before the config switch (assert ordering with a recording callback), and a declining callback leaves config plaintext,
  the plaintext wallet and ledger intact, and the "keep them" message.
- Linux lane: kill at each erase step after the fix → never a state with an encrypted config and unshown shares.

## Out of scope
Everything else in ADR-0024; the boot ceremony itself.
