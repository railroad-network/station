# SEC.21 — Wallet restore re-anchor gate; `rrn wallet` hardening

**Repo:** station
**Fixes:** RRN-A-028 (Medium), RRN-A-044 (Low).
**Crates / paths:** `rrn-cli` (`src/wallet.rs`, `Cargo.toml`, `tests/it/wallet_e2e.rs`),
`rrn-station` (`src/channel_client.rs`, `src/core.rs` — `channel_outbox_head`),
`rrn-storage` (`src/outbox.rs`), `docs/community-setup.md`, `docs/threat-model.md`,
`docs/adr/0028-non-mobile-member-wallet.md` (dated Clarification), audit report.
**Depends on:** none. ADR-0028 gets an appended Clarification (implements §7, no rule
change). No CBOR/fixture change. **Wire addition: one additive field,
`station_role`, on the `outbox_head` channel reply — no mobile consumer (the phone
never calls `outbox_head`), so no SEC.M ticket.** Overlaps SEC.12 Pre-decision 7
(identical time-floored transport nonce — whichever merges first implements it).
**Branch:** `fix/wallet-restore-reanchor-and-hardening`
**PR title:** `fix(wallet): detect copied or restored wallet homes and harden recovery and passphrases`

> **Provenance.** Traced by reading at `791db58`. RRN-A-028: the no-self-fork gate is
> `chain_state`, set to `unknown` only by `init --restore` (`wallet.rs:513-528`) and
> `recover` (`:719`); `require_signable` (`:826-834`) trusts whatever the db says. The
> runbook tells members to back up the *whole home* (`community-setup.md:344-351`): a
> home restored after further use reads `anchored` at an old head, `pay` signs a
> position the station holds another entry for, and ingest records an outbox fork —
> equivocation, both reputation dimensions zeroed, a jury case (`core.rs:4486-4520`).
> `sync`, which would notice (`:970-992`), fails first: the transport nonce rolled
> back (`:812-816`), the station answers 401 `stale or replayed nonce`, and
> `ChannelClient::call` maps every 401 to `NotPaired` (`channel_client.rs:229`).
> RRN-A-044: certificate spend history lives only in wallet meta (`:1865-1897`);
> `recover --force` deletes before the replacement exists (`:708-712`); a phone
> export lacks `role`/`schema` metadata so `unlock` refuses it (`:794-800`), and a
> recovered phone key stays `unknown` forever (the phone never creates outbox entries,
> so the writer's `outbox_head` is null, `:947-969`); the runbook's `export
> RRN_WALLET_PASSPHRASE='…'` (`:327-329`) lands in shell history; empty passphrases
> are accepted; the passphrase `String` is never zeroized (`:1943-1957`).

## Goal

1. A wallet home that was copied, moved, or restored from a backup is detected at open
   and lands in `unknown`; it signs nothing until a `sync` re-anchors it on what the
   station has seen — including when the station is *ahead* of the restored chain.
2. A rolled-back home's `sync` succeeds (time-floored transport nonce), and a genuinely
   stale nonce is reported as what it is, never as "not paired".
3. A phone-origin key (export restore or circle recovery) can be made to sign, by an
   explicit member attestation honoured only against the writer.
4. A restored, moved, or imported certificate cannot be over-spent from lost history.
5. `recover --force` never destroys the existing home before the replacement is
   durable; new passphrases are non-trivial and zeroized; the runbook keeps them out
   of shell history.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Instance binding.** New meta key `instance_binding` = lowercase hex of
   `Hash::of(b"rrn.wallet.instance.v1" ‖ u32-LE len ‖ canonicalize(home) bytes
   (`as_os_str().as_encoded_bytes()`) ‖ dev u64-LE ‖ ino u64-LE)` of `wallet.db`
   (`std::os::unix::fs::MetadataExt`; off-unix dev = ino = 0). Written by `init`,
   `recover` (after the swap, Pre-decision 7) and every `sync` that ends `fresh` or
   `anchored`. Checked by `Wallet::check_instance()` called in `cmd_wallet` right after
   `Wallet::open` (`:342`), for every verb. Mismatch → `chain_state = unknown`,
   `unknown_reason = moved-or-restored`, one stderr line: `this wallet home was copied,
   moved or restored from a backup; run \`rrn wallet sync\` once before signing`.
   Absent binding (homes written before this ticket): if `chain_state == fresh` and the
   outbox has no rows, write it silently; otherwise demote with reason `upgraded`.
   A copy or restore makes new inodes, so it is caught; a filesystem snapshot revert
   that keeps inodes is not — that is the stated residual. False positives (a home on a
   filesystem with unstable inode numbers) only cost one `sync`.
2. **`unknown_reason`** (new meta key) ∈ `restored` (init --restore), `recovered`,
   `moved-or-restored`, `stale-transport-nonce`, `behind-station`, `upgraded`; cleared
   when the chain leaves `unknown`; `status` prints `chain: unknown (<reason>)` and JSON
   `"unknown_reason"`.
3. **Transport nonce** = `max(stored.saturating_add(1), unix_millis)`, persisted before
   use — exactly SEC.12 Pre-decision 7 (`now_millis()` beside `now()` at `:1934`; pure
   `fn next_nonce_value(stored: u64, now_ms: u64) -> u64` for the unit test). If SEC.12
   merged first, confirm and do not duplicate. **Stale nonce:** `ChannelClient::call`
   maps a 401 whose body equals `ChannelError::Replay.as_str()` to new
   `ChannelClientError::StaleNonce`; any other 401 stays `NotPaired`. On `StaleNonce`
   the wallet sets `unknown` (`stale-transport-nonce`) and fails with: `the station has
   already seen newer requests from this key than this wallet home remembers — this home
   is older than your latest one (restored or copied), or your clock is behind. Do not
   sign from it; fix the clock and run \`rrn wallet sync\`.` If SEC.12 has reshaped
   `call`, put the mapping where 401 is handled.
4. **Re-anchor ahead.** New `OutboxStore::anchor_ahead(author, position, entry_hash,
   now)`: requires a head and `position > head.position` (else `Error::ChainMismatch`),
   inserts the same synthetic row `anchor` writes (`outbox.rs:203-232`). Rows below it
   stay; still-pending ones resubmit as duplicates (`known`). In `cmd_sync`'s
   `(Some(h), Some(pos))` arm: `pos > h.position` and the sync **started** `unknown` →
   `anchor_ahead(pos, seen_hash)`, `anchored`, `reanchored = true`; `pos > h.position`
   and it started `anchored` → keep today's block, set `unknown` (`behind-station`),
   message ending `run \`rrn wallet sync\` again to re-anchor onto the station's head
   once you are sure no other device is signing with this key`. Same position,
   different hash → blocked, `unknown`, unchanged.
5. **Writer-null start.** `channel_outbox_head` adds `"station_role": "writer" |
   "replica"` (from `self.role`). New `sync --start-new-chain`: honoured only when the
   sync started `unknown`, the local chain has nothing pending, `position` is null, and
   `station_role == "writer"` → `chain_state = fresh` (position 0 is the member's).
   *(2026-12-08: widened from "the local chain is empty" in PR #106 and confirmed by the
   operator. A home whose every record was abandoned or refused before the station saw
   it qualifies. Its chain continues above its own last position, so no used position is
   re-signed.)*
   Absent `station_role` (older station) counts as replica. Passed in any other case →
   error `--start-new-chain applies only when the writer has no outbox record for this
   key; nothing changed` (checked after `outbox_head`, before any meta write). The
   `(None, None)` blocked message becomes: `the writer has no outbox record for this
   key. If this key has only signed on a phone (the phone signs online, without an
   outbox) or never signed, and nothing you signed elsewhere is still being carried to
   the station on paper, radio or SMS, run \`rrn wallet sync --start-new-chain\`. On a
   read replica, reach the writer instead.` Drop the current `rrn wallet init (without
   --restore)` advice — it mints a different identity.
6. **Phone exports.** `init --restore`: `role` absent → insert `role=member`,
   `schema=1` before sealing; `role` present and ≠ `member`, or `schema` present and ≠
   `1` → refuse; restored address == pinned station → refuse (`this is the station's
   own key, not a member key`). `unlock`: absent `role`/`schema` accepted (homes
   restored before this fix), present-and-wrong still refused.
7. **`recover` never deletes.** Order: ceremony → reconstruct → new passphrase
   (Pre-decision 9) → build the whole home in sibling `<home>.recovering-<unix_ts>`
   (wallet file, `wallet.db`, meta) → `sync_all` the files and the staging dir → if
   `<home>` exists: refuse if `<home>/wallet.lock` exists, else rename it to
   `<home>.pre-recover-<unix_ts>` → rename staging to `<home>` → `sync_all` the parent
   dir (unix) → write `instance_binding`. Print `your previous wallet home was kept at
   <path>`; the tool never deletes it. Applies with and without `--force`.
8. **Certificates do not survive.** Meta `cert_history_state:<id> = unknown` is set for
   every held certificate whenever a sync takes the chain out of `unknown`, and for
   every `cert import`. `cert import` refuses a certificate whose `member` is not this
   wallet. `pay --cert` on an `unknown`-history certificate refuses: `certificate <id>'s
   spend history is not known to this wallet (imported, restored or moved); spending
   against it could over-spend and be recorded as equivocation. Return it with \`rrn
   wallet cert return <id>\` and request a new one.` `cert list` shows `remaining
   unknown`, JSON `"remaining_centi": null, "history": "unknown"`. `cert return` is
   allowed. (A station read of admitted spends would not fix this: spends the old copy
   signed offline and has not delivered are invisible to the station too.)
9. **Passphrases.** `read_passphrase` returns `zeroize::Zeroizing<String>` (add
   `zeroize = "1"` to `rrn-cli`; already in `Cargo.lock`). New `read_new_passphrase()`:
   refuses empty/whitespace-only and fewer than `MIN_NEW_PASSPHRASE_CHARS = 8` chars —
   `choose a passphrase of at least 8 characters`. Used by `init` (fresh) and
   `recover`. `init --restore` opens with the backup's passphrase; if that is under the
   minimum it prompts for a new one (interactive) and seals under it, or, when
   `RRN_WALLET_PASSPHRASE` is set, refuses `this backup's passphrase is shorter than 8
   characters; restore it interactively to choose a new one`.

## Read first

- `crates/rrn-cli/src/wallet.rs`: `cmd_init` 485-547, `cmd_recover` 578-727,
  `Wallet::open`/`unlock`/`next_transport_nonce`/`chain_state`/`require_signable`
  739-834, `cmd_sync` 910-1090, `cmd_status` 1092-1140, `cmd_pay` cert gate 1185-1205,
  `cert_import`/`cert_list` 1392-1450, cert helpers 1809-1897, `read_passphrase`/
  `map_channel_error` 1943-1980.
- `crates/rrn-station/src/channel_client.rs:60-110,192-250`; `rpc_envelope.rs:55-92`;
  `mobile_server.rs:183-197`; `core.rs:4285-4310`, `5528-5563`; `paired.rs:101-128`.
- `crates/rrn-storage/src/outbox.rs:187-248`.
- ADR-0028 §2, §3, §7, Consequences; ADR-0016 Clarification (2026-09-17); ADR-0021 §5.
- Tests to copy: `wallet_e2e.rs` `restore_reanchors_and_never_forks` (433),
  `restore_against_station_with_no_record_stays_unknown` (254), `run_recover` (730),
  `station_recorded_fork` (1028); `core.rs` `outbox_head_reports_null_contiguous_and_gap_ahead`.
- `.tickets/security-2026-10/SEC.12-*.md` Pre-decisions 7–8.

## Design (implement exactly)

### Step 1 — storage and station
`anchor_ahead` + its unit test; `station_role` on `outbox_head`. Check:
`cargo test -p rrn-storage outbox`, `cargo test -p rrn-station outbox_head`.
### Step 2 — nonce and stale-nonce mapping (Pre-decision 3)
### Step 3 — instance binding, reasons, re-anchor ahead, `--start-new-chain` (1, 2, 4, 5)
### Step 4 — phone exports, `recover` staging, certificates, passphrases (6–9)
Check after each: `cargo test -p rrn-cli --test it wallet_e2e`; run
`./scripts/demo-phase-2-wallet.sh` at the end.
### Step 5 — docs

## Tests (must exist and pass)

- **`wallet_e2e::whole_home_restore_is_caught_and_reanchors_without_a_fork`**
  (regression, fails today): init, pair, sync, pay + submit; copy the home dir aside;
  pay + submit again; replace the home with the copy. Assert `pay` **fails** with
  `re-anchor`/`sync` and `status` shows `unknown`/`moved-or-restored`; `sync` succeeds
  (no 401) with `reanchored: true`; `pay` + `submit` admit; `!station_recorded_fork`.
  On `main` the first `pay` succeeds and exporting it as a bundle through the
  operator's `bundle_submit` records a fork.
- `wallet_e2e::copied_home_at_a_new_path_is_unknown`.
- `wallet_e2e::stale_transport_nonce_is_reported_not_as_unpaired`: set the wallet's
  `transport_nonce` meta to `now_ms + 10^9`, call `sync`, reset it to `0`, call again →
  fails with `older than your latest one`, `chain_state == unknown`.
- `wallet::tests::transport_nonce_is_floored_at_the_clock` (`next_nonce_value`).
- `wallet_e2e::phone_export_restores_and_starts_a_chain_on_the_writer`: a
  `WalletContents` with empty metadata saved as the backup; restore, pair, `sync` →
  `blocked` mentions `--start-new-chain`; `sync --start-new-chain` → `fresh`; pay +
  submit admits at position 0.
- `wallet_e2e::start_new_chain_is_refused_on_a_replica` and
  `…_refused_when_the_writer_has_seen_the_key`.
- `wallet_e2e::restore_refuses_the_station_key`.
- **`wallet_e2e::recover_keeps_the_old_home_when_the_passphrase_is_refused`**
  (regression, fails today): an existing home; `recover --force` with
  `RRN_WALLET_PASSPHRASE=""` fails and the old `member.rrnwallet`/`wallet.db` are
  intact and unchanged; a successful `--force` leaves `<home>.pre-recover-*` holding
  the old files. (On `main` the empty passphrase is accepted and the old files are gone.)
- `wallet_e2e::short_passphrase_is_refused_at_init` (`""` and 7 chars).
- `wallet_e2e::certificates_do_not_survive_a_restore` (cert request; whole-home
  restore; sync; `cert list` history unknown; `pay --cert` refused; `cert return` ok)
  and `cert_import_is_history_unknown_and_must_be_ours`.
- `outbox::tests::anchor_ahead_requires_a_higher_position_and_chains`;
  `core::tests::outbox_head_reports_station_role` (writer and replica).
- `restore_against_station_with_no_record_stays_unknown` still passes (assert the new
  message); `restore_reanchors_and_never_forks` unchanged.

## Docs

- `docs/community-setup.md:326-331` → code block: `# on the member's laptop. The wallet
  asks for its passphrase when it needs it (hidden, never in shell history); choose at
  least 8 characters.` then the `init`/`pair` lines, no `export`. After the block:
  "A script can read it without echo first — `read -rs RRN_WALLET_PASSPHRASE && export
  RRN_WALLET_PASSPHRASE` (bash/zsh) — never type it into a command line or a file."
- `:349-351` → "If a member restores a backup — the whole home or just the key file —
  or copies the home to another folder or machine, the wallet notices and will not sign
  until it has reached the station once and run `rrn wallet sync`, which re-anchors the
  chain on what the station has already seen. Certificates do not carry over: return
  them (`rrn wallet cert return`) and request new ones. Two things the wallet cannot
  notice: a filesystem snapshot rolled back in place, and records the old copy signed
  that are still being carried — after a rollback, sync before signing, and restore
  only once everything the old copy signed has reached the station. A key that has
  only ever been used on a phone starts its laptop chain with `rrn wallet sync
  --start-new-chain`."
- `docs/threat-model.md` CLI member wallet (`:1631-1648`): *Tampering / self-fork* —
  the binding, re-anchor-ahead and writer-only `--start-new-chain`; replace the
  *Residual* with the two undetectable cases above plus "a wrong `--start-new-chain`
  is a self-fork the member attests to". *Information disclosure* — passphrase
  zeroized in the CLI, 8-character minimum, runbook no longer exports it. New-surface
  bullet (`:1658-1662`): `outbox_head` gains `station_role`.
- **ADR-0028**, append `## Clarification (<date>) — restored homes, the writer's empty
  answer, and certificates`: (a) a copied, moved or restored home is detected by an
  instance binding and treated as restored (§7); (b) when the station's highest-seen
  position is ahead of a restored chain the wallet anchors there (§7's re-anchor,
  applied over a stale local chain); (c) the writer's empty `outbox_head` is the
  station's answer for a key with no outbox history — a phone-origin key per §2's
  sequential migration — and the member starts at position 0 by explicit attestation;
  `outbox_head` gains the additive `station_role` so a replica's empty answer is never
  taken for the writer's; (d) certificates do not survive a restore or move; (e)
  Consequences' "the honest paths … no longer lead straight into an equivocation
  record" holds except for an in-place snapshot rollback and records still in carriage;
  (f) the home is `$HOME/.railroad/wallet` (`--home`/`RRN_WALLET_HOME`), not §3's
  `~/.local/share/rrn/wallet`. Status stays Accepted. (SEC.26: (f) and the
  phone-to-laptop clause are done here.)
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-028 and
  RRN-A-044.
- CLI help changes: re-run the docs site's `scripts/gen-reference.sh` in
  `../railroad-network.github.io` after merge (PR body; not this PR).

## Acceptance

- Gate green; the two regression tests fail on `main` and pass on the branch.
- `grep -n "remove_file" crates/rrn-cli/src/wallet.rs` shows no wallet/db deletion in
  `cmd_recover`; `grep -n "export RRN_WALLET_PASSPHRASE" docs/community-setup.md` is empty.
- `./scripts/demo-phase-2-wallet.sh` green (its passphrase is ≥ 8 characters).

## Out of scope

Reply binding and station-side nonce continuity (SEC.12); KDF clamps and
`rrn-identity` zeroization (SEC.24); control-character neutralization (SEC.24);
`confirm` (SEC.19); the phone's outbox (none ships). Concurrent use of one key on two
devices stays a policy residual (ADR-0028 §2).

## Reviewer prompt must include

1. Every verb runs `check_instance` before dispatch, and no path writes
   `instance_binding` except init, the post-swap recover step, and a sync ending
   `fresh`/`anchored`.
2. `--start-new-chain` cannot take effect unless the sync started `unknown`, the local
   chain has nothing pending (2026-12-08, see Pre-decision 5), `position` is null and
   `station_role == "writer"`; an absent field
   is a replica.
3. `anchor_ahead` refuses `position <= head` and the sync uses it only when the sync
   started `unknown`.
4. `recover` touches nothing in the existing home before the staged replacement is
   synced, and never deletes it; a failed passphrase leaves the home byte-identical.
5. A 401 maps to `StaleNonce` only on the exact replay body, and `StaleNonce` demotes
   the chain.
6. Certificates are marked `unknown` on every exit from `unknown` and on import, and
   `pay --cert` cannot spend one.
