# SEC.24 — CLI output neutralization; identity and storage hardening; smaller observations

**Repo:** station
**Fixes:** RRN-A-045 (Low), RRN-A-050 (Low), RRN-A-051 (Low — all but the
receipt-delivery-rows clause, which is SEC.7), RRN-A-053 (Info — the items listed
under Pre-decision 14).
**Crates / paths:** `rrn-cli` (new `src/display.rs`, `main.rs`, `paper.rs`,
`wallet.rs`); `rrn-identity` (`address.rs`, `wallet.rs`, `envelope.rs`,
`recovery/{flow,ceremony}.rs`); `rrn-mobile-ffi` (`lib.rs`, `recovery.rs`, UDL);
`rrn-storage` (`log.rs`); `rrn-station` (`station.rs`, `server.rs`, `core.rs`,
`mobile_server.rs`, `governance_view.rs`); `rrn-ledger` (`state.rs`);
`rrn-dispute` (`lib.rs`, `verdict.rs`, `escalation.rs`); `rrn-governance`
(`window.rs`, `proposal.rs`, `vote.rs`, `emergency.rs`); root + member `Cargo.toml`.
**`rrn-crypto` is not touched.**
**Depends on:** SEC.7 merged (both touch the DTN "known" path in `core.rs`). Rebase
over SEC.9 if it merged first (same `verdicts`/`escalation_ballots` functions).
One ADR-0003 Clarification (implement-and-narrow, pre-decided). Part E is a
**(decision)** stop — see below. **FFI surface addition (not a wire change):** one
new function + one appended error variant, consumed by **SEC.M6**.
**Branch:** `fix/cli-output-identity-storage-hardening`
**PR title:** `fix: neutralize terminal control characters and harden address, wallet and log-append edges`

> **Provenance.** All traced by reading at `791db58`; none reproduced. A memo or
> listing title with `\n`/ESC prints verbatim in `rrn` text mode (one sink,
> `emit`, `main.rs:1783`; errors at `:688`), so a counterparty can fabricate rows
> or rewrite the operator's screen. `Address::from_str` (`address.rs:88-112`)
> never checks bech32m padding bits — 16 spellings per key (32 bytes = 52 fe32,
> 4 padding bits). `RecoverySession::add_response` (`ceremony.rs:260-270`) only
> rejects index 0. Wallet argon2 costs are read from the file unclamped
> (`wallet.rs:138-158` → `:116`). `AppendLog::append`/`append_raw`/`begin_batch`
> read the tail before opening a DEFERRED transaction (`log.rs:142,153`, `:200-204`,
> `:239-248`), and nothing stops two daemons on one data dir (`server.rs:24-31`
> deletes a live socket). Each is Low alone; together they are the hardening
> backlog of the identity, storage and CLI lanes.

## Goal

`rrn` text output can never emit a terminal control sequence or a forged line from
member/station/scanned text; addresses have one spelling; a holder can test a held
shard; recovery sessions and wallet KDF costs are bounded; secret temporaries are
wiped on every path; the log append is race-free and one daemon owns a data dir;
DTN/replica dedup is signer-aware; the listed small observations are fixed or
recorded as no-change.

## Pre-decisions (maintainer-recorded; implement as written)

**Part A — CLI output (RRN-A-045)**
1. New module `crates/rrn-cli/src/display.rs` with two functions, no deps:
   - `pub(crate) fn inline(s: &str) -> String` — for single-line fields (table
     cells, titles, memos, kinds, addresses, error text): every char that is
     `c.is_control()` (C0 incl. `\n` `\t` `\r`, DEL, C1) or a bidi control
     (`U+061C`, `U+200E`, `U+200F`, `U+202A..=U+202E`, `U+2066..=U+2069`) is
     replaced by `c.escape_default()` (`\n`, `\u{1b}`, `\u{202e}`).
   - `pub(crate) fn terminal_safe(s: &str) -> String` — the last-pass filter on a
     whole rendered block: same rule, except `\n` and `\t` pass, and the exact
     CLI-own SGR sequences `"\x1b[0m"`, `"\x1b[1m"`, `"\x1b[2m"` (the `RESET`/
     `BOLD`/`DIM` consts, `main.rs:1805-1809`) are copied through; any other ESC
     is escaped. An attacker can at worst inject bold/dim — never cursor
     movement, erase, OSC (titles, hyperlinks), or CR overwrite.
2. **Two layers.** (a) `emit` Text branch prints `display::terminal_safe(&text()?)`
   — covers every `emit` caller in `main.rs`, `paper.rs`, `wallet.rs` with no
   per-site change. (b) `display::inline(..)` at each single-line attacker field in
   row/line renderers, so a newline cannot fabricate a row. Multi-line body fields
   (proposal `body`, listing `description`, inquiry `initial_message`/message
   `body`, dispute `statement`) keep `\n` but each continuation line is
   re-indented to the field's indent (helper `display::block(s, indent)` = 
   `terminal_safe` + `"\n" → "\n{indent}"`).
3. **Error path:** `main.rs:688` becomes `eprintln!("error: {}", display::inline(&format!("{e:#}")))`
   — applies in JSON mode too (stderr is text either way). Same for the
   `{e}`/`{why}`/scanned-text `eprintln!`s in `wallet.rs` (`cmd_recover` 675, 681).
4. **The `dtn status` byte slice** `&p.push_id_hex[..p.push_id_hex.len().min(12)]`
   (`main.rs:1255`) panics on a multibyte station string → `inline(&p.push_id_hex.chars().take(12).collect::<String>())`.
5. JSON mode output is unchanged (serde escapes controls). No station change:
   `history.rs` stays as is; the CLI does not trust station strings.

**Part B — identity (RRN-A-050)**
6. **Canonical addresses.** In `Address::from_str` call
   `checked.validate_segwit_padding()` (bech32 0.12, `CheckedHrpstring`) after the
   HRP check; on error return new `AddressParseError::NonCanonicalPadding`.
   All-uppercase input stays valid (ADR-0003 explicitly allows it); string-keyed
   dedup must compare parsed `Address`es. `Display` already emits zero padding,
   so no station- or phone-produced address changes; signed records carry raw
   bytes, so **no wire or fixture change**. Append a dated **Clarification** to
   `docs/adr/0003-bech32-address-format.md` (text in Docs).
7. `RecoveryPackage::create` refuses a repeated holder key: new
   `RecoveryError::DuplicateHolder { index: usize }` (index of the second
   occurrence), checked before the split. FFI maps it to the existing
   `InvalidParameters` (no FFI enum change for this one).
8. **Held-shard check (no wire change).** New `rrn_identity::recovery::flow::check_held_shard(payload: &[u8], holder: &WalletContents) -> Result<ParsedShard, RecoveryError>`:
   parses, requires `parsed.shard.holder == holder.address` (else new
   `RecoveryError::NotForThisHolder`), trial-opens with `decrypt_shard` and drops
   the `RawShard` (it zeroizes on drop); a failed open → `Corrupt`. FFI:
   `pub fn check_held_shard(wallet: Arc<WalletContents>, payload: Vec<u8>) -> Result<ShardInfo, RecoveryError>`
   in `recovery.rs` + UDL, and **append** `"NotForThisHolder"` as the last variant
   of the UDL `RecoveryError` enum (`rrn_mobile_ffi.udl:278-288`; appending keeps
   existing ordinals). Correct the FFI doc comments that claim the holder app
   already confirms this (`recovery.rs:6-8`, `:177-180`). **Consumer: SEC.M6.**
   This proves "addressed to me and opens"; it does not prove the *owner* made it
   — that is Part E.
9. **Session index cap.** `RecoverySession::add_response` rejects
   `shard.index.0 > MAX_SHARES` as `Corrupt("response index out of range")`
   (before the dedup), so `shards.len() <= MAX_SHARES` and the pre-sized Vec
   never reallocates.
10. **KDF clamp.** New consts in `wallet.rs`: `MAX_M_COST_KIB: u32 = 262_144`
    (256 MiB, 4× default), `MAX_T_COST: u32 = 10`, `MAX_P_COST: u32 = 16`. Checked
    at the top of `Argon2idParams::derive_key` (covers `decrypt`, every import
    path, the FFI) → new `WalletError::KdfParamsOutOfRange { m_cost, t_cost, p_cost }`;
    FFI maps it to `Kdf`. Lower bounds stay argon2's own (`Params::new`). Every
    wallet ever written uses the defaults (`generate()` is private), so nothing
    existing is refused.
11. **Zeroization.** `Zeroizing<[u8; 32]>` for: `wallet.rs` `derive_key`'s
    return and `from_secret_cbor`'s `sk_bytes`; `to_secret_cbor` returns
    `Zeroizing<Vec<u8>>`; `envelope.rs` `derive_kek`'s return, `dek` in `seal`
    (covers the two early `?` returns that skip `dek.zeroize()` today,
    `envelope.rs:146-152`), and the `dek` copy in `open_payload_with_dek`. FFI
    `EncryptedWallet::{encrypt,decrypt}` wrap `passphrase` in `Zeroizing<String>`
    on entry (add `zeroize = "1"` to `rrn-mobile-ffi`). Residual (document, do not
    fix): dcbor's internal byte-string buffers holding `sk` are not wiped.
12. **Workspace unsafe lint.** Root `Cargo.toml` gains
    `[workspace.lints.rust] unsafe_code = "forbid"`; every member except
    `rrn-crypto` (audit boundary, untouched, keeps its `deny`) and
    `rrn-mobile-ffi` (uniffi scaffolding) gets `[lints] workspace = true`.
    Add `#![forbid(unsafe_code)]` to `rrn-dispute/src/lib.rs` too (matches siblings).

**Part C — storage (RRN-A-051, minus receipt rows)**
13. **No change to the content-hash or chain definition.** `content_hash` stays
    Blake3(canonical bytes) — it is the record id everywhere (receipts,
    equivocation ids, fixtures); folding the signer in would rewrite every log.
    Instead dedup becomes signer-aware:
    - `AppendLog::admission_of_signed(&Hash, &PublicKey) -> Result<Option<(u64, i64)>>`
      and `contains_signed(..) -> Result<bool>`, SQL
      `WHERE content_hash = ?1 AND substr(payload, 1, 32) = ?2 ORDER BY seq LIMIT 1`
      (signer is the payload prefix, `log.rs:20`; no migration).
    - `append_raw` dedups with `contains_signed`.
    - `core.rs`: the DTN ingest dedup (c) (`:4525-4535`), the post-route Admitted
      lookup (`:4753-4756`), `gov_known` (`:5034`, gains a `signer` param) and
      the two binding lookups (`:4814`, `:4865`) use `admission_of_signed`. A
      same-bytes, different-signer presentation is therefore not `known`; it is
      routed, and every member-signed engine/append path refuses a signer that is
      not the record's author. `admission_of` stays for station-signed ids.
    - **Append inside an IMMEDIATE transaction.** `append`, `append_raw` and
      `begin_batch` open `rusqlite::Transaction::new_unchecked(conn,
      TransactionBehavior::Immediate)` **first**, then read the tail (same
      connection, so the read is inside the transaction), then insert. Update
      the `Database::conn` doc comment (`db.rs:52-56`).
    - **Data-dir lock.** `pub fn lock_data_dir(dir: &Path) -> anyhow::Result<std::fs::File>`
      in `station.rs`: opens/creates `dir/station.lock` and calls
      `File::try_lock()` (std, stable since 1.89; toolchain is 1.96). Taken first
      thing in `Station::open` (before config load), held in a new `Station`
      field for the process lifetime. Contention → bail
      `"another station process holds <dir>/station.lock"`.
      `server::bind` refuses (bail `"a station is already listening on <path>"`)
      when `std::os::unix::net::UnixStream::connect(path)` succeeds, and only
      then removes a stale file (two data dirs can share a socket path).

**Part D — smaller observations (RRN-A-053)**
14. Code changes:
    - (a) Ledger replay author binding (no crypto): in `state.rs`
      `apply_proposal` skip when `stored.signer != *proposal.sender.public_key()`;
      `apply_confirmation` skip unless `stored.signer` is the confirmer **and**
      the confirmer is the proposal's receiver; `apply_dispute` skip unless
      `stored.signer == *dispute.raiser.public_key()`. Dispute readers:
      `verdict::verdicts` (signer == `juror`), `escalation::escalation_of`
      (== `initiator`), `escalation::escalation_ballots` (== `voter`). Skip,
      never halt. Signature re-verification on replay is SEC.15's startup check.
    - (b) Governance future-dating (ADR-0022 §3). New
      `rrn_governance::window::CLOCK_SKEW_TOLERANCE_SECS: i64 = 5 * 60` (governance
      must not depend on `rrn-ledger`; a test pins it equal to
      `rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS` via the existing dev-dep).
      Refuse `asserted > now.saturating_add(skew)` at admission only: `append_proposal`
      (`created_at`), proposal `append_cosign` (`cosigned_at`), `append_vote`
      (`cast_at`), `append_declaration` (`created_at`). New variants
      `ProposalError::FutureDated`, `VoteError::FutureDated`,
      `EmergencyError::FutureDated`, each `{ asserted: i64, now: i64 }`. DTN maps
      them through the existing `Err(_) => Rejected` arms — **no new slug**.
      Replay is unchanged (testimony enters no arithmetic).
    - (c) Proposal view: `ProposalSummary` gains `opened_at: i64` from
      `records.open_time` (additive JSON; `created_at` stays, doc comment becomes
      "the author's clock — testimony, not the window start"); `rrn governance
      show` prints `window: opened {opened_at} → closes {voting_ends_at}`.
      Mobile shows `created_at` (`GovProposalDetail.tsx:203`) — note it in the PR
      for SEC.M9; no mobile change required.
    - (d) Unpaired subscriber: `do_collect_events` returns
      `Err(ChannelError::NotPaired)` when the member is no longer in `self.paired`
      (reply type becomes `Result<Option<Vec<u8>>, ChannelError>`); a new
      `pairing_tx: watch::Sender<u64>` generation counter is bumped by `m_unpair`,
      exposed as `CoreHandle::pairing_watch()`, and the `/subscribe` loop
      (`mobile_server.rs:144-178`) selects on it, re-polls, and returns
      `channel_status(NotPaired)` (401).
15. **No change (record in the PR body and the audit Update):** `cancel_proposal`
    has no caller (lifecycle/doc item → SEC.26); outbox-fork avoidability (design
    note; the certificate cap is the defense); escalation tie upholds
    (`escalation.rs:306` `>=`; ADR-0014 tie rule → SEC.26 clarification); portable
    export omits disputes/equivocation (no caller; Phase 3, ADR-0036); `now_secs()`
    zero fallback (`clock.rs:44`; admission clamp covers it); X25519 contributory
    check (re-evaluated, no added power).

**Part E — owner-authenticated shard payloads (decision)**
16. Not pre-decided — see below.

## Needs maintainer decision

**Owner signature on shard payloads.** Closing "shard payloads are
unauthenticated" fully needs the owner to sign the `{address, threshold, total,
shard}` map (anyone can seal garbage to a holder's public key, so Pre-decision 8
cannot detect a fabricated shard). That is a **wire change** to a cross-surface
format (`flow.rs:42-50`) with a new signed kind, fixture, and phone builder
(**consumer SEC.M6**), plus a legacy-unsigned acceptance rule. After Parts A–D are
committed and reviewed, the session drafts an ADR-0016 **Clarification** (signed
kind `rrn.recovery.shard`, legacy payloads accepted but marked unauthenticated in
`ShardInfo`), opens the PR as **draft**, and STOPS. If the maintainer prefers, the
Clarification commit is dropped and Parts A–D merge alone with Part E as a
follow-up ticket.

## Read first

- `crates/rrn-cli/src/main.rs`: `emit` 1776-1787, `paint`/SGR consts 1805-1815,
  `main` 680-691, `dtn status` 1250-1263, renderers 1858-2505 (`render_transactions`
  2140-2170, `render_proposal_detail` 1933-1975, `render_contract` metrics 2496-2504),
  tests 2635+ (incl. the no-`\x1b` assertion ~2739). `paper.rs` 265, 388, 426-436,
  648-666; `wallet.rs` 644-681. `tests/it/cli_e2e.rs` (`rrn` helper :28).
- `crates/rrn-identity/src/address.rs:85-112`; ADR-0003 Decision; `wallet.rs:50-158,
  200-216, 319-382`; `envelope.rs:86-214`; `recovery/flow.rs:120-180, 300-345`;
  `recovery/encryption.rs:77-170`; `recovery/ceremony.rs:200-305`.
- `crates/rrn-mobile-ffi/src/recovery.rs`, `lib.rs:280-400`, `rrn_mobile_ffi.udl:30-60, 278-288`.
- `crates/rrn-storage/src/log.rs:133-305`; `db.rs:40-60`; `crates/rrn-station/src/station.rs:131-160, 735-748`;
  `server.rs:20-31`; `core.rs` 2880-2905 (replica pull), 4520-4540, 4745-4760, 4805-4875,
  5030-5045, 5050-5140 (gov DTN arms), 5566-5615 (`do_subscribe`/`do_collect_events`),
  6704-6719 (`m_unpair`), 612-616 (`log_tail_watch`); `mobile_server.rs:120-180`.
- `crates/rrn-ledger/src/state.rs:575-752`; `crates/rrn-dispute/src/verdict.rs:80-102`,
  `escalation.rs:185-235`; `crates/rrn-governance/src/proposal.rs:653-700, 766-800`,
  `vote.rs:203-240`, `emergency.rs:1593-1610`; `crates/rrn-station/src/governance_view.rs:70-100, 280-325`.
- ADR-0022 §3; ADR-0016 (shard format); `fuzz/README.md` "wallet_decrypt caveat".

## Design (implement exactly)

One commit per part, in order A → B → C → D (→ E draft). After each:
`cargo test -p <crates touched>` and `cargo clippy --workspace --all-targets -- -D warnings`.

### Step A — `display.rs`, the `emit`/error filters, then `inline`/`block` at every
single-line and body sink in the inventory (main.rs renderers above, paper.rs
`inspect*`/`undecodable`/id8, wallet.rs `cmd_recover`). Grep check: no
`println!`/`eprintln!` in `rrn-cli/src` prints a non-literal except through
`display::*` or `emit`.
### Step B — address padding + Clarification; duplicate holder; `check_held_shard`
(core + FFI + UDL); session cap; KDF clamp; `Zeroizing`; lints. `cargo build -p rrn-mobile-ffi`.
### Step C — signer-aware lookups; IMMEDIATE transactions; data-dir lock; bind probe.
### Step D — ledger/dispute author binding; governance future-dating; `opened_at`;
unpaired subscriber.

## Tests (must exist and pass)

- `display::tests::inline_escapes_controls_and_bidi` / `terminal_safe_passes_cli_sgr_only`
  (`"\x1b[2J"`, `"\x1b]8;;x\x07"`, `"\r"`, `U+202E` escaped; `"\x1b[1m"` kept; `\n` kept).
- `main.rs` tests: `a_memo_newline_cannot_fabricate_a_transaction_row` (one output
  line per row, `render_transactions`); `a_proposal_body_escape_is_neutralized`.
- `cli_e2e::text_output_neutralizes_a_hostile_memo` — `rrn send --memo $'x\x1b[2J\nfake'`
  then `rrn transactions`: stdout has no `0x1b`, one row. **Fails on `main`.**
- `address::tests::non_canonical_padding_is_rejected` (build via `fe32_iter`, set a
  low padding bit, re-encode with `Fe32IterExt::with_checksum::<Bech32m>`) **fails
  on `main`**; `uppercase_canonical_still_parses`; proptest
  `display_parse_roundtrip_is_canonical` (`a.to_string().parse() == Ok(a)` and
  every accepted `s` satisfies `s.eq_ignore_ascii_case(&parsed.to_string())`).
- `flow::tests::duplicate_holder_is_refused`; `check_held_shard_accepts_own_refuses_other_and_garbage`;
  FFI `check_held_shard_round_trip`.
- `ceremony::tests::response_index_above_cap_is_refused` (seal index 17 to the
  session key) **fails on `main`**.
- `wallet::tests::hostile_kdf_params_are_refused_before_derivation` (m_cost
  `u32::MAX` → `KdfParamsOutOfRange`, returns fast) **fails on `main`**.
- `log::tests::begin_batch_holds_the_write_lock_before_reading_the_tail` — two
  `Database`s on one file: A `begin_batch` (no appends yet), B `append` → `Err`;
  A appends + commits; B appends; `verify_chain` ok. Today B succeeds and A's
  batch chains to a stale tail → `verify_chain` fails: **fails on `main`**.
- `log::tests::append_raw_dedups_on_signer_too`.
- `core::tests::a_resigned_copy_of_an_admitted_record_is_not_known` (DTN: Alice's
  proposal admitted; same bytes signed by Mallory → `Refused`, not `Known`).
- `station`: `second_open_of_a_data_dir_is_refused`; `server::bind_refuses_a_live_socket`.
- `state::tests::replay_skips_a_proposal_whose_signer_is_not_the_sender`
  (raw `append_raw`); dispute `verdicts_skip_a_verdict_signed_by_another_key`.
- governance: one `*_future_dated_is_refused` per append path (now + 301 refused,
  now + 300 ok); `skew_constant_matches_the_ledger`.
- `core::tests::an_unpaired_subscriber_is_dropped` (park, `m_unpair`, wake → `NotPaired`).

## Docs

- `docs/adr/0003-bech32-address-format.md`, append: "**Clarification (<date>).**
  Strict decoding also requires the bech32m padding bits to be zero
  (`validate_segwit_padding`); an address has exactly one lowercase and one
  uppercase spelling. Compare addresses as parsed values, never as strings."
- `docs/threat-model.md`: `rrn-identity` DoS residual (~619-623) → "KDF parameters
  are clamped (≤256 MiB, t ≤10, p ≤16) before derivation"; memory bullet (~599-603)
  adds the envelope/FFI wiping and the dcbor-buffer residual; `rrn-storage`
  tampering (~374-385) adds *Residual:* "the chain covers payload bytes, not the
  signer or signature; replay binds signer to author for ledger and dispute kinds"
  and "one process per data dir (`station.lock`)"; `rrn-station / rrn-cli` gains
  "*Tampering — terminal output:* text mode escapes control and bidi characters
  from any member-, station- or scan-supplied string; JSON mode is unchanged."
- `fuzz/README.md`: replace the `wallet_decrypt` OOM caveat with the clamp.
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-045,
  RRN-A-050 (Part E pending/split if so), RRN-A-051 (receipt rows: SEC.7), RRN-A-053
  (fixed: replay author binding, governance future-dating + view label, unpaired
  subscriber; no-change list per Pre-decision 15).

## Acceptance

- Verification gate green; the five "fails on `main`" tests fail on `main`.
- `git diff main -- crates/rrn-crypto` is empty; no file under `tests/fixtures/` changed.
- `grep -n "unsafe_code" Cargo.toml crates/*/Cargo.toml` shows the workspace lint.
- PR body: pre-decisions as resolutions, the FFI addition for SEC.M6, the
  no-change list, the Part E status.

## Out of scope

- Receipt-delivery rows (SEC.7); `verify_chain`/signature checks at startup and
  restore, taking the lock in `station recovery restore` (SEC.15 — reuse
  `lock_data_dir`); file modes (SEC.16); member-writable field sizes and
  `/subscribe` per-wake replay (SEC.20); jury/escalation windows (SEC.9);
  mobile UI (SEC.M6/M8/M9); doc-only mismatches (SEC.26).

## Reviewer prompt must include

1. `terminal_safe` passes only `\n`, `\t` and the three exact SGR sequences;
   every attacker field in row renderers goes through `inline`; JSON mode untouched.
2. Address change rejects non-zero padding, still accepts all-uppercase, changes
   no fixture; `rrn-crypto` untouched; the UDL variant is appended last.
3. `append`/`append_raw`/`begin_batch` read the tail only inside an IMMEDIATE
   transaction; signer-aware lookups used at every DTN/replica dedup site;
   `content_hash` definition unchanged.
4. Every replay-side author check skips, never errors; governance future-dating
   is admission-only and maps to `Rejected`.
5. The lock is held for the `Station` lifetime and the bind probe cannot delete a
   live socket; no ticket or finding id in source.
