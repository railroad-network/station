# Test-suite performance audit — 2026-09-14

Audited against `main` @ `65edd4d` (PR #54 merged). Evidence: the CI logs of
run 34841653689 (the PR #54 branch, 2026-09-14) and 34810509225, plus a local
per-test timing pass on the maintainer's Mac (12-core Apple silicon, 32 GiB,
macOS 26.6.2, Rust 1.96.0). Every number below is measured, not estimated;
where a number is an estimate it says so.

This document is the evidence base for the tickets in this folder. Read it
once, fully, before starting TP.1.

## 1. Headline

| Where | What | Measured |
|---|---|---|
| CI `test` job | `cargo test --workspace --all-features`, ubuntu-latest (4 vCPU) | **75 min 16 s** (run 34841653689); 44 min 15 s (run 34810509225 — runner variance, same code ±1 PR) |
| CI `test` job | of which compilation (warm `Swatinem/rust-cache`) | **57 s** |
| CI `test` job | of which test execution (sum of libtest "finished in") | **4 429.7 s = 73.8 min** |
| CI `coverage` job | `cargo tarpaulin --workspace --engine llvm` | **133–153 min** |
| CI `fuzz-smoke` | 8 × 60 s + build | ~9 min (parallel, not on the critical path) |
| Local, full suite | `cargo test --workspace` | "well over an hour" (maintainer report); see §4 for why it is worse than CI |
| Local, measured | all 64 test binaries run one after another, already built, per-test `--report-time` (12 cores, another session's tests running concurrently) | **46.4 min wall**; 1 277 tests, 0 failures; sum of per-test `exec_time` 4 594 s; **76 tests > 10 s, 145 > 1 s; the slowest 20 tests are 61 % of exec time, the slowest 5 are 30 %** |

**The suite is slow because of test *execution*, not compilation.** Compilation
is a warm-cache 1 minute in CI. Six test binaries account for 84 % of the
execution time, and one algorithmic hotspot in `rrn-reputation` explains four of
those six.

## 2. Where the CI time goes (run 34841653689)

Every test binary that took more than 20 s. `cargo test` runs binaries
**serially** (tests inside a binary run in parallel on the 4 vCPUs), so these
add up linearly.

| # | Binary | Tests | Wall | Share | Root cause (§3) |
|---|---|---|---|---|---|
| 1 | `rrn-governance` unit (`src/lib.rs`) | 79 | 1 203.7 s | 27 % | H1 electorate scoring |
| 2 | `rrn-protocol` unit (`src/lib.rs`) | 102 | 988.2 s | 22 % | H6: one proptest (`outbox::arbitrary_chains…`, 23.9 s of 25.6 s locally) + x86 debug-crypto gap; fixed by TP.2 |
| 3 | `rrn-ledger` `tests/cert_backed_spends.rs` | 8 | 554.5 s | 12.5 % | H3 proptest × full replay per op |
| 4 | `rrn-dispute` `tests/equivocation.rs` | 10 | 451.3 s | 10 % | H1 |
| 5 | `rrn-dispute` `tests/jury.rs` | 22 | 294.5 s | 6.6 % | H1 |
| 6 | `rrn-governance` `tests/emergency_governance.rs` | 33 | 243.8 s | 5.5 % | H1 (one test = 205 s locally) |
| 7 | `rrn-station` unit | 246 | 167.6 s | 3.8 % | H1 (one test = 115 s) + H4 argon2 + H2 |
| 8 | `rrn-station` `tests/outage_72h.rs` | 4 | 104.6 s | 2.4 % | H2 (debug-mode crypto/CBOR) |
| 9 | `rrn-crypto` unit | 45 | 54.3 s | 1.2 % | H2 (proptests over ed25519 in debug) |
| 10 | `rrn-reputation` unit | 72 | 48.1 s | 1.1 % | H1 |
| 11 | `rrn-ledger` unit | 131 | 38.3 s | 0.9 % | H2 |
| 12 | `rrn-identity` unit | 77 | 27.1 s | 0.6 % | H4 argon2 (4 envelope tests ≈ 7 s each) |
| 13 | `rrn-identity` `tests/ffi_invariants.rs` | 9 | 24.2 s | 0.5 % | H4 |
| 14 | `rrn-identity` `tests/cross_platform_wallet.rs` | 4 | 22.0 s | 0.5 % | H4 |
| 15 | `rrn-storage` unit | 89 | 21.8 s | 0.5 % | H2 (CRDT proptests) |
| 16 | `rrn-storage` `tests/crdt_laws.rs` | 9 | 21.3 s | 0.5 % | H2 |
| | everything else (≈ 30 binaries) | | ≈ 160 s | 3.6 % | |

Rows 1, 3–6 sum to 2 748 s (62 %). Rows 1–6 sum to 3 736 s (84 %).

How to regenerate this table for any CI run:

```sh
jid=$(gh run view <run-id> --json jobs --jq '.jobs[] | select(.name=="test") | .databaseId')
gh run view --job $jid --log | grep -E 'Running|test result:' | sed -E 's/\x1b\[[0-9;]*m//g' \
  | awk '/Running/{bin=$0} /test result/{match($0,/finished in [0-9.]+s/); print substr($0,RSTART+12,RLENGTH-12), bin}' | sort -rn | head -20
```

## 3. Root causes

### H1 — Electorate scoring is O(addresses × vouchers × log) per query, and governance/dispute paths query it many times per operation

This is the single biggest lever. The chain, with file/line as of `65edd4d`:

1. `rrn_reputation::staking::established_members_asof`
   (`crates/rrn-reputation/src/staking.rs:185`) enumerates **every address that
   has ever appeared in the log** via `snapshot::known_addresses`
   (`crates/rrn-reputation/src/snapshot.rs:118` — itself one full
   `LedgerSnapshot::derive` plus one full log scan), and calls
   `ReputationScorer::score_at_position` for **each** of them.
2. `score_at_position` (`crates/rrn-reputation/src/scoring.rs:142`) does
   `score_raw_at_bounded` = **one full `LedgerSnapshot::derive_to`** (a replay of
   the entire log prefix) **plus one full log scan** for vouches **plus one full
   log scan** for equivocations (`scoring.rs:≈275`) — and then
   `sybil::is_anchored_bounded` → `anchoring_voucher_bounded`
   (`crates/rrn-reputation/src/sybil.rs:222`), which scans the log again and,
   for **every vouch naming the subject**, calls `score_raw_at_bounded(voucher)`
   — i.e. **another full replay per voucher**.
3. Each replay (`LedgerSnapshot::apply`, `crates/rrn-ledger/src/state.rs:455`)
   **trial-decodes up to 10 record types per entry** with
   `from_canonical_bytes::<T>` (`crates/rrn-crypto/src/serialize.rs:90`): each
   attempt runs the depth pre-scan *and* a full dCBOR parse, then fails on the
   `kind` check inside `TryFrom<CBOR>`. Vouch/equivocation scans do the same
   again. So one replay ≈ 10–13 dCBOR parses per log entry.
4. Everything runs at `opt-level = 0` (H2), so a dCBOR parse of a ~200-byte
   record costs on the order of 50–100 µs instead of a few µs.

Call sites that hit this per operation (non-test lines):
`grace_electorate_asof` / `established_member_count_asof` / `in_grace_asof`
in `crates/rrn-governance/src/{proposal.rs (15 refs), tally.rs (8), lifecycle.rs
(6), vote.rs (3), emergency.rs (3)}`, `crates/rrn-dispute/src/{sortition.rs
(eligible_pool_excluding:54), escalation.rs, equivocation.rs}`,
`crates/rrn-station/src/core.rs` (5 refs, incl. the `whoami`/status path), and
`crates/rrn-marketplace/src/search.rs`.

**Why the tests make it explode.** The standing-seeding helper every governance
and dispute test uses (`earn_raw_standing`, copies in
`crates/rrn-governance/src/{proposal,vote,lifecycle,tally}.rs`,
`crates/rrn-governance/tests/emergency_governance.rs`,
`crates/rrn-dispute/tests/{jury,equivocation}.rs`,
`crates/rrn-reputation/src/staking.rs`, `crates/rrn-station/src/core.rs:10679`)
appends 10 settlements (30 records) **and 10 vouches for 10 freshly generated
throwaway subjects** per member. Every throwaway subject is a "known address",
so a 3-member community has ~34 known addresses and a ~130-entry log; a jury
test with 5–7 members has ~80 addresses and a ~300-entry log. One electorate
query then costs ≈ addresses × (1 + vouchers) replays ≈ 70–160 full replays ×
300 entries × ~12 parses ≈ 250 k–600 k dCBOR parses ≈ 15–60 s in debug. Tally,
sortition, re-seat and appeal paths query the electorate several times per test.

Evidence (local, debug, per-test `exec_time`, under contention from a parallel
session so treat as upper bounds):

| Test | exec_time |
|---|---|
| `emergency_governance::reputation::a_member_established_after_activation_cannot_vote_in_the_emergency` | 204.9 s (the other 32 tests in that binary sum to 37 s) |
| `equivocation::an_unruled_case_lapses_then_can_be_reseated` | 223.6 s |
| `equivocation::two_identical_logs_reach_identical_outcomes` | 107.7 s |
| `jury::a_party_appeals_a_jury_ruling_and_the_electorate_overturns_it` | 87.9 s |
| `jury::a_silent_juror_is_redrawn_around` | 55.8 s |
| `rrn_station::core::tests::governance_channel_lifecycle_publishes_and_counts_votes` | 114.9 s (of 309.6 s for all 245 station unit tests) |
| `rrn_governance::tally::tests::known_votes_produce_a_known_tally` | 585.9 s |
| `rrn_governance::tally::tests::quorum_shortfall_fails_even_with_unanimous_yes` | 201.7 s |
| `rrn_governance::lifecycle::tests::a_passed_statute_is_deferred_until_its_time_then_enacted` | 147.4 s |
| `rrn_governance` unit binary overall | 79 tests, exec sum 2 307.7 s, median 0.2 s, 25 tests > 10 s; by module `tally` 1 368 s, `lifecycle` 677 s, `vote` 244 s, `proposal` 18 s, everything else < 1 s |

Production relevance: ADR-0009 §Consequences states "Scoring is O(N) in log
size per fresh computation. Fine at Phase 1 scale (hundreds of members,
thousands of entries)". The electorate path is not O(N); it is O(A·V·N) and
already 15–60 s on a 300-entry log in debug — this will be felt by the pilot
station on a `whoami` or a tally sweep long before the tests are the problem.
The fix (TP.3) is an in-call derivation context, **not** a stored score, so
ADR-0009's "the log is canonical, snapshots are caches" stands untouched.

### H2 — No dev/test profile tuning: crypto, CBOR and SQLite run unoptimized, and every binary carries full debuginfo

`Cargo.toml` has no `[profile.*]` section at all. Consequences:

- `ed25519-dalek`, `curve25519-dalek`, `blake3`, `argon2`, `chacha20poly1305`,
  `dcbor`, `libsqlite3-sys` are all compiled at `opt-level = 0` for tests.
  Signature verification, hashing, dCBOR parse, and the argon2 KDF are 10–50×
  slower than at `opt-level = 2`. Measured local examples: one ed25519 unit
  proptest (`keypair::tests::sign_then_verify_succeeds`, 256 cases) 0.47 s;
  crypto unit binary 54 s in CI.
- `target/` on the maintainer's machine is **99 GB**; test executables are
  7–46 MB each (46 MB for `tests/pairing.rs`, which has 2 tests). Full
  debuginfo (`debug = 2`, the default) is what makes them that size; it also
  makes linking slow and (§4) makes the macOS first-exec stall longer.
- The `coverage` job instruments this already-slow unoptimized code — hence
  133–153 min.

TP.2 sets `[profile.dev.package."*"] opt-level = 2` (dependencies only; the
workspace crates stay at 0 so coverage and debugging are unaffected) and
`debug = "line-tables-only"`. **Measured in this audit** (same Mac, same
binaries rebuilt in a separate target dir with exactly those two settings
passed via `--config`; cold build of the crypto/identity/protocol/ledger test
targets: 101 s; per-test `exec_time`, 376 tests in common):

| Test / binary | opt-level 0 | deps at opt-level 2 | × |
|---|---|---|---|
| `cert_backed_spends::the_floor_is_never_breached_by_admitted_operations` | 30.2 s | 5.4 s | 5.6 |
| `rrn_protocol` `outbox::tests::arbitrary_chains_validate_and_mutation_is_local` | 23.9 s | 3.5 s | 6.9 |
| `cross_platform_wallet::committed_wallets_decrypt_to_expected_identity` (argon2) | 10.6 s | 0.83 s | 12.8 |
| `rrn_identity` `envelope::tests::passphrase_round_trips` (argon2) | 7.3 s | 0.26 s | 28 |
| every other argon2 unit test (12 of them) | 4.6–7.1 s | 0.16–0.30 s | 24–32 |
| `rrn_identity` unit binary, all 77 tests | 79.4 s | 3.1 s | 26 |
| `rrn_protocol` unit binary, all 102 tests | 25.6 s | 3.7 s | 6.9 |
| `rrn_crypto` unit binary, all 45 tests | 3.6 s | 0.6 s | 6 |
| `rrn_ledger` unit binary, all 131 tests | 4.2 s | 1.8 s | 2.3 |
| **all 376 tests in common** | **170.5 s** | **17.0 s** | **10.0** |

Test executables shrank ~35 % from `line-tables-only` alone (e.g.
`rrn_crypto` unit 6.9 MB → 4.5 MB, `rrn_identity` 8.0 → 5.6 MB). Every
argon2-bound test is under 1 s, so **TP.6 is almost certainly not needed**
(TP.2 confirms on the station backup/recovery tests, which were not in this
experiment). H1-bound binaries were not in the experiment; expect a 3–5×
reduction there *before* TP.3, because the per-parse cost is what H1
multiplies.

### H3 — `cert_backed_spends` proptest: 256 cases × up to 40 ops × two full replays per op

`crates/rrn-ledger/tests/cert_backed_spends.rs:483` —
`the_floor_is_never_breached_by_admitted_operations` runs
`ProptestConfig::default()` (256 cases, honouring `PROPTEST_CASES`). Per op it
calls `Engine::submit_*` (each does its own `LedgerSnapshot::derive`,
`crates/rrn-ledger/src/engine.rs:213,276,373,468,494`), then `assert_floor`
(another `snapshot()` = full derive) and `open_proposals` (another). With H2
that is 30 s locally / 554 s in CI for one test. Locally the other 7 tests in
the binary sum to 0.3 s.

The 1024-case run is a ticket acceptance criterion from T2.3.2, so the case
count must stay *available*, not necessarily default. TP.5 makes the default
budget small and moves the deep run to a scheduled CI lane.

### H4 — argon2id at production cost (64 MiB, t=3, p=4) in unit tests, in debug

`crates/rrn-identity/src/wallet.rs:50–54` and `envelope.rs:52`. Every
`WalletContents::encrypt/decrypt`, `save_to_file/load_from_file`,
`Envelope::seal/open_*` runs argon2id at 64 MiB × 3 passes, unoptimized.
Measured locally: `envelope::tests::passphrase_round_trips` 7.3 s;
`cross_platform_wallet::committed_wallets_decrypt_to_expected_identity` 10.6 s;
`rrn_station::backup::tests::restore_refuses_to_clobber_without_force` 20.6 s,
`recovery::tests::from_backup_recovery_restores_ledger_and_rekeys` 20.1 s
(30 KDF-bearing calls across `backup.rs`/`recovery.rs` tests). Sum across the
workspace ≈ 150 s local / ≈ 90 s CI.

TP.2 alone should cut this ~10× (argon2 is a dependency). TP.6 is the fallback
if that is not enough: a test-only low-cost `Argon2idParams`, never used by the
cross-platform fixture tests (those pin production parameters by design).

### H5 — Two marketplace tests scan the log 101 times each

`rrn_station::core::tests::marketplace_search_clamps_an_oversized_limit` and
`browse_over_the_socket_clamps_an_oversized_limit_too` (22.6 s each locally)
publish `MAX_SEARCH_LIMIT + 1 = 101` listings, calling `Core::reindex_listing`
after each, which runs `rrn_marketplace::lifecycle::compute_state` = a full
log scan (with trial decodes, H1 step 3) per listing → O(n²). H2 + TP.4 fix
most of it; the test itself could also append all 101 then reindex once.

### H6 — `rrn-protocol` unit tests: 494–988 s in CI, 25.6 s locally — one proptest, and a CI-vs-local crypto gap

Local per-test pass: the binary's 102 tests sum to 25.6 s, of which
`outbox::tests::arbitrary_chains_validate_and_mutation_is_local`
(`crates/rrn-protocol/src/outbox.rs:466`) is **23.9 s**: 256 cases × a chain of
up to 40 signed entries × (sign + verify + re-verify after mutation) ≈ 15 k
ed25519 operations at `opt-level = 0`. Nothing else in the binary exceeds
1.5 s.

The same binary takes 494 s (run 34810509225) and 988 s (run 34841653689) in
CI — 20–40× local for a single-threaded test, far beyond the 2–3× CPU gap
between the Mac and a 4-vCPU x86_64 runner. The ledger `cert_backed_spends`
proptest shows the same 7–18× ratio (30 s local vs 197–554 s CI), while the
multi-threaded H1-bound binaries show the expected 2–3×. So **unoptimized
signature/hash code is disproportionately slow on the x86_64 CI runners**
(likely the `curve25519-dalek` x86_64 backend at opt-level 0; not confirmed).
TP.2 fixes both ends by compiling dependencies at `opt-level = 2`; TP.1 makes
CI emit per-test times so the fix is verified where it matters.

## 4. Why local runs are worse than CI (macOS-specific)

### L1 — Every freshly linked test binary stalls before `main` on first execution — because `target/debug/deps` has ~1 M entries

Measured on the maintainer's Mac by copying an already-built test binary
(46 MB, `tests/pairing.rs`) to a new inode and timing `<binary> --list`
(which runs no tests):

| Fresh copy placed in | First exec | Second exec |
|---|---|---|
| `target/debug/deps/` (962 897 entries, 99 GB) | **30–83 s** (nine trials over the day: 36, 62, 83, 55, 32, 33, 32, 30, 32) | 0.00 s |
| `target/debug/` (34 entries) | 0.81 s | — |
| `target/` (top level) | 0.76 s | — |
| `~/`, `~/Projects/`, the session scratchpad, `/tmp` | 0.72–0.80 s (one early `/tmp` trial hit 217 s while 18 stalled processes from a killed nextest run were still queued) | — |
| Six fresh binaries in `deps/` exec'd concurrently | 44–103 s each | — |
| A synthetic directory with 300 000 empty files | 1.56 s | 0.01 s |
| A synthetic directory with 300 000 hard-linked real `.o` files from `deps` | 3.12 s | — |
| Floor observed in the full timing pass, per binary whose tests total 0.02 s | 14.6 s | — |

What was ruled out: the *Privacy & Security → Developer Tools* permission for
the terminal (added 2026-09-14, no change: 32 s); quarantine xattrs (none);
ad-hoc linker signing (`codesign -dv`: `adhoc, linker-signed`, same binary
is fast elsewhere); binary size alone (same bytes, different directory);
plain directory entry count or content at 300 k siblings (empty files +0.8 s, real `.o` files +2.3 s — a mild, growing cost, not 30 s). The full effect has only been observed in the real ~1 M-entry directory, so it is either strongly non-linear past that size or tied to that directory's history; `cargo clean` followed by the re-timing above is the decisive test.
`sample` of a stalled process shows the main thread at `_dyld_start`, i.e.
still inside the kernel's exec path. The unified log is not readable from
this session, so the responsible subsystem is not named; the effect is fully
reproducible and specific to the accumulated `deps` directory (months of
builds with changing metadata hashes: 879 test executables plus ~960 k
`.o`/`.rlib`/`.rmeta`/`.d` files).

Impact: `cargo test --workspace` relinks and then first-executes ~64 test
binaries per run, each paying the stall once → **15–60 min of pure stall per
local full run**, on top of the 46 min of execution. `cargo nextest` pays it
twice per binary up front (`--list`); inside the Claude Code tool sandbox the
stall never resolves at all (nextest hung 30 min at `--list` and had to be
killed), so run nextest in a plain terminal until `target/` is cleaned.

Mitigations, in order:

1. **Human action (now):** `cargo clean` (or `cargo install cargo-sweep && cargo sweep --time 14`)
   and re-time a fresh copy per the table above. Expect < 1 s.
2. TP.1 step 8: the hygiene note in `CLAUDE.md` and `scripts/target-hygiene.sh`
   so the directory never grows to this size again.
3. TP.2 (`line-tables-only`: ~35 % smaller artifacts) and TP.8 (64 → ~25 test
   binaries) shrink what accumulates between sweeps.

### L2 — Binaries relink on every `cargo test` invocation for some crates

Observed: `cargo nextest list -p rrn-cli` and `cargo test` both reported
`Compiling rrn-cli` (34 s) on consecutive invocations with no source change,
and a `--workspace` build recompiled `rrn-ledger … rrn-cli` after a plain
`cargo test` had just built them. Not root-caused (candidates: feature
unification differences between `-p` and `--workspace`, `--all-features` in CI
vs none locally, the `rrn-mobile-ffi` `build.rs`). TP.1 step 7 pins this down
with `CARGO_LOG=cargo::core::compiler::fingerprint=info`. Every relink also
re-triggers L1.

### L3 — The verification gate in `.tickets/phase_2/PROCESS.md` runs the whole workspace

Step 4 of the ticket process is `cargo test --workspace` plus clippy on
`--all-targets`, per ticket, per session. With L1 + §2 that is > 1.5 h of wall
clock per ticket before review even starts. TP.1 changes the gate to a
nextest-based default run plus an explicit deep lane, and TP.7 makes the deep
lane a CI concern.

## 5. What is *not* the problem

- **SQLite I/O.** Every unit/integration fixture uses `Database::open_in_memory`
  (`crates/rrn-storage/src/db.rs:38`); only the daemon e2e tests use files.
- **Real sleeps.** The daemon e2e tests (`two_station_e2e`, `offline_lifecycle`,
  `sms_carrier`, `outage_72h`) already use injected clocks, 1 s timers, and
  `Station::sweep()`-style pokes; they total ≈ 100 s locally / 150 s CI and are
  not worth touching before H1/H2 are fixed. The one structural limit is
  `station.rs:345,547–597` clamping every timer to `≥ 1 s`.
- **Doc-tests.** 11 doc-test binaries, 0.1 s total.
- **Ignored lanes.** `at_rest_dmcrypt` (8 tests), `reticulum_spike` (2) and the
  golden-schema regenerator are `#[ignore]`d and already off the default path.
- **Compilation in CI.** 57 s warm. Clippy 37 s, fmt 23 s, deny 30 s, audit 22 s.

## 6. Targets

| Metric | Now | Target after TP.1–TP.5 | Target after all tickets |
|---|---|---|---|
| CI `test` job wall | 44–75 min | ≤ 12 min | ≤ 8 min (sharded) |
| Sum of test execution (CI, 4 vCPU) | 4 430 s | ≤ 600 s | ≤ 400 s |
| Slowest single test (CI) | ≈ 500 s (`the_floor_is_never_breached…`) | ≤ 20 s | ≤ 10 s |
| Local `cargo nextest run --workspace`, warm, 12 cores | > 60 min + stalls | ≤ 6 min + stalls | ≤ 4 min; stalls addressed by human actions |
| `coverage` job | 133–153 min | off the PR path | ≤ 30 min, on `main`/schedule |
| `target/` size (local, dev) | 99 GB | ≤ 35 GB | — |

Targets are per-ticket acceptance criteria; each ticket re-measures and records
the number in `README.md`'s results table so the next ticket starts from a real
baseline.
