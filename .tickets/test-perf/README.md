# Test-suite performance — ticket index

Machine-executor tickets for Opus. Written 2026-09-14 against `main` @
`65edd4d` by a Fable 5.1 audit session. **Read `AUDIT.md` first (the evidence),
then `.tickets/phase_2/PROCESS.md` (the rules), then this file, then the
ticket.** The Phase 2 process applies unchanged except for the deltas in §2.

Goal: bring the CI `test` job from 44–75 min to under 10 min and a warm local
full run from "over an hour" to a few minutes, **without weakening a single
test** — no assertion removed, no case budget lowered below what a ticket's
acceptance criterion required, no `#[ignore]` added to hide slowness. Every
ticket re-measures and records its numbers in §4 so the next one starts from a
real baseline.

## 1. Status board

Legend: `todo` → `PR open (#N)` → `merged` (human sets `merged`). Do tickets in
the order listed; dependencies are strict.

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| TP.1 | Measurement harness, nextest adoption, gate rewrite; identify the `rrn-protocol` offender | — | PR open (#57) |
| TP.2 | Cargo profiles: optimized dependencies + line-tables-only debuginfo for dev/test | TP.1 | merged (#58) |
| TP.3 | `rrn-reputation`: single-replay position-bounded scoring context (H1) | TP.1 | merged (#59) |
| TP.4 | Decode once, dispatch on `kind`: ledger replay and every log scanner (H1 step 3, H5) | TP.3 | merged (#60) |
| TP.5 | Proptest budgets: fast default, deep lane on schedule (H3) | TP.1 | merged (#61) |
| TP.6 | *Conditional:* test-cost argon2id parameters (H4) — only if TP.2 leaves any KDF-bound test > 2 s; the audit's experiment predicts it will not (every argon2 test ≤ 0.83 s with optimized deps) | TP.2 | **not needed** — trigger not met: TP.2's PR body (§4) records every argon2 test ≤ 0.78 s (envelope 3.93→0.23 s, cross_platform 10.57→0.67 s, station backup 11.88→0.78 s), all under the 2 s trigger. No code change. |
| TP.7 | CI lanes: nextest in CI, partitioned test job, coverage off the PR path, cancel-in-progress | TP.1, TP.2 | merged (#62) |
| TP.8 | One integration-test binary per crate (link time, L1 stall count) | TP.7 | merged (#63) |
| — | **Human action:** macOS first-exec stall (AUDIT §4 L1). *Developer Tools* permission added 2026-09-14 — no effect (still ~32 s). Root cause narrowed to the `target/debug/deps` directory itself (962 897 entries, 99 GB): a fresh binary execs in < 1 s from any other directory, including `target/debug/`. Remaining action: `cargo clean` (or install `cargo-sweep` and run `cargo sweep --time 14`) and re-time per AUDIT §4; TP.1 step 8 adds the hygiene rule | — | pending maintainer |
| — | **Human action:** decide whether the `coverage` job may leave the PR path | — | **decided 2026-09-14: yes** — coverage runs on `main` pushes + weekly + dispatch (TP.7) |

Optional follow-ups, not ticketed (write a ticket only if the maintainer asks):
a shared `rrn-testkit` dev-crate for the seven duplicated `earn_raw_standing`
/ `established_members` helpers; an `Engine`-level snapshot memo keyed on the
log tail (`engine.rs` derives a full `LedgerSnapshot` per submission — a
production O(N)-per-op cost, but it needs a design note against ADR-0020 and is
out of scope here).

## 2. Process deltas for this folder

Everything in `.tickets/phase_2/PROCESS.md` applies (one ticket per session,
dependency order, ADR wins, out-of-scope means out of scope, review by
subagent, PR body contents, no ticket IDs in code/commits). Deltas:

1. **Branch/PR naming** is given in each ticket; commit types are `perf(...)`,
   `chore(...)`, `ci:`, `test(...)`, `docs:`.
2. **The verification gate changes after TP.1 merges.** Until then use the
   Phase 2 gate verbatim. After TP.1 the gate is:

   ```sh
   cargo build --workspace
   cargo nextest run --workspace                      # the default profile
   cargo clippy --workspace --all-targets -- -D warnings
   cargo fmt --check
   cargo deny check
   cargo audit
   ```

   plus the ticket's own acceptance commands. `cargo test --workspace` remains
   valid and must keep passing (doc-tests only run under `cargo test`; run
   `cargo test --workspace --doc` once before opening the PR).
3. **Every ticket has a "Measure" section.** Run it before and after, paste
   both into the PR body, and add a row to §4 of this file. A perf ticket whose
   PR body has no before/after numbers is not done.
4. **No behavioral change is allowed in TP.3/TP.4.** They are refactors of
   derivation code under ADR-0009/0020/0022; each carries an equivalence
   property test (old vs new on generated logs) that must land in the same PR
   and stay in the tree.
5. **Do not touch `rrn-crypto`'s dependency set or add `unsafe`** (Phase 2
   rule). TP.2 changes compiler *profiles* only, which is not a dependency
   change; TP.4 adds one helper to `rrn-crypto::serialize` with no new deps.
6. **Timing evidence is CI-first.** Local numbers on the maintainer's Mac are
   inflated by the first-exec stall (AUDIT §4) and by other sessions running
   tests concurrently. Quote per-test `exec_time` (measured inside the
   process) for local evidence, never binary wall-clock; quote the CI job time
   for the headline.

## 3. How to measure (used by every ticket)

After TP.1 lands, `scripts/test-timings.sh` does all of this. Until then:

```sh
# Per-test times on stable, no nextest needed (libtest unstable flag unlocked
# by RUSTC_BOOTSTRAP; harmless — it does not change what is compiled):
cargo test -p <crate> --test <name> --no-run 2>&1 | tail -1     # find the binary
RUSTC_BOOTSTRAP=1 target/debug/deps/<binary> -Z unstable-options --report-time --format=json \
  | jq -r 'select(.type=="test" and .event=="ok") | "\(.exec_time)\t\(.name)"' | sort -rn | head -20

# CI: see AUDIT.md §2 for the gh one-liner that ranks binaries in a run.
```

## 4. Results log

Append one row per merged ticket. "CI test job" is the `test` job wall time
of the PR's last CI run; "sum exec" is the sum of libtest "finished in" values
(AUDIT §2 script); "slowest" is the slowest single binary.

| After | CI test job | sum exec | slowest binary | local warm full run (nextest) | notes |
|---|---|---|---|---|---|
| baseline `65edd4d` | 75 m 16 s (44 m 15 s) | 4 430 s | `rrn_governance` lib 1 204 s | > 60 min (+ stalls) | AUDIT §2 (`cargo test`, sum of libtest "finished in") |
| TP.1 `89f9eab` (#57) | 38 m 02 s | 8 232 s | `rrn-governance` unit 2 953 s | not measured (sandbox; `target/` at 99 GB — step 5 handed to maintainer) | nextest `ci` profile, run 34914796720. sum exec is per-test process time summed (1 process/test on 4 vCPU → contention-inflated, not comparable to the `cargo test` baseline); headline is the 38 m job wall. No test made faster in TP.1 |
| TP.2 `425a5d3` (#58, merged) | 14 m 37 s (877 s) | not re-summed | not re-measured | not run (sandbox) | deps→opt2 + line-tables-only. Squash-merged as `425a5d3`; CI test job 877 s (warm PR run 35066565292; the push run was a cold dep rebuild at 1 h 02 m, disregard). Down from TP.1's 38 m 02 s. Local per-test `exec_time` before/after: argon2 tests 15–17× (envelope 3.93→0.23 s, cross_platform 10.57→0.67 s, station backup 11.88→0.78 s), proptests ~6–7× (cert 30.13→4.67 s, protocol outbox 23.44→3.31 s), crypto 6–8×, H1 jury 98.35→17.72 s (5.6×, rest is TP.3). Test binaries −25–35% (line-tables-only). **TP.6 NOT triggered** (every argon2 test ≤ 0.78 s). Coverage unchanged by design (workspace crates stay opt0) |
| TP.3 `c8320ca` (#59, merged) | 2 m 18 s (warm) / 8 m 49 s (cold) | not re-summed | rrn-governance lib now 10.8 s local | not run (sandbox) | H1 fix: single-replay `ScoringContext` (`rrn-reputation::context`), O(A·V·N)→O(N+A). Numbers under the TP.2 profile, local per-test `exec_time` before→after: emergency-gov `a_member_established_after_activation_cannot_vote` 204.9→1.99 s, equivocation `an_unruled_case_lapses_then_can_be_reseated` 223.6→1.58 s, equivocation `two_identical_logs_reach_identical_outcomes` 107.7→1.17 s, jury `a_party_appeals...` 87.9→1.01 s, jury `a_silent_juror_is_redrawn_around` 55.8→0.88 s, station `governance_channel_lifecycle` 114.9→1.42 s. Whole `cargo test -p rrn-governance` run 57 s (was minutes); rrn-governance lib binary 10.8 s (target ≤20 s ✓); rrn-dispute jury+equivocation binaries ~10 s + 7.5 s. Every Measure row ≤5% of before ✓. Bit-identical: 512-case equivalence proptest green. No test weakened |
| TP.8 `c0c1d30` (#63, merged) | CI green (run 35272847124) | n/a | n/a | not run (sandbox) | Pure test-layout move: each crate's `tests/*.rs` → modules of one `tests/it/main.rs` (`it` binary). Integration-test binaries **53 → 12** (50 in-scope files → 9 `it` binaries + 3 untouched single-file crates); raw `--no-run` executable count **71 → 30** (rest = lib/bin unit-tests + bins + example). No test/fixture/ignore change; names gain a `<module>::` prefix. Two `#![cfg]` inner attrs hoisted to outer on the `mod` line; shamir `include_str!` gained `../`. Ran the merged `it` binaries locally: crypto 10 / identity 25 / dispute 43 / protocol 17 / mobile-ffi 10 / cli 2 / gov 57 / ledger 32 / station 41+2ign — all green, no port collision. Fixture regen byte-identical. nextest full-run + equal list-count verified in CI (sandbox first-exec stall). Reviewer (high): 2 Low (reticulum doc-cmd over-match, dead README links) + Info fixed; core = clean pure-move. |
| TP.7 `a090313` (#62, merged) | PR-path 1m46s / main 9m03s | n/a | n/a | not run (sandbox) | CI-only (no Rust change): dedup to one run/PR-push (push→`main` only + `pull_request`); `concurrency` cancels superseded PR runs, non-PR runs keyed on `run_id` so they never cancel each other; single `test` shard (last `main` walls 1m59s/2m17s ≤ 8 min, `hash` partition documented for later); coverage → `cargo-llvm-cov nextest` moved off PR path (main/schedule/dispatch); weekly+dispatch `deep` lane (`PROPTEST_CASES=1024`); `fuzz-smoke` path-gated on PRs to every crate compiled into the fuzz targets: crypto/storage/identity/ledger + rrn-protocol (transitive via ledger; ticket omitted ledger, and a first review wrongly dropped rrn-protocol — 2nd pass confirmed it IS built via rrn-ledger→escrow.rs; rrn-mobile-ffi is only a ledger dev-dep so excluded). Post-merge main run 35268058939 confirmed the lane gating: `coverage` + `fuzz-smoke` run on the main push; `deep` + `reticulum-spike` skipped. PR-path behaviour verified on #62's own runs: exactly one run per push, `coverage`/`deep`/`reticulum-spike`/`fuzz-smoke` all skipped on the PR (PR touched no fuzz-relevant crate). **Measure (main run 35268058939):** PR-path wall (run 35267844786) **106s / 1m46s** (longest job `test` 105s; coverage/deep/fuzz-smoke skipped) — was the whole workflow incl. tarpaulin coverage (133–153m last job) on every PR; **one run per PR push (2→1)**. Main run wall **543s / 9m03s** (coverage 531s, fuzz-smoke 536s run in parallel). Coverage under llvm-cov **8m51s** (target ≤30m ✓; tarpaulin was ~23m). Line coverage **87.33%** (41193/47170, from the uploaded lcov.info) vs last tarpaulin **77.97%** (14279/18314); NOT directly comparable — cargo-llvm-cov and tarpaulin count instrumented lines differently (denominators 47170 vs 18314), so the swap did not lose coverage (llvm-cov reads higher). Both use the same LLVM source-based engine. |
