# TP.5 — Proptest budgets: a fast default run, a deep lane on demand

**Milestone:** Test-suite performance.
**Crates:** `rrn-ledger` (`tests/cert_backed_spends.rs`), `rrn-protocol`
(`src/outbox.rs` proptest), and a one-line audit of every other `proptest!`
block (list below). New `scripts/test-deep.sh`. `CLAUDE.md` one line.
**Depends on:** TP.1 merged. Independent of TP.2–TP.4 (do it whenever it
fits; the numbers in "Measure" must state which of those were in).
**Branch:** `chore/test-perf-proptest-budgets`
**PR title:** `test: bound proptest case budgets in the default run and add a deep lane that keeps the 1024-case acceptance runs`

> **Provenance.** `AUDIT.md` H3 and H6. `the_floor_is_never_breached_by_admitted_operations`
> (`crates/rrn-ledger/tests/cert_backed_spends.rs:483`) runs 256 cases × up
> to 40 ops, each op costing several full replays: 30 s locally, 197–554 s
> in CI — the slowest single test in the suite. The T2.3.2 acceptance
> command was `PROPTEST_CASES=1024 cargo test -p rrn-ledger`, which must stay
> runnable. `outbox::tests::arbitrary_chains_validate_and_mutation_is_local`
> (`crates/rrn-protocol/src/outbox.rs:466`) is 23.9 s of that binary's 25.6 s
> locally and 494–988 s in CI. Every other `proptest!` block is cheap
> (≤ 1 s) once TP.2 optimizes the crypto they call.
> The principle: the **default** run of a property test should take about as
> long as a normal unit test; the **deep** run (hundreds to thousands of
> cases) is a scheduled/on-demand lane, not a per-push cost. Case counts are
> not weakened — they are moved.

## Goal

1. A shared, documented convention for property-test budgets:
   `PROPTEST_CASES` (proptest's own env var) is the single knob; the default
   when unset is **per test**, chosen so no property test exceeds ~2 s in a
   debug run; the deep lane sets `PROPTEST_CASES=1024`.
2. The two hot tests get an explicit default (32 and 64 cases respectively)
   that still honours `PROPTEST_CASES` when set.
3. `scripts/test-deep.sh` runs the deep lane locally; TP.7 wires it into CI
   on a schedule and `workflow_dispatch`.
4. The cert proptest stops deriving the snapshot three times per op (a
   test-only restructure that changes no assertion).

## Preconditions — resolve BEFORE coding

1. **proptest's `Default` reads `PROPTEST_CASES`; `with_cases(n)` overrides
   it.** So `ProptestConfig::with_cases(32)` would *ignore* the env var and
   break the acceptance command. Use a helper that reads the env var first:

   ```rust
   /// Property-test case budget: `PROPTEST_CASES` if set (the deep lane sets
   /// 1024), else `default_cases` — sized so the default run stays fast.
   fn cases(default_cases: u32) -> ProptestConfig {
       let cases = std::env::var("PROPTEST_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(default_cases);
       ProptestConfig { cases, ..ProptestConfig::default() }
   }
   ```

   Put one copy in each crate's test module (three lines; a shared test-support
   crate is out of scope). Confirm with `PROPTEST_CASES=3 cargo nextest run
   … --nocapture` that the case count is honoured (proptest prints nothing per
   case; assert by timing or by a temporary `eprintln!` you remove).
2. **`proptest` 1.11 semantics**: `ProptestConfig::default()` also reads
   `PROPTEST_MAX_SHRINK_ITERS`, `PROPTEST_FORK`, etc. — leave them.
3. **Regressions files.** proptest writes `proptest-regressions/*.txt` on
   failure; check `.gitignore` handles them (grep) and keep whatever policy
   exists.
4. **The acceptance criterion of T2.3.2 stays**: `PROPTEST_CASES=1024
   cargo nextest run -p rrn-ledger --test cert_backed_spends` must pass and be
   the documented deep run for that property.

## Read first

- `AUDIT.md` H3, H6.
- The full inventory of `proptest!` blocks (23 on `main`):
  `rrn-crypto/src/{hash,signed(×2),serialize(×2),keypair}.rs`;
  `rrn-storage/src/{outbox,crdt/pn_counter,crdt/lww_register,crdt/or_set}.rs`,
  `rrn-storage/tests/crdt_laws.rs (×3)`; `rrn-identity/src/{address,
  recovery/shamir(×2),recovery/gf256}.rs`; `rrn-ledger/src/settlement.rs
  (with_cases(64))`, `rrn-ledger/tests/cert_backed_spends.rs`;
  `rrn-protocol/src/outbox.rs`, `rrn-protocol/tests/{framing_proptests,
  paper_qr}.rs`; `rrn-governance/tests/emergency_governance.rs`
  (`declaration_threshold`, pure arithmetic, cheap).
- TP.1's per-test timings for each of those (from the CI JUnit or the local
  script).

## Design

### 1. `cert_backed_spends.rs`

- Config: `#![proptest_config(cases(32))]` with the helper above; update the
  comment block at lines 484–488 to describe the env contract.
- Per-op cost: `assert_floor` and `open_proposals` each call `snapshot()`
  (a full derive) and the engine derives again inside `submit_*`. Restructure
  the loop to derive **once per op after the submit**, and pass that
  `&LedgerSnapshot` to both closures (change their signatures to take the
  snapshot). Assertions unchanged. The `next_nonce` helper also derives; pass
  the pre-op snapshot to it. Net: 4 derives per op → 2 (engine's own + one).
- Nothing else in the file changes.

### 2. `rrn-protocol/src/outbox.rs` proptest

- Config: `#![proptest_config(cases(64))]`. The strategy (`len in 0..40`)
  stays. With TP.2 in, 64 cases should be well under 1 s; with TP.2 out, ~6 s
  locally — say which in the PR.

### 3. Everything else

For each remaining `proptest!` block: record its TP.1 `exec_time`. If any is
> 2 s locally (after TP.2 if merged, otherwise note it), give it an explicit
`cases(...)` default that brings it under 2 s and list it in the PR body.
Expected: none need it (the CRDT law tests and crypto round-trips are ~0.5 s
each at most once dependencies are optimized). Do **not** add a config to
tests that are already fast — the diff should be two files plus the script
unless a measurement says otherwise.

### 4. `scripts/test-deep.sh`

```sh
#!/usr/bin/env bash
# The deep lane: every property test at 1024 cases, all ignored-by-default
# hermetic tests included where the host can run them. Slow by design; run
# before a release tag, on the weekly CI schedule, or when touching a
# property-tested invariant.
set -euo pipefail
export PROPTEST_CASES="${PROPTEST_CASES:-1024}"
cargo nextest run --workspace "$@"
```

Keep it that small. `CLAUDE.md` "Development commands": add one line for it
next to the fuzz commands.

## Measure

| Test | Before (local) | Before (CI) |
|---|---|---|
| `cert_backed_spends::the_floor_is_never_breached_by_admitted_operations` | 30.2 s | 197–554 s |
| `rrn_protocol` `outbox::tests::arbitrary_chains_validate_and_mutation_is_local` | 23.9 s | (binary) 494–988 s |

Target: both ≤ 2 s locally in the default run; the deep run of
`cert_backed_spends` at 1024 cases passes and its time is recorded.

## Tests

No assertion changes. The restructured cert proptest must still fail if you
temporarily break the floor check (do this once locally by flipping the
`>=` to `>` in `assert_floor`, watch it fail, revert — mention in the PR).

## Acceptance

```sh
cargo nextest run -p rrn-ledger -p rrn-protocol
PROPTEST_CASES=1024 cargo nextest run -p rrn-ledger --test cert_backed_spends   # the T2.3.2 acceptance, still green
scripts/test-deep.sh -p rrn-ledger -p rrn-protocol -p rrn-storage -p rrn-crypto -p rrn-identity
cargo nextest run --workspace && cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
```

## Out of scope

- Wiring the deep lane into CI (TP.7).
- Making replay cheaper (TP.4) — this ticket only stops the *test* from
  replaying redundantly.
- Any proptest strategy change (what is generated is part of the invariant's
  coverage; only the count and the config plumbing move).

## Invariants

- `PROPTEST_CASES=N` sets the case count for every property test in the
  workspace, including the two with explicit defaults.
- No property test is removed, `#[ignore]`d, or has its strategy narrowed.
