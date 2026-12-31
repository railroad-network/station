# TP.1 — Measurement harness, nextest adoption, and the verification-gate rewrite

**Milestone:** Test-suite performance (see `README.md`).
**Crates:** none touched for behavior. Files: `.config/nextest.toml` (new),
`scripts/test-timings.sh` (new), `.github/workflows/ci.yml` (the `test` job
only), `CLAUDE.md` ("Development commands"), `.tickets/phase_2/PROCESS.md`
(step 4 — gitignored, edit in place), `.tickets/test-perf/README.md` §4.
**Depends on:** nothing.
**Branch:** `chore/test-perf-measure`
**PR title:** `chore: adopt cargo-nextest with per-test timing, and record the test-suite baseline`

> **Provenance.** `AUDIT.md` §1–2: the CI `test` job is 44–75 min of which
> 57 s is compilation; six binaries are 84 % of execution. There is no
> per-test timing anywhere today, so every later ticket would be guessing.
> `cargo test` also runs test binaries serially; nextest overlaps them and
> gives per-test times, JUnit output, slow-test warnings, and partitioning
> (used by TP.7). AUDIT §4 L3: the Phase 2 gate runs the whole workspace per
> ticket per session, which is where the local hour goes.

## Goal

After this ticket:

1. `cargo nextest run --workspace` is the default way to run the suite, locally
   and in the CI `test` job, with a committed `.config/nextest.toml`.
2. Every CI `test` run uploads a JUnit report with per-test times, and prints
   the 20 slowest tests at the end of the job log.
3. `scripts/test-timings.sh` reproduces the AUDIT §2 ranking locally in one
   command (per-binary and per-test), works on stable, and does not need
   nextest for the per-test part (the libtest `--report-time` path from
   README §3), because nextest hangs on this Mac inside sandboxed shells
   (AUDIT §4 L1).
4. The baseline numbers are recorded in `README.md` §4 from **this PR's** CI
   run, and the `rrn-protocol` and `rrn-governance` per-test top-10 from CI are
   pasted into the PR body (AUDIT H6 wants the CI-side numbers).
5. The Phase 2 verification gate and `CLAUDE.md` say `cargo nextest run
   --workspace` (README §2 delta 2).

No test gets faster in this ticket. That is deliberate: TP.2–TP.8 each need a
trustworthy before/after, and this is what produces it.

## Preconditions — resolve BEFORE coding

1. **nextest version.** Install with `cargo install cargo-nextest --locked`
   (the audit session installed the current release on the maintainer's Mac;
   `cargo nextest --version` to confirm it is ≥ 0.9.90 — the `[profile.*.junit]`
   table and `slow-timeout` syntax below need that line). In CI use
   `taiki-e/install-action@nextest` (pinned by SHA like the other actions) —
   do **not** `cargo install` it in CI, that is 3–5 min per job.
2. **Doc-tests.** nextest does not run doc-tests. There are 11 doc-test
   targets with one real doc-test (`rrn_reputation`, 0.08 s). Keep them: the CI
   job runs `cargo test --workspace --doc` after nextest. Say so in the PR.
3. **Process-per-test isolation.** nextest runs each test in its own process.
   Tests that rely on in-process state shared between tests would break; the
   audit found none (every fixture is per-test `open_in_memory` or a tempdir),
   but the first full nextest run is the proof — if anything fails only under
   nextest, fix the test's isolation, do not mark it `serial`/`run-serially`
   without saying why in the PR.
4. **The `#[ignore]` lanes.** `at_rest_dmcrypt`, `reticulum_spike`, and the
   golden-schema regenerator must stay ignored under nextest exactly as under
   `cargo test` (nextest honours `#[ignore]`; `--run-ignored ignored-only`
   replaces `-- --ignored`). The `at-rest-dmcrypt` and `reticulum-spike` CI jobs
   keep using `cargo test … -- --ignored` unchanged — out of scope here.
5. **Do not touch the coverage job** in this ticket (TP.7).

## Read first

- `AUDIT.md` (all of it), `README.md` §2–3.
- `.github/workflows/ci.yml` (`test` job, lines 13–24), `Swatinem/rust-cache`
  usage.
- nextest docs: configuration (`.config/nextest.toml`), profiles, JUnit,
  `slow-timeout`, `--partition` (TP.7 will use it; design the profile names
  now: `default`, `ci`).
- `.tickets/phase_2/PROCESS.md` step 4 (the gate you are rewriting).

## Design

### 1. `.config/nextest.toml`

```toml
# nextest configuration (cargo-nextest). Profiles: `default` for local runs,
# `ci` for the GitHub `test` job (same tests, more reporting).
[profile.default]
retries = 0
fail-fast = false
# Warn on tests slower than this; never terminate them (terminate-after is
# unset on purpose: a slow test is a finding, not a failure).
slow-timeout = { period = "30s" }
status-level = "slow"
final-status-level = "slow"

[profile.default.junit]
path = "junit.xml"            # written under target/nextest/default/
store-success-output = false

[profile.ci]
retries = 0
fail-fast = false
slow-timeout = { period = "30s" }
status-level = "pass"
final-status-level = "slow"

[profile.ci.junit]
path = "junit.xml"
store-success-output = false
store-failure-output = true
```

Set `test-threads` nowhere: the default (logical cores) is right for both.

### 2. `scripts/test-timings.sh`

A zsh/bash script (`#!/usr/bin/env bash`, `set -euo pipefail`) with two modes:

- `scripts/test-timings.sh nextest [nextest args…]` — runs
  `cargo nextest run --workspace --profile default "$@"`, then parses
  `target/nextest/default/junit.xml` with `python3` (stdlib `xml.etree`; no
  new tooling) and prints (a) per-binary totals sorted descending, (b) the 25
  slowest tests, (c) the sum. This is the normal path.
- `scripts/test-timings.sh libtest [cargo test args…]` — the nextest-free
  path for hosts where nextest's `--list` stalls: `cargo test --workspace
  --no-run --message-format=json` to enumerate test executables (filter
  `reason == "compiler-artifact"`, `profile.test == true`, `executable != null`),
  then run each **sequentially** from its crate directory with
  `RUSTC_BOOTSTRAP=1 <exe> -Z unstable-options --report-time --format=json`,
  collect `exec_time` per test, and print the same three tables. The audit
  used exactly this (README §3); it works on stable 1.96 because libtest
  checks `RUSTC_BOOTSTRAP` at run time. Document in the script header that
  `RUSTC_BOOTSTRAP` only unlocks libtest's flag parser here and compiles
  nothing.

Both modes write the tables to `target/test-timings/<mode>-<timestamp>.md` and
print the path. The per-test table must show `exec_time`, never process
wall-clock (AUDIT §4 L1 makes wall-clock meaningless on macOS).

### 3. CI `test` job

```yaml
  test:
    name: test
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with:
          components: rustfmt, clippy
      - uses: Swatinem/rust-cache@v2
      - uses: taiki-e/install-action@nextest
      - run: cargo nextest run --workspace --all-features --profile ci
      - run: cargo test --workspace --all-features --doc
      - name: Slowest tests
        if: always()
        run: python3 scripts/ci/slowest-tests.py target/nextest/ci/junit.xml 20
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: test-junit
          path: target/nextest/ci/junit.xml
```

`scripts/ci/slowest-tests.py` is the same JUnit parser the timings script uses
(share the code: put the parser in `scripts/ci/slowest-tests.py` and have
`test-timings.sh` call it). Print per-binary totals and the top-N tests.

Keep `--all-features` for parity with today's job even though no crate
declares features (AUDIT §3 H6 note); TP.7 revisits.

### 4. Gate and docs

- `.tickets/phase_2/PROCESS.md` step 4: replace `cargo test --workspace` with
  `cargo nextest run --workspace` and add `cargo test --workspace --doc`
  before the PR step. Add one line: "For per-test timing, run
  `scripts/test-timings.sh`."
- `CLAUDE.md` "Development commands": add `cargo nextest run --workspace`
  above `cargo test --workspace`, note that `cargo test` still works and runs
  doc-tests, and add the timings script. Keep the existing single-crate
  examples. Do **not** mention ticket IDs (CLAUDE.md rule).
- `README.md` §4 in this folder: fill the baseline row from this PR's CI run
  using the AUDIT §2 script (the job now prints the tables, so copy from the
  log).

### 5. The first full nextest run — what to look for

Run `cargo nextest run --workspace` once locally **outside any sandbox**
(plain terminal) before opening the PR, and once in CI. Record in the PR body:

- total wall, and the nextest-reported "Summary" line;
- any test that fails only under nextest (isolation), fixed per Precondition 3;
- the `SLOW` warnings list (expected: dozens — that is the audit's point).

### 6. Identify the `rrn-protocol` and `rrn-governance` unit-test offenders in CI

From this PR's CI JUnit artifact, paste into the PR body the top 10 tests of
`rrn_protocol` (unit) and `rrn_governance` (unit) with their CI `exec_time`.
Expected: `outbox::tests::arbitrary_chains_validate_and_mutation_is_local`
dominates protocol (AUDIT H6); governance is spread across the tally/proposal/
vote/lifecycle tests that build an electorate (AUDIT H1). These numbers are
the "before" for TP.2 and TP.3 respectively.

### 7. Explain the relink churn (AUDIT §4 L2)

Run, in a plain terminal, twice in a row with no source change:

```sh
CARGO_LOG=cargo::core::compiler::fingerprint=info cargo test --workspace --no-run 2>&1 | grep -E 'dirty|stale|fingerprint error' | head -20
```

and the same for `cargo nextest run --workspace --no-run`. If either rebuilds
anything on the second invocation, quote the `dirty` reason in the PR body and,
if it is trivially fixable (an env var read via `env!`, a `build.rs`
`rerun-if-changed` on a directory, a features mismatch between `-p` and
`--workspace`), fix it here; otherwise write the finding down in the PR body
for TP.7/TP.8 and move on. Do not spend more than an hour on this step.

### 8. Target-directory hygiene (AUDIT §4 L1 — the local stall)

The stall is a property of `target/debug/deps` having accumulated ~1 M
entries / 99 GB; a fresh binary execs in < 1 s from any other directory.
Add to `CLAUDE.md` "Development commands" a short "Local build hygiene"
note: install `cargo-sweep` (`cargo install cargo-sweep --locked`) and run
`cargo sweep --time 14` (or `cargo clean`) whenever `target/` passes ~20 GB
or a test binary takes more than a few seconds to start; and add
`scripts/target-hygiene.sh` that prints `du -sh target`, the entry count of
`target/debug/deps`, and runs `cargo sweep --time 14` when `--sweep` is
passed. Do not run `cargo clean` for the maintainer inside a ticket — it is
their cache; the script and the note are the deliverable. Record in the PR
body the `--list` timing from AUDIT §4 after the maintainer has cleaned
`target/` (ask them for it if they have not).

## Tests

None added. The tests that exist must all pass under both runners.

## Acceptance

```sh
cargo nextest run --workspace                    # all pass; SLOW warnings allowed
cargo test --workspace --doc                     # doc-tests still run
scripts/test-timings.sh nextest                  # prints tables, writes the .md
scripts/test-timings.sh libtest -p rrn-crypto    # nextest-free path works on one crate
cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
```

CI green with the `test` job uploading `test-junit` and printing the slowest-20
table. PR body contains: the two top-10 lists (step 6), the relink finding
(step 7), the first-run notes (step 5), and the baseline row added to
`README.md` §4.

## Out of scope

- Any change that makes a test faster (TP.2+).
- Partitioning the CI job, touching `coverage`/`fuzz-smoke`/dm-crypt/spike
  jobs (TP.7).
- Merging test binaries (TP.8).
- The macOS first-exec stall itself (human action, README §1).

## Invariants

- The set of tests that run by default is unchanged (compare `cargo test
  --workspace -- --list | grep -c ': test'` against nextest's listed count;
  the only allowed difference is doc-tests, which `cargo test --doc` covers).
- No `#[ignore]`, no `retries > 0`, no `terminate-after`.
