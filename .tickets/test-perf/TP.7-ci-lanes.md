# TP.7 — CI lanes: one run per push, a partitioned test job, coverage and the deep lane off the PR path

**Milestone:** Test-suite performance.
**Files:** `.github/workflows/ci.yml` (and, if you split it, a new
`.github/workflows/nightly.yml`), `README.md` in this folder, `CLAUDE.md`
(the CI sentence under "Development commands").
**Depends on:** TP.1 (nextest in CI, JUnit), TP.2 (profiles — the cold-cache
cost of the first run after it), TP.5 (the deep-lane env contract). TP.3/TP.4
should be in so the partition count is chosen against real numbers, but this
ticket may be done before them if the maintainer wants CI relief sooner —
then re-check the partition count afterwards.
**Branch:** `ci/test-lanes`
**PR title:** `ci: run once per push, partition the test job, move coverage and the deep property lane off the PR path`

> **Provenance.** `AUDIT.md` §1–2 and §5. Facts about the current
> workflow: (a) it triggers on both `push` and `pull_request` with no branch
> filter, so **every push to a PR branch runs the whole workflow twice**
> (`gh run list` shows push/pull_request pairs seconds apart for every
> `feat/*` branch); (b) the `coverage` job (tarpaulin, 133–153 min) runs on
> every push and PR and is the last job to finish by an hour; (c) `test` is
> one job on 4 vCPUs running binaries serially; (d) `fuzz-smoke` (9 min) is
> on every push; (e) there is no `concurrency` group, so superseded runs keep
> going. The maintainer must decide (b) — README §1 human action; this
> ticket assumes "yes, coverage may leave the PR path".

## Goal

For a PR push: **one** workflow run; `test` finishes in ≤ 8 min (partitioned
if needed); `clippy`/`fmt`/`deny`/`audit` unchanged; `fuzz-smoke` and the
dm-crypt lane keep gating pushes (they are cheap and parallel); a superseded
run is cancelled. For `main` pushes: everything above plus coverage. On a
weekly schedule and `workflow_dispatch`: coverage, the deep property lane
(`PROPTEST_CASES=1024`), fuzz-smoke, and the existing manual spike.

## Preconditions — resolve BEFORE coding

1. **Maintainer decision on coverage: made 2026-09-14 — coverage leaves the PR
   path** (README §1). Run it on `main` pushes, the weekly schedule, and
   `workflow_dispatch`, as designed below.
2. **`push` + `pull_request` deduplication.** Use
   `on: push: branches: [main]` and `on: pull_request:` (all branches). A push
   to a feature branch with no PR then runs nothing — that is the intended
   behaviour (open a draft PR to get CI). State it in the PR body and in
   `.tickets/phase_2/PROCESS.md` step 6 ("push, then open the PR — CI runs on
   the PR").
3. **Partitioning correctness.** nextest `--partition hash:K/N` assigns tests
   by a stable hash of the test name, so each shard is deterministic and the
   union is the full suite; every shard still compiles everything (57 s warm).
   Use `hash`, not `count` (`count` requires an identical test list per
   shard, which `--all-features` guarantees here but `hash` is safer). Verify
   the union: run all N shards with `--list` and compare the concatenation to
   an unpartitioned `--list` (the counts must match; add that check as a step
   in the first PR run and remove it after).
4. **Doc-tests** run in exactly one shard (`if: matrix.partition == 1`).
5. **Cache.** Keep `Swatinem/rust-cache@v2`; add `cache-on-failure: true` so a
   red run still seeds the cache. All shards share the same cache key (same
   `Cargo.lock`, same profile) — fine.
6. **Coverage tool.** Switch tarpaulin → `cargo llvm-cov nextest --workspace
   --all-features --lcov --output-path target/coverage/lcov.info` plus
   `--html`. Same LLVM source-based instrumentation as `--engine llvm`
   (the reason it was chosen in the existing comment: async/network tests),
   nextest-driven (per-test processes, parallel binaries), installed with
   `taiki-e/install-action@cargo-llvm-cov`. Keep uploading `target/coverage/`
   as the `coverage-report` artifact so nothing downstream changes. Compare the
   line-coverage percentage with the last tarpaulin number in the PR body.
7. **`fuzz-smoke`** stays on PRs (it exercises the audit-boundary crate) but
   add a `paths` guard so it only runs when `crates/rrn-crypto/**`,
   `crates/rrn-storage/**`, `crates/rrn-identity/**`, `crates/rrn-protocol/**`,
   `fuzz/**`, or `Cargo.lock` change — implement with `dorny/paths-filter`
   (pinned) in a tiny `changes` job, since `on.paths` is workflow-wide. It
   always runs on `main` and on the schedule.
8. **`at-rest-dmcrypt`** stays exactly as it is (its comment explains why it
   gates pushes). **`reticulum-spike`** stays manual.

## Read first

- `.github/workflows/ci.yml` in full, and the comments on each job (they
  record decisions — keep them, update them).
- nextest docs: partitioning, JUnit; `cargo-llvm-cov` docs: `nextest`
  subcommand, `--lcov`, `--html`; GitHub docs: `concurrency`, `schedule`,
  `paths-filter`.
- TP.1's and TP.5's PR bodies.

## Design

```yaml
name: CI
on:
  push:
    branches: [main]
  pull_request:
  schedule:
    - cron: "17 4 * * 1"      # weekly, Monday 04:17 UTC
  workflow_dispatch:

concurrency:
  group: ci-${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}

env:
  CARGO_TERM_COLOR: always

jobs:
  test:
    name: test (${{ matrix.partition }}/${{ strategy.job-total }})
    runs-on: ubuntu-latest
    timeout-minutes: 30
    strategy:
      fail-fast: false
      matrix:
        partition: [1, 2]          # choose N from TP.1–TP.5 numbers; see below
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
      - uses: Swatinem/rust-cache@v2
        with: { cache-on-failure: true }
      - uses: taiki-e/install-action@nextest
      - run: cargo nextest run --workspace --all-features --profile ci --partition hash:${{ matrix.partition }}/${{ strategy.job-total }}
      - if: matrix.partition == 1
        run: cargo test --workspace --all-features --doc
      - if: always()
        run: python3 scripts/ci/slowest-tests.py target/nextest/ci/junit.xml 20
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: test-junit-${{ matrix.partition }}
          path: target/nextest/ci/junit.xml

  # clippy, fmt, deny, audit: unchanged (they are 20–40 s each).

  deep:
    name: deep (proptest 1024 cases)
    if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'
    runs-on: ubuntu-latest
    timeout-minutes: 120
    steps: … same as test, single shard, with `env: { PROPTEST_CASES: "1024" }` …

  coverage:
    name: coverage
    if: github.event_name != 'pull_request'          # main pushes, schedule, dispatch
    runs-on: ubuntu-latest
    timeout-minutes: 90
    steps:
      - uses: actions/checkout@v4
      - uses: dtolnay/rust-toolchain@stable
        with: { components: llvm-tools-preview }
      - uses: Swatinem/rust-cache@v2
      - uses: taiki-e/install-action@nextest
      - uses: taiki-e/install-action@cargo-llvm-cov
      - run: cargo llvm-cov nextest --workspace --all-features --profile ci --lcov --output-path target/coverage/lcov.info
      - run: cargo llvm-cov report --html --output-dir target/coverage
      - uses: actions/upload-artifact@v4
        with: { name: coverage-report, path: target/coverage/ }

  # fuzz-smoke: unchanged steps, plus `needs: changes` and
  # `if: needs.changes.outputs.fuzz == 'true' || github.event_name != 'pull_request'`.
  # at-rest-dmcrypt, reticulum-spike: unchanged.
```

Choosing the partition count: take the `test` job wall from the last run on
`main` before this ticket (after TP.1–TP.5). If it is ≤ 8 min, use **one**
shard and drop the matrix (simpler is better; keep the `hash` mechanism
documented for later). If 8–16 min, `[1, 2]`; above that, `[1, 2, 3]`. Write
the number and the reason in the workflow comment above `matrix`.

## Measure

- PR-path wall (the whole workflow, from `gh run view --json jobs`) for the
  last three runs before and the first three after.
- Number of workflow runs per PR push (2 → 1).
- `coverage` wall under llvm-cov (from the first `main` run) and the line
  coverage delta vs. tarpaulin.

Target: PR-path wall ≤ 10 min end-to-end; one run per push; coverage ≤ 30
min on `main`.

## Tests

None in-repo. The first PR run must show all shards green and the
union-of-lists check (Precondition 3) passing; remove the check step in a
follow-up commit on the same PR.

## Acceptance

- The PR's own CI: one run per push, all jobs green, `test` ≤ 8 min per
  shard, `coverage` skipped on the PR, `fuzz-smoke` skipped unless the
  guarded paths changed (touch `crates/rrn-crypto/README.md` in a second
  commit to prove it runs when it should, then revert).
- After merge: the `main` run shows `coverage` and `fuzz-smoke` running; a
  manual `workflow_dispatch` shows `deep` running.
- `README.md` §4 row; `CLAUDE.md` CI sentence updated to list the lanes and
  when each runs.

## Out of scope

- Larger/self-hosted runners (the org could use them; not without the
  maintainer).
- Changing what `deny`/`audit`/`clippy`/`fmt` do.
- Merging test binaries (TP.8).
- The mobile repo's CI.

## Invariants

- The set of tests that gate a PR is unchanged (partitions union to the full
  suite; doc-tests run in one shard; dm-crypt lane unchanged).
- Nothing that was required to be green before merge becomes optional except
  `coverage`, per the maintainer's decision.
