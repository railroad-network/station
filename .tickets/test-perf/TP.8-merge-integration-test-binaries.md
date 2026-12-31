# TP.8 — One integration-test binary per crate

**Milestone:** Test-suite performance.
**Crates:** every crate with more than one file under `tests/`:
`rrn-station` (17 files), `rrn-identity` (7), `rrn-ledger` (8),
`rrn-protocol` (5), `rrn-governance` (4), `rrn-dispute` (3), `rrn-crypto` (2),
`rrn-cli` (2), `rrn-mobile-ffi` (2). `rrn-storage` (1) and the crates with
none are untouched. Also: `.github/workflows/ci.yml` (the two `--test <name>`
invocations), the fixture-regeneration commands in file headers and in
`docs/spec/` / the crates' `tests/fixtures/README.md`, `CLAUDE.md` (the
single-integration-test example).
**Depends on:** TP.7 merged (CI commands are rewritten there; do not rewrite
them twice).
**Branch:** `chore/merge-integration-test-binaries`
**PR title:** `test: compile each crate's integration tests into one binary`

> **Provenance.** `AUDIT.md` §4 L1–L2 and H2. The workspace builds **64** test
> executables (`cargo test --workspace --no-run --message-format=json`), each
> a 40–50 MB link of the whole dependency graph. Every one is relinked when
> its crate changes and, on the maintainer's Mac, stalls 15–200 s on first
> execution. Cargo's one-file-one-binary convention for `tests/*.rs` is the
> cause; the well-known fix is a single `tests/<name>/main.rs` that declares
> the former files as modules — one link, one binary, one stall per crate,
> and a materially shorter `cargo nextest run` startup. Nothing about the
> tests themselves changes.

## Goal

Each crate has at most one integration-test binary (`tests/it/main.rs`, with
the former files as `tests/it/<name>.rs` modules), plus its unit-test binary
and doc-tests. Test names, `#[ignore]` attributes, `cfg` gates, fixture
paths, and behaviour are unchanged. All commands that named a test binary are
updated and listed in the PR body.

## Preconditions — resolve BEFORE coding

1. **Name collisions.** Two files may define `fn fresh_db()` or `mod tests`;
   as modules of one crate that is fine (`it::jury::fresh_db` vs
   `it::equivocation::fresh_db`), but `use` paths and `#[path]` tricks are
   not. Grep each crate's `tests/` for `#![...]` inner attributes (crate-level
   `#![cfg(...)]`, `#![allow(...)]`) — they must become outer attributes on
   the `mod` line in `main.rs` (`#[cfg(target_os = "linux")] mod at_rest_dmcrypt;`)
   or be moved inside the module.
2. **Fixture paths.** Tests locate `tests/fixtures/...` via
   `env!("CARGO_MANIFEST_DIR")` (`fixture_path()` helpers) — unaffected. Any
   test that uses a *relative* path from the crate dir is also unaffected
   (the cwd is still the crate dir). Verify with `grep -rn 'fixtures' crates/*/tests/*.rs | grep -v CARGO_MANIFEST_DIR`.
3. **The `#[ignore]` lanes keep their opt-in shape.** After the merge:
   `cargo test -p rrn-station --test it -- --ignored at_rest_dmcrypt::`
   and `… reticulum_spike::` (name-prefix filters) replace `--test at_rest_dmcrypt`
   / `--test reticulum_spike`. Because the whole binary must still compile on
   macOS, the Linux-only file becomes `#[cfg(target_os = "linux")] mod
   at_rest_dmcrypt;`. The dm-crypt CI step's grep for
   `test result: ok. [1-9][0-9]* passed` still works with a filter (libtest
   reports the filtered count); keep that assertion.
4. **Fixture-regeneration commands** in the doc comments of every
   `cross_platform_*.rs` and in `tests/fixtures/README.md` (e.g.
   `RRN_REGEN=1 cargo test -p rrn-crypto --test cross_platform_multisign`)
   become `RRN_REGEN=1 cargo test -p rrn-crypto --test it cross_platform_multisign`.
   The mobile repo's docs reference the *fixture files*, not the commands —
   confirm with `grep -rn 'cargo test' ../mobile` if the sibling repo is
   present; if it is not, note it as a handoff line in the PR body.
5. **`rrn-station/tests/field_test_lora_dryrun.rs`** drives a shell script;
   `outage_72h.rs` uses `#[tokio::test(flavor = "multi_thread", worker_threads = 4)]`;
   `two_station_e2e`/`offline_lifecycle`/`sms_carrier` bind loopback ports —
   under one binary they now share a process under `cargo test` (nextest still
   runs one process per test). Check that none of them uses a fixed port or a
   fixed temp path (the audit found ephemeral ports and tempdirs, but re-grep
   for `127.0.0.1:[0-9]` and `/tmp/`).
6. **`rrn-cli` and `rrn-mobile-ffi`** have `bin` targets whose unit tests are
   separate binaries — unchanged.
7. **Ordering with TP.7.** TP.7 rewrote the CI commands; this ticket edits
   them again for the new names. Coordinate by doing TP.8 after TP.7 is merged
   (the dependency line) — never in parallel.

## Read first

- `AUDIT.md` §4 (why the binary count matters on macOS) and H2.
- Cargo reference: "Integration tests" (the `tests/<dir>/main.rs` form).
- Every `tests/*.rs` head (the first 30 lines: module docs, inner attributes,
  regeneration commands) in the crates listed above.
- `.github/workflows/ci.yml` after TP.7.

## Design

For each crate in scope:

```
crates/<c>/tests/it/main.rs        // `mod a; mod b; …` — one line per former file, alphabetical,
                                   // with the file's former inner attributes as outer attributes
crates/<c>/tests/it/a.rs           // `git mv tests/a.rs tests/it/a.rs`, contents unchanged except
                                   // inner attributes removed and the regeneration command in the doc
```

Use `git mv` so history follows. Keep the module doc-comments (they carry
the ticket provenance the fixtures rely on). Do not merge helper functions
across modules in this ticket — even obvious duplicates like `fresh_db()`
stay where they are (out of scope; it keeps the diff reviewable as pure
moves).

Update, in the same PR: `ci.yml` (`--test at_rest_dmcrypt` → `--test it --
--ignored at_rest_dmcrypt::`; same for the spike), every regeneration
command, `tests/fixtures/README.md` files, `CLAUDE.md`'s
`cargo test --test lifecycle -p rrn-ledger` example (→ `--test it lifecycle`),
and the `--test` invocations inside `scripts/*.sh` if any (`grep -rn -- '--test' scripts docs`).

## Measure

Before/after:

- `cargo test --workspace --no-run --message-format=json | jq -r 'select(.executable!=null) | .executable' | wc -l` (64 → expected ≈ 25).
- Incremental relink cost: `touch crates/rrn-station/src/lib.rs && time cargo nextest run -p rrn-station --no-run` (warm), three trials each.
- `du -ch target/debug/deps/<test executables>` (sum of test executables).
- On the maintainer's Mac only, if the human action for L1 is still pending:
  `time cargo nextest run --workspace` warm — the stall count is now the
  binary count.
- CI `test` job wall (TP.7's shard(s)).

Target: binary count ≤ 26; `rrn-station` relink ≤ 40 % of before; CI job
not slower (it may be slightly faster from fewer links).

## Tests

None added; the count of tests listed by `cargo nextest list --workspace`
must be **identical** before and after (paste both numbers), and every
`#[ignore]` reason string must still appear in `cargo nextest list --workspace
--run-ignored ignored-only`.

## Acceptance

```sh
cargo nextest list --workspace | grep -c .              # equals the before number
cargo nextest run --workspace && cargo test --workspace --doc
cargo test -p rrn-station --test it -- --ignored --list at_rest_dmcrypt::   # lists the 8 dm-crypt tests on Linux; 0 on macOS (cfg)
RRN_REGEN=1 cargo test -p rrn-crypto --test it cross_platform_multisign && git diff --exit-code crates/*/tests/fixtures
cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
```

CI green including `at-rest-dmcrypt` (which now uses the new filter) and a
manual `reticulum-spike` dispatch if the maintainer can trigger one; the PR
body lists every renamed command (old → new) and the before/after
measurements.

## Out of scope

- Deduplicating helpers across the merged modules.
- Changing any test, fixture, or `#[ignore]` policy.
- Unit-test binaries (`src/lib.rs` tests) and bin-target unit tests.
- `rrn-storage` (one integration file already) and the `fuzz/` workspace.

## Invariants

- The list of test names and their ignore status is unchanged (module
  prefixes aside).
- Every fixture regeneration still writes byte-identical files.
- No test file's contents change beyond inner-attribute removal and the
  regeneration command text.
