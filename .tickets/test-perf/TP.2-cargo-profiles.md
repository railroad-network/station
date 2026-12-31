# TP.2 — Cargo profiles: optimized dependencies and line-tables-only debuginfo for dev/test builds

**Milestone:** Test-suite performance.
**Crates:** none touched. Files: `Cargo.toml` (workspace root — new
`[profile.dev]` / `[profile.dev.package."*"]` / `[profile.test]` sections),
`fuzz/` untouched, `CLAUDE.md` (one paragraph under "Development commands").
**Depends on:** TP.1 merged (you need its per-test numbers for before/after).
**Branch:** `chore/test-perf-profiles`
**PR title:** `chore: compile dependencies optimized and trim debuginfo in dev and test profiles`

> **Provenance.** `AUDIT.md` H2 and H6: the workspace has no `[profile.*]`
> table at all, so `ed25519-dalek`/`curve25519-dalek`, `blake3`, `argon2`,
> `chacha20poly1305`, `dcbor`, `rusqlite`/`libsqlite3-sys` and `proptest` all
> run at `opt-level = 0` under test, and every test executable carries full
> debuginfo (46 MB for a two-test binary; `target/` is 99 GB on the
> maintainer's machine). Unoptimized crypto is what H1 (electorate scoring)
> and H3/H4/H6 (proptests, argon2) multiply. This is the cheapest ticket in
> the folder and the one with the widest effect; it must land before TP.3's
> measurements or they will be misattributed.

## Goal

Dependencies (every non-workspace crate) compile at `opt-level = 2` in the
`dev` and `test` profiles; workspace crates stay at `opt-level = 0` (so
debugging, `debug_assertions`, overflow checks and coverage of *our* code are
unchanged); debuginfo drops to line tables only. Measured, in the PR body:
per-test `exec_time` before/after for the H2/H4/H6-bound tests listed under
"Measure", CI `test` job wall before/after, and `du -sh target/` before/after
on a clean build.

## Preconditions — resolve BEFORE coding

1. **`rrn-crypto` is a workspace member, not a dependency**, so the wildcard
   does not optimize it. Its own code is thin wrappers over `ed25519-dalek`,
   `blake3` and `dcbor`, which *are* optimized by this change; that is the
   intent. Do **not** raise `rrn-crypto`'s own opt-level "because it is the
   crypto crate": its unit tests and fuzz targets are meant to run with debug
   assertions and overflow checks on. If a later measurement shows
   `rrn-crypto`'s own code is hot, that is a separate decision for the
   maintainer.
2. **`debug_assertions` and overflow checks stay on for dependencies.**
   `opt-level` does not change them (`debug-assertions` and `overflow-checks`
   are separate profile keys and default to on in `dev`). Say this in the PR
   body — a reviewer will ask. Do not set `debug-assertions = false` anywhere.
3. **Coverage.** `cargo tarpaulin --engine llvm` (today) and `cargo llvm-cov`
   (TP.7) instrument workspace crates; dependency opt-level does not affect
   their coverage numbers, and `line-tables-only` is sufficient for both.
   Verify by running the coverage command locally on one crate before and
   after (`cargo tarpaulin -p rrn-ledger --engine llvm --out Stdout` — compare
   the percentage; it must be identical).
4. **Backtraces.** `line-tables-only` keeps file:line in panics and
   `RUST_BACKTRACE=1` output; it drops variable/type info for debuggers. The
   maintainer debugs with `tracing`, not lldb, per CLAUDE.md conventions; note
   the trade-off in the PR body and how to get full debuginfo back
   (`CARGO_PROFILE_DEV_DEBUG=2 cargo build`).
5. **`fuzz/` is its own workspace** (`exclude = ["fuzz"]`) — untouched.
6. **Build time.** Dependencies are compiled once per profile change and then
   cached; `Swatinem/rust-cache` keys on `Cargo.lock` + profile settings, so the
   first CI run after merge is a cold build (expect +5–8 min once). Say so in
   the PR body so nobody reads the first run as a regression.

## Read first

- `AUDIT.md` H2, H4, H6.
- Cargo reference: profiles, "Overrides" (`[profile.<name>.package."*"]`),
  `debug = "line-tables-only"`, `split-debuginfo`.
- `Cargo.toml` (root) and `Cargo.lock` for the dependency names below.

## Design

Add to the root `Cargo.toml`, after `[workspace.dependencies]`:

```toml
# Build profiles.
#
# Dependencies are compiled optimized even in dev/test: the signature, hash,
# KDF, canonical-CBOR and SQLite work every test does lives in dependencies,
# and at opt-level 0 it is 10–50× slower than it needs to be (the test-suite
# audit of 2026-09-14 measured a 24 s proptest and 7 s argon2 unit tests).
# Workspace crates stay unoptimized so our own code keeps full debug
# assertions, overflow checks, and coverage fidelity. Debuginfo is trimmed to
# line tables (panics and backtraces still show file:line); set
# CARGO_PROFILE_DEV_DEBUG=2 for a full-debuginfo build when using a debugger.
[profile.dev]
debug = "line-tables-only"
split-debuginfo = "unpacked"   # macOS: keep .o debuginfo out of the link; no-op elsewhere

[profile.dev.package."*"]
opt-level = 2
debug = "line-tables-only"

# `test` inherits from `dev`; restated so a future `[profile.test]` edit does
# not silently drop the overrides.
[profile.test]
debug = "line-tables-only"

[profile.test.package."*"]
opt-level = 2
debug = "line-tables-only"
```

Notes for the implementer:

- `opt-level = 2`, not `3`: `3` mostly adds code size and compile time for the
  crypto crates; if you want to argue for `3`, measure it for `rrn-crypto`'s
  unit binary and the protocol proptest and put both numbers in the PR.
- `split-debuginfo = "unpacked"` is the macOS default already for `dev` since
  Rust 1.51 on Apple targets (verify with `cargo build -v` — if it is already
  the effective value, leave the line out rather than restating a default).
- Do **not** set `incremental = false` for dev (local rebuild speed matters
  more than the small runtime gain); CI already sets `CARGO_INCREMENTAL=0` via
  `rust-cache`.
- Do **not** set `codegen-units` or `lto` in these profiles.
- Do **not** add `[profile.release]` changes; the daemon's release profile is
  the pilot's binary and is out of scope.

## Measure

Before (on `main` after TP.1) and after, in a plain terminal, quoting per-test
`exec_time` from `scripts/test-timings.sh libtest -p <crate>` (single-threaded
tests are the cleanest signal):

| Test | Why |
|---|---|
| `rrn_protocol` `outbox::tests::arbitrary_chains_validate_and_mutation_is_local` | ed25519 sign/verify (AUDIT H6): 23.9 s local, 494–988 s CI |
| `rrn_crypto` `keypair::tests::sign_then_verify_succeeds` and `signed::tests::multi_envelope_roundtrips_through_serde` | pure ed25519 + dcbor |
| `rrn_identity` `envelope::tests::passphrase_round_trips` | argon2 64 MiB ×3 (AUDIT H4): 7.3 s local |
| `rrn_identity` `tests/cross_platform_wallet.rs::committed_wallets_decrypt_to_expected_identity` | argon2: 10.6 s local |
| `rrn_station` `backup::tests::restore_refuses_to_clobber_without_force` | argon2 + dcbor: 20.6 s local |
| `rrn_ledger` `tests/cert_backed_spends.rs::the_floor_is_never_breached_by_admitted_operations` | replay-bound proptest (AUDIT H3): 30.2 s local |
| `rrn_dispute` `tests/jury.rs::a_party_appeals_a_jury_ruling_and_the_electorate_overturns_it` | H1-bound; shows how much of H1 is per-parse cost: 87.9 s local |
| `rrn_station` `core::tests::marketplace_search_clamps_an_oversized_limit` | 101 log scans (AUDIT H5): 22.6 s local |

Plus: CI `test` job wall for the PR's **second** CI run (first is a cold
cache), the sum-of-exec line the TP.1 job prints, and `du -sh target/` after
`cargo clean && cargo nextest run --workspace --no-run`.

Expected, from the audit's own experiment with exactly these settings
(AUDIT.md H2 table): argon2-bound tests 13–32× faster (all under 1 s), the
protocol proptest 6.9×, the cert proptest 5.6×, `rrn_identity` unit binary
79 s → 3 s, 376 tests in common 10× overall; test executables ~35 % smaller
from `line-tables-only`. Your job is to reproduce those numbers on the real
profile (not `--config`), extend them to the station backup/recovery tests and
the H1-bound binaries, and record the CI job time. If any argon2-bound test is
still above 2 s after this ticket, TP.6 is triggered — say which in the PR
body; the experiment predicts none will be.

## Tests

None added; none changed.

## Acceptance

```sh
cargo clean && cargo nextest run --workspace                 # all pass (cold build; note the compile time)
cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
cargo tarpaulin -p rrn-ledger --engine llvm --out Stdout    # coverage % unchanged vs. before
cargo +nightly fuzz build                                     # fuzz workspace unaffected (run from fuzz/ per its README)
```

CI green; PR body has the before/after table above, the coverage check, the
`target/` size, and the TP.6 trigger decision. `README.md` §4 row added.

## Out of scope

- Optimizing workspace crates, `rrn-crypto` included (Precondition 1).
- `release` profile, `fuzz/` profile, cross-compilation profiles for
  `rrn-mobile-ffi` (ADR-0007 targets).
- Any test-code change.

## Invariants

- `cargo test --workspace -- --list` and the nextest list are unchanged.
- No profile key other than `opt-level`, `debug`, `split-debuginfo` is set.
- `debug-assertions` and `overflow-checks` remain at their `dev` defaults for
  every crate (check `cargo build -v 2>&1 | grep -c 'debug-assertions'`
  before/after, or simply confirm no such key is in the diff).
