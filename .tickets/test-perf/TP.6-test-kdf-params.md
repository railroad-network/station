# TP.6 — *Conditional:* test-cost argon2id parameters behind a dev-only feature

**Milestone:** Test-suite performance.
**Trigger:** do this ticket **only if** TP.2's PR body reports an argon2-bound
test still above 2 s (`envelope::tests::*`, `backup::tests::*`,
`recovery::tests::*`, `cross_platform_wallet`, `ffi_invariants`). If TP.2
brought them all under 2 s, mark this row `not needed` in `README.md` §1 and
stop.
**Crates:** `rrn-identity` (`wallet.rs`, `envelope.rs`, `Cargo.toml`),
`rrn-station` (`Cargo.toml` dev-deps; `backup.rs`/`recovery.rs` tests),
`rrn-mobile-ffi` (dev-deps only if its unit tests are KDF-bound).
**Depends on:** TP.2 merged.
**Branch:** `perf/test-kdf-params`
**PR title:** `test(identity): run argon2id at a test-only cost in unit tests, keeping production parameters in every fixture`

> **Provenance.** `AUDIT.md` H4: `DEFAULT_M_COST = 64 MiB, T = 3, P = 4`
> (`crates/rrn-identity/src/wallet.rs:50–54`, mirrored in `envelope.rs:52`)
> is right for a wallet at rest and wrong for the ~40 unit tests that seal and
> open throwaway wallets/envelopes to test *other* things (backup round-trips,
> recovery re-keying, CBOR shape). Each call is ~7 s unoptimized locally and
> the station backup/recovery tests are 17–21 s each. TP.2 should shrink that
> ~10×; this ticket exists for the case where it does not.

## Goal

Tests that only need *a* sealed wallet or envelope use cheap argon2id
parameters; tests whose subject *is* the KDF or the on-disk format (the
cross-platform wallet fixture, `ffi_invariants`, the wallet-format unit
tests) keep production parameters. Production builds cannot reach the cheap
path.

## Preconditions — resolve BEFORE coding

1. **The format already carries its parameters** (`Argon2idParams` is
   serialized next to the ciphertext, `wallet.rs:87–160`), so decrypting a
   cheaply-sealed wallet needs no format change. Confirm by reading
   `WalletContents::decrypt` and `Envelope::open_*`.
2. **Never expose a public "weak params" constructor.** A caller-supplied
   `m_cost` on the public API is a foot-gun for the mobile FFI. Gate the
   test path behind a cargo feature that only dev-dependencies enable:

   ```toml
   # crates/rrn-identity/Cargo.toml
   [features]
   # Test-only: lets unit tests seal wallets/envelopes with a cheap argon2id
   # cost. Enabled by this workspace's dev-dependencies only; a release build
   # of `station`/`rrn`/the mobile FFI never has it (resolver 2 keeps
   # dev-dependency features out of non-test builds).
   weak-kdf-for-tests = []
   ```

   and in `rrn-station/Cargo.toml` (and `rrn-identity`'s own tests via
   `[dev-dependencies] rrn-identity = { path = ".", features = [...] }` is not
   possible for self — use `#[cfg(test)]` inside the crate for its own tests):

   ```toml
   [dev-dependencies]
   rrn-identity = { path = "../rrn-identity", features = ["weak-kdf-for-tests"] }
   ```

   Verify the guarantee: `cargo tree -e features -p rrn-station --no-dev-deps
   | grep weak-kdf` must be empty and `cargo build --release -p rrn-station -p
   rrn-cli --features` nothing must not enable it. Put both commands in the PR
   body with their output.
3. **The feature must not change any encoding**: production
   `Argon2idParams::generate()` is unchanged; the feature only adds
   `Argon2idParams::weak_for_tests()` (m = 8 MiB, t = 1, p = 1 — argon2's
   minimum memory is `8 × p` KiB; pick 8 MiB so the test still exercises a
   real multi-block derivation) and `WalletContents::encrypt_with_params` /
   `Envelope::seal_with_params` under `#[cfg(any(test, feature = "weak-kdf-for-tests"))]`.
4. **Fixtures.** `tests/cross_platform_wallet.rs` and `tests/ffi_invariants.rs`
   pin production parameters by design (their doc comments say so) and must
   keep calling the production API. `RRN_REGEN=1` must produce byte-identical
   fixtures before and after — run it and `git diff --exit-code
   crates/rrn-identity/tests/fixtures`.
5. **Threat model.** Add to the `rrn-identity` section: the feature exists,
   is dev-only, and a build with it enabled is not a release build. That is
   the whole change.

## Read first

- `AUDIT.md` H4; TP.2's PR body (the trigger numbers).
- `crates/rrn-identity/src/{wallet,envelope}.rs` in full;
  `crates/rrn-station/src/{backup,recovery}.rs` test modules;
  `crates/rrn-mobile-ffi/src/lib.rs` tests (6 KDF sites).
- Cargo reference: resolver 2 and dev-dependency feature unification.

## Design

- `Argon2idParams::weak_for_tests()` and the two `*_with_params` entry points
  (gated as in Precondition 3), documented as test-only.
- In `rrn-identity` unit tests: switch every `encrypt(...)`/`seal(...)` whose
  purpose is not the KDF/format to the weak variant; keep at least one
  production-parameter round-trip test per type (`passphrase_round_trips` is
  the natural one — leave it on production parameters and let it be the one
  slow test).
- In `rrn-station` `backup.rs`/`recovery.rs` tests: the fixtures build
  wallets via `WalletContents::create_new()` + `save_to_file`/`Envelope::seal`;
  give the test helpers a `_with_params(weak)` path. Production code paths
  (`backup::create`, `recovery::*`) are untouched — the tests pass the params
  through helper functions only if the production functions already accept a
  `WalletContents`/sealed bytes; if a production function itself calls
  `Envelope::seal`, the test cannot weaken it — leave that test on production
  cost and list it in the PR.
- `rrn-mobile-ffi`: same treatment only if its unit tests are in the trigger
  list.

## Measure

| Test | Before (local, post-TP.2) |
|---|---|
| `rrn_identity` `envelope::tests::{wrong_passphrase_fails, cbor_round_trips_and_still_opens, tampered_payload_is_rejected}` | from TP.2 |
| `rrn_station` `backup::tests::*`, `recovery::tests::*` (the 8 tests > 3 s in AUDIT) | from TP.2 |

Target: every switched test ≤ 0.5 s; the production-parameter tests
unchanged.

## Acceptance

```sh
cargo nextest run -p rrn-identity -p rrn-station -p rrn-mobile-ffi
RRN_REGEN=1 cargo nextest run -p rrn-identity --test cross_platform_wallet && git diff --exit-code crates/rrn-identity/tests/fixtures
cargo tree -e features -p rrn-station --no-dev-deps | grep -c weak-kdf      # must print 0
cargo build --release -p rrn-station -p rrn-cli
cargo nextest run --workspace && cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
```

## Out of scope

- Changing production parameters, the wallet/envelope format, or the mobile
  FFI surface.
- Any non-KDF test.

## Invariants

- Production `Argon2idParams::generate()` bytes and all committed fixtures are
  unchanged.
- The weak path is unreachable without the feature; the feature is enabled
  by dev-dependencies only.
