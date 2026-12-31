# SEC.1 — Boundary-safe hex decoding, loud core-thread death, checked arithmetic at the daemon edge

**Repo:** station
**Fixes:** RRN-A-013 (High); the daemon-side part of RRN-A-038 (Low).
**Crates / paths:** `rrn-station` (`src/core.rs`, `src/pairing.rs`, `src/events.rs`,
`src/rpc_envelope.rs`, `src/station.rs`), root `Cargo.toml` (`[profile.release]`),
`crates/rrn-station/tests/it/` (new module in the `it` binary).
**Depends on:** none. First ticket in the folder. No ADR change, no wire change,
no fixture change, no mobile handoff.
**Branch:** `fix/edge-hex-panic-containment`
**PR title:** `fix(station): reject non-ASCII hex without panicking and make core-thread death loud`

> **Provenance.** `core::unhex` (`core.rs:7592`) checks only that the string's
> byte length is even, then slices `&s[i..i+2]` — a byte-range slice that panics
> when a multi-byte UTF-8 character straddles the step. It is reachable
> **pre-authentication** from `POST /pair` (`do_pair_request` → `request.verify()`
> → `decode_array::<32>` → `unhex`, `pairing.rs:163-165,183-185`) with an attacker-
> chosen `token`/`signature`, and from every paired/replica write via `hex_param`
> and the `parse_*` id helpers. The panic lands on the single `rrn-core` thread,
> which is spawned with its `JoinHandle` dropped and no `catch_unwind`
> (`core.rs:762-770`); the process stays up but the command channel is dead, so
> every later call returns "core stopped" and nothing settles — a remote
> unauthenticated writer halt. Reproduced on a real station at `791db58`:
> `audit-repro-results.txt` shows `panicked at core.rs:7598 … not a char boundary`
> then `whoami after: … "core stopped"`. The arithmetic half (RRN-A-038) is the
> same class one layer up: `now - requested_at`/`now - timestamp`,
> `after_seq + 1`, `payload_end + SIG_LEN` panic in a debug/overflow-checked build
> and wrap silently in release (the workspace has no `[profile.release]`).

## Goal

After this ticket:
1. `unhex` never panics on any `&str`; it returns `None` for any input that is
   not an even-length run of ASCII hex digit pairs (rejecting non-ASCII bytes,
   whitespace, and a leading `+`/`-` sign).
2. A panic inside the core command loop is **caught**, answered with an
   internal error to that one caller, logged, and then — because the panicked
   thread may have left SQLite / in-memory state inconsistent — the daemon
   **exits non-zero** so its supervisor restarts it from durable state, rather
   than limping on with a half-dead core.
3. The listed caller-supplied integer operations use checked/saturating forms, so
   neither a debug build nor an overflow-checked release build can be panicked by
   a crafted timestamp or cursor.
4. Release builds carry `overflow-checks = true`, so an unexpected wrap anywhere
   in station code aborts loudly instead of silently corrupting a balance.
5. The RRN-A-013 reproduction is a committed regression test asserting the fix.

## Pre-decisions (maintainer-recorded; implement as written)

1. **`unhex` becomes strict and boundary-safe.** Rewrite the body of
   `pub fn unhex(s: &str) -> Option<Vec<u8>>` (`core.rs:7592`) as:
   ```rust
   let s = s.as_bytes();
   if s.len() % 2 != 0 { return None; }
   let mut out = Vec::with_capacity(s.len() / 2);
   for pair in s.chunks_exact(2) {
       let hi = (pair[0] as char).to_digit(16)?;
       let lo = (pair[1] as char).to_digit(16)?;
       out.push((hi * 16 + lo) as u8);
   }
   Some(out)
   ```
   Operating on `&[u8]` with `chunks_exact(2)` cannot panic on a char boundary; a
   non-ASCII byte is `> 127`, `(b as char).to_digit(16)` is `None`, so the whole
   decode fails cleanly. This also drops the current `from_str_radix` leniency
   that accepts `"+f"`/`"-0"`. `hex`/`unhex` stay in `core.rs` and keep their
   signatures (`rrn-cli` imports `rrn_station::core::unhex` at the call sites the
   inventory lists; they need no change once the function is safe).
2. **Keep `unhex` the one decoder; do not add a second.** The inventory (Read
   first) confirms `core::unhex` is the only hand-rolled even-length hex decoder
   reachable from untrusted input in `rrn-station`/`rrn-cli`. `rrn-mobile-ffi`
   uses `hex::decode` (safe). `storage/volume.rs:159` (`from_str_radix(&s[i+1..i+4], 8)`)
   slices a `&str` by byte range but is guarded: the preceding bytes were checked
   to be ASCII octal digits (`volume.rs:157`, all `b'0'..=b'7'`), so the slice is
   always on ASCII and cannot hit a char boundary — leave it, and add a one-line
   comment noting the guard. Do **not** refactor the display helpers
   (`history::short_addr`, `paper::short_hash`, `wallet::short_hex`,
   `paper::truncate`): they already count/slice by `char` or operate on `&[u8]`.
3. **Panic containment + process exit, both.** Wrap the body of the per-command
   match arm dispatch in the core loop (`core.rs:776-946`, inside `fn run`) so a
   panic in a handler does not silently kill the thread:
   - Wrap the `handle_call` / sweep / DTN / pair-request / etc. dispatch for one
     command in `std::panic::catch_unwind(AssertUnwindSafe(...))`.
   - On `Err` (a panic): log `tracing::error!` with the method name where one is
     available (the `Command::Call` arm has `request.method`), send the waiting
     caller an `INTERNAL_ERROR` reply ("the station hit an internal error and is
     restarting") so it does not hang, then **break out of the loop and return**
     from `run`. The `std::thread` running `run` then ends.
   - Make that end fatal to the process: in `Station::open` the core is spawned
     by `Core::spawn` (`core.rs:762-770`) which drops the `JoinHandle`. Change
     `spawn` to install, on the core thread, a final step that — if `run`
     returned because of a caught panic rather than a clean `Shutdown` — calls
     `std::process::abort()` (or `exit(70)`), **after** the reply above has been
     sent. Rationale for exit over recover: the core owns the only `Database`
     handle (`!Sync`, single writer) and all in-flight `&mut self` state; a panic
     mid-handler can leave a half-applied in-memory index or an open SQLite
     transaction, and the log on disk is the durable source of truth (repo guidance:
     "the log is the source of truth"), so a clean restart that re-derives from
     the log is correct and a limp-on core is not. A single-writer daemon has no
     second writer to fail over to, so exiting and letting the operator's
     supervisor (systemd `Restart=on-failure`, documented in the runbook)
     re-open from disk is the safe behavior.
   - Distinguish clean shutdown (`Command::Shutdown`, `core.rs:937-940`) from a
     panic exit: `Shutdown` must still return normally and must NOT abort.
   Add a `#[test]` proving a handler panic triggers the reply + the
   not-clean-shutdown signal (test the signal via the return value of `run`/a
   flag, not an actual `process::abort`, which would kill the test runner — see
   Tests).
4. **Checked/saturating arithmetic at the five sites:**
   - `core.rs:5466` `(now - verified.requested_at).abs()` → `now.saturating_sub(verified.requested_at).saturating_abs()` **or** `(now as i128 - verified.requested_at as i128).unsigned_abs()` compared against the skew; pick the saturating form for minimal churn and keep the `> REQUESTED_AT_SKEW_SECS` comparison.
   - `core.rs:5550` `(now - envelope.timestamp).abs()` → same saturating form, same `> TIMESTAMP_SKEW_SECS` comparison.
   - `events.rs:121` `log.iter_from(after_seq + 1)` → `after_seq.saturating_add(1)`.
   - `rpc_envelope.rs:247` `payload_end + SIG_LEN` → `payload_end.checked_add(SIG_LEN)` with a `ChannelError::Malformed` on overflow (the `payload_len` checked_add already guards one side; this guards the second).
   - `rpc_envelope.rs:309` `payload_end + PK_LEN + SIG_LEN` → chained `checked_add`, `ChannelError::Malformed` on overflow.
   None of these change behavior for valid inputs; they only replace a panic/wrap
   with a clean rejection.
5. **`[profile.release]` gains `overflow-checks = true`.** Add to the root
   `Cargo.toml` (which today has only `[profile.dev]`/`[profile.test]` overrides,
   `Cargo.toml:45-58`):
   ```toml
   [profile.release]
   overflow-checks = true
   ```
   Tradeoff to state in the PR body: a few per-cent CPU cost on the
   ed25519/blake3/argon2 hot paths in exchange for turning every unexpected
   integer wrap in station/ledger code into a loud abort rather than a silently
   wrong balance — the right default for money-handling code that is "not yet
   used with real value". It does **not** change `opt-level` (dependencies are
   already built optimized in dev/test by the existing overrides; release is
   unaffected). Note it forces a one-time cold rebuild of the release profile.

## Needs maintainer decision (omit if none)

None. Every choice above is a safety fix with no wire or ADR impact.

## Read first

- `crates/rrn-station/src/core.rs`: `unhex` (`7592-7600`), `hex` (`7583-7589`),
  `Core::spawn`/`run` (`762-947`), `Command::Call`/`Shutdown` arms (`778-940`),
  `do_pair_request` (`5462-5466`), `authenticate_envelope` skew (`5549-5552`),
  the `parse_*`/`hex_param` helpers that call `unhex` (`6891-6965`, `7315-7363`).
- `crates/rrn-station/src/pairing.rs`: `PairRequest::verify` (`156-178`),
  `decode_array` (`183-186`) — the pre-auth path into `unhex`.
- `crates/rrn-station/src/events.rs:104-121`; `rpc_envelope.rs:238-261`,
  `297-323`.
- `crates/rrn-station/src/station.rs`: `Station::open` / `Core::spawn` call
  (`312-327`), `wait_for_shutdown` / `shutdown` (`740-748`).
- Root `Cargo.toml:45-58` (the existing profile block).
- The reproduction: `.tickets/security-2026-10/audit-repro-tests.rs` top module
  `unauthenticated_pair_request_with_multibyte_hex` (lines 1-91) and
  `audit-repro-results.txt` lines 4-8. The `it`-binary module layout is
  `crates/rrn-station/tests/it/main.rs` (one `mod` per former file); the
  integration helpers `http_post_json` + `rpc` are reusable verbatim.
- CLAUDE.md "The log is the source of truth"; threat-model line 1779-1781 (the
  "one bad line never takes down the daemon" claim this ticket makes true for
  hex fields too).

## Design (implement exactly)

### Step 1 — strict, boundary-safe `unhex`
Rewrite per Pre-decision 1. Check: `cargo test -p rrn-station core::` still green;
add the unit tests in the Tests section. Confirm `rrn-cli` still builds
(`cargo build -p rrn-cli`) — the signature is unchanged.

### Step 2 — checked arithmetic at the five sites
Apply Pre-decision 4. Check: `cargo clippy -p rrn-station --all-targets -D warnings`.

### Step 3 — panic containment + fatal exit in the core loop
Apply Pre-decision 3. The cleanest shape: `run` returns an enum
`{ Clean, Panicked }`; `Core::spawn`'s thread closure matches on it and calls
`std::process::abort()` on `Panicked` only. The `catch_unwind` wraps a small
`fn handle_one(&mut self, cmd) -> ControlFlow<(), ()>`-style inner so each arm's
reply is still sent inside the guard where possible; for `Command::Call` send the
`INTERNAL_ERROR` reply from the `Err` branch (the oneshot was moved into the
closure, so capture the method string and a reply handle before the guard, or
restructure so the reply sender is available in the catch arm — state which in
the PR). Check: the new panic-containment test passes; existing `ipc`/`rpc_channel`
integration tests stay green.

### Step 4 — release overflow checks
Apply Pre-decision 5. Check: `cargo build --release -p rrn-station -p rrn-cli`
succeeds.

### Step 5 — docs
Per the Docs section.

## Tests (must exist and pass)

- **`core::unhex_rejects_non_ascii_and_odd_and_sign`** (unit, in `core.rs` `mod
  tests`): `unhex("a\u{e9}b")` (the repro's token, even byte length, 2-byte char
  at offset 1) is `None` and does not panic; `unhex("+f")`, `unhex("0g")`,
  `unhex("abc")`, `unhex(" a")` are all `None`; `unhex("00ff")` is
  `Some(vec![0,255])`. This is the unit-level RRN-A-013 regression.
- **`unauthenticated_pair_request_with_multibyte_hex`** (integration, in the `it`
  binary as a new `audit_regressions` module): port the repro verbatim, then turn
  the two `println!`s into assertions — the malformed `/pair` returns **400**
  (`PairError::BadToken` → `BAD_REQUEST`, `mobile_server.rs:102`), and a `whoami`
  over the socket **after** still returns a `result` with an `address` (the core
  is alive). Wire it into `tests/it/main.rs` with `mod audit_regressions;`.
- **`core::a_panicking_handler_is_contained_and_signals_not_clean`** (unit): drive
  `run` (or the extracted inner) with a command whose handler is made to panic
  (e.g. a test-only `Command` variant behind `#[cfg(test)]`, or inject a handler
  that panics), assert the waiting caller receives an `INTERNAL_ERROR` reply and
  that `run` reports `Panicked`. Do **not** let the test actually call
  `process::abort`; assert on the returned signal/flag, with a comment that
  production maps `Panicked` → abort.
- **`rpc_envelope::frame_length_overflow_is_malformed`** (unit): a frame whose
  `payload_len` is `u32::MAX` yields `ChannelError::Malformed`, not a panic
  (covers both `parse_signed_request` and `parse_signed_record`).
- Existing `events` cursor tests still green with `saturating_add`; add one
  asserting `events_since(.., after_seq = u64::MAX, ..)` returns empty without
  panicking.

## Docs

- `docs/threat-model.md` ~1779-1793 (`rrn-station` DoS entry): the sentence "a
  malformed request line is answered with an `INVALID_REQUEST` error and the
  connection kept open — one bad line never takes down the daemon" — extend to
  state that malformed **hex fields** inside an otherwise well-formed request are
  now rejected the same way (not only malformed JSON framing), and that a panic in
  the core is contained and converted into a clean process restart rather than a
  limping daemon.
- `docs/threat-model.md` Known limitations ~4296 ("Phase 2 bounded the *size* of
  every input"): no change needed here (SEC.13/SEC.20 touch the size claims), but
  add a one-line note under the `rrn-station` section that release builds now run
  with overflow checks on.
- `docs/security/audit-2026-10.md`: under RRN-A-013 and RRN-A-038 add an
  **"Update (<date>, PR #N)"** paragraph stating the fix shipped (strict `unhex`,
  core panic containment + fatal restart, checked edge arithmetic, release
  overflow-checks).
- If the runbook's `station run` section does not already recommend a supervisor
  with restart-on-failure, add one sentence to `docs/community-setup.md` §1.4
  noting the daemon exits non-zero on an internal error and should be run under
  `systemd` (or equivalent) with automatic restart — the restart is now part of
  the safety story.

## Acceptance

- Full verification gate green (`build`/`nextest`/`doc`/`clippy`/`fmt`/`deny`/`audit`).
- The five new/ported tests green; `unauthenticated_pair_request_with_multibyte_hex`
  **fails on `main`** (panic + "core stopped") and passes on the branch.
- `grep -n "s\[i..i + 2\]" crates/rrn-station/src/core.rs` returns nothing.
- `cargo build --release` picks up `overflow-checks` (verify with
  `cargo build --release -v 2>&1 | grep -m1 overflow-checks` or by inspection).

## Out of scope

- The DTN-door credit-minting and standing-manufacture findings (RRN-A-016/017) —
  separate tickets.
- The contract-sweep unbounded loop (RRN-A-014), negative-price charges
  (RRN-A-015), receipt-cache poisoning (RRN-A-018) — separate tickets.
- Member-writable size bounds and read scoping (RRN-A-037/039/040) — **SEC.20**.
- The pairing-handshake wire change (RRN-A-023) — **SEC.11**. This ticket only
  makes the existing `/pair` path panic-safe; it does not change the handshake.

## Reviewer prompt must include

1. Confirm `unhex` cannot panic for **any** `&str` (non-ASCII, odd length, empty,
   embedded NUL) and that it now rejects a leading `+`/`-` that `from_str_radix`
   accepted.
2. Confirm the inventory is complete: no other hand-rolled even-length hex or
   unguarded `&str[a..b]` byte-slice reachable from untrusted input remains in
   `rrn-station`/`rrn-cli` (check `volume.rs:159`'s ASCII guard holds).
3. Confirm a caught panic sends the waiting caller a reply (no hang) **and** ends
   the process on `Panicked` but **not** on a clean `Shutdown`, and that the test
   does not actually invoke `process::abort`.
4. Confirm the five arithmetic sites use checked/saturating forms and that valid
   inputs behave exactly as before (skew comparisons unchanged).
5. Confirm `[profile.release] overflow-checks = true` is the only release-profile
   change (no `opt-level`/`lto`/`panic` change slipped in).
