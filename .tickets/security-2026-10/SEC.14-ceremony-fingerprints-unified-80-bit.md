# SEC.14 — Ceremony fingerprints: committed, long enough, and identical on console and phone

**Repo:** station
**Fixes:** RRN-A-029 (Medium), RRN-A-030 (Medium) — station half of RRN-M-017.
**Crates / paths:** `rrn-identity` (`src/recovery/ceremony.rs`, new `src/human_code.rs`),
`rrn-station` (`src/storage/vmk.rs`, `src/main.rs`, `src/recovery.rs` tests),
`rrn-cli` (`src/wallet.rs`), `rrn-mobile-ffi` (doc comments, UDL comments, fixture,
`tests/it/recovery_ceremony.rs`), `docs/adr/0016-…`, `docs/adr/0024-…`,
`docs/spec/vmk-boot-ceremony.md`.
**Depends on:** none. **Needs maintainer decision: ADR-0016 and ADR-0024
Clarifications. The session drafts them and STOPS.**
**Branch:** `fix/ceremony-fingerprint`
**PR title:** `fix(recovery): one 80-bit ceremony fingerprint over the whole request, shared by console, wallet and phone`

> **Provenance.** Traced by reading at `791db58`. `ceremony::fingerprint`
> (`ceremony.rs:62-68`) is 10 hex chars (40 bits) of
> `blake3("rrn.recovery.fingerprint" ‖ recovery_pubkey)`. It omits the target address
> (a test at `:421-423` asserts that), and it is the only control when a request is
> relayed ("or paste this line", `wallet.rs:645-650`; the app's "in person or on a
> call"). The genuine request is visible before an attacker picks a key, so matching
> 40 bits costs ~10^12 key derivations, within the hours a ceremony stays open. For the
> encrypted profile, `station unlock` / `vmk refresh` (`main.rs:326-333`, `:379-386`)
> print `vmk::ceremony_fingerprint` (`vmk.rs:363-375`): untagged, RFC 4648 base32
> over `recovery_pk ‖ vmk_pk`, a different algorithm from the one every holder's
> phone shows (`parse_recovery_request`, `rrn-mobile-ffi/src/recovery.rs:215-223`).
> Every legitimate unlock mismatches, which trains holders to ignore the one
> authenticator ADR-0024 has. **Fixture change** (`recovery_fingerprint.json`),
> consumed by **SEC.M6**.

## Goal

There is one fingerprint function, `rrn_identity::recovery::ceremony::fingerprint`,
used by every ceremony: member recovery (`rrn wallet recover`, the phone's
`RecoverySession`), station-key recovery (`station recovery restore`), and the VMK
unlock/refresh console. Holders see it through the existing FFI. It commits to the
whole request (ephemeral key **and** target address) under a versioned domain tag. It
is 80 bits, so a key search cannot target it. Console, wallet, and phone print
byte-identical strings for the same request.

## Pre-decisions (maintainer-recorded; implement as written once ratified)

1. **Construction.** `FINGERPRINT_TAG = b"rrn.ceremony.fingerprint.v2"` (value change;
   the constant name is kept). The fingerprint is
   `human_code::render(blake3(FINGERPRINT_TAG ‖ request.to_bytes()), 16, 4)`, i.e.
   16 Crockford-base32 characters, rendered `XXXX-XXXX-XXXX-XXXX` (80 bits). Hashing
   the canonical request bytes (`RecoveryRequest::to_bytes`, dCBOR `{rk, addr}`)
   commits to every field, including any added later, with no hand-rolled layout.
   `from_bytes` enforces canonical form, so the holder's bytes and the requester's
   bytes are equal.
2. **Why length, not a commit round.** The ceremony is one-way: a QR or pasted line
   goes to holders who may be offline. There is no reply to the requester before a
   share is sealed, so pairing's commit-then-reveal (SEC.11) has nowhere to run. An
   80-bit second preimage against a fresh ephemeral key is the bound. State this in
   the Clarification.
3. **`rrn_identity::human_code`** (shared with SEC.11; if SEC.11 merged first, reuse
   it unchanged): `ALPHABET = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"`;
   `render(digest: &[u8; 32], chars: usize, group: usize) -> String` takes the first
   `chars*5` bits big-endian (clamped to 51), joined with `-` every `group` chars;
   `normalize(&str) -> String` uppercases and drops `-`/whitespace, maps `O→0` and
   `I`/`L→1`.
4. **The VMK console uses it.** `vmk::begin_unlock` (`vmk.rs:312-332`) computes
   `ceremony::fingerprint(&request)`. Delete `ceremony_fingerprint` (`:359-375`) and
   its two tests (`:547-580`); replace them with the tests below. No other caller
   exists (`git grep ceremony_fingerprint`).
5. **No new FFI surface.** The phone already gets the value from Rust:
   `parse_recovery_request(..).fingerprint` (holder screen) and
   `RecoverySession.fingerprint()` (requester screen). Only the doc and UDL comments
   that say `xxxxx-xxxxx` change (`recovery.rs:229`, `:269`;
   `rrn_mobile_ffi.udl:292`, `:314`). SEC.M6 must not compute the fingerprint in
   TypeScript.
6. **Console and CLI copy** (`main.rs:332-333`, `:385-386`, `:650-651`;
   `wallet.rs:645-646`). After the fingerprint, print: `Read all four groups aloud.
   Every holder must see exactly this code before responding.` Keep stdout/stderr
   placement as it is today.
7. **Fixture (bold — fixture change, consumed by SEC.M6):** regenerate
   `crates/rrn-mobile-ffi/tests/fixtures/recovery_fingerprint.json` with a new schema:
   `{"construction": "blake3(\"rrn.ceremony.fingerprint.v2\" ‖ request canonical bytes), first 80 bits, Crockford base32, 4×4", "vectors": [{"label", "recovery_pubkey_hex", "target_address", "request_hex", "fingerprint"}]}`.
   Include three member vectors (existing seeds, now with **distinct** targets), one
   vector that shares vector 0's recovery key with a different target (its fingerprint
   must differ), and the VMK spec vector (recovery seed `[1;32]`, VMK seed `[2;32]`,
   label `vmk-spec-vector`). Update `build_fixture` and
   `fingerprint_fixture_is_stable_across_platforms`
   (`tests/it/recovery_ceremony.rs:55-120`) and the fixture README section
   (`tests/fixtures/README.md:60-80`).
8. **Normative procedure** (maintainer decision 2): keep relayed ceremonies, with the
   condition that the holder reads all 16 characters back over a voice channel they
   already trust. Otherwise scan in person. The 40-bit residual is gone, so the
   procedure does not need to be in-person only.
9. Transition: until SEC.M6 ships, a holder on an older app sees a 10-hex code that
   never matches the new console. That is the safe failure (refuse). Say so in the PR
   body and the runbook note.

## Needs maintainer decision

The first deliverable is two dated Clarifications plus the rewritten spec. The session
opens the PR as a **draft** containing only those, then **STOPS**:
- `docs/adr/0016-…`: **`## Clarification (<date>) — the ceremony fingerprint
  commits to the whole request and is 80 bits`**. It supersedes the fingerprint
  paragraph of the 2026-09-17 Clarification (`:198-209`): pre-decisions 1–2 and 8,
  "it binds the target address as well as the ephemeral key", the 2^80 bound, and that
  RRN-A-001 recommendation 3 (co-acknowledgement or an announced delay) stays open
  for its own ADR.
- `docs/adr/0024-…`: **`## Clarification (<date>) — the console fingerprint is the
  ceremony fingerprint`**. The "short ceremony fingerprint" of Decision step 1
  (`:198-208`) is the ADR-0016 fingerprint computed from the request the console
  publishes. A separate console algorithm is not permitted, because the holder's
  device can only show the ceremony fingerprint.
- `docs/spec/vmk-boot-ceremony.md`: rewrite it as "Ceremony fingerprint (ADR-0016,
  ADR-0024)", with inputs, algorithm, and vectors. The vector values are filled in
  after ratification from the implementation, and the draft says `TBD`.
- **Ask the maintainer:** (1) the construction and length (16 Crockford chars, 80
  bits, over canonical request bytes); (2) relayed ceremonies kept with a full
  read-back (recommended) versus in-person scanning only. A ratification that
  differs overrides pre-decisions 1 and 8.

## Read first

- ADR-0016 Clarification (`docs/adr/0016-station-backup-and-key-recovery.md:150-209`);
  ADR-0024 boot ceremony (`docs/adr/0024-station-at-rest-encryption-key-ceremony.md:191-224`,
  `:284-296`); `docs/spec/vmk-boot-ceremony.md`; August audit RRN-A-001
  (`docs/security/audit-2026-08.md:77-138`).
- `crates/rrn-identity/src/recovery/ceremony.rs:24-70`, `:228-240`, tests `:399-462`;
  `crates/rrn-station/src/storage/vmk.rs:295-376`, `:540-580`;
  `crates/rrn-station/src/recovery.rs:230-240`, test `:556-572`;
  `crates/rrn-station/src/main.rs:322-400`, `:640-655`; `crates/rrn-cli/src/wallet.rs:636-650`;
  `crates/rrn-mobile-ffi/src/recovery.rs:212-277`; `tests/it/recovery_ceremony.rs`.
- Mobile (read only): `src/screens/main/HelpRecover.tsx:205-231`,
  `src/screens/onboarding/RecoverFromCircle.tsx:354-374`,
  `__tests__/HelpRecoverScreen.test.tsx`; mobile audit RRN-M-017.

## Design (implement exactly, after ratification)

### Step 1 — `human_code` and the new `fingerprint`
Rewrite `fingerprint` and its doc comment (`ceremony.rs:48-68`), and the module doc
(`:26-32`). Check: `cargo test -p rrn-identity recovery`.
### Step 2 — VMK console and CLI copy
Implement pre-decisions 4 and 6. Check: `cargo test -p rrn-station --lib vmk recovery`,
`cargo build -p rrn-cli`.
### Step 3 — fixture, FFI comments, spec values
Run `RRN_REGEN=1 cargo test -p rrn-mobile-ffi --test it recovery_ceremony`, then
re-run without it. Copy the VMK vector's value into the spec and into the new vmk
test.

## Tests (must exist and pass)

- `vmk::console_fingerprint_equals_the_holder_fingerprint`: the RRN-A-030 regression.
  `begin_unlock` on a descriptor, then decode its `rrnrecover-req:` QR with
  `RecoveryRequest::from_bytes`. The returned console fingerprint must equal
  `ceremony::fingerprint(&request)`. On main this fails: `B523J-…` vs `xxxxx-xxxxx`
  hex.
- `ceremony::fingerprint_binds_the_target_address`: the RRN-A-029 regression and the
  inverse of the assertion at `:421-423`. Same recovery key with a different target
  gives a different code.
- `ceremony::fingerprint_is_80_bits_crockford_4x4`: a 19-char shape, alphabet check,
  stable across calls (replaces `fingerprint_is_stable_and_well_formed`).
- `ceremony::fingerprint_differs_per_ephemeral_key` (kept).
- `vmk::fingerprint_pinned_spec_vector`: seeds `[1;32]`/`[2;32]` give the value
  written in the spec and the fixture's `vmk-spec-vector`.
- `recovery::restore_session_exposes_a_matching_fingerprint` (`recovery.rs:556`):
  update the shape assertions to 4×4 Crockford.
- `fingerprint_fixture_is_stable_across_platforms`: covers the new schema;
  `parse_recovery_request(request_hex)` returns each vector's fingerprint, including
  the VMK vector.
- `human_code::{render_takes_leading_bits_big_endian, normalize_accepts_aliases_and_hyphens}`
  (skip them if SEC.11 already added them).

## Docs

- `docs/threat-model.md` `:761-770`: replace the fingerprint description with
  "`blake3("rrn.ceremony.fingerprint.v2" ‖ canonical request)`, 80 bits rendered
  `XXXX-XXXX-XXXX-XXXX`, binding the ephemeral key and the target address; a key
  search for a colliding code costs ~2^80". Keep the normative procedure and add the
  read-back rule for relayed ceremonies.
- In `:3961-3968`, `ceremony_fingerprint` becomes "the ceremony fingerprint (the same
  function every holder's device shows)". Delete "and on a mobile client that
  reproduces the pinned algorithm" from the residual.
- `docs/security/phase-2-redteam.md:103` "Phish the unlock ceremony": name
  `ceremony::fingerprint`, and set Expected to "a forged ceremony shows a different
  80-bit fingerprint; a legitimate one matches the holder's screen".
- `docs/community-setup.md:553-559` and `:642-652`: "short console fingerprint"
  becomes "a 16-character fingerprint (`XXXX-XXXX-XXXX-XXXX`)". Read all four groups.
  Add one sentence: a holder whose app shows a shorter code must update the app
  before responding.
- `README.md:268` spec row: "the ceremony fingerprint".
- `docs/security/audit-2026-10.md`: add **Update (<date>, PR #N)** under RRN-A-029 and
  RRN-A-030. Cover the unified 80-bit construction over the whole request, the console
  using it, the fixture regenerated, the ADR-0016/0024 Clarifications, and SEC.M6 as
  the phone half.

## Acceptance

- Draft stage: the diff touches only the two ADRs and the spec.
- After ratification: the gate is green. `git grep -n "ceremony_fingerprint\|rrn.recovery.fingerprint\"" -- crates docs ':!docs/security'`
  returns nothing. `cargo test -p rrn-mobile-ffi --test it recovery_ceremony` passes
  without `RRN_REGEN`. The only fixture change in `git status` is
  `recovery_fingerprint.json`.
- The PR body's mobile handoff names the fixture path, its new schema, the 19-char
  display width (HelpRecover's 24pt/letterSpacing 2 style may need wrapping), and the
  transition note (pre-decision 9).

## Out of scope

- RRN-A-001 recommendation 3 (co-acknowledgement or an announced delay): not
  assigned; it needs its own ADR. Shard-payload authentication and holder-address
  checks (RRN-A-050, RRN-M-019): SEC.24 / SEC.M6. The pairing code: SEC.11. A
  pre-unlock LAN endpoint: not built, and not added here.

## Reviewer prompt must include

1. Every ceremony requester (station unlock, vmk refresh, station recovery restore,
   `rrn wallet recover`, FFI `RecoverySession`) and every holder path
   (`parse_recovery_request`) reaches the single `ceremony::fingerprint`, and no
   second algorithm remains.
2. The hash input is the canonical request bytes under the v2 tag. A changed target
   address changes the code. The render takes 80 leading bits with no modulo bias.
3. The fixture's VMK vector equals the spec's value and the vmk test's pinned value.
4. ADRs are appended to, not edited, and the 2026-09-17 Clarification text is
   untouched.
5. No ticket id or model name appears anywhere in the diff, and no finding id appears
   in source or comments. ADR text may cite finding ids, as the 2026-09-17
   Clarification already does.
