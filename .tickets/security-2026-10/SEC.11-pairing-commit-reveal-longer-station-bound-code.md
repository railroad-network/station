# SEC.11 — Pairing handshake: commitment, longer code, station-bound request

**Repo:** station
**Fixes:** RRN-A-023 (Medium) — the station half of RRN-M-001 / RRN-M-016 (code half).
**Crates / paths:** `rrn-identity` (new `src/pairing.rs`, new `src/human_code.rs`),
`rrn-station` (`src/pairing.rs`, `src/paired.rs`, `src/core.rs`, `src/mobile_server.rs`,
`src/channel_client.rs`, `src/main.rs`), `rrn-cli` (`src/wallet.rs`), `rrn-mobile-ffi`
(`src/lib.rs`, `src/rrn_mobile_ffi.udl`), `docs/adr/0008-…`, new `docs/spec/pairing.md`.
**Depends on:** SEC.1 merged (strict `unhex`, saturating skew arithmetic in the pair path).
**Needs maintainer decision — ADR-0008 Clarification; the session drafts it and STOPS.**
**Branch:** `fix/pairing-commit-reveal`
**PR title:** `fix(pairing): commit-then-reveal handshake with a longer, station-bound code`

> **Provenance.** Traced by reading at `791db58`. `paired::confirmation_code`
> (`paired.rs:161-168`) is the first 8 hex chars (32 bits) of
> `blake3(tag ‖ station_pk ‖ mobile_pk)` — static public inputs, no fresh randomness,
> no commitment — and the signed request (`pairing.rs:117-124`) does not name the
> station. A LAN party who sees one key can grind ~2^32 keys offline for a colliding
> code: as a man-in-the-middle, or by planting a second pending row with the victim's
> code that the operator then confirms by address (`m_pair_confirm`, `core.rs:6664`,
> takes only an address). The threat model and red-team checklist claim the comparison
> "catches" a MITM; it does not against a searcher. **Wire change**, consumed by
> **SEC.M5**; `rrn wallet pair` changes in this PR.

## Goal

Pairing is a two-round commit-then-reveal handshake. Each side's 32-byte nonce is
fixed before it sees the other's, so a key search gains nothing and an online attacker
matches the code with probability 2^-50 per attempt. The code is 10 Crockford-base32
characters (`XXXXX-XXXXX`, 50 bits). The request that creates an operator row is
signed over the station's key. The operator confirms by typing the code, which the
station checks against its own. The v1 `/pair` route is retired. Existing pairings and
the `/rpc` channel are unchanged (SEC.12 changes the channel).

## Pre-decisions (maintainer-recorded; implement as written once ratified)

1. **Transcript** (all byte strings; tags are ASCII; `‖` = concatenation; keys 32 B,
   nonces 32 B, `requested_at` i64 big-endian), in `rrn_identity::pairing`:
   - `commitment = blake3("rrn-pair-commit-v2" ‖ mobile_pk ‖ mobile_nonce)`
   - start, signed by the mobile: `"rrn-pair-start-v2" ‖ mobile_pk ‖ commitment ‖ requested_at`
   - offer, signed by the station: `"rrn-pair-offer-v2" ‖ station_pk ‖ mobile_pk ‖ commitment ‖ station_nonce`
   - finish, signed by the mobile: `"rrn-pair-finish-v2" ‖ station_pk ‖ mobile_pk ‖ commitment ‖ station_nonce ‖ mobile_nonce`
   - `code = human_code::render(blake3("rrn-pair-code-v2" ‖ station_pk ‖ mobile_pk ‖ mobile_nonce ‖ station_nonce), 10, 5)`
   - `pub fn fresh_nonce() -> [u8; 32]` (`OsRng.fill_bytes`, as in `sealed.rs:178`).
   The start names no station (a phone reached by typed IP knows none yet); the
   finish is the station-bound request. The client checks the offer's
   `station_address` against what it expected (the wallet's pin; the phone's TXT
   claim when present, SEC.M4/M5).
2. **`rrn_identity::human_code`** (shared with SEC.14; if SEC.14 merged first and
   created it, reuse it unchanged): `ALPHABET = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ"`
   (Crockford); `render(digest: &[u8; 32], chars: usize, group: usize) -> String`
   takes the first `chars*5` bits big-endian (clamped to 51 chars), joined with `-`
   every `group` chars; `normalize(input: &str) -> String` uppercases and drops
   `-`/whitespace, maps `O→0`, `I`/`L→1`.
3. **Routes and JSON** (`mobile_server.rs`, small default body limit):
   - `POST /pair/start` `{"v":2,"mobile_address","commitment"(hex64),"requested_at","signature"(hex128)}`
     → 200 `{"station_address","station_nonce"(hex64),"signature"(hex128)}`.
   - `POST /pair/finish` `{"v":2,"mobile_address","station_address","mobile_nonce"(hex64),"signature"}`
     → 200 `{"status":"awaiting-operator"}`. Unsigned on purpose: the human comparison
     is the check, and the station never sends the code.
   - `POST /pair` → **410** with body `pairing protocol v1 is retired; update the app`.
     No v1 compatibility: if v1 still worked, an attacker would just use v1.
4. **Pending state** replaces `PendingPair {mobile_address, sas, received_at}`
   (`pairing.rs:49-57`, map `core.rs:640`): keyed by mobile address,
   `stage: AwaitingReveal { mobile_pk, commitment, station_nonce } | AwaitingOperator { code }`,
   `received_at` (reset at reveal). `PENDING_TTL_SECS` (300) applies to both stages.
   A start for an address replaces its session, except when the new commitment
   equals the current one: then `AwaitingReveal` returns the same offer (idempotent)
   and `AwaitingOperator` gets `PairError::Replay`. `pair_list_pending` shows only
   `AwaitingOperator` rows as `{address, code, age_secs}` (the key `sas` is removed).
5. **`PairError`** (`pairing.rs:85-113`) gains `WrongStation` ("request names a
   different station"), `NoSession` ("no pairing in progress for this address; start
   again"), `CommitmentMismatch` ("revealed nonce does not open the commitment"),
   `Replay` ("pairing request already used"), `Retired` (the 410 text). All map to
   400 except `Retired` (410) and `Unavailable` (503). Remove `BadToken`, the v1
   `token` field, `request_signed_bytes`, `response_signed_bytes`, and
   `paired::confirmation_code` plus `SAS_TAG`.
6. **Operator confirm requires the code.** `pair_confirm` params become
   `{address, code}`. The match is on `human_code::normalize`d strings. A mismatch
   is `invalid_params("the code does not match the pending request from {address};
   compare again")` and leaves the session in place. CLI: `station pair-mobile
   <address> --code <CODE>`, where `--code` is required with an address
   (`main.rs:49-55`, `509-535`). Listing with no address is unchanged except the
   column header says `code`.
7. **`rrn wallet pair`** (`wallet.rs:882-906`, `channel_client.rs:144-190`):
   `ChannelClient::pair` runs both rounds. It returns
   `PairOutcome { station_address, code }`, checks `station_address` against the pin
   **before** verifying the offer signature (keeps ADR-0028 §5's order and
   `StationMismatch`), and replaces `random_token` with `fresh_nonce`. Text output:
   `code: XXXXX-XXXXX` and `have the operator run: station pair-mobile <addr> --code XXXXX-XXXXX`.
   JSON key `sas` becomes `code`.
8. **FFI** (so the phone does not reimplement the layouts or the renderer). Namespace
   functions in the UDL, each `[Throws=CryptoError]` (`WrongLength`) on a bad length:
   `bytes pairing_nonce()`, `bytes pairing_commitment(bytes mobile_pk, bytes mobile_nonce)`,
   `bytes pairing_start_signed_bytes(bytes mobile_pk, bytes commitment, i64 requested_at)`,
   `bytes pairing_offer_signed_bytes(bytes station_pk, bytes mobile_pk, bytes commitment, bytes station_nonce)`,
   `bytes pairing_finish_signed_bytes(bytes station_pk, bytes mobile_pk, bytes commitment, bytes station_nonce, bytes mobile_nonce)`,
   `string pairing_code(bytes station_pk, bytes mobile_pk, bytes mobile_nonce, bytes station_nonce)`.
   Each wraps `rrn_identity::pairing`; `pairing_nonce` is not fixture-tested.
9. **Fixtures (bold — wire change, consumed by SEC.M5):** delete
   `crates/rrn-station/tests/fixtures/cross_platform_pairing.json` and
   `tests/it/cross_platform_pairing.rs`, because the v1 layouts are gone. Add
   `crates/rrn-identity/tests/fixtures/cross_platform_pairing_v2.json`, generated by
   `crates/rrn-identity/tests/it/cross_platform_pairing_v2.rs` (`RRN_REGEN=1`,
   blake3-derived seeds and nonces): one full handshake (seeds, pks, addresses,
   nonces, commitment, all three signed-byte strings and signatures, code) plus
   `code_vectors` (including the swapped-key case) and start-layout vectors with
   `requested_at` ∈ {0, 1, −1, 2^53−1}. Register the module in the existing
   `crates/rrn-identity/tests/it/main.rs`, and add a fixture section to
   `crates/rrn-identity/tests/fixtures/README.md` with the regen and copy commands
   (mobile path `__tests__/fixtures/cross_platform_pairing_v2.json`).
10. Pending-table size and per-caller rate bounds stay with SEC.20 (RRN-A-039). The
    re-confirm nonce reset goes to SEC.12.

## Needs maintainer decision

The session's first deliverable is a dated **`## Clarification (<date>) — pairing
commits before it reveals; channel replies are bound to their request`** appended to
`docs/adr/0008-mobile-station-transport.md`. It does not edit the body. The session
opens the PR as a **draft** with only that text and `docs/spec/pairing.md`, then
**STOPS**. The text must state:
- **Part A (this ticket):** the confirmation code still authenticates the two static
  keys. It now also commits to one fresh nonce per side, revealed only after the other
  side's nonce is fixed (pre-decisions 1–3). Give the length (50 bits) and the online
  bound (2^-50 per operator-confirmed attempt). The finish is signed over the station
  key. The operator confirms by code. v1 is retired with no compatibility window, and
  existing pairings are unaffected. ADR-0008 Consequences' "8-hex confirmation code
  from the two static keys" and ADR-0028 §5's "`/pair` route" read as `/pair/start`
  + `/pair/finish`.
- **Part B (implemented by SEC.12, ratified here so SEC.12 needs no second stop):**
  a v2 channel reply carries the requesting member's key and
  `blake3("rrn-channel-request-v2" ‖ request payload)`. The station signs
  `"rrn-channel-resp-v2" ‖ reply JSON`. A v1 request still gets a v1 reply until the
  app that consumes v2 ships. The station never lowers a member's nonce high-water
  mark on re-pair or unpair, and clients send `max(last + 1, unix_millis)`.
- **Ask the maintainer:** is this a Clarification (recommended: it narrows how the
  code is derived, persists nothing new, and pairing still binds only static keys),
  or a new ADR at the next free number that supersedes ADR-0008's pairing paragraph?
  Implement nothing until the maintainer ratifies it in the PR. A ratification that
  changes a pre-decision overrides that pre-decision.

## Read first

- ADR-0008 Decision + Consequences (`docs/adr/0008-mobile-station-transport.md:54-150`);
  ADR-0028 §5 (`docs/adr/0028-non-mobile-member-wallet.md:217-232`); ADR-0007.
- `rrn-station/src/pairing.rs` (whole), `paired.rs:148-168`, `core.rs:205-213`
  (`Command::PairRequest`), `:550` (`CoreHandle::pair_request`), `:917` (dispatch),
  `:640`, `:5453-5500` (`do_pair_request`), `:6638-6686` (`prune_pending`,
  `m_pair_list_pending`, `m_pair_confirm`), `:1047-1048`, `mobile_server.rs:48-104`.
- `channel_client.rs:136-190`, `:350-356`; `rrn-cli/src/wallet.rs:882-906`;
  `rrn-cli/tests/it/wallet_e2e.rs:~191`; `scripts/demo-phase-2-wallet.sh:118-122`;
  `docs/lora-field-acceptance-runbook.md:211-213`.
- Tests to adapt: `rrn-station/tests/it/pairing.rs` (`signed_request`, the two
  tests), `rpc_channel.rs:117-135` (`pair_mobile`), `cross_platform_pairing.rs`.
- Mobile (read only): `mobile/src/network/Pairing.ts`, `src/screens/join/Pair.tsx:240-265`,
  `__tests__/pairingCrossPlatform.test.ts`; mobile audit RRN-M-016.

## Design (implement exactly, after ratification)

### Step 1 — `rrn_identity::human_code` and `rrn_identity::pairing`
These are pure functions plus `fresh_nonce`, with unit tests and the new fixture
generator. Check: `cargo test -p rrn-identity`.
### Step 2 — station wire types and core
In `pairing.rs`, add the v2 JSON structs and their `verify` helpers, and remove v1.
In core, replace `Command::PairRequest`/`pair_request` with `PairStart`/`PairFinish`
(`pair_start`/`pair_finish`) and implement pre-decisions 4–6. Keep SEC.1's saturating
skew check on `requested_at`. Check: `cargo test -p rrn-station --lib`.
### Step 3 — routes, CLI, wallet, FFI
Add the routes and the 410 handler. Make `pair-mobile --code` required. Update
`ChannelClient::pair` and `cmd_pair`, the demo script, and the LoRa runbook commands.
Add the FFI functions and regenerate nothing on mobile. Check:
`cargo test -p rrn-cli --test it wallet_e2e`, `cargo test -p rrn-mobile-ffi`,
`./scripts/demo-phase-2-wallet.sh`.

## Tests (must exist and pass)

- `pairing::the_code_changes_per_session_for_the_same_keys` (rrn-identity unit) —
  this is the RRN-A-023 regression. With fixed keys, two sessions with different nonces
  give different codes. Run against v1 `confirmation_code`, the same key pair always
  gave the same code.
- `pairing::code_is_50_bits_crockford_grouped` and `human_code::normalize_accepts_aliases_and_hyphens`.
- `cross_platform_pairing_v2_fixture_is_stable` (rrn-identity `it`) checks that the
  generator output equals the committed file. `ffi_pairing_reproduces_the_v2_fixture`
  (new `crates/rrn-mobile-ffi/tests/it/pairing_v2.rs`, reading
  `../rrn-identity/tests/fixtures/cross_platform_pairing_v2.json`) checks that every
  FFI function reproduces its vector byte-for-byte.
- In `rrn-station/tests/it/pairing.rs` (rewritten), each test runs against a real station:
  `v2_pairing_happy_path_confirm_by_code_and_revocation`,
  `legacy_pair_route_is_retired` (410),
  `a_finish_that_does_not_open_the_commitment_is_refused` (`CommitmentMismatch`),
  `a_finish_signed_for_another_station_is_refused` (`WrongStation`),
  `a_finish_without_a_start_is_refused` (`NoSession`),
  `a_replayed_start_does_not_replace_a_revealed_session` (`Replay`; the row survives),
  `pair_confirm_with_the_wrong_code_is_refused_and_keeps_the_row`.
- `rpc_channel.rs::pair_mobile` goes through `ChannelClient::pair` plus
  `pair_confirm {address, code}`, and every existing channel test stays green.
- `wallet_e2e`: `rrn wallet pair` prints a `code`, and the confirm uses it.

## Docs

- New `docs/spec/pairing.md`: routes, JSON, layouts, code rendering, errors, the
  fixture path. Add it to the spec row of `README.md:268`.
- `docs/threat-model.md` "Pairing-time TOFU" (`:3194-3203`): replace the mitigation
  with: "a commit-then-reveal handshake: each side's fresh 32-byte nonce is fixed
  before it sees the other's, and the 10-character (50-bit) code is derived from both
  static keys and both nonces, so a key search cannot target it and an online
  attacker matches with probability 2^-50 per operator-confirmed attempt. The request
  that creates the operator's row is signed over the station's key, and the operator
  confirms by typing the code, which the station checks." *Residual:* skipping the
  comparison; the pending-table bound (SEC.20).
- `docs/security/phase-2-redteam.md:125` "Impersonate the station on the LAN":
  Expected → "Refused: the commit-then-reveal code differs (50 bits, not searchable)".
- `docs/community-setup.md` §2.3 (`:275-300`), the wallet lines (`:330-334`), the
  appendix (`:1158-1159`): replace "8-character code" with "10-character code
  (`XXXXX-XXXXX`)", and the confirm command with `station pair-mobile <addr> --code <code>`.
- `docs/security/audit-2026-10.md`: under RRN-A-023, add **Update (<date>, PR #N)**
  naming the ADR-0008 Clarification, the handshake, the code length, the operator
  code check, and v1 retirement; SEC.M5 is the phone half.
- PR body: say that the site's generated `station`/`rrn` command pages need
  `scripts/gen-reference.sh` re-run in the docs-site repo (human; not this PR).

## Acceptance

- Draft stage: the PR diff touches only `docs/adr/0008-…` and `docs/spec/pairing.md`.
- After ratification: the gate is green. `git grep -n "confirmation_code\|rrn-pair-req-v1\|SAS_TAG" -- crates`
  is empty. `curl -s -o /dev/null -w '%{http_code}' -XPOST localhost:7500/pair` → `410`.
  `cargo test -p rrn-identity --test it cross_platform_pairing_v2` passes without
  `RRN_REGEN`.
- The PR body's mobile handoff names the fixture path, the six FFI functions, the
  routes, and the error strings for SEC.M5.

## Out of scope

- Channel reply binding and nonce continuity: SEC.12. Pending-table caps and per-caller
  rate: SEC.20. Discovery host replacement and showing the phone's own address: SEC.M4
  and SEC.M5. Ceremony fingerprints: SEC.14 (it shares only `human_code`). August
  RRN-A-001 recommendation 3 does not belong here (recovery, not pairing).

## Reviewer prompt must include

1. Neither side can choose its nonce after seeing the other's: the commitment is
   checked before the code exists, the offer signature covers the commitment, and
   the finish signature covers the station key, both nonces, and the commitment.
2. The station never sends the code, and `pair_confirm` refuses a wrong code and
   leaves the row.
3. `/pair` answers 410 and no v1 layout or `token` remains. Already-paired devices
   still authenticate on `/rpc`.
4. A replayed start cannot evict a revealed session, and the TTL applies to both stages.
5. The FFI functions reproduce the fixture byte-for-byte. No ticket id, finding id,
   or model name is in source.
