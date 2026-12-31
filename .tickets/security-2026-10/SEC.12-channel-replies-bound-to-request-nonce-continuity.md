# SEC.12 — Channel responses bound to recipient and request; nonce continuity across re-pair

**Repo:** station
**Fixes:** RRN-A-024 (Medium; supersedes RRN-A-010); RRN-A-039 (Low — the re-confirm
nonce reset part only; SEC.20 deferred it here because it is the same mechanism).
Station half of RRN-M-018.
**Crates / paths:** `rrn-station` (`src/rpc_envelope.rs`, `src/core.rs`,
`src/mobile_server.rs`, `src/paired.rs`, `src/channel_client.rs`), `rrn-cli`
(`src/wallet.rs`), new `crates/rrn-station/tests/it/cross_platform_channel.rs` + fixture.
**Depends on:** SEC.11 merged, **including the ratified ADR-0008 Clarification Part B**
(reply binding, v1 transition, nonce rule). If Part B was struck or changed at
ratification, STOP: draft the changed rule as a second dated Clarification, open the
PR as a draft, and wait. Otherwise no maintainer decision is needed.
**Branch:** `fix/channel-reply-binding`
**PR title:** `fix(channel): bind replies to their request and recipient; keep the nonce high-water across re-pairing`

> **Provenance.** Traced by reading at `791db58`. The station signs
> `{v, nonce, result|error}` (`rpc_envelope.rs:183-194`, `:267-271`): no member, no
> method, no request. `PairedMobiles::add` (`paired.rs:101-112`) resets `last_nonce`
> to 0 on every pairing, including a re-confirm of an already-paired address. Nonces
> are small integers that start at 1. Reply frames are signed and then sealed, and
> anyone can re-seal a signed frame to any member's public key. So a paired member on
> the LAN (the transport is plain HTTP) can answer a victim's request with a reply the
> station signed for someone else at the same nonce, or replay a reply recorded before
> the victim re-paired or restored. The phone (`StationClient.ts:981-1026`) and
> `rrn wallet` (`channel_client.rs:238-244`) then report a payment or dispute as
> submitted when the station never saw it. **Wire change**, consumed by **SEC.M5**.

## Goal

A v2 reply verifies only as the answer to the exact request it was issued for, from
the member it was issued to, on `/rpc` and `/subscribe` alike. A member's nonce
high-water mark never decreases on the station. Clients choose nonces that stay above
any previous high-water mark after a restore or re-pair, with no new round-trip.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Request version.** `ENVELOPE_VERSION` (`rpc_envelope.rs:42`) is split into
   `ENVELOPE_V1 = 1` and `ENVELOPE_V2 = 2`. `RequestEnvelope` gains `v: u64`. `From`
   writes it, and `TryFrom` accepts 1 or 2 and refuses anything else
   (`UnsupportedVersion`, which is already mapped to 400). All other v2 request fields
   are identical to v1.
2. **Request hash.** `pub const REQUEST_HASH_TAG: &[u8] = b"rrn-channel-request-v2";`
   `pub fn request_hash(payload: &[u8]) -> [u8; 32] = blake3(TAG ‖ payload)`, computed
   over the **exact payload bytes received**, which `parse_signed_request` already
   slices (`:250`). `parse_signed_request` returns `AuthenticatedRequest { envelope,
   request_hash }`, and `authenticate_envelope` (`core.rs:5528`) passes it on.
3. **v2 reply.** `ResponseEnvelope` gains `#[serde(default, skip_serializing_if =
   "Option::is_none")] recipient: Option<String>` (hex of the member's 32-byte key)
   and `request_hash: Option<String>` (hex). Both are set exactly when the request was
   v2, and `v` echoes the request version. For v2 the station signs
   `b"rrn-channel-resp-v2" ‖ json_bytes`, which domain-separates the station's raw
   JSON signatures from every other station signature. For v1 it signs the bare JSON
   as today. The frame stays `len ‖ json ‖ sig`, and the JSON bytes on the wire are
   exactly the bytes that follow the tag in the signed message.
   `frame_signed_response(&ResponseEnvelope, &Keypair)` picks the form from `v`. The
   constructors become
   `ResponseEnvelope::ok(binding: &ReplyBinding, result)` / `err(binding, code, msg)`,
   where `ReplyBinding { v, nonce, recipient: PublicKey, request_hash: [u8; 32] }` is
   built once in `authenticate_envelope`.
4. **Every reply path uses the binding.** That covers `do_rpc_request` /
   `dispatch_channel_call` (`core.rs:5508-5520`, `:5644-5649`), `do_subscribe`, and
   `seal_subscribe_reply` (`:5569-5638`). `SubscribeOutcome::Waiting` (`:301-315`)
   replaces `nonce: u64` with `binding: ReplyBinding`, and the binding is threaded
   through `CoreHandle::poll_events` (`:587`), `Command::CollectEvents` (`:233`,
   `:926`), `do_collect_events` (`:5600`), and the long-poll edge
   (`mobile_server.rs:128-182`). A heartbeat reply is bound like any other.
5. **v1 transition.** A v1 request gets a v1 reply (unbound, untagged), so phones that
   have not taken SEC.M5 keep working. The first v1 request per signer per process
   logs `tracing::warn!(signer = %addr, "legacy unbound channel envelope (v1)")`. A
   v2 client never accepts a v1 reply, and the request's `v` is inside the member's
   signature, so nobody can downgrade a v2 client. Removing v1 is a follow-up once
   SEC.M5 ships. Record it as a threat-model residual.
6. **Nonce continuity, station side** (`paired.rs`). `PairedMobiles` gains
   `retired: BTreeMap<String, u64>`, persisted as `#[serde(default)] retired_nonces:
   Vec<RetiredNonce { address, last_nonce }>` in `paired_mobiles.json`. Files written
   before this change still parse. `remove` moves the high-water mark into `retired`.
   `add` sets `last_nonce = max(existing entry's last_nonce, retired.remove(addr))`
   and never resets it to 0. No cap: entries are added only by operator `unpair`.
   Update the doc comments at `:34-38` and `:107-108`.
7. **Nonce continuity, client side.** The next transport nonce is
   `max(last_used.saturating_add(1), unix_millis)`, persisted before use as now.
   `rrn wallet`: `next_transport_nonce` (`wallet.rs:812-816`) takes the clock (add a
   `now_millis()` beside `now()` at `:1934`). Phone: SEC.M5 (`stationNonce.ts:91-102`;
   ~1.8e12 is below `Number.MAX_SAFE_INTEGER`). The station does not police the
   rule; it only keeps "strictly greater" (`accept_nonce`, `paired.rs:120-128`). This
   matches SEC.M7's decision that unpairing does **not** clear the phone's counter:
   the counter stays monotonic across unpair and re-pair, so the station keeping its
   mark is consistent with it. The time floor covers the cases where the counter is
   lost (restore from export, circle recovery, factory reset, a restored
   `rrn wallet` directory): such a device jumps above the station's mark on its first
   request. An app older than SEC.M5/SEC.M7, which clears its counter on unpair,
   recovers once it has burned past the retained mark. Say so in the mobile handoff.
8. **Client checks** (`channel_client.rs:201-285`). `call` builds v2 requests and keeps
   the payload bytes. The verification moves into
   `fn verify_reply(&self, member: &Keypair, sealed: &[u8], sent: &SentRequest) ->
   Result<ResponseEnvelope, ChannelClientError>`, where `SentRequest { nonce,
   request_hash }`. It checks, in this order: the seal opens; the signature over
   `TAG ‖ payload`; `v == 2`; `nonce`; `recipient == member` key; `request_hash`. New
   variant `ChannelClientError::RequestMismatch` ("station reply does not answer this
   request"), used for a recipient or hash mismatch, a missing field, or a v1 reply.
9. **Fixture (bold — wire change, consumed by SEC.M5):**
   `crates/rrn-station/tests/fixtures/cross_platform_channel.json`, generated by
   `tests/it/cross_platform_channel.rs` (`RRN_REGEN=1`, blake3-derived seeds). It
   carries: the member/station seeds and pks; one v2 request (fields, canonical payload
   hex, member signature, `request_hash`); an `ok` and an `err` v2 reply (JSON bytes
   hex, the signed message hex, station signature, the sealed-frame layout); and one
   negative vector, a reply bound to a different `request_hash`. Register it in
   `tests/it/main.rs`. Add a section to the fixture README if one exists, otherwise to
   the generator's module doc, with the copy command to
   `../mobile/__tests__/fixtures/cross_platform_channel.json`.
10. **No refusal slug and no ADR edit.** ADR-0008 Clarification Part B (SEC.11) is the
    record. This ticket implements it.

## Read first

- ADR-0008 Decision bullets on replay (`docs/adr/0008-mobile-station-transport.md:72-80`)
  and its Clarification (added by SEC.11), Part B.
- `rrn-station/src/rpc_envelope.rs` (whole), `core.rs:5500-5650`, `:295-315`,
  `:580-605`, `:920-935`, `mobile_server.rs:120-197`, `paired.rs` (whole; the test
  `repairing_resets_the_nonce_window` at `:253-261` asserts the behavior this ticket
  removes), `channel_client.rs` (whole), `rrn-cli/src/wallet.rs:804-816`.
- `rrn-station/tests/it/rpc_channel.rs` (`sealed_request` `:138`, `open_reply` `:164`).
  These helpers must build v2 requests and check the binding.
- Mobile (read only): `src/network/StationClient.ts:42-43`, `:912-928`, `:981-1026`;
  `src/network/stationNonce.ts`; mobile audit RRN-M-018.

## Design (implement exactly)

### Step 1 — envelope types (`rpc_envelope.rs`)
Implement pre-decisions 1–3 with unit tests. Check: `cargo test -p rrn-station --lib rpc_envelope`.
### Step 2 — core and edge
Implement pre-decision 4: build `ReplyBinding` in `authenticate_envelope` and thread
it through. Add the v1 deprecation log. Check: `cargo test -p rrn-station --lib` and
`--test it rpc_channel`.
### Step 3 — nonce continuity (`paired.rs`, wallet)
Implement pre-decisions 6–7. Check: `cargo test -p rrn-station --lib paired`,
`cargo test -p rrn-cli --test it wallet_e2e`.
### Step 4 — client verification and fixture
Implement pre-decisions 8–9. Check: `cargo test -p rrn-station --test it cross_platform_channel`.

## Tests (must exist and pass)

- `channel_client::a_reply_for_another_members_request_is_refused`: this is the
  RRN-A-024 regression. A station-signed reply for member A at nonce 1, opened by A
  and re-sealed to B, fails B's `verify_reply` for B's nonce-1 request with
  `RequestMismatch`. The PR body records that main's `open_reply` plus nonce check
  accepts the same bytes.
- `channel_client::a_reply_recorded_before_a_re_pair_is_refused`: same member and
  nonce, different timestamp, so a different `request_hash` → `RequestMismatch`.
- `channel_client::a_v1_reply_is_refused_by_a_v2_client` and
  `…_a_reply_signed_without_the_tag_is_refused`.
- `rpc_envelope::v2_reply_signs_the_tagged_json_and_echoes_the_binding`;
  `rpc_envelope::v1_request_gets_an_unbound_v1_reply`;
  `rpc_envelope::unknown_request_version_is_unsupported`.
- `paired::repairing_keeps_the_nonce_window` (replaces `repairing_resets_the_nonce_window`);
  `paired::unpair_then_pair_keeps_the_retired_mark`;
  `paired::old_file_without_retired_nonces_parses`.
- `rpc_channel::a_request_below_the_mark_after_re_pairing_is_a_replay`: against a real
  station, pair, call at nonce 5, unpair, re-pair (v2 handshake + confirm by code),
  then nonce 3 → 401 `stale or replayed nonce`. On main this request was accepted.
- `rpc_channel::subscribe_replies_carry_the_binding`: both an immediate reply and a
  heartbeat verify through `verify_reply` for their own request only.
- `cross_platform_channel_fixture_is_stable` (no `RRN_REGEN`).

## Docs

- `docs/threat-model.md` "Mobile–station transport" (`:3120`):
  - In "Station impersonation" (`:3158-3165`), add: "Since envelope v2 the station's
    signed reply carries the requesting member's key and a hash of the exact request
    bytes, under a domain tag, so a reply recorded for one request (another member's,
    or the same member's before a re-pair or restore) never verifies as the answer
    to another."
  - In "Replay" (`:3145-3157`), add: "The station never lowers a member's nonce
    high-water mark, across re-pairing or unpairing, and clients send
    `max(last + 1, unix milliseconds)`, so a restored device resumes above it."
    *Residual:* "v1 (unbound) replies are still issued to clients that send v1
    requests, until the updated app ships; only those clients are exposed."
- `docs/security/phase-2-redteam.md`: add a row **Replay a recorded reply** (attack:
  re-seal a reply signed for another member or for an earlier pairing; expected:
  refused, the reply's request hash or recipient does not match; test: the two
  `channel_client` tests above).
- `docs/security/audit-2026-10.md`: under RRN-A-024, add **Update (<date>, PR #N)**:
  reply binding (v2), nonce high-water retention, the client rule, the v1 transition
  residual, SEC.M5 as the phone half. Under RRN-A-039, add a one-line Update: the
  re-confirm nonce reset is closed by this PR, and the other clauses remain open
  (SEC.20).

## Acceptance

- The gate is green. `git grep -n "last_nonce: 0" crates/rrn-station/src/paired.rs`
  returns only the struct default or a test, and no reset path.
- With the fixture committed, `cargo test -p rrn-station --test it cross_platform_channel`
  passes without `RRN_REGEN`, and `git status` shows no other fixture change.
- The PR body's mobile handoff gives SEC.M5 the fixture path, the tag strings, the
  check order (pre-decision 8), the nonce rule (pre-decision 7), and the v1 warning.

## Out of scope

- The pairing handshake: SEC.11. The pending-table bound, `/subscribe` per-caller
  limits, and `reputation_band` writes (the rest of RRN-A-039): SEC.20. Read scoping
  (RRN-A-040): SEC.20. Unauthenticated 4xx bodies and phone-side size caps
  (RRN-M-024): SEC.M8. Removing v1: a follow-up after SEC.M5.

## Reviewer prompt must include

1. Every sealed reply (rpc ok/err, subscribe ready, heartbeat) is built from the
   `ReplyBinding` made in `authenticate_envelope`. No reply path constructs a
   `ResponseEnvelope` from a bare nonce.
2. `request_hash` covers the exact received payload bytes, not a re-encoding, and the
   v2 signature covers `TAG ‖ the exact JSON bytes framed`.
3. A v2 client refuses a v1 reply, a missing field, a wrong recipient, or a wrong
   hash. A v1 request still gets a byte-compatible v1 reply.
4. `PairedMobiles::add` can never lower `last_nonce` (re-pair, re-confirm, unpair then
   pair). The JSON stays backward-compatible.
5. The wallet persists the time-floored nonce before use. No ticket id, finding id, or
   model name is in source.
