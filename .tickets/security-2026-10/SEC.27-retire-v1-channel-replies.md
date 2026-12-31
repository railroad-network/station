# SEC.27 — Retire v1 channel replies once every supported app speaks v2

**Repo:** station
**Fixes:** RRN-A-024 follow-up (Medium). This closes the v1-transition residual that
SEC.12 records. Station counterpart of SEC.M5 (RRN-M-018).
**Crates / paths:** `rrn-station` (`src/config.rs`, `src/core.rs`, `src/rpc_envelope.rs`,
`src/mobile_server.rs`, `src/station.rs`), `crates/rrn-station/tests/it/rpc_channel.rs`;
docs.
**Depends on:** **SEC.12 merged** and **SEC.M5 shipped**. "Shipped" is a human gate. The
maintainer records it on this ticket's board row as `SEC.M5 shipped: versionCode <n>
(<date>)`. That entry means a sideload release build (`../mobile/SIDELOAD.md` "Bump the
version") from a mobile `main` commit that contains SEC.M5 has been handed to every
paired member. Before the 90-day pilot no member runs an older app, so the gate is met
as soon as the first pilot APK carries SEC.M5. Without that board entry, do not start.
No ADR change: the ADR-0008 Clarification Part B (ratified with SEC.11) already says a
v1 request gets a v1 reply only "until the app that consumes v2 ships". If the ratified
text says something else, STOP and draft a dated Clarification instead.
**Branch:** `fix/retire-v1-channel-envelope`
**PR title:** `fix(channel): refuse unbound v1 envelopes by default; keep a config switch to re-admit them`

> **Provenance.** SEC.12 binds v2 replies to their request and recipient. To avoid
> stranding phones that had not yet updated, it still answers a v1 request with an
> unbound v1 reply. Any client that sends v1 is still exposed to RRN-A-024's reply
> substitution: a reply recorded for one member, or before a re-pair, verifies as the
> answer to another. Once the app that speaks v2 (SEC.M5) has shipped, keeping v1
> serves only stale installs, and those installs are the ones exposed.

## Goal
By default the station refuses every v1 envelope, on `/rpc` and `/subscribe` alike. It
answers HTTP 410 with a sentence an old app shows as-is, and it changes no state. An
operator with a member stuck on an old install sets one config key to re-admit v1 for
that release. Removing the key is the only way back to v2-only. The unbound reply path
is deleted in a second, later PR (Part B).

## Pre-decisions (maintainer-recorded; implement as written)
1. **Key.** `MobileConfig` (`config.rs:486-509`) gains `#[serde(default =
   "default_min_channel_version")] pub min_channel_version: u64`, with default
   `rpc_envelope::ENVELOPE_V2` (2). The only allowed values are 1 and 2.
   `StationConfig::check_mobile(&self) -> Result<(), String>` sits beside
   `check_role_peers` (`:910`) and is called next to it at `station.rs:144`. Any other
   value fails with: `[mobile] min_channel_version must be 1 or 2 (got {n}); 2 refuses
   apps that predate reply binding, 1 re-admits them`. `Default for MobileConfig`
   (`:521`) uses 2, so a config with no key is v2-only.
2. **Core wiring.** `Core::with_min_channel_version(u64)` follows the `with_role`
   builder (`core.rs:728`) and is called at `station.rs:323`. `Core::new` defaults it to
   2, so every test core is v2-only unless a test opts in.
3. **Refusal.** New `ChannelError::RetiredVersion` with `as_str` = `channel envelope v1
   is retired; update the app`. `channel_status` (`mobile_server.rs:184-197`) maps it to
   `StatusCode::GONE`, which matches SEC.11's 410 for the retired `/pair`. The check
   goes in `authenticate_envelope` (`core.rs:5528`) right after
   `parse_signed_request` verifies the signature and **before** step 3. A refused v1
   request therefore reaches no recipient, paired, skew or nonce check, consumes no
   nonce, and writes nothing. The rule is `envelope.v < self.min_channel_version`.
   A v1 request refused this way logs `tracing::warn!(signer = %addr, "refused retired
   channel envelope v1; the member's app needs updating")`, at most once per signer per
   process, reusing SEC.12's first-v1-per-signer set. With the key at 1, SEC.12's
   behavior and its log line are unchanged.
4. **An old app shows the sentence.** The mobile at `23db157` throws
   `StationClientError('rejected', <body>)` for any non-401/503 status
   (`StationClient.ts:967-976`), and write hooks surface the message, so the member
   reads "…update the app". No mobile change is needed. SEC.M5 apps never send v1.
5. **`rrn wallet`.** SEC.12 made `ChannelClient::call` v2-only and the CLI ships with
   the station, so it needs nothing. Pick the 410 out of a `ChannelClientError` as
   today's 4xx path does. The member sees the same sentence.
6. **Part B (a second PR, same branch name with a `-cleanup` suffix), gated by the
   maintainer.** Start it only after one station release has shipped with Part A and
   the maintainer writes `Part B go` on the board row. It deletes: the v1 branch of
   `frame_signed_response` (untagged signing); the `Option` and `skip_serializing_if`
   on `ResponseEnvelope.recipient`/`request_hash`, which become plain `String` (a v2
   reply's bytes do not change, so the fixture does not change); `ReplyBinding.v`, if it
   exists only to choose v1; the first-v1 warn set; `min_channel_version` with its
   check and builder (serde ignores the unknown key in old configs, and `check_mobile`
   is removed); and the tests that drive a v1 reply. `ENVELOPE_V1` survives only so a
   v1 request still gets 410 `RetiredVersion`, permanently. Every code path that
   produced a v1 reply goes.

## Read first
- SEC.12 (`.tickets/security-2026-10/SEC.12-*.md`), pre-decisions 1, 3 and 5, and its
  merged PR. The names on `main` win over the ones here.
- ADR-0008 Clarification Part B (`docs/adr/0008-mobile-station-transport.md`, appended
  by SEC.11).
- `config.rs:481-530` (and the `[mobile]` tests at ~`:1015`, `:1074`), `core.rs:5500-5565`,
  `:728-750`, `mobile_server.rs:110-136`, `:182-197`, `station.rs:140-146`, `:312-323`,
  `tests/it/rpc_channel.rs` (SEC.12's v1 helper and `open_reply`).

## Design (implement exactly)
### Step 1 — config (pre-decision 1). Check: `cargo test -p rrn-station --lib config`.
### Step 2 — refusal and wiring (pre-decisions 2–3). Check: `cargo test -p rrn-station --lib` and `--test it rpc_channel`.
### Step 3 — docs, gate, PR (Part A). Stop.
### Step 4 — Part B after `Part B go` (pre-decision 6). Check: `git grep -n "ENVELOPE_V1" crates` hits only the version parse and the 410 refusal.

## Tests (must exist and pass)
Part A:
- **`core::tests::a_v1_envelope_is_refused_as_retired_by_default`**. Regression: it
  fails on `main` after SEC.12, which serves v1. A paired member's v1 request →
  `Err(ChannelError::RetiredVersion)`. The member's `last_nonce` is unchanged, and the
  same member's next v2 request at that nonce is accepted.
- `core::tests::v1_is_served_unbound_when_the_operator_re_admits_it`: with
  `with_min_channel_version(1)` the request gets SEC.12's v1 reply.
- `core::tests::a_retired_v1_subscribe_is_refused_the_same_way`: `do_subscribe` returns
  `RetiredVersion`.
- `config::tests::min_channel_version_defaults_to_two_and_allows_only_one_or_two`: no
  key → 2; `1` passes `check_mobile`; `0` and `3` fail with the pre-decision 1 message.
- `rpc_channel::a_v1_client_gets_410_and_the_update_sentence`: against a real station,
  the HTTP status is 410 and the body equals `channel envelope v1 is retired; update the
  app`.
Part B: the Part A tests minus the re-admit test, which is deleted, and
`rpc_envelope::a_v1_request_is_still_answered_with_retired`.

## Docs
- `docs/threat-model.md`, Mobile–station transport (~`:3120`). Replace SEC.12's
  *Residual* ("v1 (unbound) replies are still issued…") with: "The station refuses v1
  (unbound) envelopes with HTTP 410 unless the operator sets `[mobile]
  min_channel_version = 1`. With that setting, a member whose app predates reply
  binding is again exposed to reply substitution." Part B removes the second sentence.
- `docs/community-setup.md` §1.3. Add `# min_channel_version = 2   # 1 re-admits phones
  running an app too old to check which request a reply answers` to the `[mobile]`
  block, plus this note under "Two practical notes": "**An old app says 'channel
  envelope v1 is retired; update the app'.** Install the current APK on that phone.
  Setting `min_channel_version = 1` lets it work meanwhile, but its replies can be
  forged by anyone on the LAN, so remove the line once it is updated." Part B
  deletes both.
- `docs/security/phase-2-redteam.md`, the **Replay a recorded reply** row (added by
  SEC.12). Add to Expected: "a v1 request is refused 410 by default".
- `docs/security/audit-2026-10.md`, under RRN-A-024: "**Update (<date>, PR #N)**: v1
  envelopes are refused by default (410, no state change) since the app that binds
  replies (mobile PR #M) shipped. `[mobile] min_channel_version = 1` re-admits them as a
  per-station, operator-chosen exception. The unbound reply code is removed in PR #K."
  Part B fills in #K, or adds a one-line Update of its own.
- PR body: the docs site's members/operators pages mention "update the app" only if
  they describe pairing errors. Name that for the human / SEC.26. Do not edit the site.

## Acceptance
- Gate green. With no key, `curl` of a v1 envelope gets 410. With
  `min_channel_version = 1` it gets a v1 reply.
- `git diff main -- '**/tests/fixtures/**'` is empty in both PRs.
- The PR body cites RRN-A-024, ADR-0008 (Clarification Part B), the SEC.12 PR, and the
  mobile PR plus the versionCode recorded on the board.

## Out of scope
Reply binding itself and the nonce rule (SEC.12). The phone (SEC.M5). The pairing route
(SEC.11 retired v1 there with no window). Per-device "last envelope version" in `rrn
mobile` listings: logs are enough.

## Reviewer prompt must include
1. The version check runs after signature verification and before any stateful check,
   so a refused request consumes no nonce and writes nothing.
2. `/rpc` and `/subscribe` both go through the one check, and the default (no key,
   `Core::new`) is v2-only.
3. `check_mobile` rejects every value except 1 and 2, and the daemon refuses to start on
   a bad value.
4. Part B: no code path signs an untagged reply, the v2 reply bytes and the fixture are
   unchanged, and a v1 request still gets 410.
5. No ticket id, finding id or model name in source.
