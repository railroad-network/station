# SEC.20 — Bounded member-writable fields, per-caller bounds on pairing, long-poll and reputation reads, scoped member reads

**Repo:** station
**Fixes:** RRN-A-037 (Medium), RRN-A-039 (Low — all clauses but the re-confirm nonce reset, which is SEC.12's), RRN-A-040 (Low; RRN-A-004 August).
**Crates / paths:** `rrn-protocol` (`binding.rs`), `rrn-identity` (`vouch.rs`), `rrn-marketplace`
(`contract.rs`), `rrn-governance` (`proposal.rs`, `emergency.rs`), `rrn-station` (`core.rs`,
`pairing.rs`, `mobile_server.rs`, `events.rs`, `reputation_view.rs`, `dispute_view.rs`), docs.
**Depends on:** SEC.4 merged **for Part A only** (the never-enrolled-key clause of A-037).
Parts B and C have no dependency. No wire-format or fixture change; no new refusal slug.
One **maintainer decision** (Part C2, dispute transparency) — that part stops at a draft.
**Branch / PR title:** this ticket may be executed as **two PRs**:
- PR-1 (Parts B + C, may start now): `fix/per-caller-bounds-and-scoped-reads` —
  `fix(station): cap the pairing table and long-poll work, keep unknown-address band reads cheap, scope ledger reads to the caller`
- PR-2 (Part A, after SEC.4): `fix/bounded-member-writable-fields` —
  `fix: bound every member-writable permanent field at admission and skip oversize records on replay`

> **Provenance.** Traced by reading at `791db58`. A-037: a `rrn.net.binding` is appended
> verbatim with whatever `destination` its self-signer chose (`core.rs:4834-4874`,
> `binding::validate` checks only the signature, `binding.rs:170-180`); vouch
> statement/community, contract `performance_metrics`, an admin rule's `scope`, an emergency
> declaration's `reason`/`scope` and every string of an amendment's replacement charter have
> no size bound, land on the permanent log and are replayed forever. A-039: `/pair` pending
> map is pruned by age only (`core.rs:5476-5486`, `6638-6641`); a captured request re-presents
> for 5 min; every parked `/subscribe` re-derives the whole `LedgerSnapshot` on every append
> (`events.rs:113-121`, `core.rs:5580`, `5610`); `reputation_band` for any address replays and
> persists a snapshot row (`reputation_view.rs:152-181`). A-040: `balance`/`transactions`/
> `next_nonce` take any `address` over the channel (`core.rs:1194-1335`, routed at
> `5737-5757`), and `dispute` shows every juror's live verdict (`dispute_view.rs:132-140`).

## Goal
1. Every member-writable string that reaches the permanent log has a byte bound, enforced at
   every admission door **and** re-applied by every replay reader (oversize → skipped, never a
   halt). A binding destination is exactly a Reticulum destination hash. A channel vouch must
   name this station's community. The courier of a channel bundle is logged.
2. Nobody can grow the pairing table, the pairing replay window, the per-append long-poll
   work, or the reputation cache without bound.
3. Over the channel, a paired device reads only its **own** balance, transactions and nonce.
   Dispute visibility follows a recorded community policy (Part C2, maintainer decision).

## Pre-decisions (maintainer-recorded; implement as written)

**Part A — bounds (PR-2).** All refusals over DTN use the existing `RefusalReason::Rejected`
(`rejected`); channel/socket refusals are `INVALID_PARAMS` with the error's `Display`.
1. **Binding destination.** New `pub const RETICULUM_DESTINATION_HEX_LEN: usize = 32` and
   `pub fn valid_destination(s: &str) -> bool` in `binding.rs` (exactly 32 bytes, each
   `b'0'..=b'9' | b'a'..=b'f'` — Reticulum's 128-bit truncated destination hash, which the
   adapter `bytes.fromhex`es, `lxmf_adapter.py:119`). **Not** added to `binding::validate` or
   the decoder: the committed codec fixture `tests/fixtures/cross_platform_binding.json` uses a
   16-hex destination and must keep validating unchanged (it tests the codec, not admission).
   Applied in: `admit_transport_binding` (`core.rs:4834`, refuse `Rejected`),
   `normalize_destination_hex` (`core.rs:7530`, so `rrn dtn bind` refuses with
   `"destination must be 32 hex characters (a Reticulum destination hash)"`), and
   `binding_directory` (`core.rs:7461`, skip). `sms_bound_senders` (`core.rs:7423`) likewise
   skips a binding failing `valid_msisdn` (today checked at append only).
2. **Vouch.** `pub const MAX_VOUCH_STATEMENT_BYTES: usize = 1024`,
   `pub const MAX_VOUCH_COMMUNITY_BYTES: usize = 64` in `vouch.rs`. Enforced **at decode**:
   `TryFrom<CBOR> for VouchBody` returns `dcbor::Error::msg("vouch statement over 1024 bytes")`
   (resp. community) — so every replay reader (`rrn-reputation::context` `:252`,
   `rrn-dispute::sortition` `:154`, `vouch_view`, `events`, `portability`) skips an oversize
   vouch with no per-reader code. Plus `pub fn check_vouch_bounds(body: &VouchBody) ->
   Result<(), VouchBoundsError>` (thiserror, variants `StatementTooLong{len,max}`,
   `CommunityTooLong{len,max}`) called at both station doors before `append_vouch`
   (`m_vouch` `core.rs:1649`, `channel_submit_vouch` `:5887`) and by `rrn wallet vouch`
   before signing (`crates/rrn-cli/src/wallet.rs:1312`). `append_vouch`'s signature is
   unchanged (many crates' tests call it). The phone caps
   statements at 200 UTF-16 units (`mobile/src/screens/main/Vouch.tsx:52`), well inside.
3. **Vouch community at the channel door only.** `channel_submit_vouch` refuses
   `signed.payload.community != VOUCH_COMMUNITY` (`core.rs:107`) with
   `"vouch community {c:?} is not this station's community"`, mirroring
   `channel_submit_listing` (`core.rs:5924`). **Not** a replay rule — cross-community vouch
   semantics are Phase 3's (ADR-0036); record as residual.
4. **Contract metrics.** In `ServiceContract::validate` (`contract.rs:302`, already run on
   append and replay via `check_contract` `:697`): `MAX_METRICS_ENTRIES = 16`,
   `MAX_METRIC_KEY_BYTES = 64`, `MAX_METRIC_VALUE_BYTES = 256`; new
   `ContractError::MetricsTooLarge { entries, key_bytes, value_bytes }` (report the offending
   measure; zeros elsewhere). The phone sends `{}` (`mobile/src/screens/main/Inquiry.tsx:272`).
5. **Governance.** In `Proposal::validate` (`proposal.rs:263`, already run on write `:669` and
   replay `:490`, `:611`): `MAX_SCOPE_BYTES = 200` for `AdministrativeRule.scope`
   (`ProposalError::ScopeTooLong{len,max}`); for `CharterAmendment.new_charter`:
   `community_id` ≤ 64 bytes, `founding_principles` and `rights_floor` each ≤
   `MAX_CHARTER_CLAUSES = 32` entries of ≤ `MAX_CHARTER_CLAUSE_BYTES = 1024`
   (`ProposalError::CharterTooLarge { field: &'static str, len, max }`). **Size only** — the
   semantic field bounds and founder-set equality of RRN-A-033 are SEC.17's; whichever lands
   second rebases (both add arms to the same `validate`). Genesis charters are not touched.
6. **Emergency declaration.** `MAX_DECLARATION_REASON_BYTES = 1024`,
   `MAX_DECLARATION_SCOPE_BYTES = 200`; `fn check_bounds(&self) -> Result<(), EmergencyError>`
   on `EmergencyDeclaration` (new `EmergencyError::FieldTooLong { field: &'static str, len,
   max }`), called in `append_declaration` (`emergency.rs:1593`, before the community check)
   and in both readers (`find_declaration` `:722`, the inert-declaration scan `:1514`) as a
   skip. This keeps oversize text out of `whoami`'s `EmergencyStatus` (`core.rs:3287-3291`).
7. **Never-enrolled keys.** On starting PR-2, confirm SEC.4's gate covers the
   `rrn.net.binding` / `rrn.net.sms_binding` DTN arms (`core.rs:4779-4874`). If it gates only
   ledger kinds, apply SEC.4's predicate and refusal slug to both binding arms here, exempting
   the station's own key (the `dtn_bind` path). Do not invent a slug.
8. **Courier attribution.** `channel_bundle_submit` (`core.rs:4191`) emits
   `tracing::info!(courier = %Address::from_public_key(envelope.signer), entries, admitted,
   refused, "bundle submitted over the channel")` after ingest (count from the receipt).
9. **DTN store growth** (`seen_outbox_entries`/`outbox_forks`, envelope per `(author,
   position)`): **not pruned here** — retained envelopes are ADR-0025 fork evidence. Bounded by
   the bundle caps plus SEC.4's enrollment gate; restate as residual. Receipt rows are SEC.7's.

**Part B — per-caller bounds (PR-1).**
10. **Pending pairs.** `pub const MAX_PENDING_PAIRS: usize = 32` (`pairing.rs`). In
    `do_pair_request`, after `prune_pending`: a request from an address **already pending**
    replaces its entry; a new address when `pending.len() >= MAX_PENDING_PAIRS` →
    `PairError::Busy` (`as_str`: `"pairing list is full; try again in a few minutes"`, HTTP
    **503** in `mobile_server::pair`). Refuse-when-full, never evict: eviction lets a flood
    push out the honest request the operator is about to compare.
    **Merge-order note:** if SEC.11 (two-round pairing) merged first, the cap and the
    replay cache apply to its two-stage pending state — rows in either stage count
    toward `MAX_PENDING_PAIRS`, and the token replay cache covers both `/pair/start`
    and `/pair/finish`. The same applies to the reads SEC.17 (charter fields), SEC.19
    (`signed_record`) and SEC.23 (equivocation case reads) add: scope each one by the
    Part C rule if it is on `main` when this ticket starts.
11. **Pair-request replay cache.** `seen_pair_tokens: HashMap<[u8; 32], i64>` on `Core`;
    `pub const SEEN_TOKEN_TTL_SECS: i64 = 2 * REQUESTED_AT_SKEW_SECS` (a token older than that
    cannot pass the skew check again), `pub const MAX_SEEN_PAIR_TOKENS: usize = 4096`. After the
    skew check: prune by age; a known token → `PairError::ReplayedToken` (`"pairing request
    already used"`, 400); cache full → `Busy`; else record. The phone draws a fresh token per
    attempt (`mobile/src/network/Pairing.ts:144`), so no app change.
12. **SEC.11 interplay.** If SEC.11's handshake merges first, apply 10–11 to its pending
    structure and per-request nonce; if this merges first, SEC.11 must keep both and the two
    tests below.
13. **Re-confirm nonce reset** (`paired.rs:101-112`) is **out of scope**: it is the same
    mechanism as RRN-A-024 ("nonces restart at re-pair") and needs the coordinated phone
    change SEC.12 / SEC.M5 carry.
14. **`/subscribe` work per wake.** (a) `events_since` gains a `snapshot: &LedgerSnapshot`
    parameter and returns empty without iterating when `after_seq >= tail`. (b) `Core` gains
    `events_snapshot: Option<(u64, LedgerSnapshot)>`, refreshed only when the tail moved (the
    `binding_dir` pattern, `core.rs:4880-4884`); `do_subscribe` / `do_collect_events` use it
    (`do_collect_events` becomes `&mut self`; its dispatch arm `core.rs:926` already has it).
    So N parked subscribers share one derivation per append. (c) Per-member cap in
    `mobile_server`: `MAX_PARKED_SUBSCRIBES_PER_MEMBER: usize = 3`,
    `MAX_PARKED_SUBSCRIBES: usize = 256`, an `Arc<Mutex<HashMap<Address, usize>>>` in
    `AppState` with an RAII guard decremented on drop (covers client abort); over either cap →
    **429** `"too many open subscriptions"`. The app holds ≤ 2 (foreground loop + background
    task), so no app change.
15. **`reputation_band` is cache-only.** `address_band` reads
    `get_cached_profile(db, address, i64::MAX)` (any age — the sweep refreshes every
    `reputation_refresh_interval_secs`, default 3600, over `known_addresses`); on a miss it
    returns `BandView { band: "New", composite: 0.0, computed_at: 0 }` with **no replay and no
    write**. `member_reputation` (own profile) is unchanged.

**Part C — scoped reads (PR-1).**
16. **Own ledger view only, on the channel.** `route_channel_method` stops forwarding
    `balance`, `transactions`, `next_nonce` to `handle_call` verbatim: if `address` is present
    and ≠ the authenticated signer → `(INVALID_PARAMS, "a paired device may read only its own
    ledger view")`; absent → the **signer's** address is injected (today `None` means the
    station wallet, `core.rs:1196-1199`). The operator socket is unchanged. Callers checked:
    the app passes its own address (`mobile/src/ledger/useLedger.ts:205,219,241,865,936`), as
    does `rrn wallet` (`crates/rrn-cli/src/wallet.rs:1010,1029,1617`) — **no mobile change**.

## Needs maintainer decision
**C2 — dispute transparency on the channel.** Today any paired device reads every live
dispute's reason, responses, seated jurors, each juror's verdict and the live uphold/reject
tally (`dispute_view.rs:43-160`), so a late juror sees how the others voted. Options:
(a) **recommended:** while a dispute is live, the channel views report another juror's cast
verdict as `"cast"` and the summary/escalation tallies as `cast` counts only; a juror sees
their own seat truthfully; reasons, responses and panel membership stay visible to paired
members (they are the electorate an escalation may poll). (b) keep everything public and write
that policy down. (a) changes a JSON view the app renders (`DisputeDetail.tsx:218-223`,
`:798-799`, `verdictLabel` has no `"cast"` arm) → **mobile follow-up SEC.M10** Part B.
Under (a), once the panel has ruled (the dispute enters `awaiting_appeal` or later) the view
**must expose the panel's outcome** (`panel_outcome: "uphold" | "reject"`) to the parties and
the escalation electorate — otherwise a party decides whether to appeal without knowing the
ruling, which today they learn only from the per-juror badges (a) hides. Per-juror verdicts
stay `"cast"` until the dispute closes. The session drafts the policy paragraph for `docs/threat-model.md`
(Mobile–station transport) and `docs/community-setup.md` (disputes) in PR-1 as a draft, implements
nothing in `dispute_view.rs`, and stops for ratification of C2 only.

## Read first
- `crates/rrn-protocol/src/binding.rs` (whole file); `core.rs` `admit_sms_binding` /
  `admit_transport_binding` (`4779-4874`), `binding_directory` (`7461-7489`),
  `normalize_destination_hex` (`7530`), `m_dtn_bind` (`1584`), tests `11658-11790`
  (`dtn_bind_*`, `binding_directory_prefers_*` — their `"a1b2c3d4"`/`"newdest"` destinations
  become 32-hex), helpers `outbox_entry` (`8502`), `submit_bundle` (`8526`), `envelope` (`8048`).
- `crates/rrn-identity/src/vouch.rs`; `core.rs` `m_vouch` (`1634`), `channel_submit_vouch`
  (`5860-5889`), `VOUCH_COMMUNITY` (`107`).
- `crates/rrn-marketplace/src/contract.rs` `ContractTerms` (`138-152`), `validate` (`302`).
- `crates/rrn-governance/src/proposal.rs` `ProposalKind` (`156-180`), `validate` (`263-290`),
  `ProposalError` (`816+`); `charter.rs` `Charter` (`196-215`); `emergency.rs`
  `EmergencyDeclaration` (`161-187`), `find_declaration` (`722`), `:1514`, `append_declaration` (`1593`).
- `core.rs` `do_pair_request` (`5462-5498`), `prune_pending` (`6638`), `pending` (`640`);
  `pairing.rs` `PairError` (`86-115`); `mobile_server.rs` `pair` (`92-104`), `subscribe` (`128-182`).
- `events.rs` `events_since` (`104-160`); `core.rs` `do_subscribe` / `do_collect_events` (`5569-5615`).
- `reputation_view.rs` (`134-181`); `rrn-reputation/src/snapshot.rs` (`37-128`).
- `core.rs` `route_channel_method` (`5658-5761`), `m_balance` / `m_transactions` /
  `m_next_nonce` (`1194`, `1301`, `1322`); `dispute_view.rs` (`1-160`).
- `docs/threat-model.md` ≈1786-1792, ≈2248-2257, ≈3204-3222, ≈3329-3336, ≈4296-4302.

## Design (implement exactly)
### Step A1 — bindings (pre-decisions 1, 7). Check: `cargo test -p rrn-protocol` (fixture test unchanged).
### Step A2 — vouch bounds at decode + append + channel community (2, 3). Check: `cargo test -p rrn-identity -p rrn-reputation`.
### Step A3 — contract metrics; governance scope/charter size; declaration bounds (4–6). Check: `cargo test -p rrn-marketplace -p rrn-governance`; `cross_platform_contract` passes without `RRN_REGEN`.
### Step A4 — courier log line (8); docs (Part A).
### Step B1 — pairing cap + replay cache (10–12); map `Busy` → 503 in `mobile_server::pair`.
### Step B2 — shared events snapshot + early return + per-member parked cap (14).
### Step B3 — cache-only `address_band` (15).
### Step C1 — scoped ledger reads (16). Check: `cargo test -p rrn-station --lib channel`.
### Step C2 — policy draft only; mark PR-1 draft; stop for the C2 decision.

## Tests (must exist and pass)
Part A:
- `core::an_oversize_binding_destination_is_refused` — **fails today**: a bundle carrying a
  self-signed binding with a 100 000-byte destination is `Admitted` on `main`; after: `Refused
  { Rejected }`; a 31-hex and an uppercase 32-hex destination refused; a lowercase 32-hex admitted.
- `core::binding_directory_skips_a_raw_appended_bad_destination` — `append_raw` an oversize
  binding after a valid one; the directory still resolves the valid one.
- `core::dtn_bind_refuses_a_destination_that_is_not_32_hex` — `"a1b2c3d4"` → `INVALID_PARAMS`.
- `core::sms_bound_senders_skips_an_invalid_msisdn_on_replay`.
- `vouch::oversize_vouch_fields_fail_decode_and_append` — 1024/64 ok, 1025/65 refused both ways.
- `core::channel_submit_vouch_refuses_oversize_and_foreign_community` — **fails today**.
- `sybil::an_oversize_vouch_on_the_log_does_not_anchor` — an established voucher's raw-appended
  oversize vouch leaves `anchoring_voucher` `None`.
- `contract::validate_bounds_performance_metrics` — 16/17 entries, 64/65-byte key, 256/257 value.
- `proposal::validate_bounds_admin_scope_and_amendment_charter_size` and
  `proposal::an_oversize_admin_rule_on_the_log_is_skipped` (raw append; not in the proposal list).
- `emergency::an_oversize_declaration_is_refused_and_skipped_on_replay`.
Part B:
- `core::the_pending_pair_table_is_capped` — 32 keys accepted, 33rd `Busy`, a re-request from
  a pending address still accepted when full, a new key accepted after the TTL prune.
- `core::a_replayed_pair_request_is_refused` — **fails today**: the same request twice →
  second `ReplayedToken`; after `SEEN_TOKEN_TTL_SECS` it is `StaleTimestamp`.
- `core::parked_subscribers_share_one_snapshot_per_tail` — two `do_collect_events` at one tail
  derive once (assert `events_snapshot` tail and an unchanged cached pointer/flag); a new append
  refreshes; `events_since` with `after_seq >= tail` returns empty.
- `mobile_server::parked_subscribe_guard_caps_per_member_and_frees_on_drop` — 4th enter for one
  member refused, freed after a guard drops; global cap likewise.
- `reputation_view::band_for_an_unknown_address_neither_replays_nor_persists` — **fails
  today**: `reputation_snapshot` row count unchanged, band `New`.
- `reputation_view::band_serves_a_stale_snapshot_rather_than_replaying`.
Part C:
- `core::channel_ledger_reads_are_scoped_to_the_signer` — **fails today**: another address →
  `INVALID_PARAMS` for all three; absent address → the signer's view (not the station wallet's);
  the operator socket still answers any address.
Existing: every `cross_platform_*` test passes without regeneration; `git status` shows no
change under any `tests/fixtures/`.

## Docs
- `docs/threat-model.md` ≈4296: replace "Phase 2 bounded the *size* of every input" with: "Every
  member-writable field that reaches the permanent log is byte-bounded at admission and an
  oversize record already on a log is skipped on replay (binding destination: a 32-hex
  Reticulum hash; vouch statement 1024 / community 64; contract metrics 16 × 64/256; admin-rule
  scope 200; charter clauses 32 × 1024; declaration reason 1024 / scope 200)." ≈1789-1792:
  same correction in the residual.
- ≈3329-3336 (bundle residual): "the pairing gate bounds *who*" → the courier is now logged
  per bundle; the *authors* a courier carries are bounded by enrollment (SEC.4's ADR-0038
  section), not by pairing; `seen_outbox_entries`/`outbox_forks` remain unpruned as fork evidence.
- ≈3218-3222 (`/subscribe` residual): the named per-mobile cap is shipped (3 per member, 256
  total, 429 beyond) and all parked subscribers share one ledger derivation per append.
- ≈2253 (`reputation_band`): add "served from the snapshot cache only; an address the sweep has
  never scored answers `New` without a replay or a stored row."
- Mobile–station transport: a paragraph stating the channel ledger reads are caller-scoped,
  plus the C2 policy text as ratified.
- `docs/community-setup.md` ≈296: one sentence — a phone told "pairing list is full" should
  retry after five minutes; `station pair-mobile` shows at most 32 pending requests.
- `docs/security/audit-2026-10.md`: **Update (date, PR #N)** under RRN-A-037 (bounds, skip on
  replay, courier logged; DTN-store pruning residual), RRN-A-039 (pairing cap, replay cache,
  shared snapshot + subscribe cap, cache-only band; "the re-confirm nonce reset is closed by the
  channel-binding fix, PR #M"), RRN-A-040 (ledger reads scoped; dispute policy per C2).

## Acceptance
- PROCESS.md gate green for each PR; the five "fails today" tests fail on `main`.
- `grep -n "MAX_PENDING_PAIRS\|MAX_SEEN_PAIR_TOKENS" crates/rrn-station/src/{pairing,core}.rs`
  shows definition and use; `LedgerSnapshot::derive` no longer appears in `events.rs`.
- PR bodies: pre-decisions as resolutions; "no wire, fixture or refusal-slug change"; "no mobile
  change for Parts A, B, C1"; C2 as an open decision with the mobile follow-up named.

## Out of scope
- Enrollment predicate and gate — SEC.3/SEC.4. Semantic charter bounds, founder-set equality —
  SEC.17. Pairing handshake — SEC.11. Re-pair nonce continuity — SEC.12/SEC.M5. Receipt-row
  keying and pruning — SEC.7. Parked `/subscribe` after unpair (A-053) — SEC.24. Peer port — SEC.13.
- Rate limiting per identity beyond the caps here (stays a known limitation).

## Reviewer prompt must include
1. Every bound in pre-decisions 1–6 is enforced at **every** door (DTN arm, channel, operator
   socket, CLI path) and re-applied by **every** replay reader of that kind (grep the
   `from_canonical_bytes::<…>` sites); replay skips, never errors; no fixture changed.
2. Vouch decode-level bounds do not break `cross_platform_vouch` or the mobile fixture copy.
3. Pairing: cap refuses new addresses rather than evicting; the replay cache is pruned and
   bounded; `Busy` → 503, `ReplayedToken` → 400; `PairedMobiles::add` untouched.
4. `/subscribe`: the cached snapshot is keyed on the tail and cannot serve a stale view after an
   append; the parked-count guard is decremented on every exit path, including client abort.
5. Channel `balance`/`transactions`/`next_nonce` cannot return another member's data, an absent
   address no longer yields the station wallet's, and the operator socket is unchanged.
6. Nothing in `dispute_view.rs` changed before C2 is ratified.
