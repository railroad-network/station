# SEC.22 — Reticulum: airtime not pinnable by forged frames; sidecar env scrubbed; adapter checks LXMF signatures

**Repo:** station
**Fixes:** RRN-A-036 (Medium), RRN-A-048 (Low).
**Crates / paths:** `rrn-protocol` (`src/airtime.rs`, `src/framing.rs`, `src/transport.rs`),
`rrn-station` (`src/dtn_sync.rs`, `src/dtn_loop.rs`, `src/reticulum.rs`, `src/sidecar.rs`),
`scripts/reticulum/lxmf_adapter.py`; docs (`docs/threat-model.md`, `docs/spec/dtn-bundles.md` §7,
`docs/security/phase-2-redteam.md`, `docs/security/audit-2026-10.md`).
**Depends on:** none. No ADR change. **No peer wire-format change:** `RRNF` chunks, `RRNC`
control frames and the payload-kind tags are byte-identical; no fixture changes, no mobile
ticket (the phone has no radio). The station↔adapter **local pipe** gains one additive
adapter→station notice (Pre-decision 6) — both ends ship in this repo.
**Branch:** `fix/reticulum-airtime-and-sidecar-env`
**PR title:** `fix(station): bound radio control traffic, scrub the sidecar environment, and drop unauthenticated LXMF messages`

> **Provenance.** Traced by reading (the audit ran no radios). With `[lora] adapter_script`
> set, any node that can deliver LXMF to the station opens up to 64 partials
> (`ReassemblerConfig::default`, `framing.rs:326-333`, 7-day TTL); for each, `request_missing`
> (`dtn_sync.rs:528-570`) enqueues a `RequestMissing` at `Priority::Economic` every 30 s, and
> every decodable bundle earns a receipt sent at `Priority::Economic` (`dtn_loop.rs:155-166`)
> from an uncapped `outbound` map (`dtn_sync.rs:228`) poked every 30 s for 24 h. At the default
> 2.5 B/s (`config.rs:1208-1219`) one 480-byte request costs ~190 s, so the economic queue is
> hours deep and governance never drains. Tokens are spent in `PacedSender::pump` even when the
> adapter then drops the frame for an unknown identity (`lxmf_adapter.py:128-131`). Separately,
> `spawn_rnsd` (`sidecar.rs:332-347`), `check_version` (`:404-427`) and
> `ReticulumTransport::spawn` (`reticulum.rs:129-141`) inherit the whole environment, so
> `RRN_PASSPHRASE` (`main.rs:731`) reaches third-party code that parses radio input, and
> `on_delivery` (`lxmf_adapter.py:87-95`) forwards a message without checking that LXMF
> validated its signature, so the `source` endpoint receipts and control frames are correlated
> by can be claimed by anyone.

## Goal

After this ticket:
1. Control traffic — `RequestMissing`, `Ack`, and every receipt the station sends **in reply to**
   an inbound bundle — rides a separate lane that can never take more than
   `CONTROL_SHARE_PERCENT` of the airtime while paced (economic/governance/bulk) traffic is
   waiting. Forged partials cannot delay a governance frame by more than that share.
2. A partial that makes no progress is re-requested with exponential backoff and at most
   `MAX_REQUESTS_PER_PAYLOAD` times; live radio partials expire after `LIVE_PARTIAL_TTL_SECS`
   (courier/paper reassembly keeps the 7-day default).
3. The outbound retransmit cache is capped globally and per peer; reply receipts live
   `REPLY_CACHE_TTL_SECS` with at most `MAX_REPLY_POKES` pokes.
4. A frame the adapter drops before transmission refunds its tokens.
5. `rnsd` (both the daemon and the `--version` probe) and the LXMF adapter start with a cleared
   environment plus a fixed allowlist; no `RRN_*` variable reaches them.
6. The adapter forwards only messages whose LXMF signature validated; the rest are dropped and
   counted on stderr.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Control lane in `PacedSender`, not a new `Priority` variant.** `Priority`'s three
   discriminants are the record classes `classify` returns and stay untouched. Add to
   `airtime.rs`:
   - `pub const CONTROL_SHARE_PERCENT: u32 = 20;`
   - `QueueCaps.control: usize` (default `64`); overflow **drops the oldest** control frame and
     returns `Enqueued::AcceptedDroppedOldest` (control frames are all regenerable: requests
     recur, acks are re-sent on a duplicate chunk, reply receipts are cached).
   - `pub fn enqueue_control(&mut self, to: Endpoint, bytes: Vec<u8>) -> Result<Enqueued, Backpressure>`
     (`Err` only for a frame larger than `burst_bytes`, as `enqueue`).
   - A **control credit** meter alongside the single token bucket (one bucket, so the
     duty-cycle ceiling is unchanged): credit refills at `sustained × CONTROL_SHARE_PERCENT / 100`
     per second, capped at `burst_bytes`. `pump` order: (a) the control head is sent first if
     `tokens >= len` **and** (`credit >= len` **or** all three paced queues are empty); if it
     qualifies on credit but tokens are short, stop (head-of-line, as today); if it lacks credit
     and paced work waits, skip the control queue this round; (b) then the paced queues in strict
     priority, exactly as today. Sending a control frame subtracts `len` from tokens and
     `min(len, credit)` from credit (borrowing idle paced capacity is free).
   - `pub fn refund(&mut self, len: usize, control: bool)` — tokens (and, if `control`, credit)
     regain `len`, each capped at `burst_bytes`.
   - `queued_control()` accessor; `queued()` includes the control queue.
2. **What rides the control lane** (in `dtn_sync.rs`): `enqueue_ack` and `request_missing`
   call `enqueue_control`; a new `pub fn send_reply(&mut self, to, kind, payload, now) -> bool`
   caches and sends a payload on the control lane. `CachedSend.priority` becomes
   `lane: Lane` with `enum Lane { Paced(Priority), Control }`; pokes and `RequestMissing`
   answers re-enqueue on the entry's lane. `DtnLoop::step` (`dtn_loop.rs:158-166`) replies to an
   inbound bundle with `send_reply` instead of `send(.., Priority::Economic, ..)`.
   Station-originated pushes (`send_push`) keep their `Priority` — they are durable in
   `dtn_pushes` and operator-initiated. Rationale for demoting reply receipts: a receipt is
   re-obtainable by re-presenting the bundle (ADR-0020 §3, `known`), so a lost one costs latency,
   never money. `classify("rrn.dtn.receipt") == Economic` is unchanged (it classifies records in
   a bundle, not station replies).
3. **Request backoff and cap** (new `pub const`s in `dtn_sync.rs`):
   `MAX_REQUESTS_PER_PAYLOAD: u32 = 8`, `MAX_REQUEST_BACKOFF_SECS: i64 = 1_800`.
   `InboundState` gains `requests_sent: u32` and `missing_at_last_request: usize`. The next
   request for a payload is due at `last_request_at + min(resend_interval_secs << requests_sent,
   MAX_REQUEST_BACKOFF_SECS)` (saturating shift). If `missing.len()` shrank since the last request
   (progress), reset `requests_sent` to 0. At the cap with no progress, send no more requests but
   **keep** the `inbound` entry until the reassembler drops the partial, so a duplicate chunk
   cannot re-arm it; only a new chunk (progress) does.
4. **Live-partial lifetime and tracking.** `pub const LIVE_PARTIAL_TTL_SECS: i64 = 21_600`
   (6 h ≈ 54 KB at the 2.5 B/s default — covers any radio-sized bundle) and
   `LIVE_MAX_INFLIGHT: usize = 32` in `dtn_sync.rs`. `SyncConfig::default()` sets
   `reassembler: ReassemblerConfig { ttl_secs: LIVE_PARTIAL_TTL_SECS, max_inflight_payloads:
   LIVE_MAX_INFLIGHT, ..ReassemblerConfig::default() }` and `max_inbound_tracked:
   LIVE_MAX_INFLIGHT`. `ReassemblerConfig::default()` (7 d, 64) is **not** changed — paper and
   proptests use it.
5. **Outbound cache bounds** (`dtn_sync.rs`): `MAX_OUTBOUND_CACHED: usize = 256`,
   `MAX_OUTBOUND_PER_PEER: usize = 16`, `REPLY_CACHE_TTL_SECS: i64 = 3_600`,
   `MAX_REPLY_POKES: u32 = 8`. On insert over a cap (per-peer first, then global) evict the
   `Control`-lane entry with the oldest `last_activity_at`; if none, the oldest entry overall
   (a paced push is re-sent from `dtn_pushes` on the next rescan, so eviction is lossless).
   Eviction keeps the pending keys of chunks still queued; each clears when its frame leaves
   the pacer. *(2026-12-08: changed from "evicting clears that payload's `pending` keys" in
   PR #105 and confirmed by the operator. Clearing them let each re-scan queue the same
   chunks again.)* `CachedSend` gains `pokes: u32`; poke cadence
   backs off like Pre-decision 3 (`resend_interval_secs << pokes`, capped at
   `MAX_REQUEST_BACKOFF_SECS`), reset when the peer shows activity (`RequestMissing`).
   `prune_outbound` drops `Control` entries after `REPLY_CACHE_TTL_SECS` or `MAX_REPLY_POKES`;
   paced entries keep `cache_ttl_secs` (24 h).
6. **Adapter drop notice → refund.** When the adapter drops an outbound frame before handing it
   to LXMF (bad destination hex, or `RNS.Identity.recall` returns `None`), it writes a pipe
   message whose endpoint is `"!dropped:" + dest_hex` and whose frame is the dropped frame's
   bytes verbatim. A real source endpoint is lowercase hex, so a `!` prefix cannot collide.
   `rrn_protocol::transport::FrameTransport` gains a default method
   `fn poll_dropped(&self) -> Result<Vec<(Endpoint, Vec<u8>)>, TransportError> { Ok(Vec::new()) }`.
   `ReticulumTransport`'s reader thread routes `!dropped:` messages to a separate queue
   (factor the routing into a pure `fn route_inbound(endpoint: String, frame: Vec<u8>) -> Inbound`
   with `Inbound::{Frame(Endpoint, Vec<u8>), Dropped(Endpoint, Vec<u8>)}`). `DtnSyncer::tick`
   drains `poll_dropped` right after the pump: refund `frame.len()` (`control = true` if
   `ControlFrame::decode` succeeds or the chunk belongs to a `Control`-lane cache entry), and
   remove the frame's key from `pending` / `pending_requests` so the retry is not suppressed.
7. **Environment scrub.** One helper in `sidecar.rs`:
   `pub(crate) const CHILD_ENV_ALLOWLIST: &[&str] = &["PATH", "HOME", "USER", "LOGNAME", "LANG",
   "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR"];` and
   `pub(crate) fn child_env(source: impl IntoIterator<Item = (OsString, OsString)>) -> Vec<(OsString, OsString)>`
   returning only allowlisted names. `spawn_rnsd`, `check_version` (tokio `Command`) and
   `ReticulumTransport::spawn` (std `Command`) each call `.env_clear().envs(child_env(std::env::vars_os()))`.
   `rnsd` and the adapter receive `--config`/`--identity` explicitly, so nothing else is needed;
   a venv interpreter path needs no `VIRTUAL_ENV`. Do **not** `std::env::remove_var` the
   passphrase in `main.rs` (racy once threads run); the per-spawn allowlist is the fix.
8. **Adapter signature check.** In `on_delivery`, before the size check: forward only if
   `message.signature_validated is True`. Otherwise write
   `"dropping unauthenticated LXMF message from %s (reason %r)\n"` to stderr with
   `message.unverified_reason`, and when the reason is `LXMF.LXMessage.SOURCE_UNKNOWN` call
   `RNS.Transport.request_path(message.source_hash)` so the sender's next retry validates
   (a station cannot reply to an unrecalled identity anyway, `lxmf_adapter.py:128`).
   **Verify the attribute names against the pinned `lxmf==1.1.1`** before writing the code:
   `pip download lxmf==1.1.1 --no-deps -d /tmp/lxmf && unzip -o /tmp/lxmf/*.whl -d /tmp/lxmf`
   then `grep -n "signature_validated\|unverified_reason\|SOURCE_UNKNOWN\|SIGNATURE_INVALID"
   /tmp/lxmf/LXMF/LXMessage.py`. If the names differ, use the real ones and say so in the PR; if
   the library exposes no validation result at all, STOP and report.
9. **Out of the budget, on purpose:** LXMF stamps stay `enforce_stamps=False` (ADR-0026 §7 stance
   is still open) and `RNS.Transport.request_path` traffic stays outside our pacer. Record both
   as residuals.

## Read first

- `crates/rrn-protocol/src/airtime.rs`: `Priority` (33-43), `classify` (58-68), `QueueCaps`
  (112-139), `PacedSender` (185-200), `enqueue` (227-265), `pump` (273-298), `refill` (301-306).
- `crates/rrn-protocol/src/framing.rs`: `ReassemblerConfig` (311-334), `prune` (533-551).
- `crates/rrn-protocol/src/transport.rs`: `FrameTransport` (94-107), `mock` (118-).
- `crates/rrn-station/src/dtn_sync.rs`: `SyncConfig` (169-197), `CachedSend` (200-211),
  `InboundState` (215-218), `enqueue_chunk` (268-294), `send` (305-338), `tick` (346-426),
  `handle_control` (453-488), `enqueue_ack` (491-497), `request_missing` (528-570),
  `poke_unacked` (578-602), `prune_outbound` (607-620); tests `pair` (670), 
  `a_cache_to_a_gone_peer_is_abandoned_after_ttl` (835).
- `crates/rrn-station/src/dtn_loop.rs:121-211`; `reticulum.rs:36-90` (codec), `129-183` (spawn);
  `sidecar.rs:332-347`, `404-427`, tests `write_script`/`test_cfg` (767-793).
- `scripts/reticulum/lxmf_adapter.py:87-136`; `crates/rrn-station/tests/it/reticulum_spike.rs`
  (the `workflow_dispatch` lane that runs the production adapter); `outage_72h.rs:915-958`.
- ADR-0013 (dumb carrier), ADR-0026 §3 and §7, ADR-0020 §3 (re-presentation yields `known`).

## Design (implement exactly)

### Step 1 — control lane in `airtime.rs`
Pre-decision 1. Existing airtime tests stay green unchanged. Check: `cargo test -p rrn-protocol airtime`.

### Step 2 — `dtn_sync.rs`: lanes, backoff, lifetimes, cache bounds, refunds
Pre-decisions 2–6. Every `Enqueued::AcceptedDroppedOldest` from either lane must clear the
evicted frame's key from `pending` **or** `pending_requests` (decode it to know which).
Check: `cargo test -p rrn-station --lib dtn_sync` and `cargo test -p rrn-station --test it outage_72h`.

### Step 3 — `transport.rs` + `reticulum.rs`: `poll_dropped`, notice routing
Pre-decision 6. Update the `codec` module doc to describe the `!dropped:` notice.

### Step 4 — `dtn_loop.rs`: reply receipts via `send_reply`
Pre-decision 2. Check: `cargo test -p rrn-station --lib dtn_loop`.

### Step 5 — environment scrub
Pre-decision 7. Check: `cargo test -p rrn-station --lib sidecar`.

### Step 6 — adapter
Pre-decisions 6 and 8. Check: `python3 -m py_compile scripts/reticulum/lxmf_adapter.py`; update
the "Verified against" header only if you ran the spike lane.

### Step 7 — docs (below)

## Tests (must exist and pass)

- **`dtn_sync::forged_partials_do_not_starve_a_governance_send`** (regression — fails on `main`):
  station syncer with the default `[lora]` budget (2.5 B/s, burst 500) on a `LoopbackNet(480)`;
  an `evil` endpoint injects chunk 0 of 32 distinct 20 KB payloads (via `framing::chunk`), then
  the station `send`s a ~1 KB `Priority::Governance` bundle to `peer`. Tick to 3 600 s: `peer`
  completes the bundle by 1 200 s. On `main` it never completes (economic request backlog).
- **`dtn_sync::a_stalled_partial_is_requested_at_most_the_cap`** — one forged partial, no
  progress, 24 h of ticks: at most `MAX_REQUESTS_PER_PAYLOAD` `RequestMissing` frames reach
  `evil`; a duplicate chunk does not re-arm; a new chunk does.
- **`dtn_sync::live_partials_expire_after_the_live_ttl`** — partial pruned and untracked at
  `LIVE_PARTIAL_TTL_SECS + 1`.
- **`dtn_sync::reply_cache_is_capped_per_peer_and_short_lived`** — 40 `send_reply`s to one
  never-acking peer leave ≤ `MAX_OUTBOUND_PER_PEER` cached; 300 to distinct peers leave ≤
  `MAX_OUTBOUND_CACHED`; all `Control` entries gone after `REPLY_CACHE_TTL_SECS`; ≤
  `MAX_REPLY_POKES` pokes each.
- **`dtn_sync::an_adapter_drop_notice_refunds_the_budget`** — a test-local `FrameTransport`
  that reports every frame to `ghost` as dropped: a later frame to `peer` leaves no later than
  it would have with no `ghost` traffic.
- **`airtime::control_lane_is_bounded_to_its_share_under_contention`** — saturate both lanes
  for 10 000 s: control bytes sent ≤ 20 % of the total + one burst.
- **`airtime::control_lane_borrows_when_paced_queues_are_idle`** and
  **`airtime::refund_restores_tokens_capped_at_burst`**.
- **`reticulum::bang_endpoints_route_to_drop_notices`** — `route_inbound("!dropped:ab", ..)` is
  `Dropped`; `"ab"` is `Frame`.
- **`sidecar::child_env_keeps_only_the_allowlist`** — synthetic source env with `PATH`,
  `RRN_PASSPHRASE`, `RRN_WALLET_PASSPHRASE`, `PYTHONPATH`: only `PATH` survives.
- **`sidecar::rnsd_child_does_not_inherit_the_wallet_passphrase`** (regression — fails on
  `main`; `#[cfg(unix)]`): set `RRN_PASSPHRASE=sentinel-…` in the test process, run the supervisor
  against a `write_script` fake `rnsd` that answers `--version` with `rnsd 1.5.2` (the `test_cfg` pin is `"1.5"`) and otherwise runs `env > "$2/env.txt"` then sleeps; assert the file
  has `PATH=` and no `sentinel`. A sibling **`reticulum::adapter_child_does_not_inherit_the_wallet_passphrase`**
  uses a fake `python` script writing `env > "$3/env.txt"` (`$1`=script, `$2`=`--config`). Both
  tests set the variable once with a comment that nextest isolates tests per process.
- Existing: every `dtn_sync`, `dtn_loop`, `sidecar`, `reticulum`, `outage_72h` and `sms_carrier`
  test stays green.

## Docs

- `docs/threat-model.md` sidecar spoofing/EoP paragraph (≈3550-3563): after "(the wallet file is
  passphrase-encrypted at rest, but local metadata is not)" add: "`rnsd`, its version probe and
  the LXMF adapter are spawned with a cleared environment plus a fixed allowlist (`PATH`, `HOME`,
  locale, `TZ`, `TMPDIR`), so the wallet passphrase in `RRN_PASSPHRASE` never reaches them."
- Same file, RF paragraph (≈3611-3613): replace "RF interception yields only ciphertext +
  metadata" with "RF interception yields metadata and the carried records, which are signed but
  not encrypted at the application layer (bundles and receipts are cleartext); the outer
  Reticulum link encryption is a bonus layer only."
- Same file, `RRNC` tampering mitigation (≈3654-3657): replace "paced as economic overhead" with
  "paced on a control lane capped at 20 % of airtime while other traffic waits, backed off and
  capped at eight requests per stalled payload". Add a *Mitigation* line: the adapter forwards only
  LXMF messages whose signature validated, so the source endpoint receipts and control frames
  are correlated by is authenticated by the carrier (still never an integrity boundary for records).
- Same file, DoS (≈3716-3727): add that reply receipts and control frames share the control
  lane, the outbound cache is capped (256 total, 16 per peer), live partials expire after 6 h,
  and a frame the adapter drops refunds its airtime. *Residual:* LXMF stamps are off;
  `request_path` traffic is outside the budget; an honest stalled payload resumes only on its
  sender's next full re-send.
- `docs/spec/dtn-bundles.md` §7.2–7.3 (≈254-288): describe the control lane, backoff and caps;
  state "receipts sent in reply to a bundle ride the control lane; the `RRNC` byte format is
  unchanged."
- `docs/security/phase-2-redteam.md` row "Bundle spam" (≈119): radio partials are capped at 32
  with a 6 h lifetime (courier reassembly keeps 64 / 7 d); requests are capped and on the control
  lane.
- `docs/security/audit-2026-10.md`: an **Update (<date>, PR #N)** paragraph under RRN-A-036 and
  under RRN-A-048, naming the constants above, the env allowlist and the signature check.

## Acceptance

- Full verification gate green; the two regressions fail on `main` and pass on the branch.
- `git grep -n "Priority::Economic" crates/rrn-station/src/dtn_sync.rs crates/rrn-station/src/dtn_loop.rs`
  shows no hit in `enqueue_ack`, `request_missing` or the bundle-reply path.
- `git grep -n "env_clear" crates/rrn-station/src` shows `spawn_rnsd`, `check_version` and
  `ReticulumTransport::spawn`.
- `python3 -m py_compile scripts/reticulum/lxmf_adapter.py` succeeds; the PR body asks the
  maintainer to run the `reticulum-spike` `workflow_dispatch` lane (it drives the production
  adapter end to end) and records the result, or states it was not run.
- No change under any `tests/fixtures/`.

## Out of scope

- SMS relay receipts (`sms.rs`, its own pacer) — not this finding.
- LXMF stamp policy and `PROPAGATED` delivery (ADR-0026 §7) — residual.
- Unbounded `rrn.net.binding` destinations and DTN-store growth (RRN-A-037) — **SEC.20**.
- Receipt-cache poisoning in the core (RRN-A-018) — **SEC.7**.
- Other subprocess hygiene (`cryptsetup`, `losetup`, `shred`) — **SEC.16** if anywhere.

## Reviewer prompt must include

1. Under contention the control lane never exceeds `CONTROL_SHARE_PERCENT` (+ one burst) of
   bytes sent, paced strict priority is otherwise unchanged, and the single token bucket still
   bounds the total (no second bucket that doubles the burst).
2. Every drop-oldest eviction and every adapter drop notice clears the right `pending` /
   `pending_requests` key — no phantom entry can suppress a later retry.
3. A duplicate chunk cannot re-arm a capped partial; progress does; all backoff arithmetic is
   saturating.
4. Station-originated pushes keep their `Priority` and their 24 h cache; only reply receipts and
   control frames moved lanes; the `RRNC`/`RRNF` bytes and tags are unchanged.
5. All three spawns clear the environment and add only the allowlist; no `RRN_*` name can pass.
6. The adapter drops messages unless `signature_validated` is true, the attribute names were
   checked against `lxmf==1.1.1`, and no source-less message is forwarded.
