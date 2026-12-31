# SEC.35 — A many-identity reply flood does not starve a bound peer's multi-chunk receipt

**Repo:** station
**Fixes:** RRN-A-036 residual (Medium; PR #105 review). Not a pilot gate.
**Crates / paths:** `rrn-protocol` (`src/airtime.rs`), `rrn-station` (`src/dtn_sync.rs`,
`src/dtn_loop.rs`, `src/core.rs`); `docs/spec/dtn-bundles.md` §7.3, `docs/threat-model.md`,
`docs/security/audit-2026-10.md`.
**Depends on:** PR #105 merged (SEC.22: `ControlClass`, `PeerRoundRobin`, `send_reply`,
`evict_one`). No ADR change (Pre-decision 6). **No wire or fixture change.**
**Branch:** `fix/control-lane-prefers-bound-peers`
**PR title:** `fix(station): keep bound radio peers' control frames ahead of a many-identity flood`

> **Provenance.** PR #105 moved reply receipts onto a control lane that serves destinations
> in turn and, when a class is full, evicts the oldest frame behind the head of the
> destination with the most queued frames. Under a flood of fresh single-frame identities,
> each sending one small reply-earning bundle, an honest peer's 2- or 3-frame receipt is
> that destination, so it loses first. Measured with a `DtnSyncer` probe (scripted replies,
> not the station binary): about one fresh identity a minute is enough, and receipts are
> later than on main in 8 of 12 cells. Probe, prototypes and logs are beside this file.

## Goal

A peer whose radio destination is in the station's binding directory (`rrn.net.binding`,
enrolled keys only per ADR-0038 §3) gets its acks and multi-chunk receipts at least as fast
as on main under a many-identity reply flood. A peer with no binding does no worse than #105.

## Evidence (the acceptance table)

Second the honest receipt arrived (12 h horizon; "never" = not within it). The honest peer
sends a 1200 B governance bundle at 0 s and re-sends hourly; a fresh identity sends a
one-chunk bundle every N s and earns a ~200 B (one-frame) reply. Default `[lora]` budget:
2.5 B/s, burst 500, 480 B frames. Unflooded: 375 s (200 B), 537 / 532 s (700 B), 837 / 833 s
(1300 B). Source: `SEC.35-measurements.log`.

| Receipt | N | main (1ae010c) | #105 (e31a96c) |
|---|---|---|---|
| 200 B | 1 s | never | 7758 |
| 200 B | 5 s | 9732 | 1585 |
| 200 B | 30 s | 1965 | 14671 |
| 200 B | 60 s | 1129 | 1661 |
| 700 B | 1 s | never | never |
| 700 B | 5 s | 9962 | never |
| 700 B | 30 s | 2195 | never |
| 700 B | 60 s | 1359 | 13404 |
| 1300 B | 1 s | never | never |
| 1300 B | 5 s | 10263 | never |
| 1300 B | 30 s | 2496 | never |
| 1300 B | 60 s | 1660 | never |

The honest ack (any receipt size) arrived at N = 1, 5, 30, 60 s: main never / 9621 / 1854 /
1018; #105 never / never / 1265 / 668. The ack also regressed, at N = 5.

**Identity-blind rules failed.** `SEC.35-probe-and-prototype-rules-at-e31a96c.patch` (applies
to e31a96c; `PROBE_RULE`, `PROBE_FLOOR`) tried three replacements for `PeerRoundRobin::evict`
with protected floors of 2 and 4 frames per destination: A, destinations under the floor
count as equal; B, the arriving frame is refused; C, the newest frame of another destination
goes. Each traded cells and none restored main: A4 brings 700 B at N = 5 to 17235 s but 1300 B
at N = 60 stays never; C2 loses 200 B at N = 5 entirely. All seven runs are in the log.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Profile before designing.** All three rules shared one premise: that the eviction choice
   decides the receipt. Rule B at floor 4 refuses the arriving frame rather than evict from a
   destination holding 4 or fewer, yet the 1300 B receipt still never arrives at N = 5 or 30,
   which points at service share too. The inferred limiter (not measured): the `Transfer`
   class sits at its 64-frame cap with one frame per flood identity (each never-acking identity's reply
   is first sent, then poked up to 8 times within its 1 h life), so the honest destination
   gets one frame per turn of about 64 destinations (a one-frame reply is ~80 s at 2.5 B/s),
   and as the busiest destination it loses its oldest frame behind the head at each overflow.
   At N ≤ 5 the 256-entry outbound cache also turns over within minutes, so `evict_one`'s
   global pass may drop the honest reply's cache entry. Step 1 measures this. If the profile
   names a different limiter, STOP and report; Pre-decisions 2 to 5 assume these three.
2. **The predicate is "bound".** An endpoint is preferred when it equals, lowercased, the
   `destination` of an entry in `binding_directory` (`core.rs` ~8625). No separate enrollment
   lookup: the pacer sees only LXMF destination hashes, and a binding is the only log-backed
   link from one to an RRN key. The set is bounded: ADR-0038 §3 refuses bindings from
   never-enrolled keys and the directory keeps one destination per address. It is
   unforgeable because the adapter forwards only signature-validated LXMF messages (#105).
   Rejected: trusting an endpoint that delivered a bundle signed by an enrolled key. Bundles
   are cleartext and couriers need no trust, so a forger replays an overheard bundle from a
   fresh identity.
3. **Two tiers per control class, alternating.** `PeerRoundRobin` holds a `Preferred` and an
   `Other` tier, each a per-destination round-robin as today. When both hold frames they take
   turns, one frame each, inside the existing `ControlClass` alternation. A bound peer that
   floods can take at most half a class while unbound traffic waits; strict priority would let
   one compromised member device starve every unbound newcomer. **Eviction:** the class cap
   (64) stays a total. A full class evicts from `Other` by today's rule (most-queued
   destination, oldest frame behind its head, tie to the destination served last); from
   `Preferred` only when `Other` is empty. The head of either tier is never evicted.
   `PacedSender::set_preferred(&mut self, destinations: HashSet<Endpoint>)` stores the set
   and re-tiers queued destinations. A frame takes its tier at push time.
4. **Outbound cache.** `evict_one`'s global pass (`peer == None`) picks the victim by
   `(preferred, lane != Control, last_activity_at)`, so unbound reply entries go first. The
   per-peer pass is unchanged. `DtnSyncer::set_preferred_destinations(HashSet<Endpoint>)`
   stores the set and calls `sender.set_preferred`.
5. **Wiring.** New `CoreHandle::dtn_bound_destinations() -> HashSet<Endpoint>`, served from
   the `binding_dir` cache that `resolve_binding` refreshes by tail seq (`core.rs` ~5505).
   `DtnLoop::step` refreshes it on the first step and then at most every
   `BOUND_REFRESH_SECS: i64 = 60` (new `const` in `dtn_loop.rs`).
6. **No ADR change; the stamps stance stays open.** No locked rule moves. The authenticated
   source endpoint orders control frames only; it never gates admission, refusal or
   integrity, so ADR-0013's dumb carrier holds, and a delayed control frame costs latency only
   (ADR-0020 §3). Rejected: applying ADR-0026 §7 stamps instead. The flood needs about one
   message a minute (the N = 60 row), and a stamp is a per-message cost. Any cost an honest
   Pi-class sender pays per message is far below a minute of one attacker core (inferred, not
   measured). Enforcing stamps would also change every sender's adapter and settle the open
   §7 stance, which needs its own Clarification. The threat model says unbound peers still
   wait on that stance.

## Read first

- PR #105 body, "Control queues" divergence. `SEC.22` Pre-decisions 1, 2, 5.
- At e31a96c (re-grep after merge): `airtime.rs` module docs 30-40, `QueueCaps.control`
  152-157, `PeerRoundRobin` 231-287, `enqueue_control` 385-406, `pump` 418-485;
  `dtn_sync.rs` reply constants 209-217, `enqueue_frame` 358, `enqueue_control_frame` 405,
  `send_on` 474, `make_room_for`/`evict_one` 514-540, `poke_unacked` 779,
  `prune_outbound` 812, test harness `honest_ack_and_receipt_under` 1336 and the flood tests
  1531-1568; `dtn_loop.rs` `step` 121-180; `core.rs` `resolve_binding` 5505,
  `binding_directory` 8625.
- ADR-0038 §3 (bindings are enrolled-only), `docs/spec/dtn-bundles.md` §7.3-7.4,
  ADR-0026 §7, ADR-0013 ("bind, do not collapse").

## Design (implement exactly)

### Step 1 — reproduce and profile (Pre-decision 1)
Port the probe from the patch (not the rules) into `dtn_sync` tests and reproduce the #105
column. Add temporary counters (not committed): per-second `Transfer`/`Ack` depth and distinct
destinations; `PeerRoundRobin` evictions, honest vs flood; honest frames sent per turn;
`evict_one` global evictions of the honest entry; pokes per flood identity. Put a table for
N = 1, 5, 30, 60 at 1300 B in the PR body.
### Step 2 — prototype the tiers in the probe, before wiring
Pre-decisions 3-4 with the preferred set given directly (`{honest}`). Run the 12 cells and
the ack row, bound and unbound. If any Acceptance cell misses, STOP and post both tables.
### Step 3 — `airtime.rs` tiers and `set_preferred`. Check: `cargo test -p rrn-protocol airtime`.
### Step 4 — `dtn_sync.rs` cache victim order. Check: `cargo test -p rrn-station --lib dtn_sync`.
### Step 5 — core command and loop refresh (Pre-decision 5). Check: `cargo test -p rrn-station --lib -- dtn_loop core::bound`.
### Step 6 — docs (below)

## Tests (must exist and pass)

- `dtn_sync::a_many_identity_reply_flood_does_not_starve_a_bound_peers_receipt`: the probe
  with `honest` bound, all 12 cells and the ack row. Asserts the Acceptance bounds.
- `dtn_sync::an_unbound_peer_does_no_worse_than_the_per_destination_lane`: same, unbound;
  each cell no later than the #105 column where #105 arrived.
- `dtn_sync::a_bound_peers_reply_flood_does_not_starve_an_unbound_peer`: the single-identity
  reply flood of `a_reply_earning_flood_from_one_peer_does_not_starve_an_honest_peer` with the
  flooder bound; the unbound honest peer meets that test's bounds.
- `dtn_sync::the_global_cache_cap_evicts_unbound_replies_first`.
- `airtime::`: `the_tiers_alternate_one_frame_each`, `a_full_class_evicts_from_the_other_tier_first`,
  `a_preferred_frame_is_evicted_only_when_the_class_is_all_preferred`,
  `the_head_of_either_tier_is_never_evicted`, `set_preferred_re_tiers_queued_destinations`.
- `core::bound_destinations_follow_the_binding_directory`: a superseding binding swaps the
  destination; an unenrolled key's binding never enters.
- Unchanged and green: every existing `airtime`, `dtn_sync` and `dtn_loop` test, above all
  #105's single-identity flood tests, and `outage_72h`.

## Docs

- `docs/spec/dtn-bundles.md` §7.3: "Within each class, destinations bound in the routing
  directory (§7.4) and all other destinations form two tiers that take turns, one frame each.
  A full class evicts from the unbound tier first." `RRNC` bytes unchanged.
- `docs/threat-model.md` control-lane residual (#105 ≈4507-4541): replace the regression
  sentence and table with both new tables. Keep: an unbound peer gets #105's protection only;
  stamps stay off.
- `docs/security/audit-2026-10.md` under RRN-A-036: **Update (<date>, PR #N)**.

## Acceptance

- Gate green. Bound honest peer: in every cell where main arrived, the receipt arrives no
  later than main; where only #105 arrived (200 B at N = 1), it arrives within 12 h; the ack
  arrives no later than main where main acked. Unbound: no cell later than #105 where #105
  arrived. Both tables in the PR body.
- The Step 1 profile table is in the PR body and names the limiter.
- `git diff --stat` shows no `tests/fixtures/` change and no `RRNC`/`RRNF` change.

## Out of scope

- Path requests for new senders: **SEC.36**. Sidecar user separation: **SEC.34**.
- Live-partial eviction under a many-identity flood (`Reassembler::accept_from`; PR #105
  follow-ups). The same predicate could apply there; not in this ticket.
- LXMF stamps (ADR-0026 §7). Preferring bare-hex push targets that have no binding.

## Reviewer prompt must include

1. The preferred set comes only from the log-derived binding directory; nothing a radio peer
   sends can add itself. Endpoints compare lowercase.
2. A bound flooder can take at most half a class; the bound-flooder test proves it.
3. No head is ever evicted, eviction touches `Preferred` only when `Other` is empty, and every
   eviction still clears its `pending` / `pending_requests` key.
4. The 20 % control share and the single token bucket are unchanged.
5. The profile table supports the limiter the design assumes; the bound and unbound tables
   meet Acceptance.
