# SEC.36 — Forged unknown senders cannot lock an honest new radio sender out

**Repo:** station
**Fixes:** RRN-A-036 residual of the RRN-A-048 signature check (PR #105 review). **Medium
until Step 1 measures the announce inference; Low if it holds.** Not a pilot gate.
**Crates / paths:** `crates/rrn-station/tests/it/reticulum_spike.rs`,
`docs/threat-model.md`, `docs/security/audit-2026-10.md`; Step 2 only:
`scripts/reticulum/lxmf_adapter.py`, `crates/rrn-station/src/reticulum.rs` (stubbed-adapter
test).
**Depends on:** PR #105 merged (SEC.22 Pre-decision 8: `PathRequestLimiter`). No ADR change.
**No wire, pipe or fixture change.**
**Branch:** `fix/radio-new-sender-path-requests`
**PR title:** Step 1 only: `test(station): show that an announcing radio sender needs no path request`;
with Step 2: `fix(station): admit radio path requests at random so forged senders cannot lock out a new one`

> **Provenance.** #105's adapter drops an LXMF message whose signature did not validate and,
> for `SOURCE_UNKNOWN`, calls `RNS.Transport.request_path` so the sender's next message
> validates. `PathRequestLimiter` (`lxmf_adapter.py` 41-67 at e31a96c) allows one request
> per source per 10 min and 6 a minute overall, first come. Measured in the adapter under
> stubs with a virtual clock (`SEC.36-probe_path_starve.py`): forged unknown-source messages
> at 0.1/s, each from a new source, kept an honest new sender (first message at 100 s, then
> the `DtnSyncer` poke backoff) from any path request for 24 h, across 53 attempts. Rerun
> 2026-12-09: starved at attacker phases 1, 2.5, 5 and 7.5 s; at 0 and 9.9 s the honest
> message hit a window edge and got through (100 s, 310 s).

## Goal

Step 1 settles, on real `rnsd` 1.5.2 and `lxmf` 1.1.1, whether an RRN sender ever needs the
path request. The adapter announces at boot (`:120`) and every 30 s (`:159-163`). If an
announced identity is recalled by the receiving station, its first message validates and
the limiter never matters. If that holds, the ticket ends at Low with a test and docs. Step 2,
only if it does not, makes the limiter fair enough that forged senders cannot hold an honest
newcomer out indefinitely.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Measure on the `reticulum-spike` lane** (`workflow_dispatch`, real `rnsd` over local
   TCP, no radio). New `#[ignore]` test in `reticulum_spike.rs`,
   `an_announcing_sender_is_heard_while_forged_senders_spend_the_path_budget`:
   - Station side: `rnsd` A (`boot_rnsd`) plus the production adapter (`adapter_script()`),
     spawned by the test with stdin, stdout and stderr piped and spoken to in the adapter's
     pipe framing (`u32` length, `u16` endpoint length, endpoint, frame).
   - Forger: a Python helper on `rnsd` B that sends LXMF messages to A's delivery
     destination from a new `RNS.Identity` each time, never announcing, at 1 a second for
     the whole test. Its rate sits well above the 6-a-minute budget.
   - Honest sender: a second production adapter on `rnsd` B, spawned the same way 60 s into
     the flood. It announces at boot as shipped. The test writes one frame to it for A, then
     a second frame 45 s later.
   - Assert both honest frames come out of the station adapter's stdout within 90 s of being
     sent, and the station adapter's stderr holds no `dropping unauthenticated LXMF message
     from <honest hex>` line. Assert it holds at least 30 such lines for forged sources,
     which shows the drop path ran.
   - Control, same test: a helper identity on B that never announces sends twice, 45 s
     apart. Assert its first message is logged as dropped. This shows what the announce
     buys. It is not asserted to get through.
   - Restart case: stop and restart `rnsd` A and its adapter after the honest frames, then
     have the honest sender send again. Assert delivery within 60 s; the next 30 s announce
     covers a lost cache.
   - Run the scenario 5 times in one dispatch (a loop in the test). Record each run's
     delivery times in the PR body.
2. **Decision rule.** If every run passes, the inference holds. Land the test, lower the
   residual to Low, and skip Step 2. If any honest message is dropped as `SOURCE_UNKNOWN`
   while announces flow, go to Step 2 and paste the failing stderr in the PR body. The lane
   cannot measure announce loss or the RNS announce cap on a real LoRa link. Say so in the
   docs; RNode runs stay human-gated.
3. **Step 2 rule, only if needed: randomized admission.** Replace first-come with a draw.
   `PathRequestDraw` in the adapter, new constants beside the existing two:
   `PATH_REQUEST_DRAW_SECS = 10` (keeps 6 a minute), `PENDING_SOURCE_TTL_SECS = 3600`, and
   `MAX_PENDING_SOURCES = 1024`. `offer(source_hash)` records or refreshes the source with
   `now`, unless it was granted within `SOURCE_PATH_REQUEST_WINDOW_SECS`. An entry lives
   3600 s from its last offer, longer than the 1800 s poke backoff cap, so an honest retrier
   stays a candidate between retries. A full set replaces a uniformly random entry. A daemon
   thread wakes every second. At most once per `PATH_REQUEST_DRAW_SECS`, it picks a uniformly
   random pending source, removes it, marks it granted and calls `request_path`. The random
   source and the clock are injectable for tests.
   Evidence, from a simulation of the rules, not of the adapter (`SEC.36-admission-sim.py`):
   - At 0.1/s, first come never grants the honest sender in 24 h (the probe). The draw
     grants it at a median of 110 s and a p95 of 160 s (100 seeds).
   - At 1/s the draw's median is 13180 s and its p95 is 71570 s. No seed out of 30 went 24 h
     without a grant.
   - No identity-blind rule holds once a fresh-identity flood runs well above the budget.
     The draw turns "never" into hours.
   Rejected:
   - Per-source token buckets. The per-source limit already exists, and a per-source bucket
     cannot bound the total, which is why the global budget exists.
   - Preferring sources that retried. It holds at 1/s, at 140 s, but an attacker who sends
     each identity twice defeats it: median 13660 s, and 14 of 30 seeds never granted.
   - Preferring sources with a validated signature on a later message. Only a returning
     sender has one, and the starved case is first contact.

## Read first

- `scripts/reticulum/lxmf_adapter.py` at e31a96c: constants 41-42, `PathRequestLimiter`
  45-67, announce at boot 120, `on_delivery` 132-147, `announce_loop` 159-165, outbound
  `has_path`/`request_path` 183-184.
- `crates/rrn-station/tests/it/reticulum_spike.rs`: module docs 1-40,
  `originate_receipt_round_trip_over_two_real_rnsd` 395-512 (ports, wire-speed budget, its
  own `rnsd` instance names); the `reticulum-spike` job in `.github/workflows/ci.yml` ~213.
- `crates/rrn-station/src/reticulum.rs` 469-: the stubbed-adapter test and its `path_log`.
- `docs/threat-model.md` residual (#105 head ≈4494-4506); ADR-0026 §3 and §7.

## Design (implement exactly)

### Step 1 — the spike test (Pre-decisions 1-2)
Check: dispatch `reticulum-spike` on the branch; link the run in the PR body.
### Step 2 — only if Step 1 fails: the draw (Pre-decision 3)
Add a `seed` argument to the probe and port it beside the stubbed-adapter test. Extend
`the_production_adapter_drops_forged_messages_and_never_kills_the_reader` so that under a
forged flood a repeating honest source gets a path request. The test must fail on the
first-come limiter. Check: `python3 -m py_compile scripts/reticulum/lxmf_adapter.py`,
`cargo test -p rrn-station --lib reticulum`, then the spike lane again.
### Step 3 — docs (below)

## Tests (must exist and pass)

- `reticulum_spike::an_announcing_sender_is_heard_while_forged_senders_spend_the_path_budget`
  (Pre-decision 1). Green 5 of 5 on the lane.
- Step 2 only: the extended stubbed-adapter test. The probe, at 0.1/s over 100 seeds, grants
  the honest sender by 300 s in at least 95; at 1/s over 30 seeds, none goes 24 h without a
  grant. Numbers go in the PR body.
- Existing: both spike tests, the stubbed-adapter test, and every `reticulum` and `sidecar`
  test stay green.

## Docs

- `docs/threat-model.md` residual: replace "should let the station learn its path from the
  announce without the request (inferred, not measured). A follow-up tracks this." with the
  measured result. If it holds, write: "Measured on real `rnsd` and LXMF over TCP: a sender
  that announces is recalled and its messages validate without a path request, under a
  forged-sender flood at 1 a second. Announce loss on a real radio link is not measured."
  If Step 2 ran, state the draw and its simulated numbers.
- `docs/security/audit-2026-10.md` under RRN-A-048: **Update (<date>, PR #N)** with the
  measured result and the severity (Low if it holds).
- The adapter header's "Verified against" line is updated only if the lane ran.

## Acceptance

- Gate green. The spike lane is green with the new test (run link in the PR body).
- Step 1 result and severity stated in the PR body. If Step 2 ran, the probe and sim tables
  are in it, and the extended stubbed test fails on the first-come limiter.
- `git diff --stat`: no Rust source outside tests changes in Step 1. No fixture, pipe or
  `RRNF`/`RRNC` change in either step.

## Out of scope

- Control-lane fairness under many identities: **SEC.35**. Sidecar user: **SEC.34**.
- LXMF stamps (ADR-0026 §7). RNode field runs (human-gated). Outbound `request_path` for
  a destination with no path (`:183-184`) is station-initiated and not reachable by a forger.

## Reviewer prompt must include

1. The spike test saturates the path budget while the honest sender runs, and the forger
   never announces.
2. The honest-sender assertion is about validation: no unauthenticated drop for its source.
   Delivery alone is not enough.
3. The severity change follows Pre-decision 2's rule and the docs say what the TCP lane
   cannot show about radio.
4. Step 2 only: the draw keeps the 6-a-minute total and the 10 min per-source window. An
   honest retrier stays pending between retries, and randomness and clock are injectable.
