# SEC.31 — A sale settled through a dispute consumes its stock

**Repo:** station
**Fixes:** RRN-A-022 residual (found in the PR #87 review). No new finding id;
PR body and commits cite RRN-A-022 and ADR-0014 §5/§6.
**Crates / paths:** `rrn-station` (`src/core.rs` — `do_resolve_disputes`,
`m_dispute_resolve`, `attest_sale`, `sale_claim`), tests in `rrn-station/src/core.rs`
`mod tests`. `rrn-dispute` is **not** edited.
**Depends on:** SEC.10 (PR #87) **merged** — this ticket reuses its
`Core::attest_sale(&SaleClaim, tx_id, &snapshot, now)` and `sale_claim`.
**Branch:** `fix/disputed-sale-consumes-stock`
**PR title:** `fix(marketplace): a purchase settled after a dispute consumes its stock`

> **Provenance.** Found while reviewing PR #87 (SEC.10), traced on `dba9c46` +
> the #87 branch. Stock is attested only by `Core::do_sweep`, which only visits
> `Confirmed` transactions (`Settler::find_eligible`). A disputed transaction is
> `Disputed`; when its dispute is rejected or lapses,
> `rrn_dispute::resolution::resolve` → `enact_resolution` → `settle_confirmed`
> (`rrn-dispute/src/resolution.rs:491-525`) settles it directly via `Settler::settle`
> and never reaches `attest_sale`. `find_eligible` never returns it again. So a
> real, agreed purchase that the buyer disputed and lost (or let lapse) settles —
> the provider is paid — but its unit stays on offer: the listing oversells by one
> per such sale. Pre-existing; SEC.10 did not introduce it and did not widen it.

## Goal

A transaction that settles by a dispute's rejection or lapse attests its sale
exactly as it would have had it settled undisputed: ADR-0014 §6 says a rejected
(and §5, a lapsed) dispute "settles normally … balances applying as originally
proposed", so stock must follow too. An upheld dispute voids the transfer and
consumes nothing. The SEC.10 rule (positive buyer → provider payment matching an
unused agreed inquiry at that price) applies unchanged.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Where:** in `rrn-station`, at both call sites of
   `rrn_dispute::resolution::resolve` — the timer (`do_resolve_disputes`) and the
   operator RPC (`m_dispute_resolve`). `rrn-dispute` sits below the marketplace
   attestation and stays unaware of listings; it is not edited. No callback/hook
   into `rrn-dispute`.
2. **When:** only for the four outcomes that settle — `Resolution::Rejected`,
   `Lapsed`, `EscalationRejected`, `EscalationLapsed` (mirror
   `enact_resolution`'s match; write it as an exhaustive `match` or a
   `fn settles(Resolution) -> bool` with every variant listed, so a new variant is
   a compile error, not a silent skip). `Upheld` / `EscalationUpheld` void the
   transfer → nothing. `Pending` / `AwaitingAppeal` / `EscalationPending` →
   nothing.
3. **How:** a private `Core::attest_settled_sale(&mut self, tx_id, now)` that
   derives a fresh `LedgerSnapshot` *after* `resolve` returned, takes
   `sale_claim(snapshot.get(&tx_id)?)`, and calls `attest_sale(&claim, tx_id,
   &snapshot, now)`. The post-settle snapshot is correct here: the tx is now
   `Settled` (its proposal is carried by every state), and every earlier attested
   payment resolves in it. Derive once per settled dispute (disputes are rare; do
   not batch).
4. **A refused or failed attestation never fails the resolution.** The RPC's
   result rows and the timer's `resolved` count are unchanged; `attest_sale`
   already returns `()` and logs.
5. **The listing must still be on offer.** `attest_sale`'s existing gate (active,
   tracks stock) stands: a listing that expired, sold out, or was closed during
   the dispute window takes nothing. This is a residual, stated, not fixed — a
   dispute can outlast a listing.
6. **No wire change, no record kind, no slug, no ADR change, no replay change.**
   Existing logs: any already-resolved disputed sale stays un-attested (history is
   not rewritten; no backfill). PR body states the count of transactions on the
   maintainer's local log that are `Settled` after a dispute and name a listing
   (expected 0).

## Read first

- ADR-0014 §5 (fail open: a lapse settles as confirmed) and §6 (rejected →
  "settles normally"; upheld → voided).
- ADR-0010 "Linking transactions to listings"; the SEC.10 ticket and PR #87 body
  (the attestation rule and its residuals).
- `crates/rrn-dispute/src/resolution.rs`: `resolve` (~270), `enact_resolution`
  (~491), `settle_confirmed` (~518), `Resolution`.
- `crates/rrn-station/src/core.rs`: `do_sweep`, `attest_sale`, `SaleClaim`,
  `sale_claim` (after #87); `m_dispute_raise` (~3901), `m_dispute_resolve`
  (~3984), `do_resolve_disputes` (~4390); tests
  `dispute_lifecycle_over_rpc_raise_read_respond_and_lapse` (~8548) for the
  raise → advance → `dispute_resolve` pattern, and the SEC.10 helpers
  (`pay_naming_listing`, `confirm_as`, `stock_left`, `attestations`,
  `settle_and_confirm`, `seed_station_inquiry`).

## Design (implement exactly)

### Step 1 — `attest_settled_sale` and the outcome predicate
Per pre-decisions 2–4. Update `attest_sale`'s doc comment to say it is reached
from the settlement sweep **and** from a dispute that settles.

### Step 2 — both call sites
In `do_resolve_disputes` and `m_dispute_resolve`, after an `Ok(outcome)` from
`resolve` where the outcome settles, call `self.attest_settled_sale(id, now)`.
Note the borrow: both loops hold `&self.db`-derived values; restructure so the
`&mut self` call is outside any live borrow (collect settled ids, attest after the
loop, is fine — order within one pass does not matter because `attest_sale`
re-reads the listing's attestations per call).

### Step 3 — tests, then docs.

## Tests (must exist and pass)

In `crates/rrn-station/src/core.rs` `mod tests`. The dispute window
(`rrn_dispute::DEFAULT_DISPUTE_WINDOW_SECONDS`) is longer than
`seed_station_inquiry`'s listing life (`NOW + 10_000`), so give the helper an
expiry parameter or add a sibling that seeds the same listing with
`expires_at = None` (or past the window) — do not change the existing tests'
behavior. The station wallet is the buyer in `seed_station_inquiry`, so it can
raise the dispute over RPC (`dispute_raise` signs as the station wallet).
- **`a_purchase_settled_by_a_lapsed_dispute_consumes_one_unit`** — fails on
  `main`: agreed 400, `settle_req`, provider confirms, station raises a dispute,
  advance past the dispute window, `dispute_resolve` → `lapsed`; tx `Settled`,
  one attestation, capacity 11.
- **`a_purchase_settled_by_the_resolution_timer_consumes_one_unit`** — same, but
  through `do_resolve_disputes` instead of the RPC.
- **`an_upheld_dispute_consumes_no_stock`** — seat/rule an uphold (follow the
  existing uphold test's pattern, e.g. `dispute_rule` with `uphold: true` where
  the grace/founder setup allows, or the jury helpers); tx `Cancelled`, capacity 12.
- **`a_disputed_payment_that_is_not_an_agreed_purchase_consumes_no_stock`** — the
  SEC.10 rule still applies on this path: A1 → A2 1 centi naming the listing,
  disputed, lapses → settles, capacity 12.
- **`a_disputed_sale_settling_after_the_listing_expired_consumes_nothing`** —
  the pre-decision 5 residual, pinned: listing expires inside the window; lapse
  settles the tx; no attestation; no panic.
Existing: every dispute, sweep, settle-inquiry and SEC.10 test stays green unchanged.

## Docs

- `docs/threat-model.md`, the "Tampering — a sale attested for a payment that
  bought nothing" section (added by SEC.10): extend *Mitigation* with one
  sentence — a payment that settles by a rejected or lapsed dispute is attested
  by the same rule (ADR-0014 §6) — and add to *Residual*: a dispute that outlasts
  the listing settles without consuming stock; disputed sales resolved before
  this change stay un-attested.
- `docs/security/audit-2026-10.md` under RRN-A-022, after the PR #87 Update:
  "**Update (<date>, PR #N)** — A purchase that settles because its dispute was
  rejected or lapsed now consumes its unit under the same rule; an upheld dispute
  consumes nothing."

## Acceptance

- Gate green (PROCESS.md). `a_purchase_settled_by_a_lapsed_dispute_consumes_one_unit`
  fails on `main` (capacity 12, no attestation) and passes on the branch.
- `git diff main --stat` shows no change under `crates/rrn-dispute/` or any
  `tests/fixtures/`.
- PR body: pre-decisions as resolutions, the local-log count (pre-decision 6),
  the residuals (pre-decision 5, no backfill).

## Out of scope

- Re-validating attestations on replay, or backfilling past disputed sales.
- The SEC.10 rule itself (amount sign, agreement matching, admit-all closure).
- Equivocation-case resolution (ADR-0025) — it neither settles nor voids a
  transaction.
- Dispute readers' signer checks — **SEC.30**.
- Any edit to `rrn-dispute`.

## Reviewer prompt must include

1. Exactly the four settling outcomes attest; upheld and pending outcomes never
   do; the predicate is exhaustive (a new `Resolution` variant fails to compile).
2. Both `resolve` call sites (timer and RPC) attest; no third settlement path
   exists that skips attestation (`git grep -n "\.settle(" crates/*/src`).
3. A refused or failed attestation never changes the resolution result or count.
4. The snapshot passed to `attest_sale` is taken after the settlement and resolves
   both the current tx and every earlier attested payment.
5. No edit to `rrn-dispute`, no fixture/record/replay change; no ticket or finding
   id in source.
