# SEC.10 — Stock consumed only by a payment to the listing's provider

**Repo:** station
**Fixes:** RRN-A-022 (Medium).
**Crates / paths:** `rrn-marketplace` (`src/inquiry.rs` — one new pure fn),
`rrn-station` (`src/core.rs` — `do_sweep`, `attest_sale`, `linked_listing`),
tests in `rrn-station/src/core.rs` `mod tests` and `rrn-marketplace` unit tests.
**Depends on:** none. No ADR change, no wire change: `TransactionProposal.listing_id`
and `StockConsumed` keep their shapes and fixtures; no mobile handoff. This is
the "stock attestation binding" SEC.2 lists as out of scope.
**Branch:** `fix/stock-consumed-only-by-agreed-purchase`
**PR title:** `fix(marketplace): consume stock only for an agreed purchase paid to the provider`

> **Provenance.** Traced by reading at `791db58`. `do_sweep`
> (`core.rs:2437-2479`) captures each due transaction's `listing_id` via
> `linked_listing` (`core.rs:7506-7510`) and, once it settles, `attest_sale`
> (`core.rs:2487-2519`) signs a `StockConsumed` if the listing is active and
> tracks stock. Nothing checks the payment's receiver, sender, or amount; replay
> (`lifecycle.rs` `fold_consumed` 502-517, `state_of` 891-918) counts every
> station-signed attestation. A member pays a second key of their own 1 centi
> *n* times naming a competitor's listing and the station attests *n* sales: the
> listing reads `SoldOut` and leaves the index. The station signs a false
> statement on the log, under the ADR-0005 authority members trust it with.

## Goal

The settlement sweep signs a `StockConsumed` only when the settled payment is a
purchase the provider agreed to: it runs buyer → provider for a positive amount,
and the buyer holds an unused agreed inquiry on that listing at exactly that
price. Every other listing-linked payment still settles normally; it consumes no
stock. One agreed inquiry consumes at most one unit.

## Pre-decisions (maintainer-recorded; implement as written)

1. **The rule — all of, evaluated at the sweep (the write path):**
   (a) `amount_centi > 0` (a payment request, `≤ 0`, debits the receiver; it is
   never a purchase); (b) `receiver == listing.provider`; (c) `sender !=
   listing.provider`; (d) `prior < entitled`, where `entitled` = the number of
   inquiries on this listing whose `buyer == sender` and whose close is
   `Agreed { final_price_centi == amount_centi }`, and `prior` = the number of
   `StockConsumed` records already on this listing whose `tx_id` resolves (in the
   sweep's ledger snapshot) to a proposal with the same sender and amount. A
   `tx_id` that does not resolve counts toward nothing.
2. **Both legitimate paths already satisfy it.** The phone pays a listing only
   from an agreed inquiry (`mobile/src/ledger/useLedger.ts:925-944`), and the
   station only via `marketplace_settle_inquiry` (`core.rs:2158-2235`, which pays
   the provider the agreed price). No legitimate flow changes behavior.
3. **Inquiry validity for this check uses an admit-all closure**
   (`|_: &Listing, _: &Address| true`), not `inquiry_admits`. The question is
   whether the provider signed consent to this sale; requirement re-evaluation
   against the reputation cache is RRN-A-041's open clause and must not make a
   real sale fail to consume stock (that direction oversells). SEC.2's
   buyer == provider and sign rules in `scan` still apply when merged.
4. **Pure helper in `rrn-marketplace/src/inquiry.rs`:**
   `pub fn purchases_entitled(inquiries: &BTreeMap<InquiryId, InquiryRecords>,
   listing: &Listing, buyer: &Address, payee: &Address, amount_centi: i64) ->
   usize` — returns 0 unless (a)–(c) hold, else the count in (d). `core.rs`
   computes `prior` and compares. Doc comment states the rule and cites ADR-0010
   "Linking transactions to listings" and ADR-0005.
5. **Sweep plumbing.** `do_sweep`'s `due` becomes `Vec<(TransactionId,
   Option<SaleClaim>)>` with a private `struct SaleClaim { listing_id, buyer,
   payee, amount_centi }` built from the proposal (rename `linked_listing` →
   `sale_claim`, keep a `linked_listing` wrapper only if another caller needs it —
   today only `do_sweep` and test `core.rs:10776` use it). `attest_sale(claim,
   tx_id, &snapshot, now)` takes the pre-settle snapshot (the prior txs are in it)
   and re-reads `listing_records` per call, so two payments settling in one sweep
   against one agreement consume one unit.
6. **A refused attestation is not an error.** Log
   `tracing::info!(tx = ?tx_id, listing = ?claim.listing_id, "listing-linked payment
   consumes no stock: not an agreed purchase from the provider")`; write nothing.
7. **Replay is unchanged — the station's signed decision stands** (ADR-0022 §1,
   ADR-0005): `fold_consumed` keeps counting station-signed records. Attestations
   already on a log stay (station-signed history is not rewritten); the PR body
   states how many exist on any log the maintainer runs (expected 0 pre-pilot).
   Re-validating attestations on replay would cross into ledger derivation inside
   the marketplace fold for no gain on an honest writer.
8. **No new refusal slug, record kind, or field.** `listing_id` on proposals stays
   an unvalidated claim at admission (the ledger sits below the marketplace and
   cannot see listings); only the station's attestation is gated.
9. **Residuals, stated in the PR body and threat model:** a zero-price Goods
   listing is never decremented by a payment (the provider closes it); an
   agreement need not precede the payment in log order — at settlement time it
   must exist.

## Read first

- ADR-0010 "Linking transactions to listings" and the surfaces table
  (`docs/adr/0010-marketplace-data-model.md:105-120`, `:203-218`); ADR-0005.
- `crates/rrn-station/src/core.rs`: `do_sweep` (2437-2479), `attest_sale`
  (2487-2519), `m_marketplace_settle_inquiry` (2158-2235), `proposal_of`
  (7493-7501), `linked_listing` (7506-7510); tests: `test_core` (7637), `NOW`
  (7993), `seed_station_inquiry` (10658), `seed_agreed_inquiry` (10566),
  `settle_req` (10745), `settling_an_agreed_inquiry_pays_the_provider_at_the_agreed_price`
  (10754), the Engine propose/confirm pattern in
  `dispute_lifecycle_over_rpc_raise_read_respond_and_lapse` (7813).
- `crates/rrn-marketplace/src/lifecycle.rs`: `StockConsumed` (350-385),
  `ListingRecords` (400-442), `fold_consumed` (502-517), `listing_records`
  (602-611), `append_stock_consumed` (747-762), `state_of` (891-923).
- `crates/rrn-marketplace/src/inquiry.rs`: `InquiryOutcome` (344), `InquiryRecords`
  (502-560), `all_inquiry_records` (789-797).

## Design (implement exactly)

### Step 1 — `purchases_entitled` in `rrn-marketplace`
Per pre-decision 4. Check: `cargo test -p rrn-marketplace`.

### Step 2 — the sweep
Per pre-decisions 1, 3, 5, 6. In `attest_sale`, keep the existing
`tracks_stock` check first (cheap), then `all_inquiry_records(&log, &station_pk,
&admit_all)`, `purchases_entitled(..)`, count `prior` over
`listing_records(..).consumed` via the snapshot, and append only if `prior <
entitled`. Update `attest_sale`'s and `do_sweep`'s doc comments ("one settled,
listing-linked payment consumes one unit" is no longer the rule). Check:
`cargo test -p rrn-station --lib sweep` and `--lib settle`.

### Step 3 — tests (below), then docs.

## Tests (must exist and pass)

In `crates/rrn-station/src/core.rs` `mod tests` (set `core.settlement =
SettlementConfig::uniform(10)` and advance the clock 11 s so the seeded listing,
which expires at `NOW + 10_000`, is still active at the sweep; if SEC.4 has
merged, enroll the fresh keys with its helper first):
- **`a_payment_naming_someone_elses_listing_consumes_no_stock`** — the RRN-A-022
  regression, fails today: provider P lists Goods with capacity 12; attacker keys
  A1 → A2 propose 1 centi with `with_listing(ListingRef(listing.id))`, A2
  confirms, five times (nonces 0–4); sweep; all five `Settled`, no
  `StockConsumed` on the log, `compute_state` reports `Active` with capacity 12.
- **`a_payment_to_the_provider_without_an_agreement_consumes_no_stock`** — A pays
  P 1 centi naming the listing; settles; capacity 12.
- **`an_agreed_purchase_consumes_exactly_one_unit`** — `seed_station_inquiry(..,
  Some(400))`, `settle_req`, provider confirms, sweep → capacity 11; then a second
  direct station → provider proposal at 400 naming the listing (not via
  `settle_req`, which is idempotent), confirmed and settled → capacity still 11.
- **`two_agreed_purchases_settling_in_one_sweep_consume_two_units`** — two agreed
  inquiries by the station wallet at 400 on the **same** listing (the second
  opened by hand with a different `initial_message`, since `seed_station_inquiry`
  creates a fresh listing per call and identical opens share a content address),
  two payments, one sweep → capacity 10.
- **`a_payment_at_other_than_the_agreed_price_consumes_no_stock`** — agreed 400,
  paid 399 → capacity 12.
In `crates/rrn-marketplace/src/inquiry.rs` tests:
- **`purchases_entitled_requires_provider_payee_positive_amount_and_agreement`** —
  one case each for (a), (b), (c) returning 0; an open (unclosed) inquiry and a
  `DeclinedByBuyer` close count 0; two agreed inquiries at the price count 2; an
  agreed inquiry by a different buyer counts 0.
Existing: every settle-inquiry, sweep, and lifecycle test stays green unchanged.

## Docs

- `docs/threat-model.md` `rrn-marketplace`, after "Elevation of privilege — the
  station signing beyond its remit" (~1897-1913), add **"#### Tampering — a sale
  attested for a payment that bought nothing"**: *Threat:* any settled payment
  naming a listing consumed a unit, so a member could sell out a competitor's
  listing by paying themselves. *Mitigation:* the sweep attests a sale only for a
  positive buyer → provider payment matching an unused agreed inquiry at that
  price (tested). *Residual:* attestations already on a log stand; `listing_id`
  on a proposal is an unvalidated claim at admission (only the attestation is
  gated); a zero-price Goods listing is never decremented by payment; the
  agreement must exist at settlement, not before the payment in log order.
- The note at ~1832-1846 is SEC.2's to correct; do not duplicate it.
- `docs/security/audit-2026-10.md` under RRN-A-022: "**Update (<date>, PR #N)** —
  Fixed. The settlement sweep signs `StockConsumed` only for a positive payment
  from a buyer to the listing's provider that matches an unused agreed inquiry at
  that price; other listing-linked payments settle and consume nothing.
  Attestations already on a log are not rewritten."

## Acceptance

- Gate green. `a_payment_naming_someone_elses_listing_consumes_no_stock` fails on
  `main` (capacity 7, five attestations) and passes on the branch.
- `cargo test -p rrn-station --test it cross_platform_listing` and
  `cross_platform_contract` pass without `RRN_REGEN`; no change under `tests/fixtures/`.
- PR body: pre-decisions as resolutions, the count of existing attestations
  (pre-decision 7), the residuals (pre-decision 9).

## Out of scope

- Negative offers/agreed prices and contract bounds — **SEC.2**.
- Inquiry validity re-decided against the reputation cache (RRN-A-041 third
  clause) — unassigned residual; this ticket sidesteps it (pre-decision 3).
- Self-sends and standing accrual (RRN-A-017) — **SEC.5**.
- Any change to `TransactionProposal`, `StockConsumed`, or the replay fold.

## Reviewer prompt must include

1. All four conditions of pre-decision 1 are checked before any `StockConsumed`
   is signed, and `prior` resolves txs through the snapshot by sender and amount.
2. Two payments in one sweep against one agreement produce one attestation (the
   listing records are re-read per call, not cached across the loop).
3. The check uses an admit-all closure, not `inquiry_admits`, with the reason in
   a comment.
4. A refused attestation never blocks or fails the settlement it follows.
5. No signed-record, fixture, or replay-fold change; no ticket or finding id in source.
