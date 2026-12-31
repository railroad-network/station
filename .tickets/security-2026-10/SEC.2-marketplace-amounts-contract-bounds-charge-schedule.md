# SEC.2 — Marketplace amounts, contract bounds, and the charge schedule

**Repo:** station
**Fixes:** RRN-A-014 (High), RRN-A-015 (High), RRN-A-041 (Low — the contract
parts: schedule/notice on party timestamps, charges bypass the tier gate),
RRN-A-038 (Low — the marketplace part: `inquiry.rs:546`, `contract.rs:490`, `:503`).
**Crates / paths:** `rrn-marketplace` (`listing.rs`, `inquiry.rs`, `contract.rs`),
`rrn-station` (`core.rs` — `do_charge_contracts`, `channel_submit_inquiry`;
`contract_view.rs`), tests in `rrn-station/src/core.rs` `mod tests`.
**Depends on:** none. No ADR change. SEC.6 (ledger lane) changes what the
debt floor *reads*; this ticket does not touch the floor.
**Branch:** `fix/marketplace-amounts-and-contract-bounds`
**PR title:** `fix(marketplace): bound contract terms and amounts, anchor the charge schedule on admission, refuse self-inquiry`

> **Provenance.** The audit reproduced two High findings in `core.rs` unit
> tests (`.tickets/security-2026-10/audit-repro-tests.rs`,
> `audit-repro-results.txt`). RRN-A-014: a Services listing with
> `Frequency::Custom(1)` and `duration_periods: 4_000_000_000`, a self-inquiry
> (buyer == provider), an `Agreed` close, and a contract with `started_at: 0`
> were all admitted; one `do_charge_contracts` sweep appended 1001 charges at
> clock 1000 — about 1.76e9 at a real clock, on the single core thread, forever,
> and again after every restart. RRN-A-015: a buyer offered −2000 on a negotiable
> listing, the provider accepted (the phone shows "Accept 20.00", RRN-M-011), the
> buyer signed a contract at −2000/period; four charges later the provider sat at
> −8000 against a −2000 floor. Neither path has a tier or floor check.

## Goal

A recurring listing's cadence, a contract's terms, and every negotiated amount
are bounded at the write path and re-bounded on replay; one contract can
never append more than a fixed number of charges per sweep or per lifetime;
the charge schedule and the notice window run from the admission clock
(ADR-0022); a member cannot inquire against their own listing; a
Goods/Services negotiation can never carry a negative amount; a per-period
contract amount is positive and under the Phase-1 tier ceiling (ADR-0011).
Records already on a log that break the new bounds are **skipped on replay,
never halt it**, and a hostile contract already admitted cannot wedge the sweep.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Sign rule for offers, counter-offers and agreed prices — per listing
   surface, decided at the append path and in `scan`, never in
   `InquiryOpened::validate` / `InquiryMessage::validate`** (those are
   context-free and the inquiry fixture's vector 2 carries a "subsidy-shaped"
   offer of −300 built through `InquiryOpened::new`; it must keep building).
   ADR-0010 "The three surfaces": Goods and Services `pricing.amount_centi >= 0`;
   Commons "may be `<= 0`" (a subsidy). Rule:
   - Listing on **Goods** or **Services**: `initial_offer_centi`,
     `counter_offer_centi`, and `Agreed { final_price_centi }` must be `>= 0`.
   - Listing on **Commons** whose own `pricing.amount_centi < 0` (a published
     subsidy): any sign is allowed — the provider fixed the direction by signing
     the listing; the negotiation is over size.
   - Listing on **Commons** with `pricing.amount_centi >= 0`: `>= 0`.
   A buyer can never flip who pays whom; only the provider's signed listing can.
   New error variant `InquiryError::NegativeAmountNotAllowed { surface: Surface,
   amount_centi: i64 }` (returned from `append_inquiry_opened`,
   `append_inquiry_message`, `append_inquiry_closed`); on replay the offending
   record is skipped exactly as an unentitled one is.
2. **Per-period contract amount:** `1 ..= TIER_3_FLOOR_CENTI - 1` (i.e.
   `0 < amount < rrn_ledger::tier::TIER_3_FLOOR_CENTI`, 49.99 Commons). Zero is
   refused — a free recurring service needs no direct debit — and a Tier-3+
   amount is refused because a `ContractCharge` is a station-signed balance move
   that never passes `Engine::submit_proposal`'s tier gate. Recurring is
   Services-only, so no Commons sign case arises. Enforced in
   `ServiceContract::validate` (new `ContractError::AmountOutOfRange {
   amount_centi, max }`). `rrn-marketplace` already depends on `rrn-ledger`.
3. **Early-termination penalty:** `0 ..= TIER_3_FLOOR_CENTI - 1`, in both
   `Listing::validate` (recurring terms) and `ServiceContract::validate`. The
   penalty rides the same `ContractCharge` kind; same ceiling, same reason.
   Variant: reuse `NegativePenalty` for `< 0`; add `PenaltyTooLarge {
   penalty_centi, max }` to both `ListingError` and `ContractError`.
4. **Cadence bounds** (new `pub const`s in `listing.rs`, applied to
   `RecurringTerms` in `Listing::validate` and to `ContractTerms` in
   `ServiceContract::validate`):
   - `MIN_CUSTOM_PERIOD_SECS: u32 = 3_600`. One hour is the shortest cadence a
     human service plausibly bills at, and it keeps the committed cross-platform
     contract fixture (vector 2 uses `Custom(3600)`,
     `crates/rrn-station/tests/it/cross_platform_contract.rs:192`) valid, so
     **no fixture changes**. `Custom(0)` keeps its existing error.
   - `MAX_DURATION_PERIODS: u32 = 366`. A year of daily service, seven of
     weekly, thirty of monthly; a longer commitment is a new contract. This is
     the lifetime bound on charges per contract (≤ 366 period charges + 1
     penalty).
   - `MAX_NOTICE_PERIOD_DAYS: u32 = 366`.
   New variants `ListingError::RecurringPeriodTooShort { secs, min }`,
   `RecurringDurationTooLong { periods, max }`, `RecurringNoticeTooLong { days,
   max }` and the same three on `ContractError`.
5. **Schedule and notice are anchored on admission (ADR-0022).** `ContractRecords`
   gains `admitted_at: i64` (the contract entry's `created_at`) and
   `termination_admitted_at: Option<i64>`; `scan` fills them from the
   `LogEntry`. `period_due_at(index) = admitted_at.saturating_add(i64::from(index)
   .saturating_mul(period_secs()))`; `termination_effective_at =
   termination_admitted_at + notice`. `started_at` and `requested_at` stay in
   the signed records as testimony and enter no arithmetic. No plausibility
   refusal is added for them (the phone signs both as "now"; a refusal would be
   a new front-door error for nothing).
6. **Views keep their field names; `started_at` reports the admission anchor.**
   `ContractDetailView.started_at` and `ContractRow.started_at`
   (`contract_view.rs:68`, `:122`) are filled from `records.admitted_at`, so
   `next_charge_due` and `started_at` stay consistent. **Not a signed-record wire
   change** (the CBOR of `ServiceContract` is untouched); it is a JSON-view
   value-semantics change the phone already tolerates (it signs
   `started_at = now`, `mobile/src/marketplace/useMarketplace.ts:473`). No
   mobile ticket is needed; say so in the PR body.
7. **Per-sweep cap:** `MAX_CHARGES_PER_CONTRACT_PER_SWEEP: u32 = 24` in
   `core.rs` (one day of hourly periods). The `while let` in
   `do_charge_contracts` stops after 24 appends for a contract; the backlog
   continues next sweep (`contract_charge_interval_secs`, default 300). The
   penalty charge does not count toward the cap.
8. **Buyer == provider is refused** at `append_inquiry_opened` (new
   `InquiryError::BuyerIsProvider`) and skipped in `scan`. Checked before the
   requirements gate so the error names the real reason.
9. **Replay treatment of already-admitted violators — skip, never halt.**
   - A `listing.v1` whose recurring terms break the new bounds fails
     `Listing::validate` and is dropped by `fold_created` — the listing is
     invisible (existing rule for an invalid creation record).
   - An `InquiryOpened` with a disallowed sign or buyer == provider is skipped
     in `inquiry::scan`; messages and closes naming it fall through as today.
   - A message with a disallowed counter-offer is skipped; an `Agreed` close
     with a disallowed price is skipped (the inquiry stays open and expires).
   - A `ServiceContract` failing `validate` is skipped by `contract::scan`
     (`check_contract` already calls `validate()`), so `all_contract_records`
     never returns it and the sweep never charges it. Already-appended charges
     for it stay on the log and in balances (station-signed history is not
     rewritten); state the count in the PR body if the pilot log has any.
   The repro `audit_repro_contract_sweep_is_unbounded` is turned into the
   regression for this: after the fix the hostile records are refused at the
   front door, and a second variant appends them raw and asserts the sweep
   appends nothing.
10. **No new refusal slugs.** Marketplace kinds are not DTN-routable
    (`route_dtn_record` answers `UnroutableKind`), so no
    `RefusalReason`/`dtn-bundles.md` §3 change. Errors surface as
    `INVALID_PARAMS` with the variant's `Display` text, as today.
11. **Floor-checking contract charges is out of scope** (ADR-0018 territory).
    Do not add one. Note in the PR body that SEC.6 changes what the floor reads.
12. **Inquiry TTL stays on party timestamps.** `is_stale` only gets saturating
    arithmetic (RRN-A-038); anchoring the TTL on admission is not in this ticket.
    Record it as a residual in the PR body.

## Read first

- `CLAUDE.md`, PROCESS.md; ADR-0010 "The three surfaces" and "Pricing"
  (`docs/adr/0010-marketplace-data-model.md:86-135`); ADR-0011 (tier ceiling,
  `crates/rrn-ledger/src/tier.rs:36-60`); ADR-0022 Decision (`docs/adr/0022-admission-clock-time-trust.md:40-56`);
  ADR-0018 Consequences (`docs/adr/0018-debt-floor.md:106-113`, the "contract
  terms are bounded" sentence this ticket makes true).
- `crates/rrn-marketplace/src/listing.rs`: `Frequency` (401-424),
  `RecurringTerms` (465-474), `Listing::validate` (658-742), `ListingError` (748-837).
- `crates/rrn-marketplace/src/inquiry.rs`: `validate` fns (216-224, 291-302),
  `agreed_price_ok` (643-650), `standing_offer` (660-670), `scan` (699-774),
  `append_inquiry_opened` (852-888), `append_inquiry_message` (891-924),
  `append_inquiry_closed` (931-984), `is_stale` (546), `InquiryError` (1013-1100).
- `crates/rrn-marketplace/src/contract.rs`: `ContractTerms::matches` (162-168),
  `ServiceContract::validate` (302-315), `ContractRecords` (453-578 —
  `period_due_at` 489-491, `termination_effective_at` 501-505,
  `next_due_charge` 517-532, `state` 549-577), `check_contract` (684-741),
  `scan` (769-806), `ContractError` (922-999).
- `crates/rrn-station/src/core.rs`: `do_charge_contracts` (2728-2811),
  `channel_submit_inquiry` (6054-6093), `channel_submit_contract` (6223-6258),
  `recurring_terms_from` (7194-7223), `PENALTY_PERIOD_INDEX` (7365-7369),
  `run_contract_detail` / `run_my_contracts` (6594-6635); tests: `test_core`
  (7637), `NOW` (7993), `CONTRACT_*` consts (10513-10517),
  `seed_agreed_inquiry` (10566), `seed_contract_terms` (10618), `seed_contract` (10629).
- `crates/rrn-station/src/contract_view.rs:125-230`.
- `crates/rrn-station/tests/it/cross_platform_contract.rs` and
  `cross_platform_inquiry.rs` — must pass unchanged (no fixture regeneration).
- `.tickets/security-2026-10/audit-repro-tests.rs` lines 94-161 and 209-275.

## Design (implement exactly)

### Step 1 — bounds in `rrn-marketplace`
`listing.rs`: add the three consts (pre-decision 4) and extend
`Listing::validate` for `recurring`: period ≥ min (Custom only), duration ≤
max, notice ≤ max, penalty in range (pre-decision 3). `contract.rs`: extend
`ServiceContract::validate` with the same cadence/notice/penalty checks plus
the amount range (pre-decision 2). Check: `cargo test -p rrn-marketplace`
and the two cross-platform tests in `rrn-station` still pass.

### Step 2 — sign rule and self-inquiry in `inquiry.rs`
Add `fn amount_sign_ok(listing: &Listing, amount_centi: i64) -> bool`
(pre-decision 1). Apply it to `initial_offer_centi` in `append_inquiry_opened`
and `scan` (opened), to `counter_offer_centi` in `append_inquiry_message` and
`scan` (message), and inside `agreed_price_ok` (so `append_inquiry_closed` and
`scan` both get it). Add `BuyerIsProvider` to `append_inquiry_opened` (before
`check_requirements`) and to `scan` (`opened.buyer == listing.provider` →
skip). `is_stale`: `now.saturating_sub(self.last_activity_at()) > INQUIRY_TTL_SECS`.

### Step 3 — admission-anchored schedule in `contract.rs`
Add `admitted_at` / `termination_admitted_at` to `ContractRecords`
(pre-decision 5); `ContractRecords::new(contract, listing, admitted_at)`;
`scan` sets `terminated` and `termination_admitted_at` together from
`entry.created_at`. Rewrite `period_due_at`, `natural_end_at`,
`termination_effective_at` with saturating arithmetic on the anchor. Update
the doc comments on `started_at` / `requested_at` to say "testimony;
scheduling runs from admission (ADR-0022)". Existing `contract.rs` tests
construct `ContractRecords` directly — update them to pass an anchor.

### Step 4 — the sweep and the views in `rrn-station`
`do_charge_contracts`: count appends per contract and `break` at
`MAX_CHARGES_PER_CONTRACT_PER_SWEEP` (pre-decision 7). Correct the
`PENALTY_PERIOD_INDEX` comment to cite `MAX_DURATION_PERIODS`. `contract_view.rs`:
`started_at` from `records.admitted_at`. `channel_submit_inquiry`: no change
needed beyond the new errors surfacing (verify the message names
`BuyerIsProvider`). Check: `cargo test -p rrn-station --lib contract`.

### Step 5 — regression tests (below), then docs.

## Tests (must exist and pass)

In `crates/rrn-station/src/core.rs` `mod tests` (use `test_core`, `NOW`, the
`seed_*` helpers), ported from the audit repro file:
- `contract_sweep_is_bounded_and_hostile_terms_are_refused` — from
  `audit_repro_contract_sweep_is_unbounded`: `Listing::new(...).with_recurring(Custom(1), 4_000_000_000)` must fail `validate()` with `RecurringPeriodTooShort`
  / `RecurringDurationTooLong`; a self-inquiry is refused `BuyerIsProvider`.
- `an_already_admitted_hostile_contract_is_skipped_on_replay` — raw-append
  (`AppendLog::append`, bypassing the helpers) the same listing, inquiry, close
  and `started_at = 0` contract; `do_charge_contracts()` returns 0 and the log
  tail is unchanged.
- `a_catch_up_sweep_appends_at_most_the_cap_per_contract` — a valid daily
  contract (`Frequency::Daily`, 60 periods) with the clock advanced 60 days:
  first sweep appends 24, second 24, third 12; `periods_charged` reads 60.
- `negative_offers_and_agreed_prices_are_refused_on_goods_and_services` — from
  `audit_repro_negative_agreed_price_charges_the_provider`: open with −2000 →
  `NegativeAmountNotAllowed`; a −2000 counter-offer → same; an `Agreed { -2000 }`
  → same; a raw-appended contract at −2000/period is not returned by
  `all_contract_records` and no charge lands; provider balance stays 0.
- `a_subsidy_commons_listing_still_negotiates_below_zero` — Commons listing at
  −500 accepts an offer of −300 and an `Agreed { -300 }`.
- `contract_schedule_runs_from_admission_not_started_at` — contract signed
  `started_at = NOW - 10 * WEEK_SECS`, admitted at `NOW`: one sweep at `NOW`
  charges period 0 only; `next_charge_due == NOW + WEEK_SECS`.
- `termination_notice_runs_from_admission_not_requested_at` — termination with
  `requested_at = 0` admitted at `NOW`: the contract is `Terminating` until
  `NOW + notice`, and periods due inside the window are still charged.
In `rrn-marketplace` unit tests:
- `contract_validate_bounds_amount_penalty_period_duration_notice` — one case
  per new `ContractError` variant plus `amount == 0` and `amount == 4999` (ok) /
  `5000` (refused).
- `listing_validate_bounds_recurring_terms` — one case per new `ListingError`
  variant; `Custom(3600)` ok, `Custom(3599)` refused.
- `is_stale_saturates_on_extreme_timestamps` — `opened_at = i64::MIN` and
  `sent_at = i64::MAX` neither panic nor overflow (run under the dev profile,
  where overflow checks are on).
Existing: `cross_platform_contract`, `cross_platform_inquiry`, and every
current `rrn-marketplace` / `core.rs` contract and inquiry test stay green with
anchor-argument-only diffs.

## Docs

- `docs/threat-model.md` `rrn-marketplace` section: add a subsection
  **"Recurring contracts and the charge sweep"** stating the bounds (pre-decisions
  2–4, 7), that the schedule and notice run from admission (ADR-0022), that
  buyer == provider is refused, the sign rule (pre-decision 1), and as
  *Residual:* "charges are not floor-checked (ADR-0018; see the debt-floor
  section)", "an inquiry's TTL still runs on party timestamps", and
  "already-appended charges of a since-invalidated contract are history".
  Correct `:1832-1846` ("no paired mobile can reach a marketplace write") to
  list the channel writes that exist (`core.rs:5687-5699`).
- `docs/adr/0018-debt-floor.md`: do not edit (append-only). In
  `docs/threat-model.md:1026-1032` ("Elevation of privilege — unbounded debt")
  add one sentence: contract terms are now bounded (this PR) and the per-period
  amount is under the Tier-3 floor; the floor check itself is unchanged.
- `docs/security/audit-2026-10.md`: an **Update (date, PR #N)** paragraph under
  RRN-A-014, RRN-A-015, RRN-A-041 (contract parts — say the reputation-cache
  part is still open) and RRN-A-038 (marketplace part).
- `docs/community-setup.md` command appendix: if `rrn list` documents
  `--every/--periods/--notice/--penalty`, state the new bounds there.

## Acceptance

- Full verification gate green; `cargo test -p rrn-station --test it cross_platform_contract`
  and `cross_platform_inquiry` pass **without** `RRN_REGEN`; `git status` shows
  no change under any `tests/fixtures/`.
- The nine station tests and three marketplace tests above pass.
- `grep -n "MAX_CHARGES_PER_CONTRACT_PER_SWEEP" crates/rrn-station/src/core.rs`
  shows the constant and its use in `do_charge_contracts`.
- PR body: pre-decisions 1–12 as resolutions, the fixture statement
  (unchanged), the view-semantics note (pre-decision 6), and the residuals
  (11, 12).

## Out of scope

- Floor-checking contract charges, or what the floor reads — SEC.6 / ADR-0018.
- Inquiry/contract validity re-derived against the reputation cache
  (RRN-A-041's third clause) and the inquiry TTL anchor — not assigned; record as residual.
- Vouch statement / `performance_metrics` size bounds — RRN-A-037 (RPC lane).
- Stock attestation binding — SEC.10. Mobile sign display — RRN-M-011 (mobile lane).
- Any `RefusalReason`, fixture, or signed-record change (none expected; if one
  appears, stop and say so).

## Reviewer prompt must include

- Every new bound is enforced on the write path **and** re-applied in the
  matching `scan`, with a test per variant; replay skips, never errors.
- The sign rule is evaluated against the listing's surface and its own
  `pricing.amount_centi` sign, in all three inquiry append paths and in
  `agreed_price_ok`, and not in `InquiryOpened::validate`.
- `period_due_at`, `natural_end_at`, `termination_effective_at`,
  `next_due_charge`, `is_stale` contain no unchecked `+`, `-`, `*` on party or
  index values, and read `admitted_at` / `termination_admitted_at` only.
- `do_charge_contracts` cannot loop more than the cap per contract, and the
  penalty path is unaffected by the cap.
- No fixture under `tests/fixtures/` changed; no ticket or finding id in source.
