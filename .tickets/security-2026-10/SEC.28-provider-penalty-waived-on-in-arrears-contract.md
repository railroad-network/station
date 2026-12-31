# SEC.28 — A provider who ends an in-arrears contract owes no penalty

**Repo:** station
**Fixes:** residual of RRN-A-020 accepted by the ADR-0018 Clarification (2026-10-12) point 2
**Crates / paths:** `rrn-marketplace` (`contract.rs`), `rrn-station` (`core.rs` charge sweep, `contract_view.rs`)
**Depends on:** SEC.6 merged (Part B: floor-checked charges, `in_arrears`). ADR text: a dated
Clarification appended to ADR-0010 (the rule below is maintainer-decided; the session writes
it, the PR's merge ratifies it).
**Branch:** `fix/provider-penalty-in-arrears`
**PR title:** `fix(marketplace): a provider ending a contract the buyer is behind on owes no early-termination penalty`

> **Provenance.** Maintainer decision 2026-10-12, recorded while ratifying ADR-0018
> Clarification point 2 (option A). Under A a charge that would cross the buyer's floor is
> deferred, and the sweep (`core.rs`, the `backlog_clear` gate before the penalty) levies an
> early-termination penalty only after every billable period is charged. So a provider who
> ends a contract the buyer has stopped paying for pays the penalty *to that buyer* once the
> catch-up clears. A buyer can drain their own headroom to force the choice "serve for free
> or pay to leave". Traced by reading.

## Goal

A provider-signed termination admitted while the contract is **in arrears** (a period due
and uncharged at the termination's admission) carries no early-termination penalty. Buyer
terminations, and provider terminations of an up-to-date contract, are unchanged.

## Pre-decisions (maintainer-recorded; implement as written)

1. **"In arrears at termination" is decided from the log, by position.** Let `t_seq` be the
   termination entry's log position and `t_at` its admission (`termination_admitted_at`).
   Count the station-signed `ContractCharge`s for this contract with a real period index
   (not `PENALTY_PERIOD_INDEX`) at positions `< t_seq`; call it `c`. In arrears iff
   `next_due_charge(t_at, c).is_some()`. Party timestamps enter nothing (ADR-0022).
2. **Where it lives.** `ContractRecords` gains `termination_seq: Option<u64>` (set beside
   `termination_admitted_at` in the scan) and a method
   `pub fn provider_penalty_waived(&self, charges_before_termination: u32) -> bool`
   (true iff terminated by the provider and in arrears per 1). The ledger lookup stays in the
   caller, the same way `next_due_charge` takes `periods_charged`.
3. **Sweep.** In the penalty branch of `do_charge_contracts`, a `TerminatedBy::Provider`
   penalty is skipped (never appended, never retried) when the waiver holds. The
   `charged_periods_by_contract` scan returns positions (or a second count) so the sweep can
   compute `c` without another log pass.
4. **Views.** `ContractDetailView` gains additive JSON `penalty_waived: bool`. No signed
   record, wire, fixture or refusal-slug change.
5. **Overdue periods still charge.** The waiver removes only the penalty; periods due through
   the notice window are still owed and charged by the catch-up sweep under the floor.

## Read first

- ADR-0018 Clarification (2026-10-12) point 2; ADR-0010 (contract terms, termination);
  ADR-0022 §5 (positions).
- `rrn-marketplace/src/contract.rs`: `ContractRecords` (~:505), scan setting
  `termination_admitted_at` (~:861), `next_due_charge`, `is_early_termination`, `state`.
- `rrn-station/src/core.rs`: `do_charge_contracts` penalty branch (search `backlog_clear`),
  `charged_periods_by_contract`.

## Tests (must exist and pass)

- `core::tests::a_provider_ending_an_in_arrears_contract_pays_no_penalty` — buyer at the floor,
  period 1 deferred, provider terminates, buyer regains headroom, catch-up charges period 1;
  no penalty charge appears, `penalty_waived` is true.
- `core::tests::a_provider_ending_an_up_to_date_contract_still_pays` — same without arrears;
  provider→buyer penalty charged once.
- `core::tests::a_buyer_ending_an_in_arrears_contract_still_pays` — the waiver is provider-only.
- `contract::tests::arrears_at_termination_counts_only_earlier_charges` — a charge appended
  after the termination entry does not clear arrears.

## Docs

- Append `## Clarification (<date>) — provider termination of an in-arrears contract` to
  ADR-0010 stating pre-decisions 1, 3 and 5.
- ADR-0018 Clarification point 2's residual bullet: no edit (append-only); the ADR-0010
  Clarification references it.
- Threat model, marketplace section: replace the residual sentence with the waiver.

## Acceptance

PROCESS.md gate; the four tests above; `cargo test -p rrn-marketplace` and the contract tests
in `rrn-station` green.

## Out of scope

Disputing undelivered periods charged by catch-up (ADR-0014 disputes cover it); any change to
buyer-terminated penalties; SEC.26 doc sweep.

## Reviewer prompt must include

- Arrears is computed by log position against the termination entry, not by `charged_at` or
  any party timestamp.
- The penalty-period charge (`PENALTY_PERIOD_INDEX`) is excluded from `c`.
- A waived penalty is never appended on a later sweep (no retry loop).
- Replay determinism: a replica derives the same `penalty_waived` as the writer.
