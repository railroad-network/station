# SEC.6 — The debt floor reads a log-derived balance that includes contract charges; charges floor-checked

**Repo:** station
**Fixes:** RRN-A-020 (Medium); the contract-charge residual of RRN-A-007 (August, Low).
**Crates / paths:** `rrn-ledger` (`state.rs`, `credit.rs`, `engine.rs`, `settlement.rs`),
`rrn-storage` (one new migration), `rrn-station` (`ledger_view.rs`, `core.rs` —
`do_charge_contracts`, the two contract-signing call sites; `contract_view.rs`),
`docs/adr/0018-debt-floor.md` (dated Clarification).
**Depends on:** SEC.2 merged (bounded terms, admission-anchored schedule, the
per-sweep cap this ticket's charge check sits inside). **Part B is (decision):**
the session implements Part A, drafts the ADR-0018 Clarification, opens a
**draft** PR and STOPS for ratification before Part B. (The board row lacks the
`(decision)` tag; this ticket is authoritative.)
**Branch:** `fix/debt-floor-log-derived-balance`
**PR title:** `fix(ledger): derive the settled balance the debt floor reads from the log, including contract charges`

> **Provenance.** Traced by reading (not reproduced). `Engine::check_debt_floor`
> (`engine.rs:74-92`) reads `BalanceView` — the `balances` PN-Counter table,
> written only by `Settler::apply_balance` (`settlement.rs:256`, `:273-301`)
> *after* the settlement append, outside its transaction. Members see a different
> number: `ledger_view::balance_of` (`ledger_view.rs:44-93`) folds station-pinned
> settlements **and** `ContractCharge`s from the log. So a buyer at −15.00 from
> charges still has full headroom (and certificates); a provider at +15.00 from
> subscriptions is refused spends; a crash between append and cache write loses
> that settlement from the floor forever (re-settling is a no-op), and nothing
> rebuilds the table. ADR-0018's own Consequences accept charges as unchecked.

## Goal

Part A: the debt floor (proposal, payment-request confirmation, certificate
issuance) reads exactly the balance members see — derived from the log inside
`LedgerSnapshot`, station-pinned, settlements once per `proposal_id`, charges once
per `(contract_ref, period_index)`. No ledger code writes or reads `balances`.
Part B (after ratification): a contract charge cannot take its debtor below the floor.

## Pre-decisions (maintainer-recorded; implement as written)

1. **One balance fold, in `LedgerSnapshot`.** Add `balances: BTreeMap<[u8; 32], i64>`,
   `settled_ids: BTreeSet<TransactionId>`, `charged: BTreeSet<(ContractRef, u32)>`
   and `pub fn balance_of(&self, who: &Address) -> i64` (0 if absent). Semantics are
   **byte-for-byte those of today's `ledger_view::balance_of`**: a station-signed
   `SettlementRecord` moves `sender −amount / receiver +amount` once per
   `proposal_id` (first wins), **independent of the transaction's derived state**;
   a station-signed `ContractCharge` moves `buyer −amount / provider +amount` once
   per key; any other signer is skipped; all arithmetic saturating; a
   self-settlement nets to zero. Fold it in `apply_settlement` (before the state
   transition, unconditionally on the pin) and a new `CONTRACT_CHARGE_KIND` arm in
   **both** `apply` (`state.rs:480`) and `apply_reference` (`:575`) — the
   `replay_dispatch_equivalence` oracle must keep proving them equal.
   `CONTRACT_CHARGE_KIND` is `pub(crate)` in `contract.rs:41`; usable as is.
2. **The floor reads the snapshot.** `check_debt_floor` uses
   `snapshot.balance_of(debtor)` — the snapshot every caller already derived — so
   no extra replay. Extract the arithmetic as
   `pub fn credit::check_floor(snapshot, debtor, debit_centi, now, &CreditConfig) -> Result<()>`
   (same `Error::DebtFloorExceeded { floor_centi, projected_centi }`); the engine
   calls it. Part B reuses it.
3. **`ledger_view::balance_of` delegates** to
   `LedgerSnapshot::derive(&log, station)?.balance_of(who)` (keep the signature and
   the module doc's pin rationale; drop the hand-rolled fold). Its existing tests
   are the semantic oracle for pre-decision 1 and must pass unchanged.
4. **Retire the cache.** Remove `Settler::apply_balance`, the `replica` field and the
   `PnCounter` import from `settlement.rs`; `settle` appends the record and returns.
   `BalanceView` becomes `BalanceView::new(db, station: PublicKey)` whose
   `balance_of` derives the snapshot (call sites: ledger `tests/it/{lifecycle,
   idempotency,cert_backed_spends}.rs`, `settlement.rs` tests, `rrn-dispute`
   `tests/it/jury.rs` — argument-only diffs). `PnCounter` persistence and the
   `balances` table stay in `rrn-storage` (CRDT laws + the `replay.rs` stand-in).
   New migration at **the next free number at the time of writing**:
   `DELETE FROM balances;` with a header saying the ledger stopped writing and
   reading the table, rows are stale, and the table survives only as the generic
   PN-Counter store. No `migrations.rs` expected-tables change.
5. **No wire, fixture, refusal-slug or RPC change in Part A.** `rrn balance` and
   the phone already show the log-derived number; the floor now agrees with it.
6. **Part B is not built until the Clarification is ratified** (below).

## Needs maintainer decision

> **Decided 2026-10-12: option A ratified as drafted.** The penalty residual is accepted
> for this ticket; its fix is SEC.28. Implement Part B (Step 5) on this branch.

**What happens to a charge that would cross the floor (Part B).** ADR-0018 point 1
puts enforcement "where the signature happens" and its Alternatives reject
settlement-time refusal because it punishes a creditor who already delivered. A
charge is due at the **start** of its period (`period_due_at(0)` = admission), so
refusing it precedes delivery — the principle survives. Recommended (option A):
- **Signing:** a contract is refused (`DebtFloorExceeded`, `INVALID_PARAMS`) unless
  the buyer's committed position covers its first period — checked in `core.rs` at
  both `append_service_contract` call sites (`:2296` operator, `:6249` channel).
- **Execution:** before each `append_contract_charge`, `credit::check_floor` against
  the **debtor** (buyer for a period or buyer-terminated penalty; provider for a
  provider-terminated penalty). On refusal append nothing, stop that contract for
  this sweep (`tracing::info!`, contract + period), retry next sweep while due
  (still under SEC.2's per-sweep cap). Derive the snapshot once per sweep and carry
  an in-sweep debit map. No new record kind.
- **Visibility:** `ContractDetailView`/`ContractRow` gain additive JSON
  `in_arrears: bool` (a period due at `now` and uncharged). Not a signed-record change.
- **Residual, not fixed:** a provider ending an in-arrears contract early still owes
  the penalty; catch-up charges overdue periods once headroom returns.
Alternatives to put in the PR body: (B) reserve the next period in
`committed_debits_centi` (needs a contract hook in a ledger that cannot see
contracts; bounds nothing over many periods alone); (C) reserve the whole remaining
obligation at signing (exact, but a zero-balance member could hold only a few weeks
of contract); (D) keep the residual and say so.
The session drafts the Clarification (Docs) with option A, opens the PR as draft
with Part A complete, and STOPS. After ratification it implements the chosen option
on the same branch.

## Read first

- ADR-0018 (whole; Decision point 1–3, Consequences "contract-charge path",
  Alternatives "settlement time"); ADR-0005 (`docs/adr/0005-station-signed-settlement.md:55-78`).
- `rrn-ledger`: `engine.rs:74-92` (`check_debt_floor`), `:352-447` (cert issuance
  calls it); `credit.rs:150-195` (`committed_debits_centi`); `settlement.rs:217-320`;
  `state.rs:356-470` (struct, `derive`, `derive_to`), `:480-611`, `:754-794`;
  `contract.rs` (whole); `tests/it/replay_dispatch_equivalence.rs`.
- `rrn-station`: `ledger_view.rs` (whole), `core.rs:2713-2828` (`do_charge_contracts`,
  `append_contract_charge`), `:7383-7400` (`charged_periods_by_contract`), `:8958`
  (direct-`Engine` test idiom), tests `seed_contract` (`:10629`), `CONTRACT_*` (`:10513`).
- `rrn-storage/src/migrations.rs` (append-only list), `migrations/0001_initial.sql:57-65`.
- If SEC.4 has merged, its enrollment helper may be needed to seed test parties.

## Design (implement exactly)

### Step 1 — fold balances into `LedgerSnapshot` (pre-decision 1)
Check: `cargo test -p rrn-ledger` incl. `replay_dispatch_equivalence`; extend its
generator to emit station- and non-station-signed `ContractCharge`s.
### Step 2 — floor reads the snapshot; extract `credit::check_floor` (2)
### Step 3 — `ledger_view` delegates; retire `apply_balance`; `BalanceView` derives; migration (3, 4)
Check: `cargo test -p rrn-station ledger_view`, `-p rrn-dispute`, `-p rrn-storage migrations`.
### Step 4 — docs for Part A; draft the Clarification; draft PR; **STOP**
### Step 5 (after ratification) — implement the ratified Part B option and its tests.

## Tests (must exist and pass)

Part A (each fails on `main`):
- `rrn-station` `core::tests::the_floor_counts_contract_charges_against_the_buyer` —
  `seed_contract` (500/week), clock to `NOW + 2*WEEK_SECS`, sweep (3 charges, buyer
  −1500); via direct `Engine`, a 400 spend admits (−1900), a second 400 is
  `DebtFloorExceeded { projected_centi: -2300 }`. On `main` both admit.
- `core::tests::the_floor_credits_contract_income_to_the_provider` — same seed;
  provider (+1500) stacks five 450 proposals: the fifth admits (projected −750); on
  `main` it is refused (−2250).
- `rrn-ledger` `settlement::tests::a_settlement_record_without_a_cache_write_counts`
  — append a station-signed `SettlementRecord` for a confirmed 300 directly (the old
  crash window); the receiver's 2200 spend admits (−1900). On `main`: refused.
- `state::tests::snapshot_balance_matches_the_log_fold` — settlements (dup id,
  forged signer, self-pay) and charges (dup key, forged, penalty sentinel, negative
  penalty) give the same balances `ledger_view` asserts today; conservation sums to 0.
- `cert_backed_spends` / `idempotency` / `lifecycle` / `jury` green with
  argument-only diffs; `outage_72h` conservation green.
Part B (option A, after ratification): `a_charge_that_would_cross_the_floor_is_deferred_then_retried`,
`a_contract_is_refused_when_the_first_period_does_not_fit`,
`a_provider_terminated_penalty_is_floor_checked_against_the_provider`,
`contract_view_reports_in_arrears`.

## Docs

- `docs/adr/0018-debt-floor.md`: append `## Clarification (<date>) — what the floor
  reads, and contract charges` with (1) "The settled balance in Decision point 2 is
  the log-derived balance — station-pinned settlement records once per transaction
  plus station-pinned contract charges once per period — derived on replay; the
  `balances` PN-Counter table is no longer read or written by the ledger." and (2)
  the ratified Part B rule (draft option A verbatim; mark "pending ratification" in
  the draft). Replace nothing above it.
- `docs/threat-model.md` `rrn-storage` tampering (≈382) and `rrn-ledger` (≈835,
  ≈866-869, ≈886, ≈901): "a tampered `balances` row is overwritten by replay" →
  "the ledger reads no balance table; every balance, including the one the debt
  floor reads, is derived from the log on each operation". ≈1015-1032 and ≈4262:
  the floor counts contract charges and income; the contract residual sentence is
  replaced by the ratified Part B rule (or kept, under option D).
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-020; the
  RRN-A-007 row in "Status of the August findings" gets one sentence on contracts.
- PR body: note the repository guidance glossary ("balances are a PN-Counter derived
  from settlement records") is now stale, for the docs ticket (SEC.26).

## Acceptance

- Gate green; `git grep -n "apply_balance\|PnCounter" crates/rrn-ledger` empty;
  `git grep -n "BalanceView::new(&" crates` shows only the two-argument form.
- The five Part A tests pass and the three marked fail on `main`.
- No change under any `tests/fixtures/`; no new `RefusalReason`.
- Draft PR states which Part B option it drafted and links the Clarification diff.

## Out of scope

- Enrollment / per-person floor (RRN-A-016) — SEC.4. Contract bounds — SEC.2.
- Snapshot persistence / replay cost at scale; the inquiry TTL anchor.
- Dropping the `balances` table or `PnCounter` persistence from `rrn-storage`.

## Reviewer prompt must include

- `LedgerSnapshot::balance_of` equals the old `ledger_view` fold on every edge in
  its tests (dup settlement ids, dup charge keys, forged signers, penalty sentinel,
  reversed penalty) and is folded in **both** `apply` and `apply_reference`.
- `check_debt_floor` reads no table; nothing in `rrn-ledger` writes `balances`.
- Certificate issuance, proposal and payment-request confirmation all see charges.
- No Part B behavior is merged before the Clarification is ratified; the draft
  Clarification is appended, not an edit of ADR-0018's body.
- Migration is append-only, at the next free number, header explains the retirement.
