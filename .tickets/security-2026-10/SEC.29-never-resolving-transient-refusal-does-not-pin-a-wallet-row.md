# SEC.29 — A transient refusal that can never resolve does not pin a wallet row forever

**Repo:** station
**Fixes:** residual of RRN-A-018 left by the receipt-idempotency fix (station PR #83; ADR-0020
Clarification 2026-10-13); recorded in `docs/threat-model.md`, `rrn wallet` section,
"Denial of service — a refusal that never resolves".
**Crates / paths:** `rrn-storage` (`outbox.rs`, one migration), `rrn-cli` (`wallet.rs`);
Part B only: `rrn-protocol` (`receipt.rs`), `rrn-ledger` (`engine.rs`, `lib.rs` errors),
`rrn-station` (`core.rs` `map_refusal`), `docs/spec/dtn-bundles.md` §3.
**Depends on:** SEC.7 merged (#83 → main 2feda7c). Soft: SEC.19 (it rewrites
`rrn wallet confirm`; whichever merges second rebases `wallet.rs`). Both parts are
decided (B1/B2 ratified by the maintainer 2026-10-13); they ship as two PRs, Part A first.
**Branch:** `fix/wallet-abandon-stuck-row` (Part A); `fix/confirmation-of-a-closed-transaction-is-final` (Part B)
**PR titles:** `feat(wallet): show records refused for now and let a member abandon one` ·
`fix(ledger): a confirmation of a closed transaction is refused for good`

> **Provenance.** Review finding on PR #83 (Medium), verified by reading at `2feda7c`. Since
> that PR, `rrn wallet` leaves a non-proposal record pending when its refusal is transient
> (`apply_receipt_bytes`, `wallet.rs` ~1712-1727) and re-carries it on every submit. Some faults
> behind a transient slug never clear for that record: `submit_confirmation`
> (`engine.rs` ~276-280) answers `NotProposed` for a proposal that is Confirmed (by a
> different confirmation), Settled, Cancelled or Disputed, and `map_refusal`
> (`core.rs` ~7376) folds `ConfirmerMismatch`, `InconsistentTimestamp` and other permanent
> faults into the transient catch-all `rejected`. The row is never acked, so it:
> - holds back `prune_acked` for every row after it;
> - takes a bundle slot on every submit;
> - costs the station a full re-validation each time.
>
> Nothing in `rrn wallet` can drop it.

## Goal

A member can see which records are pending only because they were refused for now, with the
reason and when it was last seen. A member can **abandon** a stuck non-proposal record so
the wallet stops carrying it. If a later receipt says the record was admitted after all, that
answer still wins.

(Part B) A confirmation whose transaction exists but is no longer open is refused with a
**final** slug, so a wallet acks it on the first answer and no member needs to abandon it.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Remember the transient answer without acking.** Migration (next free number) adds
   nullable columns to `outbox_entries`: `last_refusal_reason TEXT` and
   `last_refused_at INTEGER`. Add
   `OutboxStore::note_transient_refusal(author, record_hash, reason, now) -> Result<bool>`,
   which updates a pending row only and returns `false` for an unknown or acked row.
   `apply_receipt_bytes` calls it where it currently `continue`s. These columns are a local
   cache and never decide an ack.
2. **`AckOutcome::Abandoned`**, stored as `"abandoned"`. `from_column` accepts it, and
   `prune_acked` treats it like any acked row. In `apply_ack`, a prior `abandoned` followed
   by an `Admitted` or `Known` answer is **overwritten** with that answer and returns `true`:
   the record may still land by another carrier's copy, and the truth wins. A prior
   `abandoned` followed by `Refused` stays a no-op returning `true`, with no `ConflictingAck`.
   Every other conflict rule is unchanged.
3. **`rrn wallet abandon <record-hash>`**, which takes a hex record hash or a unique prefix
   of at least 8 hex characters.
   - **Refuses** with "a proposal cannot be abandoned: its nonce is in flight — wait for its
     receipt" when the row's `record_kind == rrn_ledger::transaction::PROPOSAL_KIND`.
   - **Refuses** an acked or unknown row.
   - **Allows** any other pending row, whether or not it was ever refused. It prints
     "abandoned <short hash>: this wallet stops carrying it. It is not a revocation — a copy
     already handed to a courier or the station can still be admitted, and a later receipt
     will show it." The JSON output is `{abandoned, record_kind, last_refusal}`.
   - Needs no passphrase and no station connection; it is a local bookkeeping change, like
     `receipts apply`.
4. **Never automatic.** The wallet never abandons on its own, by count or by age.
   `not-proposed` for an absent proposal legitimately clears days later under DTN.
5. **Visibility.** `rrn wallet status` adds `refused_for_now: <n>`. `rrn wallet show`
   (the outbox listing) marks each such row `refused for now (<slug>, last <time>)` in text
   and adds `last_refusal_reason` and `last_refused_at` to JSON. The submit-time stderr line
   from PR #83 gains `— run \`rrn wallet abandon <short hash>\` if it can never succeed`.
6. **No wire change in Part A.** Receipt bytes, slugs, RPC and fixtures are untouched.

## Part B decisions (maintainer-ratified 2026-10-13; implement as written)

**B1 — APPROVED. A final slug for a confirmation of a closed transaction.** Split the `NotProposed`
cases:
- absent (`UnknownTransaction`) stays `not-proposed`, transient, because the proposal may
  still arrive;
- present but not `Proposed` becomes a new `RefusalReason::TransactionClosed`, wire slug
  `tx-closed`, **final**.

This is a **wire change**: a new variant, a registry row, and the `is_final` arm. A receipt
decoder built before it rejects a receipt carrying the slug, as `not-enrolled` did (spec §3
note). There is no mobile ticket: the app has no receipt or outbox screens, and
`rrn-mobile-ffi` picks the variant up on the next binding regen. (The rejected alternative
was reusing `expired` for the Cancelled-by-expiry case only.)

**B2 — DECIDED: no new catch-all.** The permanent faults folded into `rejected`
(`SenderMismatch`, `ConfirmerMismatch`, `SelfPayment`, `InconsistentTimestamp`,
`InvalidWindow`, `MemoTooLong`) stay on the transient `rejected`. Part A's abandon covers
them; a second final catch-all buys little. Do not add a `rejected-final` slug.

The Part B session appends a dated Clarification to ADR-0020 (receipt idempotency) naming
the new final slug `tx-closed`, with the B1 rule and the B2 note, and implements it as above.
The PR's merge ratifies the Clarification text; there is no separate stop.

## Read first

- ADR-0020 §2–§3 and its Clarification (2026-10-13); `docs/spec/dtn-bundles.md` §3 (registry
  and Final? column); ADR-0028 §2, §7 (wallet chain and re-anchor).
- `rrn-storage/src/outbox.rs`: `AckOutcome` (~:38), `apply_ack` (~:299), `prune_acked`
  (~:366), `pending` (~:252); `migrations/0005_outbox_entries.sql` (column comments).
- `rrn-cli/src/wallet.rs`: `WalletCmd` (~:132), `apply_receipt_bytes` (~:1668),
  `cmd_status`, `cmd_show`, `pending_bundle` (~:1787).
- `rrn-ledger/src/engine.rs` `submit_confirmation` (~:265); `rrn-station/src/core.rs`
  `map_refusal` (~:7376).
- Tests to copy from: `wallet_e2e::transient_refusal_of_a_confirmation_stays_pending_and_retries`,
  `outbox.rs` ack tests.

## Design

### Part A — Step 1: storage (pre-decisions 1, 2). Check: `cargo test -p rrn-storage outbox migrations` (regenerate `tests/schema.golden.sql`).
### Part A — Step 2: wallet (3, 5). Check: `cargo test -p rrn-cli --test it wallet_e2e`.
### Part A — Step 3: docs. Then PR. Part B is a separate session on its own branch from main.
### Part B: slug + `is_final` arm + `map_refusal` split (`UnknownTransaction` → `not-proposed`, `NotProposed` → `tx-closed`) + registry row + ADR-0020 Clarification.

## Tests (must exist and pass)

Part A:
- `outbox::tests::abandoned_row_is_pruned_and_a_later_admission_overwrites_it`: an
  abandoned middle row lets `prune_acked` advance; a later `Admitted` replaces it; a later
  `Refused` is a no-op.
- `outbox::tests::note_transient_refusal_touches_only_pending_rows`.
- `wallet_e2e::a_second_confirmation_of_a_paid_transaction_can_be_abandoned` (the original
  sketch used a proposal "cancelled by the expiry sweep", but no code appends Expired
  cancellations — an expired proposal makes a confirmation answer the final `expired`). B
  confirms A's payment twice; the second confirmation answers `not-proposed` every time,
  and `status` shows `refused_for_now: 1`. `abandon` clears it.
- `wallet_e2e::abandon_refuses_a_proposal`.

Part B:
- `core::tests::a_confirmation_of_a_settled_transaction_is_refused_for_good`: the receipt is
  final and re-presentation is served verbatim.
- `receipt::tests::refusal_finality_is_classified` grows the arm; its count assertion becomes
  22.

## Docs

- Part A: in the threat model `rrn wallet` section, rewrite the residual: the row is visible
  and abandonable; abandon is not a revocation; the station-side cost per re-presentation
  remains until the member abandons it. Update the `rrn wallet` CLI help, which reaches the
  docs site via `gen-reference.sh`. Add `docs/security/audit-2026-10.md` **Update (date,
  PR #N)** under RRN-A-018: "residual: never-resolving transient refusals — abandon".
- Part B: add the registry row with Final? = final, and the ADR-0020 Clarification sentence.

## Acceptance

The PROCESS.md gate. Part A: `git diff main --stat -- '*fixtures*'` is empty and
`RefusalReason` is unchanged. Part B: exactly one new variant, classified in `is_final`
with no wildcard arm.

## Out of scope

- SEC.19's confirm-from-verified-proposal rewrite. Once it lands, the wallet holds the
  proposal's `expires_at` and could stop carrying a confirmation provably past expiry; that is
  a follow-up, not this ticket.
- Pruning `issued_receipts`.
- Mobile: the app has no outbox.

## Reviewer prompt must include

- A proposal can never be abandoned, and nothing auto-abandons.
- `abandoned` never blocks a later true `admitted`/`known` answer, and never triggers
  `ConflictingAck`.
- `prune_acked` keeps the chain contiguous with abandoned rows in the middle; `pending_bundle`
  no longer carries them; the nonce cursor is untouched.
- The CLI wording says abandon is not a revocation.
- Part B: absent vs present-but-closed is split exactly at `UnknownTransaction` vs
  `NotProposed`, and the new slug is final.
