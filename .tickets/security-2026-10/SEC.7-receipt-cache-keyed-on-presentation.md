# SEC.7 — Receipt cache keyed on the presentation; transient refusals not cached

**Repo:** station
**Fixes:** RRN-A-018 (Medium); the receipt-delivery-rows clause of RRN-A-051 (Low).
**Crates / paths:** `rrn-protocol` (`receipt.rs`), `rrn-storage` (`dtn.rs`, one new
migration), `rrn-station` (`core.rs` — `ingest_bundle`, the three receipt-fetch/ack
methods), `rrn-cli` (`wallet.rs` — `apply_receipt_bytes`), `docs/spec/dtn-bundles.md`,
`docs/adr/0020-single-writer-log-dtn-submission.md` (dated Clarification).
**Depends on:** none. No wire change: receipt bytes, the refusal-slug set, RPC
params/results and every fixture are unchanged. The ADR-0020 Clarification narrows
§3 to the guarantee it actually needs (no double admission) and ships in this PR —
no stop.
**Branch:** `fix/receipt-cache-presentation-key`
**PR title:** `fix(dtn): key the receipt cache on entry envelopes and re-evaluate refusals that can change`

> **Provenance.** Reproduced at `791db58` (`audit-repro-results.txt`,
> `audit_repro_receipt_cache_poisoning`): a third party re-presents Alice's record
> bytes under a zeroed outer signature → `Refused{BadSignature}`; Alice's genuine
> presentation afterwards gets the same cached refusal and is never validated (log
> tail 0). The cache key (`core.rs:4403-4421`) is Blake3 over the ordered *record*
> hashes, which cover neither author nor signature, and it is consulted before any
> check. It also freezes order-dependent answers (`not-proposed` before the proposal
> lands) forever. Delivery rows are keyed on `record_hash` alone with `ON CONFLICT
> DO NOTHING` (`dtn.rs:338-358`), so whoever first presents a record under their own
> valid outer signature (`record_signer` need not equal `author`, spec §1) owns its
> row and the real author's fetch comes up empty. `rrn wallet` acks every refusal
> as final (`wallet.rs:1668-1728`).

## Goal

A presentation is identified by its exact entry envelopes, so a forged or re-wrapped
copy can never answer for the genuine one. A stored receipt is served verbatim only
when every outcome in it is one re-presentation cannot change; otherwise the
presentation is re-evaluated (already-admitted records answer `known`, nothing is
admitted twice). Each author's delivery row is their own. `rrn wallet` retries a
transient refusal of a nonce-free record instead of dropping it.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Ingest cache key** = `Hash::of(b"rrn.dtn.presentation.v2" ‖ H(env_1) ‖ … ‖
   H(env_n))`, `H(env_i) = Hash::of(envelope_bytes_i)` — the canonical entry-envelope
   bytes `ingest_bundle` already captures (`Prepared::envelope_bytes`), i.e. signer
   + sig + body. Put it in one `fn ingest_presentation_key(&[Prepared]) -> Hash`.
   Old `issued_receipts` rows (v1 keys) are never hit again and age out with
   retention; no migration for them.
2. **The push id does not change.** `m_dtn_push` (`core.rs:1484`) and receipt
   correlation (`:4973-4978`) keep Blake3 over the ordered *record* hashes: a receipt
   carries only record hashes, so correlation cannot use envelopes. Rename the local
   variables/comments there from "presentation hash" to "record-list hash"; never
   unify the two functions.
3. **Finality.** Add `pub fn RefusalReason::is_final(&self) -> bool` in
   `rrn-protocol/src/receipt.rs` as an **exhaustive `match` with no wildcard** (a new
   variant must be classified to compile). Final: `BadSignature` (deterministic on
   the envelope bytes now keyed), `Expired`, `UnroutableKind`, `OutboxFork`,
   `Duplicate`, `TierUnsupported`, `CertMisuse`, `CertUnknown`, `CertReturned`,
   `CertWrongMember`, `CertExpired`, `CertOverspent`, `DeclarationDead`,
   `DeclarationExpired`, `AlreadyActivated`. **Transient:** `NonceGap`, `DebtFloor`,
   `NotProposed`, `Tier2Stake`, `Rejected` (the catch-all also carries `FutureDated`
   and state faults). A receipt is *final* iff every outcome is `admitted`, `known`,
   or a final refusal: `fn receipt_is_final(&DeliveryReceipt) -> bool` beside it.
4. **Serve rule.** `ingest_bundle` returns a stored receipt verbatim only if it
   decodes and `receipt_is_final`. Otherwise it re-runs the whole presentation, signs
   a new receipt, and `put_receipt` **replaces** the stored one
   (`ON CONFLICT(presentation_hash) DO UPDATE SET receipt_envelope, issued_at`).
   A stored row that fails to decode is treated as absent (logged `warn`).
5. **Delivery rows.** New migration (**next free number at the time of writing**)
   rebuilds `receipt_deliveries` with `PRIMARY KEY (record_hash, author)` and a new
   `outcome_final INTEGER NOT NULL DEFAULT 1` (create-copy-drop-rename; keep the FK
   and index; existing rows copied with `outcome_final = 1`). `author` stays the
   attested outer author. `record_receipt_delivery(record_hash, author,
   presentation, outcome_final, now)`: insert; on conflict, if the stored
   `outcome_final = 0`, set `receipt_presentation`, `outcome_final`, and
   `confirmed_delivered = 0` (a changed answer must be delivered again); else no-op
   (a final answer's delivery progress is never reset).
   `bump_fetched` / `mark_confirmed` / `delivery_of` take `(record_hash, author)`;
   `PendingReceipts::record_hashes` becomes `rows: Vec<([u8; 32], [u8; 32])>`.
   `m_receipts_ack` keeps its RPC shape and pairs each hash with the station
   wallet's own key (it confirms the operator wallet's records only).
6. **Wallet.** In `apply_receipt_bytes`, a refused outcome whose reason
   `!is_final()` for a row whose `record_kind != rrn_ledger::transaction::PROPOSAL_KIND`
   is **not** acked: the row stays pending and the next `rrn wallet submit` carries
   it again; print `"<short hash>: refused for now (<slug>); it stays pending and is
   retried on the next submit"` to stderr. Proposals are always acked as today
   (their nonce/cursor-reset machinery depends on it — `nonce_refusal_resets_cursor`
   stays green). `OutboxStore::apply_ack` is unchanged.
7. **ADR-0020 Clarification** (Docs) — §3's "can only produce the same receipt
   content" is narrowed to: no record is ever admitted twice; a final receipt is
   re-issued verbatim; a transient refusal is re-evaluated on re-presentation.

## Read first

- ADR-0020 §2–§4; `docs/spec/dtn-bundles.md` §1 (validation; `record_signer` ≠
  `author` is legal), §2, §3 (registry), §4; `docs/spec/sms-carrier.md` §5–§6.
- `rrn-station/src/core.rs`: `ingest_bundle` (`4381-4582`), `route_dtn_record`
  (`4588`), `map_refusal` (`6813-6850`), `m_dtn_push` (`1462-1580`), receipt
  correlation (`4955-5000`), `m_receipts_fetch` / `m_receipts_ack` /
  `channel_receipts_fetch` (`4212-4282`); tests `outbox_entry` (`8502`),
  `submit_bundle` (`8526`), `dtn_ingest_is_idempotent` (`9571`), delivery tests
  (`9702-9880`).
- `rrn-storage/src/dtn.rs:76-95`, `:295-530`, tests `:953-1110`;
  `migrations/0006_dtn_station_state.sql` (issued_receipts), `0007_receipt_deliveries.sql`.
- `rrn-protocol/src/receipt.rs:40-140`. `rrn-cli/src/wallet.rs:1515-1560`, `:1668-1728`;
  `tests/it/wallet_e2e.rs` (`init_wallet` 179, `pair_and_confirm` 187, `:600-625`).
- `.tickets/security-2026-10/audit-repro-tests.rs:163-178`.

## Design (implement exactly)

### Step 1 — `is_final` + `receipt_is_final` (pre-decision 3); unit test per variant.
### Step 2 — storage: migration, upserting `put_receipt`, re-keyed delivery API (4, 5)
Check: `cargo test -p rrn-storage dtn migrations`.
### Step 3 — `ingest_bundle`: envelope key, serve rule, `outcome_final` per row (1, 4, 5);
push-id rename (2); fetch/ack call sites. Check: `cargo test -p rrn-station dtn_`.
### Step 4 — wallet retry rule (6). Check: `cargo test -p rrn-cli --test it wallet_e2e`.
### Step 5 — docs.

## Tests (must exist and pass)

- `core::tests::a_forged_presentation_cannot_poison_the_genuine_one` — port of
  `audit_repro_receipt_cache_poisoning` with asserts: forged → `Refused{BadSignature}`;
  genuine → `Admitted{seq}`; `tail_seq() == 1`. **Fails on `main`.**
- `core::tests::a_rewrapped_record_does_not_answer_for_its_author` — Mallory wraps
  Alice's signed proposal in Mallory's own valid entry (position 0); then Alice's
  genuine bundle: both rows exist, `pending_receipts_for(&[alice])` returns the
  receipt of Alice's presentation. **Fails on `main`** (Alice's row missing).
- `core::tests::an_order_dependent_refusal_is_re_evaluated` — Bob's confirmation
  bundle first → `not-proposed`; Alice's proposal bundle; Bob's **same bytes** again →
  `Admitted`; Bob's delivery row now points at the new receipt with
  `confirmed_delivered == false`. **Fails on `main`** (cached `not-proposed`).
- `core::tests::a_final_receipt_is_reissued_verbatim` — admitted + `expired` +
  `outbox-fork` outcomes: re-submit returns byte-identical `receipt_hex`, no new log
  entry (`dtn_ingest_is_idempotent` stays as is).
- `receipt::tests::refusal_finality_is_classified` — every variant's `is_final`.
- `dtn::tests::delivery_rows_are_per_author_and_final_rows_keep_progress` and
  `migration_preserves_existing_delivery_rows`.
- `wallet_e2e::transient_refusal_of_a_confirmation_stays_pending_and_retries` — wallet
  B confirms A's offline proposal id and submits first (`not-proposed`,
  `pending_rows == 1`); A submits; B submits → admitted, `pending_rows == 0`. (If
  SEC.19 has changed `rrn wallet confirm`, adapt the setup.)
- Existing: `outage_72h` (incl. `outage_duplicated_carriage`), `dtn_push_*`,
  `dtn_receipt_correlation_and_negatives`, `nonce_refusal_resets_cursor`, and the
  `cross_platform_dtn` fixture test — unchanged and green.

## Docs

- `docs/adr/0020-single-writer-log-dtn-submission.md`: append `## Clarification
  (<date>) — receipt idempotency`: "Ingestion never admits a record twice. A station
  re-issues a stored receipt verbatim only when every outcome in it is final
  (admitted, known, or a refusal re-presentation cannot change); a presentation whose
  receipt carries a refusal that can change (nonce gap, debt floor, not proposed,
  Tier-2 stake, the catch-all) is re-evaluated, so the same bytes may later be
  admitted. A presentation is identified by its exact entry envelopes, never by
  record hashes alone."
- `docs/spec/dtn-bundles.md` §3: replace "re-submitting a bundle can only reproduce
  the same outcome content" with the Clarification's sentences; add a **Final?**
  column to the refusal registry matching pre-decision 3, and the rule "a new slug
  must declare finality". §2 keeps "receipts key on `record_hash`".
- `docs/spec/sms-carrier.md` §5 ("a byte-identical presentation returns the cached
  receipt") and §6 ("idempotent, harmless"): restate per the Clarification.
- `docs/threat-model.md` ≈3304-3313: replace "deterministic re-issue is harmless by
  design" with the envelope key, the final/transient rule and why (a forged or
  re-wrapped copy, courier ordering); add per-author delivery rows.
- `docs/security/phase-2-redteam.md` "Duplicate" row: "keyed by the Blake3 of the
  ordered entry envelopes; a stored receipt is re-issued only when final".
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-018 and
  under RRN-A-051 (delivery-rows clause only; the content-hash and data-dir-lock
  clauses stay open for SEC.24).

## Acceptance

- Gate green; the three "fails on `main`" tests do fail on `main`.
- `git status` shows no change under any `tests/fixtures/`; `RefusalReason` gains no
  variant; `git grep -n "is_final" crates/rrn-protocol/src/receipt.rs` shows a match
  with no `_ =>` arm.

## Out of scope

- Log content hash excluding the signer, replica dedup, data-dir lock (rest of
  RRN-A-051) — SEC.24. Retention/growth of `issued_receipts`.
- Sealing bundles; Reticulum airtime (SEC.22); enrollment refusals (SEC.4 must
  classify any slug it adds — say so in its PR).

## Reviewer prompt must include

- The ingest key covers every envelope's signer, signature and body in order; the
  push id still hashes record hashes only; the two are separate functions.
- No path serves a stored receipt containing a transient refusal; re-evaluation
  cannot double-admit (log dedup → `known`; `note_entry` → `Duplicate`).
- `is_final` is exhaustive with no wildcard and matches the spec column.
- Delivery rows: per `(record_hash, author)`; a final row's progress is never reset;
  a transient row is re-pointed and re-armed; the migration copies existing rows.
- The wallet never leaves a proposal pending on a refusal; `nonce_refusal_resets_cursor`
  is unchanged.
