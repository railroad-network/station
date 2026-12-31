# SEC.37 — A withheld certificate-backed spend reaches the station with the receiver's confirmation

**Repo:** station
**Fixes:** RRN-A-019 (Medium), the residual ADR-0040 records ("the payer can withhold the spend itself"), from the PR #108 review.
**Crates / paths:** `rrn-cli` (`src/wallet.rs`, `tests/it/wallet_e2e.rs`), `rrn-station` (`src/core.rs` `mod tests` only),
`docs/adr/0040-…md`, `docs/adr/0020-…md`, `docs/spec/dtn-bundles.md`, `docs/threat-model.md`,
`docs/security/phase-2-redteam.md`, `docs/security/audit-2026-10.md`.
**Depends on:** none. Shares `core.rs` `mod tests`, `threat-model.md` and `audit-2026-10.md` with SEC.23 (different
sections); rebase on whichever merges second. **(decision)** D1 to D3 below. The session writes the regression test, drafts the ADR text,
opens a **draft** PR and STOPS for ratification (README Process rule 4). **No wire or fixture change** (pre-decision 6).
**Branch:** `fix/withheld-cert-spend-delivered-by-the-receiver`
**PR title:** `fix(wallet): a receiver confirming an offline certificate-backed spend also delivers the payer's signed proposal`

> **Provenance.** Run at `18b6f63`. `SEC.37-withheld-spend-probe.patch` beside this file adds
> `wallet_e2e::probe_payer_withholds_the_spend`. B pays C 2.00 against a certificate with `--voucher-out`; C runs
> `confirm --from` and `submit`; B never submits. Output: `c submit: {"applied":0,"submitted":1}`, C's only pending
> row is the confirmation with `"last_refusal_reason":"not-proposed"`, station `txs=0 equivocations=0`. C handed
> over goods on a certificate the station never sees spent, and nothing records it. A throwaway sketch that made
> `cmd_confirm` also append the proposal (three lines, station untouched) gave `applied 2`, one `Confirmed`
> transaction and no equivocation. B's later submit answered its proposal `known`. Of the 70 existing `wallet_e2e`
> tests, only `confirm_from_voucher_runs_the_receiver_ritual` changed (its pending-row count went from 1 to 2).

## Goal

A receiver who confirms a certificate-backed spend from a carried voucher or bundle delivers the payer's signed
proposal in their own outbox, ahead of the confirmation. The payer cannot void the spend by not delivering it. The
station then admits it, or refuses it and records the payer's equivocation, exactly as if the payer had delivered it.

## Needs maintainer decision

**D1 (mechanism).** *C1, recommended: the receiver's outbox carries the payer-signed proposal.* The receiver's wallet
wraps the `SignedProposal` it already verified as an ordinary entry of its own chain. `outbox::validate`
(`outbox.rs:195-201`) checks `author == outer signer` and the embedded signature, never `record_signer == author`.
`route_dtn_record` hands the engine the entry's `record_signer` (`core.rs:5192`). The engine requires the proposal's
signer to be its sender (`engine.rs:191`). Ingest dedups on the record hash before routing (`core.rs:5125-5135`).
`a_rewrapped_record_does_not_answer_for_its_author` (`core.rs:11712`) already shows a re-wrapped proposal admitted,
then the author's own presentation answered `known`. No station code, wire format or fixture changes.
*C2: the voucher carries the payer's own signed outbox entry and the receiver forwards it.* That changes the
`rrnspend:` format. The payer also chooses the entry's chain position and can present a different entry there
first. The forwarded one is then refused `outbox-fork`: a conviction, but the receiver is still unpaid.
*C3: the confirmation embeds the proposal.* That changes a signed record kind and its cross-platform fixture. The
phone signs confirmations today, so it would need a `SEC.M` ticket. *C0: keep the residual.* That leaves ADR-0021's
"admitted unconditionally on arrival" depending on the payer's goodwill.

**D2 (vehicle).** C1 changes no admission rule, but it contradicts the wording of ADR-0020 §2, where each entry
"wraps one signed record the device has authored" (`0020-…md:76-83`). The 2026-10-13 receipt Clarification
already allows for "a record re-wrapped by someone else" (`:219`), and `dtn-bundles.md` §3 says the presenting
author "need not be the record's signer". *Recommended: two dated Clarifications.* Append one to ADR-0040 that closes
its residual. Append one to ADR-0020 §2 saying that an outbox entry may wrap a record another key signed, that the
station judges the record by its own signer, that fork detection compares only the author's own entries, and that
receipt rows follow the presenting author. *Alternative: a new ADR (next free number) amending both.*

**D3 (an honest payer's nonce).** Under ADR-0040 §5 an admitted cert-backed spend folds its nonce into the sender's
maximum (`state.rs:687-688`), and `next_nonce` is that maximum plus one (`state.rs:1293`). Today only the payer's
own in-order chain can deliver the spend, so an earlier nonce in that chain always lands first. With C1 the receiver
can deliver first. Take an honest payer who signs an ordinary proposal at nonce n offline and then a cert spend
at n+1. If the receiver lands n+1 first, the payer's nonce-n proposal is refused `nonce-gap` (`engine.rs:232-237`,
`core.rs` `map_refusal`) and must be signed again. Anyone holding the voucher, not only the named receiver, can deliver it early (see
`a_carried_spend_for_another_receiver_moves_nothing_for_the_carrier`), so a third party can impose this cost. It is
bounded to one forced re-sign of an ordinary offline proposal and moves no value.
*Recommended: state this cost in the Clarification.* ADR-0021 §7
already says that ordinary offline proposals "take their chances", and the wallet already warns and re-pays after
a nonce refusal (`wallet.rs:2760-2766`). *Rejected: have `rrn wallet pay` sign cert spends at a nonce that cannot
raise the maximum (0).* The proposal id covers the nonce (`transaction.rs:287`, `:330`), so two identical spends
signed in the same second would share an id, and the second would be refused `duplicate`. That gives the payer a
new way to void a spend.

## Pre-decisions (apply once D1 = C1 is ratified)

1. **When the wallet carries.** `cmd_confirm` carries the proposal only when it came from `--from` and
   `cert_backed_spend` holds (`wallet.rs:1919`, a positive amount that names a certificate), whatever the file
   holds, voucher or bundle. The online path already fetched the proposal from the station, so it does not carry.
   It never carries an uncertified proposal. Such a proposal is nonce-ordered, so it can land only after the payer's
   earlier records, and ADR-0021 §7 already tells its receiver that it carries no escrow.
2. **Order and idempotency.** After every existing check passes, append the payer's `SignedProposal` with
   `append_record(&keypair, &proposal, now, &[])`, then append the confirmation. Skip the proposal when this
   wallet's outbox already holds a row whose `record_hash` is `p.id`. After a crash between the two appends, a
   second `confirm --from` appends only the confirmation. If the station already admitted the proposal, a carried
   copy answers `known` (`core.rs:5125`).
3. **"Carried" is derived, not stored.** A row is carried when its envelope's `record_signer` is not the wallet's
   member key. One private helper in `wallet.rs` decodes this from `OutboxRow.envelope`. No schema change.
4. **A carried row has no nonce of this wallet's.** In `apply_receipt_bytes` (`wallet.rs:2705`), `is_proposal`
   becomes "a proposal this member signed". So a transient refusal of a carried proposal keeps it pending and
   retries it, the rule for non-proposals. `pending_proposal_count` (`:2806`, used by `sync`'s cursor at `:1496`)
   counts only the member's own proposals. `abandon` (`:2485`) accepts a carried proposal.
5. **Visibility.** `rrn wallet show` adds `"carried": bool` to each JSON row and the suffix ` (carried)` to the text
   row. The `confirm --from` help text gains this sentence: "For a certificate-backed spend, the payer's signed
   proposal joins your outbox ahead of your confirmation, so it reaches the station even if the payer never
   delivers it."
6. **No station code, wire, or fixture change.** If a station test below fails without one, STOP and report it,
   because the premise of D1 is wrong. No `SEC.M` consumer. The phone is online-only and has no offline-spend
   screens (mobile `src/ledger/outbox.ts` is an in-memory display list). The FFI's `outbox_next_entry` already
   wraps any `{signer, sig, body}` record (`rrn-mobile-ffi/src/dtn.rs:112`, entry built at `:154-162`), so a
   future phone screen can carry a proposal without a binding change. Say so in the PR body.

## Read first

- ADR-0021 Decision, §3, §4 and §7; ADR-0040 §1, §3 and §5, the Consequences residual (`:194-198`) and alternative
  R1 (`:208-211`), which already expects receivers to carry spends outside the member's chain; ADR-0020 §2, §4 and
  the 2026-10-13 Clarifications; `dtn-bundles.md` §1 (`:40-67`) and §3 (`:173-178`).
- `rrn-cli/src/wallet.rs`: `append_record` 1218-1276, `sync` cursor 1485-1501, `cmd_pay` 1790-1850, `cmd_confirm`
  1866-1960, `read_carried_proposal` 1968-2028, `open_voucher` 2033-2096, `cmd_abandon` 2467, `cmd_show` 2523,
  `apply_receipt_bytes` 2652-2770, `pending_proposal_count` 2806.
- `rrn-station/src/core.rs`: `ingest_bundle` 4975-5180, `route_dtn_record` 5186-5372 (breach hook 5341-5352),
  `record_cert_equivocation` 5873, `channel_submit_proposal` signer binding 6473-6490 (why carriage is DTN-only),
  `is_cert_breach` 7848, `map_refusal` 7886. Test helpers: `enroll` 8863, `outbox_entry` 10016, `submit_bundle`
  10040, `issue_cert_for` 10615, `cert_backed_proposal` 10643; templates 10678, 10856, 11374, 11459, 11712.
- `rrn-ledger/src/engine.rs` `check_cert_backed` 104-150, `submit_proposal` 185-255, `submit_confirmation` 266-290.
- `rrn-cli/tests/it/wallet_e2e.rs`: `confirm_from_voucher_runs_the_receiver_ritual` 1095, `abandon_refuses_a_proposal` 1136.

## Design (implement exactly)

### Step 1. Regression test. Apply `SEC.37-withheld-spend-probe.patch`, rename the test and invert it (Tests). Check: it fails on `main` with `applied 0` and `txs=0`.
### Step 2. Draft the D2 text with D1 = C1 and D3 as recommended, list the alternatives, open a **draft** PR, **STOP**.
### Step 3 (after ratification). Pre-decisions 1-5 in `wallet.rs`. Check: `cargo test -p rrn-cli --test it wallet_e2e`.
### Step 4. The station tests, which pin what the fix relies on. Check: `cargo test -p rrn-station --lib carried`.
### Step 5. Docs.

## Tests (must exist and pass)

`rrn-cli/tests/it/wallet_e2e.rs` (the first fails on `main`):
- `a_receiver_delivers_a_withheld_cert_spend`: the ported probe, inverted. C's submit applies 2 outcomes. The station
  holds one `Confirmed` transaction and no equivocation. B's later submit answers its proposal `known`, and the
  counts do not change.
- `confirm_from_voucher_runs_the_receiver_ritual`: C's `pending_rows` goes from 1 to 2. The `wrong-receiver` refusal
  for A still appends nothing (the wallet half of "a proposal for a different receiver").
- `a_receiver_confirming_after_the_payer_delivered_gets_known`: B submits first. C's carried proposal is acked
  `known`, its confirmation is admitted, and there is one transaction.
- `confirming_twice_carries_the_proposal_once`: two `confirm --from` runs leave one proposal row in C's outbox.
- `show_marks_a_carried_proposal`, `abandon_accepts_a_carried_proposal`.

`rrn-station/src/core.rs` `mod tests` (each passes on `main`; together they pin the station side of C1):
- `a_carried_cert_spend_is_admitted_and_confirmed`: C's chain `[B's spend, C's confirmation]` is admitted. B's own
  entry later answers `known`. There is no equivocation and no fork row.
- `a_carried_spend_past_the_cap_convicts_the_payer`: B delivers spends to D up to the cap, then C's carried spend
  is refused `cert-overspent`. One `cert-overspend` record names **B** (the record signer, never the presenting
  author) and includes C's spend, and `verify_evidence` passes. C's confirmation is refused `not-proposed`.
- `a_carried_spend_within_an_honest_return_is_admitted`: B's return declares a total that includes C's spend and
  is admitted first. C's carried spend is admitted (ADR-0040 §1).
- `a_carried_spend_past_a_short_return_records_cert_return`: the return declares less, and the spend is refused
  `cert-returned`. One `cert-return` record against B.
- `a_carried_spend_skips_the_floor`: B is at the floor after issuance. The spend is admitted with no floor check,
  and B's committed position stays at or above the floor (copy `core.rs:10678`).
- `a_carried_spend_past_the_boundary_records_nothing`: presented after `spend_admissible_until`, it is refused
  `cert-expired` with no record. The receiver has the certificate's window to deliver.
- `a_carried_spend_for_another_receiver_moves_nothing_for_the_carrier`: Mallory carries a B-to-D spend. It is
  admitted, Mallory's confirmation is refused `rejected` (`ConfirmerMismatch`), and D's confirmation is admitted.
- `a_carried_spend_raises_the_payers_next_nonce`: the D3 cost. B's ordinary proposal at n arrives after C's carried
  spend at n+1 and is refused `nonce-gap`.

## Docs

- The D2 text as ratified.
- `dtn-bundles.md` §1, after the validation list: "`record_signer` need not equal `author`. A receiver's outbox may
  carry a counterparty's signed record. The station judges it by its own signer, and fork detection compares only
  one author's entries."
- `threat-model.md` 1326-1330: replace the residual with the mitigation and the D3 cost. `phase-2-redteam.md`: row 65
  becomes the defense (test `a_receiver_delivers_a_withheld_cert_spend`), and item 20 (`:159`) is removed or rewritten.
- `audit-2026-10.md`, under RRN-A-019 after the PR #108 Update (`:551`): "**Update (<date>, PR #N)**. The withheld-spend
  residual is closed. A receiver's `rrn wallet confirm --from` carries the payer's signed proposal ahead of the
  confirmation."
- PR body: the `confirm` help text changed, so `scripts/gen-reference.sh` needs a re-run in the site repo after merge.

## Acceptance

- Gate green. Draft PR: the regression test and the D2 text only. After ratification, every test above passes.
- `git diff main -- crates/rrn-station/src crates/rrn-protocol crates/rrn-ledger crates/rrn-mobile-ffi` shows only
  `core.rs` `mod tests`. Nothing changes under any `tests/fixtures/`.

## Out of scope

- A final slug for a confirmation whose carried spend was refused. Today it stays `not-proposed` (transient), so the
  receiver runs `abandon`; changing it is a refusal-registry change.
- The PR #108 re-review open item on Tier-2 cert spends refused `tier2-stake` for a receiver below the Member band.
  With this fix such a spend is admitted but its confirmation can still be refused.
- Carrying uncertified proposals; mobile offline-spend screens; narrowing which records a foreign author may carry.
- Equivocation ballot and view surfaces (SEC.23). C1 adds no basis and no `signed_record` kind, so SEC.23 needs no new arm.

## Reviewer prompt must include

1. No station, protocol, ledger or FFI source change; no fixture change; the proposal is appended verbatim
   (signer, signature, bytes), never re-signed.
2. The proposal is appended only after every existing `confirm` check passes, only for a cert-backed spend read
   from `--from`, before the confirmation, and at most once per outbox.
3. "Carried" is decided from the embedded `record_signer`, and every proposal-specific path in `wallet.rs` (receipt
   ack, `pending_proposal_count`, `abandon`) treats a carried row as having none of this wallet's nonces.
4. The equivocation tests assert the record names the payer, not the presenting receiver.
5. The ADR text is appended dated sections and states the D3 cost; no ticket or finding id appears in source.
