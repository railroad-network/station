# SEC.8 — Certificate-backed spends cannot be voided by their signer; `offline_spend_verify` parity

**Repo:** station
**Fixes:** RRN-A-019 (Medium).
**Crates / paths:** `rrn-mobile-ffi` (`cert.rs`, `tests/it/cross_platform_dtn_certs.rs`),
`rrn-ledger` (`engine.rs`, `credit.rs`, `escrow.rs`, `state.rs`), `rrn-station`
(`core.rs` — DTN routing and `channel_submit_proposal` equivocation hooks), `rrn-cli`
(`wallet.rs` — `cert_return`), `docs/adr/0021-…md`, `docs/adr/0025-…md`.
**Depends on:** none. **(decision)** — Part A ships unconditionally; Part B changes
locked ADR-0021 rules (and, under the recommended option, a signed record and the
equivocation basis set): the session drafts the Clarifications, opens a **draft**
PR with Part A done, and STOPS for ratification.
**Branch:** `fix/cert-backed-spend-not-voidable`
**PR title:** `fix(credit): a certificate-backed spend cannot be voided by its signer, and receivers check what the station checks`

> **Provenance.** Traced by reading. ADR-0021 promises spends within cap and
> validity are "admitted unconditionally" and a cheat is "*provably* dishonest".
> The engine applies three spender-controlled refusals before the cap
> (`engine.rs:122-126` `CertificateNotOutstanding`; `:194-199` future-dated /
> expired window; `:221-228` nonce) and the station records equivocation only for
> `CertificateOverspent` / `CertificateExpired` (`core.rs:4720-4750`, `:5795-5805`).
> So a spender can (1) admit a `CertificateReturn` (no nonce) and void every later
> spend, (2) burn the spend's nonce with a payment request, or (3) sign a future
> `proposed_at` or a short `expires_at` that `offline_spend_verify`
> (`cert.rs:331-343`) never compares to the clock or the certificate. The receiver
> delivered goods; nothing is recorded. Loss stays capped; provability does not.

## Goal

Part A: a receiver's `Ok` is never contradicted by a window refusal the receiver
could have computed offline. Part B (after ratification): none of the three levers
voids a spend without either admission or an equivocation record.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Part A — receiver parity in `offline_spend_verify` (`cert.rs:273`).** After
   `ProposalInadmissible`, before `ProposalExpired`, add, in order:
   - `p.proposed_at > now.saturating_add(rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS)`
     → new `OfflineSpendVerdict::ProposalFutureDated` (mirrors `engine.rs:194`; the
     station's later clock can only be ahead of the receiver's, so this is exact).
   - `p.expires_at < cert.expires_at` → new `ProposalExpiresBeforeCertificate` (the
     ADR-0021 §4 wallet rule; `rrn wallet pay` already signs `max(ttl, cert.expires_at)`,
     `wallet.rs:2093-2094`, so honest spends pass).
   Update the doc comment's list of checks. No nonce check in Part A (see D2).
2. **Binding surface, not a wire format.** Two new uniffi enum variants change the
   generated bindings; the app has no offline-spend screen (online-only), so no
   `SEC.M` ticket consumes them — the mobile repo picks them up at its next
   regeneration (say so in the PR body). The `cross_platform_dtn_certs.json`
   vectors (spends at `proposed_at 1000`, `expires_at 9000`, cert expiry 5000,
   `now` 1000/5001) are unaffected: **no fixture change**; `describe()` only gains
   two arms.
3. **Part B is drafted, not implemented, until ratified.**

## Needs maintainer decision

**Ratified 2026-12-08 (operator delegated).** These calls are final. Where this block
and the rest of the ticket disagree, this block wins.

- **D1 = R3, with two amendments.**
  (a) A `CertificateReturn` without `spent_centi` counts as declaring the whole cap
  (`d = cap`). Nothing releases early: the remaining cap stays reserved until
  `spend_admissible_until`. Later spends against the certificate still admit up to the
  cap, and the `cert-return` basis cannot arise from such a return, because going past
  `d` means going past the cap, which stays the existing overspend case. This replaces
  R3's "a legacy return keeps today's semantics". Replace the planned test
  `a_legacy_return_without_spent_keeps_todays_semantics` with
  `a_return_without_spent_holds_the_whole_cap`. It asserts the remaining cap stays
  reserved until `spend_admissible_until`, a later spend within the cap admits, and no
  equivocation record is written. Keep the additive-field guard test. Existing tests
  that expect a legacy return to release at once change with this rule.
  (b) For a history-unknown certificate (PR #106's `cert_history_state:<id> = unknown`),
  `rrn wallet cert return` declares `spent_centi = cap`, never a stale
  `cert_history_spent`. Add `wallet_e2e::returning_a_history_unknown_certificate_declares_the_cap`.
  A certificate held across a restore (or imported) is returned, and the admitted
  return's `spent_centi` equals the cap. A spend the other copy signed within the cap
  still admits, with no equivocation record.
- **D2 = N2. D3 = W2.** As drafted below.
- **Vehicle: a new ADR-0040, not Clarifications.** Write
  `docs/adr/0040-<kebab-title>.md` (Accepted, 2026-12-08) with R3 as amended, N2 and W2.
  Append `## Amended by ADR-0040 (Accepted, <date>)` notes to ADR-0021 and ADR-0025, the
  way ADR-0039 amended ADR-0015 and ADR-0023 (PR #104), and add the README row. Every
  "Clarification" in the header, Step 2, Docs, Acceptance and the reviewer prompt now
  means ADR-0040 plus the two notes.
- **No stop before Part B.** Step 2 drafts ADR-0040, and the session continues into
  Step 3 in the same PR, opened ready for review. Pre-decision 3 and every "draft" or
  "STOP" instruction no longer apply.
- **Order: run after #106 merges.** Both edit `rrn wallet cert return` (`wallet.rs`
  `cert_return`), and amendment (b) needs #106's history-unknown marker.
- **SEC.23 must serve the new `cert-return` basis** in its case view and
  `signed_record` (SEC.23 Pre-decisions 5 and 10). A cross-reference note is in SEC.23.
  Whichever of the two merges second adds the arm.

The original decision draft follows, kept for its reasoning.

Draft as `## Clarification (<date>) — certificate-backed spends cannot be voided by
their signer` appended to ADR-0021 (and, for D1-R3, a short Clarification appended to
ADR-0025 naming the new basis). Recommended options first:

- **D1 — returning the certificate.** *R3 (recommended): a return declares what was
  spent.* `CertificateReturn` gains additive `spent_centi: Option<i64>` (omitted when
  `None`; a legacy return keeps today's semantics). On admission `consumed ≤ d ≤ cap`
  (else `Error::ReturnDeclarationInvalid` → `rejected`); `cap − max(d, consumed)`
  releases at once, `d − consumed` stays reserved until `spend_admissible_until`;
  spends against the returned certificate are admitted (no floor check) while
  cumulative consumption stays `≤ d`; a spend past `d` is refused `cert-returned` and
  recorded as equivocation, new basis **`cert-return`**, evidence = the return + the
  admitted spends + the refused spend, `verify_evidence` checks Σ > d, case identity
  `(member, cert-return, cert_id)` under ADR-0025 §1. `rrn wallet cert return` fills
  `d` from `cert_history_spent`. Only option with no false positive and no floor
  breach. **Wire/fixture:** additive field (absent-form guard test + new vector in
  `crates/rrn-ledger/tests/fixtures/cross_platform_certificates.json`) and a new
  basis slug (new vector in `cross_platform_equivocation.json`); no mobile copy of
  either fixture and no phone signer of returns, so no `SEC.M` consumer.
  *R1 (the audit's):* no record change; spend refused `cert-returned` + the admitted
  return = evidence. False positive: a spend signed *before* the return, carried by
  the receiver outside the member's chain, lands after it — an honest member is
  convicted until a jury overturns. *R0:* document as a residual.
- **D2 — burning the nonce.** *N2 (recommended):* a cert-backed spend is exempt from
  the per-sender nonce **ordering** check (replay protection stays: content-id
  uniqueness, the cap, `CertBackedSpendLimit`); on admission the nonce still folds
  into `max_nonce` (`state.rs` `apply_proposal` already takes the max). No record
  change; nobody is punished; the lever disappears. *N1:* a cert-backed spend refused
  `BadNonce` while a different admitted member-signed record holds that nonce is
  equivocation (new basis); needs a wallet never-reuse rule, since `rrn wallet`
  legitimately re-signs a nonce after a refusal (`nonce_refusal_resets_cursor`), and
  then the receiver check gains a history nonce-collision verdict.
- **D3 — window games.** *W2 (recommended):* for a cert-backed proposal, every
  admission-clock expiry test reads `escrow::spend_admissible_until(cert, config)`
  instead of `p.expires_at + skew` — `engine.rs:197` (proposal), `:297`
  (confirmation; ADR-0021 §4 covers "and its confirmation"), and the expired-`Proposed`
  release in `credit::committed_debits_centi`. `InvalidWindow` and `FutureDated` stay
  (Part A makes them receiver-checkable). Makes "admitted unconditionally … within
  validity" literal. *W1:* keep the engine; rely on Part A.

## Read first

- ADR-0021 Context ("provably dishonest"), Decision, §1–§6, Consequences; ADR-0025
  §1, §5, §7 and Mechanics; ADR-0022 §3; `docs/spec/dtn-bundles.md` §3.
- `rrn-ledger/src/engine.rs:107-169` (`check_cert_backed`), `:171-262`, `:268-334`,
  `:449-486` (`submit_certificate_return`); `credit.rs:150-195`; `escrow.rs:362-400`
  (`CertificateReturn`), `:487-512` (`EquivocationBasis`), `:602-700` (record,
  `verify_evidence`); `state.rs:613-660` (`apply_proposal`), `:908-921` (`apply_cert_return`).
- `rrn-station/src/core.rs:4720-4750`, `:5254-5340` (the two record helpers),
  `:5769-5808`, `:6813-6850` (`map_refusal`), `:9002` (`dtn_cert_backed_spend_is_admitted_with_no_floor_headroom`).
- `rrn-mobile-ffi/src/cert.rs:137-376`; `tests/it/cross_platform_dtn_certs.rs:361-430`, `:544-600`.
- `rrn-cli/src/wallet.rs:1142-1215` (`cmd_pay`), `:1451-1466` (`cert_return`), `:2075-2097`.
- `rrn-ledger/tests/it/cert_backed_spends.rs`, `cross_platform_certificates.rs`,
  `cross_platform_equivocation.rs`.

## Design (implement exactly)

### Step 1 — Part A (pre-decisions 1–2). Check: `cargo test -p rrn-mobile-ffi`.
### Step 2 — draft both Clarifications with R3/N2/W2 and the alternatives; PR body
lists the wire/fixture consequences per option; open as **draft**; **STOP**.
### Step 3 (after ratification) — implement exactly the ratified options:
station engine/state/escrow changes, both equivocation hooks in `core.rs` (DTN and
channel) for any new basis, `map_refusal` unchanged unless a new error needs a slug
(then the `RefusalReason` + `dtn-bundles.md` §3 row, classified for SEC.7's
`is_final` if that has merged), wallet `cert_return`, fixtures per the bold notes.

## Tests (must exist and pass)

Part A (fail on `main`, where both return `Ok`):
- `cert::tests::offline_spend_verify_refuses_a_future_dated_spend` — `proposed_at =
  now + 3600` → `ProposalFutureDated`; `now + 300` (within skew) → `Ok`.
- `cert::tests::offline_spend_verify_refuses_expiry_before_the_certificate` —
  `expires_at = cert.expires_at − 1` → `ProposalExpiresBeforeCertificate`; equal → `Ok`.
- `ffi_offline_spend_verify_matches_the_fixture` / `committed_fixture_is_in_sync` green, unchanged vectors.
Part B (recommended options; each fails on `main`):
- `return_declares_spent_and_a_late_spend_within_it_is_admitted` (R3).
- `a_spend_beyond_the_declared_return_is_recorded_as_equivocation` — record verifies,
  reputation zeroed, issuance blocked (ADR-0025 §7).
- `a_legacy_return_without_spent_keeps_todays_semantics` + additive-field guard test.
- `a_burned_nonce_does_not_void_a_cert_backed_spend` (N2) — payment request at nonce
  n admitted, then the spend at n → admitted; floor not re-checked.
- `a_short_expires_at_does_not_void_a_cert_backed_spend` (W2) — spend and
  confirmation admitted after `p.expires_at` but before `spend_admissible_until`;
  past it → `CertificateExpired` (equivocation path unchanged).
- Existing `cert_backed_spends`, `ledger_signer_pinning`, `dtn_cert_backed_*` green.

## Docs

- ADR-0021 / ADR-0025 Clarifications (drafted in Step 2, final text as ratified).
- `docs/threat-model.md` ≈2994-3012 (FFI): add the two new receiver checks and
  that a receiver's `Ok` now excludes every station refusal computable offline
  except hidden history; ≈1060-1145 (escrow / provable equivocation): the ratified
  rule per lever, or a plain *Residual:* line per lever left open.
- `docs/security/phase-2-redteam.md`: add rows "Void a spend by returning the
  certificate", "Void a spend by burning its nonce", "Void a spend with a short
  expiry or future date", each with the ratified defense.
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-019
  (Part A on merge of the draft's final form; state which levers Part B closed).

## Acceptance

- Gate green. Draft PR: Part A complete, Clarification text present, no Part B
  behavior. After ratification: the Part B tests for the chosen options pass.
- Part A: no change under any `tests/fixtures/`. Part B: only the fixture vectors
  the ratified options name change, regenerated with the crate's `RRN_REGEN` path.

## Out of scope

- Hidden-history detection beyond the cap (ADR-0021 accepted residual).
- Equivocation ballot/re-seat surfaces (RRN-A-042) — SEC.23.
- Receipt-cache finality (SEC.7); `rrn paper show` signer pinning (SEC.19).
- Mobile screens for offline spending (the app stays online-only).

## Reviewer prompt must include

- `offline_spend_verify` orders the new checks so every existing fixture verdict is
  unchanged, and uses the ledger's skew constant (no copy).
- No Part B code merged before ratification; Clarifications are appended sections.
- Under R3: release + residual reservation sums to the old reservation (no floor
  breach in any arrival order; extend the `cert_backed_spends` proptest invariant);
  legacy returns unchanged; absent-field bytes identical.
- Under N2/W2: the exemption applies only when `cert_id` is `Some` and the
  certificate checks pass; ordinary proposals keep nonce and expiry checks.
- Every new equivocation basis is recorded from **both** the DTN and channel paths
  and verifies from member-signed evidence alone.
