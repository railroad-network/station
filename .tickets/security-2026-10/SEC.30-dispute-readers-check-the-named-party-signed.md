# SEC.30 — Dispute readers count a record only when the party it names signed it

**Repo:** station
**Fixes:** residual of RRN-A-021 (Low) recorded in the PR #86 review: the two dispute-path
log readers that SEC.9 did not touch still take a record's named party at face value.
**Crates / paths:** `rrn-dispute` (`src/escalation.rs` `escalation_of`, `src/resolution.rs`
call sites), `rrn-ledger` (`src/dispute.rs` `dispute_responses`), `rrn-station`
(`src/dispute_view.rs` call site), `crates/rrn-dispute/tests/it/jury.rs`, `rrn-ledger`
unit tests in `src/engine.rs`.
**Depends on:** SEC.9 merged (#86 → main dba9c46). No ADR change. **No wire or fixture
change**, no JSON-view change, no mobile ticket.
**Branch:** `fix/dispute-readers-check-signer`
**PR title:** `fix(dispute): count an escalation or response only when its named party signed it`

> **Provenance.** Traced by reading at `dba9c46`. SEC.9 made `verdicts` and
> `escalation_ballots` skip an entry whose signer is not the juror/voter it names, and skip
> entries at or before the record they answer. Two sibling readers still do neither:
> - `escalation_of` (`escalation.rs` ~189-211) returns the **first** `EscalationRecord` naming
>   the transaction, whoever signed it and wherever it sits in the log. `decide`
>   (`resolution.rs` ~324) then trusts the named `initiator` for `by_party`, and
>   `open_escalation` (~177) answers `AlreadyEscalated` if any such record exists.
> - `dispute_responses` (`rrn-ledger/src/dispute.rs` ~256-272) returns every
>   `DisputeResponse` naming the transaction, unchecked. The `respond_to_dispute` gate
>   (`engine.rs` ~653) uses it for `AlreadyResponded`, and `dispute_view.rs` (~195) displays
>   the result attributed to the named `responder`.
>
> The write gates enforce the signer, so honest logs are unaffected. A log copy carrying a
> forged record (a hostile or corrupted replica, a restored archive — the class
> `round_ballots` and the reseat scan in `rounds` already defend) could:
> - attribute an escalation to a party who never opened it;
> - pin `AlreadyEscalated` with a record admitted before the dispute existed;
> - put words in a party's mouth in the dispute view;
> - block a party's real response with `AlreadyResponded`.

## Goal

Every dispute-path reader that keys on a named party counts a log entry only when the
entry's signer is that party, matching `verdicts`, `escalation_ballots`, `round_ballots` and
the `rounds` reseat scan. An escalation record admitted at or before the dispute it
escalates is ignored. Honest logs derive exactly as before.

## Pre-decisions (maintainer-recorded; implement as written)

1. **`escalation_of(db, tx_id, after_seq)`** — new signature. Scan from
   `after_seq.saturating_add(1)` (same idiom as `verdicts`), skip an entry whose
   `Address::from_public_key(entry.payload.signer) != esc.initiator`, return the first
   remaining match as today `(record, created_at, seq)`. Callers pass `info.opened_seq`:
   `resolution.rs` `open_escalation`, `append_escalation_ballot`, `decide`; `dispute_view.rs`;
   the three `jury.rs` call sites.
2. **Initiator-is-a-party stays where it is** (`open_escalation` gate and `decide`'s
   `by_party`). The reader checks the signer only, not party membership. A party-signed but
   inapplicable first escalation still occupies the slot. "A dispute escalates at most once"
   is ADR-0014 §5 and unchanged.
3. **`dispute_responses(db, tx_id)`** keeps its signature and adds one filter: skip an entry
   whose signer is not `response.responder`. No seq bound: a transaction is disputed at most
   once, and `respond_to_dispute` already requires the `Disputed` state. Update its doc
   comment, which currently says a reader "can take the log at face value", to say it
   re-checks the signer like the other dispute readers.
4. **No new error variants, no refusal slugs, no behavior change on the write gates.**

## Read first

- `crates/rrn-dispute/src/escalation.rs` `escalation_of`, `escalation_ballots` (the model).
- `crates/rrn-dispute/src/verdict.rs` `verdicts`; `equivocation.rs` `rounds` signer check.
- `crates/rrn-dispute/src/resolution.rs` `open_escalation`, `append_escalation_ballot`, `decide`.
- `crates/rrn-ledger/src/dispute.rs` `dispute_responses`; `engine.rs` `respond_to_dispute`
  (~620-670) and its tests (~1700-1765).
- `crates/rrn-station/src/dispute_view.rs` ~190-250.
- ADR-0014 §5; ADR-0022 §5 (position bounds).

## Design (implement exactly)

### Step 1 — `escalation_of`
Apply pre-decision 1 and update every caller. Doc: replace the "first one appended" wording
with "the first one admitted after the dispute and signed by its named initiator". Check:
`cargo build --workspace`.

### Step 2 — `dispute_responses`
Apply pre-decision 3. Check: `cargo test -p rrn-ledger`.

### Step 3 — tests, then docs.

## Tests (must exist and pass)

In `crates/rrn-dispute/tests/it/jury.rs` (model on
`an_escalation_ballot_signed_by_someone_other_than_the_named_voter_is_ignored`):
- **`an_escalation_signed_by_someone_other_than_the_named_initiator_is_ignored`** (fails
  today): `cannot_seat_setup`; raw-append an escalation naming `alice`, signed by a
  stranger. `escalation_of(.., opened_seq)` is `None`, and `alice`'s own `open_escalation`
  is `Ok`, not `AlreadyEscalated`.
- **`an_escalation_entry_before_the_dispute_does_not_count`** (fails today): raw-append an
  `alice`-signed escalation for the tx id before the dispute entry (predict the id as
  `a_verdict_entry_before_the_dispute_does_not_count` does). `escalation_of(.., 0)` finds
  it, `escalation_of(.., opened_seq)` does not, and a real `open_escalation` is `Ok`.

In `crates/rrn-ledger/src/engine.rs` tests:
- **`a_response_signed_by_someone_other_than_the_named_responder_is_ignored`** (fails
  today): dispute a tx; raw-append a response naming the receiver, signed by a stranger.
  `dispute_responses` is empty, and the receiver's own `respond_to_dispute` is `Ok`, not
  `AlreadyResponded`.

Every existing test stays green unchanged, except for call sites adapted to the new
`escalation_of` signature.

## Docs

- `docs/threat-model.md`, `rrn-ledger` "Resolution-layer re-anchoring": after the SEC.9
  sentence about `verdicts`/`escalation_ballots`, add: "`escalation_of` applies the same
  two rules (after the dispute's admission seq, signed by the named initiator), and
  `dispute_responses` counts a response only when its signer is the named responder, so a
  forged record on a log copy can neither claim a party's escalation or words nor block
  theirs." Name the three regression tests.
- `docs/security/audit-2026-10.md`, under RRN-A-021, after the PR #86 Update: "**Update
  (<date>, PR #N)** — the escalation and response readers re-check the signer as well
  (residual from the PR #86 review)."

## Acceptance

- Gate green. The three "fails today" tests fail on `main` and pass on the branch.
- `grep -n "payload.signer" crates/rrn-dispute/src/escalation.rs crates/rrn-ledger/src/dispute.rs`
  shows a signer check in `escalation_of`, `escalation_ballots` and `dispute_responses`.
- `git status` shows no change under any `tests/fixtures/`.

## Out of scope

- Pinning station-signed dispute records (done by the ledger signer-pinning work).
- Exposing equivocation ballots or re-seats — **SEC.23**.
- Read scoping of dispute views — **SEC.20**.
- Changing the "escalates at most once" rule or the `opened_at > now` hygiene.

## Reviewer prompt must include

1. All three readers (`escalation_of`, `escalation_ballots`, `dispute_responses`) skip
   signer ≠ named party, and `escalation_of` is bounded after `info.opened_seq` at every caller.
2. No write-gate behavior changed: same errors, same order, same checks.
3. The two `rrn-dispute` tests and the `rrn-ledger` test fail on `main`.
4. No wire, fixture or JSON-view change; no ticket or finding id in source or comments.
