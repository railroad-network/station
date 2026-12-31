# SEC.17 — Charter amendments validated and shown; concluded outcomes judged under the charter of their time

**Repo:** station
**Fixes:** RRN-A-033 (Medium), RRN-A-034 (Medium).
**Crates / paths:** `rrn-governance` (`charter.rs`, `proposal.rs`, `tally.rs`, `statute.rs`,
`lifecycle.rs`), `rrn-station` (`governance_view.rs`, `core.rs` tests), `rrn-cli`
(`main.rs` — `render_proposal_detail`), `docs/adr/0012-charter-format-and-amendments.md`
(dated Clarification), `docs/threat-model.md`, `docs/security/audit-2026-10.md`.
**Depends on:** none. ADR-0012 gets an appended, dated **Clarification** (narrows §1/§4; no
new rule). No signed-record wire change, no fixture change, no refusal slug. Additive JSON
view fields only — **mobile consumer: SEC.M3** (render the replacement charter before a vote).
**Branch:** `fix/charter-amendments-validated-and-outcomes-frozen`
**PR title:** `fix(governance): validate and show replacement charters, judge proposals under the charter in force when they opened`

> **Provenance.** Traced by reading at `791db58` (no repro in the audit set).
> `Proposal::validate` (`proposal.rs:263-290`) checks only an amendment's title, body and
> voting mechanism, so a replacement charter may set a 0% approval bar (`yes·100 ≥ 0`
> passes with no yes votes), a bar above 100 (nothing passes again), or new founders; and
> the proposal views (`governance_view.rs:73-115`) never carry the charter being voted in.
> `tally` (`tally.rs:103-111`) judges every proposal against *today's* effective charter and
> `enact_due` (`lifecycle.rs:34-66`) re-tallies every unimplemented proposal hourly, so
> lowering a bar enacts last quarter's failed statute with no new vote, and raising one
> drops statutes from `enacted_statutes` (`statute.rs:213`). Separately, the amendment fold
> tallies at `p.implementation_at` (`tally.rs:156`): with a zero implementation delay that
> instant equals `voting_ends_at`, the outcome is still `None`, and the amendment is
> recorded as enacted but never takes effect.

## Goal

1. Every charter — a founder genesis and an amendment's replacement — passes one
   validator, `Charter::validate`, with the bounds in pre-decision 1.
2. An amendment keeps the founder set and community id and chains onto the charter in
   force at its admission; otherwise it is refused at admission and never takes effect.
3. "The charter in force" is a function of log position. A proposal's thresholds come
   from the charter in force at its **open position**. Once its window closes its outcome
   is fixed: no later amendment can enact a failed proposal or un-enact a passed one.
4. The proposal read path shows the replacement charter, its hash, the charter it amends,
   and a field-by-field change list; `rrn governance show` prints them.

## Pre-decisions (maintainer-recorded; implement as written)

1. **`Charter::validate(&self) -> Result<(), CharterError>`** (new, `charter.rs`, in
   `impl Charter` at `:219`). Checks, in this order:
   - `founders` non-empty (`NoFounders`) and duplicate-free (`DuplicateFounder`) — the
     checks `create_charter` does today (`:333-343`) move here.
   - `version >= 1`, and `(version == 1) == previous_hash.is_none()` → new
     `CharterError::BadLineage { version: u32, has_previous: bool }`.
   - `statute_quorum_pct`, `charter_quorum_pct` in `1..=100`;
     `statute_approval_pct`, `charter_approval_pct` in `50..=100`;
     `deliberation_window_days`, `charter_deliberation_window_days` `>= 1`;
     `emergency_threshold_pct`, `emergency_declaration_pct`, `emergency_quorum_pct` `<= 100`.
     New `CharterError::ParameterOutOfRange { field: &'static str, value: i64, min: i64, max: i64 }`.
   - **No check** on `implementation_delay_days` (0 is legal once pre-decision 4 removes the
     bug), `emergency_window_secs` or `max_consecutive_renewals` (both already clamped on use),
     and no floor check on the emergency percentages (already floored on use; the
     `a_hostile_sub_floor_charter_cannot_lower_the_window_or_the_bars` test stores `5`).
   - Byte/length bounds on `community_id`, principles and rights are **SEC.20** (RRN-A-037);
     it extends this same function.
   Called from: `create_charter` (founder path), `store_charter` and `store_pending_charter`
   (before append), and `Proposal::validate` for `CharterAmendment` (new
   `ProposalError::InvalidReplacementCharter(CharterError)`). **Not** re-applied in
   `founder_charter`'s replay selection: the genesis is TOFU (ADR-0012 §3), the station only
   ever writes default parameters (`core.rs:2987-2999`, `3043-3055`), and skipping a root on
   replay would de-root a community. Because `Proposal::validate` runs on replay
   (`find_proposal`, `all_proposals`), an already-logged amendment with a bad replacement is
   skipped, never halts.
2. **Amendment context rules** — against the charter in force at the amendment's admission
   (`gov`): `new.version == gov.version + 1`, `new.previous_hash == Some(gov.hash())`,
   `new.founders == gov.founders` (whole `Vec`, order included), `new.community_id ==
   gov.community_id`. Enforced (a) in `append_proposal` against its `charter` argument (the
   station passes the effective charter) → new `ProposalError::AmendmentDoesNotChain {
   expected_version: u32, expected_previous: Hash }`, `AmendmentChangesFounders`,
   `AmendmentChangesCommunity`; (b) in the charter fold (pre-decision 3); (c) in
   `record_implementation` against the current effective charter → new
   `StatuteError::AmendmentDoesNotChain(ProposalId)`, so `enact_due` never records an
   enactment that cannot fold. **Not** re-applied in `find_proposal`/`all_proposals` (it
   needs the charter timeline, which needs those functions — recursion; the fold decides).
3. **Position-bounded charter timeline.** New in `tally.rs`:
   `pub struct CharterEpoch { pub from_seq: u64, pub charter: Charter }`,
   `pub fn charter_timeline(db, station) -> Result<Vec<CharterEpoch>, TallyError>`,
   `pub fn charter_at(db, seq, station) -> Result<Option<Charter>, TallyError>` (the last
   epoch with `from_seq < seq`). Epoch 0 is `founder_charter(db)` (whole-log selection,
   unchanged). Walk station-pinned `ProposalImplemented` entries in log order; an amendment
   folds at that entry's seq iff: the proposal is authorized, `implemented_at >=
   implementation_at`, its **concluded** outcome under `charter_at(open_seq)` (from the epochs
   already built — `open_seq` precedes the enactment) is `Passed`, `new.validate()` holds, and
   pre-decision 2 holds against **both** `charter_at(open_seq)` and the current last epoch.
   First valid enactment for a version wins ("first enacted", replacing "first found").
   `effective_charter` returns the last epoch; `effective_charter_hash` unchanged in signature.
4. **Outcome under the charter at open; concluded outcome is fixed.** `tally()` resolves
   `governing = charter_at(records.open_seq)` instead of the effective charter. Add
   `fn concluded_outcome(db, id, governing, station)` = `count_against` at
   `now = voting_ends_at.saturating_add(1)`. The fold and `enacted_statutes` use it (not
   `p.implementation_at` / `record.implemented_at`), which also fixes the zero-delay fold.
   The `ProposalWindow.charter_hash` attestation is **not** consulted for thresholds: unit
   tests pass fixture charters to `append_proposal`, so the derived timeline is authoritative.
5. **A co-signature after the window closes is refused** at `append_cosign`
   (`proposal.rs:766`) when `now.max(tail.created_at) > proposal.voting_ends_at` → new
   `ProposalError::WindowClosed { proposal_id, voting_ends_at }`. Votes are already refused
   after close; this makes the concluded inputs closed on the writer. Replay still trusts
   the log (ADR-0022 §2). Over DTN it maps to `rejected` like every other `ProposalError`
   (`admit_gov_cosign`, `core.rs:5080-5108`).
6. **Read path (JSON, additive, `skip_serializing_if` empty).** `governance_view.rs`:
   - `ProposalSummary.governing_charter_hash: Option<String>` (every kind) and
     `new_charter_hash: Option<String>` (amendments).
   - `ProposalDetail.new_charter: Option<CharterView>`, `amends_charter_hash: Option<String>`
     (= `charter_at(open_seq)`), `amendment_chains: Option<bool>` (pre-decision 2 against
     that charter), `charter_changes: Vec<CharterChange>`.
   - `pub struct CharterChange { pub field: String, pub from: serde_json::Value, pub to:
     serde_json::Value }`, from `pub fn charter_changes(from: &Charter, to: &Charter)`, one
     entry per differing field in this fixed order: `version, community_id,
     founding_principles, rights_floor`, every `GovernanceStructure` field in declaration
     order, every `AmendmentRules` field, `founders, previous_hash`.
   - Extract `fn charter_view_of(&Charter) -> CharterView` from `charter_view` (`:151-197`).
   **What `rrn-cli` renders** (`render_proposal_detail`, `main.rs:1934`): a `governed by:
   <hash>` line for every proposal; for an amendment `amends: <amends hash> → <new hash>
   (v<n> → v<n+1>)`, `chains: yes|no`, then one `  <field>: <from> → <to>` line per change,
   before the body. **What mobile must render (SEC.M3):** the same change list and the
   `chains` flag on the proposal detail of a `charter_amendment`, above the Vote buttons.
7. No new refusal slug, no `tests/fixtures/` change (no governance fixture carries an
   amendment), no signed record changes shape.

## Read first

- `CLAUDE.md`, `.tickets/phase_3/PROCESS.md`, this folder's `README.md`; ADR-0012 §1, §3, §4;
  ADR-0015 §2 (founders unchanging); ADR-0022 Decision 5 and the electorate-pin rule;
  ADR-0023 §3b (amendment enactment deferral stays as is).
- `crates/rrn-governance/src/charter.rs`: `GovernanceStructure` (`66-99`), `AmendmentRules`
  (`175-182`), `Charter` (`196-226`), `CharterError` (`267-316`), `create_charter`
  (`329-360`), `store_charter` (`506-517`), `founder_charter` (`539-560`),
  `store_pending_charter` (`580-588`).
- `proposal.rs`: `ProposalKind` (`157-179`), `validate` (`263-290`), `find_proposal`
  (`472-525`), `all_proposals` (`595-641`), `append_proposal` (`653-757`), `append_cosign`
  (`766-811`), `ProposalError` (`817-922`).
- `tally.rs`: `tally` (`103-111`), `effective_charter` (`127-170`), `count_against`
  (`190-271`). `statute.rs`: `record_implementation` (`125-171`), `enacted_statutes`
  (`179-231`). `lifecycle.rs`: `enact_due` (`34-66`) and tests `an_enacted_amendment_supersedes_the_charter`
  (`471`), `a_failed_amendment_does_not_supersede_even_if_a_record_is_forged` (`513`).
- `window.rs`: `ProposalWindow` (`81-99`). `rrn-station/src/governance_view.rs` (whole file).
- Test helpers: `lifecycle.rs` `charter_body` (sets `founders: vec![]`), `publish_genesis`,
  `propose` (passes a **fixture** charter to `append_proposal`), `file_and_vote`;
  `tally.rs` `a_charter_amendment_answers_to_the_higher_amendment_bars` (`927`).

## Design (implement exactly)

### Step 1 — the validator
Add `Charter::validate` + the two `CharterError` variants; call it from `create_charter`,
`store_charter`, `store_pending_charter`, and `Proposal::validate`. Check:
`cargo test -p rrn-governance` — fix test charters that break (amendment fixtures with
`founders: vec![]` must carry the genesis founders; see Step 3).

### Step 2 — admission rules
`append_proposal`: after `proposal.validate()`, apply pre-decision 2 against `charter`.
`append_cosign`: pre-decision 5. Check: governance unit tests.

### Step 3 — the timeline and the frozen outcome
Implement pre-decisions 3–4. Rewrite `effective_charter` over `charter_timeline`; `tally`
over `charter_at`; `enacted_statutes` and the fold over `concluded_outcome`;
`record_implementation` gets the chain check (pre-decision 2c). Update the lifecycle/tally
test helper `propose` so amendment cases pass the **effective** charter (not the founder-less
fixture) to `append_proposal`, and `charter_body(2, ..)` callers carry the genesis founders.
Check: `cargo test -p rrn-governance` and `cargo test -p rrn-governance --test it`.

### Step 4 — views and CLI
Pre-decision 6 in `governance_view.rs` and `render_proposal_detail`. Check:
`cargo test -p rrn-station --lib governance` and `cargo build -p rrn-cli`.

### Step 5 — docs (below)

## Tests (must exist and pass)

`rrn-governance` (unit, beside the existing lifecycle/tally tests; the first five fail on `main`):
- `a_failed_statute_is_not_enacted_after_the_bar_is_lowered` — statute fails 2 yes / 3 no
  (40%) under 50%; an amendment lowering `statute_approval_pct` to 40 passes and is enacted;
  `enact_due` at any later instant does not enact the statute; `enacted_statutes` omits it.
- `raising_the_bar_does_not_remove_an_enacted_statute` — statute passes 3/2 (60%) under 50%
  and is enacted; an amendment raising the bar to 75 is enacted; `enacted_statutes` still lists it.
- `a_statute_open_across_an_amendment_is_judged_under_the_charter_at_its_open` — the
  bar-raising amendment is enacted mid-window; the statute concludes 60% yes and `tally`
  reports `Passed` with `governing = v1`.
- `an_amendment_under_a_zero_delay_charter_takes_effect` — v2 sets
  `implementation_delay_days = 0` and is enacted; a v3 amendment opened under v2 passes and
  is enacted; `effective_charter` is v3.
- `an_amendment_that_changes_the_founders_never_takes_effect` — raw-append (bypassing
  `append_proposal`) an amendment whose replacement drops a founder; it passes; `enact_due`
  records nothing (`AmendmentDoesNotChain`) and a forged station-signed enactment record
  does not move `effective_charter` off v1.
- `append_proposal_refuses_a_bad_replacement_charter` — one case per rule:
  `statute_approval_pct = 0` and `= 101` → `InvalidReplacementCharter(ParameterOutOfRange)`;
  wrong `previous_hash`/version → `AmendmentDoesNotChain`; changed founders / community id
  → the two typed errors.
- `a_logged_amendment_with_an_invalid_replacement_is_skipped_on_replay` — raw-appended with
  a station window attestation: absent from `all_proposals`.
- `charter_validate_bounds_every_parameter` (`charter.rs`) — each bound at both edges
  (e.g. approval 49 refused / 50 ok / 100 ok / 101 refused); empty and duplicate founders;
  `BadLineage` both ways; `create_charter` refuses an out-of-range genesis.
- `a_cosign_after_the_window_closes_is_refused` — `WindowClosed`.
- `two_amendments_to_one_version_first_enacted_wins` — two v2 amendments pass; only the one
  enacted first (by log position) folds; the other's enactment is refused.
`rrn-station` (`core.rs` `mod tests`, near `governance_channel_lifecycle_publishes_and_counts_votes`):
- `a_charter_amendment_detail_shows_the_replacement_and_its_changes` — channel-submitted
  amendment raising `statute_approval_pct` 50→60 and `deliberation_window_days` 7→10:
  `governance_proposal` JSON carries `new_charter`, `new_charter_hash`, `amends_charter_hash`,
  `amendment_chains: true`, and exactly two `charter_changes` in field order;
  `governance_proposals` rows carry `governing_charter_hash`; a statute row has no
  amendment fields.
`rrn-cli` (`main.rs` `mod tests`, `:2635`): `render_proposal_detail_lists_charter_changes`.
Existing: every `rrn-governance` and `rrn-station` governance test green with
founder/charter-argument-only diffs; `cbor_fixtures` passes without regeneration.

## Docs

- `docs/adr/0012-charter-format-and-amendments.md`: append `## Clarifications` with:
  "**<date> — replacement charters are validated, chain onto the charter in force, and
  proposals are judged under the charter of their open position.** (i) Every Charter, a
  founder genesis or an amendment's replacement, must pass `Charter::validate`: quorum
  percentages 1–100, approval percentages 50–100, deliberation windows of at least a day,
  emergency percentages at most 100, a non-empty founder set without duplicates, and
  version 1 exactly when there is no `previous_hash`. §1's 'the ADR fixes the shape, not the
  values' still holds inside those bounds; they exclude only values under which the tally is
  degenerate. (ii) §4's unchanged founder set is enforced, and `community_id` is held fixed
  with it; a replacement must chain (`version + 1`, `previous_hash`) onto the charter in
  force at its admission, or it is refused and never takes effect. (iii) The charter in
  force is a function of log position: the founder root, then each enacted amendment from
  the position of its station-signed enactment record. A proposal answers to the charter in
  force at its open position, the position ADR-0022 already pins its electorate at; once its
  window closes its outcome is fixed."
- `docs/threat-model.md` `rrn-governance`: replace the "per-kind thresholds are read from
  the *current* effective Charter … (a known simplification …)" sentence (~2475-2479) with
  "thresholds are read from the charter in force at the proposal's open position, so a
  concluded outcome is fixed; a later amendment can neither enact a failed proposal nor
  remove an enacted one." In "Illegitimate Charter founding and amendment capture"
  (~2481-2503) add the validator bounds, the founder/community/lineage rule, that the
  proposal view shows the replacement and its change list, and replace "resolve
  first-found-wins" with "the first enacted (by log position) wins". *Residual:* "a founder
  re-root is still selected over the whole log, not by position (the station refuses a
  second genesis)."
- `docs/security/audit-2026-10.md`: under RRN-A-033 "**Update (<date>, PR #N).** Fixed:
  replacement charters pass the same `Charter::validate` as a genesis, must keep founders
  and community id and chain onto the charter in force, and the proposal views and
  `rrn governance show` carry the replacement, its hash and a field-by-field change list.
  The phone's rendering is tracked with RRN-M-014/015." Under RRN-A-034 "**Update (<date>,
  PR #N).** Fixed: a proposal is judged under the charter in force at its open position,
  charter resolution is position-bounded, and a concluded outcome is fixed, so the sweep no
  longer enacts a failed proposal and a raised bar no longer removes an enacted statute.
  The zero-delay amendment fold is fixed with it."

## Acceptance

- Full PROCESS.md gate green; the five "fail on `main`" tests fail when cherry-picked onto
  `main` and pass on the branch (state it in the PR body).
- `git status` shows no change under `crates/*/tests/fixtures/`.
- `grep -n "p.implementation_at, &current" crates/rrn-governance/src/tally.rs` → nothing.
- PR body: pre-decisions 1–7 as resolutions, the JSON-only view change with the SEC.M3
  handoff (field names verbatim), the Clarification text.

## Out of scope

- Linear derivation, the concluded-outcome memo, the per-author cap, the emergency edge
  cases and `governance_charter_sign` — **SEC.18**.
- Byte bounds on charter strings, `scope`, `reason` — **SEC.20**.
- Phone rendering — **SEC.M3**. Docs-site regeneration — **SEC.26**.
- Position-bounding the founder root (residual above).
- Refusing future-dated governance timestamps (ADR-0022 §3) and adding `opened_at` to the
  proposal view — **SEC.24** Part D. This ticket's view fields are additive beside it; if
  SEC.24 lands first, keep its fields and add these.

## Reviewer prompt must include

1. `Charter::validate` is called on all four doors (create, both stores, `Proposal::validate`)
   and **not** in `founder_charter`; bounds match pre-decision 1 at both edges.
2. `tally`, the fold and `enacted_statutes` never read the *current* effective charter for a
   proposal's thresholds; the fold judges each amendment under `charter_at(open_seq)` and
   chains it against both that and the current epoch.
3. No tally instant is `implementation_at`/`implemented_at`; concluded outcomes use
   `voting_ends_at + 1` with saturating arithmetic.
4. `charter_timeline` is position-ordered and cannot recurse (`count_against` receives the
   governing charter explicitly; no path calls `tally()` from inside the fold).
5. The view fields are additive with `skip_serializing_if`, a statute row is byte-identical
   to before apart from `governing_charter_hash`, and no fixture or ticket/finding id changed.
