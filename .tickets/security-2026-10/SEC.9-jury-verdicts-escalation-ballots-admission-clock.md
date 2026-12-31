# SEC.9 — Jury verdicts and escalation ballots windowed on the admission clock

**Repo:** station
**Fixes:** RRN-A-021 (Medium).
**Crates / paths:** `rrn-dispute` (`src/lib.rs`, `src/resolution.rs`, `src/verdict.rs`,
`src/escalation.rs`, `src/panel.rs` doc only, `src/equivocation.rs` — the shared
admission helper only), `rrn-station` (`src/dispute_view.rs` call sites),
`crates/rrn-dispute/tests/it/jury.rs`.
**Depends on:** none. No ADR change (ADR-0022 §1/§3/§5 already require this; the
code did not follow it). No wire change: `cast_at` stays in both signed records,
no fixture changes, no mobile handoff. SEC.23 builds on the helper added here.
**Branch:** `fix/jury-ballots-on-admission-clock`
**PR title:** `fix(dispute): window jury verdicts and escalation ballots on their admission time`

> **Provenance.** Traced by reading at `791db58`. `append_verdict`
> (`resolution.rs:77-136`) gates a verdict on the juror-signed `cast_at`
> (`:102-107`) and re-derives the panel *as of `cast_at`* (`:127`); `verdicts()`
> (`verdict.rs:87-102`) returns `(uphold, cast_at)`, so `resolve_panel`
> (`panel.rs:110-115`) and `ruling_reached_at` (`panel.rs:150-168`) also run on
> it. A juror who let their seat lapse and was redrawn around can later sign a
> verdict dated inside their old window: it is admitted, they are retroactively
> never redrawn, the replacement's verdict becomes inert, and the ruling can flip.
> Two jurors can backdate a ruling's time so its appeal window is already closed
> when it lands. Escalation ballots have the same shape (`resolution.rs:216-233`,
> `escalation.rs:211-229`, `:286-288`). The equivocation jury already fixed this
> (`equivocation.rs:595-626`, `:765-771`); this ticket copies that model.

## Goal

Every window, seat, tally and ruling-time computation on the transaction-dispute
path reads the **admission time** (`LogEntry::created_at`) of the verdict or
ballot, never its signed `cast_at`, on the write path and on replay — exactly as
the equivocation ballot and governance votes do. `cast_at` is retained as
testimony and bounded only against future-dating (ADR-0022 §3). A late juror or
voter cannot backdate into a window, and no backdating can move a ruling's appeal
deadline.

## Pre-decisions (maintainer-recorded; implement as written)

1. **One admission instant for every `rrn-dispute` write gate.** Add to `lib.rs`:
   `pub(crate) fn admission_instant(db: &Database, now: i64) -> Result<i64>` =
   `AppendLog::new(db).tail()?.map_or(now, |t| now.max(t.created_at))` — the
   value `AppendLog::append` will stamp (`log.rs` monotone clamp, ADR-0022 §6;
   same idiom as `rrn-governance::vote::append_vote`, `vote.rs:231-234`). Every
   gate judges at this value: `append_verdict`, `open_escalation`,
   `append_escalation_ballot`, `append_equivocation_ballot`,
   `append_equivocation_reseat`. For the three already-admission-anchored gates
   this only matters after a backwards clock step; it makes write path and
   replay agree byte-for-byte.
2. **`verdicts` returns admission times and is position-bounded.** New signature
   `pub fn verdicts(db: &Database, tx_id: &TransactionId, after_seq: u64) ->
   Result<HashMap<Address, (bool, i64)>>`; the `i64` is `entry.created_at`.
   It skips entries with `entry.seq <= after_seq` (a verdict cannot precede the
   dispute it rules on; only reachable by log injection) and entries whose signer
   is not the named juror (as `round_ballots` does, `equivocation.rs:613-616`).
   First admitted verdict per juror still wins. Callers pass `info.opened_seq`.
3. **`escalation_ballots` the same:** `(db, tx_id, after_seq)`, returns
   `(uphold, created_at)`, skips `seq <= after_seq` and signer ≠ voter. Callers
   pass the escalation's `seq` from `escalation_of`. `count_escalation` keeps its
   signature; rename its `opened_at` parameter to `admitted_at` and fix its doc:
   the map's times are admission times.
4. **`append_verdict` gate** (replace `resolution.rs:100-131`): let
   `admitted_at = admission_instant(db, now)?`. Refuse `NotSeated` when
   `verdict.cast_at > admitted_at + CLOCK_SKEW_TOLERANCE_SECS`
   (`rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS`, `engine.rs:41`) or
   `admitted_at > info.opened_at + params.window_seconds` (saturating). Derive the
   panel with `resolve_panel(.., info.opened_at, params, admitted_at)` and require
   a seat still awaiting a verdict. No lower bound on `cast_at`: old is legal.
5. **`append_escalation_ballot` gate** (replace `:231-234`): with `admitted_at`
   as above, refuse `NotEligible` when the voter is not in the electorate,
   `admitted_at < esc_admitted_at`, `admitted_at > close`, or
   `cast_at > admitted_at + CLOCK_SKEW_TOLERANCE_SECS`. Keep the check order
   (eligibility/window before `AlreadyVoted`) — `the_escalation_window_is_clamped_to_the_main_window` relies on it.
6. **Equivocation ballots get the same future-dating bound** (ADR-0022 §3 applies
   to every party timestamp): `append_equivocation_ballot` refuses `NotSeated`
   when `cast_at > admitted_at + CLOCK_SKEW_TOLERANCE_SECS`. Nothing else in the
   equivocation path changes.
7. **No new error variants.** Reuse `NotSeated` / `NotEligible`; update their doc
   comments (`lib.rs:154-157`, `:177-180`) to say "as of its admission".
8. **`open_escalation`'s `opened_at > now` hygiene stays as is** (strict, no
   skew) — changing it is not this finding.
9. **Replay compatibility — accepted, stated in the PR body.** Concluded disputes
   are unaffected: their outcome lives in station-signed settlement/void records,
   which ledger replay reads, not the panel. The old gate guaranteed
   `cast_at <= created_at`, so for honest records the two differ by latency plus
   phone clock drift; derivation changes only for a verdict whose admission fell
   past its seat's deadline while its `cast_at` was inside it (the attack, or a
   phone clock running behind). A dispute *live* at upgrade is re-derived under
   the new rule. The PR body states the number of `Disputed` transactions on any
   log the maintainer runs (expected 0 pre-pilot). On a gossip read-replica the
   re-stamped `created_at` already drives the dispute open time and the
   equivocation path, so this adds no new replica residual (ADR-0022
   "Replicas display, the station decides").
10. **Display:** `dispute_view.rs` changes only its call sites (`:220`, `:248`,
    `:314`); no JSON field changes, so no mobile ticket.

## Read first

- ADR-0022 Decision §1, §3, §5, §6 (`docs/adr/0022-admission-clock-time-trust.md:39-97`);
  ADR-0014 §4–§5 (`0014-phase-1-dispute-resolution.md:120-158`); ADR-0025
  Mechanics §3.
- `crates/rrn-dispute/src/resolution.rs`: `append_verdict` (77-136),
  `open_escalation` (149-197), `append_escalation_ballot` (207-243), `decide`
  (291-345), `jury_view` (363-391), `escalation_applies` (397-425).
- `verdict.rs:80-102`; `escalation.rs` `escalation_of` (189-204),
  `escalation_ballots` (211-229), `count_escalation` (277-314); `panel.rs`
  `resolve_panel` (67-144), `ruling_reached_at` (150-168).
- The model to copy: `equivocation.rs` `round_ballots` (595-626), the ballot gate
  comment (765-771), `will_be_seq` in the reseat gate (~829-833).
- `rrn-governance/src/vote.rs:1-48` (the trust-the-log rule) and `:229-240`.
- `crates/rrn-station/src/dispute_view.rs:200-330`.
- Tests to model on: `jury.rs` `a_silent_juror_is_redrawn_around` (527),
  `a_party_appeals_a_jury_ruling_and_the_electorate_overturns_it` (851),
  `escalation_ballot_gate_refuses_ineligible_double_and_out_of_window` (1019),
  `the_escalation_window_is_clamped_to_the_main_window` (1092).

## Design (implement exactly)

### Step 1 — the helper and the read side
Add `admission_instant` (pre-decision 1). Change `verdicts` and
`escalation_ballots` (pre-decisions 2–3) and every caller (`resolution.rs`
`append_verdict`, `jury_view`, `append_escalation_ballot`, `decide_escalation`;
`dispute_view.rs` three sites; `jury.rs:557`, `:1148`). Check: `cargo build
--workspace`.

### Step 2 — the write gates
Apply pre-decisions 4–6 and use `admission_instant` in `open_escalation` and
both equivocation gates (pass it where `now` feeds `rounds`/`round_panel`/
`decide_equivocation`/`reseat_eligible`). Update the doc comments on
`append_verdict`, `JurorVerdict::cast_at`, `EscalationBallot::cast_at`,
`EscalationRecord::opened_at`, and the `lib.rs` crate docs to say `cast_at` is
testimony. Check: `cargo test -p rrn-dispute`.

### Step 3 — the one existing assertion that encoded the old rule
`jury.rs:1050-1057` asserts a ballot with `cast_at = T + 1` admitted at `T + 10`
is "out of window". Under ADR-0022 it is admissible (testimony is old, admission
is inside). Replace that case with a future-dated ballot (`cast_at = T + 10 +
CLOCK_SKEW_TOLERANCE_SECS + 1`, admitted at `T + 10`) → `NotEligible`. Change no
other existing assertion; if another fails, stop and report it.

### Step 4 — regression tests, then docs.

## Tests (must exist and pass)

In `crates/rrn-dispute/tests/it/jury.rs`:
- **`a_late_juror_cannot_backdate_a_verdict_into_their_lapsed_seat`** (fails
  today): `params()` with `juror_response_seconds: 10`, `window_seconds: 1000`.
  `seq[0]` upholds at T+5; `seq[1]`, `seq[2]` silent; their replacements `seq[3]`,
  `seq[4]` reject at T+12 and T+13. At T+15 `seq[1]` submits an uphold signed
  `cast_at = T + 8`: `append_verdict(.., now = T + 15)` → `Err(NotSeated)` (today
  `Ok`), and `resolve(.., T + 16)` → `Rejected` (today `Upheld`).
- **`a_raw_appended_backdated_verdict_is_inert_on_replay`**: same setup, but the
  late verdict is put on the log with `AppendLog::append(signed, T + 15)`
  (bypassing the gate); `resolve(.., T + 16)` is still `Rejected` and
  `verdicts(..)` reports `T + 15` for that juror.
- **`jurors_cannot_backdate_a_ruling_to_erase_the_appeal_window`** (fails today):
  `esc_params()`; `seq[0]`, `seq[1]` uphold with `cast_at = T + 1`, admitted at
  `T + 400`. `resolve(.., T + 1050)` → `AwaitingAppeal` (today `Upheld`: the
  ruling time reads as T+1, its appeal window closed at T+1001, and the transfer
  is voided), and an `Appeal` escalation opened at `T + 1100` is then `Ok`
  (today the dispute is already gone, `NotDisputed`).
- **`a_late_voter_cannot_backdate_an_escalation_ballot`** (fails today): the
  clamped-window setup (`window_seconds: 100`, escalation opened at T+50); `lone`
  submits `cast_at = T + 90` at `now = T + 150` → `Err(NotEligible)`;
  `resolve(.., T + 200)` → `EscalationLapsed`. A raw-appended copy at T+150 is
  also not counted.
- **`a_future_dated_verdict_is_refused_and_an_old_one_is_admitted`**: `cast_at =
  now + CLOCK_SKEW_TOLERANCE_SECS + 1` → `NotSeated`; `cast_at = now - 86_400`
  from a juror still seated → `Ok`.
- **`a_verdict_entry_before_the_dispute_does_not_count`**: a juror-signed verdict
  raw-appended before the dispute entry is ignored by `verdicts(.., opened_seq)`.
In `crates/rrn-dispute/tests/it/equivocation.rs`:
- **`a_future_dated_equivocation_ballot_is_refused`** — `NotSeated`.
Every other existing `jury.rs`/`equivocation.rs` test stays green unchanged
(except Step 3).

## Docs

- `docs/threat-model.md` `rrn-ledger` "Resolution-layer re-anchoring" (~960-1007):
  after the escalation paragraph add: "**Verdicts and ballots are anchored the same
  way.** A juror verdict and an escalation ballot count, seat, and time a ruling by
  their log entry's admission time; the signed `cast_at` is testimony, refused only
  when future-dated beyond `CLOCK_SKEW_TOLERANCE_SECS`. A juror past their response
  deadline is refused even if they date the verdict inside it, and the appeal
  window runs from the majority verdict's admission." Name the regression tests.
  The sentence at ~1003 ("not a per-member timestamp attack") becomes true; leave it.
- `docs/security/audit-2026-10.md` under RRN-A-021: "**Update (<date>, PR #N)** —
  Fixed. Verdicts and escalation ballots are windowed, seated and tallied on their
  admission time on both the write path and replay; `cast_at` is testimony with a
  future-dating bound. Regression tests in `rrn-dispute/tests/it/jury.rs`."
- ADR clarifications for ADR-0022 are SEC.26's; do not edit ADRs here.

## Acceptance

- Gate green. The four "fails today" tests fail on `main` and pass on the branch.
- `grep -n "cast_at" crates/rrn-dispute/src/resolution.rs crates/rrn-dispute/src/panel.rs`
  shows only the future-dating comparisons and doc comments — no window or seat
  arithmetic.
- `git status` shows no change under any `tests/fixtures/`.

## Out of scope

- Exposing equivocation ballots/re-seats (RRN-A-042) — **SEC.23**.
- Read scoping of live verdicts (RRN-A-040) — **SEC.20**.
- DTN routing of verdicts or ballots (they are `UnroutableKind` today; unchanged).
- Governance and contract timestamp findings (RRN-A-041, -034) — SEC.2, SEC.17.

## Reviewer prompt must include

1. No path in `resolution.rs`, `panel.rs`, `escalation.rs` or `dispute_view.rs`
   feeds a signed `cast_at`/`opened_at` into a window, seat, tally or
   `ruling_reached_at`; write gate and replay read the same admission value.
2. `verdicts` and `escalation_ballots` bound by seq and check signer == named
   party; first-admitted wins.
3. `admission_instant` matches `AppendLog::append`'s clamp and is used by all
   five `rrn-dispute` gates.
4. Only `jury.rs:1050-1057` changed among existing assertions, and the change
   follows ADR-0022 §3.
5. No signed-record, fixture, or JSON-view change; no ticket or finding id in source.
