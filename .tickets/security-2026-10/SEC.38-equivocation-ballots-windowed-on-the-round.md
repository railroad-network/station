# SEC.38 — An equivocation ballot counts only inside its round's window

**Repo:** station
**Fixes:** RRN-A-042 follow-up (PR #109 review). Low.
**Crates / paths:** `rrn-dispute` (`src/equivocation.rs`, `src/lib.rs` doc only, `tests/it/equivocation.rs`),
`docs/threat-model.md`, `docs/security/audit-2026-10.md`.
**Depends on:** PR #109 (SEC.23) merged. This ticket targets #109's code. Line hints are at `62f7195`
(#109's head `616ff7b` changes only docs, so the hints hold there). On `main` `18b6f63` the same gap sits at
`append_equivocation_ballot` (`equivocation.rs:741`) and `round_ballots` (`:608`). If #109 has not merged, STOP.
No ADR change and no maintainer decision, because the ADRs already state the rule (pre-decision 1). **No wire, fixture or
JSON change**, so no `SEC.M` consumer.
**Branch:** `fix/equivocation-ballots-windowed-on-the-round`
**PR title:** `fix(dispute): an equivocation ballot counts only inside its round's window`

> **Provenance.** Run at `62f7195` on 2026-12-12. `SEC.38-late-ballot-probe.patch` beside this file adds
> `late_ballot_probe` to `rrn-dispute`'s `it` binary. Window 1000 s, juror response 300 s, pool 11. The case reads
> `Lapsed` at +1050. Two jurors whose seats were redrawn at +900 (live until +1200) cast ballots at +1100, and the
> gate answers `Ok(())` to both. At +1150 the case reads `Overturned` and the sweep writes the station-signed
> terminal ruling. The same two ballots appended without the gate also read `Overturned`, so replay counts them
> too. A ballot admitted at exactly the close (+1000) is admitted and flips a case that read `Lapsed` at +1000.
> With the defaults (14-day window, 3-day response) a seat redrawn on day 12 stays open until day 15.
> The transaction gate has the check (`resolution.rs:108-113`). The equivocation gate's doc comment promises it
> (`equivocation.rs:851-852`) but the code never checks it.

## Goal

An equivocation ballot counts only if the station admitted it inside its juror's response window and before its
round's window closed. The gate refuses a later ballot `NotSeated`. Replay ignores one already on a log. A case
that reads `Lapsed` stays lapsed until a re-seat opens the next round.

## Pre-decisions (implement as written)

1. **This is a bug.** ADR-0014 §4 gives each juror "a response deadline shorter than the overall resolution
   window". §5 says "Every path is bounded" and "If the dispute-resolution window closes with no terminal ruling,
   the dispute lapses". ADR-0025 §5 makes `Lapsed` a terminal state "derived from the log", meaning "the window
   closed with no ruling". Mechanics 2 reuses both windows ("a 14-day case window, a 3-day juror response window
   with redraw-around-no-shows"). Mechanics 3 fixes "the seed and window of every round" at the round's admission
   anchor. So both windows apply. The per-seat window already holds (`panel.rs` `resolve_panel`). The round
   window is the missing one.
2. **The close instant belongs to the lapse.** A ballot counts only when `admitted_at < round.opened_at +
   window_seconds` (saturating). This matches the two places that already define the close. `status_of` reads
   `Lapsed` once `now >= round_closes_at` (`equivocation.rs:764-768`). `rounds()` accepts a re-seat once
   `created_at >= closed` (`:529-531`). An inclusive close would let a ballot and a re-seat both land at the close
   instant. The transaction gate's `>` (inclusive) stays as it is (Out of scope).
3. **One definition of the close.** Add `fn closes_at(&self, params: &DisputeParams) -> i64` on `Round`
   (`equivocation.rs:422`). `rounds()`, `status_of`, the gate and `round_ballots` all call it. After this ticket
   `params.window_seconds` appears once in `equivocation.rs`.
4. **Gate.** In `append_equivocation_ballot`, after the round lookup (`:894-897`) and before the `AlreadyVoted`
   check (`:899`), return `Error::NotSeated` when `admitted_at >= round.closes_at(params)`. `admitted_at` is the
   existing `admission_instant(db, now)` value (`:877`), never the raw `now` and never `cast_at`. Check the window
   before `AlreadyVoted`, as the transaction gate does. No new error variant and no refusal-slug change. Both doors call
   this one function (`core.rs:4393` operator `equivocation_rule`, `:4744` channel `submit_equivocation_ballot`).
5. **Replay skips, never halts.** `round_ballots` (`:655-676`) takes `&Round` and `&DisputeParams` in place of the
   round index, and skips a ballot whose `created_at >= round.closes_at(params)`. The skipped entry stays on the
   log and counts nowhere: not in a tally, not in the gate's `AlreadyVoted` lookup, and not in `rounds()`'s
   check that a re-seat's previous round had no majority. This is the rule the transaction path already applies
   to a late verdict put on the log without the gate (`jury.rs::a_raw_appended_backdated_verdict_is_inert_on_replay`;
   threat model "so a late one is inert").
6. **A terminal ruling already on the log stays final.** `status_of` reads `terminal_of` before any tally
   (`:765`). A station-signed `EquivocationVerdictRecord` that late ballots produced keeps governing after upgrade.
   This ticket adds no way to undo one.
7. **Upgrade.** On `main` `18b6f63` nothing outside `rrn-dispute` calls `append_equivocation_ballot`. PR #109 adds
   the operator and channel doors. Only a log written by a build that has #109 but not this fix can hold a late
   ballot. Without a terminal, such a case re-derives `Lapsed` after upgrade, which is the correct state. With a
   terminal, it keeps the terminal (pre-decision 6). The PR body states this. It also states that the expected number of such
   ballots on any log the maintainer runs is 0. No member client can cast a ballot yet, and the operator's single
   ballot cannot rule.
8. **Re-seats have no gap.** The re-seat gate requires the case to read `Lapsed` at the admission instant
   (`:950-959`), and replay requires `created_at >= closed` (`:529-531`). A re-seat has no upper bound, by design.
   The probe found one related case. After a valid re-seat at +1050, late round-0 ballots at +1100 are admitted
   today. They are inert because round 1 governs, but they are still written. Pre-decision 4 refuses them.
9. **The transaction path does not change.** Do not touch `panel.rs` or `resolution.rs`. ADR-0025 Consequences says
   "The shipped ADR-0014 transaction-dispute path is not modified".

## Read first

- ADR-0014 §4-§5 (`docs/adr/0014-phase-1-dispute-resolution.md:120-158`). ADR-0025 §5 and Mechanics 2-3. ADR-0022
  Decision §1 and §6 (admission time, monotone clamp).
- `SEC.9-jury-verdicts-escalation-ballots-admission-clock.md` pre-decisions 4-6. This is how the transaction gate
  got its window. Its pre-decision 6 gave the equivocation gate only the future-dating bound.
- `rrn-dispute/src/equivocation.rs` at `62f7195`: `Round` 422, `CaseRecords::read` 445, `rounds` 489-560, `seat`
  625-638, `round_ballots` 650-676, `EquivCaseStatus` 683-697, `status_of` 749-781, `append_equivocation_ballot`
  846-919, `append_equivocation_reseat` 928.
- `rrn-dispute/src/resolution.rs` `append_verdict` 83-144 (the window check at 108-113). `panel.rs`
  `resolve_panel`. `lib.rs` `admission_instant` 230, `NotSeated` doc 169-173.
- Tests to copy from: `tests/it/equivocation.rs` `an_unruled_case_lapses_then_can_be_reseated` (442),
  `a_ballot_in_the_wrong_round_or_by_a_non_juror_is_refused` (541), `a_future_dated_equivocation_ballot_is_refused`
  (858). The probe's `world()` builds the 11-member pool.

## Design (implement exactly)

### Step 1. Regression tests first. Port the probe's setup into `tests/it/equivocation.rs` and write the tests below. Check: the first two fail at `62f7195` with `left: Overturned, right: Lapsed`.
### Step 2. `Round::closes_at` (pre-decision 3); `rounds()` and `status_of` call it. Check: `cargo test -p rrn-dispute` is unchanged.
### Step 3. The gate check (pre-decision 4). Check: `a_ballot_admitted_after_the_round_closed_is_refused` passes.
### Step 4. The replay filter (pre-decision 5). Update `round_ballots`' doc: a ballot admitted at or after its round's close is skipped. Check: every test below passes. `cargo test -p rrn-station --lib equivocation` and `--lib dispute` pass unchanged.
### Step 5. Docs.

A throwaway prototype of Steps 3 and 4 (13 lines) turned both probe failures green. With it, the existing suites
passed unchanged: `rrn-dispute --test it` 61, `--lib` 2, `rrn-station --lib equivocation` 13, `--lib dispute` 9.
If an existing test fails, the test relied on a late ballot. Report it in the PR body before changing it.

## Tests (must exist and pass)

In `rrn-dispute/tests/it/equivocation.rs`. Window 1000 s, response 300 s, 13 established members, the subject
vouched by one (pool 11). `C` is the round's close, `T + 1000`.
- `a_ballot_admitted_after_the_round_closed_is_refused`: the probe, inverted. `Lapsed` at +1050. Both +900 jurors
  get `NotSeated` at +1100. `Lapsed` at +1150. The sweep returns `Lapsed` and the log's length does not change.
- `a_late_ballot_already_on_the_log_is_inert_on_replay`: the same two ballots put on the log with
  `AppendLog::append(.., T + 1100)`. `Lapsed` at +1150, and the sweep appends nothing. A re-seat at +1200 from an
  established non-subject member is then admitted and opens round 1.
- `a_ballot_at_the_close_is_refused_and_one_a_second_before_counts`: one +900 juror at `C - 1` gets `Ok` and their
  seat shows `Some(true)`. The other at `C` gets `NotSeated`. The case reads `Lapsed` at `C`.
- `the_round_close_is_judged_at_the_admission_instant`: append any record stamped `C`, so the log's tail is at `C`.
  A ballot submitted with `now = C - 5` is judged at the clamped instant `C` and refused `NotSeated`.
- `a_raw_ballot_at_the_close_is_inert_and_one_a_second_before_counts`: the replay twin of the boundary. Raw-append
  one ballot stamped `C - 1` and one stamped `C`. Only the first fills a seat.
- `late_ballots_in_a_reseated_round_are_refused`: a re-seat at +1050 is admitted. Round-0 ballots at +1100 get
  `NotSeated`. Round 1 reads `Pending`.

## Docs

- `threat-model.md`, Equivocation jury, after the re-seat mitigation bullet: "A ballot counts only when it is
  admitted inside its juror's response window and before its round's window closes. The gate refuses a later
  ballot and replay ignores one already on the log, so a case that reads `Lapsed` stays lapsed until a re-seat."
- `threat-model.md` near line 1038: "The equivocation ballot carries the same future-dating bound" becomes "the same
  future-dating bound and the round-window bound". Add the new test names to that coverage list.
- `lib.rs` `NotSeated` doc: add "or admitted at or after its dispute's or round's window closed".
- `audit-2026-10.md`, under RRN-A-042 after the PR #109 Update: "**Update (<date>, PR #N)**. A ballot admitted at
  or after its round's close is refused, and one already on a log is not counted. Before this fix, jurors whose
  seats were redrawn late in a round could rule a case for up to one juror response window after it read
  `Lapsed`."

## Acceptance

- PROCESS.md gate green. The six tests pass. The first two fail on `62f7195`.
- `grep -c "\.window_seconds" crates/rrn-dispute/src/equivocation.rs` prints `1`.
- `git diff <base> -- crates/rrn-dispute/src/panel.rs crates/rrn-dispute/src/resolution.rs crates/rrn-station
  crates/rrn-mobile-ffi ':(glob)**/fixtures/**'` is empty.

## Out of scope

- The transaction gate's inclusive close (`resolution.rs:111`, `>`) against `decide`'s `now >= main_close`. In the
  close second a verdict is admitted while the case reads `Lapsed`. Traced by reading, not run. A sweep that ran
  in that second has already settled the transfer.
- The transaction replay (`jury_view` via `verdicts`) has no round-window filter either. The gate keeps late
  verdicts off the writer's log, and ADR-0025 leaves that path untouched. Traced by reading, not run.
- Freezing the displayed panel at the close. After the close `status_of` still shows redrawn seats.
- Undoing a terminal ruling that late ballots produced (pre-decision 6).
- Mobile ballot screens (SEC.M10). Scoping live ballots (SEC.20 C2).

## Reviewer prompt must include

1. The gate compares the **admission instant** (`admission_instant`), not `now` or `cast_at`, against the
   round's close. The comparison is `>=`, matching `status_of` and `rounds()`.
2. `round_ballots` is the only ballot source for `seat`, the gate's `AlreadyVoted` lookup and `rounds()`'s
   re-seat check, so a late ballot counts nowhere. A skipped entry never errors.
3. `Round::closes_at` is the only place `window_seconds` is read in `equivocation.rs`.
4. `panel.rs`, `resolution.rs` and the station crate are unchanged. No wire, fixture or JSON change.
5. The PR body states the upgrade note (pre-decision 7) and cites ADR-0014 §4-§5 and ADR-0025 §5, Mechanics 2-3.
   No ticket id appears in source.
