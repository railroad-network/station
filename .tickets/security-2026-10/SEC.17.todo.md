# SEC.17 todo (Bug fix playbook)

- [x] 1. Reproduce it yourself on the matching surface via the driver skill (Non-negotiables), even when a debug or instrumentation protocol says to ask the user to reproduce. Ask the user only with a stated, specific reason the control surface cannot reach the target, and only after driving it as far as it goes. If it won't reproduce directly, synthesize the trigger, tighten conditions, or instrument until it fires.
  - The surface is the governance library. The ticket's five "fail on main" unit tests are the repro; the implementer proves each red on main before the fix.
- [x] 2. Binary-search the cause. Form the candidate hypotheses, then rule them out until one survives. Seed them with `how` over the affected subsystem and the **why** skill for regression history. Each pass, take the split that cuts the most remaining problem space, get runtime evidence, eliminate. When program state is unclear, add instrumentation or logging and read it as the code runs. Don't guess. Drive a long or stubborn hunt with Claude Code's `loop` skill. Confirm the surviving *mechanism* with runtime evidence before the step-3 architect/interrogate fan-out.
  - skip: the audit traced the mechanism to file:line and I re-read both sites on main bb79158 (`tally()` uses `effective_charter`; the fold tallies at `p.implementation_at`; `validate` has no charter checks). The red tests in step 1 are the runtime confirmation.
- [x] 3. Plan the fix. If it crosses a function boundary, `architect` first. Delegate implementation to a subagent using your configured bug-fix model (default in poteto-mode's Models section) with a specific scope.
  - architect skip: the maintainer recorded the design as pre-decisions 1-7 ("implement as written"); a fan-out would only re-litigate them. Implementer is opus @high (memory: ticket implementers).
- [x] 4. Verify on the same surface. The original repro now passes. "Inconclusive" or wrong-surface is not a pass. Flag it. Unit tests show branch behavior, not bug absence.
- [x] 5. Stage the commits so the failing repro lands before the fix in git history. See the **tdd** skill for the failing-test-first cadence when the bug has a cheap local test path. Skip it when the test would be expensive, integration-heavy, or unclear.
- [x] 6. Run **Opening a PR**.
- [x] Independent correctness review (security invariant) on a model other than the implementer's.
- [x] Update the status board row to `PR open (#N)`.

## Outcome
- PR #103, head 9cad351. Red-first commit 0e9bcc9: 5 of the ticket's regression tests fail on main, pass on the branch.
- Local gate at e4a3ce2 green (nextest 1616 passed). Fix round 9cad351: governance + station lib suites, clippy, fmt green.
- Independent review (Fable) merge-ready; enacted_statutes amendment gap fixed in 9cad351; ballot-after-enactment gap (needs station key) deferred to SEC.18 with probe file review103-probes.rs.
- CI on 9cad351: see final report.
