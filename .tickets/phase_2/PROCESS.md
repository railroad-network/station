# Phase 2 ticket process — read this before every ticket, every session

You are Opus, executing one ticket per session in the `station` repo. These rules apply to
EVERY ticket in this folder. Each ticket assumes you have read this file, the
repo's `CLAUDE.md`, and the ADRs the ticket names, in that order.

## Ground rules

1. **One ticket per session.** Do not start the next ticket after finishing
   one, even if it seems small. Finish, verify, review, open the PR, stop.
2. **Dependency order is mandatory.** The ticket's `Depends on:` line lists
   tickets whose PRs must be MERGED to `main` before you start. If a
   dependency is unmerged, stop and say so instead of working around it.
3. **ADR wins over ticket.** Tickets were written 2026-08-26 against the code
   as of commit `27b26f2`. If the code has moved and a ticket's API sketch no
   longer matches reality, the ADRs (`docs/adr/0020`, `0021`, `0022` and any
   later ones) and the current code win; adapt the sketch, preserve the
   ticket's *behavioral* requirements exactly, and note the divergence in the
   PR description. If a ticket's behavioral requirement itself seems wrong or
   contradicts an ADR, STOP and surface the question — do not guess. Specs
   encode locked decisions (see CLAUDE.md "How to work from the task specs").
4. **Out of scope means out of scope.** Every ticket lists exclusions;
   another ticket covers them. Do not "improve" adjacent code beyond what the
   ticket asks, even when tempting.
5. **Verify before coding.** Check crate versions and existing in-repo APIs
   before writing code from a sketch — specs in this project have repeatedly
   proven stale on exact signatures (ADR-0005 history; auto-memory).

## Repo conventions that tickets rely on (enforced, not optional)

- Amounts: integer **centicommons** everywhere in signed payloads. Never
  floats.
- Time: Unix seconds as `i64`; **injected clocks** — library code takes
  `now: i64` parameters, never reads the system clock. Only the daemon edge
  (`rrn-station/src/clock.rs`) reads real time.
- Anything signed goes through `rrn_crypto::signed::SignedPayload<T>`;
  signatures cover canonical dCBOR bytes of the payload (ADR-0002), never a
  wire envelope. New signed record kinds need: a distinct `kind` string
  discriminator (`"rrn.<area>.<name>"`), `From<T> for CBOR` +
  `TryFrom<CBOR>` impls following the existing style (see
  `crates/rrn-ledger/src/transaction.rs`), roundtrip tests, and a CBOR
  fixture (hex of canonical bytes) committed under the crate's
  `tests/fixtures/` for the mobile repo to verify byte-identically.
- Additive fields on existing content-addressed records are **omitted from
  the CBOR map when `None`/absent — never null** (ADR-0010 discipline; see
  `listing_id` in `transaction.rs` for the pattern and its guard test).
- No `unsafe` outside `rrn-crypto` (workspace lint will fail the build).
- Errors: `thiserror` in library crates, `anyhow` in `rrn-station`/`rrn-cli`.
- Logging: `tracing` with structured fields, matching surrounding density.
- The log is the source of truth: any new state must be derivable by replay
  of signed log records; SQLite tables beyond the log are caches or local
  (unsigned) metadata and must be documented as such.
- **Threat model:** any ticket that adds a crate module, record kind, or
  network surface must add/extend the corresponding STRIDE section in
  `docs/threat-model.md` (assets, threats, mitigations, residual risks) in
  the same PR. Tickets restate this where it applies; the obligation exists
  even if a ticket forgets to.
- Commits: lightweight conventional commits (`feat(ledger): …`,
  `docs: …`, `test: …`).

## Per-ticket workflow

1. `git checkout main && git pull`, confirm dependencies merged, then
   `git checkout -b <branch>` using the ticket's `Branch:` name.
2. Read the ticket fully. Read every file the ticket lists under "Read
   first". Read the named ADR sections. Only then code.
3. Implement in the ticket's step order. Each step lists its own checks —
   run them as you go, not only at the end.
4. **Verification gate** (all must pass locally before review):

   ```sh
   cargo build --workspace
   cargo nextest run --workspace
   cargo test --workspace --doc          # nextest does not run doc-tests
   cargo clippy --workspace --all-targets -- -D warnings
   cargo fmt --check
   cargo deny check
   cargo audit
   ```

   For per-test timing, run `scripts/test-timings.sh`. (`cargo test
   --workspace` still works and is a valid substitute for the nextest run.)

   plus every ticket-specific acceptance command in the ticket's
   **Acceptance** section. If `cargo audit`/`deny` fail on a pre-existing
   advisory unrelated to your change, note it in the PR body rather than
   fixing it in-branch.
5. **Code review by subagent.** After the gate passes, run a code review of
   the branch diff using the review tooling available in your session (e.g.
   the `/code-review` skill at high effort, or a dedicated review subagent
   given the full diff and the ticket file). The reviewer must check: ADR
   conformance, the ticket's acceptance criteria, fixture/discriminator
   discipline, and test coverage of the ticket's listed edge cases. Fix
   every finding you agree with; re-run the gate; document any finding you
   reject (with reasoning) in the PR body. Iterate until the review comes
   back clean or all remaining findings are documented rejections.
6. **PR.** Push the branch and open a PR to `main` with `gh pr create`.
   (Since TP.7, CI runs on the PR, not on the branch push — a push to a branch
   with no open PR runs nothing. Push, then open the PR; open a draft PR if you
   want CI before the PR is ready.)
   Title = the ticket's conventional-commit title. Body must contain:
   - the ticket ID and one-paragraph summary of what landed;
   - the ADR(s) implemented/touched;
   - output summary of the verification gate;
   - the review findings and their resolutions;
   - any divergences from the ticket sketch (rule 3 above);
   - `🤖 Generated with [Claude Code](https://claude.com/claude-code)`.
   Do not merge the PR yourself; the human merges.
7. Update `.tickets/phase_2/README.md`: mark the ticket's row `PR open`
   (with the PR number). The human flips it to `merged`. (This file is
   gitignored — edit it in place on disk, it is not part of the PR.)

## When to stop and ask

- A dependency ticket is unmerged, or its landed API differs so much the
  ticket plan doesn't survive contact.
- A behavioral requirement conflicts with an ADR or with observed behavior
  of existing code.
- A step requires a secret, hardware, external account, or human action
  (some M2.6/M2.7 tickets mark these explicitly — do the software parts,
  then hand the marked checklist to the human).
- Anything would require touching `rrn-crypto`'s dependency set or adding
  `unsafe`.
