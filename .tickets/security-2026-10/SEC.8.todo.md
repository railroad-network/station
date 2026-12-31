# SEC.8 todo (Feature playbook)

- [x] 1. `how` over the affected subsystem. skip: ticket's "Read first" + ratified design name every touched function; the owner reads them before coding.
- [x] 2. `architect` for parallel design exploration. skip: design is maintainer-ratified (R3 amended, N2, W2, ADR-0040); no open shape left to explore.
- [x] 3. Throughput checkpoint:
   - Blocking first steps: #106 merged (yes, e102b99); ADR-0040 number free (yes); worktree wt/sec8 on origin/main 7130aa9.
   - Independent workstreams: n/a. Part A (ffi) and Part B (ledger/station/cli) share the offline verifier and fixtures; ADR text gates Part B.
   - Shared mutable state: one worktree, one owner; shared target dir used by nobody else.
   - Smallest safe decomposition: one owner (code-coupled ticket, step order is the ticket's).
- [x] 4. Delegate code-writing (opus @high, own worktree wt/sec8). Done: draft PR #108 at be6ae5d, local gate green.
- [x] 5. Verify on the matching surface (gate + independent review on a different model: fable). Round 1: 2 blocking, fixed (7208b79). No-comments pass (73d9705) + reshape (d15ce1c). Round 2 re-review: nothing blocking; doc fix 3318017.
- [x] 6. Rebase into small, ordered commits. Five ordered commits (Part A, ADR, Part B, fixtures, docs).
- [x] 7. If the design is contested, `interrogate`. skip: design ratified 2026-12-08; neither review contested it.
- [x] 8. Opening a PR (owner opens; review then ready). #108 ready at 3318017, CI green.
- [x] Board row -> PR open (#108). Follow-ups recorded under open items.
