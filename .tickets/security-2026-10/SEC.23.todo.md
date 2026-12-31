# SEC.23 todo (Feature playbook)

- [x] 1. `how` over the affected subsystem. skip: ticket's "Read first" names every touched function with line hints; the owner reads them before coding.
- [x] 2. `architect` for parallel design exploration. skip: ten maintainer-recorded pre-decisions fix names, shapes and errors; no open shape left.
- [x] 3. Throughput checkpoint:
   - Blocking first steps: SEC.9, SEC.19, SEC.4 and SEC.8 merged (18b6f63); worktree wt/sec23 on origin/main 18b6f63.
   - Independent workstreams: n/a inside the ticket (dispute read -> station views/handlers -> CLI chain); SEC.M5 (mobile) and the docs-site ADR-0040 regen run in parallel in their own repos.
   - Shared mutable state: one worktree, one owner, own target dir. Board README edited only by the parent.
   - Smallest safe decomposition: one owner (code-coupled ticket; pre-decision 10 may land as a second commit in the same PR since SEC.19 merged).
- [x] 4. Delegate code-writing (opus @high, own worktree wt/sec23). Done: draft PR #109 at e26d582, local gate green (1774 tests).
- [x] 5. Verify on the matching surface (gate + independent review on a different model: fable). Thermo: no High/Medium, 3 Lows. Fable: F1 blocking (FFI opener accepts records whose evidence proves no conflict), F2 quadratic list read (29 s at 64 cases), F3 docs, F4 M10 labels (ticket updated). Fix round 1 done at 62f7195 (F1 opener runs verify_evidence; fork items name inner record; one-pass statuses + one-replay pool; admission instant; docs). List 33 s -> 3.6 s at 64 cases (still quadratic; residual). Delta re-review non-blocking: 50 differential transcripts byte-identical old vs new (pools, draws, resolutions); F1 closed (38 new forgeries agree with replica). Found: operator CLI casts 1 of 2 needed ballots (gate really closes with SEC.M10), pre-existing ballot-window gap (-> SEC.38, being written), quadratic residual (memo PR being built). Fix round 2 docs at 616ff7b.
- [x] 6. Rebase into small, ordered commits. Seven ordered commits; each of the first six checks clean.
- [x] 7. If the design is contested, `interrogate` before shipping. skip: design is maintainer pre-decided; reviews contested no design choice, only spec gaps (fixed).
- [x] 8. Opening a PR (ready after review). #109 ready at 616ff7b, CI green.
- [x] Board row -> PR open (#109).
