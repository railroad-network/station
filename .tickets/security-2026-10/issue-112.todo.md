# station #112 todo (Bug fix playbook)

- [x] 1. Reproduce on the matching surface (real rrn binary against a live station with a skewed client clock).
- [x] 2. Binary-search the cause. Focused-fix exception candidate: the issue names the mechanism (channel_status maps StaleTimestamp to 401; channel_client reads every non-Replay 401 as NotPaired). Exception recorded only after the delegate's repro confirms it in one subsystem with no auth/admission change.
- [x] 1-5. Delegated (opus @high): repro, mechanism, fix, failing-test-first commits. 3. Plan the fix (bug-fix model opus @high, worktree wt/issue112, branch fix/channel-stale-timestamp).
- [x] 4. Verify on the same surface. Delegate: live rrn wallet sync under libfaketime +/-10m now says check the clock; +/-4m works; unconfirmed pair still says not paired; Sealed also misread before, fixed. Independent review (fable) PASS+NOTES at 1c1af1e (https://github.com/railroad-network/station/pull/114#issuecomment-7691474466); CI green. Notes not taken: ALL list guard (safe failure), trim body (no real producer), pairing clock line (follow-up). Merged (user-authorized) as main 65ee30a; worktree and branch removed.
- [x] 5. Failing repro commit before the fix.
- [x] 6. Opening a PR. station #114 ready, head 1c1af1e. Focused-fix exception held (one subsystem, no wire/auth change).
