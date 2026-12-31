# rrn wallet equivocation todo (Feature playbook)

- [x] 1. `how` over the affected subsystem.
  skip: read directly. The channel already serves `equivocation_cases`, `equivocation_case`, `submit_equivocation_ballot` and `submit_equivocation_reseat` (core.rs 6660-6675, 4716-4790). The operator builds its ballot from the case read's `round` (core.rs m_equivocation_rule). The wallet's online-only `vouch` is the transport template (wallet.rs cmd_vouch). The e2e harness is crates/rrn-cli/tests/it/wallet_e2e.rs.
- [x] 2. `architect` for parallel design exploration.
  skip: one shape by precedent. The command tree mirrors the operator's `rrn dispute equivocation list|show|rule|reseat`, and the transport mirrors `vouch` (sign with the wallet key, one channel call, refuse cleanly offline). There is no station, wire or record change.
- [x] 3. Throughput checkpoint:
   - Blocking first steps: SEC.23 (#109), SEC.38 (#111) and SEC.33 (#107, laptop wallets) are merged. The worktree wt/wallet-equiv is on origin/main 086afe3.
   - Independent workstreams: n/a, because the CLI code, the e2e test and the docs are coupled. The docs-site reference regeneration happens after merge, in its own repo.
   - Shared mutable state: one worktree with one owner and its own target dir. Only the parent edits the board README.
   - Smallest safe decomposition: one owner. The change is about 150 lines of CLI plus one e2e scenario.
- [x] 4. Delegate code-writing (opus @high, own worktree wt/wallet-equiv). Done: 57c54f9 feat + e2e, b1be1de docs; gate green (nextest 1794/1794, audit 4 pre-existing allowed).
- [x] 5. Verify on the matching surface (the real `rrn` binary against a live station; independent review on a different model).
  done (lead): reran `nextest -p rrn-cli -E test(/equivocation/)` 4/4; real binary --help and no-wallet error checked; delegate transcript shows two wallet jurors overturn a case with no operator ballot. Fable review: blocking on docs only (threat-model line, audit Update); 6 findings fixed in a fresh fix round (6ac6bc7, 9652200), red-green per fix; lead reran 5/5. Pre-existing clock-skew message -> issue #112.
- [x] 6. Rebase into small, ordered commits. Stack follow-ups.
  done: 2 commits (feat with tests, docs). The audit-report Update paragraph lands after the PR number exists.
- [x] 7. If the design is contested, `interrogate` before shipping. skip: the review contested no design choice, only docs and UX.
- [x] 8. Run **Opening a PR**. #113.
- [x] Shipping: verifier PASS+NOTES at e72e079 (patch-id d9bf6f14), merged guarded on head -> 307af37, in origin/main, patch-id matches. Worktree removed.
- [x] Docs site: PR #21 (regen + disputes.md + using-a-computer.md); verifier PASS at 5e30a0d; merged guarded -> 6e4c6e1; pages deploy run 49168205264 success.
