# Security audit 2026-10 — remediation ticket index

Machine-executor tickets for Opus, one per session. They fix the findings of
the October 2026 internal audit:

- station: `docs/security/audit-2026-10.md` — `RRN-A-013` … `RRN-A-053`
- mobile: `../mobile/docs/security/audit-2026-10.md` — `RRN-M-011` … `RRN-M-030`

Audited commits: station `791db58`, mobile `23db157`. Line numbers in a ticket
are as of those commits — hints; re-grep before editing.

Beside this file (planning inputs, not specs):
`TEMPLATE.md` (ticket format + the final finding list), `audit-repro-tests.rs`
and `audit-repro-results.txt` (the six reproductions the audit ran against
`791db58`; several tickets port one verbatim as their regression test).

## Process

**Read `.tickets/phase_3/PROCESS.md` first, every session** — its ground
rules, grep gates, verification gate, code-review step, PR shape, and
mobile-repo rules all apply here. Deltas for this folder:

1. **Prerequisite (human):** both audit reports must be merged to `main` in
   their repos before any ticket starts — every station ticket adds an
   "**Update (date, PR #N)**" paragraph under the finding it closes in
   `docs/security/audit-2026-10.md`, and mobile tickets do the same in the
   mobile report.
2. **Phase 3 rules that do not apply yet:** `home_seq`, lineage-aware pinning
   (`WriterLineage`), and the `rrn-federation` layering exist only once
   T3.0.x lands. Security tickets work against the tree as it is; if a Phase 3
   ticket has merged first and moved the code, adapt the sketch and note it.
3. **Finding ids are durable records; ticket ids are not.** PR bodies and
   commit messages cite the finding id (`RRN-A-0xx`, `RRN-M-0xx`) and the ADR.
   **Source code and comments cite neither** — describe the behavior.
   The PROCESS.md ticket-id gate also covers `SEC\.M?[0-9]+`:
   `! git grep -nE "\bSEC\.M?[0-9]+\b" -- ':!.tickets'`.
4. **ADR changes.** ADRs are append-only. A ticket that needs a locked rule
   changed either (a) appends a dated **Clarification** section to the ADR
   when it only narrows/implements an existing rule, or (b) writes a new ADR.
   ADR-0038 is reserved for SEC.3 (enrollment and standing accrual); any other
   new ADR takes the next free number at the time it is written. Whenever a
   ticket says **Needs maintainer decision**, the session drafts the text,
   opens the PR as a draft, and STOPS for ratification — it does not implement
   behavior that depends on the unratified decision.
5. **Wire / fixture changes** are bold in the ticket and name the `SEC.M<n>`
   ticket that consumes them. The station PR merges first; the mobile ticket
   copies fixtures byte-for-byte (PROCESS.md "Mobile-repo tickets").
6. **Mobile tickets (`SEC.M<n>`)** live and execute in
   `../mobile` (`../mobile/.tickets/security-2026-10/`); they never edit Rust. If a binding is missing, stop and name
   the station ticket that must grow it.
7. **Severity order is the default order** when dependencies allow it; the
   High tickets (SEC.1, SEC.2, SEC.3→SEC.4/SEC.5, SEC.M1) gate a pilot.
8. Update this board when you open a PR (`PR open (#N)`); the human sets
   `merged`.
9. Pilot gates added 2026-12-08: SEC.23 (until it ships, a recorded equivocation cannot be overturned) and SEC.33 (before the first laptop wallet is enrolled).
   **Note 2026-12-12 (PR #109 review):** a ruling needs two of three ballots and the operator CLI casts only the station wallet's, so in practice the RRN-A-042 gate closes only when SEC.M10 (phone ballot screen) also ships, or a member-wallet ballot command exists.
   **Note 2026-12-13:** the member-wallet ballot command merged as PR #113 (main 307af37, 2026-12-13; pre-landing verifier PASS+NOTES; `rrn wallet equivocation list|show|rule|reseat`, client only). Docs site #21 merged 6e4c6e1. Two laptop-wallet jurors can now rule a case; phone-only jurors still need SEC.M10. Clock-skew error message tracked as station #112.

## Status board

Legend: `todo` → `PR open (#N)` → `merged`. **(mobile repo)** = runs in
`../mobile`. **(decision)** = has a "Needs maintainer decision" stop.

| Ticket | Fixes | Title | Depends on | Status |
|---|---|---|---|---|
| **High** | | | | |
| SEC.1 | A-013, A-038 (daemon) | Boundary-safe hex decoding, loud core-thread death, checked edge arithmetic, release overflow checks | — | merged |
| SEC.2 | A-014, A-015, A-041 (contract), A-038 (marketplace) | Marketplace amounts, contract bounds, admission-anchored charge schedule, no self-inquiry | — | merged |
| SEC.3 | A-016, A-017 (decision) | ADR-0038: enrollment at the delay-tolerant door and how standing accrues **(decision)** | — | merged (#79 → main 08355d5), ADR-0038 Accepted |
| SEC.4 | A-016 | Enrollment gate at every admission door; the debt floor binds a person, not a throwaway key | SEC.3 | merged (#80 → main 9824504) |
| SEC.5 | A-017 | Standing accrual: no self-sends, no unenrolled accrual, enforced velocity limit, anchored vouchers only | SEC.3, SEC.4 | merged (#81 → main 27a4e5d) |
| **Medium — ledger, receipts, disputes, marketplace** | | | | |
| SEC.6 | A-020, A-007 residual | Debt floor reads a log-derived balance that includes contract charges (Part A); what a charge that would cross the floor does (Part B) **(decision, Part B only — Part A may ship alone)** | SEC.2 | merged (#82 → main 388c831, 2026-10-13), Parts A + B; ADR-0018 Clarification point 2 ratified (option A); penalty residual → SEC.28 |
| SEC.7 | A-018, A-051 (receipt rows) | Receipt cache keyed on the presentation, transient refusals not cached | — | merged (#83 → main 2feda7c, 2026-10-13); never-resolving-refusal residual → SEC.29 |
| SEC.8 | A-019 | Certificate-backed spends cannot be voided by their signer (Part B); `offline_spend_verify` parity (Part A) | #106 merged (both edit `cert return`); soft: SEC.19, both edit the offline verifier | merged (#108 → main 18b6f63, 2026-12-11); ADR-0040 Accepted (D1-D3 ratified 2026-12-08); evidence limit 17 keeps 15 spends per certificate; docs site PR #19 merged (8304b5e, 2026-12-12; reference regen, restore-advice pages, reservation-lifetime and import corrections); residuals under open items |
| SEC.37 | A-019 residual (PR #108 review) | A withheld cert-backed spend reaches the station: the receiver's `confirm --from` carries the payer's signed proposal; wallet-only, no station/wire/fixture change **(decision)** D1 mechanism, D2 ADR-0040 + ADR-0020 Clarifications, D3 honest-payer nonce cost | — (shares `core.rs` tests, threat-model, audit report with SEC.23; rebase on second) | todo (Medium; pilot gate proposed, not decided); probe reproduces at 18b6f63 (`SEC.37-withheld-spend-probe.patch`) |
| SEC.9 | A-021 | Jury verdicts and escalation ballots windowed on the admission clock | — | merged (#86 → main dba9c46, 2026-10-14) |
| SEC.10 | A-022 | Stock consumed only by a payment to the listing's provider | — | merged (#87 → main 915129d, 2026-10-14); dispute-settled residual → SEC.31 |
| **Medium — ceremonies and channel (wire changes, mobile consumers)** | | | | |
| SEC.11 | A-023 | Pairing handshake: commitment, longer code, station-bound request **(decision)** | SEC.1 | merged (#88 → main 588908a, 2026-10-14); ADR-0008 Clarification ratified (Part B → SEC.12); site PRs #7 + #8 merged |
| SEC.12 | A-024, A-039 (re-confirm nonce reset) | Channel responses bound to recipient and request; nonce continuity across re-pair (rule ratified with SEC.11's ADR-0008 Clarification) | SEC.11 | merged (#89 → main 535162a, 2026-10-14) |
| SEC.13 | A-025 | Peer port: bounded lines and paged reads; who may read the chain (ADR-0020 Clarification) **(decision)** | — | merged (#90 → main a64e172, 2026-10-14); ADR-0020 Clarification (option A) ratified; site PR #9 merged |
| SEC.14 | A-029, A-030 | Ceremony fingerprints: committed, long enough, and identical on console and phone **(decision)** | — | merged (#91 → main 55e8106, 2026-10-14); ADR-0016 + ADR-0024 Clarifications ratified; site PR #10 merged (regen + pages; remove the phones-don't-match-yet notes when SEC.M6 ships) |
| **Medium — backup and at rest** | | | | |
| SEC.15 | A-031, A-047 | Station-signed backup manifests, verified atomic restore, chain verification at startup and restore. Pre-decides refusing pre-change unsigned archives on the lost-passphrase path (ADR-0016 Clarification) — maintainer may overrule | — | merged (#97 → main dd9830b, 2026-12-07); review nits folded in; Pi startup timing not yet measured |
| SEC.16 | A-032, A-046, A-049 | At-rest hygiene: no backup passphrase on the plaintext root, file/socket modes, temp files inside the container | SEC.15 | merged (#101 → main 91ca761, 2026-12-07); follow-up → SEC.32 |
| **Medium — governance** | | | | |
| SEC.17 | A-033, A-034 | Charter amendments validated and shown; concluded outcomes judged under the charter of their time | — | merged (#103 → main aad1f6a, 2026-12-08); ADR-0012 Clarification; ballot-after-enactment gap → SEC.18 (probes: `review103-probes.rs`) |
| SEC.18 | A-035, A-043 | Linear governance derivation + closed-proposal memo; governance edge cases (three-member deadlock = ADR-0015 Clarification **(decision)**) | SEC.17 | merged (#104 → main 1ae010c, 2026-12-08); ADR-0039 Accepted (co-sign clamp at every electorate size; Amended-by notes on 0015 and 0023); site PR #16 merged (reference regen) |
| **Medium — CLI, network surfaces, radio** | | | | |
| SEC.19 | A-026, A-027 | `rrn paper show` pins signers; `rrn wallet confirm` signs what it shows; `signed_record` read + FFI `signed_record_open` (consumed by SEC.M3) | — | merged (#93 → main 7a1edb6, 2026-10-15); SEC.8 now edits `rrn-ledger/src/offline_spend.rs`; SEC.M3 Part B unblocked |
| SEC.20 | A-037, A-039 (except re-confirm nonce → SEC.12), A-040 | Bounded member-writable fields (Part A), per-caller bounds (Part B), scoped member reads (Part C; hiding live juror verdicts **(decision)**) — two PRs: B+C now, A after SEC.4 | SEC.4 (Part A only); soft: SEC.11, SEC.17, SEC.19, SEC.23 | todo |
| SEC.21 | A-028, A-044 | Wallet restore re-anchor gate; `rrn wallet` hardening | — | merged (#106 → main e102b99, 2026-12-09); same-path restore detection → SEC.33; `--start-new-chain` widened to "nothing pending" (operator-confirmed); docs site PR #17 merged (reference regen, restore and passphrase pages) |
| SEC.22 | A-036, A-048 | Reticulum: airtime not pinnable by forged frames; sidecar env scrubbed; adapter checks LXMF signatures | — | merged (#105 → main c66d50d, 2026-12-09); eviction by source + per-destination control lane (operator-delegated); many-identity receipt regression → SEC.35; path-request limiter → SEC.36; same-user sidecar → SEC.34 |
| SEC.33 | A-028 residual (PR #106 review) | Wallet restore guard outside the home: a chain-head guard keyed by member key catches same-path restores, inode reuse and two copies on one machine; `rrn wallet backup` | #106 merged | merged (#107 → main 7130aa9, 2026-12-10); docs site PR #18 merged (reference regen, backup and guard pages); was the pilot gate (before the first laptop wallet is enrolled); `--start-new-chain` refused only while the guard is ahead of the home (operator-decided 2026-12-09, keeps ADR-0028 (c)) |
| SEC.35 | A-036 residual (PR #105 review) | A many-identity reply flood does not starve a bound peer's multi-chunk receipt: profile the control lane first, then two alternating tiers (bound destinations from the `rrn.net.binding` directory vs the rest), unbound evicted first; no ADR change, stamps stance stays open | #105 merged | todo (Medium; not a pilot gate) |
| SEC.36 | A-036 residual of the A-048 signature check (PR #105 review) | Forged unknown senders cannot lock an honest new radio sender out: Step 1 measures on the `reticulum-spike` lane whether announcing senders ever need the path request (Low if not); Step 2, only if they do, randomized path-request admission | #105 merged | todo (Medium until Step 1, then Low if it holds; not a pilot gate) |
| **Low / Info and docs** | | | | |
| SEC.23 | A-042 | Equivocation cases can be ruled on: channel + operator ballot/re-seat surfaces; `signed_record` / FFI serve the equivocation record (consumed by SEC.M10) | SEC.9; soft: SEC.19 | merged (#109 → main 98d9f22, 2026-12-12; docs site #20 merged e4ceef0 (reference regen, lapse/re-seat correction); two independent reviews + thermo-nuclear, F1 fixed, differential identical; ruling in practice needs SEC.M10 or a wallet ballot command) |
| SEC.38 | A-042 follow-up (PR #109 review) | An equivocation ballot counts only inside its round's window: the gate refuses one at or after the close, replay skips one already on the log; no ADR, wire or fixture change (ADR-0014 §4-5 and ADR-0025 §5 already fix the rule) | #109 (SEC.23) merged | merged (#111 → main 086afe3, 2026-12-13; independent review merge-ready; pre-landing verifier PASS+NOTES through the operator and channel doors, parent admits late ballots, head refuses them) |
| SEC.24 | A-045, A-050, A-051, A-053 | Three PRs, one session each: Part A (CLI output neutralization); Parts B+E (identity hardening; owner-signed shards = ADR-0016 Clarification **(decision)**, or drop E); Parts C+D (storage hardening, A-053 items) | Parts C+D: SEC.7, SEC.9 | todo |
| SEC.25 | A-052 | Supply chain and CI hardening | — | todo |
| SEC.26 | doc mismatches | Documentation the code does not back, not already fixed by another ticket — four PRs: A (station, true today), B (station, after SEC.1–25), C (site, true today), D (site, after fixes + SEC.M5/M6/M7/M9) | A, C: — ; B: SEC.1–25; D: B + SEC.M5–M9 | todo |
| SEC.27 | A-024 follow-up | Retire v1 channel replies: `[mobile] min_channel_version` (Part A), delete v1 code (Part B, after "Part B go" on this row) | SEC.12; SEC.M5 shipped (human writes `SEC.M5 shipped: versionCode <n>` here) | todo |
| SEC.28 | A-020 residual | A provider who ends an in-arrears contract owes no early-termination penalty (ADR-0010 Clarification; rule maintainer-decided 2026-10-12) | SEC.6 (merged) | merged (#100 → main 2082997, 2026-12-07); door charges due periods at the admission instant before a provider termination |
| SEC.29 | A-018 residual (PR #83 review) | A transient refusal that can never resolve does not pin a wallet row forever: `rrn wallet abandon` + refused-for-now visibility (Part A); final `tx-closed` slug for a confirmation of a closed transaction (Part B, wire change; B1 approved, B2 = no new catch-all — ratified 2026-10-13) | SEC.7 (merged); soft: SEC.19 | merged: Part A #84 (4e37357), Part B #85 (9b58ba1), 2026-10-13; site regen PR #6 merged |
| SEC.30 | A-021 residual (PR #86 review) | Dispute readers count an escalation or response only when its named party signed it (`escalation_of` signer + after-dispute bound; `dispute_responses` signer) | SEC.9 (merged) | merged (#98 → main 2bdbb95, 2026-12-07); `apply_dispute` signer gap stays with SEC.24 Part D 14(a) |
| SEC.31 | A-022 residual (PR #87 review) | A purchase that settles through a rejected or lapsed dispute consumes its stock (both `resolve` call sites attest via SEC.10's `attest_sale`; `rrn-dispute` untouched) | SEC.10 (merged) | merged (#99 → main ef91778, 2026-12-07) |
| SEC.32 | ADR-0024 migration (PR #101 review) | Show and confirm the VMK shares before `encrypt-in-place` switches the config; fold in three #101 re-review nits | #101 merged | merged (#102 → main bb79158, 2026-12-08); docs site updated (railroad-network.github.io#15 → main f7f2d90) |
| SEC.34 | A-048 residual (PR #105 review) | The radio sidecar runs as its own OS user: `rnsd` and the LXMF adapter as systemd services, the adapter reached over a unix socket (Part A); same-user mode warns at every start (Part B) | #105 merged | todo (Low; not a pilot gate) |
| **Mobile** | | | | |
| SEC.M1 | M-011, M-012 | Sign-preserving amounts on every action; a real payment-request UI **(mobile repo)** | — | merged (mobile #20 → main a245e00) |
| SEC.M2 | M-013 | Wallet-creation overwrite guard and Back protection **(mobile repo)** | — | merged (mobile #21 → main 52115aa) |
| SEC.M3 | M-014, M-015 | Sign the displayed charter; sign over station-returned record bytes, verified by FFI **(mobile repo)** | SEC.19 (Part B); soft: SEC.M1 (`paymentRole`) | merged (mobile #28 → main 256db46, #29 → main f341b16, 2026-12-14); independent reviews + re-review PASS+NOTES; docs site #22 merged 45b74de (phone signing pages, operator update guidance with the ADR-0040 precondition, October audit status); open notes under Open items |
| SEC.M4 | M-016 (host half), M-025, M-026 | Discovery: no silent host replacement, validated hosts, explicit active station **(mobile repo)** | — | merged (mobile #26 → main 8f1ff26, 2026-12-09); unblocks SEC.M5 |
| SEC.M5 | M-016 (code half), M-018 | Consume the new pairing handshake and response binding **(mobile repo)** | SEC.11, SEC.12, SEC.M4 | merged (mobile #27 → main 8aae71c, 2026-12-27); independent recheck at cf6c38b non-blocking; live pairing + payment confirm passed on the iOS simulator against station 65ee30a; manual Android pairing NOT run — do it with the signed APK before release |
| SEC.M6 | M-017, M-019, M-020 | Recovery: new fingerprints, held-shard confirmation, refresh copy **(mobile repo)** | SEC.14 (M-017 half) | merged (mobile #22 → main 0242788, 2026-10-14), Parts A + B |
| SEC.M7 | M-021, M-022, M-023, M-028 | Custody hardening: keystore gates, biometric choice, real lock, unpair clears credentials **(mobile repo)** | — | todo |
| SEC.M8 | M-024, M-027 | Network and display hardening: error bodies, size caps, redirects, counterparty text **(mobile repo)** | — | todo |
| SEC.M9 | M-029, M-030 | CI and release hardening; stale copy and docs **(mobile repo)** | SEC.M2–M8 | todo |
| SEC.M10 | A-042 / A-040 mobile halves | Dispute screens: equivocation case ruling and re-seat; live juror verdicts per SEC.20 C2 **(mobile repo)** | SEC.23; SEC.M3 (Part B); SEC.20 C2 ratified (Part B) | Part A merged (mobile #30 → main 640c1a7, 2026-12-15, head e0b6e38; independent review no blockers, round-reset should-fix fixed; CI green incl. iOS + Android native builds at e0b6e38; device run not done) — Part B blocked on SEC.20; Part A with signing, station pin 65ee30a |

## Cross-ticket notes (read the rows you touch)

- **Shared files, rebase on whichever merges second:** SEC.2 / SEC.17 / SEC.20 edit
  the same marketplace and governance `validate` functions; SEC.11 / SEC.14 both create
  `rrn_identity::human_code` (second one reuses it); SEC.8 / SEC.19 both edit the
  offline-spend verifier; SEC.6 / SEC.7 each add a migration ("next free number").
- **SEC.4 adds refusal slugs** — whichever of SEC.4 / SEC.7 merges second classifies
  them in SEC.7's `RefusalReason::is_final`.
- **SEC.4 owns the never-enrolled clause of A-037** (bindings from non-enrolled keys);
  SEC.20 Part A covers only size bounds and submitting-device logging.
- **SEC.24 Part D owns** governance future-dated-timestamp refusal and `opened_at` in the
  proposal view; SEC.17 / SEC.18 do not duplicate it.
- **SEC.5 changes the portable reputation export** (full anchor chain) that ADR-0032
  calls "unchanged" — the Phase 3 tickets that touch portability must read SEC.5 first.
- **SEC.5 is large:** it moves ~9 test helpers that manufacture standing via self-sends
  onto a shared helper. If the session runs long, land the helper migration as its own
  PR first.
- **Mobile file overlaps:** M6 + M7 (`RecoverFromCircle.tsx`), M5 + M7
  (`stationNonce.ts`; unpair keeps the nonce, SEC.12 floors it at the clock), M2 + M7
  (`GenerateWallet.tsx`), M1 + M8 (notification wording). Each ticket carries order notes.

## Open items with no ticket (maintainer)

- **From the mobile PR #28/#29 reviews (2026-12-14), no ticket yet:** (1) `useRaiseDispute`, `useRespondToDispute`
  and `useOpenEscalation` still sign over a station-supplied transaction id (RRN-M-015 class, party actions; the
  five juror/voter/confirm actions are verified). (2) The dispute screen's heading and grievance text still come from
  station JSON beside the verified card; consider for SEC.M10. (3) Station main (since #109) added a sixth
  `station_key` argument to `signed_record_open`; the next mobile `.station-version` bump past 18b6f63 (SEC.M10)
  must pass it. (4) Amounts above 2^53 centicommons round in the phone adapter (display only). (5) Re-review Lows: a mid-signature no-ceremony answer plus an outside refresh loses the "signature is in" state; every signed-record method error (not only method-not-found) shows the update-your-station banner. (6) The mobile README banner still says RRN-M-011 is open; the audit records it fixed (#20).

- **From the PR #108 re-review (2026-12-10), Low, no ticket yet:** (1) a certificate return declaring outside
  `consumed..=cap` is refused with the catch-all `rejected`, which `dtn-bundles.md` §3 classes as transient, so
  a wallet keeps carrying a return that can never be admitted; give `ReturnDeclarationInvalid` a final slug.
  (2) A Tier-2 cert-backed spend (5 Commons or more) can have its confirmation refused `tier2-stake` when the
  receiver is below the Member band, and the receiver's offline verdict does not warn; predates #108 (trace only,
  not run). Probes: `review108b-probes.patch` beside this file (applies to d15ce1c).

- **From the PR #109 review (2026-12-12), pre-existing, no ticket yet:** the hourly sweep
  `do_resolve_disputes` took 15.4 s at 64 non-terminal equivocation cases (release, laptop), and lapsed
  cases never become terminal, so the cost recurs every tick on the core thread. Probe: the case-count
  benchmark in `review109-probes.patch`. #109 makes the per-case status read cheap; re-measure the sweep
  after it merges before ticketing. **PR #110 (merged → main a9ee723, 2026-12-12; CI green on top of #109, independent review non-blocking, key-mutation tests 10/11 killed):** memoizes evidence verification and
  derives a bounded context's prefix and whole ledgers in one replay; 64-case sweep 15.4 s -> 2.1 s on main
  (with #109: list 3.5 s -> 0.5 s, sweep 5.3 s -> 0.9 s). Next limiter: per-case scoring contexts (~77%),
  public-key decoding in replay (~47%).

- **From the PR #108 review (2026-12-10), RRN-A-019 class → SEC.37 (ticketed 2026-12-12):** a payer can void an offline
  certificate-backed spend by never delivering it. `rrn wallet confirm --from` appends only the receiver's
  confirmation, and the payer's proposal reaches the station only through the payer's own outbox, so the
  receiver's bundle is refused `not-proposed` and nothing is recorded (probe `probe_payer_withholds_the_spend`
  in `review108-probes.patch` beside this file, applies to be6ae5d). Predates #108 and sits outside its three ratified levers;
  #108 records it as a residual. Candidate fix: let the receiver's bundle carry the payer-signed proposal
  (`route_dtn_record` already reads `record_signer` apart from the author). Also from that review: replaying a
  log written before #108 can breach the floor when a legacy return was still inside its boundary; #108
  documents it as an upgrade precondition (no code), which the maintainer may overrule.

- **From the PR #107 review (2026-12-10), minor, no ticket yet:** CI is ubuntu-only, so the
  wallet guard's macOS paths (Time Machine attribute, firmlink identity walk) are tested only
  on a Mac; `time_machine_reports_an_existing_guard_dir_excluded_after_a_command` leaves
  `~/.rrn-wallet-e2eXXXXXX` behind if killed, and assumes `$HOME` is not already excluded;
  a failed append whose guard restore lands but whose dir fsync fails tells the member to
  `sync` though the guard is back in step. (The docs site regen for `rrn wallet backup`
  is done: site PR #18.)

- August **RRN-A-001 recommendation 3** (co-acknowledgement or announced delay for
  recovery) — needs its own ADR; neither SEC.11 nor SEC.14 covers it.
- August **RRN-A-002** (jury seed previewable/grindable) remains open; SEC.5's vouchee
  recusal does not close it.
- **SEC.M7 option C** (a read-only background credential) would need a station ticket.
- A general **change-passphrase** command (SEC.16 adds a re-key only inside
  `encrypt-in-place`).
- **Human-gated:** branch protection / default token / secret scanning (SEC.25); the
  release-certificate fingerprint and repo settings (SEC.M9); re-running the docs site's
  `gen-reference.sh` after CLI/ADR changes.
- Residuals recorded in tickets, not fixed: the log content hash excludes the signer
  (SEC.24 — changing it migrates every log); DTN-store pruning (fork evidence); SMS-relay
  receipts and LXMF stamps (SEC.22).
- **From the PR #104 review (2026-12-08):** a founder-root replacement that makes replay drop a past
  emergency activation leaves the declaration `Pending` but never activatable; the co-sign door keeps
  admitting dead co-signatures until the 7-day TTL. Root cause predates #104 (replay judges past
  activations under the current root). Recorded as a threat-model residual; no ticket yet.
- **From the PR #98 review (2026-12-07), for SEC.24 Part D item 14(a):** #98 already adds the
  `escalation_of` signer check and after-dispute bound — drop that line from 14(a) once #98 merges.
  The `apply_dispute` signer gap is confirmed by a run (a replica fed a stranger-signed dispute
  freezes the transfer for good: the sweep never settles it and a rejection cannot settle it);
  14(a) owns the fix. The comment at `rrn-ledger/src/state.rs` ~790 ("a stranger's gossiped
  dispute can never freeze a transaction") is false and goes with that fix. Still open after
  #98: `escalation_of` does not check that the initiator is a party (replica-only; recorded as a
  threat-model residual). Attack tests:
  `review98-attack-tests.patch` beside this file.
