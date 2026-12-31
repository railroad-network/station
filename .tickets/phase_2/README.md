# Phase 2 — Single-Community Resilience: ticket index

Machine-executor tickets for Opus. **Read `PROCESS.md` first, every session.**
Written 2026-08-26 against `main` @ `27b26f2`. Governing ADRs: 0017 (phase
scope), 0020 (single-writer log + DTN submission), 0021 (escrowed offline
certificates), 0022 (admission clock). Phase exit criterion (ADR-0017): one
community survives a simulated 72-hour full connectivity loss with real
economic activity — full reconciliation, no credits lost, no ledger forks, no
credit limit violated by any merge.

## Status board

Update your ticket's row when you open its PR (see PROCESS.md step 7).
Legend: `todo` → `PR open (#N)` → `merged` (human sets `merged`).

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| T2.1.1 | Injected admission time + admission metadata in replay | — | merged |
| T2.1.2 | Re-anchor settlement/dispute windows to the admission clock | T2.1.1 | merged |
| T2.1.3 | Re-anchor governance windows/eligibility on admission clock (ADR-0022 conformance; blocks T2.8.2) | T2.1.2 | merged (#43) |
| T2.1.4 | Pin the station signer on admission-clock & emergency attestations (window/implemented/activated/refused/anchor) — **pilot blocker**, carved from T2.8.3 decision (a) | T2.1.3, T2.8.3 | merged (#46) |
| T2.2.1 | Outbox-chain + bundle + receipt wire formats (`rrn-protocol`) | — | merged |
| T2.2.2 | Outbox store in `rrn-storage` | T2.2.1 | merged |
| T2.2.3 | Station bundle ingest + signed delivery receipts | T2.1.2, T2.2.2 | merged |
| T2.2.4 | Courier relay queue + receipt distribution | T2.2.3 | merged |
| T2.2.5 | Transport seam, framing, fault-injection mock transports | T2.2.1 | merged |
| T2.3.1 | Headroom certificates: records, issuance, return, reservation | T2.1.2 | merged |
| T2.3.2 | Certificate-backed spends: `cert_id`, admission carve-out, accounting | T2.3.1 | merged |
| T2.3.3 | Equivocation records, detection, reputation input (jury split to T2.3.4) | T2.3.2 | merged |
| T2.3.4 | Equivocation jury path: ADR-0025 ratification + case machinery | T2.3.3 | merged |
| T2.4.1 | Zero-connectivity hardening + offline integration test | T2.2.3 | merged (#32) |
| T2.4.2 | Mobile FFI: outbox, bundles, certificates | T2.2.1, T2.3.2 | merged (#33) |
| T2.5.1 | Paper fallback: QR bundle/certificate formats + codecs | T2.2.1, T2.3.1 | merged (#34) |
| T2.5.2 | CLI paper tools: export, print, ingest | T2.5.1, T2.2.3 | merged |
| T2.5.3 | `rrn wallet` — self-custody CLI member wallet: offline outbox, sealed-channel sync, `outbox_head` + member `cert_request` channel arms, local export (ADR-0028 impl; closes the "no CLI wallet" round-trip blocker) | ADR-0028 **Accepted** (PR #56, merged); T2.5.2, T2.2.3, T2.2.4, T2.3.2, T2.6.4, T2.11.4 (all merged) | **merged (#64 → main 6444f65)** — `rrn wallet` implemented: storage (0009 wallet_meta + anchor + highest_seen), `outbox_head`/`cert_request` channel arms, promoted `channel_client`, full CLI wallet family, 13+1 e2e cases, demo green, docs + ADR-0028 Clarification. Review folded (top finding: sync never concludes "fresh" from a null outbox_head — no-self-fork §7 wins over the ticket's "null → fresh" sketch; `export` encoding is positional not `--format`). Member social recovery on the CLI still a follow-up (ADR-0028 §9, reuse init --restore → sync). |
| T2.6.1 | Reticulum sidecar supervisor + integration spike (ADR-0026 ratified) | — | merged (#37) |
| T2.6.2 | Reticulum transport backend + LoRa airtime budget | T2.6.1, T2.2.5 | merged (#38) |
| T2.6.3 | RNode hardware bring-up + radio field acceptance (human-gated) | T2.6.2, T2.6.4 | merged (#48 → main 2bdda41) — software half done: `[lora.rnode]` config→Reticulum RNode template, `scripts/field-test-lora.sh` (role-based) + `--dry-run` CI smoke, runbook (compliance + budget tables). Real-mode scoped to DTN bundle-push+receipt (full payment round-trip gated on T2.5.3, maintainer decision). **Human field round-trip sign-off still pending** (radios bench-verified 2026-09-11) — row stays open until field results recorded |
| T2.6.4 | DTN outbound originator: station-initiated bundle push + receipt correlation over Reticulum | T2.6.2, T2.2.3, T2.2.4, T2.2.2 | merged (#47) — unblocks the T2.6.3 field round-trip |
| T2.7.1 | SMS record codec + gateway seam + mock gateway | T2.2.3 | merged (#41) |
| T2.7.2 | Real SMS gateway integration (hardware, human-gated) | T2.7.1 | todo |
| T2.8.1 | Draft ADR-0023: emergency governance modes (stops for review) | — | merged (#42) — ADR-0023 **Accepted** (ratified 2026-09-08) |
| T2.8.2 | Emergency governance implementation | T2.8.1 review, T2.1.3 | merged (#44) |
| T2.8.3 | Emergency declaration activation + TTL (ADR-0027) | T2.8.2 merged; ADR-0027 Accepted | merged (#45) — signer-pinning carved to a separate prerequisite ticket (maintainer decision a); pilot blocker until it lands |
| T2.9.1 | Draft ADR-0024: at-rest encryption & key ceremony (stops for review) | — | merged (#49 → main 28c6e06) — ADR-0024 **Accepted** (ratified 2026-09-12): member-keyed LUKS2 container, wallet-free quorum boot ceremony, VMK Shamir-split (reuses ADR-0016); two reviews (Opus + Fable 5.1) folded in. T2.9.2 now UNBLOCKED |
| T2.9.2 | Seizure resistance implementation | T2.9.1 review | merged (#50 → main 73f44d8) — encrypted at-rest profile (LUKS2 + member-held VMK boot ceremony) per ADR-0024; storage::{layout,vmk,volume,admin} + CLI (status/encrypt-in-place/unlock/vmk) + Station::open mount guard; Linux-gated dm-crypt tests + at-rest-dmcrypt CI lane + drill; threat model + runbook §4.4. Code-review (18 findings) folded. Divergences: console-only ceremony (no LAN endpoint), locked=offline-status+clean-refusal, holders not persisted in config |
| T2.10.1 | 72-hour outage simulation harness | T2.2.4, T2.3.3, T2.4.1, T2.5.2 | merged (#40) |
| T2.10.2 | Threat-model consolidation, operator runbook, red-team checklist | all above | merged (#51 → main 39c038b) — threat model reconciled + Phase 2 STRIDE summary + Known-limitations rewrite; runbook Part 6 (certs, couriers, drills, emergency governance, outage-drill facilitator guide); `docs/security/phase-2-redteam.md`; overview dated notes; exit statement in `phase-2-exit-evidence.md`. Findings for maintainer: founder-charter door not frozen in emergency (ADR-0023 §3(b) gap, latent); `ceil(2N/3)` clarification awaits ratification; rrn-dispute electorates time-bounded |
| **M2.11** | **Post-consolidation conformance** — gaps against Accepted ADRs found by the T2.10.2 verification pass (PR #51). Independent of each other unless noted. | | |
| T2.11.1 | Freeze the founder-charter door during an emergency (ADR-0023 §3(b) conformance; write-path guard, replay trusts the log) | T2.10.2 | merged (#52 → main 145fdcb) — guard on **both** founder-charter write doors (`store_charter` + ceremony `store_pending_charter`) via shared `check_charter_freeze`; keyed on "a root already exists" not `version > 1` (catches equal-version re-root — code review Medium); genesis never frozen; "immutable genesis" wording corrected. 7 new tests; full gate + CI green |
| T2.11.2 | Position-bounded electorates/pools/weights in `rrn-dispute` (ADR-0022 §5 conformance; `grace_electorate_asof`) | T2.10.2 | merged (#53 → main 88bab28) |
| T2.11.3 | Station-signer pinning for ledger station-signed records (settlement/cancellation/certificate/equivocation/verdict/contract charge) — sibling of T2.1.4, reuses decision (a) | T2.10.2, T2.1.4 | merged (#54 → main 65edd4d) |
| T2.11.4 | Close the gossip front-door bypass: writer never pulls, replica never admits (ADR-0020 §7; needs a dated ADR-0020 Clarification — stop-and-ask) | T2.10.2; best after T2.11.3 | merged (#55 → main 830341f) — closure = **(c) role-based** (`[network] role = writer\|replica`, default writer; writer refuses to start with peers and never pulls, still serves the peer port; replica pulls but refuses every write surface with typed `READ_REPLICA` + runs no admitting sweep timers), decided by a Fable 5.1 subagent; refusal = **typed `READ_REPLICA` RPC error, no wire change** (also Fable); ADR treatment = **dated ADR-0020 §7 Clarification** (maintainer). Fable caught the ticket-underspecified risk: a replica must suppress the six log-appending sweep timers (gated at spawn AND the core command loop). `two_station_e2e` + `demo-phase-0.sh` rewritten writer+replica (member confirms via `paper_phone_sim`); `offline_lifecycle` split (peerless-writer lifecycle + replica-vs-black-hole reachability + writer-with-peers startup-refusal + replica DTN-ingest-drop tests). Signer-pinning residual (a replica can't re-derive writer-signed balances/gov under its own key) documented + tested, not fixed (out of scope). Full gate green; code-reviewer findings folded. |
| **M2.12** | **Member key recovery** — pilot blocker found 2026-09-18 while writing the docs site: the runbook promises member social recovery but no shipped surface rebuilds a member's key (FFI "never reconstructs"; `station recovery restore` targets only the station key; no phone import). | | |
| T2.12.1 | Member key recovery: requester-side ceremony on member devices (`RecoverySession` in rrn-identity + FFI), ceremony fingerprint on every requester and holder card (closes audit RRN-A-001 #2 / RRN-M-002), `rrn wallet recover` (ADR-0028 §9 deferred surface), then mobile Part B (import exported wallet + rebuild from circle). Needs a dated ADR-0016 Clarification — stop-and-ask | T2.5.3 | merged (#65 → main 0c4e42f) — requester-side ceremony on member devices (RecoverySession id+ffi), ceremony fingerprint (RRN-A-001 #1/#2), rrn wallet recover; 2 review passes (Fable ADR wording + code-reviewer diff) folded. Part B (mobile onboarding) + docs-site PR are separate follow-ons |
| — | **Human action:** ratify ADR-0023's 2026-09-09 Clarification (`ceil(2N/3)` declaration threshold) or direct the code to change | — | **resolved 2026-09-22** — ratified (dated ADR-0023 note). Fable 5.1 review recommended RATIFY-WITH-NOTE; the maintainer also directed fixing the three flagged issues *before* ratifying: (3) the measure **approval** bar was applied as a literal 67 % while the declaration bar was exact two-thirds — now aligned via `EMERGENCY_THRESHOLD_PCT_FLOOR` + `effective_emergency_threshold_pct` + `emergency::emergency_measure_approved` (2-yes/1-no at 3 decisive now carries; behavioral delta recorded in the ADR note, ordinary bars untouched); (1) the pct=68 discontinuity documented for both bars; (2) §2's "one member cannot compress" corrected to an N≥3 statement |

## Recommended execution order

Strict dependencies are in the table; where independent, prefer:

```
T2.1.1 → T2.1.2                          (time trust: gates everything)
T2.2.1 → T2.2.2 → T2.2.3 → T2.2.4        (DTN core)
T2.2.5                                    (transport seam; parallel after T2.2.1)
T2.3.1 → T2.3.2 → T2.3.3                 (certificates)
T2.4.1, T2.4.2                            (hardening + FFI)
T2.5.1 → T2.5.2 → T2.5.3                 (paper; T2.5.3 = the CLI member wallet, after ADR-0028 — also unblocks the T2.6.3 field round-trip)
T2.8.1, T2.9.1                            (ADR drafts; can go anytime, need human review before their impl tickets)
T2.6.1 → T2.6.2 → T2.6.4 → T2.6.3        (LoRa; T2.6.1 can start early — it is self-contained. T2.6.4 originates outbound sends; T2.6.3 is the human-gated field run)
T2.7.1 → T2.7.2                          (SMS)
T2.8.2, T2.9.2                            (post-ADR-review implementations)
T2.10.1 → T2.10.2                        (exit gate)
T2.11.1 ‖ T2.11.2 ‖ T2.11.3 → T2.11.4    (post-consolidation conformance; the first three in parallel, T2.11.4 last)
```

## Cross-cutting invariants (every ticket)

- The community log stays a single linear chain with the station as sole
  writer (ADR-0020). No ticket introduces a second log writer.
- No party-asserted timestamp may enter window, deadline, ordering, or
  eligibility arithmetic (ADR-0022). "First" always means "first admitted."
- The floor invariant after any ticket: no sequence of admissions, in any
  arrival order, may land a member's committed position below the debt floor
  (ADR-0018 + ADR-0021).
- Transports are dumb carriers (ADR-0008/0013): integrity and authenticity
  live in `SignedPayload` at the app layer, never in a transport.
- Every new signed record kind: distinct `kind` discriminator, canonical
  dCBOR, fixture file, threat-model section (PROCESS.md).

## Cross-repo note

The React Native client lives in `../mobile` and is NOT part of these
tickets. Tickets that change the FFI surface or wire fixtures (T2.4.2,
T2.5.1) produce fixtures + a written handoff note for the mobile repo; do
not edit `../mobile` unless the ticket explicitly says to.
