# Phase 3 — Multi-Community Federation: ticket index

Machine-executor tickets for Opus 4.8. **Read `PROCESS.md` first, every
session.** Written 2026-09-23 against `main` @ `5f15007` (PR #70, the
ratified federation ADR set). Governing ADRs: 0017 (phase scope and the
numbering), **0029** (identity, profiles, carriage), **0030** (treaties),
**0031** (cross-community credit), **0032** (recognition + marketplace),
**0033** (Tiers 3/4), **0034** (tribunal + arbitration), **0035** (succession
+ lineage pinning), **0036** (predictive matching v0) — all Accepted.

**Phase exit criterion (ADR-0017, on simulation evidence like Phase 2):**
three communities trading through treaties; at least one inter-community
dispute resolved through federation arbitration; predictive matching
surfaces at least one `novel` suggestion followed by a settled
cross-community trade; a 72-hour full connectivity loss across all three
communities reconciles with no credit lost, no fork, and no treaty limit
violated. T3.11.1 is the harness that asserts all four; T3.11.2 writes the
exit statement.

Planning inputs kept beside this file (not specs — the ADR wins):
`federation-spine.md` (name registry), `reconcile.md`, `reconcile-2.md`.

## Status board

Update your ticket's row when you open its PR (PROCESS.md step 7).
Legend: `todo` → `PR open (#N)` → `merged` (human sets `merged`).
**(mobile repo)** = executed in `../mobile`, separate PR there.
**(human-gated)** = has a hardware or out-of-band step the human performs.

| Ticket | Title | Depends on | Status |
|---|---|---|---|
| **M3.0** | **Shared types and lineage** — unblocks everything | | |
| T3.0.1 | `CommunityId`/`TreatyId` newtypes (`rrnc1…`), `WriterLineage` + the `rrn.gov.succession` record type in `rrn-storage::lineage`, community string from the charter (retire `VOUCH_COMMUNITY`) | — | todo |
| T3.0.2 | Lineage-aware signer pinning at every station-signed reader; `[network] writer_key` required on replicas; retire the "replica views are empty" residual | T3.0.1 | todo |
| **M3.1** | **Federation substrate (ADR-0029)** | | |
| T3.1.1 | `rrn-federation` crate: profile, charter lineage, checkpoint, hello, `partner_pin` records + fixtures; `federation_directory`/`federation_checkpoints`/`federation_outbox` stores; own-profile publication; per-partner federation outbox assembly; payload/paper kind tags; `rrn federation profile\|directory` | T3.0.2 | todo |
| T3.1.2 | Federation ingest: partner-writer routing rule + succession carve-out shape, TOFU pin → `rrn.fed.partner_pin`, lineage pin check, checkpoint store + structural fork/rollback evidence, the federation refusal-slug registry | T3.1.1 | todo |
| T3.1.3 | `dispute_anchor()` = `CommunityId`, position-gated at the first own profile (ADR-0034 §2 migration) | T3.1.1 | todo |
| **M3.2** | **Carriers and the conductor (ADR-0029 §6–§7)** | | |
| T3.2.1 | Direct TCP: `fed_hello`/`fed_bundle`/`fed_receipt`/`fed_profile` peer methods, nonce handshake, `[federation] peers`, writer-side dial loop, receipts → `acked_at` | T3.1.2 | todo |
| T3.2.2 | Reticulum: LXMF `PROPAGATED` delivery, announce carries the profile hash, stamps decision, station-as-propagation-node option **(human-gated: radio half)** | T3.1.2, T3.2.1 | todo |
| T3.2.3 | Conductor tools: `rrn federation export\|import\|checkpoints`, `rrn paper` for profile/history/artifact sheets, courier-desk runbook | T3.1.2 | todo |
| **M3.3** | **Treaties (ADR-0030)** | | |
| T3.3.1 | `Treaty` payload + `ProposalKind::{Treaty, TreatySuspend, TreatyResume, TreatyTerminate}`; acceptance at implementation; lifecycle records; derived state machine (`Proposed/PartnerAccepted/Active/Suspended/Terminated`); "Active treaty required" ingest gate; RPC + `rrn federation treaty …` | T3.1.2 | todo |
| T3.3.2 | Evidence suspensions (partner-fork, partner-rollback, charter-reroot, expired-checkpoint, writer-unverified reason), charter-lineage walk, resumption rules, freeze/hide hooks | T3.3.1 | todo |
| **M3.4** | **Cross-community credit (ADR-0031)** | | |
| T3.4.1 | Ledger side: `receiver_community` on proposals, treaty-position balance space, `rrn.fed.settlement` replay, `CancelReason::FedAborted`, home front door (home member, request/cert refusals, export limit) + atomic `prepare` | T3.3.1 | todo |
| T3.4.2 | The protocol across two stations: receiver ingest + import check + `refuse`, provisional/final `commit`, `abort` paths, prepare-expiry sweep, pending-exposure derivation | T3.4.1 | todo |
| T3.4.3 | Terminal settlement mirroring, disputes across the boundary, receiver exposure release, ADR-0009 input, `rrn pay`/`rrn wallet pay` to a foreign member, "awaiting the other community" views, two-station e2e | T3.4.2 | todo |
| **M3.5** | **Recognition and the cross-community marketplace (ADR-0032)** | | |
| T3.5.1 | Portable standing: `rrn.fed.history_request`, payload `0x03` answer, `verify_history_from(&WriterLineage)`, `foreign_standing` cache + TTL, no-leak test | T3.3.1, T3.0.2 | todo |
| T3.5.2 | Marketplace crossing: `federation_visible`/`federation_only` live, listing/need carriage, `foreign_listings`/`foreign_needs`/`foreign_inquiries` caches, search scope, taker gates, inquiries, foreign-listing payment linkage | T3.5.1, T3.4.3 | todo |
| **M3.6** | **Oracle Tiers 3 and 4 (ADR-0033)** | | |
| T3.6.1 | Tier 3: `MAX_SERVICEABLE_TIER = 4`, `rrn-ledger::oracle` (artifact + witness records), `artifact_blobs` store + `0x04` + `artifact_submit`, witness eligibility as-of, four `CancelReason`s, settle-or-cancel gate on every path into `Settled`, `rrn oracle` CLI + wallet verbs | T3.1.1 | todo |
| T3.6.2 | Tier 4: `ProposalKind::TransactionApproval`, `validator_community`, `rrn.oracle.validation_attest` + `rrn.fed.validation`, validator evidence view + `rrn oracle validate`, `W4`, cross-community Tier 3/4 windows and foreign witnesses | T3.6.1, T3.5.1, T3.4.3 | todo |
| **M3.7** | **Tribunal and arbitration (ADR-0034)** | | |
| T3.7.1 | Community tribunal: request/opened/ballot/verdict(/lifted type) records, 6+1 seating, reasoning bounds, windows, fail-open, `Superseded`, Tier ≥ 3 routing + appeal, cannot-seat fallback, enactment, `precedents` cache + RPC/CLI | T3.6.1, T3.1.3 | todo |
| T3.7.2 | Federation arbitration: request/opened/ballot/verdict, forum neutrality on both logs, forum panel, windows (30 d forum / 45 d home wait), enactment (abort before settlement, record-only after), supersession, own-community appeal + `tribunal_verdict_lifted`, three-station test | T3.7.1, T3.4.3, T3.5.1 | todo |
| **M3.8** | **Writer succession (ADR-0035)** | | |
| T3.8.1 | Designation (`ProposalKind::Successor`), activation co-signs on the successor's copy (shared supermajority-act helper), atomic `rrn.gov.succession`, old-writer demote + `station demote`, orphan re-delivery, post-succession warning, device message | T3.0.2, T3.1.1 | todo |
| T3.8.2 | Partner-side succession: routing carve-out verification, `partner_pin` advance in one batch, `writer-unverified` suspension, held profile + `rrn federation confirm-successor`, per-partner outbox restart at position 0 | T3.8.1, T3.3.2 | todo |
| **M3.9** | **Predictive matching v0 (ADR-0036)** | | |
| T3.9.1 | `rrn-marketplace::matching` + `MatchingSource` in the station, sweep + `match_suggestions` cache, `marketplace_forecast` RPC, `rrn marketplace forecast`, `rrn wallet forecast` | T3.5.2 | todo |
| **M3.10** | **Member surfaces** | | |
| T3.10.1 | Mobile FFI + fixtures handoff: `rrnc1…` codec, every member-signed Phase 3 kind's fixture, the written handoff for the two mobile tickets | T3.4.3, T3.6.2, T3.7.2, T3.8.1 | todo |
| T3.10.2 | **(mobile repo)** Pay a member of another community, federated marketplace + provenance, community string from `whoami`, "awaiting the other community" states | T3.10.1 | todo |
| T3.10.3 | **(mobile repo)** Evidence and witness signing, tribunal ballots with reasoning, arbitration requests, the succession re-pair state | T3.10.2 | todo |
| **M3.11** | **Exit gate** | | |
| T3.11.1 | Three-community 72-hour outage harness + `demo-phase-3-federation.sh` + `docs/phase-3-exit-evidence.md` (all four exit criteria asserted) | T3.4.3, T3.5.2, T3.7.2, T3.8.2, T3.9.1, T3.2.1, T3.2.3 | todo |
| T3.11.2 | Consolidation: threat-model federation pass, runbook Part 7, Phase 3 red-team checklist, three-repo docs/status pass, design-overview dated notes | T3.11.1, T3.10.3, T3.2.2 (software half) | todo |

## Recommended execution order

Strict dependencies are in the table; where independent, prefer:

```
T3.0.1 → T3.0.2                                   (types + lineage pinning: gates everything)
T3.1.1 → T3.1.2 → T3.1.3                          (substrate; T3.1.3 is small, do it right after T3.1.1 lands)
T3.3.1 → T3.3.2                                   (treaties — the first thing that can be demoed between two stations)
T3.2.1 ‖ T3.2.3                                   (carriers; both only need T3.1.2 — T3.2.1 first so treaties can be exchanged over TCP in tests)
T3.4.1 → T3.4.2 → T3.4.3                          (credit — the economic core)
T3.5.1 → T3.5.2                                   (recognition + marketplace; T3.5.1 can start right after T3.3.1)
T3.6.1 → T3.6.2                                   (tiers; T3.6.1 needs only T3.1.1 and can interleave early)
T3.7.1 → T3.7.2                                   (disputes; T3.7.2 is the exit-criterion "inter-community dispute")
T3.8.1 → T3.8.2                                   (succession; T3.8.1 needs only M3.0 + T3.1.1)
T3.2.2                                            (Reticulum propagated: software half any time after T3.2.1; radio half human)
T3.9.1                                            (matching; after T3.5.2)
T3.10.1 → T3.10.2 → T3.10.3                       (member surfaces; after every record kind is final)
T3.11.1 → T3.11.2                                 (exit)
```

Suggested first six sessions: T3.0.1, T3.0.2, T3.1.1, T3.1.2, T3.3.1, T3.2.1 —
after those, two stations can ratify a treaty and carry it over TCP, which
is the earliest end-to-end federation demo.

## Cross-cutting invariants (every ticket)

- **One log, one writer per community** (ADR-0020). Federation adds no
  writer to any log; a foreign record is admitted by *this* writer after
  verification through federation ingest (ADR-0029 §4).
- **Every foreign record on our log** is signed by its author, carried in a
  partner writer's federation outbox entry, admitted only if the carrying
  writer key equals `writer_at(home_seq)` on the partner-side lineage
  derived from *our own* `rrn.fed.partner_pin` + admitted `rrn.gov.succession`
  records (never the directory cache), and routed through the same front
  door a home record would use where a home rule applies.
- **Each station judges every window by its own admission clock** (ADR-0029
  §8). Partner-signed instants are testimony. Where two logs must agree,
  one is authoritative (paying side; the case's opening side; the forum;
  the successor) and the other mirrors it.
- **Floor and position invariants** (ADR-0031 §6–§7): no admission sequence
  lands a member below the debt floor, or `|position(T)| + pending exposure`
  above `credit_limit_centi` on either log. The receiver settles **only** on
  admission of the home's terminal `settlement{export}`.
- **Transports are dumb carriers** (ADR-0013). TCP, Reticulum, paper carry
  the same bytes; SMS is not a federation carrier in Phase 3.
- **Every new kind:** distinct discriminator, dCBOR fixture, threat-model
  section, mobile handoff note when a device signs or verifies it.
- **Derived state is a cache.** Directory, checkpoints-of-partners, foreign
  listings/needs/inquiries/standing, precedents, match suggestions,
  tribunal/arbitration case views, artifact blobs — caches or evidence
  stores, documented as such, never records of this community's log.
- **Amounts are integer centicommons.** No float in any signed payload.
- **`rrn-crypto` is untouched.** No `unsafe`.

## Cross-repo note

The React Native client lives in `../mobile`. Station tickets that change
the FFI surface or add a device-signed kind produce fixtures + a handoff
note; T3.10.1 consolidates them; T3.10.2/T3.10.3 execute in `../mobile`
(separate PRs). The docs site (`../railroad-network.github.io`) is touched
only by T3.11.2 (and its `scripts/gen-reference.sh` re-run after CLI help
or ADR changes).

## Human actions this phase needs (not tickets)

- Choose pilot partner communities and a forum for the eventual pilot
  treaty (ADR-0030 §8: Recognition depth requires a forum).
- T3.2.2's radio half: propagated delivery over real RNode hardware, after
  the Phase 2 LoRa field sign-off (still pending).
- Ratify nothing new: the ADR set is ratified. If a ticket surfaces a
  design question, it stops and asks; the answer becomes a dated
  Clarification on the ADR, never a silent code decision.
