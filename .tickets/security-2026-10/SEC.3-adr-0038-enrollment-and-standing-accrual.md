# SEC.3 — ADR-0038: enrollment at the delay-tolerant door and how standing accrues

**Repo:** station
**Fixes:** the decision half of RRN-A-016 (High) and RRN-A-017 (High). Closes
neither finding by itself — SEC.4 and SEC.5 implement what this ADR ratifies.
**Crates / paths:** docs only — `docs/adr/0038-enrollment-and-standing-accrual.md`
(new), `docs/adr/README.md` (index row), dated amendment notes appended to
ADR-0009, ADR-0014, ADR-0015, ADR-0018, ADR-0022.
**Depends on:** none. **Needs maintainer decision by nature:** the session drafts,
opens a **draft** PR, and STOPS for ratification. No code, no fixture, no wire change.
**Branch:** `docs/adr-enrollment-and-standing`
**PR title:** `docs(adr): enrollment at the delay-tolerant door and how standing accrues (ADR-0038, proposed)`

> **Provenance.** Two High findings, both *Reproduced* at `791db58`
> (`audit-repro-results.txt`): three never-seen keys each paid 4.99 to one receiver
> over a bundle and every record was admitted — the −20 floor of ADR-0018 is per
> *key* and keys are free (RRN-A-016); and four bundles of ten one-centi self-sends
> gave each key a raw composite of 2.748, after which one unanchored key's vouches
> made the three throwaway keys "established", ending bootstrap grace and seating
> them as the whole electorate and jury pool (RRN-A-017). The audit's verdict:
> "This needs a decision record, not a patch: *who may go into debt*", and several
> of the fixes change ADR-0009's locked formula, so they need a new ADR.

## Goal

A Proposed ADR-0038 on a draft PR that answers, concretely and with a
recommendation per question, every question below; names its interactions with
ADR-0006, 0009, 0014, 0015, 0018, 0020, 0021, 0022, 0028, 0032, 0035, 0037; and is
precise enough that SEC.4 and SEC.5 implement it without a design choice left open.

## Pre-decisions (maintainer-recorded; implement as written)

1. **One ADR, two halves.** Title: `0038 — Enrollment: who may go into debt and
   whose activity earns standing`. Status `Proposed`, today's date. MADR sections
   per `docs/adr/template.md`; Decision split into **Part A — Enrollment** (§1–§6)
   and **Part B — Standing accrual** (§7–§12), numbered so SEC.4/SEC.5 can cite
   `ADR-0038 §n`. Each § states the rule, then a short "Why".
2. **Write the recommended option as the Decision** and every other option under
   *Alternatives Considered* with its one-line rejection. Add a "**Ratification
   questions**" block right under Status listing Q1–Q11 (below) with the
   recommended answer, so the maintainer can strike one and the session re-plans.
3. **Append-only discipline.** Do not edit any earlier ADR's body. Append to each
   of ADR-0009, 0014, 0015, 0018, 0022 a final section `## Amended by ADR-0038
   (Proposed, <date>)` of two to five lines naming exactly which sentence/rule
   ADR-0038 changes (listed under each question). Add the index row in
   `docs/adr/README.md` with status `Proposed`.
4. **No implementation detail beyond what the rule needs.** Name the record kind,
   its fields, the constants, the refusal slug and the error names (SEC.4/SEC.5
   reference them); do not specify function bodies.
5. **No audit Update paragraph** — this PR closes no finding. The PR body cites
   RRN-A-016 and RRN-A-017 and says SEC.4/SEC.5 (by behavior, not id) follow.
6. **Neutral voice.** No model or assistant names anywhere in the ADR or notes.

## Needs maintainer decision

The whole ADR. For each question: the options, the recommendation, and what the
ADR text must say. Line hints are as of `791db58`.

**Q1 — What "enrolled" means.** (a) *Paired device* — `paired_mobiles.json`
(`rrn-station/src/paired.rs`) is local, unsigned and off the log; replay and
replicas cannot derive it, and `unpair` would silently change someone's credit.
(b) *Vouch chain* — founder, or vouched by an enrolled member: no new record, but
any enrolled member enrolls unlimited keys for free, so the floor is per key again.
(c) **Recommended: a station-signed enrollment record** appended by the writer
at the in-person ceremony the operator already performs — `pair_confirm`
("the operator has compared the code in person and vouches for the pair",
`core.rs:6662`) — and by an explicit `station enroll <address>` for a member who
never pairs (paper-first, radio-only). Kind `rrn.member.enrollment`, defined in
`rrn-ledger` (the crate that already owns and pins every station-signed credit
record): `{ member: Address, action: "enroll"|"revoke", basis:
"founder"|"pairing"|"operator", recorded_at: i64 }`; `revoke` always carries
`operator`. Derived on replay, **pinned to the community station key, skip never
halt** (as settlements are). The station's own identity is enrolled by derivation;
the effective charter's founders are enrolled with basis `founder` when the
genesis charter publishes. Unpairing is not revocation; revocation is
`station enroll --revoke` only. The record is station-only — never DTN-routable.

**Q2 — Which doors it gates.** **Recommended:** the debit rule is enforced inside
`rrn-ledger`'s `Engine` (`check_debt_floor`, `engine.rs:74-92`, reached from
`submit_proposal`, `submit_confirmation`, `submit_certificate_request`), so every
door gets it by construction: DTN bundle ingest over all carriers (operator-socket
`bundle_submit`, paper ingest which calls it, channel courier `bundle_submit`,
Reticulum/SMS `Command::IngestBundle` — all via `ingest_bundle` →
`route_dtn_record`, `core.rs:4381`, `:4599`), the paired channel, and the
operator socket. Door-level checks only for non-ledger kinds (Q3). **Replica
pull is not an admission door** (ADR-0020 Clarification: a writer never pulls, a
replica never admits); replicas re-derive and never re-enforce (ADR-0018), and
because enrollment records are writer-pinned a replica's enrolled set reads empty,
like its balances — state it.

**Q3 — What a never-enrolled key may still do.** **Recommended:** receive
payments and confirm proposals that credit it; spend what it holds (floor 0, Q4),
including confirming a payment request within that; raise and answer disputes on
its own transactions (fail-open protections are for whoever was paid); return a
certificate; request a certificate only against positive settled headroom. It may
**not**: go below zero; land an `rrn.net.binding`/`rrn.net.sms_binding` (refused
`not-enrolled`); earn standing (Q6); anchor anyone (Q8). Governance is already
gated by the electorate. Marketplace writes are channel-only (paired ⇒ enrolled).

**Q4 — How the floor binds a person, not a key.** (a) **Recommended:** the
configured floor applies per **enrolled identity**; an unenrolled key's floor is
`UNENROLLED_FLOOR_CENTI = 0`, a protocol constant (not configurable), computed as
`max(0, debt_floor_centi)`. The enrollment ceremony is the person-binding: one
in-person check per enrollment. Refusal: `rrn_ledger::Error::NotEnrolled {
projected_centi }` → new slug **`not-enrolled`** (wire addition; RPC message
"not enrolled in this community: you can spend only what you hold"). A key
replacement (lost phone, no recovery) is revoke + enroll; the old key's debt stays
on it (ADR-0018 exit-with-debt residual). (b) Sponsor liability (a voucher carries
its vouchee's debt) — new accounting, punishes honest vouchers, defer. (c)
Reputation-scaled floors (ADR-0018 §5) — the input is the thing being attacked.
Residual to record: an operator can enroll one person twice; social control only.

**Q5 — Self-sends.** **Recommended:** refused at the engine front door
(`Error::SelfPayment`, slug `rejected`), and a self-send already on a log earns
nothing on replay. Alternative "admit but never score" — a self-send has no
economic meaning, and refusing is legible.

**Q6 — Unenrolled accrual.** **Recommended:** an event counts only if **every
party it names is enrolled at the event's admission position** — a trade and its
confirmation at the confirmation's admission seq (`AdmissionTimes`,
`rrn-ledger/src/state.rs:333`); a vouch at its own seq (voucher and subject). A
confirmation is credited only once its transaction **settles**. Alternatives:
enrolled at the prefix end (revocation retroactively strips honest counterparties;
farm-then-enroll credits retroactively); own enrollment only (throwaway
counterparties still farm the enrolled party). History before an identity's
enrollment never counts — including on logs that predate this ADR.

**Q7 — The velocity limit becomes enforcing.** **Recommended:** the scorer
**credits** at most `VELOCITY_CAP_PER_WEEK` (0.5) per dimension per trailing 7 days
— with `EVENT_INCREMENT` 0.5, one credited event per dimension per week; excess
eligible events are not credited (but still mark activity for decay). ADR-0009's
"flag, never punish" argument is about *penalties* (griefable); a cap on credit
cannot be pushed at anyone. Event times must be ones a forger cannot back-date and
a portable replay preserves: trades and confirmations at the station-signed
`settled_at`; vouches at `issued_at`, with a **new plausibility bound** at the
vouch front doors (channel `submit_vouch`, operator `vouch`):
`|issued_at − now| ≤ CLOCK_SKEW_TOLERANCE_SECS` (vouches are live-only). Not
`created_at`: portability's scratch replay re-stamps it (`portability.rs:236-246`).
Rejected: keep flagging; calendar-week buckets (boundary doubling).

**Q8 — Voucher anchoring.** (a) Keep raw ≥ 2.0, add "voucher enrolled" — a
patient enrolled pair still self-anchors (ADR-0009's named cost). (b)
**Recommended: a chain of trust from genesis** — the anchored set is the least
fixed point from the roots (identities whose current enrollment has basis
`founder`), adding a subject when an anchored, enrolled voucher whose raw
composite is ≥ `ANCHOR_VOUCHER_MIN_COMPOSITE` vouched for it within the prefix.
This is the variant ADR-0009's 2026-07-27 amendment recorded as the direction. A
root is anchored by definition but anchors others only once its own raw ≥ 2.0. (c)
k distinct anchored vouchers — stronger, slows honest onboarding; defer. **Also
recommended:** recuse a party's **vouchees** as well as its vouchers from a jury
(ADR-0014 §2; soft tier, relaxes with the voucher tier).

**Q9 — The ADR-0015 interaction.** **Recommended:** the grace predicate and
threshold (3) are unchanged in form; *established* now means enrolled at the
prefix ∧ anchored (Q8) ∧ effective composite ≥ 2.0. Under Q7 nobody is established
in under eight weeks, so every community spends at least that long in grace and the
founders' grace power lasts correspondingly — disclose it. Correct "adds no sybil
surface": seating founders adds none, but grace *ending* was manipulable until this
ADR. The Tier-2 grace allowance is unchanged.

**Q10 — Existing logs.** **Recommended:** a writer at startup appends `founder`
enrollments for the effective charter's founders and `pairing` enrollments for
every paired address lacking one (idempotent). No retroactive standing (Q6).

**Q11 — Wire impact.** New station-signed kind `rrn.member.enrollment` (rrn-ledger
fixture; no device signs or verifies it, so no mobile copy and no SEC.M ticket);
new slug `not-enrolled` (`RefusalReason` + `docs/spec/dtn-bundles.md` §3; older
receipt decoders reject unknown slugs — the phone shows no receipts, `rrn wallet`
and the FFI rebuild from this repo); new error variants (reason slugs per
ADR-0037 §1 once `rrn-reason` exists); operator-socket `enroll`,
`enroll_revoke`, `list_enrolled`.

## Read first

`docs/security/audit-2026-10.md` RRN-A-016/017 (269-350) and RRN-A-007 status
(1016+); ADR-0006 Decision; ADR-0009 (velocity, anchoring + 2026-07-27
amendment); ADR-0014 §2, §5; ADR-0015 §1–§2, Consequences; ADR-0018 Decision and
Consequences; ADR-0020 Decision + Clarification; ADR-0021 §1, §4; ADR-0022 §3–§5;
ADR-0028 Decision 5; ADR-0032 §1, §2, §5; ADR-0035 §5; ADR-0037 §1. Code:
`engine.rs:74-92,171-254,268-336,352-430`; `credit.rs:1-30`;
`state.rs:326-410,480-560`; `reputation/src/context.rs` (all), `sybil.rs:1-60`,
`snapshot.rs:72-98`; `dispute/src/sortition.rs:122-205`; `core.rs:4599-4720,
5762-5800, 6662-6686`; `paired.rs:1-15`; `portability.rs:218-290`. Recent ADRs
for voice: 0028, 0037.

## Design (implement exactly)

### Step 1 — Draft ADR-0038
Context (≈40 lines): the two reproductions; the three doors and the permissionless
DTN door; why pairing is not log-derived; what ADR-0009/0015/0018 each assumed.
Decision Part A §1 record + derivation, §2 doors, §3 unenrolled capabilities, §4
floor, §5 revocation (floor 0 from the revocation onward; outstanding certificates
still honored — ADR-0021 escrow; excluded from the established set), §6 existing
logs. Part B §7 self-sends, §8 event eligibility, §9 event times + vouch bound, §10
velocity cap, §11 chain-of-trust anchoring + vouchee recusal, §12 grace. Then an
**Interactions** subsection, one line per ADR: 0006 (pairing becomes the enrollment
ceremony; still no custody), 0009 (superseded: velocity flag → cap, raw anchoring →
chain, event eligibility and times; weights, bands, decay, increment unchanged),
0014 (vouchee recusal), 0015 (Q9), 0018 (floor per enrolled identity; the "−20
per departing member" worst case now holds per person), 0020 (carriage stays
permissionless, admission becomes identity-aware; replicas), 0021 (issuance uses
the identity floor; revocation does not void escrow), 0022 (event times; vouch
bound), 0028 (CLI wallet pairs → enrolled; never-paired wallet → `station
enroll`), 0032 (portable histories must carry the enrollment records and the
anchor chain; a foreign member is unenrolled here, consistent with §5), 0035
(enrollment pin becomes lineage-aware with the other station-signed kinds), 0037
(new reason slugs). Consequences: honest onboarding cost (pair or be enrolled;
eight weeks to establish), operator becomes the enrollment authority (same trust
as pairing and floor config), residuals (Q4). Alternatives: every rejected option.

### Step 2 — Amendment notes and index
Per pre-decision 3. ADR-0009: velocity sentence, anchoring voucher rule, attestation
inputs. ADR-0014: §2 recusal. ADR-0015: "adds no sybil surface", *established*.
ADR-0018: floor applies to enrolled identities. ADR-0022: scoring event times and
the vouch `issued_at` bound.

### Step 3 — Draft PR and STOP
Open as **draft**; body lists Q1–Q11 with recommendations, the wire summary (Q11),
and "ratification needed before the enrollment-gate and standing-accrual changes start" (no ticket ids in the PR body). Note the docs-site ADR index
needs regeneration after ratification. Do not flip the status yourself.

## Tests (must exist and pass)

None (docs-only). `cargo build --workspace` unaffected; markdown links resolve.

## Docs

The ADR, the five amendment notes, the README index row. Nothing else — threat
model, runbook, spec and audit Updates belong to SEC.4/SEC.5.

## Acceptance

- `git diff main --stat` touches only `docs/adr/`.
- Both grep gates (PROCESS.md, plus `SEC\.M?[0-9]+`) clean; no model names.
- Every question Q1–Q11 appears in the ADR with a decision and its alternatives;
  every ADR listed in Goal is named in Interactions.
- PR is a draft; status reads `Proposed`.

## Out of scope

Any code (SEC.4, SEC.5); contract-charge floor and what the floor reads (SEC.6);
member-writable field bounds (SEC.20); the jury seed/preview problem (RRN-A-002,
open since August); the threat-model rewrite of the Sybil section (SEC.5/SEC.26).

## Reviewer prompt must include

1. Each of Q1–Q11 has one Decision and named alternatives; no option is left
   ambiguous for SEC.4/SEC.5 (kind name, fields, constants, slug, error names).
2. The derivation is log-only and station-pinned (skip, never halt); nothing
   depends on `paired_mobiles.json` at replay time; the replica consequence is stated.
3. Event times in Part B never include `created_at` or an unbounded party timestamp.
4. No earlier ADR body was edited — only appended `Amended by ADR-0038` sections.
5. The interactions list covers ADR-0006, 0009, 0014, 0015, 0018, 0020, 0021,
   0022, 0028, 0032, 0035, 0037; no model names; PR opened as draft.
