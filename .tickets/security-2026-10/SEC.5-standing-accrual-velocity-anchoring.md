# SEC.5 — Standing accrual: no self-sends, no unenrolled accrual, an enforced velocity limit, anchored vouchers only

**Repo:** station
**Fixes:** RRN-A-017 (High).
**Crates / paths:** `rrn-ledger` (`engine.rs`, `lib.rs`), `rrn-identity`
(`vouch.rs`), `rrn-reputation` (`context.rs`, `sybil.rs`, `snapshot.rs`,
`staking.rs`, `portability.rs`, new `testutil.rs`, `Cargo.toml`, `tests/`),
`rrn-dispute` (`sortition.rs`, `equivocation.rs`), `rrn-station` (`core.rs`), test
helpers in `rrn-governance` and `rrn-dispute`.
**Depends on:** SEC.3 merged **with ADR-0038 Accepted**, and SEC.4 merged (this
ticket reads `LedgerSnapshot::is_enrolled_at` / `enrolled()` and
`EnrollmentBasis`). Written against ADR-0038 Part B as recommended (Q5–Q9). **If
ADR-0038 was ratified differently on any of Q5–Q9, STOP and re-plan.**
**Branch:** `fix/standing-accrual`
**PR title:** `fix(reputation): standing accrues only from enrolled counterparties, at a capped rate, anchored from genesis`

> **Provenance.** *Reproduced* at `791db58` (`audit_repro_standing_manufactured_with_self_sends`,
> `audit-repro-tests.rs:278-345`): four bundles of ten one-centi self-sends and
> self-confirmations were all admitted; once settled each key read raw composite
> 2.748 (trade 5.0, attestation ≈5.0); one key's vouches then made the three others
> "established", `established_members` returned exactly the three throwaway keys,
> and `in_grace` was false — founders out of the electorate and jury pool. Causes:
> self-sends are admitted and scored (`context.rs:202-221`), unenrolled keys accrue,
> the ADR-0009 velocity limit is a log line (`snapshot.rs:84-94`), and anchoring
> judges the voucher's *raw* composite (`context.rs:427-438`).

## Goal

A self-payment is refused at every door and earns nothing if already logged; an
event earns standing only when every party it names was enrolled when it was
admitted; a confirmation is credited only once it settles; each dimension credits
at most one event per trailing week; anchoring is a chain of trust from the
founders; *established* requires current enrollment; a party's vouchees are
recused from its jury. The RRN-A-017 attack leaves grace in force.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Self-payment (ADR-0038 §7).** `submit_proposal` (`engine.rs:171`), right after
   the `SenderMismatch` check: `p.sender == p.receiver` → new `Error::SelfPayment`,
   Display `"a payment to yourself is not a transaction"`. Explicit
   `LE::SelfPayment => RefusalReason::Rejected` arm in `map_refusal` (no new slug).
2. **Event eligibility (§8)**, in `ScoringContext::new`'s ledger loop
   (`context.rs:202-238`), using the prefix ledger: for each `Settled` state with
   `sender != receiver` and `cseq = ledger.admission(id)?.confirmation_seq?`, when
   `is_enrolled_at(sender, cseq) && is_enrolled_at(receiver, cseq)`: one trade event
   at `settled_at` for each party and one attestation event at `settled_at` for the
   confirmer. `Confirmed` (unsettled) and self-send states credit nothing. Upheld-dispute
   and equivocation penalties are unchanged (no enrollment condition). Vouches
   (`:252`): voucher ≠ subject and both enrolled at `entry.seq` → attestation event at
   `issued_at`. `VouchRef` gains `seq: u64` and `voucher_enrolled: bool` (voucher
   enrolled at `entry.seq`).
3. **Velocity cap (§10).** `sybil.rs`: `pub const VELOCITY_WINDOW_SECS: i64 = 7 * 86_400;`
   and `pub const CREDITED_EVENTS_PER_WINDOW: u32 = 1;` (a unit test asserts
   `CREDITED_EVENTS_PER_WINDOW as f32 * EVENT_INCREMENT == VELOCITY_CAP_PER_WEEK`).
   `DimensionTally` keeps eligible event times; `score(at)` sorts those `<= at`
   ascending and credits greedily: an event is credited iff fewer than
   `CREDITED_EVENTS_PER_WINDOW` credited events lie in `(t − WINDOW, t]`. `earned =
   min(EVENT_INCREMENT × credited, DIMENSION_MAX)`; `last_activity` is the latest
   eligible event (credited or not); penalties and decay unchanged. Result must not
   depend on insertion order. `check_velocity` and its log line stay (operator
   signal); rewrite the "Flag, do not punish" module docs: credit is capped,
   penalties are never automatic.
4. **Vouch `issued_at` bound (§9).** `channel_submit_vouch` (`core.rs:5860`) and
   `m_vouch` (`core.rs:1634`) refuse `INVALID_PARAMS` "the vouch's issued_at must be
   within 5 minutes of the station clock" when `|issued_at − now| >
   CLOCK_SKEW_TOLERANCE_SECS`. Add `rrn_identity::vouch::create_vouch_at(...,
   issued_at)`; `create_vouch` delegates with its clock; `m_vouch` passes
   `self.clock.now()`.
5. **Chain-of-trust anchoring (§11).** Roots at a prefix: identities whose current
   enrollment basis is `Founder` (`ledger.enrolled()`). `ScoringContext` gains
   `enrolled_now: HashSet<Address>` (enrolled at the prefix end) and a memo
   `anchored: RefCell<HashMap<i64, Rc<HashSet<Address>>>>`. `anchored_set(t)` is
   the least fixed point: start from roots ∩ `enrolled_now`; repeatedly add a subject
   with a vouch ref where `issued_at <= t`, voucher ≠ subject, `voucher_enrolled`,
   voucher ∈ set ∩ `enrolled_now`, and `score_raw(voucher, t).composite() >=
   ANCHOR_VOUCHER_MIN_COMPOSITE`; stop when nothing is added. `is_anchored` =
   membership; `anchoring_voucher` = `None` for a root, else the first such ref in
   log order. `score()`/`anchored_profile` unchanged.
6. **Established (§12).** `established_members` / `established_member_count`
   (`context.rs:454-470`) also require `enrolled_now`. `grace_electorate`, the
   threshold, and `staking.rs` wrappers keep their signatures.
7. **Vouchee recusal (ADR-0038 §11, ADR-0014 §2).** `sortition.rs`: `pub fn
   vouchees_of_until(db, voucher, until_seq) -> Result<HashSet<Address>>` (subjects
   of vouches the address signed, prefix-bounded like `vouchers_of_until`, `:142`).
   `eligible_pool` (`:185-205`) adds both parties' vouchees to the **soft** set;
   `equivocation.rs:545` adds the subject's vouchees to its soft set. Hard recusal
   unchanged; the soft tier still relaxes as one.
8. **Portability (ADR-0032 §1 interaction).** `exportable_entries`
   (`portability.rs:274`) follows the whole chain: repeat `anchoring_voucher` from the
   subject until `None`, with a visited set, adding `entries_concerning` for each link;
   then adds every station-signed `rrn.member.enrollment` record naming any address
   that is a party, voucher or subject in the selected entries (new `concerns` arm,
   signer == station). The scratch replay already pins the exporter's key.
9. **The equivalence oracle retires.** `crates/rrn-reputation/tests/scoring_context_equivalence.rs`
   proves the context bit-identical to the pre-ADR-0038 formula, which this ticket
   changes on purpose — delete it and add `tests/scoring_rules.rs` (below). Say so in
   the PR body, without ticket ids.
10. **One shared test helper.** New `rrn-reputation/src/testutil.rs`,
    `#[cfg(any(test, feature = "test-util"))]`, feature `test-util = []`, enabled
    from the dev-dependencies of `rrn-governance`, `rrn-dispute`, `rrn-station`:
    `enroll(db, station, &Address, EnrollmentBasis, at)`, `settle_trade(db, station,
    from, to, nonce, settled_at)` (proposal + confirmation + station-signed
    settlement), `vouch(db, voucher, &Address, at)`, and `establish_members(db,
    station, n, at) -> Vec<Keypair>` — `n >= 2` and `at >= 11 * WEEK` asserted; each
    enrolled `Founder` at `at − 11 WEEK`; ten weekly ring trades `i → (i+1) % n` at
    `at − (10 − w) WEEK`. Replace the copies: `rrn-governance/src/{proposal.rs:1137,
    vote.rs:487, tally.rs:428, lifecycle.rs:174}`, `rrn-governance/tests/it/emergency_governance.rs:1426`,
    `rrn-reputation/src/staking.rs:376,579`, `rrn-dispute/tests/it/{jury.rs:117,
    equivocation.rs:138}`, `rrn-station/src/core.rs:11205` (`gov_established_members`).
    Move a caller's instant forward rather than weakening an assertion; re-derive any
    draw-order expectation that depended on exact weights, and say which in the PR.

## Read first

ADR-0038 Part B (all) and §1 (record); ADR-0009 (composite, velocity, anchoring +
amendment); ADR-0014 §2; ADR-0015 §1–§2; ADR-0032 §1–§2. `context.rs` (all, 561
lines); `sybil.rs:1-60, 103-160, 200-262`; `snapshot.rs:56-98`; `staking.rs:54-210,
266`; `portability.rs:140-370`; `sortition.rs:122-280`; `equivocation.rs:530-560`;
`engine.rs:171-200`; `state.rs:1020-1045` (`admission`) and SEC.4's enrollment
accessors; `core.rs:1634-1651, 5856-5890, 6813`; `vouch.rs:100-135`. Repro:
`audit-repro-tests.rs:278-345`; results lines 18-21.

## Design (implement exactly)

### Step 1 — self-payment
Pre-decision 1. Check: `cargo test -p rrn-ledger`; fix any existing test that used a
self-send as a convenience (use two keys).

### Step 2 — testutil first
Pre-decision 10, written against the *new* rules so the later steps' tests have
helpers. Check: `cargo build -p rrn-reputation --features test-util`.

### Step 3 — eligibility, velocity, established
Pre-decisions 2, 3, 6 in `context.rs`/`sybil.rs`/`snapshot.rs`. Check:
`cargo test -p rrn-reputation`.

### Step 4 — anchoring and portability
Pre-decisions 5, 8. Check: portability round-trip tests green.

### Step 5 — vouch bound, recusal, helper migration
Pre-decisions 4, 7, 10 (migration). Check: `cargo test -p rrn-governance -p rrn-dispute`.

### Step 6 — regression tests, docs, full gate, demos.

## Tests (must exist and pass)

- **`core::tests::manufactured_standing_does_not_end_grace`** — the repro ported,
  with M and the three keys **enrolled** (the strongest case): every self-send
  proposal is `Refused { Rejected }` and its confirmation `Refused { NotProposed }`;
  then the same triples are raw-appended (bypassing the engine) and settled, and
  each key's raw composite is `0.0`; after M's vouches `established_members` is
  empty and `in_grace` is true. **Fails on `main`.**
- `engine::tests::a_self_payment_is_refused`; `core::tests::a_self_payment_over_dtn_is_rejected`.
- `context::tests::self_sends_on_the_log_earn_nothing`.
- `context::tests::an_unenrolled_party_earns_nothing_for_either_side` — and a later
  enrollment does not credit earlier events.
- `context::tests::a_confirmation_is_credited_only_once_settled`.
- `context::tests::one_event_per_dimension_per_week` — ten trades in one day give
  trade 0.5; ten spaced exactly a week give 5.0; spaced 7 days − 1 s give 2.5.
- `context::tests::an_established_but_unanchored_voucher_cannot_anchor` — two enrolled
  non-roots at raw ≥ 2.0 vouching each other stay unanchored; a vouch from an
  established root anchors one, which then anchors the other (two-link chain).
- `context::tests::a_root_anchors_only_once_established`;
  `context::tests::a_revoked_voucher_stops_anchoring`;
  `context::tests::established_requires_current_enrollment`.
- `staking::tests::in_grace_until_three_enrolled_anchored_members_establish` (rewrite
  of `in_grace_until_the_threshold_is_reached` on the helper).
- `sortition::tests::a_partys_vouchees_are_recused_softly` — excluded; readmitted when
  the strict pool cannot seat three.
- `core::tests::a_vouch_with_a_stale_issued_at_is_refused` — channel and operator;
  within skew admitted.
- `portability::tests::export_carries_enrollments_and_the_anchor_chain` — two-link
  chain verifies to the exporter's profile; withholding a link yields the capped profile.
- `tests/scoring_rules.rs` (proptest, env-honoring `cases(n)` helper as in
  `rrn-ledger/tests/it/cert_backed_spends.rs:40`, default 64): per-dimension credited
  events never exceed one per window; profile independent of event insertion order;
  any log of self-sends and unenrolled-party events scores zero.
- `sybil::tests::credited_events_per_window_matches_the_cap`.

## Docs

- `docs/threat-model.md` "Sybil clusters and manufactured standing" (≈2200-2235):
  replace the velocity bullet's "Violations are logged … never auto-punish" with:
  "The scorer credits at most one event per dimension per trailing week (ADR-0038),
  so standing takes at least eight weeks of activity with enrolled counterparties;
  nothing is penalized automatically." Replace the anchoring bullet and the "patient
  pair" residual: anchoring is a chain of trust from the founders; a colluding pair
  of enrolled members no longer anchors itself. New *Residual:* "a founder (or an
  operator who enrolls a key as a founder) is a root of trust"; "a corrupt
  established member can still anchor others — each anchor still needs eight weeks
  of capped, enrolled activity". Fix ≈2084, ≈2324 ("roughly ten weeks … anchor any
  number") and ≈549 to match. Add "self-payments are refused" to the ledger section.
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-017 —
  all four causes fixed plus vouchee recusal; jury-seed preview (RRN-A-002) remains open.
- `docs/adr/0015-electorate-bootstrap-grace.md`: nothing new (SEC.3 appended the note).

- **Added 2026-10-12 (maintainer decision during SEC.4):** this ticket owns ADR-0038 §12's
  runbook obligation — re-describe or retire `docs/community-setup.md` Part 3 Option A (solo
  bootstrap: the station as sole founder). Under §12 a station-only community never leaves
  grace (the station is never a root, anchored or established) and keeps an operator-only
  grace electorate indefinitely; the runbook must say so or drop the option.

## Acceptance

- Full gate green; the RRN-A-017 regression **fails on `main`** and passes here.
- `scripts/test-deep.sh -p rrn-reputation` green (1024 cases).
- `git grep -n "fn earn_raw_standing\|fn gov_established_members" crates` returns nothing.
- `scoring_context_equivalence.rs` is gone; `scoring_rules.rs` exists.
- All four demo scripts green. PR body: ADR-0038 §§7–12 implemented, pre-decisions as
  resolutions, the retired oracle, any re-derived draw expectations.

## Out of scope

Enrollment record, floor and doors — SEC.4 (merged). The jury seed/preview
(RRN-A-002). Tier-weighted trade events and the dormant dimensions (ADR-0009, later
phases). Federation-side recognized standing beyond keeping `verify_history`
consistent (Phase 3, ADR-0032). Any mobile change.

## Reviewer prompt must include

1. No scoring path reads `created_at`, `confirmed_at`, or an unbounded party timestamp;
   trade/confirmation events use `settled_at`, vouches `issued_at` (now bounded at the door).
2. The velocity credit is a pure function of the sorted event times (order-independent)
   and never exceeds one per window per dimension; penalties untouched.
3. Enrollment is checked at the event's admission seq for eligibility and at the
   prefix end for established/anchoring, both from the prefix ledger (position-bounded).
4. `anchored_set` is a monotone fixed point that terminates, starts only from
   currently enrolled `Founder` roots, and requires each voucher to be anchored,
   enrolled, and raw ≥ 2.0.
5. Every former standing-helper copy uses `testutil`; no assertion weakened; recusal
   adds vouchees only to the soft tier; no ticket or finding id in source.
