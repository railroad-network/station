# SEC.18 — Linear governance derivation; governance edge cases

**Repo:** station
**Fixes:** RRN-A-035 (Medium), RRN-A-043 (Low).
**Crates / paths:** `rrn-governance` (new `src/derive.rs`; `proposal.rs`, `tally.rs`,
`statute.rs`, `lifecycle.rs`, `vote.rs`, `emergency.rs`, `charter.rs`; new
`tests/it/governance_state_equivalence.rs`), `rrn-station` (`core.rs`, `governance_view.rs`,
`rpc.rs`), `rrn-cli` (`main.rs`), ADR-0023 / ADR-0027 (dated Clarifications), ADR-0015
(**draft only**), `docs/threat-model.md`, `docs/security/audit-2026-10.md`.
**Depends on:** SEC.17 merged (the oracle encodes its semantics: thresholds from
`charter_at(open_seq)`, frozen concluded outcomes, cosign-after-close refused).
**Needs maintainer decision:** yes — one item (the three-member deadlock, ADR-0015).
Everything else is pre-decided. No wire, fixture or refusal-slug change; additive JSON on
the operator-only `governance_charter_sign` result.
**Branch:** `fix/linear-governance-derivation`
**PR title:** `fix(governance): derive governance state in one pass and close the emergency and charter-signing edge cases`

> **Provenance.** Traced by reading at `791db58`. Every eligibility check builds a fresh
> scoring context (`is_eligible_asof` → `ScoringContext::new`, 2–3 log passes;
> `proposal.rs:448-460`), once per author, co-signer and voter; `all_proposals`
> (`:595-641`) does one per proposal and scans the log for each window
> (`window_and_seq_of`); every `tally` re-resolves the effective charter, which lists all
> proposals (`tally.rs:103-170`); `enact_due` (`lifecycle.rs:34-66`) tallies every
> unimplemented proposal, failed or never co-signed, every hour. Cost per sweep and per
> phone `governance_proposals` read is ~P² log replays on the one core thread, and nothing
> bounds P. RRN-A-043 lists four edge cases, verified below against ADR-0015 §3, the
> ADR-0023 2026-09-09 Clarification (i), and ADR-0027 D1/D3.

## Goal

1. One request derives governance state with **one** log pass plus **one scoring context
   per distinct electorate pin it touches**, lazily — linear in proposals, bit-identical to
   the per-proposal derivation (equivalence proptest). The writer additionally keeps an
   in-memory memo of concluded proposals, so a sweep or view touches only open ones.
2. An author may hold at most 5 open proposals at once.
3. The charter freeze holds from the activation instant inclusive.
4. A declaration whose electorate shrank while it gathered activates on the next co-sign
   that reaches the lowered threshold (ADR-0027 D1 as written).
5. `governance_charter_sign` signs only a canonical, valid genesis charter naming this
   station as founder, and shows what it signed.
6. (After ratification only) three established members can publish.

## Pre-decisions (maintainer-recorded; implement as written)

1. **`rrn_governance::derive::GovernanceState`** — a per-request stack value, `!Sync`
   (`RefCell` memos), built and dropped on one thread, like `ScoringContext`
   (`rrn-reputation/src/context.rs:134`). `GovernanceState::derive(db, station)` does:
   - **One** `log.iter_from(1)` pass, dispatched on `decode_kinded`
     (`rrn-crypto/src/serialize.rs:130`), collecting: proposals `(seq, signer, Proposal)`;
     the first station-pinned `ProposalWindow` per proposal with its seq; proposal cosigns
     and votes `(seq, signer, record)`; the first station-pinned `ProposalImplemented` per
     proposal with its seq; founder-charter candidates (same selection as `founder_charter`).
     `emergency_timeline` is called **once**.
   - **Lazy pin memo** `HashMap<(u64 /*pin seq*/, i64 /*pin time*/), Electorate { in_grace:
     bool, members: HashSet<Address> }>`, each built from one `ScoringContext::new(db,
     station, seq).grace_electorate(founders, time)`; the context is dropped after. Eligibility
     at a pin is `members.contains(addr)` — identical to `is_eligible_asof` (an address
     outside `known` scores empty) — and the co-sign threshold is the
     `effective_cosign_threshold` formula on `members.len()`/`in_grace`. Pins: a proposal's
     open `(open_time, open_seq)`; for an emergency-governed proposal its activation pin.
   - Methods answer everything the old functions did: `proposals()`, `records(id)`,
     `cosign_threshold(id)`, `phase(id, now)`, `votes(id)`, `tally(id, now)`,
     `charter_timeline()`, `charter_at(seq)`, `effective_charter()`,
     `enacted_statutes(now)`, `due_for_enactment(now)`, and `pins_built() -> usize`
     (observability + the linearity test).
   - The public functions keep their signatures and become one-derive wrappers: `tally`,
     `all_proposals`, `proposal_records`, `effective_cosign_threshold`, `votes`,
     `enacted_statutes`, `effective_charter(_hash)`, `charter_timeline`, `charter_at`,
     `enact_due`. Because pins are lazy, a wrapper for one proposal pays for that
     proposal's pins only (plus enacted amendments' pins when it needs the timeline).
   - Optional, allowed: a `ScoringContext` constructor that takes a pre-derived whole-log
     `LedgerSnapshot` so all pins share it; if added, extend
     `rrn-reputation/tests/scoring_context_equivalence.rs` to cover it.
2. **Equivalence oracle.** `tests/it/governance_state_equivalence.rs` (add `mod` to
   `tests/it/main.rs`) keeps the post-SEC.17 per-proposal implementation copied into
   `mod reference`, rewritten only to call public APIs
   (`rrn_reputation::staking::{grace_electorate_asof, in_grace_asof}`,
   `ReputationScorer::score_at_position`) — it must not call `derive`. Generated plans:
   4–8 members (some established via settlements+vouches, some not), 1–3 founders; statute,
   admin-rule, emergency and amendment proposals (incl. bad lineage, changed founders,
   lowered/raised bars, zero delay); valid, duplicate, author-self, ineligible and
   raw-appended pre-open cosigns and votes; `enact_due` at random instants; forged
   non-station `ProposalWindow`/`ProposalImplemented`; junk entries; in some plans an
   emergency declaration that activates. At random `now`, assert equal for every proposal
   id on the log: `proposal_records` (proposal, cosigners, open seq/time), threshold,
   phase, every `VoteTally` field; plus `all_proposals` order, `enacted_statutes`,
   `charter_timeline`, `effective_charter`. Budget `cases(32)` (the `cases()` helper from
   `scoring_context_equivalence.rs:719`, which honors `PROPTEST_CASES`).
3. **Concluded memo (writer only, in memory).** `pub struct ConcludedMemo` in `derive.rs`:
   `ProposalId → Concluded { authorized: bool, published: bool, cosigners: Vec<Address>,
   tally: VoteTally }`. `GovernanceState::derive_with(db, station, now, &mut ConcludedMemo)`
   inserts an entry only when the admission instant `now.max(tail.created_at)` is past the
   proposal's `voting_ends_at` (after SEC.17, no cosign or vote can then be admitted for it,
   its pins are below the tail, and its governing charter epoch is fixed), and answers
   memoized proposals without pins. `Core` holds `governance_memo:
   RefCell<ConcludedMemo>` and passes it to `do_enact_governance` and the three read views
   **only when `self.role == StationRole::Writer`** (`core.rs:680`); a replica pulls ballots
   late, so it derives without it. Never persisted; empty after restart; one entry per
   concluded proposal. Append guards never use it. Document it as a cache in the doc comment.
4. **Sweep:** `enact_due` considers only `due_for_enactment(now)` — concluded, `now >=
   implementation_at`, not implemented, `Passed` — and calls `record_implementation` for
   those (its guards unchanged).
5. **Per-author open-proposal cap.** `pub const MAX_OPEN_PROPOSALS_PER_AUTHOR: usize = 5;`
   (`proposal.rs`). In `append_proposal`, before the emergency gates: count proposals on the
   log whose envelope signer is the author and whose station-pinned window attestation has
   `voting_ends_at >= open_time`; at 5 → new `ProposalError::TooManyOpenProposals { author:
   Address, open: usize, max: usize }`. Every kind counts. Front-door only — replay trusts
   the log (ADR-0022 §2), like the freeze. Over DTN it is `rejected` (`admit_gov_proposal`,
   `core.rs:5048-5077`); over the channel `INVALID_PARAMS` with the `Display` text.
6. **Freeze inclusive at the activation instant (bug; ADR-0023 Clarification).** Add
   `ActiveEmergency::freezes(&self, admitted_at, seq) -> bool` = `seq > activation_seq &&
   activation_instant <= admitted_at && admitted_at <= scheduled_expiry &&
   lapsed_at_seq.is_none_or(|l| seq < l)` and `pub fn freezing_emergency_at(db, admitted_at,
   seq, station)`. Use it at the three freeze sites: the `CharterAmendment` check in
   `append_proposal` (`proposal.rs:705-711` — keep `active` from `active_emergency_at` for the
   §1 measure bound and §3a compression), `check_charter_freeze` (`charter.rs:484`), and
   `is_emergency_active_now` (`emergency.rs:1299-1305`, which feeds `record_implementation`
   and the two `core.rs` guards). `governs` (`emergency.rs:695-700`) is **unchanged**, so
   compression, the electorate pin and replay are unchanged. Lapse front doors
   (`emergency.rs:1700`, `:1794`) are unchanged (a lapse in the activation second is refused
   `NotActive`; harmless, recorded as residual).
7. **Declaration dead-end (bug against ADR-0027 D1; Clarification records how).** In
   `try_activate` replace the `Some(cross) if cross == crossing_record_seq` test
   (`emergency.rs:1910`) with D1's own-pin rule: the record at `crossing_record_seq` is the
   first crossing iff (a) at its own pin `(act_time, act_seq)` the eligible signatures up to
   `tail_seq` reach `declaration_threshold(n, pct)`, and (b) no **earlier candidate** — the
   declaration at `decl_seq` and every earlier self-signed `EmergencyCosign` toward it, in
   log order — reached its threshold at **its** own pin `(c.created_at, c.seq)` (corrected 2026-12-08 in PR #104: `c.seq + 1` read the entry after the candidate, which the front door never saw), judged under the founder root in force at that position, counting
   signatures up to `c.seq`. If an earlier candidate did, the crossing is markerless → fail
   closed (D1b, unchanged). On the writer `created_at` is the station's own clamped admission
   clock (ADR-0027 D2), so (b) reproduces exactly what the front door saw. Replay
   (`derive_emergencies`) is unchanged.
8. **`governance_charter_sign` (`core.rs:3101-3121`) signs only what it can show.** After
   decoding: (i) `to_canonical_bytes(decoded) == body`, else "charter_body_hex is not the
   canonical encoding of a Charter" (kills unknown keys, so the bytes can never also carry a
   `kind` another record type would accept); (ii) `decoded.validate()` (SEC.17);
   (iii) `version == 1 && previous_hash.is_none()`, else "only a genesis Charter body can be
   founder-signed"; (iv) this station's address ∈ `founders`, else "this station is not a
   declared founder of that Charter"; (v) new optional param
   `GovCharterSignParams.expected_charter_hash: Option<String>` (`rpc.rs:1155`) — when present
   it must equal `decoded.hash()`. `GovCharterSignResult` (`rpc.rs:1162`) gains
   `charter_hash: String` and `charter: CharterView` (via SEC.17's `charter_view_of`). The
   CLI `charter-sign` (`main.rs:1388-1402`) gains `--expect-hash <hex>` and prints the
   rendered charter (`render_charter` on `charter`) and its hash above pubkey/signature.
   Operator-local RPC; mobile does not call it (its signing is SEC.M3 / RRN-M-014).
9. **No other behavior change.** `governs`, replay, the DTN slugs and every fixture stay as
   they are.

## Needs maintainer decision

**Three-member deadlock (ADR-0015 §3).** Outside grace the co-sign threshold is fixed at 3
and the author cannot co-sign, so with exactly three established members nothing publishes
— at the instant founders leave the electorate. ADR-0015 §3 says "outside grace the
configured threshold applies unchanged", so changing it changes a locked rule. Recommended:
(A) clamp at every size, `min(DEFAULT_COSIGN_THRESHOLD, |electorate at open| − 1)`.
Alternatives: (B) keep 3 and document the gap until a fourth member establishes; (C) a
governance-only grace threshold of 4 (rejected by ADR-0015 Alternatives). The session
appends this draft to ADR-0015 under `## Clarifications`, marks it "proposed — awaiting
ratification", opens the PR as a **draft** with everything else implemented, and **STOPS**:
"**<date> — the co-sign clamp applies outside grace.** §3 clamps the co-sign threshold to
`min(threshold, |electorate| − 1)` during grace so no community is deadlocked by a bar it
cannot clear. The same deadlock exists at exactly three established members just outside
grace: the author cannot co-sign and only two others exist, while the founders have just
left the electorate. The clamp therefore applies at every electorate size. At three
established members a proposal publishes with the other two; at four or more the
configured threshold applies unchanged." On ratification: change
`effective_cosign_threshold` (`proposal.rs:411-423`) and the `derive.rs` formula, update
`reference`, add `three_established_members_publish_with_two_cosigners`, mark ready.

## Read first

- PROCESS.md; this folder's README (decision stop rule); SEC.17's merged diff.
- ADR-0015 §3, §5; ADR-0022 Decision 5–6; ADR-0023 §3b and Clarification 2026-09-09 (i)
  (`docs/adr/0023-emergency-governance-modes.md:896-910`); ADR-0027 D1, D1b, D3 (`80-218`).
- `rrn-reputation/src/context.rs` module doc + `new` (`166`), `grace_electorate` (`472`);
  `staking.rs:165-208`; `tests/scoring_context_equivalence.rs` (pattern, `cases()` `719`).
- `rrn-governance`: `proposal.rs` (`411-460`, `472-811`), `vote.rs` `votes` (`127-195`),
  `tally.rs`, `statute.rs`, `lifecycle.rs`, `emergency.rs` `governs`/`is_active_at`
  (`695-714`), `derive_emergencies` (`966`), `active_emergency_at`/`is_emergency_active_now`
  (`1285-1305`), `append_cosign` (`1667-1772`), `try_activate` (`1861-1985`); `charter.rs`
  `check_charter_freeze` (`472-500`).
- Tests to keep green: `emergency_governance.rs`
  `a_regressed_station_clock_cannot_slip_a_founder_charter_past_the_freeze` (`592`),
  `charter_amendments_are_frozen_during_an_emergency_and_admit_after_lapse` (`405`), helper
  `activate` (`204`); `emergency_activation_ttl.rs`
  `a_markerless_gossip_crossing_is_not_activatable_by_a_later_front_door_cosign` (`474`).
- `rrn-station`: `governance_view.rs` (whole), `core.rs` `m_governance_*` (`2917-2960`),
  `do_enact_governance` (`4077`), `Core` (`627`, `role` `680`).

## Design (implement exactly)

### Step 1 — `derive.rs` and the oracle
Write `GovernanceState` (pre-decision 1) and the equivalence test (2) **before** switching
any caller; get the oracle green against the new type. Check:
`PROPTEST_CASES=256 cargo test -p rrn-governance --test it governance_state_equivalence`.
### Step 2 — wrappers, memo, sweep
Turn the public functions into wrappers; add `ConcludedMemo` and `due_for_enactment`
(pre-decisions 1, 3, 4). Rewrite `proposals_view`/`proposal_view`/`statutes_view` and
`charter_view` over one `GovernanceState` per request. Check: `cargo test -p rrn-governance`
and `cargo test -p rrn-station --lib governance`.
### Step 3 — cap, freeze, dead-end, charter-sign
Pre-decisions 5–8, each with its tests. Check: `cargo test -p rrn-governance --test it`.
### Step 4 — docs; ADR-0015 draft; open draft PR; STOP.

## Tests (must exist and pass)

- `governance_state_equivalence::state_matches_reference` (proptest, pre-decision 2) and
  `memo_reuse_matches_a_fresh_derivation` — derive with a memo, append further cosigns,
  votes, enactments and an amendment, derive again with the same memo: equal to a fresh
  memo-less derive.
- `one_pin_per_open_position` (`derive.rs`) — 8 authors × 5 statutes: `pins_built()` ≤
  distinct pins; with a warm memo and every proposal concluded, a second `derive_with` builds
  0 pins.
- `a_sixth_open_proposal_by_one_author_is_refused` — `TooManyOpenProposals { open: 5, max: 5
  }`; admits once the earliest window closes; another author unaffected.
- Freeze, each **fails on `main`**, built with `activate` and no tail growth past the
  activation: `an_amendment_admitted_in_the_activation_second_is_frozen`,
  `a_founder_charter_in_the_activation_second_is_frozen` (regressed `now`),
  `an_amendment_enactment_in_the_activation_second_is_deferred`
  (`CharterFrozenByEmergency`); plus `an_emergency_proposal_in_the_activation_second_is_not_compressed`
  (guards that `governs` is unchanged).
- `a_declaration_activates_after_the_electorate_shrinks` (**fails on `main`**) — four
  established members (threshold 3); declaration + one co-sign; one non-signer drops below
  the band through log evidence (an upheld-dispute cancellation or a station-signed
  equivocation record against them; electorate 3, threshold 2); the next co-sign activates
  and writes `emergency_activated`. `a_markerless_gossip_crossing_is_not_activatable_by_a_later_front_door_cosign`
  stays green unchanged.
- `core.rs` `mod tests`: `charter_sign_refuses_what_it_cannot_show` — a canonical genesis
  body plus an extra map key (e.g. `"kind": "rrn.ledger.settlement"`) is refused; version 2,
  a body not naming the station, an `expected_charter_hash` mismatch and an out-of-range
  body are each refused; a valid body is signed and the result carries `charter_hash` and
  `charter`. `rrn-cli`: `charter_sign_renders_the_charter_before_the_signature`.
- After ratification only: `three_established_members_publish_with_two_cosigners`.

## Docs

- ADR-0023 `## Clarifications`, append: "**<date> — the charter freeze holds from the
  activation instant inclusive.** The 2026-09-09 reading (i) — a record admitted in the exact
  second of activation is ungoverned — still governs window compression and the electorate
  pin. It does not govern the §3b freeze: an amendment, its enactment, or a replacement
  founder charter admitted after the activation attestation at an admission instant equal to
  the activation instant is frozen. The edge was not one tick: while the station clock sits
  at or behind the activation instant every admission is clamped to it. The freeze is a
  write-door rule, so replay is unchanged."
- ADR-0027: append `## Clarifications`: "**<date> — how the writer finds the first
  crossing.** D1 names the first candidate position whose own pin reaches the threshold.
  The writer evaluates the record it is admitting at its own pin and each earlier candidate
  (the declaration and earlier co-signatures toward it) at that candidate's stored admission
  instant, the station's own clock on the writer (D2). A shrinking electorate therefore no
  longer strands a declaration. A threshold an earlier candidate reached without a marker
  still fails closed (D1b). Replay is unchanged and does not recompute firstness (D1a stays
  rejected)."
- `docs/threat-model.md` `rrn-governance`: replace "there is **no per-identity rate limit**
  on proposal …" (~2433-2438) and Known limitations "Nothing rate-limits proposals from a
  standing member" (~4223) with the 5-open-proposal cap; add a DoS entry: "derivation is
  one log pass plus one scoring context per electorate pin; the writer memoizes concluded
  proposals in memory, so the hourly sweep and phone reads cost O(N · open proposals)".
  *Residual:* "each open proposal still costs a context per request; a colluding group of
  established members can hold 5 each". In the freeze bullet (~2566-2580) add "inclusive of
  the activation instant". In founder genesis, describe the `charter-sign` checks.
- `docs/security/audit-2026-10.md`: under RRN-A-035 "**Update (<date>, PR #N).** Fixed:
  governance state is derived in one log pass with one scoring context per electorate pin,
  proven bit-identical by an equivalence property test; the writer memoizes concluded
  proposals in memory and the sweep visits only due, passed, unenacted ones; an author may
  hold at most five open proposals." Under RRN-A-043 "**Update (<date>, PR #N).** Fixed: the
  charter freeze is inclusive at the activation instant; a declaration whose electorate
  shrinks activates on the next co-signature that crosses the lowered threshold;
  `governance_charter_sign` signs only a canonical, valid genesis charter naming the station
  and shows it. The three-member deadlock awaits the ADR-0015 decision" (amend once ratified).

## Acceptance

- Full PROCESS.md gate; `PROPTEST_CASES=256` oracle run green and stated in the PR body; the
  four "fails on `main`" tests demonstrated.
- `grep -n "cross == crossing_record_seq" crates/rrn-governance/src/emergency.rs` → nothing.
- No change under `crates/*/tests/fixtures/` or `rrn-protocol/src/receipt.rs`.
- PR is a **draft** until the ADR-0015 item is ratified; its body lists pre-decisions 1–9,
  the two Clarifications verbatim, the ADR-0015 draft, and a before/after `pins_built` (or
  wall-clock) figure for a 200-proposal log.

## Out of scope

- SEC.17's semantics (consumed, not changed). Byte bounds on governance strings — SEC.20.
- Phone rendering of the charter / amendment — SEC.M3. Lapse in the activation second and
  surfacing a markerless gossip crossing in the §6 report — residuals.
- Rewriting `derive_emergencies` for speed (bounded by the §4 caps).
- Future-dated governance timestamps (ADR-0022 §3) and `opened_at` in the proposal view —
  **SEC.24** Part D. If it has landed, the rewritten views must keep its fields.

## Reviewer prompt must include

1. The oracle's `reference` module never calls `derive`, covers amendments, emergencies and
   forged station records, and asserts every `VoteTally` field and the timeline.
2. The memo is used only on a writer, only for proposals concluded by the **clamped**
   admission instant, and every input it freezes is closed after SEC.17 (votes and cosigns
   refused after close; pins below the tail; epoch fixed).
3. `governs` and replay are untouched; only the three freeze sites read `freezes`.
4. `try_activate`'s earlier-candidate check uses each candidate's own pin, keeps the D1b
   fail-closed path, and the markerless-gossip test is unchanged.
5. `governance_charter_sign` cannot sign a non-canonical, non-genesis, invalid or
   non-founder body; confirm no station-signed record type decodes from a map without `kind`.
6. Nothing implementing the ADR-0015 clamp is merged unratified; no ticket or finding id in
   source.

## Carried in from the PR #103 review (2026-12-08)

- **The charter fold counts ballots logged after the amendment's enactment record.**
  `charter_timeline` judges an amendment with `concluded_outcome`, which counts every
  ballot up to `voting_ends_at + 1` on the admission clock, including ballots positioned
  *after* the enactment record. A station-signed enactment written before the amendment's
  ballots therefore back-dates the epoch once those ballots arrive, and a statute that
  opened in between flips (the reviewer's probe: governing v1 → v2, outcome Passed →
  Failed). It needs the station key, since `record_implementation` requires a concluded
  tally and the admission clock refuses late ballots. The linear derivation should count
  only ballots positioned before the enactment record when it folds an amendment. Probe:
  `review103-probes.rs` p3 beside this file (include! it into `lifecycle.rs` mod tests).
- **Pre-existing nit:** `charter_changes` shows `emergency_declaration_pct` and
  `max_consecutive_renewals` edits, but `emergency.rs` reads both from the founder root,
  so such an amendment shows a change that has no effect.
