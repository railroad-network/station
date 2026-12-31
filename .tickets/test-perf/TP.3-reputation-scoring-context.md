# TP.3 — `rrn-reputation`: one replay per query — a position-bounded scoring context

**Milestone:** Test-suite performance.
**Crates:** `rrn-reputation` (primary — `scoring.rs`, `sybil.rs`, `staking.rs`,
`snapshot.rs`; new `context.rs`). Callers in `rrn-governance`, `rrn-dispute`,
`rrn-station`, `rrn-marketplace` keep compiling unchanged (the public
functions keep their signatures); optional caller adoption is listed under
"Design §5" and is allowed but not required.
**Depends on:** TP.1 merged (per-test numbers). Do it **after** TP.2 if TP.2 is
already merged when you start — either order is fine, but the PR body must say
which profile the before/after numbers were taken under.
**Branch:** `perf/reputation-scoring-context`
**PR title:** `perf(reputation): derive the ledger and vouch view once per scoring query instead of once per address and per voucher`

> **Provenance.** `AUDIT.md` H1. `established_members_asof`
> (`staking.rs:185`) scores every known address; each score is a full
> `LedgerSnapshot::derive_to` + two full log scans (`scoring.rs:142–330`), and
> anchoring (`sybil.rs:222`) re-runs the raw score — another full replay —
> for every voucher of the subject. On a 300-entry test log with ~80 known
> addresses one electorate query is 70–160 full replays; governance and
> dispute paths run several per operation. This is 62 % of CI test time
> (governance unit 1 204 s, dispute equivocation 451 s, jury 295 s,
> emergency_governance 244 s, station governance test 115 s) and it is also a
> production cost the pilot station will pay on `whoami`, every tally sweep,
> every sortition, and the hourly `refresh_all_snapshots`.
> ADR-0009 fixes the *formula* and says scoring is "O(N) in log size per fresh
> computation"; the current implementation is O(A·V·N). This ticket restores
> O(N + A) per query without storing anything: the context lives for one
> query and is dropped, so the log remains the only source of truth and
> `reputation_snapshots` remains a cache (ADR-0009 §Rejected "store as
> authoritative").

## Goal

Introduce `rrn_reputation::context::ScoringContext<'db>` — built once for a
`(station, max_seq)` pair from **one** `LedgerSnapshot::derive_to` and **one**
log scan — and route every scoring, anchoring, electorate, and
snapshot-refresh path through it. Public function signatures do not change.
Results are **bit-identical** to today's, proven by an equivalence property
test that keeps today's implementation as the reference oracle inside the
test module.

## Preconditions — resolve BEFORE coding

1. **Read the whole scoring path first**, in this order, and write down the
   exact rule each step applies (time bound, position bound, signer pin,
   self-vouch skip, "first in log order", the equivocation overturn gate and
   its `decided_at` rule, the cert-overspend cap read). You will re-implement
   each against the context, and the equivalence test will catch a slip, but
   only if you also generate logs that exercise it:
   `scoring.rs` 95–420 (`score_at_position`, `score_raw_at_bounded`, the
   equivocation loop, `overturned_equivocations`, `confirmation_of`,
   `DimensionTally`); `sybil.rs` 150–290 (`is_anchored_bounded`,
   `anchoring_voucher_bounded`, `anchored_profile`, `check_velocity`);
   `staking.rs` 100–260 (`established_members[_asof]`, `grace_electorate[_asof]`,
   `tier2_stake_centi[_asof]`, `in_grace[_asof]`); `snapshot.rs` 100–140
   (`known_addresses`, `refresh_all_snapshots`); `portability.rs` (which uses
   `anchoring_voucher` to ship evidence — it must get the *same* voucher).
2. **`known_addresses` is not position-bounded today** (it derives the whole
   log, `snapshot.rs:122`) while the scores are. Keep that: the context
   enumerates addresses from the full log too. An address that only appears
   after `max_seq` scores empty and is excluded either way, so the established
   set is identical — but the *order* of the returned `Vec<Address>` is
   documented as non-deterministic (`staking.rs:158`) and callers sort; keep
   returning a `HashSet`-derived order, do not accidentally make callers depend
   on a new order.
3. **Anchoring recursion.** `anchoring_voucher_bounded` scores each voucher
   *raw* (uncapped) precisely to avoid mutual recursion (`sybil.rs:198–205`).
   The context memoizes raw profiles per `(address, at_time)`; anchored
   profiles are computed from raw + anchoring and never fed back. Preserve the
   "first voucher in log order whose raw composite ≥
   `ANCHOR_VOUCHER_MIN_COMPOSITE`" rule exactly — do not return "any" voucher.
4. **`f32` arithmetic order.** `DimensionTally::score` and the composite are
   `f32`; equivalence must be exact, so feed events to the tallies in the same
   order as today (log order for vouches; snapshot iteration order for ledger
   states — check whether `LedgerSnapshot::iter()` order is deterministic; if it
   is a `HashMap`, today's result already does not depend on order because each
   dimension is a sum of decayed weights… **verify this by reading
   `DimensionTally::record/score`**; if the decay is applied per event and
   summed, order does not matter for exact equality only if the sum is done in
   the same order — so keep the same iteration source and order).
5. **No stored state.** The context is a stack value with `'db` lifetime; no
   new table, no `static`, no `OnceCell`. `snapshot::refresh_all_snapshots`
   keeps writing to `reputation_snapshots` exactly as now, it just scores from
   one context.
6. **Threat model.** No new record kind, surface, or trust decision. Add one
   sentence to the `rrn-reputation` section of `docs/threat-model.md` stating
   that scoring derives from an in-memory, per-query view of the log prefix and
   that nothing is persisted — so the "reputation is never stored
   authoritatively" mitigation is unchanged. That is the whole doc change.

## Read first

- `AUDIT.md` H1 (the call chain with line numbers).
- ADR-0009 (formula, "O(N)" consequence, caching rejection), ADR-0022 §5
  (position-bounded electorates), ADR-0025 (equivocation overturn gate),
  ADR-0015 (grace electorate).
- The files in Precondition 1.
- Every caller: `grep -rn 'score_at\|established_members\|grace_electorate\|in_grace\|known_addresses\|anchoring_voucher\|is_anchored\|tier2_stake' crates/*/src`.

## Design

### 1. `crates/rrn-reputation/src/context.rs`

```rust
/// A read-only, in-memory view of the log prefix `[1, max_seq]` from which
/// every reputation question is answered without re-reading the log.
///
/// Built once per query (one ledger derivation, one log scan), used for as
/// many addresses as the query needs, then dropped. Nothing here is persisted:
/// the log stays the only source of truth (ADR-0009), and a context is exactly
/// as re-derivable as the profile it produces.
pub struct ScoringContext<'db> {
    db: &'db Database,            // only for callers that still need it
    station: PublicKey,
    max_seq: u64,
    ledger: LedgerSnapshot,       // LedgerSnapshot::derive_to(&log, max_seq, &station)
    /// Every vouch in the prefix, in log order.
    vouches: Vec<VouchEntry>,     // { seq, voucher: Address, subject: Address, issued_at: i64 }
    by_subject: HashMap<Address, Vec<usize>>,   // indexes into `vouches`, ascending seq
    by_voucher: HashMap<Address, Vec<usize>>,
    /// Station-signed equivocation records and verdicts in the prefix, in log
    /// order, already signer-pinned exactly as `scoring.rs` pins them today.
    equivocations: Vec<EquivocationEntry>,
    verdicts: Vec<VerdictEntry>,
    /// Union of ledger parties, vouch signers and vouch subjects over the
    /// *whole* log (Precondition 2).
    known: Vec<Address>,
    raw_memo: RefCell<HashMap<(Address, i64), ReputationProfile>>,
}

impl<'db> ScoringContext<'db> {
    pub fn new(db: &'db Database, station: &PublicKey, max_seq: u64) -> Result<Self>;
    pub fn unbounded(db: &'db Database, station: &PublicKey) -> Result<Self> { Self::new(db, station, u64::MAX) }
    pub fn max_seq(&self) -> u64;
    pub fn known_addresses(&self) -> &[Address];
    pub fn score_raw(&self, address: &Address, at_time: i64) -> ReputationProfile;   // memoized
    pub fn anchoring_voucher(&self, address: &Address, at_time: i64) -> Option<Address>;
    pub fn is_anchored(&self, address: &Address, at_time: i64) -> bool;
    pub fn score(&self, address: &Address, at_time: i64) -> ReputationProfile;        // anchored_profile(raw, anchored)
    pub fn established_members(&self, at_time: i64) -> Vec<Address>;
    pub fn established_member_count(&self, at_time: i64) -> usize;
    pub fn in_grace(&self, at_time: i64) -> bool;
    pub fn grace_electorate(&self, founders: &[Address], at_time: i64) -> Vec<Address>;
    pub fn tier2_stake_centi(&self, address: &Address, at_time: i64) -> u64;         // if staking.rs's version is derivable from a profile; else leave in staking.rs
}
```

`Result` on `new` only; the per-address methods are infallible because the
context already holds everything (today's `Result`s come from log I/O). Keep
the public wrappers' `Result` signatures by mapping `Ok(...)`.

Building the context is **one** pass over `log.iter_from(1)` up to `max_seq`
(plus `LedgerSnapshot::derive_to`, which is a second pass — acceptable now;
TP.4 may fold them). During the pass collect vouches (decode `Vouch`),
equivocation records and verdicts (decode, signer-pin to `station` exactly as
`scoring.rs` does today), and known addresses. Do not decode anything else.

### 2. Re-implement the scorer on the context

- `score_raw` = today's `score_raw_at_bounded` body, reading trade/attestation
  evidence from `self.ledger.iter()` and vouches from `by_voucher[address]`
  (filter `issued_at <= at_time`), equivocation penalties from
  `self.equivocations`/`self.verdicts` with the same gates. Memoize.
- `anchoring_voucher` = today's `anchoring_voucher_bounded` body over
  `by_subject[address]` in ascending seq: skip self, skip `issued_at >
  at_time`, return the first whose `score_raw(voucher, at_time).composite() >=
  ANCHOR_VOUCHER_MIN_COMPOSITE`.
- `established_members` = filter `known` by `score(a, at_time).composite() >=
  BAND_MEMBER_MIN`.
- `grace_electorate` = today's `grace_electorate_asof` body.

### 3. Turn the existing public functions into wrappers

`ReputationScorer::score / score_at / score_at_position`,
`score_raw_at[_bounded]` (pub(crate)), `sybil::is_anchored[_bounded]`,
`sybil::anchoring_voucher[_bounded]`, `staking::established_members[_asof]`,
`established_member_count[_asof]`, `in_grace[_asof]`,
`grace_electorate[_asof]`, `tier2_stake_centi[_asof]`,
`snapshot::known_addresses`, `snapshot::refresh_all_snapshots` (build one
context, score every known address from it), `refresh_snapshot` (one
context, one address). Each builds `ScoringContext::new(db, station, max_seq)`
and delegates. Signatures unchanged; doc-comments updated to say "builds a
context per call; callers making several queries at the same position should
build one `ScoringContext` and reuse it".

Delete nothing else. `ReputationScorer` stays as a type (callers construct
it); its methods delegate.

### 4. Equivalence property test (must land in this PR, stays in the tree)

`crates/rrn-reputation/tests/scoring_context_equivalence.rs`:

- Copy today's `score_at_position`, `anchoring_voucher_bounded`,
  `established_members_asof`, `known_addresses` **verbatim** into a
  `mod reference` in the test file (they only need `pub` APIs of
  `rrn-ledger`/`rrn-storage`/`rrn-identity` plus the crate's `pub` model —
  if a `pub(crate)` item is needed, expose it under `#[doc(hidden)] pub`).
- A proptest strategy that builds an in-memory log with 3–8 members, 0–20
  settlements among them (mixed senders/receivers, timestamps 0–10 000),
  0–15 vouches (including self-vouches, vouches for unknown throwaway
  subjects, vouches for members, duplicate vouches, and vouches with
  `issued_at` later than the query time), a few disputes/cancellations if the
  existing ledger test helpers make that cheap, and 0–2 equivocation records
  with and without an overturn verdict (reuse the helpers in
  `crates/rrn-dispute/tests/equivocation.rs` / ledger tests for well-formed
  records — they must be station-signed).
- For random `at_time` in `[0, 12 000]` and random `max_seq` in
  `[0, tail]` ∪ `{u64::MAX}`, for **every** known address (from the reference
  `known_addresses`): `reference::score_at_position == context.score`
  (compare each dimension `f32` **bitwise** via `to_bits()`, and the
  composite), `reference::anchoring_voucher_bounded == context.anchoring_voucher`,
  and the two `established_members_asof` sets are equal as sets.
- `ProptestConfig::with_cases(64)` by default (it is a slow test by nature);
  run once with `PROPTEST_CASES=512` before opening the PR and say so.

### 5. Optional caller adoption (allowed, not required)

Where a single operation queries the electorate more than once at the same
`(at_time, max_seq)`, a caller may build one `ScoringContext` and pass it
down. Candidates: `rrn-governance/src/tally.rs` (electorate + per-vote
eligibility), `rrn-dispute/src/sortition.rs::eligible_pool_excluding`
(electorate + weights), `rrn-station/src/core.rs` `whoami`. Only do this if
the post-wrapper measurement still shows those tests dominated by scoring;
each adoption is a small, mechanical change, and the equivalence test covers
the context, not the callers, so keep each one obviously behavior-preserving.

## Measure

Before/after, per-test `exec_time` (TP.1 script), and the CI job:

| Test | Before (local) |
|---|---|
| `emergency_governance::reputation::a_member_established_after_activation_cannot_vote_in_the_emergency` | 204.9 s |
| `equivocation::an_unruled_case_lapses_then_can_be_reseated` | 223.6 s |
| `equivocation::two_identical_logs_reach_identical_outcomes` | 107.7 s |
| `jury::a_party_appeals_a_jury_ruling_and_the_electorate_overturns_it` | 87.9 s |
| `jury::a_silent_juror_is_redrawn_around` | 55.8 s |
| `rrn_station::core::tests::governance_channel_lifecycle_publishes_and_counts_votes` | 114.9 s |
| `rrn_governance` unit binary total (CI) | 765–1 204 s |
| `rrn_reputation` unit binary total (CI) | 28–48 s |

Target: every row ≤ 5 % of its before value; `rrn_governance` unit ≤ 60 s in
CI before TP.2, ≤ 20 s after.

## Tests

- The equivalence proptest (§4).
- All existing `rrn-reputation`, `rrn-governance`, `rrn-dispute`,
  `rrn-station` tests pass unchanged — **no test file other than the new one
  is edited** in this PR. If a test breaks, the refactor is wrong; fix the
  refactor.
- The cross-platform reputation fixtures (`PROFILE_KIND`, `HISTORY_ROOT_KIND`
  in `model.rs`/`portability.rs`) are untouched and pass.

## Acceptance

```sh
cargo nextest run -p rrn-reputation -p rrn-governance -p rrn-dispute -p rrn-station
PROPTEST_CASES=512 cargo nextest run -p rrn-reputation --test scoring_context_equivalence
cargo nextest run --workspace && cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
scripts/test-timings.sh libtest -p rrn-governance -p rrn-dispute   # paste top-10 before/after
```

CI green; PR body: the before/after table, the profile (TP.2 in or out) the
numbers were taken under, the equivalence test's case count, the threat-model
sentence, and the list of any §5 caller adoptions.

## Out of scope

- Any change to the formula, weights, bands, decay, anchoring rule, grace rule
  (ADR-0009/0015/0022/0025 are locked).
- Persisting a context or extending `reputation_snapshots` (ADR-0009 rejects
  authoritative storage; even a cache extension needs the maintainer).
- Decode-once/dispatch-on-kind inside the context's scan (TP.4 — it will make
  the context's construction faster; build the context with the existing
  `from_canonical_bytes::<Vouch>` etc. now).
- The `Engine`'s per-submission `LedgerSnapshot::derive` (README §1 optional
  follow-up).
- The duplicated `earn_raw_standing` test helpers.

## Invariants

- For every `(db, station, address, at_time, max_seq)`, every public function
  returns exactly what it returned before (the proptest is the proof; the
  unchanged existing tests are the second proof).
- No new persistent state; no new `unsafe`; no new dependency (`HashMap`,
  `RefCell` from std).
- Position bound (`seq <= max_seq`) is applied to vouches, equivocations,
  verdicts, and ledger evidence exactly where today's code applies it, and
  nowhere new.
