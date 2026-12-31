# SEC.4 — Enrollment gate at every admission door; the debt floor binds a person, not a throwaway key

**Repo:** station
**Fixes:** RRN-A-016 (High). Also the "never-enrolled keys" clause of RRN-A-007's
status row (debt floor for unenrolled keys).
**Crates / paths:** `rrn-ledger` (new `src/enrollment.rs`, `state.rs`, `engine.rs`,
`credit.rs`, `lib.rs`), `rrn-protocol` (`src/receipt.rs`), `rrn-station`
(`src/core.rs`, `src/main.rs`, `src/rpc.rs`), tests in `rrn-ledger/tests/it/`,
`rrn-station/src/core.rs` `mod tests`, `rrn-station/tests/it/outage_72h.rs`.
**Depends on:** SEC.3 merged **with ADR-0038 Accepted**. Written against the
recommended options (ADR-0038 Part A, Q1–Q4, Q10–Q11). **If ADR-0038 was ratified
differently on any of those questions, STOP and re-plan** — do not adapt silently.
**Branch:** `fix/enrollment-gate`
**PR title:** `fix(ledger): only enrolled members may go into debt, at every admission door`

> **Provenance.** *Reproduced* at `791db58` (`audit_repro_unpaired_keys_mint_credit_over_dtn`,
> `audit-repro-tests.rs:181-207`): three brand-new keys each proposed 4.99 to one
> receiver in a bundle, the receiver confirmed, every record was `Admitted`, and
> after the window the receiver held +14.97 against three abandoned −4.99 keys.
> `route_dtn_record` (`core.rs:4599`) hands any self-consistent record to the
> engine, and `check_debt_floor` (`engine.rs:74-92`) applies the −20 floor to
> whatever key signed — so credit can be minted by generating keys. The live
> channel binds the signer to a paired device (`core.rs:5776-5784`); the DTN door
> never had an equivalent, and the outage harness asserts the admission as benign.

## Goal

Only an **enrolled** identity may sign itself below zero, at every door, by
construction in the ledger engine. Enrollment is a station-signed, log-derived,
station-pinned record written at the operator's in-person ceremony (pairing, or
`station enroll`), at genesis for the charter's founders, and by a one-time
startup backfill. A never-enrolled key can still receive, spend what it holds,
dispute, and return a certificate; it cannot go negative or land a transport/SMS
binding. The RRN-A-016 reproduction is a regression test asserting refusal.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Record (ADR-0038 §1).** New `crates/rrn-ledger/src/enrollment.rs`:
   `pub const ENROLLMENT_KIND: &str = "rrn.member.enrollment";`
   `pub enum EnrollmentAction { Enroll, Revoke }` (CBOR text `"enroll"`/`"revoke"`),
   `pub enum EnrollmentBasis { Founder, Pairing, Operator }` (`"founder"`,
   `"pairing"`, `"operator"`), `pub struct EnrollmentRecord { member: Address,
   action, basis, recorded_at: i64 }`, `pub type SignedEnrollment =
   SignedPayload<EnrollmentRecord>`. CBOR map with a `kind` key; `member` as
   `Address::to_byte_string` — follow `escrow.rs`'s `HeadroomCertificate`
   `From`/`TryFrom` exactly. `EnrollmentRecord::validate()` refuses `Revoke` with any
   basis other than `Operator`. `pub fn append_enrollment(log: &mut AppendLog,
   station: &Keypair, member: Address, action, basis, now: i64) ->
   Result<LogEntry>`. `recorded_at` is testimony; derivation uses the entry's seq.
2. **Derivation (pinned, skip never halt).** `LedgerSnapshot` gains
   `station_address: Option<Address>` (set in `derive_to`) and `enrollments:
   BTreeMap<Address, Vec<EnrollmentEvent { seq, action, basis }>>`. A new
   `ENROLLMENT_KIND` arm in **both** `apply` and `apply_reference`
   (`state.rs:480`, `:575`) skips any record whose envelope signer is not the
   station key, or that fails `validate`. Accessors: `is_enrolled(&Address)`
   (latest event is `Enroll`, or the address is the station's), `is_enrolled_at(
   &Address, seq)` (latest event with `seq <= seq`), `enrollment_basis(&Address)
   -> Option<EnrollmentBasis>` (current, if enrolled), `enrolled() -> impl
   Iterator<Item = (&Address, EnrollmentBasis, u64)>`. SEC.5 uses `is_enrolled_at`.
3. **Floor (ADR-0038 §4).** `credit.rs`: `pub const UNENROLLED_FLOOR_CENTI: i64 = 0;`
   (protocol constant, no config key). In `check_debt_floor` the floor is
   `debt_floor_centi` for an enrolled debtor, else
   `UNENROLLED_FLOOR_CENTI.max(debt_floor_centi)`. A breach by an unenrolled debtor
   returns new `Error::NotEnrolled { projected_centi: i64 }` with Display
   `"not enrolled in this community: you can spend only what you hold (this would
   leave {projected_centi} centicommons)"`; an enrolled breach keeps
   `DebtFloorExceeded`. Proposal, payment-request confirmation and certificate
   issuance all inherit it (all three call `check_debt_floor`). Cert-backed spends
   still skip the floor (ADR-0021 §4) — a revoked member's outstanding certificate
   is honored.
4. **Refusal slug (wire addition).** **`RefusalReason::NotEnrolled` ↔
   `"not-enrolled"`** in `rrn-protocol/src/receipt.rs` (`as_slug`, `from_slug`), a
   row in `docs/spec/dtn-bundles.md` §3, and `map_refusal` (`core.rs:6813`) maps
   `NotEnrolled { .. }` to it. **No SEC.M ticket consumes it**: the phone shows no
   receipts; `rrn-mobile-ffi` and `rrn wallet` are rebuilt from this repo. State in
   the PR body that an older `rrn wallet` binary rejects a receipt carrying the slug.
5. **Bindings require enrollment.** In `route_dtn_record`, before
   `admit_sms_binding` / `admit_transport_binding` (`core.rs:4779`, `:4832`), refuse
   `NotEnrolled` unless the record signer is enrolled. Size bounds stay SEC.20's.
6. **Enrollment is never carried.** An explicit `Some(ENROLLMENT_KIND)` arm in
   `route_dtn_record` returns `UnroutableKind` (comment: station-only record).
7. **Writer surfaces.** `Core::ensure_enrolled(&self, member, basis, now) ->
   anyhow::Result<bool>`: appends `Enroll` iff the member is not currently enrolled,
   or `basis == Founder` and the current basis is not; returns whether it appended.
   Called (a) in `m_pair_confirm` (`core.rs:6664`) **before** `paired.add` — an
   append failure fails the pairing; (b) after each charter store that leaves the
   charter published (`verify_founders().is_ok()`; `core.rs:3007`, `:3064`, `:3160`)
   for every founder with `Founder`; (c) at the top of `Core::run` after
   `rebuild_listing_index()` (`core.rs:775`), **writer role only**, for the effective
   charter's founders (`Founder`) and every `paired.list()` address (`Pairing`);
   failures are `tracing::error!`, not fatal. Unpair does not revoke.
8. **Operator RPC + CLI.** Socket methods: `enroll { address }` → `{ address,
   appended, basis }` (basis `operator`); `enroll_revoke { address }` →
   `invalid_params` for the station's own address or a non-enrolled address, else
   appends `Revoke`/`Operator`; `list_enrolled` → `{ members: [{ address, basis,
   seq }] }`. Add `list_enrolled` to `operator_method_is_replica_safe`
   (`core.rs:7060`); the two writes are refused on a replica by the existing gate.
   None go on the mobile allowlist. `station` CLI (`main.rs`): `Enroll { address,
   #[arg(long)] revoke: bool }` and `ListEnrolled`, modeled on `PairMobile`/`Unpair`.
9. **Scoring is untouched here.** Who earns standing is SEC.5. This ticket changes
   only who may go into debt and who may bind a transport.
10. **ADR-0037.** If `crates/rrn-reason` exists when you start, give `NotEnrolled`
    its slug per ADR-0037 §1 (`rrn-ledger.error.not_enrolled`); if not, nothing.

## Read first

ADR-0038 Part A (all); ADR-0018 Decision; ADR-0020 Clarification; ADR-0021 §1, §4.
`rrn-ledger/src/engine.rs:70-92` (floor), `:171-254`, `:268-336`, `:352-430`;
`credit.rs:1-30, 150-`; `state.rs:326-412` (snapshot fields), `:480-612` (both
apply paths); `escrow.rs` (record pattern, kinds `:49-51`); `lib.rs:76-160`
(`Error`). `rrn-protocol/src/receipt.rs:40-160, 482`. `rrn-station/src/core.rs`:
`run` (`:774`), charter stores (`:2990-3010`, `:3050-3070`, `:3125-3165`),
`ingest_bundle` (`:4381`), `route_dtn_record` (`:4599-4770`), `m_pair_confirm`
(`:6662-6686`), `map_refusal` (`:6813`), replica allowlists (`:7060`, `:7109`),
`ledger_err` (`:7237`); `main.rs:38-60, 500-560`. Fixture pattern:
`rrn-ledger/tests/it/cross_platform_certificates.rs`, `tests/fixtures/README.md`.
Repro: `audit-repro-tests.rs:181-207`; harness leg `outage_72h.rs:172-200` and its
module doc `:36-42`.

## Design (implement exactly)

### Step 1 — the record and its fixture
`enrollment.rs` per pre-decision 1; `pub mod enrollment;` in `lib.rs`. Fixture
`crates/rrn-ledger/tests/fixtures/cross_platform_enrollment.json` (three vectors:
enroll/founder, enroll/pairing, revoke/operator; blake3-derived station seed;
canonical hex, signature hex) generated by new `tests/it/cross_platform_enrollment.rs`
(`committed_fixture_is_in_sync`, `regeneration_is_stable`, `RRN_REGEN=1`), wired in
`tests/it/main.rs`; README section says no device signs or verifies this kind.
Check: `cargo test -p rrn-ledger --test it cross_platform_enrollment`.

### Step 2 — derivation
Pre-decision 2. Add enrollment records to `replay_dispatch_equivalence`'s
generator so both apply paths are compared on them. Check: `cargo test -p rrn-ledger`.

### Step 3 — the floor
Pre-decision 3. Existing engine and `rrn-ledger/tests/it` tests whose senders spend
from zero now need `append_enrollment` for those senders — add a test helper
`enroll(db, station, kp)` and call it in setup; do not weaken any assertion.

### Step 4 — doors and slug
Pre-decisions 4–6. Check: `cargo test -p rrn-protocol` and
`cargo test -p rrn-station --lib dtn`.

### Step 5 — writer surfaces, RPC, CLI
Pre-decisions 7–8. Core tests that drive DTN members spending from zero call a
`enroll(&core, &kp)` helper (wrapping `append_enrollment` with the core's station
key). `outage_72h`: in `Harness::new` enroll cast members `1..` via the `enroll`
RPC; rename `outage_unknown_key_inert` → `outage_unknown_key_refused` expecting
`Expect::Refuse(RefusalReason::NotEnrolled)`; rewrite the module-doc bullet
(`:36-42`) to the new behavior; adjust any exact log-length/seq expectation by the
enrollment entries.

### Step 6 — docs (below), then the full gate and all four demo scripts.

## Tests (must exist and pass)

- **`core::tests::dtn_door_refuses_debits_from_never_enrolled_keys`** — the repro
  ported verbatim, `println!`s turned into assertions: each throwaway proposal is
  `Refused { NotEnrolled }`, each confirmation `Refused { NotProposed }`, `do_sweep()`
  settles 0, receiver and throwaway balances are 0. **Fails on `main`.**
- `core::tests::an_operator_enrolled_dtn_member_keeps_the_floor` — same bundle after
  `enroll`: admitted, settles, sender at −499.
- `core::tests::an_unenrolled_key_cannot_land_a_binding` — both binding kinds
  refused `NotEnrolled`; admitted once enrolled.
- `core::tests::an_enrollment_record_is_not_routable` — refused `UnroutableKind`.
- `core::tests::pair_confirm_enrolls_once` — one `pairing` record; re-pair appends none.
- `core::tests::charter_publication_enrolls_founders` — solo and ceremony paths;
  a pre-paired founder gains a `founder` record.
- `core::tests::writer_startup_backfills_founders_and_paired` — and a replica
  appends nothing.
- `core::tests::enroll_and_revoke_rpcs` — revoking the station or a non-member is
  `INVALID_PARAMS`; after revoke the member is held at 0; `list_enrolled` lists basis
  and seq; replica refuses `enroll`, serves `list_enrolled`.
- `engine::tests::an_unenrolled_sender_spends_only_what_it_holds` — 1 from zero is
  `NotEnrolled`; after a settled +300, 300 admits and a further 1 refuses.
- `engine::tests::an_unenrolled_payment_request_confirmer_is_held_at_zero`.
- `engine::tests::an_enrolled_sender_keeps_the_configured_floor` — −2000 boundary.
- `engine::tests::certificate_headroom_of_an_unenrolled_key_is_its_balance`.
- `engine::tests::a_revoked_members_cert_backed_spend_is_still_admitted`.
- `state::tests::enrollment_is_pinned_to_the_station_key` — a member- or
  other-key-signed enrollment is skipped; `is_enrolled_at` follows
  enroll → revoke → re-enroll by seq; the station address is always enrolled.
- `receipt::tests::every_refusal_reason_round_trips_through_its_slug` extended.
- `cross_platform_enrollment` (two tests); `outage_72h` green with the renamed leg.

## Docs

- `docs/threat-model.md` `rrn-ledger` debt-floor section and the DTN ingest section:
  a subsection **"Enrollment — who may go into debt (ADR-0038)"**: the record, the
  pin, the floor rule, the doors, what an unenrolled key can do, and *Residual:*
  "the operator is the enrollment authority and can enroll one person twice",
  "a replaced key's debt stays on the old key". Replace "Standing/membership is
  enforced where it matters — at ingest and in the ledger — not by the registry"
  (≈3782) with: "Membership is enforced in the ledger: only an enrolled identity
  may sign itself below zero (ADR-0038); the registry is spam control only."
- `docs/security/phase-2-redteam.md` "Forge" row (line 45): defense column adds "an
  outsider key may sign only within what it holds"; expected result becomes
  "`bad-signature` for a forged entry; `not-enrolled` for an outsider's spend"; the
  harness leg is `outage_unknown_key_refused`.
- `docs/spec/dtn-bundles.md` §3: the `not-enrolled` row (pre-decision 4) and a
  sentence that `rrn.member.enrollment` is station-only and refused if carried.
- `docs/community-setup.md` §2.3/§2.4: pairing now enrolls the member; a member who
  never pairs (paper-first, radio-only) is enrolled with `station enroll
  <rrn1-address>` after the same in-person check; command appendix (~1158) adds
  `station enroll`, `station enroll --revoke`, `station list-enrolled`.
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-016 —
  enrollment (ADR-0038) shipped; unenrolled keys are held at zero at every door;
  bindings require enrollment. Under RRN-A-007's status row note the
  never-enrolled clause is closed.

## Acceptance

- Full gate green; the RRN-A-016 regression **fails on `main`** and passes here.
- `cargo test -p rrn-ledger --test it cross_platform_enrollment` passes without
  `RRN_REGEN`; no other fixture under any `tests/fixtures/` changed.
- `./scripts/demo-phase-0.sh`, `demo-phase-2-paper.sh`, `demo-phase-2-wallet.sh`,
  `demo-phase-2-outage.sh` all green.
- `grep -n "NotEnrolled" crates/rrn-station/src/core.rs` shows the `map_refusal` arm
  and both binding gates.
- PR body: ADR-0038 §§ implemented, the bold wire additions (kind, slug), the
  fixture statement, pre-decisions as resolutions.

## Out of scope

Who earns standing, self-sends, velocity, anchoring, recusal — **SEC.5**. What the
floor *reads* (the `balances` cache) and contract-charge floor checks — **SEC.6**.
Size bounds on bindings and other member-writable fields, submitting-device
logging — **SEC.20**. Receipt-cache keying — **SEC.7**. Any mobile change.

## Reviewer prompt must include

1. The floor rule lives in `check_debt_floor` only, and every door (DTN all carriers,
   paper, channel, operator socket) reaches it; no door-level debit check duplicates it.
2. Enrollment derivation is identical in `apply` and `apply_reference`, pinned to
   the station key, and skips (never errors on) a foreign-signed or invalid record.
3. `ensure_enrolled` is idempotent, runs before `paired.add`, runs at startup only
   on a writer, and never appends a second `Enroll` except the `Founder` upgrade.
4. `not-enrolled` is in `as_slug`, `from_slug`, `map_refusal`, the round-trip test
   and the spec registry; the enrollment kind is unroutable over DTN.
5. No test assertion was weakened to absorb the change (enrollment added in setup
   instead); no fixture besides the new one changed; no ticket or finding id in source.
