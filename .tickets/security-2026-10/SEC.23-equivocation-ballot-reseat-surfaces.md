# SEC.23 — Equivocation cases can be ruled on: ballot and re-seat surfaces outside tests

**Repo:** station
**Fixes:** RRN-A-042 (Low).
**Crates / paths:** `rrn-dispute` (`src/equivocation.rs` — one public read fn),
`rrn-station` (`src/core.rs`, `src/rpc.rs`, `src/dispute_view.rs`), `rrn-cli`
(`src/main.rs`), tests in `rrn-station/src/core.rs` `mod tests` and
`rrn-cli/tests/it/cli_e2e.rs`.
**Depends on:** SEC.9 merged (its `admission_instant` helper and future-dating
bound sit in the equivocation gates this ticket exposes). No ADR change. **No
wire change:** both record kinds and their fixture
(`crates/rrn-dispute/tests/fixtures/cross_platform_equivocation_jury.json`)
already exist; new channel method names and JSON views are added, consumed by
**SEC.M10**. **Additive wire/FFI change (pre-decision 10):** `signed_record` and the
FFI `signed_record_open` (both from SEC.19) also serve `rrn.credit.equivocation`.
**Soft dependency: SEC.19** (if unmerged, land pre-decision 10 in a follow-up PR after it).
**Cross-reference (2026-12-08): SEC.8 adds an equivocation basis.** SEC.8's ratified D1
(ADR-0040) adds the `cert-return` basis. Its evidence is the member-signed
`CertificateReturn` (with `spent_centi`), the admitted spends and the refused spend, and
its case identity is `(member, cert-return, cert_id)`. Pre-decision 5's `basis` gains
`"cert_return"` (with `cert_id`). Pre-decision 10's `EquivocationRecord` must open it,
including the return as an evidence item. Whichever of SEC.8 / SEC.23 merges second adds
the arm and a test.
**Branch:** `fix/equivocation-ballot-and-reseat-surfaces`
**PR title:** `fix(station): let equivocation cases be ruled on over the channel and the operator CLI`

> **Provenance.** Traced by reading at `791db58`. `append_equivocation_ballot`
> (`equivocation.rs:734-788`) and `append_equivocation_reseat` (`:799-846`) are
> called only from `rrn-dispute/tests/it/equivocation.rs`. `rrn-station` imports
> only `equivocation_cases`/`resolve_equivocation` for the timer
> (`core.rs:23`, `:4130-4165`); no RPC arm (`core.rs:1036-1044`), channel arm
> (`:5735-5737`), DTN route, or CLI command reaches a ballot or a re-seat. Every
> case therefore lapses and its penalty (both reputation dimensions zeroed,
> certificates blocked — ADR-0025 §4–§5) has no route to an `Overturn`, though a
> good-faith fork from a restored wallet is ADR-0025's canonical overturn ground.
> The threat model claims "the operator wallet is the juror that can act"
> (`docs/threat-model.md` ~1302, ~4259); it cannot.

## Goal

A seated juror can cast an `EquivocationBallot`, and an established non-subject
member can re-seat a lapsed case, from a paired phone's sealed channel and from
the operator socket (`rrn dispute equivocation …`), through the existing gates.
Anyone paired can list cases and see a case's round, panel and resolution —
enough for a client to build the record with the right `round`.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Method names.** Channel writes: `submit_equivocation_ballot` (param
   `signed_ballot`, hex of `frame_signed_record`) and `submit_equivocation_reseat`
   (param `signed_reseat`). Shared reads (operator and channel, signer-less
   dispatch at `core.rs:5738-5749`): `equivocation_cases` (no params) →
   `{ "cases": [EquivocationCaseView] }`, and `equivocation_case`
   (`{ "case_id": hex }`, any attached record id) → `EquivocationCaseView`, or
   `INVALID_PARAMS "no equivocation case for record …"`. Operator writes, signed by
   the station wallet like `dispute_rule`: `equivocation_rule`
   (`{ case_id, decision: "confirm" | "overturn" }` → `{ case_id, round, decision }`)
   and `equivocation_reseat` (`{ case_id }` → `{ case_id, round }`).
2. **Channel writes bind the signer** exactly as `channel_submit_verdict` does
   (`core.rs:3968-3996`): `signed.signer != envelope.signer` → `INVALID_PARAMS`
   "juror is not the authenticated mobile" / "re-seat requester is not the
   authenticated mobile"; malformed bytes → "malformed signed equivocation ballot"
   / "… re-seat". Errors map through the existing `dispute_err_pair`; **no new
   `rrn_dispute::Error` variants**.
3. **Operator writes fill `round` from the derived state:** `equivocation_rule`
   signs `round = status.round`, `equivocation_reseat` signs `round = status.round
   + 1`; both sign `equivocation_id = case.case_id`, `cast_at`/`requested_at =
   now` (testimony). `decision` other than the two strings → `INVALID_PARAMS`.
4. **New public read in `rrn-dispute`:** `pub struct EquivCaseStatus { pub round:
   u64, pub round_opened_at: i64, pub round_closes_at: i64, pub panel: Panel, pub
   eligible_pool_size: usize, pub resolution: EquivResolution }` and `pub fn
   equivocation_case_status(db, founders, case: &EquivCase, params, anchor, now,
   station) -> Result<EquivCaseStatus>`, built from the private `rounds`,
   `round_panel` (refactor it to also return the pool length) and
   `decide_equivocation`. `round_closes_at = round_opened_at +
   params.window_seconds` (saturating). No other visibility change.
5. **`EquivocationCaseView`** (serde, in `dispute_view.rs`): `case_id`, `subject`,
   `basis` (`"cert_overspend" | "outbox_fork"`), `cert_id` and `position`
   (`skip_serializing_if = "Option::is_none"`), `attached: Vec<String>`, `round`,
   `round_opened_at`, `round_closes_at`, `panel: Vec<PanelSeatView>` (verdict
   strings `"overturn" | "confirm" | "awaiting"` — `resolve_panel`'s `true` is
   overturn, `equivocation.rs:620-623`), `eligible_pool_size: u32`, `resolution`
   (`"pending" | "lapsed" | "confirmed" | "overturned"`), `next_reseat_round:
   Option<u64>` (`Some(round + 1)` only when lapsed). The list includes terminal
   cases, ordered as `equivocation_cases` returns them.
6. **Replica:** add the two reads to `operator_method_is_replica_safe`
   (`core.rs:7060`) and `channel_method_is_replica_safe` (`:7109`); the four
   writes stay refused by the existing replica gates.
7. **No DTN route.** Ballots and re-seats stay `UnroutableKind`, as verdicts and
   escalation ballots are; with SEC.9 every gate judges at admission, so a route
   can be added later without a rule change.
8. **CLI:** nested under disputes — `rrn dispute equivocation list`, `show
   <case_id>`, `rule <case_id> <confirm|overturn>`, `reseat <case_id>`
   (`DisputeCmd::Equivocation { #[command(subcommand)] cmd: EquivocationCmd }`).
   Text output: list rows `<case_id 12 hex>  <subject>  <basis>  round <n>
   <resolution>`; `show` prints the fields of pre-decision 5 and one line per seat;
   empty list prints `no equivocation cases`. `--json` passes the view through.
9. **Read scoping** follows today's `disputes`/`dispute` (any paired member). If
   SEC.20 has merged first, apply its rule to the two new reads; otherwise SEC.20
   must cover them (say so in the PR body).
10. **Jurors sign over a record they can verify (consumed by SEC.M10).** Ballots and
   re-seats sign over the id of a station-signed `rrn.credit.equivocation` record whose
   subject and evidence otherwise reach the phone only as station JSON (the RRN-M-015
   problem). Extend SEC.19's `signed_record` read to serve `rrn.credit.equivocation`
   (same lookup, same verbatim-bytes rule) and add a third `VerifiedRecord` variant,
   `EquivocationRecord { id, subject, basis, evidence fields as the record carries them,
   recorded_at }`, to `signed_record_open`, verified with the station-signer pin the
   ledger readers use (`signer` must equal the community station key passed in by the
   caller — add a `station_key: bytes` parameter used only for this kind; `RecordError`
   gains `SignerNotStation`), and checks every embedded evidence item's signature by
   the subject (`RecordError::BadEvidence`). Return at least `{id, subject, basis,
   cert_id?, position?, recorded_at, evidence: [{signer, kind, amount_centi?,
   receiver?}]}` (SEC.M10 pre-decision 1). Field names follow the real record struct;
   tests: one round-trip, the wrong-signer refusal, and a tampered-evidence refusal. If SEC.19 has not merged, do this as a
   second PR after it and say so in the first PR body.

## Read first

- ADR-0025 §3–§5 and "Mechanics" 1–4 (`docs/adr/0025-equivocation-dispute-cases.md:115-160`).
- `crates/rrn-dispute/src/equivocation.rs`: `EquivocationBallot` (88-106),
  `EquivocationReseat` (119-132), `EquivResolution` (216-228), `EquivCase`
  (243-266), `equivocation_cases` (334-400), `case_for_record` (404-412), `rounds`
  (427-511), `round_panel` (534-571), `decide_equivocation` (646-674), the two
  gates (734-846).
- `crates/rrn-station/src/core.rs`: dispute helpers (3532-3566), `m_dispute_rule`
  (3657-3683), `channel_submit_verdict` (3968-3996), `do_resolve_disputes`
  (4094-4167), RPC dispatch (1036-1044), channel dispatch (5733-5749), replica
  lists (7060-7137), `parse_tx_id` (6891), `dispute_err` (7256-7283); tests:
  `envelope` (8048), `record_hex` (11020), `call` (8274), `issue_cert_for` (8939),
  `cert_backed_proposal` (8967), `outbox_entry` (8502), `submit_bundle` (8526),
  `dtn_overspend_records_exactly_one_equivocation` (9143), `with_role` (7673),
  `governance_init_charter` with `founder_secrets_hex` (8747-8756).
- `crates/rrn-station/src/dispute_view.rs` (`PanelSeatView` 132, `disputes_view`
  157, `dispute_view` 180); `rpc.rs` `DisputeRuleParams` (1407) and neighbours.
- `crates/rrn-cli/src/main.rs`: `DisputeCmd` (481-536), `cmd_dispute`
  (1636-1760), `render_dispute_detail` (2022).

## Design (implement exactly)

### Step 1 — `equivocation_case_status` (pre-decision 4). Check: `cargo test -p rrn-dispute`.
### Step 2 — views and RPC types (pre-decision 5; rpc structs
`EquivocationCaseParams`, `EquivocationRuleParams/Result`,
`EquivocationReseatParams/Result`) and a `parse_equivocation_id` beside `parse_tx_id`.
### Step 3 — the six handlers, both dispatch tables, the replica lists
(pre-decisions 1–3, 6). Check: `cargo test -p rrn-station --lib equivocation`.
### Step 4 — the CLI (pre-decision 8). Check: `cargo run -p rrn-cli -- dispute equivocation --help`.
### Step 5 — tests, docs.

## Tests (must exist and pass)

In `crates/rrn-station/src/core.rs` `mod tests` (setup: `governance_init_charter`
with `founder_secrets_hex = [station, f2, f3]` so bootstrap grace seats the three
founders; then an `alice` cert overspend paying `bob` over DTN as in
`dtn_overspend_records_exactly_one_equivocation`; if SEC.4 has merged, enroll
alice/bob first):
- **`an_equivocation_case_is_overturned_over_rpc_and_the_channel`** — the RRN-A-042
  regression (no such method today): `equivocation_cases` lists one case, round 0,
  `pending`, three `awaiting` seats; `equivocation_rule {overturn}` → round 0; f2's
  `submit_equivocation_ballot` (overturn, round 0) → ok; `do_resolve_disputes()`
  ≥ 1; `equivocation_case` reads `overturned`; the snapshot's
  `equivocation_terminal` is `Overturn`; alice's next certificate request is no
  longer `EquivocationBlocked`.
- **`a_lapsed_equivocation_case_is_reseated_over_the_channel`** — advance past
  `DisputeParams::default().window_seconds`; view reads `lapsed`,
  `next_reseat_round = 1`; f2's `submit_equivocation_reseat` (round 1) → ok; view
  reads round 1, `pending`, `round_opened_at` = the re-seat's admission time.
- **`equivocation_channel_writes_bind_the_signer`** — an f3-signed ballot inside
  f2's envelope → `INVALID_PARAMS`; same for a re-seat.
- **`equivocation_rule_refuses_an_unseated_wallet_and_an_unknown_decision`** —
  founders `[f1, f2, f3]` (station wallet not among them): `equivocation_rule` →
  `INVALID_PARAMS` (`NotSeated` text); `decision: "maybe"` → `INVALID_PARAMS`;
  an unknown `case_id` → `INVALID_PARAMS`.
- **`equivocation_reads_serve_and_writes_refuse_on_a_replica`** —
  `with_role(Replica)`: both reads answer, all four writes get the read-replica error.
In `crates/rrn-cli/tests/it/cli_e2e.rs` `cli_drives_daemon`: `rrn dispute
equivocation list` on the fresh daemon prints `no equivocation cases`.

## Docs

- `docs/threat-model.md` equivocation-jury *Known limitation* (~1300-1303) and the
  Known-limitations bullet (~4255-4259): replace with "Jurors cast ballots and
  members re-seat lapsed cases over the sealed channel (`submit_equivocation_ballot`,
  `submit_equivocation_reseat`) and the operator socket (`rrn dispute equivocation
  rule | reseat`); neither kind is routed over DTN. The phone app has no screen
  for them until the mobile follow-up ships, so until then a juror without the
  operator CLI cannot act."
- `docs/community-setup.md` command appendix (~1195): add
  `rrn dispute equivocation list | show | rule <id> <confirm|overturn> | reseat <id>`.
- `docs/security/audit-2026-10.md` under RRN-A-042: "**Update (<date>, PR #N)** —
  Station side fixed: ballots and re-seats are reachable over the sealed channel
  and the operator socket, with list/detail reads exposing round and panel. The
  phone app has no screen yet (mobile follow-up); neither kind is DTN-routable."
- PR body: the docs site's generated `rrn` reference needs `scripts/gen-reference.sh`
  re-run in the site repo after merge (not in this PR).

## Acceptance

- Gate green; the five core tests and the CLI e2e assertion pass.
- `git grep -n "append_equivocation_ballot\|append_equivocation_reseat" crates/rrn-station/src`
  shows the operator and channel handlers.
- No change under any `tests/fixtures/`; no new `rrn_dispute::Error` variant.

## Out of scope

- **Mobile screens** (case list/detail, ballot and re-seat builders consuming
  `cross_platform_equivocation_jury.json`) — **SEC.M10**. Do not touch `../mobile`.
- `rrn wallet` member commands for verdicts, ballots, or re-seats (none exist for
  ordinary verdicts either).
- DTN routing of the two kinds; read scoping (RRN-A-040) — **SEC.20**.
- Gate semantics (admission anchoring) — **SEC.9**.

## Reviewer prompt must include

1. Channel writes reject a signer ≠ envelope signer before calling the gate, and
   the gates (not the handlers) decide seating, round, and eligibility.
2. Operator `rule`/`reseat` derive `round` from `equivocation_case_status`, not a
   caller parameter.
3. Reads are in both replica-safe lists; writes are in neither.
4. `EquivocationCaseView` verdict strings map `true` → `overturn` (the
   `round_ballots` convention), and `next_reseat_round` appears only when lapsed.
5. No signed-record or fixture change; docs do not claim the phone app can rule;
   no ticket or finding id in source.
