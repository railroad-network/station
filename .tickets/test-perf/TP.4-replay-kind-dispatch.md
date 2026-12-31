# TP.4 — Decode once, dispatch on `kind`: ledger replay and the hot log scanners

**Milestone:** Test-suite performance.
**Crates:** `rrn-crypto` (`serialize.rs` — one additive helper, no new
dependency), `rrn-ledger` (`state.rs` — `LedgerSnapshot::apply`), `rrn-reputation`
(`context.rs` from TP.3, `portability.rs` scan), `rrn-marketplace`
(`lifecycle.rs` `compute_state` / `compute_all`). Secondary sweep (only if
measured hot, see Design §4): `rrn-station/src/{core,history,events}.rs`,
`rrn-governance/src/{emergency,proposal,statute,charter}.rs`,
`rrn-dispute/src/equivocation.rs`, `rrn-ledger/src/escrow.rs`.
**Depends on:** TP.3 merged (the scanners you touch are the ones TP.3
consolidated; doing this first would mean doing it twice).
**Branch:** `perf/replay-kind-dispatch`
**PR title:** `perf(ledger,reputation,marketplace): parse each log entry once and dispatch on its kind discriminator`

> **Provenance.** `AUDIT.md` H1 step 3 and H5. `LedgerSnapshot::apply`
> (`crates/rrn-ledger/src/state.rs:455–760`) tries
> `from_canonical_bytes::<T>` for up to **ten** record types per entry; each
> attempt runs the depth pre-scan and a full dCBOR parse
> (`crates/rrn-crypto/src/serialize.rs:77–97`) and then fails on the `kind`
> check inside `TryFrom<CBOR>`. The vouch/equivocation/verdict scans in
> `rrn-reputation` and the listing-lifecycle scans in `rrn-marketplace` do the
> same. Every signed record in this system carries a distinct `kind` string
> (CLAUDE.md "Signed payloads"; the constants are listed below), so one parse
> plus one map lookup identifies the type, and exactly one `TryFrom` runs.
> After TP.3 there is one replay per query; this makes that replay ~5–10×
> cheaper and speeds every other reader of the log (the `Engine`'s
> per-submission derive, `Core` views, marketplace reindex) for free.

## Goal

A log entry is parsed **once** into `dcbor::CBOR`; its `kind` is read with
one map lookup; the matching `TryFrom<CBOR>` runs and nothing else. Unknown
kinds and malformed payloads of a known kind are skipped exactly as today.
`LedgerSnapshot` output, reputation output and marketplace state are
bit-identical, proven by equivalence property tests kept in the tree.

## Preconditions — resolve BEFORE coding

1. **Every `TryFrom<CBOR>` you dispatch to must itself check `kind`** (today
   they all do — `grep -n 'extract::<&str, String>("kind")' crates/rrn-ledger/src`
   finds 12; `VouchKind::try_from` checks the `"vouch"` tag,
   `rrn-identity/src/vouch.rs:59`). Verify this for **each** type in the
   dispatch table before writing the table, because dispatch-then-`TryFrom`
   must reject a wrong-kind payload the same way trial-decode did (it never
   reached the wrong type) — if some `TryFrom` did not check, dispatch would
   *tighten* nothing but a mismatch between the table and the impl could
   *accept* a payload the old code skipped. Write the check as a unit test:
   for every kind constant, a payload of that kind with the fields of a
   different kind is skipped by `apply`.
2. **The `kind` key is a top-level map entry named `"kind"` in every record**
   (`m.insert("kind", …)` in each `From<T> for CBOR`). Attestations
   (`rrn-identity/src/attestation.rs:80`) insert `"kind"` as the attestation
   kind (`"vouch"`), not an `rrn.` string; the dispatch must treat `"vouch"`
   as `Vouch`. Records that are not maps, or maps without `"kind"`, are
   "unknown" → skip. Check whether any record kind stores `kind` as a **tag**
   rather than a string (`grep -rn 'tagged\|Tag::' crates/*/src` around the
   `From<… > for CBOR` impls) — if one does, handle that one explicitly.
3. **dcbor API.** `CBOR::try_from_data` → `CBOR`; a map is reached via
   `cbor.try_into_map()` / `as_map()` (check the 0.25 API: `Map::extract`,
   `Map::get`), and `TryFrom<CBOR>` consumes the value — so the helper must
   return the parsed `CBOR` for the caller to hand to the one `TryFrom`, not
   just the kind string. Cloning a `CBOR` is cheap (`Arc`-backed in dcbor
   0.25 — verify) but avoid it anyway: read the kind by reference, then move
   the value.
4. **Depth pre-scan** (`ensure_depth_within_limit`, the M2.x hardening) must
   run exactly once per entry, before the single parse — it currently runs
   once per attempt. Keep the bound (`MAX_CBOR_DEPTH`).
5. **Signer pinning is orthogonal** and stays where it is: `apply` still
   checks `stored.signer == station` for station-kind records after decoding
   (PR #54, #46). Do not move or merge those checks.
6. **`rrn-crypto` is the audit boundary**: the new helper is pure, uses only
   `dcbor`, adds no dependency, and has its own unit tests + a fuzz-friendly
   shape (it takes `&[u8]`). Add a `fuzz/` target only if it is a one-file
   addition mirroring `canonical_roundtrip`; otherwise leave fuzzing as is.

## Read first

- `AUDIT.md` H1 step 3, H5.
- `crates/rrn-crypto/src/serialize.rs` (all of it), `crates/rrn-ledger/src/state.rs:400–780`,
  `crates/rrn-reputation/src/context.rs` (TP.3), `crates/rrn-marketplace/src/lifecycle.rs`
  (`compute_state`, `compute_all`, the nine decode sites).
- The kind constants (all `const *_KIND: &str`):
  ledger `rrn.tx.proposal`, `rrn.tx.confirmation`, `rrn.tx.cancellation`,
  `rrn.tx.settlement`, `rrn.tx.dispute`, `rrn.tx.dispute.response`,
  `rrn.tx.contract_charge`, `rrn.credit.cert_request`,
  `rrn.credit.certificate`, `rrn.credit.cert_return`,
  `rrn.credit.equivocation`, `rrn.credit.equivocation_verdict`; identity
  `vouch`; marketplace `rrn.marketplace.listing.v1`, `listing_updated.v1`,
  `listing_closed.v1`, `stock_consumed.v1`, `need_announced.v1`,
  `inquiry_*.v1`, `service_contract.v1`, `contract_termination.v1`;
  governance/dispute/protocol kinds are not touched by this ticket.
- ADR-0002 (dCBOR), ADR-0020 (replicas re-derive — replay must stay a pure
  function of the bytes).

## Design

### 1. `rrn_crypto::serialize::decode_kinded`

```rust
/// A log payload parsed once: the canonical CBOR value and the `kind`
/// discriminator every signed record in this system carries at the top level
/// (`None` when the value is not a map or has no string `kind`).
pub struct KindedCbor {
    pub kind: Option<String>,
    pub cbor: CBOR,
}

/// Parses canonical bytes once (depth-checked, deterministic-CBOR-validated —
/// identical guarantees to `checked_from_data`) and reads the top-level
/// `kind`, so a reader can dispatch to exactly one `TryFrom<CBOR>` instead of
/// trial-decoding every record type.
pub fn decode_kinded(bytes: &[u8]) -> Result<KindedCbor, SerializeError>;

/// Convenience: `decode_kinded` then `T::try_from` if `kind == expected`.
/// Returns `Ok(None)` when the kind differs — the "not this record type"
/// outcome trial-decoding expressed as an `Err`.
pub fn from_canonical_bytes_if_kind<T>(bytes: &[u8], expected: &str) -> Result<Option<T>, SerializeError>
where T: TryFrom<CBOR>, <T as TryFrom<CBOR>>::Error: core::fmt::Display;
```

Unit tests: kind read for a map with/without `kind`; non-map; non-string
kind; depth bound still enforced; non-canonical bytes still rejected;
`from_canonical_bytes_if_kind` returns `None` on kind mismatch and `Err` on a
matching kind with the wrong shape (mirror the `WrongShape` error).

### 2. `LedgerSnapshot::apply`

Replace the ten `if let Ok(x) = from_canonical_bytes::<X>(bytes)` blocks with:

```rust
let Ok(KindedCbor { kind: Some(kind), cbor }) = decode_kinded(bytes) else { return Ok(()) };
match kind.as_str() {
    PROPOSAL_KIND      => { let Ok(proposal) = TransactionProposal::try_from(cbor) else { return Ok(()) }; /* today's block */ }
    CONFIRMATION_KIND  => { … }
    DISPUTE_KIND       => { … }
    SETTLEMENT_KIND    => { … }
    CANCELLATION_KIND  => { … }
    CERT_REQUEST_KIND  => { … }
    CERTIFICATE_KIND   => { … }
    CERT_RETURN_KIND   => { … }
    EQUIVOCATION_KIND  => { … }
    EQUIVOCATION_VERDICT_KIND => { … }
    _ => {}
}
Ok(())
```

Move each block's body verbatim; keep the `return Ok(())` semantics of the
early returns inside blocks (the hard-error path for a station-signed
certificate without its request stays a hard error). Import the constants
from where they live (`transaction.rs`, `settlement.rs`, `state.rs`,
`dispute.rs`, `escrow.rs`); make them `pub(crate)` if they are private.

### 3. The scanners

- `rrn-reputation/src/context.rs` construction (TP.3): one `decode_kinded`
  per entry; `"vouch"` → `Vouch::try_from`, `EQUIVOCATION_KIND` /
  `EQUIVOCATION_VERDICT_KIND` → their types; else skip. Known addresses are
  collected in the same pass.
- `rrn-reputation/src/portability.rs`: same pattern for its scan.
- `rrn-marketplace/src/lifecycle.rs`: `compute_state` and `compute_all` —
  dispatch on the marketplace kinds; nine decode sites become one parse and a
  match. If `inquiry.rs`/`contract.rs` share the same shape of scan, do them
  too (they are small); otherwise leave for §4.

### 4. Secondary sweep — only with a measurement

`rrn-station/src/core.rs` (19 sites), `history.rs`, `events.rs`,
`rrn-governance/src/emergency.rs` (26 sites — the emergency reader replays
the log through several decode attempts per entry), `rrn-dispute/src/equivocation.rs`,
`rrn-ledger/src/escrow.rs` (15, mostly evidence decoding, not scans). After
§1–3, re-run `scripts/test-timings.sh` for `rrn-governance` and
`rrn-station`; convert a file only if a test that scans through it is still in
the top 10 of its binary, and say which test justified it in the PR body.
Each conversion is mechanical and must come with its own equivalence check
(below).

### 5. Equivalence tests (land in this PR, stay in the tree)

- `crates/rrn-ledger/tests/replay_dispatch_equivalence.rs`: keep today's
  `apply` verbatim as `mod reference` (it is `fn apply(&mut self, …)` on
  `LedgerSnapshot`; copy the *decode chain* into a free function that returns
  an enum of the decoded record, and drive a reference snapshot with it —
  or, simpler, snapshot the `LedgerSnapshot` on `main` by adding a `#[doc(hidden)]
  pub fn derive_trial_decode` kept only for the test). Proptest over logs
  mixing every ledger kind, vouches, marketplace records, governance records,
  malformed bytes, and maps with a wrong-kind/shape combination: `derive_to`
  new == reference (needs `PartialEq` on `LedgerSnapshot` — derive it or
  compare via a canonical dump of `iter()` + certificates + nonces + dedup
  slots, whichever exists).
- Extend TP.3's `scoring_context_equivalence` generators with malformed and
  wrong-kind entries (the reference oracle there still trial-decodes, so it
  doubles as the scanner equivalence test).
- `rrn-marketplace`: a proptest that `compute_all` new == old on random
  listing lifecycles, with the old implementation kept as a reference in the
  test.
- Precondition 1's per-kind "wrong fields under a known kind is skipped"
  test.
- All cross-platform fixture tests unchanged and passing (they pin bytes, not
  readers, but they are the canary for any decode-path drift).

## Measure

Before/after `exec_time`:

| Test | Why |
|---|---|
| `rrn_ledger` `tests/cert_backed_spends.rs::the_floor_is_never_breached_by_admitted_operations` | replay per op (AUDIT H3): 30 s local |
| `rrn_station` `core::tests::marketplace_search_clamps_an_oversized_limit` and `browse_over_the_socket_clamps_an_oversized_limit_too` | lifecycle scans (H5): 22.6 s each local |
| `rrn_governance` unit and `rrn_dispute` `jury`/`equivocation` binaries | post-TP.3 residual replay cost |
| `rrn_station` `tests/outage_72h.rs` (4 tests) | daemon path: every RPC derives |

Target: cert proptest ≤ 25 % of before; the two marketplace tests ≤ 20 %;
`outage_72h` ≤ 50 %.

## Acceptance

```sh
cargo nextest run -p rrn-crypto -p rrn-ledger -p rrn-reputation -p rrn-marketplace
PROPTEST_CASES=512 cargo nextest run -p rrn-ledger --test replay_dispatch_equivalence
cargo nextest run --workspace && cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings && cargo fmt --check
cargo +nightly fuzz build          # from fuzz/; unchanged targets still build
scripts/test-timings.sh libtest -p rrn-ledger -p rrn-station
```

CI green; PR body has the before/after table, the list of files converted in
§4 with the justifying test for each, and a sentence confirming Precondition
1 for every kind in the table.

## Out of scope

- Changing any record's encoding, adding a `kind` column to `log_entries`, or
  caching parsed values across queries.
- Governance/dispute/protocol readers beyond §4's measured list.
- The `Engine` per-submission derive (README optional follow-up).

## Invariants

- Replay is still a pure function of the entry bytes and the station key;
  "unknown kind → skip", "known kind, bad shape → skip", and every hard-error
  path are unchanged.
- One depth check and one dCBOR parse per entry per reader.
- No new dependencies anywhere; `rrn-crypto` gains one pure function.
