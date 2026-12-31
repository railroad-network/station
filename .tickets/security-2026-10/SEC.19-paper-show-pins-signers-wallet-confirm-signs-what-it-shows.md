# SEC.19 — `rrn paper show` pins signers; `rrn wallet confirm` signs what it shows

**Repo:** station
**Fixes:** RRN-A-026 (Medium), RRN-A-027 (Medium).
**Crates / paths:** `rrn-ledger` (new `src/offline_spend.rs`, `src/transaction.rs`),
`rrn-mobile-ffi` (`src/cert.rs` body; new `src/record.rs` + one additive UDL function; `Cargo.toml` gains `rrn-governance`), `rrn-station`
(`src/core.rs`), `rrn-cli` (`src/paper.rs`, `src/paper/tests.rs`, `src/wallet.rs`,
`tests/it/wallet_e2e.rs`), `scripts/demo-phase-2-{wallet,paper}.sh`, docs.
**Depends on:** none. No ADR change, no CBOR/fixture change. **One additive FFI
function, `signed_record_open` (Pre-decision 8) — consumed by SEC.M3.**
**Wire addition: one new member-channel read, `signed_record` — consumed by SEC.M3
(RRN-M-015).** Coordinates with SEC.8 (Pre-decision 2) and SEC.20 (Pre-decision 4).
**Branch:** `fix/cli-pinned-verification-and-confirm-from-bytes`
**PR title:** `fix(cli): pin paper-show signers and confirm only a verified, displayed proposal`

> **Provenance.** Traced by reading at `791db58`. RRN-A-026: `inspect_certificate`
> (`paper.rs:522-555`) prints "station signature ok" for any self-consistent
> signature; `inspect_receipt` (`:472-520`) accepts a receipt whose signer equals the
> station *it names itself*; `inspect_spend_voucher` (`:557-644`) checks no receiver,
> cap, history or expiry and only counts the history. The runbook
> (`community-setup.md:937-940`) tells a receiver to rely on it; the threat model
> (`:3460-3464`) says the unpinned limit "is stated in the command output" — it is
> not. The FFI's `offline_spend_verify` (`rrn-mobile-ffi/src/cert.rs:273-376`) does
> these checks; the CLI shares none of it. RRN-A-027: `cmd_confirm`
> (`wallet.rs:1232-1247`) signs a confirmation from a bare hex id; a negative proposal
> debits the confirmer (`engine.rs:317-324`, ADR-0018), so "confirm this id, I paid
> you" yields a signed debit. The phone has the same gap (RRN-M-012/015).

## Goal

1. One offline-spend verifier, in `rrn-ledger`, called by the FFI and by
   `rrn paper show`; the FFI's verdicts are unchanged.
2. `paper show` calls a station-signed artifact verified only when its signer is the
   pinned station (`--station`); otherwise text and JSON say the signer was **not
   checked**, and `"verified": false`.
3. The station serves, over the member channel, the canonical signed bytes of a
   transaction proposal or governance proposal by content id (`signed_record`), so
   every client that signs over such an id can check the bytes hash to it.
4. `rrn wallet confirm` signs only a proposal it has verified (fetched by id, or read
   from a carried voucher or bundle), shows who pays whom, refuses one not addressed to
   the member, and refuses a payment request (the member pays) without `--accept-debit`.

## Pre-decisions (maintainer-recorded; implement as written)

1. **Lift, do not rewrite.** New `rrn_ledger::offline_spend`: `pub enum
   OfflineSpendVerdict` (the FFI's variants minus `MalformedCertificate`/
   `MalformedProposal`, which stay decode-level in the FFI) and `pub fn
   verify_offline_spend(cert: &SignedHeadroomCertificate, proposal: &SignedProposal,
   history: &[Option<SignedProposal>], receiver: &Address, station: &PublicKey, now:
   i64) -> OfflineSpendVerdict`. A `None` history item is one the caller could not
   decode; it yields `MalformedHistory` **at the history step**, so the check order of
   `cert.rs:280-376` survives exactly. Add `fn slug(&self) -> &'static str`: `ok`,
   `bad-certificate-signature`, `bad-proposal-signature`, `cert-member-mismatch`,
   `cert-not-referenced`, `wrong-receiver`, `not-a-debit`, `cert-expired`,
   `proposal-expired`, `proposal-inadmissible`, `overspent`, `malformed-history`.
   `rrn_mobile_ffi::offline_spend_verify` keeps its signature, decodes the envelopes,
   calls the ledger function and maps 1:1. Every test in `cert.rs` `mod tests` passes
   **unchanged** — that is the parity proof.
2. **SEC.8 coordination.** SEC.8 changes what this verifier checks. If SEC.8 has
   merged, lift the function as it then stands; if not, SEC.8 edits the lifted
   function. Add no checks here; say which case applied in the PR body.
3. **`paper show` flags:** `--station <rrn1…>` (pin for certificates, receipts, a
   voucher's certificate) and `--receiver <rrn1…>` (the verifying receiver of a
   voucher). `cmd_show` reads the clock once; every `inspect_*` takes `pins: &ShowPins
   { station: Option<Address>, receiver: Option<Address> }` and `now: i64`. Per
   artifact, JSON gains `"signer"` (rrn1), `"signature_valid"`, `"signer_checked"`
   (pin given) and keeps `"verified"`:
   - certificate: `verified = signature_valid && signer == pin && now <= expires_at`,
     plus `"expired": bool`;
   - receipt: `verified = signature_valid && signer == pin && payload.station == pin`;
   - voucher: with both pins, `"verdict": <slug>` and `verified = (verdict == "ok")`
     (+ `"remaining_centi"` on ok); with either missing, today's structural lines,
     `"verdict": null`, `verified = false`.
   Text, exact: pinned and matching → `station signature ok (pinned <short>)`; pinned,
   other signer → `SIGNED BY ANOTHER KEY <short> — not the station <short>`; no pin →
   `signature valid, by an UNKNOWN key <short> — not checked against a station (pass
   --station rrn1…)`; bad → `SIGNATURE INVALID`. Bundles keep their per-entry check and
   gain one line: `entry signatures are checked against each entry's own author;
   whether the author is a member is decided by the station`. Exit status unchanged.
4. **The read, `signed_record`** — member channel (`route_channel_method`) and
   `channel_method_is_replica_safe` (a replica holds the pulled log). Params
   `{"id": "<64 hex>"}`. Lookup `AppendLog::admission_of(&Hash)` → `get(seq)` (indexed,
   `migrations/0004_log_content_hash_index.sql`). Serve only `kind` ∈
   {`rrn.tx.proposal`, `rrn.gov.proposal`} (peek `kind` from the canonical map as
   `OutboxEntry::record_kind` does, `rrn-protocol/src/outbox.rs:115`). Result:
   `{"kind", "body_hex", "signer_hex", "signature_hex", "seq"}` — `body_hex` is
   `StoredPayload.bytes` (the canonical bytes the author signed; `Hash::of(body)` is
   the id), the other two verbatim from the log row. An unknown id and an unserved kind
   both answer `(rpc::INVALID_PARAMS, "no servable record with that id")`. No write,
   no cache row, no replay. **Scope:** any paired member — the same audience as today's
   `transactions`/`dispute`/`governance_proposal` reads (RRN-A-040). **SEC.20 handoff:**
   apply to a `rrn.tx.proposal` served here the scope SEC.20 gives `transactions`, plus
   the dispute audience (jurors and the escalation electorate sign over these ids);
   governance proposals stay community-readable.
5. **Open helper (pure, `thiserror`):** `rrn_ledger::transaction::open_signed_proposal(
   signer: &PublicKey, sig: &Signature, body: &[u8], expected: &TransactionId) ->
   Result<SignedProposal, OpenProposalError>`; variants, checked in this order:
   `IdMismatch` (`Hash::of(body) != expected`), `Malformed` (not canonical, or not
   `rrn.tx.proposal`), `BadSignature`, `SignerNotSender`.
6. **`rrn wallet confirm [<tx_id>] [--from <file>] [--accept-debit]`**, one of
   `tx_id`/`--from` required. Online (no `--from`): `signed_record` →
   `open_signed_proposal`. Offline (`--from`): QR-text lines (`rrnspend:` voucher, or
   `rrnp:` bundle chunks via `PaperReassembler`) or a raw `payload.bundle`. A voucher's
   proposal is the one (a given `tx_id` must equal it) and the voucher must also pass
   `verify_offline_spend` against the wallet's pin and own address (else refuse with the
   slug). In a bundle, the entry whose `record_hash()` equals `tx_id` (required) is
   opened from `record_signer`/`record_sig`/`record_bytes`. Then, in order: refuse
   `receiver != own address` ("this proposal is not addressed to you"); refuse
   `now > expires_at` ("this proposal has expired"); print the summary; refuse
   `amount_centi < 0` without `--accept-debit`. `require_signable` and `unlock` run
   only after these pass. Summary, exact: `PAYMENT REQUEST: you would PAY <amt> to
   <sender>` | `<sender> pays you <amt>` | `<sender>: no money moves (0.00)`, then
   `memo:`/`tier:`/`expires:` lines. Debit refusal: `<summary>\nThis is a payment
   request — confirming it debits YOU. Re-run with --accept-debit to sign it.` JSON adds
   `"direction": "you-pay"|"you-receive"|"none"`, `"proposal_amount_centi"` (signed,
   as on the record) and `"counterparty"`.

8. **FFI `signed_record_open` — the phone's verifier for the `signed_record` read
   (SEC.M3 consumes it; the mobile rule is that record verification lives in Rust).**
   New `crates/rrn-mobile-ffi/src/record.rs`, exported in the UDL as
   `[Throws=RecordError] VerifiedRecord signed_record_open(string kind, bytes body,
   bytes signer, bytes signature, bytes expected_id);`. `VerifiedRecord` is a UDL enum:
   `TransactionProposal { id, sender, receiver, amount_centi, memo?, listing_id?,
   cert_id?, effective_tier, nonce, proposed_at, expires_at }` (built from
   `open_signed_proposal`, Pre-decision 5) | `GovernanceProposal { id, author, title,
   body, kind, scope?, emergency_expires_at?, created_at, voting_ends_at,
   implementation_at }` (built by checking `Hash::of(body) == expected_id`, decoding via
   `rrn_governance::proposal::Proposal::try_from(CBOR)` (`proposal.rs:991`) with the
   depth-guarded decode the other FFI boundaries use, `verify_strict` over `body`, and
   `signer == author`). Addresses as `rrn1…` strings, ids as 64-hex, amounts `i64`.
   `RecordError` variants mirror `OpenProposalError` (`IdMismatch`, `Malformed`,
   `BadSignature`, `SignerNotSender` — named `SignerNotAuthor` for a governance
   proposal) plus `UnknownKind` for any `kind` other than the two served. Add
   `rrn-governance` to `rrn-mobile-ffi/Cargo.toml` (it already depends on
   `rrn-ledger`, which `rrn-governance` builds on — no layering change). Tests:
   one round-trip per variant, and each error variant once. Field names are
   adjusted to the real struct fields at implementation; the mobile side follows
   the merged UDL.

## Read first

- `crates/rrn-cli/src/paper.rs:60-72` (`Show`), `:366-407`, `:472-644`, `:680-715`,
  `:751-784`, `:899-921` (`verify_and_render_receipt` — the pinned pattern).
- `crates/rrn-mobile-ffi/src/cert.rs:172-376` and its tests; `rrn_mobile_ffi.udl:105-115`.
- `crates/rrn-cli/src/wallet.rs:199-204` (`Confirm`), `:1232-1247`, `:1392-1422`
  (`cert_import`'s QR/hex parsing, reuse it), `:2003-2045` (`decode_envelope`).
- `crates/rrn-station/src/core.rs:4285-4310` (`channel_outbox_head`, a read to copy),
  `:5658-5760`, `:7109-7136`; `rrn-storage/src/log.rs:42-62,291-345`.
- `crates/rrn-ledger/src/transaction.rs:44,138-290`; `engine.rs:242-248,317-324`.
- ADR-0021 §3 (receiver ritual), ADR-0018 (which side a proposal debits), ADR-0008.
- `.tickets/security-2026-10/SEC.M3-*.md` Part B — the phone consumer of Pre-decision 4.

## Design (implement exactly)

### Step 1 — ledger verifier, FFI delegation
Pre-decisions 1–2. Check: `cargo test -p rrn-mobile-ffi` green with `cert.rs` tests
unchanged; new ledger tests green.
### Step 2 — `open_signed_proposal` + `signed_record`
Pre-decisions 4–5. Check: the station unit tests below.
### Step 2b — FFI `signed_record_open`
Pre-decision 8. Check: `cargo test -p rrn-mobile-ffi`; `cargo deny check` (new
intra-workspace dep only).
### Step 3 — `paper show`
Pre-decision 3. Update `inspect`'s doc comment (`:369-373`); captions
(`caption_summaries`) keep using `summary`.
### Step 4 — `wallet confirm`
Pre-decision 6. `demo-phase-2-wallet.sh:125,132-133`: the confirm is now online —
narrate "The member checks the proposal against the station's copy and confirms; the
confirmation still travels on paper". Add `--station "$OP_ADDR"` to `paper show` at
`demo-phase-2-paper.sh:134,157` and `demo-phase-2-wallet.sh:145`. Run both demos.

## Tests (must exist and pass)

- **`wallet_e2e::confirm_shows_payment_request_and_requires_accept_debit`**
  (regression, fails today): member B pairs; the test loads B's key from its
  `member.rrnwallet` (`WalletContents::load_from_file`) and submits a hand-signed −5.00
  proposal to A via `ChannelClient::call(.., "submit_proposal", {"signed_proposal":
  frame})`. `wallet confirm <id>` on A **fails** and stderr contains `you would PAY
  5.00`; with `--accept-debit` it succeeds, `direction == "you-pay"`,
  `proposal_amount_centi == -500`. On `main` the bare confirm succeeds silently.
- `wallet_e2e::confirm_refuses_a_proposal_not_addressed_to_you`.
- `wallet_e2e::confirm_from_carried_bundle_offline` (B pays A offline and exports
  `qr`; A, never paired, confirms `--from <sheet> <tx_id>`).
- `wallet_e2e::confirm_from_voucher_runs_the_receiver_ritual` (a voucher naming
  another receiver → refused `wrong-receiver`).
- **`paper::tests::certificate_signed_by_throwaway_key_is_not_verified`** (regression,
  fails today): no pin → `verified == false`, `signer_checked == false`, text has
  `UNKNOWN key`; pinned to the real station → `SIGNED BY ANOTHER KEY`.
- `paper::tests::self_named_receipt_is_not_verified_against_the_pin`;
  `paper::tests::voucher_verdicts_come_from_the_shared_verifier` (ok + remaining,
  `wrong-receiver`, `overspent`, `bad-proposal-signature`; a pin missing →
  `verdict: null`, `verified: false`).
- `offline_spend::tests::*` (`rrn-ledger`): ok; wrong-receiver; overspent;
  bad-certificate-signature; a `None` history item with an expired certificate reports
  `cert-expired` (order); a `None` item otherwise → `malformed-history`.
- `transaction::tests::open_signed_proposal_*`: one per error variant, plus ok.
- `core::tests::signed_record_returns_bytes_that_hash_to_the_id` (a proposal and a
  governance proposal: `Hash::of(body) == id`, `signer.verify(body, sig)` holds);
  `signed_record_refuses_other_kinds_and_unknown_ids_alike` (a confirmation's id and a
  random id get the same error); `replica_serves_signed_record`.

## Docs

- `docs/community-setup.md:937-940`: "…(the `rrnspend:` voucher the payer's wallet
  writes with `--voucher-out` carries what is needed). Check it with `rrn paper show
  --in voucher.txt --station <the station's rrn1…> --receiver <your rrn1…>`, or confirm
  straight from it with `rrn wallet confirm --from voucher.txt`; without both
  addresses `paper show` only checks that the signatures are self-consistent and says
  `verified: false`." Add `--station rrn1…` to the `paper show` example at `:788`. In
  §2.4 add: "`rrn wallet confirm` shows who pays whom before it signs; a payment
  *request* — you pay — needs `--accept-debit`."
- `docs/spec/qr-payloads.md` §7 (`:221-223`): the voucher is verified by the shared
  `rrn_ledger::offline_spend::verify_offline_spend`, which the FFI's
  `offline_spend_verify` and `rrn paper show --station … --receiver …` both call.
- `docs/threat-model.md` Paper credential layer `:3460-3464` — replace the *Residual*:
  "`show` checks a station-signed artifact against the station key only when given
  `--station`; without it the output says the signer was not checked and reports
  `verified: false`. Bundle entries are checked against their own authors; membership
  is the station's decision." Known limitations `:4308`: drop "structural check only".
  Mobile–station transport (`~3120`): add `signed_record` (two kinds, any paired
  member pending SEC.20, replica-safe, no write) and that a client signing over a
  content id checks the returned bytes hash to it.
- `docs/security/audit-2026-10.md`: **Update (<date>, PR #N)** under RRN-A-026 and
  RRN-A-027.
- CLI help changes: the docs site's `scripts/gen-reference.sh` needs a re-run in
  `../railroad-network.github.io` — say so in the PR body; do not edit that repo.

## Acceptance

- Gate green; both regression tests fail on `main` and pass on the branch.
- `git diff main -- crates/rrn-mobile-ffi/src/rrn_mobile_ffi.udl` adds only
  `signed_record_open`, `VerifiedRecord` and `RecordError` (no existing item
  changes); the `cert.rs` test module is unchanged.
- `./scripts/demo-phase-2-wallet.sh` and `./scripts/demo-phase-2-paper.sh` green.
- `grep -n 'station signature ok' crates/rrn-cli/src/paper.rs` hits only the pinned branch.

## Mobile handoff (SEC.M3)

**New read** `signed_record {"id": hex}` → `{"kind","body_hex","signer_hex",
"signature_hex","seq"}`. SEC.M3 Part B pre-decision 5 assumed bytes embedded in the
`transactions`/`dispute`/`governance_proposal` replies; the merged shape is this one
read by the id the phone is about to sign over — confirm, verdict and escalation ballot
fetch the `TransactionId`, vote and co-sign the `ProposalId`. Its TS verifier
(recompute `Hash.of(body)`, check kind, verify signer = sender/author) applies as
written, except that the verification runs in Rust: the phone calls the new FFI
`signed_record_open(kind, body, signer, signature, expected_id)` (Pre-decision 8) and
does no CBOR decoding in TypeScript. No new fixture.

## Out of scope

Bare-id `wallet vote`/`dispute` (not in the finding); control-character neutralization
of memo text (SEC.24); verifier parity checks (SEC.8); read scoping (SEC.20); charter
amendment display (SEC.17); the phone UI (SEC.M3).

## Reviewer prompt must include

1. Every existing FFI `offline_spend_verify` test yields the identical verdict, and the
   `Option` history keeps history checks last.
2. No `paper show` path prints "ok" or `verified: true` for a certificate, receipt or
   voucher without a matching `--station` pin; text and JSON agree.
3. `signed_record` serves exactly two kinds, writes nothing, answers unknown and
   unserved ids identically, and is on the replica allowlist.
4. `confirm` runs id → decode → signature → sender → receiver → expiry before unlock,
   and no input path (online, voucher, bundle) signs a negative amount without
   `--accept-debit`.
5. The station read returns the log row's bytes verbatim — no re-encoding — so
   `Hash::of(body_hex)` equals the id the client signs over.
