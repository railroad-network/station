# Ticket template and finding map — security audit 2026-10

Tickets in this folder are executed by Opus, one per session, under
`.tickets/phase_3/PROCESS.md` plus the deltas in this folder's `README.md`.
They fix findings from the October 2026 audit:
`docs/security/audit-2026-10.md` (station, findings `RRN-A-013…053`) and
`../mobile/docs/security/audit-2026-10.md` (mobile, `RRN-M-011…030`).
Audited commits: station `791db58`, mobile `23db157`. Line numbers in a ticket
are as of those commits — hints, re-grep before editing.

## Finding IDs (final)

Station:
- RRN-A-013 High — malformed hex in an unauthenticated `/pair` request panics the core thread (`unhex`, core.rs:7592); no panic containment
- RRN-A-014 High — contract charge sweep loops without bound (unbounded `Custom(secs)`/`duration_periods`, party `started_at`, self-inquiry allowed)
- RRN-A-015 High — negative offers / agreed prices / per-period contract amounts are accepted; the provider is debited; no floor or tier check on charges
- RRN-A-016 High — the DTN door admits debits from never-enrolled keys; the −20 floor is per throwaway key (credit can be minted)
- RRN-A-017 High — established standing can be manufactured in one settlement window (self-sends count, unenrolled keys accrue, velocity limit only logs, unanchored voucher anchors) → bootstrap grace ends, founders leave electorate and jury pool
- RRN-A-018 Medium — DTN receipt cache keyed on record hashes; a refusal can be planted for someone else's record; transient refusals cached forever
- RRN-A-019 Medium — a cert-backed spend can be voided by its signer (return the certificate, burn the nonce, window games) with no equivocation record; `offline_spend_verify` misses the checks the station applies first
- RRN-A-020 Medium — the debt floor reads the `balances` cache, which never sees contract charges, is not written atomically with the log, and is never rebuilt
- RRN-A-021 Medium — ordinary jury verdicts and escalation ballots are windowed on the voter's own `cast_at`
- RRN-A-022 Medium — any settled payment naming a listing consumes its stock (no receiver == provider check)
- RRN-A-023 Medium — pairing code is 32 bits over two static keys with no commitment; the pair request is not bound to a station (station half of RRN-M-001)
- RRN-A-024 Medium — channel responses are bound to neither recipient nor request; nonces restart at re-pair (supersedes RRN-A-010)
- RRN-A-025 Medium — peer port: unauthenticated full-log read, unbounded request line, whole-log load per request (RRN-A-003 still open)
- RRN-A-026 Medium — `rrn paper show` reports "signature ok" for a certificate/receipt/voucher signed by any key
- RRN-A-027 Medium — `rrn wallet confirm <id>` signs from a bare id; a payment request debits the confirmer
- RRN-A-028 Medium — restoring a whole-directory wallet backup bypasses the re-anchor gate; the next signature forks the chain (recorded as equivocation)
- RRN-A-029 Medium — recovery-ceremony fingerprint is 40 bits of a bare key hash, grindable
- RRN-A-030 Medium — the VMK boot-ceremony console fingerprint can never match what a holder's phone shows
- RRN-A-031 Medium — `station recovery restore --from-backup` accepts an archive anyone can forge (ledger, pairing list, config → code execution)
- RRN-A-032 Medium — encrypted profile: the runbook leaves the backup-decrypting passphrase on the unencrypted root
- RRN-A-033 Medium — a charter amendment's replacement charter is not validated and not shown to voters
- RRN-A-034 Medium — concluded governance outcomes are re-judged under the current charter; the sweep enacts previously failed proposals
- RRN-A-035 Medium — governance derivation is quadratic in proposals on the single core thread
- RRN-A-036 Medium — Reticulum: forged frames pin economic airtime (request-missing and receipt-poke loops, uncapped outbound cache)
- RRN-A-037 Medium — unbounded permanent writes: `rrn.net.binding` destination, vouch statement/community, contract `performance_metrics`, governance scope/reason/new_charter; from never-enrolled keys over DTN
- RRN-A-038 Low — unchecked arithmetic on caller/party integers; release builds have overflow checks off, debug builds panic the core
- RRN-A-039 Low — `/pair` pending table unbounded, no token replay cache, re-confirm resets the nonce; `/subscribe` replays the ledger per wake; `reputation_band` forces a replay and persists a row
- RRN-A-040 Low — any paired member reads any member's balance, transactions, nonce, and every dispute incl. live juror verdicts (RRN-A-004 still open, wider)
- RRN-A-041 Low — contract notice/start run on party timestamps; charges bypass the tier gate; inquiry/contract validity re-decided on read against the reputation cache
- RRN-A-042 Low — equivocation cases cannot be ruled on: no ballot or re-seat path exists outside tests
- RRN-A-043 Low — governance edge cases: deadlock at exactly three established members; freeze not held in the activation second; `governance_charter_sign` signs an opaque blob; emergency declaration dead-ends when the electorate shrinks
- RRN-A-044 Low — `rrn wallet`: certificate history local-only; `recover --force` deletes before the replacement is durable; a phone-origin key cannot be made to sign; documented passphrase procedure lands in shell history, empty passphrase accepted
- RRN-A-045 Low — CLI text output prints attacker-controlled strings without neutralizing control characters
- RRN-A-046 Low — file and directory modes, socket chmod-after-bind, provisioning keyslot-passphrase window (RRN-A-006 still open)
- RRN-A-047 Low — restore is unverified, non-atomic, leaves stale WAL files; `verify_chain` still never runs at startup or restore (RRN-A-005 still open)
- RRN-A-048 Low — `RRN_PASSPHRASE` is inherited by the Reticulum sidecar and adapter; the LXMF adapter does not check the message signature
- RRN-A-049 Low — encrypted profile: SQLite temp files outside the container; migration leftover detection covers four names
- RRN-A-050 Low — identity: non-canonical bech32m accepted; shard payloads unauthenticated; recovery session accepts indices above 16; wallet KDF costs unclamped; zeroization gaps
- RRN-A-051 Low — storage: receipt-delivery rows keyed by record hash alone; log content hash excludes the signer; tail read outside the write transaction, no data-dir lock
- RRN-A-052 Low — supply chain and CI: write-scoped workflow token, actions pinned by tag, no branch protection, `lru` advisory (RRN-A-008), unpinned pip hashes, no fuzz targets for `rrn-protocol`/`rrn-mobile-ffi`
- RRN-A-053 Info — smaller observations

Mobile:
- RRN-M-011 High — amounts on action buttons drop the sign: a −20.00 offer reads "Accept 20.00"
- RRN-M-012 Medium — a payment request (negative-amount proposal) is presented as an incoming payment
- RRN-M-013 Medium — Android Back after wallet creation re-runs generation with the wiped passphrase and overwrites the wallet
- RRN-M-014 Medium — `SignCharter` signs a body re-fetched at tap time, not the one displayed
- RRN-M-015 Medium — the phone signs confirmations, verdicts, votes and ballots over an id whose meaning it takes from station JSON
- RRN-M-016 Medium — pairing code still 32 bits (RRN-M-001 open); a spoofed advertisement replaces a discovered station's host
- RRN-M-017 Medium — recovery fingerprint is 40 bits; VMK ceremonies show a code that cannot match the console
- RRN-M-018 Low — replies bound by nonce only; the nonce restarts after restore/recovery (RRN-M-009)
- RRN-M-019 Low — a held shard is silently replaced by any scanned payload naming the same owner; holder address never checked
- RRN-M-020 Low — refresh copy says old pieces "stop working"
- RRN-M-021 Low — Android keystore gates are weaker than documented
- RRN-M-022 Low — biometric choice never persisted at onboarding
- RRN-M-023 Low — "Lock" drops JS references only; key handles never destroyed; factory reset does not lock
- RRN-M-024 Low — unauthenticated HTTP error bodies rendered; no response size cap; redirects followed
- RRN-M-025 Low — a discovered station's host is not validated and becomes the permanent endpoint
- RRN-M-026 Low — the active station is "lowest address"
- RRN-M-027 Low — counterparty text unfiltered; memo used as row title; notification content on the lock screen; Send review shows a truncated address
- RRN-M-028 Low — background credential survives unpairing; nonce and cursor never cleared
- RRN-M-029 Low — CI and release: no advisory gate, APK not verifiable by the recipient, release build falls back to the debug key, R8 off (RRN-M-006)
- RRN-M-030 Info — smaller observations and stale copy

## Ticket file format

File name: `SEC.<n>-<kebab-title>.md` (station) or `SEC.M<n>-<kebab-title>.md`
(mobile). Keep each ticket between roughly 60 and 160 lines: precise, not
padded. Model on `.tickets/phase_2/T2.11.3-ledger-station-signer-pinning.md`.

```
# SEC.<n> — <title>

**Repo:** station | mobile
**Fixes:** RRN-A-0xx (Severity), …
**Crates / paths:** …
**Depends on:** SEC.x merged | none. (ADR / maintainer decision needed? say so)
**Branch:** `fix/<kebab>`            (docs-only: `docs/<kebab>`)
**PR title:** `<conventional commit title — no ticket id, no model names>`

> **Provenance.** Two to six lines: what the audit found, how it was
> verified (reproduced by a test / traced by reading), and why it matters.

## Goal
What is true after this ticket, stated as behavior.

## Pre-decisions (maintainer-recorded; implement as written)
Numbered. Every choice the implementer would otherwise have to guess: exact
bounds, constants, error variants and refusal slugs, wire/fixture impact,
which side of an ambiguity. If a choice changes a locked ADR rule or a wire
format and you are not sure the maintainer would accept it, do NOT decide it
here — list it under "Needs maintainer decision" and write the ticket so the
session STOPS there.

## Needs maintainer decision (omit if none)

## Read first
Files with line hints, ADR sections, existing tests to copy from.

## Design (implement exactly)
### Step 1 — …
Each step: what to change, where, and the check to run after it.

## Tests (must exist and pass)
Named tests with one line each on what they assert. Include the regression
test that fails today (the audit's reproduction, if one is given to you).

## Docs
Exact threat-model / runbook / spec / ADR-note sentences to add or correct
(the audit lists doc/code mismatches; fix the ones this ticket makes true).
Every station ticket that closes a finding adds an "**Update (date, PR #N)**"
paragraph under that finding in `docs/security/audit-2026-10.md`, the way
RRN-A-001 was updated in the August report.

## Acceptance
Commands and observable results. The PROCESS.md verification gate always
applies; list only what is specific to this ticket.

## Out of scope
What a neighbouring ticket covers (name it by SEC id).

## Reviewer prompt must include
Three to six specific things the code-review subagent must check.
```

Rules for ticket authors:
- Verify every file path, function name and line hint against the tree at the
  audited commit before writing it down. A ticket that names a function that
  does not exist costs an Opus session.
- No wire-format or fixture change without saying so in bold and naming the
  mobile ticket that consumes it.
- New refusal reasons go through `rrn_protocol::receipt::RefusalReason` + the
  registry in `docs/spec/dtn-bundles.md` §3.
- Station code may not put ticket ids or audit-finding ids in source or
  comments; PR bodies cite the audit finding id (a durable record) and the ADR.
- Write only inside `.tickets/security-2026-10/`. Do not touch any other file
  in either repo.
