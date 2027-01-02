# Architecture Decision Records

An Architecture Decision Record (ADR) captures a single significant design
decision, the context that motivated it, and the alternatives that were
considered and rejected. ADRs answer the question a future contributor (or
auditor) will inevitably ask: "why did we do it this way?"

## When to write one

Write an ADR whenever a decision is **locked** — meaning the project commits
to it and treats deviation as requiring a new decision, not a quiet drift.
Examples: choice of a core language or library, a cryptographic primitive, a
wire format, a storage engine, a licensing model, or a security boundary.

Small implementation details that are easy to change later (variable names,
internal module layout, etc.) do not need an ADR.

## Format

ADRs follow the [MADR](https://adr.github.io/madr/) (Markdown Architecture
Decision Records) convention, using the structure in
[`template.md`](template.md):

- **Status** — proposed, accepted, rejected, deprecated, or superseded
- **Context** — the forces and constraints that motivate the decision
- **Decision** — what was decided
- **Consequences** — what becomes easier or harder as a result
- **Alternatives Considered** — what else was evaluated, and why it lost

## Numbering and lifecycle

- Files are named `NNNN-kebab-case-title.md`, numbered sequentially starting
  at `0001`.
- **ADRs are append-only.** If a decision changes, write a new ADR that
  supersedes the old one (and mark the old one's Status accordingly) — don't
  edit history.
- Keep each ADR to a single decision; don't bundle unrelated choices.

## Index

The **Status** column is the ADR's own status line. An ADR marked *Proposed*
whose decision has shipped is one the maintainer has not yet formally ratified;
the code follows it regardless, and ratification is recorded as a dated note in
the ADR, never by rewriting it. Phase numbers inside ADRs 0001–0016 use the old
scheme (ADR-0017 renumbered: Phase 2 is now single-community resilience).

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-rust-workspace-and-dual-license.md) | Rust workspace and dual license | Accepted |
| [0002](0002-canonical-serialization-dcbor.md) | Canonical serialization via deterministic CBOR (`dcbor`) | Accepted |
| [0003](0003-bech32-address-format.md) | Human-readable address format: bech32m with HRP `rrn` | Accepted |
| [0004](0004-own-shamir-implementation.md) | Own Shamir's Secret Sharing implementation over GF(256) | Accepted |
| [0005](0005-station-signed-settlement.md) | The station signs settlement and cancellation records | Accepted |
| [0006](0006-m1-client-architecture.md) | The mobile client holds the keys; the station is a local backend | Accepted |
| [0007](0007-rust-mobile-ffi-uniffi.md) | uniffi-rs generates the mobile bindings to our Rust crypto | Accepted |
| [0008](0008-mobile-station-transport.md) | The mobile↔station envelope is the security boundary; the transport is a dumb carrier | Accepted |
| [0009](0009-universal-reputation-algorithm.md) | One reputation formula runs on every station and no community can tune it | Accepted |
| [0010](0010-marketplace-data-model.md) | A listing is a signed record on the log; the search index is a view that can be thrown away | Accepted |
| [0011](0011-oracle-tier-model-phase-1.md) | The Phase-1 oracle ladder: two serviceable tiers, a blocked ceiling, and a derived reputation stake | Accepted |
| [0012](0012-charter-format-and-amendments.md) | The Charter: a self-bootstrapping constitutional document, and how a community changes it | Accepted |
| [0013](0013-federation-transport-reticulum.md) | Federation and collapse-mode transport is pluggable; Reticulum is the adopted backend, run as an external sidecar | Accepted |
| [0014](0014-phase-1-dispute-resolution.md) | Phase-1 dispute resolution: a sortition jury with a governance backstop, and the Tier-2 stake that finally bites | Proposed |
| [0015](0015-electorate-bootstrap-grace.md) | Bootstrapping the electorate: a governance and dispute grace so a young community can actually govern | Proposed |
| [0016](0016-station-backup-and-key-recovery.md) | Station backup and key recovery: an encrypted archive whose key survives a lost passphrase | Proposed |
| [0017](0017-resilience-before-federation.md) | Single-community resilience comes before federation | Accepted |
| [0018](0018-debt-floor.md) | A debt floor bounds how far a member can sign themselves into debt | Proposed |
| [0019](0019-confirmation-freshness-bound.md) | A freshness bound on `confirmed_at` protects the dispute window | Accepted (superseded for delay-tolerant sync by ADR-0022) |
| [0020](0020-single-writer-log-dtn-submission.md) | The community log keeps one writer; resilience is delay-tolerant submission, not multi-writer merge | Accepted |
| [0021](0021-escrowed-offline-spending-certificates.md) | Escrowed offline spending certificates bound the debt floor under partition | Accepted |
| [0022](0022-admission-clock-time-trust.md) | The admission clock: the station's clock at admission is the only window-bearing clock | Accepted |
| [0023](0023-emergency-governance-modes.md) | Emergency governance: deciding faster in a crisis without building a coup lever | Accepted |
| [0024](0024-station-at-rest-encryption-key-ceremony.md) | Station at-rest encryption: a member-keyed encrypted volume unlocked by a boot ceremony | Accepted |
| [0025](0025-equivocation-dispute-cases.md) | Equivocation cases are a distinct jury case kind with a Lapsed default and identity-anchored sortition | Accepted |
| [0026](0026-reticulum-sidecar-ratified.md) | The Reticulum sidecar is ratified: pinned `rnsd` 1.5, driven from the station, native Rust deferred | Accepted |
| [0027](0027-emergency-declaration-activation-and-ttl.md) | Emergency declaration activation is a single first-crossing event, and a part-signed declaration expires | Accepted |
| [0028](0028-non-mobile-member-wallet.md) | A self-custody CLI member wallet: the non-mobile member device, a sealed-channel client with an offline outbox | Accepted |
| [0029](0029-federation-identity-profiles-and-carriage.md) | Federation identity, community profiles, and the federation carriage protocol | Accepted |
| [0030](0030-treaties-ratification-depth-lifecycle.md) | Treaties: ratification, depth, lifecycle, and suspension | Accepted |
| [0031](0031-cross-community-credit-treaty-accounts.md) | Cross-community credit: treaty accounts and the prepare/commit protocol | Accepted |
| [0032](0032-recognition-portable-standing-cross-community-marketplace.md) | Recognition: portable standing across communities and the cross-community marketplace | Accepted |
| [0033](0033-oracle-tiers-3-and-4.md) | Oracle Tiers 3 and 4: artifact evidence, witnesses, and cross-community validation | Accepted |
| [0034](0034-community-tribunal-and-federation-arbitration.md) | The community tribunal and federation arbitration | Accepted |
| [0035](0035-writer-succession-and-lineage-pinning.md) | Writer succession and lineage-aware signer pinning | Accepted |
| [0036](0036-predictive-matching-v0.md) | Predictive matching, version 0 | Accepted |
| [0037](0037-localization-codes-on-the-wire-readers-translate.md) | Localization: the wire carries codes, readers translate | Accepted |
| [0038](0038-enrollment-and-standing-accrual.md) | Enrollment: who may go into debt and whose activity earns standing | Accepted |
| [0039](0039-cosign-threshold-clamps-at-every-electorate-size.md) | The co-sign threshold clamps to the electorate at every size | Accepted |
| [0040](0040-certificate-backed-spends-cannot-be-voided-by-their-signer.md) | A certificate-backed spend cannot be voided by its signer | Accepted |
| [0041](0041-a-certificate-backed-spend-takes-no-number.md) | A certificate-backed spend takes no number in its sender's sequence | Accepted |
| [0042](0042-a-receiver-delivers-the-certificate-backed-spend-it-confirms.md) | A receiver delivers the certificate-backed spend it confirms | Accepted |
| [0043](0043-a-jury-nobody-chooses-and-that-can-finish.md) | A jury nobody can choose, and that can finish | Accepted |
| [0044](0044-a-case-is-seen-by-the-people-in-it.md) | A case is seen by the people in it | Accepted |
| [0045](0045-an-appeal-needs-votes-against-the-jury.md) | An appeal needs real votes against the jury, and gets its full time | Accepted |
| [0046](0046-only-a-false-confirmation-costs-standing.md) | Only a false confirmation costs standing | Accepted |
| [0047](0047-a-delivery-and-its-answer-open-only-to-their-reader.md) | A delivery and its answer open only to their reader | Accepted |
| [0048](0048-a-member-can-ask-which-cases-need-them.md) | A member can ask which cases need them | Accepted |
| [0049](0049-a-lost-key-is-retired-not-revoked.md) | A lost key is retired, not revoked | Accepted |
| [0050](0050-a-vouch-given-early-counts-once-its-giver-is-established.md) | A vouch given early starts to count once its giver is established | Accepted |
| [0051](0051-vouching-for-a-fake-costs-standing.md) | Vouching for a fake costs standing | Accepted |
| [0052](0052-an-outbox-position-is-not-a-promise.md) | An outbox position is not a promise: two copies of one wallet are no offence | Accepted |
| [0053](0053-a-receipt-is-read-as-the-station-signed-it.md) | A receipt is read as the station signed it, and a refusal says why | Accepted |
| [0054](0054-a-members-daily-write-allowance.md) | A member's daily write allowance | Accepted |
| [0055](0055-a-restored-station-waits-before-it-settles.md) | A restored station waits before it settles | Accepted |
| [0056](0056-a-member-starts-a-proposal-or-an-emergency-from-their-own-device.md) | A member starts a proposal or an emergency from their own device | Accepted |
| [0057](0057-a-receiver-can-say-no-to-a-payment.md) | A receiver can say no to a payment, and a payer cannot take one back | Accepted |

See also [`docs/threat-model.md`](../threat-model.md) for the project's living
threat model, which references decisions recorded here, and the docs site's
[ADR index](https://railroadnetwork.org/reference/adrs.html), generated
from this directory.
