# 0041 — A certificate-backed spend takes no number in its sender's sequence

## Status

Accepted

Date: 2026-12-31

## Context

[ADR-0040](0040-certificate-backed-spends-cannot-be-voided-by-their-signer.md)
§5 exempted a certificate-backed spend from the nonce ordering check, so that
another record at its nonce cannot void it. It still folded the nonce of an
admitted spend into the sender's highest seen nonce, and the wallet still gave
such a spend the next number of the sender's sequence.

A certificate-backed spend is a record made to be handed over. The receiver
holds the sender's signed proposal, and an outbox entry's author need not be
its record's signer (`docs/spec/dtn-bundles.md` §3), so whoever holds the
proposal can deliver it. Delivered ahead of the sender's earlier ordinary
proposals, it moves the next nonce past all of them. Each is then refused
`nonce-gap`, and the sender has to sign it again, if they still have the
credit. ADR-0040 recorded this consequence as self-inflicted. It is not: the
sender does not choose who delivers first. A spend at `u64::MAX` also pinned
the sender's next nonce there for good.

## Decision

**A certificate-backed spend is outside the per-sender nonce sequence.**

1. **Replay records no nonce for it.** Only an ordinary proposal and a
   certificate request advance a sender's highest seen nonce. The engine neither
   checks nor records the nonce of a certificate-backed spend. This replaces the
   last sentence of ADR-0040 §5. The rest of §5 stands: replay protection for
   such a spend is content-id uniqueness, the certificate's cap and
   `CertBackedSpendLimit`.
2. **The wallet takes no number from its cursor for it.** The `nonce` field of
   the spend holds the number of spends the wallet has already signed against
   that certificate, which keeps their ids apart. The id covers `cert_id`, so it
   cannot collide with a spend against another certificate or with an ordinary
   proposal. Signing the spend does not advance the cursor, and a pending one
   does not hold the cursor up when `sync` reconciles it with the station. This
   amends ADR-0028 §4 for these spends.

No wire format, signed record kind, fixture or FFI signature changes. The phone
asks the station for its next nonce before each signature.

## Consequences

- Delivering a certificate-backed spend early, by anyone, leaves the sender's
  other records as admissible as before. Both consequences ADR-0040 attributed
  to the nonce exemption are gone.
- **Existing logs replay the same.** Replay reads the highest seen nonce only to
  answer what the next one is, so states, balances, certificates and commitments
  are unchanged. A member whose highest-numbered record is a certificate-backed
  spend gets a lower next nonce.
- **Upgrade order: deliver every outbox, upgrade the station and the wallets
  together, then run `rrn wallet sync` in each wallet.**
  - An older wallet takes cursor numbers for its certificate-backed spends,
    which an upgraded station no longer counts, so its later ordinary payments
    are refused `nonce-gap`.
  - An older station still counts the small numbers an upgraded wallet puts in
    them, which can pass the wallet's cursor and refuse its ordinary payments
    the same way.
  - An ordinary proposal signed before the upgrade above a certificate-backed
    spend is now ahead of the sequence and is refused `nonce-gap`. The signed
    bytes stay admissible until they expire: if the sequence reaches their
    number and a courier presents them again, they are admitted, even after the
    member has paid a second time. Delivering every outbox before the upgrade
    leaves no such record. A member who has one anyway checks
    `rrn wallet transactions` before paying again.
- A writer and a replica on different sides of the change disagree about next
  nonces until both are upgraded.
- *Residual:* ADR-0040's other residuals are unchanged, including the payer who
  never delivers the spend.

## Alternatives Considered

- **Keep the fold and have the wallet name the refused payments.** Rejected: the
  sender still signs each one again, and each receiver has to confirm the
  replacement.
- **Sign every certificate-backed spend at one fixed nonce.** Rejected: two
  otherwise identical spends signed in the same second would share an id, and
  the second would be refused as a duplicate.
- **Count the spend's nonce only when it is the sender's next.** Rejected: an
  early delivery would still take a number the sender had already given to an
  undelivered record.

## References

- [ADR-0040](0040-certificate-backed-spends-cannot-be-voided-by-their-signer.md)
  §5, amended here.
- [ADR-0028](0028-non-mobile-member-wallet.md) §4, amended here.
- [ADR-0021](0021-escrowed-offline-spending-certificates.md) — certificates and
  cert-backed spends.
- [ADR-0020](0020-single-writer-log-dtn-submission.md) — the outbox and
  delay-tolerant submission.
