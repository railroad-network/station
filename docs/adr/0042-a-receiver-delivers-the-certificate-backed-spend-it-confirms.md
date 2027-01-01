# 0042 — A receiver delivers the certificate-backed spend it confirms

## Status

Accepted

Date: 2026-12-31

## Context

A certificate-backed spend is "admitted unconditionally on arrival"
([ADR-0021](0021-escrowed-offline-spending-certificates.md)), but only if it
arrives. [ADR-0040](0040-certificate-backed-spends-cannot-be-voided-by-their-signer.md)
closed three ways for the payer to void such a spend and recorded a fourth as a
residual: the payer can simply not deliver it. The receiver's wallet put only its
confirmation in its outbox, so the station answered `not-proposed`, recorded no
transaction and no equivocation, and the receiver was not paid. The receiver
holds the payer's signed proposal all along, in the voucher.

The station has never required an outbox entry's record to be signed by the
entry's author. `outbox::validate` checks the outer signature, that the author is
the outer signer, and the embedded signature. Ingest hands the engine the
record's own signer, tracks chains and forks by the entry's author, and files
receipt rows per presenting author (`docs/spec/dtn-bundles.md` §1 and §3).
[ADR-0020](0020-single-writer-log-dtn-submission.md) §2 nevertheless says each
entry wraps a record the device has authored, and
[ADR-0028](0028-non-mobile-member-wallet.md) §4 describes the wallet's outbox as
the records its member signs.

## Decision

**A receiver who confirms a certificate-backed spend from a carried voucher or
bundle delivers the payer's signed proposal in its own outbox, ahead of its
confirmation.**

1. **An outbox entry may carry a record another key signed.** The station judges
   the record by the record's signer and by nothing about the entry's author.
   Chain positions, fork detection and receipt delivery follow the entry's
   author. This replaces "the device has authored" in ADR-0020 §2.
2. **The wallet carries exactly one kind of record it did not sign.**
   `rrn wallet confirm --from` appends the payer's proposal when it has a
   positive amount and names a certificate. It appends it as signed, after every
   confirmation check has passed, before the confirmation, and once per outbox.
   It carries no proposal without a certificate (ADR-0021 §7: such a spend takes
   its chances) and none fetched from the station, which already has it.
3. **A carried record is not the carrier's.** It holds none of the carrier's
   nonces, is not among the carrier's refused payments (ADR-0041), and blocks no
   payment of theirs. The carrier may abandon it.
4. **The wallet keeps carrying it while it may still arrive.** A refusal that can
   change leaves it pending. So does `outbox-fork` or `bad-signature`, which
   judge how it was presented; after `outbox-fork` the wallet says to `sync`, and
   to confirm again if that re-anchors. A final refusal the wallet has already
   read from a receipt, or one for a record the station has, changes nothing.
   The confirmation is dropped only when the station refuses the spend
   `cert-overspent`, `cert-returned` or `cert-expired`, after which it admits it
   no more, short of a wrong station clock. The wallet then tells the receiver
   they have not been paid, and, if the station had been refusing the spend
   before, since when, and to show the voucher to the operator. Any other final
   refusal leaves the confirmation pending and claims no such thing.
5. **Confirming again carries again.** A carried proposal or confirmation the
   member abandoned, or the station refused, goes back among the pending. One
   that sits below a restore anchor (ADR-0028 §7), where presenting it could
   record an outbox fork, is given up instead and its record signed into a new
   entry above the anchor. A voucher the wallet has accepted before may be
   confirmed again past the expiries its offline check reads, since the station
   takes the spend for the delivery grace past them.
6. **Anyone who holds a member-signed certificate-backed spend may deliver it.**
   The member's signature is the consent to admission. The station already
   accepted this; it is now relied on. Delivering it moves nothing on its own:
   only the named receiver can confirm it.

The payer's copy and the receiver's copy are one record with one content id, so
the station admits one payment in every order of delivery and answers the other
`known`.

## Consequences

- The ADR-0040 residual "the payer can withhold the spend" is closed for a
  receiver whose wallet carries. The spend is admitted, or refused and recorded
  against the payer, as if the payer had delivered it. The receiver still has to
  reach the station, directly or by courier, before the certificate's
  admissibility boundary (its expiry plus the delivery grace, ADR-0040 §6).
- **Handing over a voucher is paying.** The receiver can complete the payment
  without the payer. A payer who loses or restores their wallet asks the receiver
  before paying again, because the restored wallet may not know of the spend.
- **The payer's time to dispute starts when the receiver delivers, and can end
  while the payer is offline.** The 24 or 48 hours run from the confirmation's
  admission (ADR-0022), which no longer waits for the payer. A payer who stays
  offline that long cannot dispute the payment. This is accepted for the pilot; a
  longer window for these payments would be a ledger rule of its own.
- The receiver's couriers can read the payer, the amount and the memo of the
  payment they carry. The payer's couriers already could.
- No station code, wire format, signed record kind, fixture or FFI signature
  changes. A wallet from before this decision keeps working and does not carry.
- The phone cannot do any of this. It signs online only and has no screen that
  confirms from a voucher, so a phone member who accepts one is paid only when
  the payer delivers it.
- Each offline certificate-backed payment adds one entry to the receiver's
  bundle: one more QR code on paper, one more frame on radio.
- *Residual:* a spend the payer signed past the certificate's spend limit, with
  the earlier ones hidden, is refused without a record, as ADR-0040 notes. The
  receiver's wallet keeps carrying it until it expires.
- *Residual:* an entry refused `outbox-fork` where `sync` finds no reason to
  re-anchor (the other copy signed less than this one) stays refused. The payer's
  own copy can still pay.
- *Residual:* if the same payment went out in two separate bundles, a receipt for
  one of them that the wallet never read can refuse it after it was confirmed
  again. This needs the station's clock to have been wrong; confirming once more
  puts it back.
- *Residual:* a receiver who loses the wallet before delivering needs the voucher
  again and a restored wallet of the same key. Unless the restored copy already
  holds the spend, it accepts the voucher only until the certificate expires,
  though the station would take the spend for the delivery grace after that.

## Alternatives Considered

- **Forward the payer's own outbox entry in the voucher.** Rejected: the payer
  chooses that entry's position and can present another entry there first. The
  forwarded one is refused `outbox-fork`, which records equivocation and leaves
  the receiver unpaid. It would also change the voucher format.
- **A separate courier chain under a throwaway key.** Rejected: receipts are
  filed per presenting author, so on paper and radio the receiver would never
  learn the outcome, and the wallet would store a second key.
- **The confirmation embeds the proposal.** Rejected: it changes a signed record
  kind the phone signs.
- **Keep the residual.** Rejected: ADR-0021's unconditional admission would
  depend on the payer's goodwill.

## References

- ADR-0020 §2–§4, ADR-0021 §3–§5 and §7, ADR-0028 §4, ADR-0040, ADR-0041
- `docs/spec/dtn-bundles.md` §1 and §3
- `docs/security/audit-2026-10.md`, finding RRN-A-019
- `crates/rrn-cli/src/wallet.rs`, `crates/rrn-cli/src/refused.rs`

## Clarification (2026-12-31) — a voucher first seen after its certificate expired

Decision 5 let only a voucher the wallet had accepted before be confirmed past
the expiries its offline check reads. The station takes the spend for the
delivery grace past them whether or not the receiver saw the voucher earlier,
and no wallet holds the grace. So `rrn wallet confirm --from` now confirms any
voucher that passes its other checks, run as of the certificate's expiry, and
when the expiries are past it warns that the station may refuse the payment and
that the receiver is not paid until a receipt says so. A spend the station no
longer admits is refused `cert-expired`, and decision 4 applies.

This also ends the last residual above: a restored wallet no longer has to hold
the spend already to accept its voucher. `rrn paper show` and the phone's
offline check still report an expired voucher as expired.

## Clarification (2027-01-01) — a carried entry refused `outbox-fork`

The station never admits an entry it refused `outbox-fork`. When the reply to the
wallet's own submit says so, the wallet stops sending that entry. The record
stays pending in the outbox. Confirming again carries it as decision 5 says: in
a new entry above a restore anchor, and otherwise in the same entry once more.

A receipt names a record and not its entry. One the wallet fetches, or a courier
carries back, may answer an older entry or another copy's, so it stops nothing:
a wallet used only by paper goes on sending the entry.

## Clarification (2027-01-01) — no bundle at the receiver

`rrn wallet confirm --from` no longer reads a bundle, which holds every pending
payment of its author and so shows them to the receiver. A certificate-backed
spend is confirmed from its voucher, and decisions 1 to 6 are otherwise
unchanged; `rrn wallet voucher` writes that voucher again while the spend is
pending. A payment without a certificate is handed over as a payment note
(`rrnnote:`, `docs/spec/qr-payloads.md` §8), which holds the signed proposal and
nothing else. The wallet signs one only with `--unbacked`, refuses a note whose
proposal spends a certificate, and, as decision 2 says, carries nothing for it.

## Amended by ADR-0047 (Accepted, 2027-01-01)

[ADR-0047](0047-a-delivery-and-its-answer-open-only-to-their-reader.md) seals a
delivery to the station, so the consequence that a receiver's couriers can read
the payment ends once the carriers seal. They do not yet.

## Amended by ADR-0052 (Accepted, 2027-01-01)

[ADR-0052](0052-an-outbox-position-is-not-a-promise.md) ends fork
detection for a member's chain: a carried record is judged whatever positions
either chain used, and the residual about an entry refused `outbox-fork`
applies only to a station from before it.
