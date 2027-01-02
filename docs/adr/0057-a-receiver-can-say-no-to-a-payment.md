# 0057 — A receiver can say no to a payment, and a payer cannot take one back

## Status

Accepted

Date: 2027-01-02

Amends [ADR-0005](0005-station-signed-settlement.md),
[ADR-0031](0031-cross-community-credit-treaty-accounts.md) (§10),
[ADR-0040](0040-certificate-backed-spends-cannot-be-voided-by-their-signer.md),
[ADR-0049](0049-a-lost-key-is-retired-not-revoked.md) and
[ADR-0054](0054-a-members-daily-write-allowance.md).

## Context

The design overview (§7.3) says that a sender may withdraw and a receiver may
reject an unconfirmed proposal with no reputation impact. No shipped path did
either. A receiver could only ignore a payment, which held the payer's credit
until it expired: 24 hours by default, 14 days where `rrn wallet` is told the
carrier is slow, and up to 21 days for a certificate-backed payment at the
default settings. The ledger primitive that cancelled a proposal asked for no proof of
who was asking.

## Decision

1. **A party ends a proposal nobody has confirmed with a signed `rrn.tx.close`**,
   the canonical map `{kind, proposal_id, closer}`. `closer` is the signer. It
   carries no time and no words, so two devices of one member sign the same
   bytes. Carried, the second to arrive is `known`; the live method refuses it
   `ledger.no_longer_open`.
2. **The receiver may close any proposal made to them.** The sender may close
   only one that asks for money or moves none (an amount of zero or below).
3. **A payment cannot be taken back by its payer, for now.** This departs from
   the overview, which says a sender may withdraw, and whether a payer should be
   able to is **not yet decided**. Until it is, a payment the station lists as
   waiting is its receiver's to accept until it expires.
4. **The station appends the member's record and its own cancellation
   (ADR-0005) together or not at all**, with reason `rejected_by_receiver` or
   `withdrawn_by_sender`. Replay folds the cancellation alone.
5. **Of a confirmation and a close, the first admitted stands** (ADR-0022 §5).
6. **A close needs no standing and no credit.** It is taken after the proposal
   has expired, from a key whose enrollment has ended, and from a member whose
   write allowance is used up. A device paired for its money only cannot send
   one over its channel. One its key signed and another delivers is taken.
7. **A close of a certificate-backed payment** returns its amount to the payer's
   ordinary credit and leaves it counted as used on the certificate
   (ADR-0021 §5).
8. **Both parties' transaction rows say why and when** a payment was cancelled
   (`cancel_reason`, `cancelled_at`). Nobody else is told, and no one's standing
   changes.
9. **In one community, `rejected_by_receiver` always follows the receiver's own
   record.** A federated refusal that a station decides needs a reason of its
   own.

A close travels as any member record does: over the member channel
(`submit_close`) or in a carried delivery. The log holds a new record kind, so
the schema version moves (migration 18, no table change) and an older build is
refused the database.

## Consequences

- A no is final. The payer sends again.
- A mistaken payment ends when its receiver says no or when it expires. The
  payer chooses the expiry and the station sets no minimum, so a receiver is
  protected by accepting before handing anything over, not by how long the
  payment waits.
- The wrong person can accept instead. The payer then has the settlement window
  to dispute it.
- A payer can still void a payment note that has not reached the station, by
  using its number for another record. A receiver hands over goods only once the
  station lists the payment and has taken their yes, or against a voucher.
- A no answers "pay again" safely: the first payment can no longer land. The
  exception is a station restored from a backup taken before the no, where a
  still unexpired payment waits again and a second yes can confirm it.
- A no frees the payer's credit at once, so credit no longer slows someone who
  sends payments that are refused. The write allowance does.
- A read replica does not apply the writer's cancellation, as it applies no
  station-signed record, and lists the payment as waiting.

## Alternatives Considered

- **A confirmation with a field saying no.** An older reader ignores the field
  and reads a yes.
- **The member's record alone, folded by replay.** Every older reader would see
  the payment as open and keep the credit tied.
- **A station cancellation on a request over the member channel, with no
  record.** Nothing would show who asked, and it could not travel on paper or
  radio.
- **A payer takes a payment back until it is confirmed, or for ten minutes.**
  The receiver would be shown a waiting payment, hand over the goods, and lose
  it, with nothing recorded against the payer. Taking back only until the
  receiver has been shown the payment would need the station to remember what it
  showed to whom.

## References

- [ADR-0005](0005-station-signed-settlement.md),
  [ADR-0021](0021-escrowed-offline-spending-certificates.md),
  [ADR-0022](0022-admission-clock-time-trust.md),
  [ADR-0044](0044-a-case-is-seen-by-the-people-in-it.md)
- Design overview §7.3
- `docs/spec/dtn-bundles.md`, threat model `rrn-ledger`
