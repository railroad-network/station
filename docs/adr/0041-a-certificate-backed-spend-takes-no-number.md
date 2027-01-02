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
3. **The wallet does not pay a receiver twice while a refused payment to them
   can still be admitted.** An ordinary proposal refused for a reason that can
   change (`nonce-gap`, `debt-floor`, `not-enrolled`, `rejected`) may still be
   admitted until it expires, by whoever holds a copy. So may one refused
   `outbox-fork` or `bad-signature`: those judge how the record was carried,
   which whoever carries it chooses, not the record. `rrn wallet` keeps a record
   of each such proposal it signed. While one is on record:
   - the wallet signs a new proposal to that receiver only when it is an
     ordinary proposal carrying the refused proposal's number. The engine admits
     at most one ordinary record per number, so at most one of the two is ever
     admitted, in any order of arrival. The wallet signs no certificate-backed
     spend to that receiver: nothing can make such a spend and the refused
     proposal exclude each other without giving the sender a way to void the
     spend (ADR-0040). Nor does it confirm a payment request from them, which
     pays them under their number;
   - a refusal that can change, other than `nonce-gap`, returns the nonce cursor
     to the refused number, and the wallet passes over a number one of its
     pending records holds, so the next ordinary record it signs takes the
     refused number. A refusal of the carriage leaves the cursor to `sync`: it
     may name a record the log already holds.

   The block lifts only on the station's word: a receipt that admits another of
   its records at that number, or a certificate issued for a request at it, or a
   `sync` that finds the proposal absent from the station's transactions with
   either the station's next nonce past its number or its expiry passed, or
   finds it there. Only the writer's answer says a proposal is absent, and its
   expiry counts as passed once it is past by both clock allowances. The wallet's
   own clock never lifts the block, because the proposal may have been admitted
   before it expired. A proposal over a size limit is never admitted and is not
   recorded.

   When the station shows it holds the proposal, the wallet says so, and from
   then on, for as long as the outbox holds its row, `rrn wallet show` and
   `status` say how it stands: admitted after all and waiting for confirmation,
   or confirmed, and not to be paid again; or, if it was cancelled or not
   confirmed in time, that it paid nothing and can be paid again. The outbox
   row's own disposition stays as the receipt left it. The record goes with the
   row.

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
- **A certificate-backed spend does not cancel a refused payment, and the fold
  never did so reliably.** Under ADR-0040 §5 a certificate-backed spend
  cancelled a refused ordinary proposal only when the spend was admitted first;
  in the other order both were admitted. An ordinary proposal at the same number
  excludes it in every order. Decision 3 has the wallet use only that.
- **While a refused ordinary payment may still be admitted, one bill has at most
  one payment, for a wallet that still has its records.** The second payment
  either carries the first one's number or is not signed. Once the station has
  admitted the refused one, the wallet tells the member; it does not stop them
  signing another payment to that receiver.
- **A member may have to wait to use a certificate.** After a refused ordinary
  payment, the wallet signs no certificate-backed spend to that receiver until a
  `sync` shows the payment's number used or its expiry passed (24 hours by
  default, 14 days for a slow carrier), or a receipt admits another record at
  its number. Paying without a certificate stays possible when the new payment
  gets the refused number. With refused payments to one receiver at two numbers,
  nothing new to that receiver is signed until one is settled; a payment to
  someone else that is admitted at the lower number settles it.
- *Residual:* the rule lives in the wallet's records. A wallet restored from a
  backup taken before its latest payment to that receiver, a second copy of one
  wallet, and a member who pays again while the first payment still shows as
  pending are not covered. A member who has lost or restored a wallet asks the
  receiver before paying again.
- *Residual:* a payment request the member confirmed and the station then
  refused is not kept. Paying that receiver again, in particular after
  `rrn wallet abandon` of the confirmation, can pay twice.
- *Residual:* a certificate-backed spend refused for a reason that can change is
  not yet kept, so paying that bill again can pay it twice.
- The phone needs no change: it signs online at the number the station gives it,
  so a refused payment paid again carries the same number, and it signs no
  certificate-backed spend.
- **Upgrade precondition: no refused payment that has not expired.** A log
  written under the old rule can hold a certificate-backed spend as a member's
  highest-numbered record. The upgrade lowers that member's next nonce, so a
  payment the old rule had put behind the sequence, and refused for good,
  becomes admissible again while it has not expired. That includes the payments
  this decision is about: the ones an early delivery bounced, even where the
  member has since paid them with a certificate. Deliver every outbox, then sign
  no payment until every earlier ordinary payment has expired (14 days covers
  the wallet's defaults; a longer `--expires-in` needs longer), or start the
  community on a fresh log. Then upgrade the station and the wallets together
  and run `rrn wallet sync` in each wallet.
- **Mixed versions refuse ordinary payments as `nonce-gap`.** An older wallet
  takes cursor numbers for its certificate-backed spends, which an upgraded
  station no longer counts. An older station counts the small numbers an
  upgraded wallet puts in them, which can pass the wallet's cursor. Each refused
  payment stays admissible until it expires, and an older wallet has no record
  of it, so a station on this rule is used only with wallets on this rule.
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
- **Count the spend's nonce only when it is the sender's next.** Rejected:
  under each way a wallet could number such a spend, some order of delivery
  leaves an honest payment that is never admitted.
- **A certificate-backed spend holds its own number and no other.** Rejected: it
  cancels a refused payment only when the spend arrives first, which is all the
  fold did.
- **The spend names the payment it replaces, and the station admits one of the
  two.** Rejected: the station would refuse a certificate-backed spend because of
  another record, the lever ADR-0040 closed. It needs a new signed field, and it
  rests on the same wallet records as decision 3.
- **Void the refused payment with a zero-amount record at its number, then pay
  with the certificate.** Rejected as the rule: signed together, the refused
  copy can arrive before the void and both payments are admitted.
- **Warn the member and sign anyway.** Rejected: the member is charged twice
  unless they read and follow a message printed once.

## References

- [ADR-0040](0040-certificate-backed-spends-cannot-be-voided-by-their-signer.md)
  §5, amended here.
- [ADR-0028](0028-non-mobile-member-wallet.md) §4, amended here.
- [ADR-0021](0021-escrowed-offline-spending-certificates.md) — certificates and
  cert-backed spends.
- [ADR-0020](0020-single-writer-log-dtn-submission.md) — the outbox and
  delay-tolerant submission.

## Clarification (2026-12-31) — every refused payment

Decision 3 covers a refused ordinary proposal, and the Consequences list two
kinds of refused payment it does not: a certificate-backed spend, and the
confirmation of a payment request. Both are now covered by the same rule: while
a refused payment to a receiver may still be admitted, `rrn wallet` signs to
them only what the station can never admit as well. Only the station's word
lifts that, and there is no override.

**A certificate-backed spend has no number, so nothing excludes it.** The only
safe retry is the same signed record. The wallet keeps its outbox row pending
through every refusal that can still change, including `outbox-fork` and
`bad-signature`, and carries it again at each submit. It tells the member the
payment may still go through and not to pay again. Until it is settled the
wallet signs that receiver nothing new: no ordinary proposal, no spend against
any certificate, no confirmation of their request. It is settled when the
station admits it, refuses the record for good (`cert-expired`,
`cert-overspent`, `cert-returned` and the other final reasons), or lists it.
For a pending one the listing gives the station's admissibility boundary, past
which it paid nothing. A spend the station does not list is never dropped for
its age: the wallet does not know the station's delivery grace.

**A confirmation of a payment request pays under the requester's number.** The
wallet records what it paid when it signs it, and on a refusal keeps it as
above. The one thing still signed to that receiver is another confirmation of
the same request, since a transaction is confirmed once. It is settled when the
station admits a confirmation of it, lists the transaction as other than
`pending`, or the request's expiry has passed as decision 3 counts it, or when
the station refuses the confirmation for good. `tx-closed` is the exception: it
does not say whether the request was paid, since another confirmation of it may
have, so the wallet keeps the record even on a first answer and `sync` decides.
`rrn wallet abandon` stops carrying the confirmation and lifts nothing. When
`sync` finds that the request can no longer be confirmed, the wallet stops
carrying the confirmation itself: the station can go on refusing it for a reason
that can change (`not-proposed`, `tier2-stake`).

**A record outlives its outbox row until it is finished.** This replaces "The
record goes with the row" in decision 3: it goes with the row only once the
payment is confirmed or paid nothing. One still waiting stays listed until
`sync` settles it.

**Expiry allows the station's clock difference.** `rrn wallet confirm` and the
receiver's offline check (ADR-0021 §3) call a proposal or a certificate expired
only past its expiry plus the 300 seconds the station allows. The station's own
rules are unchanged.

The wallet also refuses to sign a payment to its own address, which the station
never admits.

Consequences:

- A member whose certificate payment is refused for now cannot pay that receiver
  at all until it is settled. While the station can be reached, the next submit
  settles it or gets the same answer. At the longest, that lasts the
  certificate's validity plus the delivery grace (21 days by default).
- A wallet whose chain really did fork at that spend's position is answered
  `outbox-fork` every time, so the block on that receiver stays.
- A wallet that never pairs cannot `sync`, so a record that only `sync` settles
  stays, and its block with it, until the member pairs.

What the wallet still cannot see, replacing the three *Residual* entries of the
Consequences above about a second payment:

- a wallet restored from a backup taken before its latest payment to that
  receiver, a lost wallet, and a second copy of one wallet;
- paying again while the first payment has had no answer, including after
  abandoning a confirmation the station never answered;
- a station clock far behind, or a station restored from an older backup, which
  can admit a payment the wallet was told was dead.

A member who has lost or restored a wallet asks the receiver before paying
again.

## Clarification (2027-01-01) — a confirmation refused `outbox-fork`

The confirmation of a payment request is admitted at a forked position only if
the member signs it again: the station goes on refusing the entry it was sent
in. When the reply to its own submit says `outbox-fork`, `rrn wallet` stops
carrying that confirmation, says what to do, and keeps the record of the refused
payment and its block as above. A receipt fetched or carried to the wallet may
answer another presentation of the record, so it leaves the confirmation
pending. A certificate-backed spend is unchanged, since the same signed record is
its only safe retry.

## Amended by ADR-0042 (Accepted, 2026-12-31)

[ADR-0042](0042-a-receiver-delivers-the-certificate-backed-spend-it-confirms.md) closes the residual above about a payer who never delivers the spend,
for a receiver whose wallet carries it. The payer's rule is unchanged: the
receiver delivers the same signed record, so it is the same payment.

## Amended by ADR-0052 (Accepted, 2027-01-01)

[ADR-0052](0052-an-outbox-position-is-not-a-promise.md) stops the station refusing
any member's record `outbox-fork`, so the Clarifications about that refusal
apply only to a station from before it. It also lets a queued ordinary payment
be abandoned once another copy of the key has been found; the payment then
stays on record as an unanswered one does.
