# 0046 — Only a false confirmation costs standing

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0009](0009-universal-reputation-algorithm.md) and
[ADR-0014](0014-phase-1-dispute-resolution.md) §6, and closes the second point
left open by [ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md).

## Context

ADR-0014 §6 counts an upheld dispute against whoever confirmed the payment. The
confirmer is the member who received the proposal. That has two faults.

- The one who confirms a payment request is the one who pays. A buyer who accepts
  a request, is cheated, disputes and wins loses standing, and the seller loses
  nothing.
- Each upheld dispute takes 0.5 from attestation accuracy, whatever the amount,
  and the penalty never ages. Credit is capped at one event a week and penalties
  were not, so six upheld disputes over tiny amounts can take a member of the
  highest standing out of the electorate and the juries.

## Decision

### 1. Who loses standing

An upheld dispute counts against the member who confirmed the payment, unless
that member raised the dispute. Then it counts against nobody. It never counts
against the proposer, who confirmed nothing.

The size of a penalty and how long it lasts are unchanged. So is what a proven
equivocation costs.

### 2. At most one a week for each pair

At most one such penalty counts in a week for each pair of confirmer and
proposer. The pair is **ordered**: a penalty against A for a payment from B never
stands in for one against B for a payment from A.

The week is the one the credit cap uses (ADR-0038 §10): 604,800 seconds,
trailing and half-open. Rulings are taken in the order of their times, as credit
takes events, and the first counts. That is the first in log order unless the
station's clock has stepped back. A later one counts only when no counted ruling
of the same pair falls in the 604,800 seconds up to it, so a ruling that did not
count holds nothing off.

A ruling is timed by the station-signed `cancelled_at`. The station writes its
admission clock into that field (ADR-0022), so no time a party wrote moves the
window. It is not timed by the entry's `created_at`, which every replica and
replay stamps anew (ADR-0038 §9).

Only the week is shared with the credit cap. The credit cap counts per member and
per dimension. ADR-0038 refused to count credit per counterparty because that
would slow honest repeated trade, and because counterparties must be enrolled and
credit is already capped. Neither reason reaches a penalty. Honest trade earns no
penalty, and this cap only ever lowers what a member loses. The harm it limits is
one person piling disputes on another, which is a matter between two members.

### 3. Derived from the log

Who raised a dispute is read from the dispute record on the log. The ledger keeps
it after the transaction is cancelled. No signed record, wire format or stored
data changes.

## Consequences

- A cheated member who accepted a payment request keeps their standing when they
  win.
- **A seller who cheats through a payment request loses the money and no
  standing.** The seller confirmed nothing. A penalty for a cheating requester is
  left for a later decision.
- **A confirmer who files first pays nothing.** A payment takes one dispute. A
  member who confirmed something false and disputes it before the other side does
  loses the payment if the dispute is upheld, and no standing.
- Several members acting together can still each cost a confirmer one penalty a
  week. So can one person who holds several identities that the confirmer dealt
  with.
- The week is measured between rulings, not between payments. Payments made in
  one week and ruled on more than a week apart can cost more than one penalty.
- A member who raises a dispute in bad faith still pays nothing (ADR-0014 §6).
- Standing is derived, so a station that upgrades scores its whole log by this
  rule.

## Alternatives Considered

- **Charge whoever did not raise the dispute.** It charges members who attested
  to nothing. A receiver who disputes an honest payment and wins would cost the
  payer standing.
- **One penalty a week for each confirmer, as credit is counted.** A member who
  cheats ten people in a week would pay once.
- **Time a ruling by its log entry.** Replicas and replays would fold rulings
  weeks apart into one week.

## References

- [ADR-0009](0009-universal-reputation-algorithm.md) — attestation accuracy.
- [ADR-0014](0014-phase-1-dispute-resolution.md) — the upheld dispute.
- [ADR-0022](0022-admission-clock-time-trust.md) — the admission clock.
- [ADR-0038](0038-enrollment-and-standing-accrual.md) — event times and the
  credit cap.
- Threat model — "Oracle tiering and the reputation stake".

## Amended by ADR-0051 (Accepted, 2027-01-01)

[ADR-0051](0051-vouching-for-a-fake-costs-standing.md) adds a second thing that costs standing: having vouched for
a key the operator ends as a fake. It costs what one upheld dispute does.
