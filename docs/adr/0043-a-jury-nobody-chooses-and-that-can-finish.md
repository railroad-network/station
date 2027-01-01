# 0043 — A jury nobody can choose, and that can finish

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0014](0014-phase-1-dispute-resolution.md) §2–§5 and
[ADR-0038](0038-enrollment-and-standing-accrual.md) §11, and applies to the
equivocation juries of [ADR-0025](0025-equivocation-dispute-cases.md) where said
below.

## Context

ADR-0014's jury was built before members could be called to it. Running the
shipped code with members on it shows five faults.

- The draw is seeded from the transaction id, which the payer writes. With 15
  eligible members, trying a few dozen wordings of a payment's note puts two of
  the payer's friends on a jury of three.
- A party's vouch recuses the member vouched for. Vouching is one-sided and free,
  so a party can vouch for the members it does not want and leave the others.
- Jurors are seated the moment the dispute is admitted. Two can rule before the
  other side has said anything.
- A juror three days late loses the seat, even when nobody takes it.
- A member tied to a party is dropped from the draw, and is not called even when
  everyone else stays silent.

## Decision

Order is always the log position, and every window reads the admission clock
(ADR-0022). No signed record, wire format or receipt changes.

### 1. The seed includes a digest of the whole log through the case's opening

A dispute's seed is `Blake3(domain ‖ tx_id ‖ log_digest ‖ anchor)`, where
`log_digest` is the Blake3 hash of the content hashes of every log entry up to
and including the dispute's own. A party who cannot read the log cannot compute
the order a wording would produce.

**This does not stop everyone.** The operator, and anyone who hosts a
read-replica, knows every earlier record, so they can still try wordings of a
dispute before sending one. Nor can just anyone repeat the draw: a replica stamps
its own admission times, which the weights, the electorate and the calls all
read. Only the station's database or its backup repeats it.

*Equivocation cases:* the same, with the log through the record that opened the
round. The accused can read the log position their record will take, but not the
records around it.

### 2. Members are called in three groups

1. Members of the electorate with no tie to a party.
2. Members of the electorate with a tie to a party.
3. Founders outside the electorate, who are enrolled and against whom no proven
   equivocation stands. The station's own identity is never one of them: it has
   no jury seat after bootstrap grace (ADR-0038 §1).

Each group is drawn by standing. A later group is called only when the earlier
ones are used up. Parties are in none.

A member is **tied** to a party if they vouched for the party, or if the party
vouched for them when they were neither a founder nor established. "Established"
is judged over the log before that vouch, at its admission time. So a party's own
vouch cannot move a founder or an established member down the order, and an
identity a party brought in is still called after everyone else in the
electorate. This replaces the soft recusal of ADR-0014 §2 and ADR-0038 §11, and
its relaxation in ADR-0014 §5: nobody but a party is left out.

*Equivocation cases:* the same, with ties to the accused. The injured payees stay
excluded, as ADR-0025 §3 says. ADR-0025 requires one pool and draw rule for both
case kinds.

### 3. The jury starts when the other side has answered, or after two days

The other side is the party who did not raise the dispute. Nobody is called until
their response is admitted or two days have passed, whichever is first. The
raiser's own response does not start the jury.

*Equivocation cases:* not applied. The accused files no response, so there is
nothing to wait for. A round's jury is called when the round opens.

### 4. No seats

Three members are called when the jury starts. Each called juror who has not
ruled three days after their call brings one more call, and keeps the right to
rule. Calls stop once two rulings agree. The first three rulings from anyone
called are the jury, taken in log order, and two that agree decide. A ruling
admitted before its juror was called counts for nothing. This replaces ADR-0014
§4's redraw.

*Equivocation cases:* the same. A ballot counts only if admitted before its round
closes (ADR-0025).

### 5. The jury has until day 14

If no two rulings agree by then, the case lapses and the payment stands. There is
no community vote after a silent jury: the "no-show redraws exhaust the eligible
pool" escalation of ADR-0014 §5 is not offered. A party may still ask the
community at once when fewer than two members can be called at all.

*Equivocation cases:* unchanged. A round with no majority lapses after 14 days,
the penalty stands, and an established member may open another (ADR-0025 §5).

## Left open

This record changes neither of the following. Both behave as before, and each is
still to be decided.

- **What a failed appeal does, and how many votes overturn a ruling.** Today a
  vote short of quorum lapses the case and the payment stands, whatever the jury
  ruled, and an even vote upholds. An appeal can be opened as soon as two rulings
  agree. The appeal window and the vote are still cut off at day 14.
- **The penalty.** Today an upheld dispute counts against the member who
  confirmed the payment, even when that member raised the dispute.

The appeal's day-14 cut-off now meets §4. A late juror keeps the right to rule,
so a juror can hold a ruling until just before day 14 and leave the losing side
no time to appeal. Before, a juror who waited more than three days lost the
seat.

## Consequences

- A ruling comes up to two days later than before.
- Vouching can still move members down the order, if it is done early. Vouching
  is free and one-sided, and nobody is established in under 49 days, so a party
  who vouches for every newcomer but its friends has them called after those
  friends in its later disputes.
- A case in which jurors are slow is read by more members, and the payment stays
  frozen no longer than before.
- A small community loses fewer juries: a tied member or a founder is a reserve
  instead of absent.
- A dispute's jury depends on every byte of the log up to the dispute, including
  the raiser's own record. Restoring an older backup can call a different jury.
- A dispute open across the upgrade gets a new jury, and rulings from members
  the new order has not called count for nothing. A log written under the old
  rules still replays. No station is in use, so nothing migrates.
- The dispute reads keep their shape. Their jury list holds those who ruled and,
  while the jury has room, those called and still awaited.
- Operators should not host a replica with a member who trades.

## Alternatives Considered

- **Seed from the log position alone.** A member can read or pad to a position
  that draws a friendly jury.
- **A station signature or a random value nobody can predict, in a new record.**
  The only full answer to the operator. It needs a new signed kind and is left
  for later.
- **Longer seats instead of calls that add.** Fewer extra rulings in small
  communities and slower juries in large ones.
- **Replacing a late juror.** Turns away a willing juror while the jury is still
  short.

## References

- [ADR-0014](0014-phase-1-dispute-resolution.md) — the sortition jury.
- [ADR-0015](0015-electorate-bootstrap-grace.md) — founders while fewer than
  three members are established.
- [ADR-0022](0022-admission-clock-time-trust.md) — admission time and log order.
- [ADR-0025](0025-equivocation-dispute-cases.md) — equivocation cases.
- [ADR-0038](0038-enrollment-and-standing-accrual.md) — enrollment, anchoring and
  recusal.
- Threat model — "Who is called to judge a case".

## Amended by ADR-0045 (Accepted, 2027-01-01)

[ADR-0045](0045-an-appeal-needs-votes-against-the-jury.md) decides the first
point under "Left open": what a failed appeal does, how many votes overturn a
ruling, and the day-14 cut-off of the appeal and the vote. With ADR-0046 below,
nothing in that section is left open.

## Amended by ADR-0046 (Accepted, 2027-01-01)

[ADR-0046](0046-only-a-false-confirmation-costs-standing.md) decides the second
point under "Left open", the penalty.
