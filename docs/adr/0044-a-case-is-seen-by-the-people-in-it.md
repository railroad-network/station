# 0044 — A case is seen by the people in it

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0014](0014-phase-1-dispute-resolution.md),
[ADR-0025](0025-equivocation-dispute-cases.md) and, for who may read what,
[ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md).

## Context

Every paired member could read every dispute: who paid whom, the amount and
note, what each side said, who the jurors were and how each had ruled while the
case was still open. A juror who had not ruled could see the others. The same
held for an equivocation case and the payments in its evidence. Neither the
juries of ADR-0043 nor the privacy of balances is worth much beside that.

## Decision

### 1. Three roles open a dispute

- the two **parties** to the payment;
- a **juror**, from when they are called until the case closes;
- a **voter**, while a community vote they may vote in is open.

To anyone else the dispute does not exist. The `dispute` read, `signed_record`
for the payment, and `submit_verdict`, `submit_dispute_response`,
`submit_escalation` and `submit_escalation_ballot` answer as they do for an id
that does not exist, in the same words and with the same reason code. The ledger
answers "unknown transaction" to a confirmation, dispute or response signed by
anyone but the payment's two parties, whichever way it is carried, so that a
refusal cannot say a payment is contested. The list of every dispute
(`disputes`) leaves the member channel.

### 2. Nobody sees how another juror ruled

While the jury is out, a juror is shown their own seat and ruling alone, and the
count is withheld, which the reply says (`votes_hidden`). Once two rulings
agree, everyone with a role is shown the count. The station sends no member
another juror's name, before or after.

Nor can a member test a guess. A ruling is short enough to guess, so a carried
record is answered `known` only when the log holds it under the key that signed
the carried copy.

**Decided for the pilot:** the names stay hidden from the parties after the
ruling too, who are given the result and the count. This is open to change after
the pilot: a name can be shown later, and a name once shown cannot be taken back.

### 3. Each side's words are checked by the reader

The `dispute` reply carries the dispute and each response as its author signed
it. A client opens them itself (`dispute_statement_open` for the phone), which
checks the signature, the payment and the author.

### 4. Equivocation: the case is public, the evidence is not

The list of cases stays open to every member: who is accused, on what basis, and
where the case stands, since any established member may re-seat one (ADR-0025
§5). Each reader is shown only their own seat on the jury.

The record that proves the offence holds payments. `signed_record` serves it to
the accused, the members who were to be paid, and the jurors called in the
current round (for a decided case, the round that decided it).

This narrows what ADR-0025 and the threat model left open, and it costs
something: **a member with no part in a case can no longer check the proof.**
They take the station's word that the case rests on one until a jury has ruled,
and they ask for a new jury without having seen it.

### 5. The operator and a replica

The operator's socket (`rrn dispute`, `rrn dispute equivocation`) shows every
case whole, votes included, and says so.

A replica derives no membership (station records are pinned to the writer's
key), so it cannot tell who has a part in a case. Its member channel answers
`read_replica` to the dispute and equivocation reads and to every `signed_record`
request it does not serve, never an empty case.

No signed record or receipt changes. The replies gain `statements` and
`votes_hidden`.

## Consequences

- A client that draws the jury must read `votes_hidden`: a withheld count is
  sent as zeros.
- The station takes longer to tell an outsider about a contested payment than
  about an unknown id, because it draws the jury to learn they are not on it.
  Someone who already holds the payment's id can measure that.
- A juror called as a reserve reads the case until it closes, even after three
  others have ruled.
- In a community small enough, members can guess who the jurors are, and a
  unanimous count then says how each ruled.
- The operator, anyone hosting a replica and anyone who can open a backup still
  read everything.

## Alternatives Considered

- **Keep disputes open and hide only the votes.** Leaves a member's private
  payments public the moment they contest one.
- **Tell the parties the jurors' names once the jury has ruled.** The appeal is
  still open then, and in a small community the jurors vote in it. It can be
  adopted later (§2).
- **Keep equivocation evidence open.** Lets any member check a conviction, and
  publishes the payments of the accused and of the members they paid.

## References

- [ADR-0014](0014-phase-1-dispute-resolution.md) — the sortition jury.
- [ADR-0025](0025-equivocation-dispute-cases.md) — equivocation cases.
- [ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md) — who is called.
- Threat model — "Who sees a case".

## Amended by ADR-0048 (Accepted, 2027-01-01)

[ADR-0048](0048-a-member-can-ask-which-cases-need-them.md) lets the two parties
read a dispute after it closes (the result and the counts, no juror's name), and
adds the `my_cases` read, which lists for a member the cases that §1 and §4 give
them a part in.

## Amended by ADR-0046 (Clarification, 2027-01-01)

[ADR-0046](0046-only-a-false-confirmation-costs-standing.md) makes one exception
to §1: a portable history tells its reader which party raised each upheld
dispute in it. None of the dispute's words travel.
