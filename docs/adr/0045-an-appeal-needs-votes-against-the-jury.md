# 0045 — An appeal needs real votes against the jury, and gets its full time

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0014](0014-phase-1-dispute-resolution.md) §5, and decides the first
point [ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md) left open.

## Context

ADR-0014 lets a party appeal a jury's ruling to the established members, and
fails open when the vote is short of its quorum. Running the shipped code shows
what that does.

- A cheated payer wins 3–0, the seller appeals, nobody votes, and the seller is
  paid. Losing the case and appealing into silence wins it.
- A tied vote cancels a payment, whichever way the jury ruled.
- The quorum counts turnout, so one more vote **for** the ruling can be the vote
  that lets the other side overturn it. Where three can vote, one vote
  overturns a 3–0 jury.
- The appeal and the vote are cut off at day 14, so a ruling made late leaves no
  time to appeal.

## Decision

Order is the log position and every window reads the admission clock
(ADR-0022). No signed record or wire field changes.

### 1. A vote changes what stands only with enough votes against it

What stands is the jury's ruling. A vote overturns it only when all three hold:

- the votes against it **outnumber** the votes for it;
- there are **at least three** against it, or two where fewer than five can vote;
- those against are **at least 30 %** of the members who can vote.

In every other case the ruling takes effect. A tie changes nothing, and so does
a vote nobody casts. The count is of votes against, never of turnout, so a vote
for the ruling can never help to overturn it. It is the same for a ruling that
cancels the payment and one that lets it go through.

"The members who can vote" is one number, used by both least counts: the
governance electorate without the two parties, fixed at the appeal's own log
position (ADR-0022 §5).

The arithmetic is integer. With `V` members who can vote and `N` votes against,
the share is met when `100 × N ≥ 30 × V`, so the least number rounds **up** to a
whole voter:

| Can vote | Least against |
|---|---|
| 0 or 1 | 2, so nothing is ever overturned |
| 2 to 4 | 2 |
| 5 to 10 | 3 |
| 11 to 13 | 4 |
| 20 | 6 |
| 21 | 7 |

### 2. The appeal and the vote run in full

A party has **two days from the ruling** to appeal, and the vote runs **five
days from the appeal**, whatever day the ruling came. The ruling is the
admission of the verdict that made the majority. Both windows include their last
instant, and nothing is enacted until it has passed. A ruling nobody appeals
waits out the same two days. A voter keeps the part
[ADR-0044](0044-a-case-is-seen-by-the-people-in-it.md) gives them until the
vote's last instant.

The jury still has until day 14, and a case with no ruling lapses only after
that instant. A payment is therefore frozen for at most 21 days.

### 3. The vote with no ruling behind it

Where fewer than two members can be called, a party may ask the community at
once (ADR-0043 §5). There is no ruling, so what stands is the payment: the votes
to cancel it must meet the three conditions of §1. A tie no longer cancels a
payment. The vote also has its full five days.

Equivocation cases (ADR-0025) have no appeal, and nothing about them changes.

## Consequences

- Losing and hoping for silence gains nothing. Someone wrongly judged has to get
  members to vote against the ruling.
- **The vote with no ruling behind it can rarely cancel anything.** It is
  offered when fewer than two members could be called as the dispute was raised,
  and everyone who can vote could have been called, so usually at most one can
  vote and two are needed. It can cancel only when more members have become
  able to vote since. The record and the command remain. Either party can open
  it at once, and a dispute escalates only once, so one opened while a single
  member can vote uses up the chance that more could later.
- **An appeal needs voters who can find it.** No client yet lists a vote for the
  member who could cast it. The station wallet can vote, `rrn wallet` cannot,
  and the phone app has ballot buttons on a dispute's screen but no way for a
  member outside the dispute to open it. Until that changes, expect the jury's
  ruling to stand.
- A party who lost can delay the ruling: by appealing, up to seven days from it,
  five more than a ruling nobody appeals waits.
- The reply fields keep their names. A vote's `quorum_met` now means that enough
  have voted against what stands, and `approval_met` that more voted to uphold
  than to reject. After an appeal, `escalation_upheld` and `escalation_rejected`
  name the outcome that takes effect, changed or not. `escalation_lapsed` is
  only a vote with no ruling behind it that did not cancel. A dispute's
  `window_ends_at` is the jury's limit, and an appeal or a vote can run past it.
- Outcomes already on a log are station-signed records and replay as they are. A
  dispute open across the upgrade is judged by these rules. No station is in
  use, so nothing migrates.

## Alternatives Considered

- **Keep a turnout quorum and let a failed vote leave the ruling.** A vote for
  the ruling could still complete the quorum that overturns it.
- **A simple majority of those who vote.** One member who turns up overturns a
  jury.
- **No appeals.** Simpler, but a wrong ruling by two people could not be
  corrected.
- **A lower bar for the vote with no ruling behind it.** It would let a single
  member cancel a payment.

## References

- [ADR-0014](0014-phase-1-dispute-resolution.md) — the jury and the appeal.
- [ADR-0022](0022-admission-clock-time-trust.md) — admission time and log order.
- [ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md) — who is called,
  and the jury's limit.
- Threat model — "Appealing a ruling to the community".

## Clarification (2027-01-01) — the vote with no ruling behind it waits for voters

A dispute escalates once. While fewer than two members can vote, nothing can be
overturned, so a vote opened then could only use up the one the dispute gets, and
the side that wanted the payment through could open it for that.

The station does not open the vote of §3 until enough members can vote for it to
change something: two, the least §1 ever needs against. It refuses with
`dispute.too_few_voters`, records nothing, and either party may ask again until
the jury's limit. The voters are counted at the log position the vote would take,
as they are when it is tallied. Appeals are not affected, and a vote already on a
log replays as before.

The cost: until two can vote, neither side can end the dispute early. The
payment stays frozen until the jury's limit, where a vote nobody could win used
to free it five days after it was opened.

This replaces what "Consequences" says about opening that vote while one member
can vote.

## Clarification (2027-01-01) — who may appeal

§2 gives "a party" two days to appeal, and the station took an appeal from
either. A dispute escalates once, so the side that won could open it and leave
the side that lost with none, at a moment of its choosing.

The station now takes an appeal only from the side the ruling went against. A
dispute asks to cancel the payment, so a ruling that cancels it goes against the
side that did not raise the dispute, and one that lets it stand goes against the
side that did. The other side is refused with `dispute.ruled_for_you`.

It also takes none while fewer than two members can vote on it, counted at the
log position the record would take, and refuses with `dispute.too_few_voters`.
A losing side with too few voters simply has no appeal to make, and the ruling
stands. One is accepted only if two become able to vote before the two days end.

A refusal records nothing. An appeal already on a log replays as before: these
are checks at admission. `my_cases` asks for an appeal by the same rule.
