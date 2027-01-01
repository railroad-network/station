# 0048 — A member can ask which cases need them

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0044](0044-a-case-is-seen-by-the-people-in-it.md): the two parties
to a dispute still read it after it closes.

## Context

A juror is called by derivation (ADR-0043): no record names them, and a juror
who is called because another is late has no log entry at all. A voter learns of
a vote the same way. So no member can find the case that waits for them, and a
jury of members cannot sit. A party whose dispute closed is told only that a
payment settled or was cancelled, and can no longer open what was said.

## Decision

### 1. One read lists what waits for the signer

`my_cases`, on the member channel, answers with a card for each case the signer
has a part in:

| Field | Values |
|---|---|
| `case_id` | the transaction id, or the equivocation case's |
| `kind` | `payment`, `equivocation` |
| `role` | `payer`, `payee`, `juror`, `voter`, `accused` |
| `stage` | `answering`, `jury`, `ruled`, `community`, `closed` |
| `your_move` | `answer`, `rule`, `appeal`, `ask_community`, `vote`, or `null` |
| `move_by` | the date for that move, or `null` |
| `ends_at` | when the case ends if nobody else acts, or when it closed |
| `outcome` | for a closed case: `cancelled`, `stood`, `confirmed`, `overturned`, `lapsed` |

A card holds no amount, name, member text or count. The reply is `cards`, at most
50, and `more`, how many were left out. Cards that ask for a move come first,
soonest first, then the other open ones, then the closed ones.

### 2. Who gets a card

A dispute: the roles of ADR-0044. An equivocation case: the accused, and the
jurors called in its current round. Nobody else, although the list of
equivocation cases stays public (ADR-0044 §4).

### 3. A move is asked only while it can change something

| Move | Asked of | Until |
|---|---|---|
| `answer` | the side that did not raise the dispute, until they answer | the two days before the jury is called, then the jury's ruling or the case's end |
| `rule` | a called juror who has not ruled, until two rulings agree | after three days one more is called; the date then becomes the case's last day |
| `appeal` | the side the ruling went against | two days from the ruling |
| `ask_community` | the side that raised a dispute no jury can decide | the jury's last day |
| `vote` | a member who may vote and has not | the vote's close |

No ruling is asked for where fewer than two members can be called, and no vote,
appeal or `ask_community` where fewer than two could vote, because one alone can
overturn nothing (ADR-0045). A dispute escalates only once, so a vote asked for
too early would use up the one it has. The station refuses a vote with no ruling
behind it until then (ADR-0045, clarification). It would accept such an appeal,
and the card still waits.

### 4. A closed case

The two parties read a closed dispute with `dispute`: the payment, each side's
signed statement, the result and the counts, with `closed_at`. No juror is
named, and the jury's count stays hidden where it never ruled. A juror or voter
cannot read it (ADR-0044).

A card lists a closed case for **14 days**, to the parties of a dispute and to
the accused. That is the length of the jury's window, so a member who looks once
a week sees the outcome at least once, and the list does not fill with history.
The parties can still open the case by its id afterwards.

### 5. What a member can read back

A juror's own ruling is their seat in the reply, as before. A voter's own ballot
is `escalation.your_ballot`, so a client can tell a repeat from a new vote. The
`dispute` reply also gives `appeal_closes_at`.

### 6. State, not events

The station folds every case once for each log entry and answers each member
from that, so members asking do not multiply the fold. One thing is judged at the
read: whether enough members could vote, asked only for the side that could
appeal or ask, because standing changes with time alone. Nothing
about `/subscribe` changes. A client asks when it wants to know, and remembers
what it has already told its user. A replica answers `read_replica`, never an
empty list.

No signed record or receipt changes.

## Consequences

- A missed, restored or offline contact loses nothing: the next read is right.
- A move that is no longer possible or needed is gone at the next read.
- Nothing is pushed. A member learns of a case when their client next asks.
- A card past the 50th cannot be read until others leave the list or their dates
  move. A batch of more than 50 disputes filed just before a case can keep it off
  a juror's list for most of its window, and one filed after it for a few days,
  unless the juror rules on some of them.
- A read by a member who could appeal, or ask the community, scores the
  electorate once.
- **No client shows this yet.** The phone app and `rrn wallet` do not call it.

## Alternatives Considered

- **Events for each moment.** A juror called because another is late has no log
  entry to push from, and a passed event is not sent again.
- **The list on every `/subscribe` reply.** The phone's background pass gives up
  before a quiet station answers, and every waiting phone would build the list
  on every log entry.
- **Closed cases listed for seven days.** A member who looks weekly could miss
  the outcome.
- **Let jurors read the closed case.** ADR-0044 ends their part when it closes.

## References

- [ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md) — who is called.
- [ADR-0044](0044-a-case-is-seen-by-the-people-in-it.md) — who sees a case.
- [ADR-0045](0045-an-appeal-needs-votes-against-the-jury.md) — appeals and votes.
- Threat model — "What waits for a member".

## Clarification (2027-01-01) — reading past the fiftieth card

`my_cases` takes an optional `skip`, a count of cards to leave out from the
start of the list. Absent, it is 0. `more` counts the cards that follow the ones
in the reply. No card is out of reach, so this closes what is said above under
Consequences: filing many disputes no longer keeps a case off a juror's list.

The list can change while it is read. A client reads from `skip` 0, adding 50
until `more` is 0, and keeps the cards by `case_id`. A card that leaves or moves
between two replies can shift another across the boundary, so one pass can miss
a case. A client therefore drops a case it already knew only when two passes in
a row do not list it. The cards that ask for a move come first, so the first
reply is the one that matters most.

## Clarification (2027-01-01) — the appeal the station takes

§3 says the station would accept an appeal while fewer than two members could
vote. It no longer does
([ADR-0045](0045-an-appeal-needs-votes-against-the-jury.md), "who may appeal"),
so the card and the write gate ask and take the same appeals.
