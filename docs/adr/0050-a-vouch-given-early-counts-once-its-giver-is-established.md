# 0050 — A vouch given early starts to count once its giver is established

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0038](0038-enrollment-and-standing-accrual.md) §11 and its rejected
alternative "Judge each voucher at the scoring instant".

## Context

Under ADR-0038 §11 a vouch formed an anchoring edge only if its voucher was
anchored with a raw composite of at least 2.0 when they gave it. Otherwise it
was never looked at again, and nobody was told.

Nobody reaches 2.0 in under 49 days (§10), and a community's founding is when
people vouch for each other. So the vouches given then did nothing, for good.
Unless everyone vouched a second time, at a moment the station did not announce,
the founders stayed the only voters.

ADR-0038 rejected judging each voucher at the scoring instant, because once the
founders' standing decayed the whole anchored set would empty at once. That
reason is about judging an edge again and again. It does not reach a rule that
judges an edge until it forms, and then never again.

## Decision

### 1. A vouch that forms no edge waits

A vouch is judged at its own entry as before, over the entries before it. If it
fails, it waits. It is judged again at each later entry that:

- scores for the voucher: a settled trade, a confirmation, a vouch of their own,
  or a verdict overturning a proven equivocation;
- leaves the voucher anchored when they were not before it: an edge forming
  anywhere on a chain to them, or an enrollment record;
- enrolls the subject, for the vouches waiting on that subject.

It forms its edge at the first of these at which the voucher is anchored and
holds a raw composite of at least 2.0, judged over the entries up to and
including that one. The instant judged is the entry's signed time, or the latest
signed time of the voucher's own events, penalties and verdicts already on the
log if that is later. The
edge counts from that instant, and never from before the vouch's `issued_at`.
**Once formed it is never judged again**, so decay still unanchors nobody. Edges
that form at one entry can let further ones form there.

No other entry can make a voucher qualify: between these, standing only decays.
A new edge to a voucher who was anchored already starts nothing, so what formed
a waiting edge is in the voucher's own history or on the chain that anchored them
when it formed, and a portable history carries both.

It does not carry equivocation or verdict records, a residual of portable
standing (ADR-0032).
An edge that formed because a verdict overturned its voucher's equivocation
reaches a verifier only if the voucher scored again afterwards. Without that the
verifier reads the subject lower than the station does.

Nor does it carry every chain that ever anchored a voucher, only the one behind
each edge. A chain that had anchored them earlier, and is gone when the edge
forms, is left out, so a verifier can see them anchored at a later entry than the
station did and form an edge further down at a different one. A vouch below it
can then stay unformed there until its own voucher scores again, and the subject
reads lower. Exporting the earlier chains too would disclose more members'
trades.

A vouch's own credit does not count towards its own edge at its own entry, as
before. A voucher whom that credit carries over the bar waits for their next
such entry.

### 2. What never waits

- **A vouch given before either party was enrolled.** It is not eligible (§8),
  and enrolling the key later does not revive it, for the reason §8 gives:
  history from before an enrollment never counts. The remedy is to vouch again.
- **A vouch signed by the station's key, or for it** (§11), and a self-vouch.

### 3. Endings while a vouch waits

- **Revocation of either party after the vouch** kills it. It never forms, even
  if the key is enrolled again, as §11 voids a formed edge.
- **Retirement of the voucher** (ADR-0049) leaves it waiting. A retired key
  earns nothing and is not anchored, so it does not form. If the same key is
  enrolled again and qualifies, it does. A retired founder who returns is not a
  root (ADR-0049 §3), so needs a vouch first.
- **Retirement of the subject** leaves it waiting: no edge forms to a key that
  is not enrolled. If the key is enrolled again, it forms when the voucher
  qualifies.

An ending preview (ADR-0049 §7) counts the key's vouches that have not started,
so the operator sees that those people need a vouch from somebody else.

### 4. The voucher is told, and only the voucher

A vouch has an effect, which `submit_vouch`, the operator's `vouch` and the
given rows of `list_vouches` carry:

| `effect` | Meaning |
|---|---|
| `counts` | It anchors its subject to a root |
| `waiting` | No entry judged so far found its voucher anchored at the bar, or the chain behind them broke. The subject has nothing to do |
| `not_enrolled` | One of the two was not enrolled when it was given, or is not now |
| `never` | A self-vouch, the station's key, or a revocation of either party since |

Received rows carry none, and a replica, which derives nobody as enrolled, sends
none at all. No other reply changes.

### 5. Past answers do not move

Every step reads only entries up to its own, so the edges of a log prefix are
the same whatever the log holds after it. A position that predates an edge's
forming answers as it did then: electorates, jury draws and portable histories
included.

A log written before this decision reads differently. Vouches that did nothing
on it now form edges at the entry at which their voucher qualified, and
electorates derived at later positions of that log include the members they
anchor. No community has started a pilot.

### 6. Cost

The edges of a prefix are worked out in one walk over it. A voucher with
something waiting is scored again only when the number of weeks their events
span, after decay, could reach the bar. On a release build the walk added under
20 ms on logs of up to 63,000 entries, where reading such a log takes about a
second. A voucher whom only penalties hold below the bar is still scored at each
of their events.

## Consequences

- Nobody has to vouch twice. A community leaves its founders' grace when people
  reach the bar, without anyone doing anything more.
- Only someone who is *paid* confirms, and confirming is the usual way to earn
  the second half of standing. A founder who only pays earns it only by
  vouching, so nothing they gave starts for a long while, if ever.
- A voucher cannot change their mind. A waiting vouch can start weeks later
  without asking them, and there is no withdrawal. Revoking one of the two
  voids it; retiring the voucher holds it.
- Many people can become anchored in one entry, when a member who vouched for
  them reaches the bar. The operator's list shows them only from then.
- Jury order is unchanged: it ties people by vouch records, counting or not.
- The phone does not yet show a vouch's effect. `rrn wallet vouch` does.

## Alternatives Considered

- **Keep one judgement and ask members to vouch again.** It depends on every
  member acting on a prompt in the right weeks, and the station has no record
  that marks the moment.
- **Judge each voucher at the scoring instant** (ADR-0038). The anchored set
  would empty as founders' standing decayed.
- **Let a vouch given before enrollment wait too.** A key could be vouched for
  before anyone had met it, and count the day it was enrolled.
- **Let a retirement void the key's waiting vouches.** A retirement voids no
  vouch (ADR-0049). They cannot form while the key is retired anyway.
- **Judge a waiting vouch at every later log entry.** Entries share no signed
  time to judge them at, and only the entries of §1 can change the answer.

## References

- [ADR-0038](0038-enrollment-and-standing-accrual.md) — enrollment and anchoring.
- [ADR-0049](0049-a-lost-key-is-retired-not-revoked.md) — the two endings.
- Threat model — "Sybil clusters and manufactured standing" and "Vouching
  surface".

## Amended by ADR-0051 (Accepted, 2027-01-01)

[ADR-0051](0051-vouching-for-a-fake-costs-standing.md) adds an entry to §1: a waiting vouch is judged again at an
enrollment that lifts a cost from its voucher.
