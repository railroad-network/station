# 0051 — Vouching for a fake costs standing

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0009](0009-universal-reputation-algorithm.md),
[ADR-0038](0038-enrollment-and-standing-accrual.md) §8,
[ADR-0046](0046-only-a-false-confirmation-costs-standing.md),
[ADR-0049](0049-a-lost-key-is-retired-not-revoked.md) and
[ADR-0050](0050-a-vouch-given-early-counts-once-its-giver-is-established.md) §1.

## Context

A vouch says its subject is a real person the voucher knows. The design overview
(§5.4) counts on a fake needing vouchers who have something to lose. They had
nothing to lose. A vouch record carries a `reputation_stake_centi` that no
station ever read, and revoking a fake cost its vouchers nothing.

Since ADR-0049 the operator states on the record that a key is not a real,
separate person. That is the first thing on the log that says a vouch was false.

## Decision

### 1. What it costs

When an enrollment is ended as a fake (`action: revoke`, `fake: true`), each
member who vouched for the key:

- loses what one upheld dispute costs (ADR-0046), 0.5 of attestation accuracy,
  once for the fake however many vouches they gave it;
- and loses what those vouches earned. They give no credit and do not count as
  activity for decay. Another event in the same week can take the credit.

The size is one constant, `FAKE_VOUCH_PENALTY`.

Nothing else costs the voucher: not a retirement, not a revocation that states
no reason, and not a proven equivocation by the person they vouched for. Only
the direct voucher pays. Whoever vouched for the voucher does not, so nobody
pays twice for one fake through two chains.

The cost lasts as a dispute penalty does. It never ages. It is subtracted after
the dimension's cap, so a member below the cap makes it up with later credit,
and one whose attestation accuracy is already full stays 0.5 short.

### 2. Which vouches

- A vouch that counts and a vouch still waiting (ADR-0050) cost the same. The
  voucher said the same thing about the same key. Whether it had started
  depended on the voucher's standing, not on what they said.
- A vouch given before both were enrolled earns nothing and costs nothing
  (ADR-0038 §8).
- So does one given while the key is not enrolled, which covers every vouch
  given after the ending.

### 3. Enrolling the key again lifts it

An operator who was wrong enrolls the same key again. The cost ends and the
vouches earn again. The vouches do not anchor again: the revocation voided them
(ADR-0038 §11), and each needs a fresh one.

A voucher's standing can now rise at an enrollment record. So ADR-0050 §1 gains
one entry: a waiting vouch is judged again at an enrollment that lifts a cost
from its voucher.

### 4. Past answers do not move

An ending changes what is derived at its position and after, as every
enrollment record does. A portable history carries the cost: the vouches that
were paid for and the enrollment records of the keys. Electorates and juries drawn before it keep their
members.

A log written before this decision may hold a revocation with `fake: true`
already. Its vouchers are charged from that position on. No community has
started a pilot.

### 5. What the operator is shown

Before asking, `--revoke-fake` lists the enrolled members who will lose
standing, marks those who stop being established, and says what each loses.
`enroll_preview` carries them as `charged`, with `fake_cost_centi`. Enrolling a
former fake again says that its vouchers stop losing.

### 6. The stake goes

`rrn vouch` and `rrn wallet vouch` lose `--stake`, and no reply carries
`stake_centi`. A vouch reply carries `fake_cost_centi`, and the command lines
say what the vouch would cost. New vouches sign `reputation_stake_centi: 0`. The
field stays in the record, so that signed records keep verifying, and a value a
caller signs is ignored. `fake_cost_centi` is 0 for a vouch that earned no credit,
because one of the two was not enrolled when it was given.

### 7. What the phone must change

The phone app still asks for a stake. Until it changes, what a member types is
signed and ignored: the app's own review and confirmation still show it, and no
station reply carries it back.

1. The vouch form loses "Reputation to stake", its hint "Optional — points you
   put behind your word", and its check. The review loses the "Stake" row and
   ", with your stake behind it". The confirmation loses "staked". It signs
   `reputation_stake_centi: 0`.
2. Before the member signs, the review says: "Vouch only for someone you know to
   be a real, separate person. If the operator ends their key as a fake, you
   lose what this vouch earned you and 0.50 of attestation accuracy besides."
3. The vouch detail loses "Reputation staked", and the list loses the amount.
   The row types lose `stake_centi`.
4. `submit_vouch` answers with `fake_cost_centi` and `effect` (ADR-0050). The
   app reads neither yet. The figure in the sentence above is the protocol's
   until it reads the reply.

## Consequences

- A vouch for a stranger now has a price, and a careful member may vouch for
  fewer people. Anchoring needs one vouch, so this slows a young community less
  than it would if it needed several.
- One operator, alone, can take standing from many members at once. The log
  shows the record, and the members have no appeal in the protocol. See the
  threat model, "Vouching for a fake".
- In a young community an ending can take the vote from several members, and
  from founders, for a week or two. In simulations of communities of 5, 12 and
  40 (three founders, five of the 40; members know each other with probability
  1, 0.7 and 0.3; each vouches in the first week for four in five of those they
  know) that pay weekly, one fake ended at week 13 took the vote from 0.4, 0.8 and
  1.3 members on average, and from nobody at week 26. Half had it back within a
  week, and nine in ten within two. Paying every two weeks, fewer are
  established at week 13, fewer lose (0.2 to 0.4 on average), and some still do
  at week 26.
- A member who gets vouches and then has themselves declared a fake costs every
  voucher. The operator is the guard: a request is not evidence.
- No member is told. A notice to a charged member is left for later.

## Alternatives Considered

- **Charge only vouches that had started to count.** A member's cost would
  depend on when their own standing crossed the bar. In simulation the two
  rules charged the same at weeks 13 and 26.
- **Charge the whole chain above the voucher.** Members who said nothing about
  the fake would pay, and a founder would pay for everybody's mistakes.
- **A stake the voucher chooses.** Everyone would stake nothing, or the station
  would have to set a floor, which is the fixed cost under another name.
- **Apply the cost only once the voucher has been established for some weeks.**
  It would spare the young community, and with it the vouchers of a fake made
  while the community is young.

## References

- [ADR-0038](0038-enrollment-and-standing-accrual.md) — enrollment and anchoring.
- [ADR-0046](0046-only-a-false-confirmation-costs-standing.md) — the dispute
  penalty.
- [ADR-0049](0049-a-lost-key-is-retired-not-revoked.md) — the two endings.
- [ADR-0050](0050-a-vouch-given-early-counts-once-its-giver-is-established.md) —
  waiting vouches.
- Threat model — "Vouching for a fake".
