# 0049 — A lost key is retired, not revoked

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0038](0038-enrollment-and-standing-accrual.md) §1, §5 and §11.

## Context

ADR-0038 gave the operator one way to end an enrollment. A revocation stops the
member's credit and voids every vouch they gave or received, so everyone
anchored only through them stops being anchored. For a fake that is the point.

The same command was also the answer to a lost phone, a departure and a death.
There it takes the vote from people who did nothing and whose voucher told the
truth. In a young community, where a few members have vouched for the rest, one
lost phone can unseat most of them and put the community back under its
founders. Asking another established member to vouch for each of them first
works only where such a member exists.

## Decision

### 1. There are two endings, and the operator names one

| Ending | Record | Command | Socket method | For |
|---|---|---|---|---|
| Retirement | `action: retire` | `station enroll <addr> --retire-key` | `enroll_retire` | A real person's finished key: a lost phone that could not be recovered, a departure, a death |
| Revocation of a fake | `action: revoke`, `fake: true` | `station enroll <addr> --revoke-fake` | `enroll_revoke_fake` | A key that is not a real, separate person: a fake, or a second key for one person |

`retire` is a new value of `action` in `rrn.member.enrollment`. `fake` is a new
field, present only when true and only on a revocation. Like `revoke`, both
carry basis `operator`; a record with another basis, or with `fake` on another
action, is malformed and skipped.

The record says which of the two the operator stated, so nothing has to infer
it. A `revoke` without `fake`, such as one written for a lost phone before this
decision, states no reason and is never read as a claim that the key was a fake.

Neither ending is the default, and `station enroll --revoke` now only says which
two commands there are. `enroll_revoke_fake` replaces the `enroll_revoke`
method.

In the fold (§1):

- a `retire` of an enrolled member takes effect, and of anyone else is a no-op;
- a `revoke` of a retired member takes effect, so a fake retired by mistake can
  still have its vouches voided;
- an `enroll` of a retired member takes effect, as it does for a revoked one.

### 2. What both endings do

From the record on, the key is not enrolled. Its floor is the unenrolled floor
(§4); it earns nothing; a vouch it signs, or one signed for it, counts for
nothing; it is not anchored, not established, and in no electorate or jury pool
drawn from the log after it, with the exceptions in §4. Debits already signed
settle as usual, and certificates already issued are still honored (§5). A root
founder charter appends no `founder` record for an ended key.

### 3. What only a retirement keeps

A retirement voids no anchoring edge.

- Every vouch the key gave stands, and so does everything behind it. A retired
  founder is no longer a root, but the edges they formed as one still carry a
  founder's trust to their subjects.
- The vouches the key received are kept too. Enrolling the same key again gives
  back the place those vouches gave it. Root status is not given back: as after
  a revocation, a founder is a root no longer (§5).
- Jury order is unchanged. The retired key's vouches tie people to a party
  exactly as before (ADR-0043, §11).

### 4. What neither ending changes

- **An open proposal keeps its electorate** (ADR-0022). An ended key that was in
  it can still vote, including one revoked as a fake. A ballot already cast
  still counts.
- A dispute already open keeps the calling order drawn when it opened
  (ADR-0043). An ended key in it can still be called to the jury days later,
  and its ruling counts. A retired juror who cannot answer is replaced when
  their time runs out.
- An escalation vote already open keeps its electorate.
- An emergency in force keeps the electorate pinned at its activation
  (ADR-0023 §3c). A key in it can vote on every emergency proposal of that
  emergency, **including ones opened after the ending**, and co-sign ending the
  emergency.
- Standing already earned from it by other people stays with them.
- A founder named by the root founder charter keeps their seat while the
  founders hold the electorate (ADR-0038 §12), on proposals and juries opened
  afterwards too. No ending takes it: the operator must not be able to remove a
  founder from the founding electorate. A dead founder's seat stays in the count
  a quorum is measured against until enough members are established.

### 5. Why edges may survive here

ADR-0038 rejected edges that survive revocation because revoking the source of a
set of fakes would leave every fake anchored. That reason is about the source
being a fake. When an honest person loses a phone, nothing they said about
anyone has become less true: each vouch was their own judgement, given in their
own standing, about people they knew. Only the key is finished. So the edges
stay, and revocation, unchanged, remains the answer when the source is not what
it claimed to be.

### 6. What a thief holding the key can do

A stolen phone is the member until the operator acts. Until it is unpaired, the
thief can do what the member could from it, **including vouching, if the member
could anchor**, and a retirement leaves those vouches standing. So the operator
unpairs first, which is where vouches stop: a vouch is accepted only from a
paired device and is not carried in a bundle (§9).

Unpairing does not stop records the key signs from being carried in by bundle,
paper or radio. Only ending the enrollment holds the key at the unenrolled
floor. After either ending the thief can still spend what the key holds, spend
a certificate it already has, and use whatever §4 leaves the key: open votes
and juries, an emergency's electorate, and a founder's seat.

The command lists the vouches the key gave in the last 30 days. If one was not
the member's own, only `--revoke-fake` voids it, and it voids all the others.

### 7. What the operator is shown

Both endings show, before asking: the vouches above; who else would stop being
established and who would be held to the newcomer limit again (nobody, for a
retirement); how many established members there are now and would be; whether
the founders would hold the vote; and the open proposals the key is in the
electorate of. They also say whether a phone is still paired under the key, and
whether an emergency in force leaves it a vote. `--yes` skips the question. The
station works the answer out by appending the record in a batch it rolls back,
so it is the scoring's own.

`station enroll --list` also shows who is established and whose vouch anchors
them, so that many new voters arriving through one person can be seen. Both are
the operator's view. No member method changes.

### 8. Older logs, older stations, replicas

A log with no `retire` record replays as it did before.

A station built before this decision cannot decode `retire`, so it skips the
record (§1). It never reads it as an enrollment or a revocation, but it goes on
treating the key as enrolled. Do not run an older station on a log that holds
one: nothing stops it. It does decode a revocation that carries `fake`, ignores
the field and ends the enrollment.

A replica stores the record with the rest of the chain. Its derived enrolled set
is empty either way (§2), so it shows nobody enrolled, anchored or established.

## Consequences

- Losing a phone, leaving or dying costs nobody else their vote.
- The operator has to say which it is. A fake retired by mistake leaves the
  people it brought in standing until it is revoked. An honest member revoked by
  mistake cannot have the voided vouches back: each needs a fresh one.
- A retirement trusts the vouches the key gave, a thief's included, if the
  operator does not look at the list.
- `rrn.member.enrollment` has a new value and a new field, and its fixture two
  new vectors. No member device signs or reads the record.

## Alternatives Considered

- **One ending with a warning to vouch again first.** It needs a second
  established voucher for each person, which a young community may not have.
- **Telling the two apart by a `basis` or a reason on one action.** They do
  different things to the vouches, so they are different actions.
- **A third `action` for the revocation of a fake.** It does to the vouches what
  `revoke` does. An older station would skip it and leave the fake enrolled,
  while it reads a `revoke` with an extra field correctly.
- **Void only the vouches after the theft.** The operator would have to state
  when the phone left its owner, which is often unknown, and the record would
  carry that claim into every replay.
- **Drop an ended key from open proposals.** The operator could then change the
  result of a vote by removing people while it runs.

## References

- [ADR-0038](0038-enrollment-and-standing-accrual.md) — enrollment and anchoring.
- [ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md) — jury order.
- Threat model — "Ending an enrollment".

## Clarification (2027-01-01): enrolling again

1. Pairing (`pair_confirm`) and `station enroll` of a key whose enrollment is
   ended say how and when it ended, and need the operator's agreement: a
   question on the command line, answered by `--yes` in a script, and
   `enroll_again` on the operator socket. Without it the writer records nothing
   and does not pair the phone. A replica cannot tell that a key was ended (§8),
   and pairs it to browse. What the records do is unchanged.
2. No two records of one key are alike. A record's `recorded_at` is the first
   second, from the admission clock ADR-0038 §1 names, that no record of that
   key already carries. A log that replays entries, on a replica or in a history
   verifier, holds two alike as one.

## Amended by ADR-0051 (Accepted, 2027-01-01)

[ADR-0051](0051-vouching-for-a-fake-costs-standing.md) charges whoever vouched for a key revoked as a fake, until
the key is enrolled again. The preview of §7 lists them.

## Clarification (2027-01-01): what an ending takes off the market

*In force with the change that appends this section.*

§2 did not say what becomes of an ended key's place in the marketplace
(ADR-0010). Its listings stayed on offer for good, and whoever held it could
publish, say yes to an inquiry and be signed up to.

1. **An ended key has nothing on offer.** Browse, search and matches leave its
   listings out, and a listing's page reads as closed by the station
   (`station_cleanup`) at the ending. Nothing is written: this is read from the
   enrollment records, so enrolling the key again puts back every listing that
   has not closed or expired meanwhile.
2. **The station admits no new tie to it.** A listing, a listing update, an
   inquiry, a yes to an inquiry or a contract is refused where either side's
   enrollment is ended, on every door that takes one, as
   `station.member_ended`; an inquiry on an ended provider's listing is refused
   as one on any listing that is not on offer. The refusal says neither which
   side nor which ending, and is not final: the same signed record is taken
   once the key is enrolled again. This is asked at admission and never on
   replay. Declines, messages, listing closes and contract terminations are
   taken as before.
3. **What the station had accepted from both sides when the key was ended
   stands.** A confirmed payment settles, and a signed contract runs and charges
   until a party ends it, which the other side may do at once (ADR-0010). A yes
   to a recurring service that nobody has signed up to is not yet a contract: it
   can be signed only if the key is enrolled again while the yes still stands.
4. **Payments are not changed.** An ended key can still be paid, and can still
   confirm a payment that waits for it.
5. **The preview of §7 also lists** the titles of the listings the ending takes
   off the market, the members with a payment to the key still waiting for a
   yes, and the other parties of its running contracts. Each list is cut at 50
   names and says how many there are.

No signed record or fixture changes, and a replay derives the same ledger,
contracts and standing. What is on offer is now derived from the enrollments
too, and an older build would offer an ended key's listings again, so the schema
version goes up with an empty migration. A replica reads nobody as ended (§8):
it goes on showing the listings, and admits nothing.

## Clarification (2027-01-01): a retired key can pay out what it holds

*In force with the change that appends this section.*

A person who lost a device and later rebuilt the key could move nothing on it
once it was retired: a rebuilt wallet signs nothing before it has synced, and an
unpaired key cannot sync. Enrolling the key again lets every copy back in with
its credit and its vouches.

1. **The operator may pair a retired key for its money only** (`station
   pair-mobile <address> --code <code> --money-only`). It writes nothing on the
   log and enrolls nothing, so it needs no `enroll_again`. It is refused for a
   key that was never enrolled, that is enrolled now, or that was revoked, and on
   a replica. A key revoked as a fake is refused because the operator has stated
   that it is no real, separate person, so what it holds is nobody's own to take
   out. A mistake there is put right by enrolling it again.
2. **The member channel serves such a device its own money and nothing else:**
   `whoami`, `balance`, `transactions`, `next_nonce`, `outbox_head` and
   `receipts_fetch`; `submit_proposal` and `bundle_submit` for a payment the key
   sends itself, of a positive amount and backed by no certificate; and the push
   feed, without vouches. Every other method, and any added later, is refused
   (`station.money_only`; in a delivery, `not-enrolled`). So through it the key
   accepts no payment, vouches for nobody, joins no electorate or jury, does
   nothing in the market and, held to the unenrolled floor (ADR-0038 §4), goes
   no lower than zero.
3. **The pairing is served only while the key is retired.** Revoking the key
   ends its use. Enrolling it again removes it, and a later retirement does not
   bring it back. Pairing as usual replaces it.
4. **It restricts the channel, not the key.** What §6 says a holder of the key
   can still do by paper, bundle or radio is unchanged.
5. **The mark is the station's, not the log's.** The list of paired devices
   keeps these apart from the rest, so that a build from before this reads such
   a device as not paired. A restart keeps it. A restore brings back the list as
   it was backed up, and its review marks a key the replaced station had paired
   this way that would come back with a full pairing. Neither enrolls the key.
6. **Every copy of the key can use the pairing while it stands.** Holding the
   key proves nothing, so the operator pairs it for the person it belonged to,
   known to them, and unpairs it once they have paid.

## Amended by ADR-0057 (Accepted, 2027-01-02)

A close of an unconfirmed proposal ([ADR-0057](0057-a-receiver-can-say-no-to-a-payment.md)) is among the
declines taken from a key whose enrollment has ended. A device paired for its
money only cannot send one over its channel. One the key signed and another
delivers is taken.
