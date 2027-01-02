# 0054 — A member's daily write allowance

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0020](0020-single-writer-log-dtn-submission.md) §3: a delivery
receipt may now answer `rejected` for a record the station did not examine.

## Context

The log is permanent, every copy of it carries every record, and every derived
view replays it. A paired member, or their broken phone, could submit small
valid records in a loop until the disk was full. Field and record size limits
slow such a loop and do not stop it. The only cure was to restore a backup and
lose everything admitted since.

A limit on storage must not cost a member money or a voice. Several records are
worth nothing a day late: a confirmation, a dispute, a vote.

## Decision

1. **The station keeps, for each member, an allowance of bytes it will newly
   store for them.** It holds 4 MiB and refills at 1 MiB a day. Both are
   operator settings (`[limits] member_write_burst_bytes` and
   `member_write_bytes_per_day`).
2. **A member is charged 512 bytes for each record presented, plus the bytes
   newly kept for it:** on the log, in the outbox chain tables, and in the
   stored receipt. Out of allowance, only bytes that are kept are charged, so
   refusals alone never push the wait further out.
3. **Out of allowance, a record that can wait is refused, and a record that
   cannot is taken**, and charged for what is kept. Once a bundle runs short,
   the rest of it is treated the same, and **no receipt for it is stored**: one
   can be a hundred times the size of the record that earns it. The answer goes
   back at once the way the bundle came.
4. **Who pays.**
   - Over the sealed channel, the paired member presenting. That channel takes
     the member's own outbox entries only (ADR-0047), so a certificate-backed
     spend they carry for someone else (ADR-0042) is charged to them.
   - For a sealed delivery arriving by radio or text message, the author of each
     entry, and only for what is newly kept. The courier pays nothing, and
     bringing the same delivery again costs the author nothing. A delivery that
     adds nothing and settles no open answer gets no stored receipt of its
     own. An entry whose signatures
     do not verify is charged to nobody it names, and a receipt in which none
     verify is not stored.
   - Keys that are neither paired nor enrolled share one allowance, because a
     new key costs nothing to make.
   - The operator's own socket is not limited, which covers the files and paper
     the operator submits there.
5. **What the member is told.** A refused request on the sealed channel answers
   `-32012` with reason `station.write_allowance_exhausted` and parameter
   `retry_after_secs`. In a bundle, a record that waits answers `rejected`, and
   the station notes nothing about it, so the same bytes can be presented again.
   The channel reply names those records, the reason and the time in a
   `write_allowance` field. No signed form changes.
6. **It is a rule of the writer's door.** It is held in memory and is full after
   a restart. Replay never applies it and a replica never needs it.

### What is taken, and what bounds it

"Taken" means not refused for the allowance. Every other rule still applies.

| Record | Out of allowance | What bounds the number of them |
|---|---|---|
| Certificate-backed payment | taken | a certificate backs at most 15, and asking for a certificate is charged |
| Confirmation | taken | one for each payment |
| Dispute | taken | one for each payment |
| Answer to a dispute | taken | one for each party |
| Juror's verdict | taken | one for each juror and dispute |
| Appeal, or request for a community vote | taken | one for each dispute |
| Ballot in that vote | taken | one for each voter and dispute |
| Juror's vote on an equivocation case | taken | one for each juror and round |
| Request for a new jury on an equivocation case | taken | one for each round that lapsed |
| Certificate return | taken | one for each certificate |
| Close of an inquiry: a yes, a no, a yes taken back | taken | one for each inquiry, and one take-back |
| Sign-up to a regular service | taken | one for each yes, within seven days of it |
| End of a contract | taken | one notice, and one leaving at once |
| Co-signature or vote on a proposal, founder's charter signature | taken | one for each member and proposal or charter |
| Emergency co-signature | taken | one for each member and declaration or lapse |
| Emergency lapse | taken | one for each member and declaration |
| Ordinary payment or payment request | waits | nothing else: it starts something |
| Certificate request | waits | at most four certificates reserve at once; returning frees a place |
| Vouch | waits | nothing else |
| Listing, listing update, listing close | waits | nothing else |
| Inquiry, inquiry message | waits | nothing else |
| Governance proposal | waits | five open for each author, and no limit over time |
| Emergency declaration | waits | nothing else |
| Transport or SMS binding | waits | nothing else |

Their free text is capped: a payment memo, a dispute's reason and an answer's
statement at 2 KiB, a contract's metrics at 16 entries.

The station's code names every kind a member can hand it in one list
(`MemberRecord`). Bundles are routed by it, and the channel's writes are entered
in one table beside their kind (`channel_write_method`), so a new kind does not
compile until it says whether it waits.

## Consequences

- One member's junk is bounded by the burst, then 1 MiB a day, plus the
  follow-ups to records already paid for, which the table bounds.
- A seller taking 200 payments in a day uses about 160 KiB, a sixth of one day's
  refill.
- A member out of allowance cannot start a payment, list, vouch or ask until it
  refills. An inquiry quiet for seven days still lapses, and a message would
  have kept it open.
- A courier after an outage is not charged. Each author pays for their own.
- Over radio or text the receipt can say only `rejected`, with no time. `rrn
  wallet` treats such an ordinary payment as it treats any refused one. The time
  is told over the sealed channel.
- A record the log already holds, brought in a new outbox entry while its author
  is out of allowance, answers `known` and the entry is not noted. The station's
  view of that chain then has a gap.
- A restart refills every allowance.
- Out of allowance an answer cannot be fetched later. A record still pending is
  answered again when it is presented again.
- A second entry at a used outbox position is charged and answered like any
  other (ADR-0052). Carried, refused and with nothing stored for it, it gets no
  delivery row, so its answer cannot be fetched later.
- Keys that are not members can use up their shared allowance, and so delay the
  new records of another such key.

## Alternatives Considered

- **A count limit for each record kind.** One rule per kind, and a new kind is
  unlimited until someone remembers.
- **A limit derived from the log.** It would survive a restart, and needs an
  index by signer that the log does not have.
- **A request rate limit.** It bounds work, which passes, and not storage, which
  does not.
- **Refusing everything out of allowance.** A storage limit would then decide
  disputes and settle unconfirmed trades by default.
- **Charging nothing for a record that cannot wait.** A member could then add
  follow-ups to the log for free as fast as they made the records that allow
  them.
- **Charging the courier.** A courier would pay for other members' records, and
  one who brought a delivery twice would pay twice.

## References

- ADR-0008 (the sealed channel), ADR-0020, ADR-0021, ADR-0037, ADR-0042,
  ADR-0047
- `crates/rrn-station/src/limits.rs`
- Threat model, "Denial of service — filling the permanent store"

## Clarification (2027-01-01) — the receipt names the wait

A record that waits is answered `write-limit` in a receipt where its presenter
signed it ([ADR-0053](0053-a-receipt-is-read-as-the-station-signed-it.md)), and
`rejected` where another member did. It is not final, and `rrn wallet` keeps such
a payment pending however the receipt reaches it. A receipt still carries no time.

## Amended by ADR-0057 (Accepted, 2027-01-02)

The table of what is taken out of allowance gains a row ([ADR-0057](0057-a-receiver-can-say-no-to-a-payment.md)):

| Record | Out of allowance | What bounds the number of them |
|---|---|---|
| Close of an unconfirmed proposal | taken | one for each proposal |
