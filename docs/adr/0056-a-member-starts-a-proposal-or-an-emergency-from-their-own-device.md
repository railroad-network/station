# 0056 — A member starts a proposal or an emergency from their own device

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0023](0023-emergency-governance-modes.md): §1 (an emergency measure
with no declaration in force), §5 (the formula for which admissions an emergency
governs), its clarification of 2026-09-09 (i) (the activation second) and its
clarification of 2026-12-08 (the freeze had its own boundary). It also says how
[ADR-0022](0022-admission-clock-time-trust.md) §3 reads for governance records.

## Context

With the tools that shipped, no member could start a proposal or an emergency,
and members hold the power: whoever runs the station only runs the machine. The
station already took a proposal over the member channel, but not an emergency
declaration, co-signature or ending, which got in only inside a carried
delivery. Nobody, the operator included, could see a declaration that waited for
signatures, so nobody else could sign it.

Carrying them showed three more faults. An emergency measure that arrived with
the deciding co-signature was admitted in the activation second and so got the
ordinary seven-day window. ADR-0023 called that edge immaterial, but one courier
trip is the normal case. A measure sent with no emergency in force quietly
became a seven-day vote that nobody could take back. And a measure could end
before its own vote did, and so never be in force.

## Decision

1. **A paired member declares, co-signs and ends an emergency live**, through
   the same append guards as a carried record. The member's device signs. The
   station builds nothing for it.

2. **Any paired member may see what waits**: who asked, since when, until when,
   how many have signed, how many it takes, and whether they have signed. **Not
   who signed**, until it is in force: a name can be shown later and cannot be
   taken back (ADR-0044 gives jurors the same). The text is read from the signed
   record alone, which `signed_record` serves. Raising a request to end an
   emergency is signing it, so the first request for an emergency is the one
   listed and served, and a later member's own request is served to them alone;
   the live co-sign method takes it from them alone. A co-signature is never
   served. A co-signature of any request that arrives in a delivery is still
   taken, and counts with the rest (ADR-0023, clarification of 2026-09-10), so a
   voter who guesses that a member has asked can confirm it that way.

3. **Every emergency in force is listed**, in the order they took force. Two
   requests for one crisis can both take force, and ending one leaves the other.
   A request to end is taken for the first listed, so the later one is ended
   after it (ADR-0023, clarification of 2026-09-10).

4. **An emergency measure is admitted only while an emergency is in force**, and
   is refused otherwise. The refusal is not final: the same signed record is
   taken once one is. A measure whose end is not after the close of its own vote
   is refused too. Replay accepts both on an old log.

5. **Log order decides in the activation second** (ADR-0022 §5). A record placed
   after the activation in the log is under the emergency, the same second
   included. So window compression, the electorate pin, the report, a request to
   end and the charter freeze follow one rule.

6. **A member may have two declarations waiting.** The second allows for a
   mistake in the first. This is an admission rule; replay does not apply it.

7. **The written date of a governance record is for display only.** No window,
   order or electorate reads it, and it is no reason to refuse the record, even
   when it is ahead of the station's clock. A station with no clock battery
   comes back from a power cut behind, and a declaration signed on a device with
   the right time must still be taken by carriage. A live request needs no such
   rule: the member channel already refuses one whose envelope is more than five
   minutes off.

## Consequences

- A member still cannot take back a proposal or a declaration.
- Whoever carries a measure signed before the emergency keeps it and presents it
  again once the emergency is in force.
- A rehearsal is a real emergency. It counts toward the renewals and the 14-day
  limit.
- The names are hidden from members, not from the machine. Whoever runs the
  station can read the log, and the operator's report still names the signers of
  a declaration that expired or was refused (ADR-0027).
- The 30-day bound ADR-0023 §1 put on a measure with no declaration has nothing
  left to bound at admission.
- On a log written before this, a ballot result under an emergency measure
  admitted in the activation second is re-read with the emergency's pinned
  electorate and quorum, and can differ. Its window is signed and does not
  change. A replica derives no emergencies in either version. No station runs,
  so no log needs care.
- It is a new rule for deriving state from the log, so it takes a schema
  migration: an older build refuses a database this one has opened.

## Alternatives Considered

- **Wrap a live emergency record in a one-entry delivery.** The phone has no
  outbox and should not invent a chain position.
- **Show who has signed while it waits.** In a small community that also shows
  who has not, while there is still time to press them.
- **Keep the ordinary window for a measure with no emergency.** It is a decision
  the author did not ask for and cannot undo.
- **Refuse a governance record dated ahead of the station's clock.** It refuses
  a correctly signed emergency for as long as the station is behind.

## References

- [ADR-0022](0022-admission-clock-time-trust.md),
  [ADR-0023](0023-emergency-governance-modes.md),
  [ADR-0027](0027-emergency-declaration-activation-and-ttl.md),
  [ADR-0044](0044-a-case-is-seen-by-the-people-in-it.md)
- `docs/spec/dtn-bundles.md` §3, `docs/spec/rpc-error-reasons.md`

## Clarification (2027-01-01): a request the limits stopped is still listed

*In force with the change that appends this section.*

A request that would break a §4 limit of ADR-0023 is refused as its last
signature arrives (ADR-0027). Only that signer was answered. For everyone else
it left the list of what waits, with nothing to say why.

The status read lists such a request in `stopped_declarations` for seven days,
the longest it could have waited: its id, who asked, when the station took it
and when it was stopped, and whether the reader had signed. As for a waiting
request (§2), not who signed. It is derived from the station's refusal marker;
no record or rule changes. The operator's report already names its signers.

## Clarification (2027-01-01): a member can ask what waits for them

*In force with the change that appends this section.*

§2 lets a member see what waits, but only on the screen for it. Nothing could
tell a phone that a request waited for its owner's signature.

1. **One read on the member channel, `my_decisions`**, lists what waits for the
   signer, as `my_cases` does for disputes (ADR-0048). A card holds a `kind`, an
   `id`, `your_move` and `move_by`, and nothing else:

   | `kind` | `id` | `your_move` | `move_by` |
   |---|---|---|---|
   | `proposal` | the proposal | `cosign`, or `vote` once it is published | the close of its vote |
   | `emergency` | the declaration to co-sign | `cosign` | until when a signature counts |
   | `emergency_end` | the request to end, to co-sign | `cosign` | the emergency's end |
   | `emergency_in_force` | its declaration | `null` | the emergency's end |

2. **A move is listed only where the station would take it from the signer now**,
   judged at the same log position as the write: a co-signer where the proposal
   opened, a voter on an emergency measure where the emergency took force. The
   author of a request, and whoever has signed or voted, is not asked again.
3. **An emergency in force is listed for every paired member**, whether or not
   they may act in it. A device paired for its money only is refused this read,
   as it is every other (ADR-0049).
4. **It holds no text and no names.** The client reads the record with
   `signed_record` and checks it before it shows or signs anything.
5. At most 50 cards, the ones that ask a move first and soonest first, then the
   rest. `skip` leaves out that many, and `more` counts those that follow. A
   replica answers `read_replica`.

No signed record, receipt or rule for deriving state changes.
