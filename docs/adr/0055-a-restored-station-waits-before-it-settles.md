# 0055 — A restored station waits before it settles

## Status

Accepted

Date: 2027-01-01

## Context

A station restored from a backup holds members' phones and carried deliveries
out until the operator has reviewed which keys can act, because the backup
does not hold what was unpaired or ended after it was taken.

The settlement window runs from the admission of a confirmation (ADR-0022), and
the same instant closes the window for raising a dispute (ADR-0014). Both keep
running while a station is down or holding members out. A restored station
therefore settled, at its first sweep, every payment in the backup whose window
had passed. A dispute raised after the backup was taken is not in the backup,
so its payment was among them, and the member had no chance to raise it again.

## Decision

While a restore awaits review, the station settles nothing, resolves no dispute
or equivocation case, and charges no service period or penalty.

When the operator confirms the review, the station records its own clock. For a
payment already confirmed and not settled, the window is counted from the later
of the confirmation's admission and that time: the payment settles, and can be
disputed, until one whole window after it (24 hours at Tier 1, 48 at Tier 2).
A payment confirmed later keeps its ordinary window.

Service charges wait one Tier-1 window, and a provider cannot end a service
until they resume, because ending it charges what is due. The wait gives a buyer
time to end again a contract whose ending the backup does not hold, before
anything is debited. It forgives nothing: every period up to the new ending is
charged, those after the lost ending included, and the provider has to pay
those back.

The time is kept in a file in the station's directory. It is on no log, it is
not part of a backup, and a later restore removes it. A file that is missing or
cannot be read leaves the ordinary windows in place, so it never settles a
payment early.

A dispute that is already in the backup keeps its jury, appeal and community
vote windows. Those are judged from the log by every reader, so no station
setting can reopen them. The review lists the disputes whose time has run out.
The two parties can agree a payment back.

## Consequences

A member whose dispute was lost with the restore gets the time they first had
to raise it again.

A restore delays payments, and an operator could restore for that purpose:
restoring again restarts the windows again. The delay is on no log. It shows in
`station status`, and members see it when a payment does not settle and in the
deadline their phone or wallet shows. The runbook has the operator tell members
of every restore.

The station's clock decides the time. A clock that is behind shortens the delay
to nothing at most, and the review names a clock that is behind the newest
record.

Replay is unchanged. A dispute admitted under the restarted window is an
ordinary dispute record, and a settlement an ordinary station-signed one. A
replica derives the same ledger.

Governance is not held. Votes, emergency measures and their expiry run on the
times in the log, so a vote whose window closes while members are held out is
counted on the ballots the backup holds, and enacted.

## Alternatives Considered

- **Hold only until the confirmation.** A payment whose window had passed would
  settle at the moment members got back in.
- **A fixed grace period for every payment.** A Tier-2 payment has twice the
  window of a Tier-1 one, for the reason it had it before the restore.
- **Restart jury and vote windows too.** It needs a new replay rule over
  records every reader already judges, for a case the parties can settle
  between themselves.
- **Record the confirmation on the log.** Every reader would see the delay, but
  nothing derived from the log needs it, and it would add a record kind for the
  phones to carry.

## References

ADR-0014 (disputes), ADR-0016 (backup and restore), ADR-0022 (admission clock),
ADR-0045 (appeal windows).
