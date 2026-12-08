# 0039 — The co-sign threshold clamps to the electorate at every size

## Status

Accepted

Date: 2026-12-08

## Context

A proposal reaches a ballot once enough members other than its author co-sign
it. The bar is `DEFAULT_COSIGN_THRESHOLD = 3`, and the author cannot co-sign
their own motion. [ADR-0015](0015-electorate-bootstrap-grace.md) §3 clamps that
bar during bootstrap grace to `min(threshold, |grace electorate| − 1)`, so a
small founder set is not held to a bar it cannot clear, and then says: "Outside
grace the configured threshold applies unchanged."

That last sentence leaves a hole at exactly three established members:

- **Grace ends when the third member is established** (ADR-0015 §1). In the
  same instant the founders leave the electorate (§2, §5).
- **The electorate is then three people.** An author has two possible
  co-signers and the bar asks for three. Nothing can publish: no statute, no
  charter amendment.
- **The hole is not only a bootstrap event.** Grace is a pure function of the
  log, so a community that falls below three established members re-enters
  grace and governs again through its founders. A community that shrinks from
  four to three does not. It has governance at two established members, none at
  three, and governance again at four.
- **The wait can be long.** Under
  [ADR-0038](0038-enrollment-and-standing-accrual.md) §10 nobody is established
  in under 49 days, so the fourth member may be weeks behind the third.

The 2026-10 internal security review recorded this as one of the governance
edge cases in finding RRN-A-043.

## Decision

**The co-sign threshold in force for a proposal is
`min(DEFAULT_COSIGN_THRESHOLD, |electorate| − 1)`, at every electorate size, in
grace and outside it.**

1. **The electorate is the one ADR-0015 §2 defines**, as amended by ADR-0038
   §12: founders ∪ established members in grace, the established set alone
   outside it. It is the same count the quorum denominator uses.
2. **It is read at the proposal's open log position** (ADR-0022 §5), exactly as
   the grace clamp is today. The threshold is fixed when the proposal opens and
   later changes in standing do not move it.
3. **The threshold only relaxes downward.** It never exceeds
   `DEFAULT_COSIGN_THRESHOLD`.
4. **The effect is confined to an electorate of exactly three outside grace.**
   There a proposal publishes on the co-signatures of the other two members.
   With four or more members the bar is three, as before. In grace the bar is
   what ADR-0015 §3 already gives.

This replaces the last sentence of the co-signing bullet in ADR-0015 §3. The
grace predicate, the threshold constant `BOOTSTRAP_GRACE_THRESHOLD`, the grace
electorate, voting, quorum and approval are unchanged.

## Consequences

- **A three-member community can govern.** The transition out of grace no
  longer removes governance from a community that had it, and a community that
  shrinks back to three keeps it.
- **The bar at three is unanimity of everyone else.** Two co-signers out of two
  possible is the highest bar that electorate can meet. No coalition publishes
  under this rule that was smaller than the one the fixed bar asked for; the
  fixed bar simply could not be met.
- **Spam resistance at three rests on the same things as before.** Authorship
  still requires standing, an author still holds at most five open proposals,
  and each of the three members is enrolled, anchored and at composite ≥ 2.0
  (ADR-0038 §12). An attacker who controls two of the three still needs the
  third member's co-signature. An attacker who controls all three already
  controls quorum and approval, and the co-sign bar was never the defense
  against that.
- **Publication is not enactment.** A published proposal still has to meet the
  Charter's quorum and approval thresholds.
- **One formula replaces a branch.** The threshold no longer depends on whether
  the community is in grace, only on the size of the electorate.
- **The rule is derived, so it applies to existing logs on replay.** A proposal
  that opened with an electorate of exactly three and gathered two co-signatures
  reads as published once a station runs this rule. A writer and a replica on
  different sides of the change disagree about such a proposal until both are
  upgraded.
- **The threshold is still a fixed constant, not Charter-tunable.** A community
  cannot raise its own bar. That limitation is unchanged.

## Alternatives Considered

- **Keep the fixed bar and document the gap.** Rejected: it leaves a community
  with no way to pass or amend anything for as long as it has exactly three
  established members, a state it can re-enter at any time, and it makes
  establishing the third member cost the community its governance.
- **A governance-only grace threshold of four.** Rejected for the reason
  ADR-0015 already gives: two thresholds mean a community can be bootstrapping
  for one subsystem and not another. It would also extend the founders' grace
  power by one more member.
- **Let the author's own signature count toward the bar.** Rejected: it lowers
  the bar by one at every size, not only where the deadlock is, and removes the
  requirement that someone else endorse a motion.
- **A threshold expressed as a fraction of the electorate.** Rejected: it
  changes the bar for every community, large ones included, to fix a problem
  that exists at one size.

## References

- [ADR-0012](0012-charter-format-and-amendments.md) — the established-member
  electorate, proposal authorship, and the quorum and approval thresholds.
- [ADR-0015](0015-electorate-bootstrap-grace.md) — the grace electorate and the
  §3 co-sign clamp this ADR extends.
- [ADR-0022](0022-admission-clock-time-trust.md) — position-bounded electorates
  (§5).
- [ADR-0038](0038-enrollment-and-standing-accrual.md) — who is established
  (§12) and the minimum time to become so (§10).
- `docs/security/audit-2026-10.md` — finding RRN-A-043.
- `docs/threat-model.md` — `rrn-governance`, proposal spam.
- `crates/rrn-governance/src/derive.rs`, `crates/rrn-governance/src/proposal.rs`
