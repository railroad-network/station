# 0025 — Equivocation cases are a distinct jury case kind with a Lapsed default and identity-anchored sortition

## Status

Accepted — direction maintainer-ratified 2026-09-04; jury path implemented and
mechanics finalized in the jury implementation (2026-09-05).

The `EquivocationRecord`, its evidence verification, the station's detection
wiring, and the reputation input shipped in the earlier equivocation work (PR #29). The jury work built the jury
machinery this ADR governs: the juror-ballot and re-seat record kinds, the
identity-keyed case derivation, the admission-anchored draw, payee recusal, the
station-signed terminal ruling, and the certificate-issuance gate. The exact
mechanics settled by the jury work are recorded in *Mechanics* below.

Date: 2026-09-04 (finalized 2026-09-05)

## Context

ADR-0021 §5 says a proven equivocation (a certificate overspend or an
outbox-chain fork) "automatically opens an ADR-0014 dispute … flowing to a jury
like any other." The earlier work implemented everything except the jury, and building the
jury revealed that an equivocation case is **not** "a dispute like any other":

- ADR-0014's `rrn-dispute` machinery is welded to transactions at every layer. A
  case is derived on demand from a ledger transaction in `TransactionState::Disputed`;
  every touchpoint (`find_disputed`, `DisputedInfo { sender, receiver, .. }`,
  `sortition_seed(tx_id, ..)`, `JurorVerdict.proposal_id: TransactionId`, and the
  two enactment primitives `uphold_dispute` / `Settler::settle`) is keyed by a
  `TransactionId` and a two-party model.
- An equivocation case has **one subject** (the equivocator), not two parties;
  its evidence is **cryptographic proof**, not a contested statement; it has **no
  transfer to void** (the verdict only gates a reputation input); and it must fail
  to a **different default** than ADR-0014.

`JurorVerdict.proposal_id` is inside a signed, mobile-verified payload, so it
cannot be re-typed without breaking a shipped wire format — which rules out
generalizing ADR-0014's records in place. Per repository convention, a
decision that deviates from a locked ADR gets its own ADR rather than an implicit
change in code review; this is that ADR.

## Decision

Equivocation cases are a **distinct case kind** adjudicated by the same ADR-0014
sortition primitives (`eligible_pool`, `draw_sequence`, `vouchers_of`) reused
verbatim, but with their own case derivation, seed, recusal set, verdict record,
and enactment, leaving the transaction-dispute path untouched. **The pool and the
draw are one shared rule; only the recusal set, the verdict type, and the
enactment vary by case kind** — no case-kind-specific eligibility or draw tweaks.

1. **Case identity and discovery.** A case is derived by replay from the
   `EquivocationRecord`s on the log, but is **keyed by the equivocation identity
   `(subject, kind, cert_id | chain_position)`, not by the record's
   content-address.** Two different valid proofs of the *same* offence (e.g. two
   admissible subsets of the same overspend) are **one case** with attached
   evidence and **one penalty**, never two.
2. **Sortition seed anchored to admission, not to accused-authored content.** The
   accused authors the evidence (both fork entries; the spend set and its
   ordering), so seeding the draw from the record's content-address would let a
   planner *grind* their second commitment until the seed draws a friendly panel.
   The seed is instead `hash(case identity ‖ admission log position of the first
   admitted record ‖ genesis anchor)` — the same admission-time anchoring ADR-0022
   / PR #19 already rely on. The station retains only its pre-existing coarse
   timing influence (an accepted ADR-0014 residual); the accused and the reporter
   have none.
3. **Recusal by subject *and* injured party.** The excluded set is
   `{ subject } ∪ vouchers_of(subject) ∪ payees_of(the conflicting commitments)`
   — the single-subject generalization of ADR-0014's recusal, plus the
   counterparties who are about to eat the loss (an interested party ADR-0014's
   two-party model recused automatically). **The recusal set is computed from
   vouch/party state at the admission log position**, so a voucher cannot revoke
   to become seatable nor a friend vouch to get recused. Voucher-recusal relaxes
   before subject-recusal if that is what seats a panel, exactly as ADR-0014 does;
   the subject is never eligible to judge their own case.
4. **Verdict records.** A new `EquivocationVerdictRecord` kind (defined in
   `rrn-ledger::escrow`) with decisions `Confirm | Overturn`, distinct
   from `JurorVerdict` so no shipped wire format changes. The equivocation record names a
   single `equivocation_id` (a content address) and scoring neutralizes per record;
   because a case is keyed by *identity* (§1), **an `Overturn` must neutralize every
   record attached to that identity, not just the one content-address it names** —
   The jury path either keys the verdict by the case identity or emits one `Overturn` per
   attached record. Until then the honest single-writer station holds exactly one
   record per identity (dedup, §1), so the distinction is latent; the jury path must
   not inherit it silently.
5. **Three log-derived terminal states; a lapse is `Lapsed`, not a synthesized
   `Confirm`.** The reputation penalty applies at **record verification**, not at
   verdict, so the status quo after a verified record is *already*
   "penalty applied." A case therefore has three terminal states, each derived
   from the log: `Confirmed` (a jury affirmed the evidence), `Overturned` (a jury
   invalidated it — the penalty lifts), and `Lapsed` (the window closed with no
   ruling). **A lapse leaves the already-applied penalty standing — this is
   ADR-0014's fail-open with the status quo correctly identified, not an inversion
   of it** — but it is recorded as `Lapsed`, never as a `Confirm` no juror signed.
   A `Lapsed` case is **re-seatable** on request by any established member (small
   communities in bootstrap grace, ADR-0015, may lapse routinely and must be able
   to try again); a `Confirmed` case is final. Crucially, any consequence *heavier
   than the reputation penalty* that the path later gains (see §7) requires an
   affirmative `Confirmed`, so jury inaction never enacts anything new.
6. **Neutralize-only enactment.** An equivocation verdict voids no transfer and
   settles nothing; `Overturn` simply lifts the reputation penalty (already wired
   in the equivocation scoring), and `Confirmed`/`Lapsed` append nothing to the ledger.
   No new ledger enactment primitive touches balances.
7. **The reputation consequence, and the cert-issuance gate.** A verified,
   un-overturned equivocation **zeroes both live reputation dimensions** — trade
   reliability (the highest-weighted dimension, the one a counterparty reads
   before accepting an offline spend — a false headroom claim) and attestation
   accuracy (a signed statement proven false) — de-establishing the member
   (ADR-0009 bands). Because a member with little reputation to lose is barely
   touched by that alone, a verified un-overturned equivocation **also disqualifies
   the member from issuing new headroom certificates** until it is overturned — a
   derived eligibility gate in the spirit of ADR-0011's Tier-2 stake: you
   double-committed offline credit, you get no fresh offline credit until a jury
   says otherwise. (The reputation zeroing shipped earlier; the cert-issuance
   gate is the jury work.)

## Mechanics (finalized in the jury implementation)

These fill in the details §1–§7 left to the follow-up ticket; they do not change
any ratified direction.

1. **Two new record kinds, both in `rrn-dispute`, both member-signed.** A jury is
   cast with `rrn.dispute.equivocation_ballot`
   `{ equivocation_id, juror, round, decision, cast_at }` (signer = juror), a
   *distinct* kind from the station's terminal
   `rrn.credit.equivocation_verdict`. This is deliberate: the station operator's
   own wallet is an eligible juror, so if jurors and the station shared one record
   kind, a station-signed *ballot* would be byte-indistinguishable from the
   station's *terminal* ruling, and reputation's station-signer gate could not
   tell a single operator ballot from a jury result. A separate ballot kind (which
   reputation never decodes) removes that ambiguity, and carrying `juror`/`round`
   keeps same-round ballots from colliding on content-address dedup. A `Lapsed`
   case is re-seated with `rrn.dispute.equivocation_reseat`
   `{ equivocation_id, requester, round, requested_at }` (signer = requester).
2. **Windows reuse the transaction-dispute parameters** (`DisputeParams`): a
   14-day case window, a 3-day juror response window with redraw-around-no-shows,
   panel size 3, majority of 3. There is **no appeal/escalation path** for an
   equivocation case (§4 gives it no second-instance electorate); a majority is
   terminal immediately, and the appeal window is unused.
3. **Rounds and re-seating.** Round 0 is anchored at the opening record's
   admission `(seq, created_at)`. Round *k* is anchored at the *k*-th valid
   re-seat record's own admission `(seq, created_at)` — so the seed and window of
   every round are fixed by an admission log position the requester does not
   choose. A re-seat is valid only if it opens the round immediately after the
   current one, the current round has genuinely lapsed (its window closed with no
   majority and no terminal ruling), and its requester was an established
   non-subject member at its admission (grace electorate, ADR-0015). Re-seats are
   not numerically capped: the lapsed-gate plus `Confirmed`/`Overturned` finality
   bound them (one uncontrollable seed per 14-day window is strictly weaker than
   the station's pre-existing coarse-timing influence ADR-0014 already accepts).
4. **Terminal enactment is one verdict per attached record.** On a majority the
   station appends one `EquivocationVerdictRecord` (`Overturn` or `Confirm`) per
   record id attached to the case identity (§4's second option), so reputation's
   per-record neutralization applies to every proof of the one offence. Idempotent:
   a record already carrying a terminal ruling is skipped.
5. **Certificate-issuance gate.** A member with any verified, un-overturned
   equivocation is refused a new headroom certificate at the ledger front door
   (`Engine::submit_certificate_request` → `EquivocationBlocked`), a derived
   eligibility check over the replayed snapshot; an `Overturn` clears it.
6. **Evidence-evasion bounds (§5 residual).** So that every overspend stays
   provable within `MAX_EVIDENCE_ITEMS` (16) embedded items, the ledger now (a)
   caps a proposal's `memo` at `MAX_MEMO_BYTES` (2048) at admission, and (b)
   refuses the `MAX_EVIDENCE_ITEMS`-th admitted cert-backed spend per certificate
   (`CertBackedSpendLimit`), reserving one evidence slot for the refused overspend.
   Both are admission-rule refinements under ADR-0021.

## Consequences

- The shipped ADR-0014 transaction-dispute path is not modified, so its
  regression surface is untouched.
- Some sortition/tally scaffolding is duplicated for the new case kind rather
  than generalized — accepted to keep the wire format and the working path
  stable.
- Identity-keyed cases and admission-anchored seeding cost a little more
  bookkeeping than content-address keying but close a real panel-grinding vector
  and prevent double-penalizing one offence proved two ways.
- Until the jury path lands, a verified equivocation zeroes reputation with **no jury
  recourse**; the equivocation `verify_evidence` re-check during scoring is the interim
  guard against a malicious/buggy station (see the threat model). A good-faith
  outbox fork from a wallet restored from backup is the canonical `Overturn`
  ground — and the station refuses to record a "fork" whose two entries are
  payload-identical (a duplicate, not a fork), so an honest re-send is never
  itself an equivocation.
- Compensating the stranded receiver of a refused cert-backed spend remains out
  of scope (a governance question; ADR-0021 residual).
- **Anchoring cascade.** Zeroing a member's dimensions drops their composite, so
  if they were the *sole* anchor of another identity (ADR-0009 identity anchoring),
  that identity falls back to the anchor cap until re-anchored. This is the intended
  chain-of-trust cost of vouching for someone who then equivocates, but the jury work
  should surface it (a de-anchored member is not themselves accused).
- **Overturn signer trust (done in the jury work).** Both reputation scoring
  (`overturned_equivocations`) and the ledger snapshot (`equivocation_verdict`) now
  honor an `Overturn` only when its signer matches the signer of the equivocation
  record it names — the station that recorded the offence. A peer-gossiped
  member-signed `Overturn` (possible once cross-station sync admits foreign
  records) no longer lifts a penalty, and a juror `EquivocationBallot` is a
  distinct record kind neither path decodes.

## Alternatives Considered

- **Generalize `rrn-dispute`'s core types to host both case kinds.** Rejected:
  re-typing `JurorVerdict.proposal_id` breaks a shipped signed wire format, and
  threading a `case_kind` branch through `resolution.rs` risks a wrong default
  silently flipping a real transaction dispute in a subsystem already in pilot use.
- **Confirm-on-lapse (invert ADR-0014's fail-open).** Rejected: with the penalty
  already applied at verification, a lapse standing *is* fail-open — no inversion
  is needed, and synthesizing a `Confirm` no juror signed derives a terminal state
  from a timer rather than from a log entry, and would silently pre-authorize any
  heavier future consequence. A distinct `Lapsed` state is strictly clearer.
- **Seed sortition from the record's content-address.** Rejected: the accused
  authors the evidence, so a content-address seed is grindable for a friendly
  panel. Admission-position anchoring removes that lever.
- **Recuse only the subject and their vouchers.** Rejected: it drops the injured
  payees ADR-0014's two-party model recused for free.
- **A fixed sub-cap reputation penalty (e.g. −1.0).** Rejected: at any value that
  keeps a maxed member's composite in the Member band it leaves the equivocator
  established (vote + jury seat) — no governance consequence — and it is
  regressive (invisible on a newcomer, trivial on a veteran). Zeroing the two live
  dimensions is the heaviest expressible, proportional, and fully reversible
  consequence within ADR-0009's locked, floored formula.
- **A single dented dimension.** Rejected: equivocation is two proven-wrong facts
  (a false headroom claim *and* a failed settlement) and fills both of ADR-0009's
  reserved negative slots; denting only attestation accuracy would leave trade
  reliability — the dimension a counterparty actually reads — pristine.
- **Ship the full jury path inside the earlier work.** Rejected: it forces this ADR's
  question to be answered implicitly in code review rather than explicitly here,
  and makes an already-large ticket larger.

## References

- ADR-0021 §5 — charters the equivocation record, dispute, and reputation input.
- ADR-0014 — the sortition jury whose pool/draw/voucher primitives this case kind
  reuses verbatim; its fail-open rule is preserved (the status quo here is the
  applied penalty), with `Lapsed` made an explicit terminal state.
- ADR-0011 — the Tier-2 stake as a derived eligibility gate; the cert-issuance
  disqualification follows the same pattern.
- ADR-0009 — the locked scoring formula the equivocation input feeds (both live
  dimensions zeroed).
- ADR-0015 — bootstrap grace, why small communities lapse and must re-seat.
- ADR-0020 §2 — outbox forks, one of the two equivocation bases.
- ADR-0022 / PR #19 — admission-time anchoring, reused for the sortition seed.
- The equivocation-record work — records, verification, detection, and reputation
  input; the jury path — the path this ADR governs.

## Amended by ADR-0040 (Accepted, 2026-12-08)

[ADR-0040](0040-certificate-backed-spends-cannot-be-voided-by-their-signer.md)
adds a third equivocation basis, `cert-return`: a spend that passes the amount a
member declared when returning a certificate. Its evidence is the member-signed
return, the admitted spends and the refused spend, and it verifies from those
records alone. Its case identity is `(member, cert-return, cert_id)` under §1,
and it feeds the reputation input and the issuance gate (§7) like the other two
bases. Mechanics 6's evidence bound rises from 16 to 17 items so the return fits
beside the 15 admitted spends a certificate allows. That limit is unchanged.

## Amended by ADR-0043 (Accepted, 2027-01-01)

[ADR-0043](0043-a-jury-nobody-chooses-and-that-can-finish.md) changes the draw
and the jury these cases share with disputes. The §2 seed also covers the log
through the record that opened the round. The §3 vouchers and vouchees are
called after the other members instead of recused, with ADR-0043 §2's exception
for the accused's own vouch. Mechanics 2's redraw is replaced: a late juror
keeps the right to rule while one more member is called, and the first three
ballots are the jury. The 14-day round, the lapse and the re-seat are unchanged.

## Amended by ADR-0044 (Accepted, 2027-01-01)

Clarification of 2027-01-01.
[ADR-0044](0044-a-case-is-seen-by-the-people-in-it.md) narrows who reads a case.
Every member still reads who is accused, on what basis and where the case stands,
and may re-seat a lapsed one, but sees no juror's seat but their own. The
evidence goes only to the accused, the members who were to be paid and the
current round's jurors. The cost is that a member with no part can no longer
check the proof, and asks for a new jury without having seen it.

## Amended by ADR-0052 (Accepted, 2027-01-01)

[ADR-0052](0052-an-outbox-position-is-not-a-promise.md) retires the outbox fork as an offence of a
member. No station opens such a case again; certificate cases are unchanged.
