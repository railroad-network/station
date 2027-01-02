# 0040 — A certificate-backed spend cannot be voided by its signer

## Status

Accepted

Date: 2026-12-08

## Context

[ADR-0021](0021-escrowed-offline-spending-certificates.md) promises an offline
receiver two things. A spend that references a certificate, within its cap and
validity, is "admitted unconditionally on arrival". A spender who cheats is
"*provably* dishonest". The 2026-10 internal security review (finding
RRN-A-019) traced three ways the spender breaks both promises. In each case the
receiver has already delivered goods, the station refuses the spend with an
ordinary refusal, and nothing is recorded.

- **Return the certificate.** A `CertificateReturn` needs no nonce and rides a
  bundle like any other record. Once it is admitted, every later spend against
  the certificate is refused as already returned, however little was spent.
- **Burn the nonce.** The member submits another record at the spend's nonce,
  for example a payment request, which needs no floor check. The spend then
  fails the per-sender nonce check.
- **Window games.** The member signs a `proposed_at` in the future or an
  `expires_at` only seconds away. The receiver's offline check compared neither
  to its clock or to the certificate, and the station refused the spend as
  future-dated or expired.

Loss per receiver stays bounded by the cap. What fails is provability: the
member can void a spend with no record, no reputation consequence and no bar on
the next certificate.

The receiver's offline check now mirrors every window refusal it can compute
offline: a `proposed_at` past its clock plus the skew tolerance, and an
`expires_at` before the certificate's. That closes the window games against an
honest receiver's check. It does not close the return or the nonce lever, and a
receiver whose wallet is lax about the window is still exposed. The rules below
close all three levers at the station.

## Decision

**A certificate-backed spend that passes the certificate checks is judged
against the certificate alone. A return declares how much was spent, and a
spend past that declaration is recorded as equivocation. The nonce ordering
and the proposal's own expiry no longer apply to such a spend.**

1. **A return declares what was spent.** `CertificateReturn` gains an additive
   field `spent_centi: Option<i64>`, omitted from the canonical CBOR when
   `None` (the ADR-0010 discipline), so every existing return keeps its bytes
   and its signature.
   - The **declared amount** `d` is `spent_centi`, or the certificate's cap
     when the field is absent.
   - The engine admits a return only when `consumed ≤ d ≤ cap`, where
     `consumed` is the certificate's cumulative admitted spend. Otherwise it
     refuses the return (`Error::ReturnDeclarationInvalid`, slug `rejected`)
     and writes nothing.
   - On admission, `cap − d` releases at once and `d − consumed` stays reserved
     until `escrow::spend_admissible_until`. The two sum to the reservation the
     certificate held before the return, `cap − consumed`, so a return never
     lets a member commit more than the floor allows, in any arrival order.
   - Spends against a returned certificate are admitted without a floor check
     while cumulative consumption stays at or below `d`, under every other
     ADR-0021 §4 check.
   - A certificate counts toward the issuance limit (`cert_max_outstanding`,
     ADR-0021 §1) while it reserves headroom, returned or not, because a spend
     against it can still be admitted. A certificate spent to its limit, or
     released by its declaration, stops counting.
2. **A return without `spent_centi` holds the whole cap.** It declares `d = cap`.
   Nothing releases early: the remaining cap stays reserved until
   `spend_admissible_until`, and later spends still admit up to the cap. A
   spend past the cap is the existing overspend case. This replaces ADR-0021
   §2's "releases the remainder once admitted" for such a return.
3. **A spend past the declaration is equivocation.** The engine judges the cap
   first. A spend whose cumulative total passes the cap is refused
   `CertificateOverspent` and recorded under the `cert-overspend` basis, as
   before. A spend whose total stays within the cap but passes `d` is refused
   `CertificateReturnExceeded` (slug `cert-returned`) and recorded under a new
   basis, **`cert-return`**, so a `cert-return` record can arise only when the
   member declared `d < cap`.
   - **Evidence** is the member-signed return, the admitted spends against the
     certificate, and the refused spend.
   - **`verify_evidence`** needs nothing from the log. It checks that exactly one
     item is the member's return of the named certificate carrying
     `spent_centi`, that every other item is a distinct, positive, member-signed
     spend against it, and that the spends sum past `spent_centi`.
   - **Case identity** is `(member, cert-return, cert_id)` under ADR-0025 §1:
     one case and one penalty per certificate on this basis.
   - The station records it from every admission door that refuses such a
     spend, bundle ingest and the mobile channel alike, and also when the spend
     arrives past `spend_admissible_until`, exactly as it does for an overspend.
4. **Evidence fits.** `MAX_EVIDENCE_ITEMS` rises from 16 to 17. The number of
   admitted spends per certificate stays 15 (`CertBackedSpendLimit`), so a
   cert-return proof (return, 15 admitted spends, the refused spend) always
   fits, as an overspend proof always has.
5. **A cert-backed spend is exempt from nonce ordering (N2).** When a proposal
   names a certificate and passes the certificate checks, the engine does not
   require its nonce to be the sender's next. Replay protection stays:
   content-id uniqueness, the cap and `CertBackedSpendLimit` bound what the
   member can commit. On admission the nonce still folds into the sender's
   highest seen nonce, so ordinary proposals and certificate requests keep the
   ordering rule unchanged.
6. **A cert-backed spend lives by its certificate's window (W2).** For a
   proposal that names a certificate and passes the certificate checks, every
   admission-clock expiry test reads `escrow::spend_admissible_until(cert)`
   instead of `expires_at + skew`: the admission of the proposal, the
   admission of its confirmation (ADR-0021 §4, "and its confirmation"), and the
   debt floor's release of a still-`Proposed` spend. `InvalidWindow` and
   `FutureDated` still apply, and the receiver's offline check now catches both.
7. **The wallet declares honestly.** `rrn wallet cert return` fills
   `spent_centi` from the spends it signed against the certificate. When the
   wallet does not know that history (the certificate was imported, or held
   across a restore or a move), it declares the cap, never a stale total. Each
   spend joins the history in the transaction that appends it to the outbox,
   and the return marks the certificate returned in the transaction that
   appends the return. The wallet then refuses to sign another spend against
   it.

## Consequences

- **All three levers are closed.** A return can no longer void a spend the
  member signed: the spend is admitted if it fits the declaration and convicts
  the member if it does not. A burned nonce does not affect a cert-backed spend.
  A short `expires_at` does not shorten the certificate's window.
- **No false positive from one honest wallet.** A spend the member signed
  before the return is inside any honest declaration, and the wallet refuses
  to spend against a certificate it returned. An honest wallet that cannot know
  its history declares the cap, which cannot produce a `cert-return` record. A
  member convicted on this basis signed a declaration that their own signed
  spends contradict.
- *Residual:* two copies of one wallet home that the wallet has not detected
  as copies (ADR-0028 §7 and its 2026-12-08 and 2026-12-09 Clarifications) can
  still convict their member. One copy returns the certificate, declaring only
  its own spends, and the other copy then spends against it. Both records are
  genuinely signed by the member. The remedy is a jury `Overturn` (ADR-0025
  §5), which needs equivocation ballots that no surface carries yet. In the
  other order, the other copy's admitted spends pass the returning copy's
  declaration, and the station keeps refusing that return (`rejected`). The
  wallet marks the certificate returned when it appends the return, not when
  the station admits it, so that home can then neither spend against the
  certificate nor return it again. The certificate stays outstanding and its
  remaining cap releases at `spend_admissible_until`.
- **The floor holds for a log written under this rule.** Release plus residual
  equals the old reservation, and a spend admitted against a returned
  certificate draws on the residual. The ADR-0021 §6 invariant is unchanged.
- **A return without `spent_centi` no longer frees headroom early.** This
  applies to existing logs on replay: a member who returned a certificate
  before this rule sees its remaining cap held until the admissibility
  boundary.
- **Upgrade precondition: no pre-upgrade return or unconfirmed cert-backed
  spend still inside its certificate's window.** On a log written before this
  rule, the older engine freed headroom in two ways this rule takes back. A
  return without `spent_centi` released the cap at once. A cert-backed spend
  still `Proposed` past its own `expires_at` plus skew stopped counting and could
  never be confirmed; `rrn wallet pay` signs `expires_at` at the certificate's
  expiry, so an honest unconfirmed spend reaches this state inside the delivery
  grace. Either way the member may have spent the freed headroom. Replayed under
  this rule, the return holds the whole cap again and the spend counts again
  and becomes confirmable until the boundary, so the member's committed
  position can sit past the floor, and the upgraded engine still admits further
  spends against that certificate up to its cap. Before upgrading, wait until
  every certificate with a pre-upgrade return or a still-unconfirmed
  pre-upgrade cert-backed spend has passed `spend_admissible_until` (its
  validity plus the delivery grace and skew), or start the community on a
  fresh log. No community runs with real value before
  the pilot, which starts on this version.
- **Version skew.** A writer and a replica on different sides of the change
  disagree until both are upgraded. An older reader treats every return as
  releasing the remainder at once, declared or not, so it disagrees about that
  member's committed position. It cannot decode the `cert-return` basis slug
  and drops the record, so its reputation and issuance-gate views omit the
  conviction.
- **`CertificateNotOutstanding` refuses only a second return.** A spend against
  a returned certificate is judged by the declaration. The `cert-returned`
  refusal slug keeps its name and now means a spend past the declared amount.
- **One more basis.** `cert-return` joins `cert-overspend` and `outbox-fork` in
  the equivocation record, the reputation input, the jury case identity and
  seed, and the issuance gate (ADR-0025 §7). It needs a cross-platform vector.
  No device signs or verifies equivocation records today.
- **The receiver's `Ok` excludes every station refusal computable from the
  history the receiver holds.** That includes the per-certificate spend limit:
  a presented history already holding `MAX_CERT_BACKED_SPENDS` spends gets the
  verdict `SpendLimitReached`. Hidden history stays the ADR-0021 residual,
  including spends hidden to fill the count, which the station refuses
  `CertBackedSpendLimit` with no record.
- **The nonce exemption has two self-inflicted consequences.** A cert-backed
  spend at a higher nonce that lands first raises the member's next nonce, so
  their queued ordinary records at lower nonces are refused `BadNonce` and must
  be re-signed. A cert-backed spend at `u64::MAX` pins the next nonce there,
  which ends ordering for that member's ordinary records; content-id
  uniqueness still stops replay. Only the member's own records are affected.
  The nonce is not bounded, because a bound the receiver cannot check would
  reopen a lever to void the spend.
- *Residual:* the payer can withhold the spend itself. `rrn wallet confirm
  --from` appends only the receiver's confirmation; the payer's signed proposal
  reaches the station only through the payer's own outbox. If the payer never
  delivers it, the confirmation stays pending, no transaction is recorded and
  nothing is equivocation. This lever is outside the three closed here.
- **A cert-backed proposal whose `expires_at` lies past the certificate's
  admissibility boundary can no longer be confirmed after that boundary.**
  `rrn wallet pay` does not sign one by default: it sets `expires_at` to the
  certificate's expiry or the requested time-to-live, and the boundary adds the
  delivery grace. A `--expires-in` longer than the certificate's validity plus
  that grace does sign one.

## Alternatives Considered

- **R1: treat a spend refused after a return, plus the return, as evidence.**
  Rejected: a spend signed before the return and carried by the receiver outside
  the member's chain can land after it, so an honest member is convicted until
  a jury overturns.
- **R3 with a legacy return keeping today's release-at-once semantics.**
  Rejected: the member would keep the return lever by omitting the field.
- **R0: document the return lever as a residual.** Rejected: it leaves the
  ADR-0021 promise false.
- **N1: a cert-backed spend refused for its nonce while another admitted record
  holds that nonce is equivocation.** Rejected: it needs a wallet rule never to
  reuse a nonce, and `rrn wallet` legitimately re-signs a nonce after a refusal.
  The receiver would also need a history nonce-collision check.
- **W1: keep the engine's window and rely on the receiver's check.** Rejected:
  it protects only receivers whose wallet runs the full check.
- **Lower the per-certificate spend limit to 14 instead of raising the evidence
  bound.** Rejected: it tightens a member-visible rule to make room for a record
  only a cheat produces.

## References

- [ADR-0021](0021-escrowed-offline-spending-certificates.md) — certificates,
  reservation, admission (§2, §4) and provable overspend (§5), amended here.
- [ADR-0025](0025-equivocation-dispute-cases.md) — case identity (§1), the
  issuance gate (§7) and the evidence bound (Mechanics 6), amended here.
- [ADR-0018](0018-debt-floor.md) — the committed-position arithmetic the
  reservation uses.
- [ADR-0010](0010-marketplace-data-model.md) — the additive-field
  discipline `spent_centi` follows.
- [ADR-0022](0022-admission-clock-time-trust.md) — the admission clock that
  judges every window here.
- `docs/security/audit-2026-10.md` — finding RRN-A-019.
- `crates/rrn-ledger/src/escrow.rs`, `crates/rrn-ledger/src/engine.rs`,
  `crates/rrn-ledger/src/credit.rs`, `crates/rrn-ledger/src/offline_spend.rs`

## Amended by ADR-0041 (Accepted, 2026-12-31)

[ADR-0041](0041-a-certificate-backed-spend-takes-no-number.md) replaces the last sentence of §5. The nonce of an admitted
certificate-backed spend no longer folds into the sender's highest seen nonce:
such a spend is outside the sequence. The two consequences listed above as
self-inflicted, refused queued records and the pin at `u64::MAX`, no longer
occur.

## Amended by ADR-0042 (Accepted, 2026-12-31)

[ADR-0042](0042-a-receiver-delivers-the-certificate-backed-spend-it-confirms.md) closes the residual "the payer can withhold the spend" for a receiver
whose wallet confirms from the voucher or bundle: it delivers the payer's signed
proposal itself.

## Clarification (2027-01-01) — the receiver holds no history

Under Consequences, the receiver's `Ok` excludes every station refusal
computable from the history the receiver holds, including the per-certificate
spend limit. A voucher no longer carries a history
([ADR-0021](0021-escrowed-offline-spending-certificates.md), Clarification of the
same date), so the receiver's check has no `SpendLimitReached` verdict and sees
no earlier spend. `Ok` excludes only what the spend and its certificate show. The
station still refuses a spend past the limit with `CertBackedSpendLimit` and no
record, and `rrn wallet` still refuses to sign one.

## Amended by ADR-0057 (Accepted, 2027-01-02)

A certificate-backed payment still cannot be voided by its signer. Its receiver
may close it ([ADR-0057](0057-a-receiver-can-say-no-to-a-payment.md)). The amount returns to the payer's
ordinary credit and stays counted as used on the certificate.
