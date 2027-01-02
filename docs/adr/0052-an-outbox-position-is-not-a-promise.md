# 0052 — An outbox position is not a promise

## Status

Accepted

Date: 2027-01-01

Amends, for entries written by members,
[ADR-0020](0020-single-writer-log-dtn-submission.md) §2,
[ADR-0021](0021-escrowed-offline-spending-certificates.md) §5,
[ADR-0025](0025-equivocation-dispute-cases.md),
[ADR-0028](0028-non-mobile-member-wallet.md) §§2 and 7,
[ADR-0041](0041-a-certificate-backed-spend-takes-no-number.md) and
[ADR-0042](0042-a-receiver-delivers-the-certificate-backed-spend-it-confirms.md)
decisions 1, 4 and 5. A partner station's entries are not covered:
[ADR-0029](0029-federation-identity-profiles-and-carriage.md) §3 and
[ADR-0030](0030-treaties-ratification-depth-lifecycle.md) §6.2 stand.

## Context

ADR-0020 made two outbox entries by one author at one position provable
equivocation. ADR-0021 and ADR-0025 gave it the penalty of a certificate
overspend: both reputation dimensions go to zero at once and a jury is called.

An overspend breaks a promise a receiver relied on. A position promises
nothing. No receiver sees it, and no voucher carries the chain. A member who
means to cheat signs at two positions and meets no penalty from this rule. The
members who use one position twice restored a backup or keep a second copy of a
wallet, and part of what they signed may already be with a courier, where
neither copy can reach it. The rule also refused the second record, including a
certificate-backed spend that ADR-0021 §4 says is admitted on arrival, and it
recorded an overspend carried that way under the wrong basis.

## Decision

1. **The station judges a record by its own content and signer, whatever the
   position of its entry.** A position another entry holds is no reason to
   refuse it and none to record anything. The station keeps the first entry it
   saw there.
2. **This covers entries written by members.** A partner station's chain has
   one writer, so two entries at one of its positions are still two accounts of
   one history. ADR-0029 §3 and ADR-0030 §6.2 stand, with the storage
   functions, the table and the `outbox-fork` refusal they name. A member's
   station uses none of them.
3. **`outbox-fork` is retired as a basis of equivocation for members.** No
   station records it from this decision on, and the basis is to be removed
   from signed records, the jury and the phone bindings, its number in the jury
   draw never reused. Until then a reader still honors a record already on a
   log. `cert-overspend` and `cert-return`, and their penalties, are unchanged:
   they judge what the records promise, at any position.
4. **The wallet looks for another copy of its key when `sync` asks the
   writer.** Two things show one:
   - *An entry in a chain head that this home did not sign*, at the station or
     in this machine's guard. The wallet stops signing once, and the next
     `sync` goes on, with held certificates return-only. A home already known to
     be older than what it signed (restored, moved, recovered) is expected to
     be behind: it does not stop for that alone, and warns only where it has a
     payment queued that the station does not list.
   - *A next payment number at the station above every number this home has
     signed*, as a payment from a phone leaves. The wallet warns and does not
     stop. A home known to be old does not warn of this either.

   The warning is recorded as given only after it has been printed, so a `sync`
   that fails first says it again.
5. **Once a copy has been found, a queued ordinary payment may be abandoned.**
   `sync` lists the queued payments with payee and amount. The dropped copy can
   still arrive, so it is guarded as an unanswered payment is (ADR-0041): its
   receiver is signed only what excludes it. A certificate-backed spend can
   never be abandoned.
6. **A member key still belongs on one device at a time** (ADR-0028 §2). Using
   two can have payments refused and certificates lost to use. By itself it is
   not an offence.

## Consequences

- A member loses no standing for a restored or copied wallet, by any carrier.
- **A thief who signs carelessly no longer freezes the key.** A clash used to
  take a stolen key's standing, and with it its vote, its weight as a voucher
  and its new certificates. It now keeps them until the operator ends the
  enrollment (ADR-0049).
- **Two copies can still cost standing through a certificate.** A return or a
  spend that contradicts the other copy's is recorded as before (ADR-0040). A
  copy the wallet detects can only return a certificate, declaring the whole
  cap; a cloned disk is not detected.
- **The warning is not certain.** The wallet sees only the station's highest
  entry and next payment number. A record of the other copy that pays nothing
  and sits below that entry is missed, and so is a payment at a number this home
  signed and the station never took. A home restored or moved is not told of
  payments made before its first `sync`, unless the station is ahead of its
  chain and it has a payment queued that the station does not list. A member who
  only uses paper is never warned.
- A member who pays from a phone as well as a laptop is warned at the laptop's
  next `sync` after each phone payment. The wallet cannot tell that from a
  thief paying online.
- The same bill paid from two copies can be paid twice, where the two payments
  take different payment numbers and the receiver confirms both. Before, a
  shared position sometimes stopped the second by accident.
- One member can no longer open a case for every position.
- Where two copies used the same positions, a sheet lost on the way may leave
  no gap at the station. The wallet that made it still lists it.
- A station from before this decision still records the offence, and a new
  wallet no longer steers around it. Upgrade the station first.

## Alternatives Considered

- **The wallet moves a record to a free position before delivering it.** It
  cannot reach a sheet a courier already holds.
- **The station refuses the second record and records nothing.** The honest
  record is still not delivered, and a member on paper makes another round
  trip.
- **A chain for each device.** A new signed field, and a copied home has the
  same device.
- **Punish only records that contradict each other.** Honest copies do: an
  honest wallet signs a second payment at a refused one's number (ADR-0041),
  and ADR-0040 rejected the same test for certificates.

## References

- ADR-0020, ADR-0021, ADR-0025, ADR-0028, ADR-0040, ADR-0041, ADR-0042
- `docs/spec/dtn-bundles.md` §1 and §3
- `crates/rrn-cli/src/wallet.rs`, `crates/rrn-cli/src/wallet/other_copy.rs`

## Clarification (2027-01-01) — the basis is removed

Decision 3's removal has been made in signed records, the jury and the phone
bindings. A log written before it keeps any `outbox-fork` record it holds, and
no reader decodes one: it opens no case and the penalty it carried lifts. What
it had already decided is worked out again without it: a contract the other
side left at once because of it is judged as an ordinary termination, with its
notice and fee, and a jury drawn while it stood is drawn from a pool that
includes the member. The jury draw's byte 1 is not used again. The phone bindings lose the case's
position and the two evidence fields that only an outbox entry filled,
`record_kind` and `record_signer`.
