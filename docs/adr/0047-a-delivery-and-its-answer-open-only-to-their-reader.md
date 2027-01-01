# 0047 — A delivery and its answer open only to their reader

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0020](0020-single-writer-log-dtn-submission.md) §3,
[ADR-0029](0029-federation-identity-profiles-and-carriage.md) §6 and §7 and a
consequence of
[ADR-0042](0042-a-receiver-delivers-the-certificate-backed-spend-it-confirms.md).
Touches [ADR-0035](0035-writer-succession-and-lineage-pinning.md) §2.

**This decides the format and the rule. The format is built; no carrier uses it
yet.** Until the carriers do, what is carried is readable.

**Update 2027-01-01.** The carriers use it: paper, files, text messages and the
radio take deliveries and answers sealed, and no plain form. One point of
decision 5 is now narrower than written: a member's own paired channel takes the
bundle of that member's own entries and no other member's. The station's
operator socket is unchanged.

## Context

Balances and payments are private between members: the station answers a member
about that member alone, and shows a dispute only to those with a part in it
(ADR-0044). Carriage does not keep that promise. Whoever carries, finds or
photographs a sheet or a file reads every record in a bundle, with amounts and
memos, and every outcome and refusal reason in a receipt. So does the operator of
a station that relays it by radio, and a phone network that carries it by text
message.

Nobody runs a station yet, so the unsealed form can be replaced rather than kept
beside a sealed one.

## Decision

1. **A delivery is sealed to its reader and carries one author's entries.** The
   sender names the recipient. Normally it is the station key their device has
   pinned. A succession activation (ADR-0035 §2) is sealed to the designated
   successor, which is still a replica, and a bundle for a partner community to
   its writer key. One author means the answer has one reader.
2. **The answer is `version ‖ delivery id ‖ box(signed receipt)`**, with one
   signature: the station's on the receipt, inside the box. The delivery id is
   outside and unsigned. The first byte tells an answer from a delivery.
3. **The seal is ADR-0008's sealed box, unchanged**, under one context for
   deliveries and another for answers. Deliveries are padded to a multiple of
   240 bytes. An answer's content is filled to one radio frame, and past that in
   steps of 96 bytes.
4. **A receipt is named by the signed bytes inside**, never by the sealed bytes,
   which differ every time.
5. **Once the carriers seal, they take no plain form.** Three paths are
   unchanged and take bundles as before: a member's own paired channel, which is
   sealed already; the station's operator socket, which is local; and
   federation's direct TCP method (ADR-0029 §6, item 1), whose bytes can be read
   on the wire as that section says.
6. **A sealed answer holds the outcomes of one author's entries only**,
   including a record of another member that the author carried (ADR-0042).
   Where a bundle of several authors reaches the station over one of the
   unchanged paths, what is sealed to an author is a receipt, signed by the
   station, of their entries. A receipt with outcomes of another author's entries
   is never sealed to them.
7. **What a payer hands a receiver stays readable:** a voucher (ADR-0021) and a
   payment note. Certificate cards and recovery pieces are unchanged.

The byte layout is in [`docs/spec/sealed-delivery.md`](../spec/sealed-delivery.md).

## Consequences

These hold once the carriers seal.

- Someone who only carries, finds or photographs a sealed delivery or answer sees
  its form, its length, an answer's delivery id, and what the carrier shows.
- **No forward secrecy.** Whoever later gets the recipient's secret key can open
  every delivery sealed to it that they kept, and a member's key every answer. As
  in ADR-0008, accepted: whoever has the station's key usually has its log too.
- **A relay cannot check an answer.** It has no key, and the only signature is
  inside. It can match the delivery id to what it sent, and say "answered, not
  checked". A radio helper that has been taken over can fake that much; it can
  already drop everything.
- **A stray sheet names nobody.** One that cannot be opened cannot be returned by
  reading it. Couriers must write names on sheets, and a wallet must remember
  what it exported.
- **A delivery opens with one key.** Sealed to a wrong or replaced station, it
  is lost, and the member exports again. After a succession (ADR-0035 §6)
  members do so once they pair with the successor.
- A courier can no longer inspect or merge bundles, and a relay cannot see what
  priority a delivery has.
- One outcome still fits one radio frame. Three long refusal reasons take a
  longer answer.
- A sealed delivery is 74 bytes more than its bundle, rounded up to 240, so it
  takes a second paper code sooner: an ordinary payment with a memo over about 45
  bytes, or a certificate payment with more than a few.
- ADR-0020 §3's "entries from one or more devices" holds only on the three
  unchanged paths of decision 5. ADR-0029 §6's Reticulum and conductor carriers
  (items 2 to 4) carry sealed forms, and §7's conductor can delay what it carries
  and no longer read a bundle or a receipt; profiles and the other sheets stay
  readable. ADR-0042's receiver's couriers can no longer read the payment.

## Alternatives Considered

- **Seal each record and leave the chain readable.** Rejected: the author, the
  thing most worth hiding, stays outside.
- **Keep carriage readable and ask members to seal sheets in envelopes.**
  Rejected: it does nothing for files, text messages or a scanner app.
- **A second signature outside the box, so a relay can check an answer.**
  Rejected: an answer then takes two radio frames, and answers wait for the
  smaller share of a radio's pace while payments are queued.
- **Do not pad answers.** Rejected: the length would tell an admission from a
  refusal, and often which refusal, including `debt-floor`.
- **Put the delivery id in the signed receipt.** Not done here: it changes a
  signed record that wallets and the phone already read.
- **A new cipher or a key shared by members.** Rejected: the shipped box does the
  job, and a courier is a member.

## References

- ADR-0008 (sealed envelopes), ADR-0020, ADR-0029, ADR-0035, ADR-0042, ADR-0044
- `docs/spec/sealed-delivery.md`, `docs/spec/dtn-bundles.md`
- `crates/rrn-protocol/src/delivery.rs`
