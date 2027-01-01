# 0053 — A receipt is read as the station signed it, and a refusal says why

## Status

Accepted

Date: 2027-01-01

Amends [ADR-0020](0020-single-writer-log-dtn-submission.md) §3. Keeps the answer
lengths of [ADR-0047](0047-a-delivery-and-its-answer-open-only-to-their-reader.md).

**The reading rules (decisions 1, 2 and 6) are built. The station sends no new
slug yet**, so decisions 3 to 5 describe what it will send.

## Context

A member who carries a record by courier, radio or text learns what became of it
from a station-signed receipt. Many refusals reach them as `rejected`, where the
live channel gives a reason code ([ADR-0037](0037-localization-codes-on-the-wire-readers-translate.md)).

A receipt could not grow. A reader decoded the body and re-encoded what it had
decoded to check the signature, so a key it did not know broke the signature. A
slug outside its list refused the whole receipt.

## Decision

1. **A reader checks the signature over the body as it arrived.** The envelope
   is exactly `signer`, `sig` and `body`; the body is canonical dCBOR; keys the
   reader does not know are ignored. An added key is advisory only. A change of
   what an outcome means takes a new `outcome` value or a new `kind`: a reader
   refuses a receipt with an outcome value it does not know. A station answering
   each author of a presentation with their own outcomes keeps every other key
   of the body, so an added body key must be one every author may see; what
   concerns one record belongs in its outcome.
2. **A refusal slug a reader does not know** (1 to 64 bytes of `a-z`, `0-9` and
   `-`) is a refusal that is not final. The record stays pending and guarded
   against being paid again, and no payment number is freed. Anything else in
   its place refuses the receipt, so no slug is free text.
3. **Slugs are added** where `rejected` or `tx-closed` hid an ADR-0037 reason,
   each at most 16 characters, so that a one-outcome answer keeps the length
   ADR-0047 fixed. The specification maps each to its code.
4. **A slug added this way is given only for a record signed by the member who
   presented it.** For another member's record the outcome says what it said
   before.
5. What an older slug tells the presenter of another member's record, such as
   the receiver who delivers a payer's payment (ADR-0042), is accepted.
6. **Records a station admits are read as strictly as before.** A station never
   admits a member's record that carries something it does not understand.

## Consequences

- A later station can add to a receipt, or add a slug, without older readers
  from this one on losing the receipt.
- A reader older than this cannot read a receipt that carries a new slug or key.
  The station and the wallets are upgraded together.
- A station downgraded below this cannot read a stored receipt that holds a slug
  it does not know.

## Alternatives Considered

- **An optional reason code on the outcome.** Rejected: any code makes a refused
  answer longer than an admitted one, which takes a second radio frame and a
  second text message, against ADR-0047. Padding every answer to that length
  would put the cost on admissions too.
- **New slugs, with readers left as they were.** Rejected: each would lose every
  older reader the whole receipt.
- **Ignoring unknown keys without checking the received bytes.** Not possible:
  the signature covers the bytes, and a re-encoding that drops a key differs.

## References

- [`docs/spec/dtn-bundles.md`](../spec/dtn-bundles.md) §3.
