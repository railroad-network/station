# Sealed deliveries and answers

**Status:** implemented in `rrn_protocol::delivery`, and what paper, files, text
messages and the radio carry. A member's own paired channel and the station's
operator socket take bundles as
[`dtn-bundles.md`](dtn-bundles.md) describes them. · **ADR:**
[0047](../adr/0047-a-delivery-and-its-answer-open-only-to-their-reader.md)

A sealed **delivery** is a [bundle](dtn-bundles.md#2-bundle--carriage-envelope-unsigned)
that only its recipient can open. A sealed **answer** is the station's signed
[delivery receipt](dtn-bundles.md#3-delivery-receipt--rrndtnreceipt) that only
the author of that bundle can open. Where this document and the code disagree,
the code and its committed fixture
(`crates/rrn-protocol/tests/fixtures/cross_platform_sealed_delivery.json`) win.

## 1. The box

Both use the sealed box of the station channel (ADR-0008,
`rrn_identity::sealed`), unchanged, each under its own context. For a recipient
whose Ed25519 identity key maps to the X25519 key `R`:

```
e, E        = a fresh X25519 keypair
shared      = X25519(e, R)
key         = blake3::derive_key(context, shared ‖ E ‖ R)
box         = E(32) ‖ nonce(24) ‖ XChaCha20-Poly1305(key, nonce, content)
```

| what | context string |
|---|---|
| delivery | `railroad-network sealed delivery v1 x25519-ecdh blake3-derive-key xchacha20poly1305` |
| answer | `railroad-network sealed answer v1 x25519-ecdh blake3-derive-key xchacha20poly1305` |

The box does not say who sealed it: anyone who knows the recipient's public key
can build one. What is inside carries its own signatures.

## 2. Padding

The content of a box is `body ‖ 0x80 ‖ 0x00…` (ISO/IEC 7816-4). A reader drops
the trailing zeros and then requires and drops the `0x80`.

- **Delivery:** filled so that the whole delivery is a multiple of **240** bytes.
  240 divides the 720 bytes of one paper code.
- **Answer:** the content is filled to **298** bytes, which makes the answer
  **403** bytes: one 480-byte radio frame after its 76-byte header and the
  payload-kind byte. A longer receipt fills 298 plus the next multiple of **96**.

A sender MUST pad this way; a reader does not check the length.

## 3. Delivery

```
delivery = 0x01 ‖ box( bundle bytes ‖ padding )
```

The first byte of either form says which it is and its version: `0x01` a
delivery, `0x02` an answer.

`body` is the canonical bytes of one bundle whose entries all name **one
signer**. The recipient is chosen by the sender: normally the station key the
sender's device has pinned, and in the cases ADR-0047 names another station's.

**`delivery id`** = Blake3 of the delivery's bytes. Sealing is randomized, so the
same bundle sealed twice has two ids.

A reader, in order:

1. refuses more than **4,194,480** bytes, before anything else;
2. refuses a first byte other than `0x01`. `0x02` is an answer, and a CBOR map
   (`0xA0`–`0xBF`) a bundle that was never sealed; each is told apart from an
   unknown byte;
3. opens the box with its own key under the delivery context;
4. removes the padding;
5. decodes the bundle under the limits of
   [`dtn-bundles.md`](dtn-bundles.md#2-bundle--carriage-envelope-unsigned);
6. refuses no entries, or entries of more than one signer.

Entry signatures are checked at ingest, as for an unsealed bundle.

A producer for paper must keep the **sealed** delivery within the 46,080 bytes a
multi-part payload carries, which leaves 46,006 bytes for the bundle. The
largest delivery is over the 4 MiB of the largest bundle, so a frame reassembler
allows 4,194,480 plus the payload-kind tag (one byte,
[`dtn-bundles.md`](dtn-bundles.md#71-payload-kind-tag) §7.1) by default. Its
4096-chunk limit binds first at radio frame sizes.

A station takes a delivery from a carrier only in this form. Handed anything
else, it says which of these it may be, for the operator: a bundle that was never
sealed, a delivery it cannot open (another station's, or an altered one), a form
it does not read, a station's answer, or a damaged one.

## 4. Answer

```
answer = 0x02 ‖ delivery id(32) ‖ box( signed receipt bytes ‖ padding )
```

`signed receipt bytes` is the `{signer, sig, body}` envelope an unsealed receipt
travels as (`receipt::encode_signed`). The station's signature on it is the
**only** signature an answer has.

- **`delivery id`** names the delivery answered: Blake3 of the bytes that were
  carried, a sealed delivery, or the bundle itself where one went over a paired
  channel or the operator socket.
  It is 32 zero bytes when the receipt answers none. It is outside the box and
  **nothing signs it**. It is a hint for
  whoever carries or relays the answer, never proof that a delivery was
  answered: an older genuine answer for the same records can be relabelled. A
  reader goes by the signed receipt, its record hashes and its `received_at`.
- **`receipt id`** = Blake3 of the signed receipt bytes **inside** the box, never
  of the answer. A receipt sealed twice, or read once unsealed, has one id.

A reader, in order:

1. refuses more than **65,536** bytes;
2. refuses a first byte other than `0x02`, as above;
3. opens the box with its own key under the answer context and removes the
   padding;
4. decodes the signed receipt, and refuses bytes that are not exactly its
   canonical encoding;
5. refuses a receipt that the expected station did not sign, or that does not
   name that station.

A receipt for a full bundle can be over paper's 46,080 bytes, sealed or not.

## 5. Sizes

| | bytes | paper codes | radio frames |
|---|---|---|---|
| delivery of one payment, memo up to about 45 bytes (about 5 with a certificate) | 720 | 1 | 2 |
| delivery of one payment with a longer memo | 960 or more | 2 or more | 3 or more |
| answer with one outcome | 403 | 1 | 1 |
| answer with two outcomes | 499 | 1 | 2 |

A delivery is 74 bytes more than its bundle, rounded up to 240, so a bundle of
up to 646 bytes stays one paper code. The memo that leaves room for shrinks by a
few bytes as a member's payment numbers and outbox positions grow.

Three refusal reasons are long enough that a one-outcome answer takes the next
step (499 bytes): `cert-wrong-member`, `declaration-expired` and
`already-activated`.

## 6. What stays readable

The version byte, the length, an answer's delivery id, and whatever the carrier
itself shows (a sheet's grouping id and page count, radio addresses, phone
numbers, times). What a payer hands a receiver is not sealed at all: a voucher
and a payment note show the payment to whoever holds them. A certificate card and
a recovery piece are not sealed either. A length shows roughly how many records a delivery holds and
how many outcomes an answer holds. From about five outcomes up, an answer's
length can also tell admissions from refusals: five admitted outcomes make 691
bytes and five `debt-floor` refusals 787. Nothing outside the box of a delivery names
its author or its recipient.

There is **no forward secrecy**: whoever later holds a recipient's secret key can
open everything ever sealed to it that they kept.
