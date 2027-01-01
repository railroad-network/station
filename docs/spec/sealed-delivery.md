# Sealed deliveries and answers

**Status:** the format is implemented in `rrn_protocol::delivery`. **No carrier
writes or reads it yet**: bundles and receipts still travel unsealed, as
[`dtn-bundles.md`](dtn-bundles.md) describes. · **ADR:**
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

`body` is the canonical bytes of one bundle whose entries all name **one
signer**. The recipient is chosen by the sender: normally the station key the
sender's device has pinned, and in the cases ADR-0047 names another station's.

**`delivery id`** = Blake3 of the delivery's bytes. Sealing is randomized, so the
same bundle sealed twice has two ids.

A reader, in order:

1. refuses more than **4,194,480** bytes, before anything else;
2. refuses a first byte other than `0x01`. A CBOR map (`0xA0`–`0xBF`) is a
   bundle that was never sealed, and is told apart from an unknown version;
3. opens the box with its own key under the delivery context;
4. removes the padding;
5. decodes the bundle under the limits of
   [`dtn-bundles.md`](dtn-bundles.md#2-bundle--carriage-envelope-unsigned);
6. refuses no entries, or entries of more than one signer.

Entry signatures are checked at ingest, as for an unsealed bundle.

A producer for paper must keep the **sealed** delivery within the 46,080 bytes a
multi-part payload carries, which leaves 46,006 bytes for the bundle.

## 4. Answer

```
answer = 0x01 ‖ delivery id(32) ‖ box( signed receipt bytes ‖ padding )
```

`signed receipt bytes` is the `{signer, sig, body}` envelope an unsealed receipt
travels as (`receipt::encode_signed`). The station's signature on it is the
**only** signature an answer has.

- **`delivery id`** names the delivery answered, or is 32 zero bytes when the
  receipt answers none (one fetched or exported for records that did not arrive
  sealed). It is outside the box and **nothing signs it**. It is a hint for
  whoever carries or relays the answer. A reader who can open the answer checks
  the receipt's record hashes against what that delivery held.
- **`receipt id`** = Blake3 of the signed receipt bytes **inside** the box, never
  of the answer. A receipt sealed twice, or read once unsealed, has one id.

A reader, in order:

1. refuses more than **65,536** bytes;
2. refuses a first byte other than `0x01`, as above;
3. opens the box with its own key under the answer context and removes the
   padding;
4. decodes the signed receipt, and refuses bytes that are not exactly its
   canonical encoding;
5. refuses a receipt that the expected station did not sign, or that does not
   name that station.

## 5. Sizes

| | bytes | paper codes | radio frames |
|---|---|---|---|
| delivery of one payment with a short memo | 720 | 1 | 2 |
| answer with one outcome | 403 | 1 | 1 |
| answer with two outcomes | 499 | 1 | 2 |

Three refusal reasons are long enough that a one-outcome answer takes the next
step (499 bytes): `cert-wrong-member`, `declaration-expired` and
`already-activated`.

## 6. What stays readable

The version byte, the length, an answer's delivery id, and whatever the carrier
itself shows (a sheet's grouping id and page count, radio addresses, phone
numbers, times). A length shows roughly how many records a delivery holds and
how many outcomes an answer holds. Nothing outside the box of a delivery names
its author or its recipient.

There is **no forward secrecy**: whoever later holds a recipient's secret key can
open everything ever sealed to it that they kept.
