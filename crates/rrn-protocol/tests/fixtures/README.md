# Test fixtures

## `cross_platform_dtn.json` — DTN wire parity

Locks the canonical dCBOR and Ed25519 signatures of the three ADR-0020
delay-tolerant-submission wire records, so that another implementation can prove it
produces **byte-identical** encodings (ADR-0002). The mobile repo holds no copy.
One fully-populated vector each:

- `outbox_entry` — a mid-chain `SignedPayload<OutboxEntry>` (position 3, real
  `prev_hash`) whose author, embedded record signer, and outer signer are one
  device key. Records the entry body `canonical_hex`, the device
  `entry_signature_hex`, and the derived `entry_hash` / `record_hash`.
- `bundle` — a `Bundle` carrying three entries from two authors (correctly
  ordered), with each `{signer, sig, body}` envelope's canonical bytes in
  `entry_envelopes_hex`, the whole bundle `canonical_hex`, and its `bundle_id`.
- `receipt` — a station-signed `DeliveryReceipt` with one admitted, one known,
  and one refused (`debt-floor`) outcome; records the receipt body
  `canonical_hex` and the station `signature_hex`.
- `receipt_reading` — envelopes a reader must take or refuse (ADR-0053): a key
  and a slug it does not know are taken, as is each slug that names a reason
  code; a byte after the body, and a key beside it, are not.

Numeric values are decimal **strings** to survive the JSON hop into JavaScript's
doubles. Generated and verified by
[`tests/it/cross_platform_dtn.rs`](../it/cross_platform_dtn.rs); the
`committed_bytes_match_the_typed_encoders` test rebuilds every value from the
recorded seeds and fails on any encoding or field-order change. Deterministic
(blake3-derived seeds + RFC 8032 Ed25519), reproducible bit-for-bit. Regenerate:

```sh
RRN_REGEN=1 cargo test -p rrn-protocol --test it cross_platform_dtn
```

## `cross_platform_sealed_delivery.json` — sealed deliveries and answers

A bundle and a signed receipt, each also in its sealed form (ADR-0047,
`docs/spec/sealed-delivery.md`), with the recipients' seeds, the two box contexts
and both ids. Sealing is randomized, so the two sealed samples are kept from the
committed file; a parser checks them by opening them. Generated and verified by
[`tests/it/sealed_delivery.rs`](../it/sealed_delivery.rs). Regenerate:

```sh
RRN_REGEN=1 cargo test -p rrn-protocol --test it sealed_delivery
```

## `paper/*.txt` — paper/QR text-encoding vectors

Exact emitted QR strings (one per line) for the paper-fallback forms of
`docs/spec/qr-payloads.md` §§5–8, so the mobile repo's paper parser can verify
byte-identical output. A paper payload is opaque bytes to the encoding layer, so
these are built from fully-specified deterministic input bytes — no signing
needed — documented in `tests/it/paper_qr.rs`:

- `multipart_bundle.txt` — a 1500-byte bundle payload (`b[i] = (i·31 + 7) mod
  256`) split into three `rrnp:b/<id8>/<i>/3/<base64url>` chunks.
- `certificate.txt` — a 300-byte certificate envelope (`b[i] = (i·17 + 3) mod
  256`) as one `rrncert:<base64url>` string.
- `spend_voucher.txt` — a `SpendVoucher` (120-byte proposal, 90-byte cert, one
  80-byte history entry) as one `rrnspend:<base64url>` string.
- `voucher_multipart.txt` — a larger `SpendVoucher` (300-byte proposal, 285-byte
  cert, six 300-byte history entries) that overflows the single-QR budget and so
  rides as `rrnp:s/<id8>/<i>/<n>/<base64url>` chunks — the kind-`s` route.
- `payment_note.txt` — a 300-byte proposal envelope (`b[i] = (i·11 + 5) mod
  256`) as one `rrnnote:<base64url>` string.
- `payment_note_multipart.txt` — the same pattern over 1500 bytes, as
  `rrnp:n/<id8>/<i>/3/<base64url>` chunks — the kind-`n` route.

Generated and verified by [`tests/it/paper_qr.rs`](../it/paper_qr.rs), which also
reassembles/decodes each vector back to its input. Regenerate:

```sh
RRN_REGEN=1 cargo test -p rrn-protocol --test it paper_qr
# then copy crates/rrn-protocol/tests/fixtures/paper/ into the mobile repo.
```
