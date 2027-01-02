# Test fixtures

## `cross_platform_signed_payload.json` — mobile/station signed-proposal parity

Locks the milestone's load-bearing claim: a `SignedPayload<TransactionProposal>`
signed on **mobile** and the same proposal signed on the **station** produce
byte-identical signatures, because both sign the same canonical dCBOR (ADR-0002).
`TransactionProposal`'s canonical form carries **byte-string** fields
(`sender`/`receiver` are `Address::to_byte_string`) and 64-bit integers, so this
is the vector that exercises the parts of the mobile tagged-value model plain JSON
could not carry.

Each vector records the proposal fields (numeric values as decimal **strings**,
to survive the JSON hop into JavaScript's doubles), the `payload` the mobile app
builds, the `canonical_hex` (== `From<TransactionProposal> for CBOR`), and the
`signature_hex`. The generator asserts, at build time, that the mobile
`canonical_bytes` FFI turns `payload` into exactly `canonical_hex` — so the two
encoders are proven equal, not assumed. The generic dCBOR type-surface vectors
live in `rrn-mobile-ffi` (`cross_platform_canonical.json`).

Generated and verified by
[`tests/it/cross_platform_signed_payload.rs`](../it/cross_platform_signed_payload.rs)
(dev-depends on `rrn-mobile-ffi` to drive the real FFI); the mobile repo commits a
copy at `__tests__/fixtures/cross_platform_signed_payload.json` and its
`SignedPayload.test.ts` reads it. Deterministic (blake3 seeds + RFC 8032 Ed25519),
reproducible bit-for-bit. Regenerate:

```sh
RRN_REGEN=1 cargo test -p rrn-ledger --test it cross_platform_signed_payload
cp crates/rrn-ledger/tests/fixtures/cross_platform_signed_payload.json \
   ../mobile/__tests__/fixtures/cross_platform_signed_payload.json
```

## `cross_platform_certificates.json` — headroom-certificate wire parity

Locks the three new signed record kinds ADR-0021 adds — a member
`CertificateRequest`, the station `HeadroomCertificate`, and a member
`CertificateReturn` — so the mobile repo can verify it builds
byte-identical canonical dCBOR and signatures (ADR-0002). One fully-populated
vector per kind: `canonical_hex` is the record's canonical dCBOR
(== `From<T> for CBOR`), `signature_hex` the Ed25519 signature over those bytes,
and `request_id`/`cert_id` the Blake3 content addresses (omitted from the CBOR,
recomputed on decode). Numeric fields are decimal **strings** to survive the JSON
hop into JavaScript doubles.

Unlike `cross_platform_signed_payload.json` this vector does **not** drive the
mobile FFI (the certificate signing FFI lives in the mobile FFI); it is a pure typed-encoder
vector, generated and verified by
[`tests/it/cross_platform_certificates.rs`](../it/cross_platform_certificates.rs).
Deterministic (blake3 seeds + RFC 8032 Ed25519), reproducible bit-for-bit.
Regenerate:

```sh
RRN_REGEN=1 cargo test -p rrn-ledger --test it cross_platform_certificates
cp crates/rrn-ledger/tests/fixtures/cross_platform_certificates.json \
   ../mobile/__tests__/fixtures/cross_platform_certificates.json
```

## `cross_platform_enrollment.json` — enrollment wire stability

Locks the canonical dCBOR of the station-signed `rrn.member.enrollment` kind
(ADR-0038 §1): a `founder` enroll, a `pairing` enroll, an `operator` revoke, an
`operator` retire and a revocation stating that the key is a fake (ADR-0049),
each with its `canonical_hex` (== `From<EnrollmentRecord> for CBOR`) and the
station's `signature_hex` over those bytes. **No member device signs or verifies
this kind** — the writer appends it and replay pins it to the station key — so,
unlike the other fixtures here, the mobile repo keeps no copy. Generated and
verified by
[`tests/it/cross_platform_enrollment.rs`](../it/cross_platform_enrollment.rs).
Deterministic (blake3 seeds + RFC 8032 Ed25519). Regenerate:

```sh
RRN_REGEN=1 cargo test -p rrn-ledger --test it cross_platform_enrollment
```

## `cross_platform_proposal_close.json` — mobile/station parity for a "no"

The `rrn.tx.close` record (ADR-0057), which a member device signs to end an
unconfirmed proposal: `canonical_hex` is its canonical dCBOR
(== `From<ProposalClose> for CBOR`), `payload` the mobile tagged-value model of
the same bytes, checked through the real `canonical_bytes` FFI, and
`signature_hex` the closer's Ed25519 signature. Generated and verified by
[`tests/it/cross_platform_proposal_close.rs`](../it/cross_platform_proposal_close.rs).
Deterministic (blake3 seeds + RFC 8032 Ed25519). Regenerate:

```sh
RRN_REGEN=1 cargo test -p rrn-ledger --test it cross_platform_proposal_close
cp crates/rrn-ledger/tests/fixtures/cross_platform_proposal_close.json \
   ../mobile/__tests__/fixtures/cross_platform_proposal_close.json
```
