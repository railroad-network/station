# QR Payload Formats

**Status:** current · §§1–4 date from the vouching flow (Phase 1); §§5–7 were
added with the paper fallback (ADR-0020, ADR-0021), §8 with the payment note

This document locks the formats of the QR codes the Railroad Network apps render
and scan, so they stay stable and interoperable across the mobile app and the
station CLI. It describes what ships **today**; forward-looking forms are marked
**reserved** and are not yet implemented.

A QR code carries a text string. The scanner decodes the string; the app decides
what kind of payload it is by its shape (a bech32 `rrn1…` prefix, or a `rrn:` /
`rrnrecovery:` / `rrnp:` / `rrncert:` / `rrnspend:` / `rrnnote:` scheme prefix)
and parses accordingly. An unrecognized string is rejected, not guessed at. The Rust
`rrn_protocol::paper::classify` is the one prefix-dispatch that routes every form
below to its parser.

---

## 1. Address

Used to receive a payment (the [Receive] screen) and as a **vouch target**: the
subject shows their address QR and the voucher scans it.

### Canonical form — bare bech32

The address QR is the **bare bech32m address string**, exactly as rendered
elsewhere:

```
rrn18d4z00xwk6jz6c4r4rgz5mcdwdjny9thrh3y8f36cpy2rz6emg5scr4w0n
```

This is what the mobile app generates today (`Receive.tsx` renders the address
directly) and what `Send.tsx` scans. Generators SHOULD emit this form.

### Optional URI envelope

A generator MAY instead emit a URI envelope carrying the same address plus an
optional display **nickname**:

```
rrn:address?addr=<bech32>&n=<url-encoded nickname>
```

- `addr` (**required**) — the bech32m `rrn1…` address.
- `n` (optional) — a display-only nickname. URL-encoded (`%20` or `+` for spaces).
  Length-bounded to 200 characters; empty is treated as absent.

**Parsers MUST accept both forms.** The address is validated with the one Rust
bech32m implementation (reached via the mobile FFI, per ADR-0003); an invalid or
absent `addr` makes the whole payload invalid.

The **address is the identity**. The `n=` nickname is an untrusted display hint —
never use it for routing, matching, or trust decisions. In the vouch flow the
voucher enters/edits a nickname locally at review time regardless of what the QR
carried.

Mobile reference: `src/ledger/addressQr.ts` (`parseAddressQr` / `encodeAddressQr`).

---

## 2. Recovery shard

Used by social-recovery distribution: a member hands each holder one sealed shard
of their wallet secret, as a QR.

### Form — `rrnrecovery:` prefix

```
rrnrecovery:<base64>
```

- `<base64>` — standard RFC-4648 base64 (with `=` padding) of the shard payload
  bytes. The payload is canonical CBOR of the **sealed** shard plus non-secret
  routing metadata, produced by the Rust FFI (`RecoveryPackage.shardPayload`).

The prefix disambiguates a shard QR from a plain address QR so a scanner rejects
the wrong kind of code rather than mis-parsing it.

**No secrets are exposed.** Each shard is sealed to its holder's public key, so a
captured QR is useless without that holder's secret key. Even so, shards are
handed out deliberately, not broadcast.

Mobile reference: `src/wallet/recoveryShard.ts` (`SHARD_QR_PREFIX`,
`encodeShardQr` / `decodeShardQr`).

**Note on the encoding alphabet.** This shard form uses standard RFC-4648 base64
(with `=` padding). The paper-fallback forms in §§5–7 below instead use
**base64url without padding** (RFC 4648 §5), so their strings are URL-safe and
carry no `/` that would collide with the §5 chunk-field separator. Both are
accepted; each form's section states which it uses.

---

## 3. Pairing — no QR (network + confirmation code)

Mobile↔station pairing does **not** use a QR code. It is a two-round
commit-then-reveal network handshake over the LAN (`POST /pair/start`,
`POST /pair/finish`); both sides show a 10-character confirmation code derived
from both static public keys and a fresh nonce from each side, and the operator
confirms on the station CLI by typing the device's code (ADR-0008, Clarification
2026-10-14). A headless Pi cannot scan a QR, and one QR cannot carry both
parties' keys — hence the network-and-code design instead.

The full contract — routes, JSON, byte layouts, code rendering, errors — is
[`pairing.md`](pairing.md).

---

## 4. Reserved: the `rrn:` URL scheme

The `rrn:` URI scheme (used above only for the optional address envelope) is
**reserved** for future OS-level deep linking — tapping an `rrn:` link in another
app to open the mobile app at the right screen. The intended future routes are:

| URI                         | Opens                          | Status    |
| --------------------------- | ------------------------------ | --------- |
| `rrn:address?addr=…&n=…`    | receive / vouch target         | parsed (§1); not OS-registered |
| `rrn:pair?…`                | pairing                        | reserved  |
| `rrn:shard?…`               | recovery-shard receive         | reserved (ships today as `rrnrecovery:`, §2) |

OS URL-scheme registration (iOS `CFBundleURLTypes`, Android `intent-filter`) and
react-navigation deep-link routing are **deferred** — the in-person flows scan a
QR with the in-app camera and need only the parsers above, not URL registration.
Deep links will be added when they are both needed and verifiable end-to-end.

When a reserved form is implemented, update this document and prefer a `?…` query
envelope consistent with §1; keep the bare/base64 forms already shipped.

### Allocated scheme prefixes

The scanner routes by prefix, so every prefix is a reserved namespace. Allocated:

| Prefix          | Form                                | Status              |
| --------------- | ----------------------------------- | ------------------- |
| `rrn1…`         | bare bech32m address (§1)           | shipped             |
| `rrn:`          | address URI envelope / deep links   | §1 parsed; rest reserved |
| `rrnrecovery:`  | recovery shard (§2)                 | shipped             |
| `rrnp:`         | multi-part paper chunk (§5)         | implemented |
| `rrncert:`      | single-QR certificate (§6)          | implemented |
| `rrnspend:`     | spend voucher (§7)                  | implemented |
| `rrnnote:`      | payment note (§8)                   | implemented |

---

## 5. Multi-part paper payload — prefix `rrnp:`

Sealed deliveries (`rrn_protocol::delivery::SealedDelivery`) and sealed answers
(`rrn_protocol::delivery::SealedAnswer`) exceed one QR's practical capacity, so
on paper they are split into ordered **paper chunks**, one per QR:

```
rrnp:<kind>/<payload_id8>/<index>/<count>/<data>
```

- `kind` — one letter: `b` (a bundle sealed to its station,
  [`sealed-delivery.md`](sealed-delivery.md#3-delivery)) · `r` (sealed answer, a receipt only its
  member can open, [`sealed-delivery.md`](sealed-delivery.md#4-answer)) · `s` (spend
  voucher too large for a single §7 QR) · `n` (payment note too large for a
  single §8 QR).
- `payload_id8` — the first **8 base64url characters** of `Blake3(payload)`. A
  human-checkable grouping key ("all sheets say `A6k9QzTw`"), **not** an
  integrity proof; the full hash is recomputed and checked on reassembly (below),
  and a caller holding an independently-known full id compares all 32 bytes by
  hashing the reassembled payload.
- `index` / `count` — decimal, **1-based** `index`, `count ≤ 64`.
- `data` — **base64url without padding** of that chunk's payload slice. The raw
  payload is split into slices of **720 bytes** in order (see the budget note); a
  decoder MUST refuse a `data` field longer than the base64url of 720 bytes (960
  characters) before decoding it, and MUST accept only canonical decimal `index`/
  `count` (ASCII digits, no sign, no leading zero) so encoders and decoders agree
  byte-for-byte.

**Chunk budget.** Each emitted string is kept at or under **1000 characters**
(well within a version-40 EC-M QR's ~2331-byte byte-mode capacity, and under the
1100-character conformance bound). Because base64url expands 3 bytes to 4
characters, a 720-byte slice is ≤ 960 characters of `data`, plus ≤ 22 characters
of prefix and header fields. The normative unit is the **≤ 1000-character emitted
string**; the 720-byte slice is derived from it.

With `count ≤ 64` at 720 bytes each, the multipart form carries a **maximum of
64 × 720 = 46,080 bytes**; `encode_chunks` refuses a larger payload
(`TooManyChunks`). A DTN bundle (`MAX_BUNDLE_BYTES` = 4 MiB) can far exceed this
— a cert-backed proposal envelope is ≈ 336 bytes, so only ~140 entries already
overflow — so a producer intending paper carriage MUST keep the sealed delivery
within 46,080 bytes, which leaves 46,006 for the bundle; larger ones are
electronic-only.

**A delivery says nothing of whose it is.** A producer names the file it writes
after the `payload_id8` and prints a blank `From:` line on the sheet for the
courier to fill in. `rrn wallet export` does both; `rrn paper render` prints the
`From:` line on a delivery it renders.

**Reassembly.** The first chunk pins the payload's `kind`, `payload_id8`, and
`count`; a later chunk disagreeing on any of them is refused (sheets of two
payloads mixed together). A repeat of a chunk already held is idempotent; a
*different* body at a held `index` is refused. Completion requires every index
`1..=count` present **and** a full-hash match — `Blake3(concatenation)`'s first 8
base64url characters must equal the sheets' `payload_id8`; a mis-collated set is
refused and discarded so a clean re-scan can rebuild it. A `+` or `=` in `data`
(standard-base64 artifacts) is rejected as a bad alphabet; a `/` is refused a
step earlier — it splits the string into too many `/`-separated fields, so the
Rust reference reports it as a malformed chunk rather than a bad alphabet. Both
outcomes refuse the string; a mobile parser MAY report either error class.

Rust reference: `rrn_protocol::paper` (`encode_chunks`, `PaperReassembler`).

---

## 6. Certificate — prefix `rrncert:`

A station-signed headroom certificate (ADR-0021) envelope is small and rides in a
single QR:

```
rrncert:<base64url of the signed certificate envelope>
```

The envelope is the portable `{signer, sig, body}` triple whose `body` is the
certificate's canonical dCBOR. base64url without padding; the decoder refuses a
body over the single-QR budget (740 bytes) as one that could never have fit a QR.
The certificate's station signature is verified by the receiver after decoding
(the mobile FFI's `certificate_parse` / `offline_spend_verify`), not by the codec.

Rust reference: `rrn_protocol::paper` (`encode_certificate`, `decode_certificate`).

---

## 7. Spend voucher — prefix `rrnspend:`

The offline point-of-sale form: one code the **payer** renders, the receiver
scans and verifies entirely offline (ADR-0021 §3). The verifier is the shared
`rrn_ledger::offline_spend::verify_offline_spend`, which the mobile FFI's
`offline_spend_verify`, `rrn paper show --station … --receiver …` and
`rrn wallet confirm --from` all call. Its verdicts are named by slug in CLI
output (`ok`, `wrong-receiver`, `overspent`, …); the CLI adds
`malformed-certificate` and `malformed-proposal` for a voucher whose envelopes do
not decode, mirroring the FFI's two decode-level verdicts:

```
rrnspend:<base64url of a SpendVoucher CBOR container>
```

`SpendVoucher` is a **container, not a signed record** — canonical dCBOR of a
`{v, proposal, cert}` map:

- `v` — container version, `2`.
- `proposal` — the signed cert-backed `TransactionProposal` envelope bytes.
- `cert` — the signed `HeadroomCertificate` envelope bytes it is backed by.

These are the carried inputs to `offline_spend_verify`; the codec treats each as
opaque bytes and the receiver's verifier checks the signatures inside. A voucher
holds one payment: the payer's other spends against the certificate are not in it
(ADR-0021 Clarification of 2027-01-01). base64url without padding. When the
container exceeds the single-QR budget (a long note), it is carried instead as §5
`rrnp:` chunks with `kind` letter `s` and reassembled before decoding. A decoder
tolerates unknown extra map keys but requires `v`, `proposal` and `cert` present
and well-typed. It also accepts `v` = `1`, which had a `history` array of the
payer's earlier spends, and ignores that array.

Rust reference: `rrn_protocol::paper` (`SpendVoucher`, `encode_spend_voucher`,
`decode_spend_voucher`).

---

## 8. Payment note — prefix `rrnnote:`

One ordinary payment, handed by the **payer** to its receiver so that the
receiver can confirm it without the station and without the payer's bundle, which
holds every pending payment of theirs:

```
rrnnote:<base64url of the signed proposal envelope>
```

The envelope is the portable `{signer, sig, body}` triple whose `body` is the
`TransactionProposal`'s canonical dCBOR. base64url without padding. Past the
single-QR budget (740 bytes) the same bytes are carried as §5 `rrnp:` chunks
with `kind` letter `n`.

A note is **not a voucher**. No certificate backs it, so the receiver is paid
only if the station also admits the payment. `rrn paper show` checks the sender's
signature, the receiver when `--receiver` is given, and the expiry, and never
answers `ok`: a note that passes them reads `no-certificate`, one with a negative
amount `payment-request` (confirming it debits the receiver), and one that spends
a certificate `needs-voucher`. `rrn wallet confirm --from` signs a payment from a
note only with `--unbacked` (a request with `--accept-debit` instead), delivers
nothing for the payer, and refuses a note whose proposal spends a certificate.

A note is not encrypted. It is a member-signed proposal, which the station admits
from whoever delivers it, and it stays signed whether or not the receiver takes
it.

Rust reference: `rrn_protocol::paper` (`encode_payment_note`,
`decode_payment_note`).

---

## Mobile reference (paper forms §§5–8)

To be implemented in the mobile repo — see the mobile FFI and paper-codec handoff. The Rust
codecs in `rrn_protocol::paper` are canonical; the mobile parser must produce
byte-identical strings, verified against the committed vectors in
`crates/rrn-protocol/tests/fixtures/paper/` (`multipart_bundle.txt`,
`certificate.txt`, `spend_voucher.txt`, `voucher_multipart.txt` — the `kind`
`s` multipart voucher route — `payment_note.txt` and
`payment_note_multipart.txt`). `spend_voucher_v1.txt` is a version `1` voucher
that a parser must still read.
