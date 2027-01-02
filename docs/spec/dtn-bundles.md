# DTN Wire Formats: Outbox Chains, Bundles, and Delivery Receipts

**Status:** current · **ADR:** [0020](../adr/0020-single-writer-log-dtn-submission.md), [0022](../adr/0022-admission-clock-time-trust.md)

This document locks the wire layer of ADR-0020's **delay-tolerant submission**:
the tamper-evident structures by which a member's signed records travel
store-and-forward — over LoRa, SMS, paper, or another member's phone — to the
community's single-writer station, and by which the station answers. It is the
human-readable twin of `crates/rrn-protocol` (`outbox.rs`, `bundle.rs`,
`receipt.rs`); where this doc and the code disagree, the code and its committed
fixture (`crates/rrn-protocol/tests/fixtures/cross_platform_dtn.json`) win.

Everything here is **carriage and evidence**, never a second ledger. The
community log stays one linear hash chain with the station as sole writer
(ADR-0020); these records move signed commitments *to* that writer and prove
what was carried and what was admitted. All integrity and authenticity live in
`SignedPayload` at the application layer (ADR-0002); a carrier is a dumb pipe
(ADR-0008/0013).

All records are canonical dCBOR (RFC 8949 §4.2.1, ADR-0002): map keys in
bytewise-sorted order, integers shortest-form, text NFC. Amounts anywhere below
a carried record are integer centicommons. Timestamps here are **testimony**
(ADR-0022 §3) — display and evidence only, never an input to a window, deadline,
ordering, or eligibility decision.

---

## 1. Outbox entry — `rrn.dtn.outbox`

Every signing device keeps its own append-only, hash-chained **outbox**: one
chain per signing key. Each entry wraps exactly one already-signed application
record and is itself a `SignedPayload<OutboxEntry>` signed by that device
(member) key. The chain makes carried records tamper-evident, makes a courier
that drops an entry leave a detectable **gap**. A position is how a record is
carried, not a promise: two entries at one position are no offence for a member,
and each record is judged on its own (ADR-0052).

The format carries any signed record. The station admits only some kinds this
way and refuses the rest `unroutable-kind`; a vouch is one it refuses.
The station also admits a member's `rrn.tx.close` this way (ADR-0057).
`rrn wallet` puts proposals, confirmations, votes, dispute openings and
certificate returns in its outbox. It sends a vouch only online, so it never
carries one (ADR-0028).

`OutboxEntry` body (the signed canonical CBOR):

| CBOR key | type | meaning |
|---|---|---|
| `kind` | text | `"rrn.dtn.outbox"` |
| `author` | bstr(32) | the chain owner's address (public-key bytes); MUST equal the outer signer |
| `position` | uint | 0-based, strictly sequential per author |
| `prev_hash` | bstr(32) | Blake3 of the previous entry's canonical body bytes; all-zero at position 0 |
| `record_signer` | bstr(32) | Ed25519 public key of the carried record's signer |
| `record_sig` | bstr(64) | signature over `record_bytes` |
| `record_bytes` | bstr | the carried record's canonical dCBOR (the exact signed bytes) |
| `authored_at` | int | testimony timestamp |

The carried record travels as the `record_signer` / `record_sig` /
`record_bytes` triple — **never re-serialized, never re-signed** — mirroring
`rrn-storage::log::StoredPayload` but as explicit CBOR map entries. Two derived
identifiers:

- **`entry_hash`** = Blake3 of the entry body's canonical bytes. This is what the
  *next* entry's `prev_hash` chains to, and what tells two entries at one
  position apart.
- **`record_hash`** = Blake3 of `record_bytes` — the *same* content hash the log
  admits under, so receipts, dedup, and admission all speak one identifier.

**Validation** (`outbox::validate`, needs the enclosing `SignedPayload`):

1. the outer signature verifies over the entry body;
2. `author == outer signer` (the chain owner is the signer);
3. the embedded signature (`record_sig` by `record_signer` over `record_bytes`)
   verifies.

`record_signer` need not be `author`. The station judges the record by its
signer, while chain positions and receipts follow the author: a receiver
carries the payer's certificate-backed proposal this way (ADR-0042).

**Chain validation** (`outbox::validate_chain`) additionally requires positions
`0, 1, 2, …` and each `prev_hash` linking to the prior `entry_hash`.

**Fork** (`outbox::is_fork`): two *valid* entries, same `author`, same
`position`, different `entry_hash`. Same position **and** same hash is a
duplicate (the same entry carried twice), not a fork. A fork in a member's chain
is two copies of one wallet: the station keeps the first entry it saw at the
position and admits or refuses each record as it would any other (ADR-0052). A
fork in a partner station's chain is evidence against that station
(ADR-0029 §3).

---

## 2. Bundle — carriage envelope (unsigned)

A **bundle** carries a run of signed outbox entries from one or more devices.
It is **not** a signed record — integrity lives on each entry (ADR-0013
dumb-carrier), so any device or peer may carry any bundle.

**On a carrier a bundle travels sealed** to the station, with the entries of one
signer ([`sealed-delivery.md`](sealed-delivery.md#3-delivery), ADR-0047): paper,
files, text messages and the radio take no other form. The bytes below go as they
are only over a member's paired channel, which takes that member's own entries,
and over the station's operator socket.

`Bundle` CBOR map:

| key | type | meaning |
|---|---|---|
| `v` | uint | format version, `1` |
| `entries` | array of bstr | each element the **canonical bytes** of a signed outbox entry envelope (below) |
| `assembled_at` | int | testimony timestamp |

Each `entries` element is a byte string wrapping the canonical CBOR of an
**entry envelope** — a 3-field map mirroring `StoredPayload`:

| key | type | meaning |
|---|---|---|
| `signer` | bstr(32) | the device key that signed `body` |
| `sig` | bstr(64) | signature over `body` |
| `body` | bstr | the `OutboxEntry`'s canonical dCBOR |

Carrying entries as opaque byte-string blobs keeps a courier from needing to
understand them and makes `bundle_id` a stable function of the concatenated
carriage.

**`bundle_id`** = Blake3 of the bundle's encoded bytes. It identifies a
*carriage unit* (for chunking in the framing layer) and is deliberately **not** stable
under re-bundling: the same record in two bundles has two `bundle_id`s. Receipts
therefore key on `record_hash`, never on `bundle_id`.

**Decode** (`Bundle::decode`) refuses, in order:

- an input over **`MAX_BUNDLE_BYTES` = 4 MiB** (before the CBOR is walked);
- non-canonical or mis-shaped CBOR, or a wrong `v`;
- more than **`MAX_BUNDLE_ENTRIES` = 512** entries;
- a garbage (non-decodable) entry;
- a bundle whose *same-author* entries are out of position order.

Entries from multiple authors may share a bundle. For one author, the carried
positions must be **non-decreasing** in carriage order — a **gap is legal**
(partial carriage), and an **equal position is legal** too: both sides of a
fork (§1), or a byte-identical duplicate, may ride in one bundle, so two copies'
records cannot poison an otherwise-valid bundle. Only a strictly **decreasing** position
is refused (the courier-reorder tripwire). Signatures are **not** checked at
decode — this order check is structural hygiene over *claimed* authors, not a
security boundary; ingest verifies signatures and answers each record on its
own.

---

## 3. Delivery receipt — `rrn.dtn.receipt`

When the station ingests a bundle it answers with a **station-signed**
`SignedPayload<DeliveryReceipt>` enumerating, per presented record, what it did.
Receipts travel back by the same carriers, each **sealed to the author** it
answers ([`sealed-delivery.md`](sealed-delivery.md#4-answer), ADR-0047). Over a
member's paired channel and the station's operator socket they travel as they
are.

Where one bundle holds entries of several authors, each is given a receipt of
their own entries' outcomes alone, signed by the station with the same
`received_at`. The station stores the one receipt of the whole presentation and
derives theirs from it; signing is deterministic, so every path hands out the
same bytes.

**Reading a receipt** (ADR-0053). The envelope is a canonical dCBOR map of
exactly `signer`, `sig` and `body`. The signature is checked over the `body`
bytes **as received**, which must themselves be canonical dCBOR. A reader
ignores body and outcome keys it does not know; such a key is advisory. An
`outcome` value it does not know, or a `kind` that is not a receipt's, refuses
the receipt.

`DeliveryReceipt` body:

| CBOR key | type | meaning |
|---|---|---|
| `kind` | text | `"rrn.dtn.receipt"` |
| `station` | bstr(32) | issuing station's address |
| `outcomes` | array of maps | one per record presented, in presented order |
| `received_at` | int | the station's admission-clock reading at ingest (testimony) |

Each **outcome** map:

| CBOR key | type | presence | meaning |
|---|---|---|---|
| `record_hash` | bstr(32) | always | Blake3 of the presented record's bytes |
| `outcome` | text | always | `"admitted"` / `"known"` / `"refused"` |
| `seq` | uint | iff admitted/known | the admitting log sequence |
| `reason` | text | iff refused | a machine-stable refusal slug (below) |

`seq` and `reason` are **omitted when absent — never `null`** (ADR-0010
additive-field discipline): a refused outcome carries no `seq`, an admitted one
no `reason`.

A receipt is **transport state, not community state**: it is **never appended to
the community log**. The ledger facts it reports (a settlement, a cancellation)
are their own station-signed records (ADR-0005); the station persists receipts in a
local, unsigned table for redelivery.

Ingestion never admits a record twice (ADR-0020 §3 and its 2026-10-13
Clarification). A station re-issues a stored receipt verbatim only when every
outcome in it is final (admitted, known, or a refusal marked final below); a
presentation whose receipt carries a refusal that can change is re-evaluated, so
the same bytes may later be admitted (an already-admitted record answers `known`,
never a second `admitted`). A presentation is identified by its exact entry
envelopes — the Blake3 of each carried envelope's canonical bytes (signer,
signature and body), in order — never by record hashes alone, so a forged or
re-wrapped copy of a record never answers for the genuine presentation.

The station queues each receipt for delivery back to the **presenting author**
of each validly-signed entry (the attested outer author, which need not be the
record's signer — §1): one delivery row per `(record_hash, author)`. When a
re-evaluation changes a transient answer, that author's row is pointed at the
new receipt and delivered again; a row whose answer was final keeps its
delivery progress.

The write allowance narrows this (ADR-0054). For a bundle whose payer ran out,
no receipt is stored and no row queued, and the answer is returned at once. A
carried entry refused with nothing stored for it gets no new row, and a carried
delivery that adds and settles nothing gets no new receipt.

### Refusal-slug registry

The station sends only the slugs in this table (`RefusalReason`), never free
text. A reader takes any other slug of 1 to 64 bytes of `a-z`, `0-9` and `-` as a
refusal that is **not final**: the record stays pending, stays guarded against
being paid again, and no payment number is freed. Anything else in its place
refuses the receipt (ADR-0053).

**Final?** says whether re-presenting the same entry envelopes can change the
answer. A *final* refusal is a fact about the presented bytes or about a
commitment that only grows, and its receipt is re-issued verbatim; a
*transient* one depends on community state that can still move in the record's
favor, so the presentation is re-evaluated (§3). **A new slug must declare its
finality** — `RefusalReason::is_final` is an exhaustive match, so it does not
compile until it does.

| slug | Final? | meaning |
|---|---|---|
| `bad-signature` | final | a record or outbox-entry signature did not verify |
| `nonce-gap` | transient | the nonce of an ordinary proposal or certificate request was a gap or duplicate; a certificate-backed spend is outside the sequence (ADR-0041) |
| `debt-floor` | transient | admitting the record would commit its signer below the debt floor (ADR-0018) |
| `not-enrolled` | transient | the signer is not enrolled in this community, so it may spend only what it holds and this record would take it below zero; or an unenrolled key presented an `rrn.net.binding` / `rrn.net.sms_binding` (ADR-0038 §3–§4). State-dependent: the record can be admitted after an inflow or after enrollment when presented again |
| `expired` | final | the proposal had expired by the admission clock (ADR-0022 §4) |
| `unroutable-kind` | final | the record's `kind` is not one the station admits over DTN (e.g. a certificate *request*, which needs a live signed reply — ADR-0021 §1; or an `rrn.member.enrollment`, which is station-only — ADR-0038 §1). A governance proposal carried before the community has a charter is `rejected`, since it can be admitted later |
| `outbox-fork` | final | **not issued for a member's entry** (ADR-0052). A station from before that decision answers it, and it is kept for a partner station's chain (ADR-0029 §3) |
| `duplicate` | final | a record content-identical to one already on the log was re-presented as a *new* admission (distinct from the benign `known` outcome) |
| `tier-unsupported` | final | the record's oracle tier is above what this phase admits — blocked, never clamped (ADR-0011) |
| `not-proposed` | transient | the referenced transaction is absent from the log — e.g. a confirmation whose proposal has not been admitted yet (couriers must keep outbox order, ADR-0020 §4); it may still arrive |
| `tx-closed` | final | a confirmation or close names a transaction that exists but is no longer open to it — settled, cancelled, or disputed, or already confirmed where the record is not the presenter's own (see `tx-confirmed` below); a transaction never returns to the proposed state (ADR-0020 Clarification, 2026-10-13) |
| `tier2-stake` | transient | a Tier-2 confirmer does not clear the Member band past bootstrap grace |
| `cert-misuse` | final | a cert-backed proposal is not a positive-amount spend — a payment request cannot ride an escrow (ADR-0021 §3–§4) |
| `cert-unknown` | final | a cert-backed proposal (or return) names a certificate the station has not issued to its signer: none exists, or it is another member's (ADR-0021 §3) |
| `cert-returned` | final | a return names a certificate already returned, or a cert-backed proposal would take a returned certificate past the amount its return declared (ADR-0021 §2–§3, ADR-0040 §3) |
| `cert-wrong-member` | final | **no longer issued** — another member's certificate answers `cert-unknown`, so that a refusal cannot say that someone holds it. A reader still accepts the slug, which an older receipt may carry |
| `cert-expired` | final | a cert-backed proposal arrived past its certificate's spend-admissibility boundary (validity + grace + skew — ADR-0021 §4) |
| `cert-overspent` | final | a cert-backed spend would exceed its certificate's cap (ADR-0021 §5); the excess is refused and is equivocation evidence |
| `declaration-dead` | final | a co-signature targets an emergency declaration whose first crossing was refused by a cap; it never revives (ADR-0027 D1/D3) |
| `declaration-expired` | final | a co-signature targets an emergency declaration that did not cross within its TTL (ADR-0027 D2/D3) |
| `already-activated` | final | a co-signature targets an emergency declaration that has already taken force (ADR-0027 D3) |
| `rejected` | transient | a state-machine or plausibility fault with no more specific slug (machine-stable catch-all; it also carries future-dated testimony, which can become admissible) |

**Slugs that name a reason code** (ADR-0053). Each stands for one
[ADR-0037](../adr/0037-localization-codes-on-the-wire-readers-translate.md)
code, so a reader says about it what it says about the same refusal from a live
method. A station gives one only where the record's signer is the member who
presented the entry; for another member's record the outcome is the slug of the
table above (`rejected`, or `tx-closed` for a confirmation or close).

| slug | reason code | Final? |
|---|---|---|
| `not-confirmed` | `ledger.not_confirmed` | transient |
| `not-disputed` | `ledger.not_disputed` | transient |
| `dispute-closed` | `ledger.dispute_window_closed` | transient |
| `text-too-long` | `ledger.dispute_reason_too_long` | final |
| `already-answered` | `ledger.already_responded` | final |
| `tx-confirmed` | `ledger.already_confirmed` | final |
| `voting-closed` | `governance.vote.outside_voting_window` | transient |
| `not-a-voter` | `governance.vote.voter_not_established` | final |
| `already-voted` | `governance.vote.already_voted` | final |
| `cosign-closed` | `governance.proposal.window_closed` | transient |
| `not-a-cosigner` | `governance.proposal.cosigner_not_established` | final |
| `already-cosigned` | `governance.proposal.already_cosigned` | final |
| `write-limit` | `station.write_allowance_exhausted` | transient |
| `not-a-proposer` | `governance.proposal.author_not_established` | transient |
| `too-many-open` | `governance.proposal.too_many_open` | transient |
| `no-emergency` | `governance.proposal.no_emergency` | transient |
| `charter-frozen` | `governance.proposal.charter_frozen` | transient |
| `charter-changed` | `governance.proposal.amendment_out_of_date` | final |

A proposal is judged at each admission, so `not-a-proposer`, `too-many-open`,
`no-emergency` and `charter-frozen` are transient: the same bytes can be admitted
later. `no-emergency` answers an emergency measure with no emergency in force
(ADR-0056); whoever holds the delivery keeps it and presents it again once one
is. `charter-changed` answers an amendment whose place in the charter's lineage
is taken. One written ahead of the charter in force is `rejected`, since it can
still chain.

The three window slugs are transient because the station's clock judges the
window: one that ran ahead and is set back would admit the same record. `expired`
and `cert-expired` are judged by the same clock and are final all the same. That
is a known limit: refused while the clock ran ahead, such a record keeps its
stored answer once the clock is set back. A code's `params` are not carried. A payment that has already settled is not
awaiting a dispute, so a late dispute of one is `not-confirmed`.

A record whose `record_bytes` are over 128 KiB is refused `rejected` before the
station records its chain position. It can never be admitted. Later entries of
the same chain are processed as usual; as after any refused proposal, a payment
signed for the nonce after a refused one answers `nonce-gap`.

`write-limit` answers a record its author has no write allowance for
(ADR-0054), or `rejected` where another member signed it. The station has not
examined it and has noted nothing, so the same bytes can be presented again. A
receipt cannot carry the time to do so. On the member's sealed channel the reply to
`bundle_submit` names those records in a `write_allowance` field
(`{"reason", "params": {"retry_after_secs"}, "records": [<record hash hex>]}`)
beside `receipt_hex`.

`rrn.member.enrollment` (ADR-0038 §1) is a station-only record: the writer appends
it at an in-person ceremony, so a carried one is refused `unroutable-kind`, and a
member-signed one that reaches a log by any other path is inert under the
station-signer pin. `not-enrolled` was added with ADR-0038, and `tx-closed` with
the ADR-0020 receipt-idempotency Clarification; a receipt decoder built before
ADR-0053 rejects a receipt carrying any slug it does not know.

---

## 4. Security notes

- **Dumb carrier.** No integrity or confidentiality is claimed for the bundle
  envelope. A tampered bundle can corrupt or drop entries — which then fail
  `outbox::validate` at ingest, or show as a chain gap — but can never forge a
  signed record or admission.
- **A position used twice is no offence.** A member who means to cheat uses two
  positions. What stops a second commitment is the payment number, a
  certificate's cap and the log knowing a record it already holds (ADR-0052).
- **`bundle_id` is unstable by design.** It names a carriage unit, not content;
  never use it to identify or dedup a record. `record_hash` is the content
  identifier.
- **DoS bounds.** `MAX_BUNDLE_BYTES` (4 MiB) and `MAX_BUNDLE_ENTRIES` (512) cap
  what a single decode will process; the byte cap is checked before the CBOR is
  walked.
- **Time is testimony.** `authored_at`, `assembled_at`, and `received_at` never
  enter window or ordering arithmetic; admission order is arrival order and
  windows run from the station's admission clock (ADR-0022).

---

## 5. Consumed by

- Outbox store in `rrn-storage` (persist a device's outbox chain).
- Station bundle ingest + signed delivery-receipt issuance; the
  local receipt table.
- Mobile FFI over these types. The mobile repo holds no copy of
  `cross_platform_dtn.json`.
- Paper/QR encodings of bundles and certificates.

## 7. Constrained-carrier transport (ADR-0013, ADR-0026)

When bundles and receipts move over a *constrained* carrier — the Reticulum
sidecar, and behind it LoRa, from a few bytes to a few thousand a second — three
things ride on top of the framing
layer (`rrn_protocol::framing`). All of this is carrier-agnostic: it moves
opaque frames and never inspects a payload.

### 7.1 Payload-kind tag

Every payload is prefixed with **one tag byte** before chunking, so the receiver
routes a reassembled payload without decoding it:

| Tag | Payload |
|----|---------|
| `0x01` | a carriage **Bundle** to ingest |
| `0x02` | a **sealed answer** (a signed receipt only its member can open, [`sealed-delivery.md`](sealed-delivery.md#4-answer)) |

### 7.2 Reliability control frames — `RRNC`

A chunked payload over a lossy carrier loses chunks. The receiver asks for the
ones still missing and acknowledges a completed payload; the sender keeps a
payload's chunks until acked (or a TTL elapses). A control frame is told from a
data chunk by its first four bytes: data chunks begin `RRNF` (framing magic),
control frames begin `RRNC`.

```
RRNC control frame (versioned):
  magic        4 bytes   ASCII "RRNC"
  version      1 byte    = 1
  type         1 byte    0x01 RequestMissing | 0x02 Ack
  payload_id  32 bytes   blake3 of the (tagged) payload
  — RequestMissing only —
  count        2 bytes   u16 BE, number of missing indexes
  indexes    count×2     u16 BE chunk indexes, ascending
```

Two flooding guards make this safe on a slow link (both were load-bearing bugs
the round-trip test surfaced): (a) the sender **dedups** in-flight data chunks and
outstanding `RequestMissing` frames, so a receiver re-requesting faster than the
carrier can drain cannot pile duplicate frames into the pacer (queued acks are
deduped the same way); (b) the sender
**pokes** the first chunk of any un-acked payload once it has waited since it
last handed the carrier a chunk of it (as long as the first request wait below),
which rescues a payload whose only/first chunk was lost — the receiver never saw it, so it cannot
request it. `Ack` lets the sender free its retransmit cache promptly.

Three bounds keep a forger from turning these frames into an airtime sink:

- **Request backoff and cap.** The receiver asks for a partial's missing
  chunks once it has waited without a new one for `resend_interval_secs` (30 s),
  or for the time its own pace takes to send two full frames if that is longer,
  since a chunk queued behind a busy or slow carrier is late, not lost. It
  doubles the wait after each
  request that brought no new chunk, up to 30 minutes
  (`MAX_REQUEST_BACKOFF_SECS`, which also caps the first wait). After eight requests with no progress
  (`MAX_REQUESTS_PER_PAYLOAD`) it stops asking but keeps tracking the partial, so
  a duplicate chunk cannot re-arm it; a new chunk resets the count. A request
  that never went on air does not count: one the control queue dropped is always
  given back, one the carrier reported dropped at most eight times between
  progress.
- **Live-partial lifetime.** A radio receiver keeps at most 32 partials
  (`LIVE_MAX_INFLIGHT`) for at most 6 h (`LIVE_PARTIAL_TTL_SECS`). Each partial
  records the endpoint that sent its first chunk. A new payload at the cap
  evicts the oldest partial of the endpoint holding the most, counting the new
  one for its sender; a tie between endpoints evicts the oldest partial among
  them. One endpoint may still fill all 32. Reassembly that names no sender
  keeps the framing defaults (64 partials, 7 days) and stays oldest-first.
  Identities cost nothing while LXMF stamps are off (ADR-0026 §7), so a sender
  with many can still evict honest partials. With a new identity per forged
  partial every source holds one, and eviction is oldest-first. With
  single-partial identities in the other slots, an honest sender with two
  payloads in flight is the busiest source, so its newer payload evicts its own
  older partial, whatever its age. In simulation this delayed an honest 1200 B
  bulk bundle from 985 s to 1177 s, and to 1369 s at worst (threat model,
  "Carrier framing").
- **Outbound cache caps.** The sender caches at most 256 payloads in total and 16
  per peer. Over a cap it evicts the oldest control-lane entry first, else the
  oldest entry overall; an evicted station-originated push is re-sent from its
  durable row on the next re-scan. Pokes back off like requests. A reply receipt
  is dropped 1 h after the peer last asked for it (`REPLY_CACHE_TTL_SECS`), or
  once its eighth unprompted poke (`MAX_REPLY_POKES`) goes unanswered; each
  request from the peer restarts both counts.

Receipts sent in reply to a bundle ride the control lane (§7.3); the `RRNC` byte
format is unchanged.

### 7.3 Airtime pacing

Outbound frames pass through a token-bucket **`PacedSender`** at the carrier's
sustained rate (`[lora] raw_bytes_per_sec`, by default half of what the radio
settings carry; under a `duty_cycle_percent`, that share of what a second on air
carries, and never more than the default; an operator's own figure takes the
percentage off), drained in
**strict priority**: `Economic` (tx/cert/receipt) before `Governance`
(gov/dispute) before `Bulk` (everything else). A sealed delivery shows no record
kinds, so it is paced as `Economic`. Economic traffic is never dropped (backpressure is surfaced)
and never starved; bulk yields (oldest-dropped, starvable) by design.

A fourth queue, the **control lane**, carries `RequestMissing` and `Ack` frames and
every receipt sent in reply to an inbound bundle. All four share the one token
bucket, so the sustained rate is unchanged. A control credit meter gains
`CONTROL_SHARE_PERCENT` (20 %) of the tokens each refill adds to the bucket,
capped at the burst. The
control head goes first when the bucket holds enough tokens and either the credit
covers it or the three paced queues are empty; while paced traffic waits and the
credit is short, the paced queues drain in strict priority as before. So control
traffic takes at most 20 % of the airtime (plus one burst) under contention and
borrows idle capacity freely. The lane holds two classes of up to 64 frames
each, `RequestMissing` frames and reply-receipt chunks in one and `Ack` frames
in the other, and they take turns, one frame each. Within a class each
destination has its own queue and the destinations are served in turn, so a
peer that makes the station send many control frames delays another peer by one
frame per turn. A full class drops the oldest frame of the destination with the
most queued, never the frame at the head, which may be waiting for tokens; on a
tie, the destination served last loses. Every
control frame is regenerable. A receipt is re-obtainable by re-presenting the
bundle (ADR-0020 §3): the live carrier forgets a completed payload when its
reply's 1 h lifetime ends, so a re-sent bundle is rebuilt and the station
re-issues its stored receipt, with the original `received_at`. A delayed receipt costs latency, never money. A station-originated push goes in
the `Economic` class: it is sealed to its reader, so the sender cannot see what it
holds.

When the carrier drops a frame before transmission (the LXMF adapter cannot
recall the destination identity), it reports the frame back and the station
refunds its airtime and clears its in-flight key, so the retry is not suppressed.
The adapter does the same for a copy of a frame LXMF has not finished sending: on
a busy channel the station's re-send often arrives while the first copy still
waits, and a second would only spend airtime. Once LXMF gives a message up, the
next re-send is taken.

### 7.4 Transport binding — `rrn.net.binding`

So a peer can route to an RRN identity over a source-address-less carrier, the
identity self-signs a **`TransportBinding`** mapping its `rrn1…` address to a
Reticulum destination hash. A later binding (higher `issued_at`) supersedes an
earlier one — the destination is a rotatable handle *under* the durable RRN
identity, never merged with it (ADR-0013 "bind, do not collapse"). Fields:
`address`, `destination` (hex), `issued_at`. Fixture:
`tests/fixtures/cross_platform_binding.json`.

The record type and its self-signed `validate()` landed with the Reticulum transport
(`rrn_protocol::binding`). **Appending a binding to the log and reading peers'
bindings back into a routing directory landed later**, alongside the
station-originated outbound path (the transport work wired the inbound receive → ingest →
receipt path; the outbound work closes the loop with originate → ingest → receipt →
delivered). A binding is admitted through the same DTN front door as any record
(self-signed, with a `destination` of exactly 32 lowercase hex characters, else a
per-record `Rejected` refusal); the directory is derived by
log replay, keeping per address the binding with the highest `issued_at` (log
order breaking ties). A station publishes its own binding with `rrn dtn bind
--destination <hex>` and pushes to a peer by `rrn1…` address (resolved through the
directory) or by a bare destination hex.
