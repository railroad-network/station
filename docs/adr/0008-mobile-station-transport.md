# 0008 — The mobile↔station envelope is the security boundary; the transport is a dumb carrier

## Status

Accepted

Date: 2026-07-14

## Context

[ADR-0006](0006-m1-client-architecture.md) settled *who holds the keys* (the
mobile) and left a constraint for the transport work: "the mobile–station transport is not a
trusted channel where the station vouches for the caller; every request carries
the mobile's signature and is verified against the paired identity." This work now
has to build that link. This ADR fixes how the bytes get from a phone to a
station, and — more importantly — *which layer is responsible for protecting
them*.

Today the station speaks line-delimited JSON over a Unix domain socket
(`crates/rrn-station/src/rpc.rs`), and the socket's `0o600` permissions are the
entire authorization story. That works for a CLI on the same box and not at all
for a phone on the LAN. Nothing in the workspace does HTTP, TLS, or mDNS yet, so
whatever we pick here is greenfield on both sides.

The forces:

- **Confidentiality is not optional.** A mutual-credit ledger's payloads are
  amounts, counterparty addresses, memos, and — in aggregate — the social graph
  of a community. Stations are deployed on shared WiFi at community centers,
  which is exactly where a passive observer sits. Anything readable on the wire
  is readable by the room.
- **The transport will not stay TCP.** Design overview Section 10.3 commits this
  network to degrading across WiFi mesh, Tor-like routing, LoRa at ~250
  bytes/second, and finally store-and-forward by physical carriers. Phase 1 only
  needs the local-network case, but a Phase 1 decision that *cannot* survive the
  others is a decision we pay for twice.
- **Platform dependence is a project risk, not just an engineering cost.** The
  further our security properties live inside Apple's and Google's stacks, the
  more of our threat model is downstream of their policy changes, their review
  processes, and their release schedules.
- **We already own the primitive.** The social-recovery layer seals each Shamir
  shard to its holder: X25519 ECDH over keys converted from the holder's Ed25519
  identity, then XChaCha20-Poly1305, keyed through blake3's `derive_key` KDF
  (`crates/rrn-identity/src/recovery/encryption.rs`). That is precisely
  "encrypt this to an Ed25519 identity." A station *is* an Ed25519 identity, and
  pairing is what puts its public key in the mobile's hands. The code is written,
  tested against cross-implementation vectors, and already crosses the mobile FFI.

The transport task spec proposed HTTPS with self-signed per-station certificates and
fingerprint pinning at pairing time. **This ADR deliberately departs from that
proposal**; the reasoning is recorded under Alternatives Considered so the
departure is legible rather than looking like drift.

## Decision

**Application-layer sealed-and-signed envelopes are the security boundary. The
transport is a dumb carrier and is not trusted with anything.**

For Phase 1 that carrier is **plain HTTP over local TCP**. No TLS.

The envelope, not the connection, carries every security property:

- **Signed, per ADR-0006.** The canonical request payload — canonical dCBOR, per
  [ADR-0002](0002-canonical-serialization-dcbor.md) — is signed with the
  mobile's Ed25519 identity key.
- **Sealed to the recipient's paired identity**, reusing the sealed-box
  scheme unchanged: ephemeral X25519 keypair, ECDH against the recipient's
  identity key converted Edwards→Montgomery, XChaCha20-Poly1305 under a
  blake3-derived key. Mobile→station is sealed to the station's identity;
  station→mobile responses are sealed to the mobile's identity, which the
  station learned at pairing.
- **Sign, then seal — and bind the recipient inside the signed bytes.** The
  signature covers the payload *including the intended recipient's public key*,
  and the signed payload-plus-signature is what gets sealed. The recipient
  binding is load-bearing: without it a station could peel a signed request out
  of its envelope and re-seal it to a third party, who would then hold a valid
  signature from a member on a message that member never sent them.
- **Replay defense inside the signed bytes**: a per-mobile monotonic nonce and a
  timestamp, matching the ledger's existing discipline (design overview Section
  10.8) and specified concretely in the transport implementation.

**Pairing binds static public keys and nothing else**. There is no
certificate, so there is no certificate to pin, expire, or rotate. The station's
identity key *is* its identity. The human-verifiable confirmation code is derived
from both static public keys, so it authenticates the pair rather than a
rotatable credential.

This ADR scopes **Phase 1 only**. Federation transport between stations is a
separate decision (Phase 2, likely libp2p) and is not settled here.

## Consequences

- **The same envelope survives every transport in Section 10.3.** Because each
  envelope is self-contained and self-protecting, the identical bytes flow over
  HTTP today, over mesh or LoRa later, and on a USB stick carried by a conductor
  in the fully-isolated case — with no redesign and no second security review. A
  session-oriented channel could not do this: TLS requires a reliable ordered
  stream and dies at the first store-and-forward hop. This is the single
  strongest reason for the decision.
- **Our security properties depend on our own Rust, not on a platform TLS
  stack.** The seal and the signature are computed by `rrn-identity` code that
  already runs on both platforms through the uniffi surface
  ([ADR-0007](0007-rust-mobile-ffi-uniffi.md)). One implementation, one audit
  surface, identical behaviour on iOS and Android — rather than a custom trust
  module written twice in two platform languages, which is exactly where our
  Android coverage is weakest today.
- **No certificate lifecycle.** Nothing expires. A self-signed cert on a
  Raspberry Pi that lapses would have broken pairing for every member of that
  community at once; that failure mode simply does not exist here.
- **Accepted: no forward secrecy.** Compromise of a station's long-term identity
  key retroactively decrypts any captured traffic sealed to it. The transport spec
  already deems per-request forward secrecy "overkill for Phase 1," and we
  concur for the local-network case. **Follow-up:** because pairing already
  establishes both static keys, a Noise_KK session is a clean upgrade path if
  this trade stops being acceptable — that would be a new ADR superseding this
  one's transport-secrecy properties.
- **Accepted: identity keys do double duty for signing and key exchange.** The
  seal converts an Ed25519 identity key to its Montgomery form for ECDH, so one
  long-term key serves two algorithms. `recovery/encryption.rs` already accepts
  this trade on the grounds that "recovery holders are identified by exactly one
  long-term key"; the same holds for a station and for a paired mobile, so the
  reasoning carries over unchanged rather than being extended to a new case.
- **Accepted: we lose plaintext wire debugging.** `curl` and browser tooling
  against a sealed body show ciphertext, which costs us the ergonomics the
  HTTPS proposal was partly chasing. **Mitigation:** `rrn-cli` speaks the same
  envelope and is the supported debugging path; a station-side debug mode can
  log decrypted envelopes on an operator's own box.
- **Accepted: metadata is still exposed.** Sealing hides content, not traffic
  patterns. An observer on the LAN still learns which mobile talks to which
  station, how often, and roughly how large the messages are. Traffic analysis is
  out of scope for Phase 1.
- **One remaining platform dependency: cleartext HTTP needs an ATS allowance on
  iOS.** `NSAllowsLocalNetworking` exists for exactly this case and permits
  cleartext to local destinations without the broad `NSAllowsArbitraryLoads`
  flag; mDNS gives us a `.local` name to target.
  `NSLocalNetworkUsageDescription` is required for LAN access regardless of
  transport choice. Both are to be confirmed during implementation.
- **The station grows an HTTP server.** A plain-HTTP listener is new dependency
  surface for `rrn-station` (the workspace has no HTTP crate today), though a
  markedly smaller one than an HTTP + TLS + cert-generation stack.
- **Downstream tasks shift.** The discovery layer's mDNS TXT records drop the proposed
  `cert_fp` field, keeping `address` and `version`. Pairing stores
  `(station_pubkey, station_host)` rather than a cert fingerprint, and derives its
  8-hex confirmation code from the two static keys. The request envelope is the
  sealed form specified here rather than a bare JSON `auth` block.
- **The threat model's existing prediction holds.** `docs/threat-model.md`'s
  mobile–station transport section already anticipated that "the channel is
  encrypted with keys established at pairing" — this decision is what makes that
  sentence true. Converting its *planned* mitigations to shipped ones is
  the request layer's job.

## Clarification (2026-10-14) — pairing commits before it reveals; channel replies are bound to their request

*Ratified by the maintainer on 2026-10-14. Part A is in force with the change
that implements the new handshake; Part B with the change that implements
reply binding.*

The internal security review of October 2026 found two gaps in what this ADR
promises. **RRN-A-023:** the confirmation code was the first eight hex
characters (32 bits) of a hash of the two static public keys, with no fresh
randomness and no commitment, and the pairing request did not name the station
it was for. A party on the pairing LAN who learns one key can search about
2^32 keys offline for one whose code collides with the genuine pair's, and
then either sit in the middle or plant a second pending request carrying the
genuine code, which the operator confirmed by address alone. The Consequences'
claim that a man-in-the-middle "could not reproduce this code" holds only
against an attacker who does not search. **RRN-A-024:** a station-signed reply
named neither the member nor the request it answered, so a reply issued to one
member verifies as the answer to another's request with the same nonce, and a
re-pair, which reset the nonce, let recorded replies verify again.

This narrows how the code is derived and what a reply's signature covers.
Pairing still binds the two static keys and nothing else (Decision), the
station persists nothing new for a pairing, and the envelope remains the
security boundary.

### Part A — commit-then-reveal pairing

1. **Two rounds.** The mobile picks a fresh 32-byte nonce and sends a
   **start** that carries only a commitment to it:
   `commitment = blake3("rrn-pair-commit-v2" ‖ mobile_pk ‖ mobile_nonce)`.
   The station answers with an **offer** carrying its own fresh 32-byte nonce,
   signed over the station key, the mobile key, the commitment, and its nonce.
   The mobile then sends a **finish** that reveals its nonce, signed over the
   station key, the mobile key, the commitment, and both nonces. The station
   refuses a finish whose nonce does not open the commitment. Neither side can
   choose its nonce after seeing the other's: the mobile's is fixed by the
   commitment before the station's is known, and the station's is fixed by its
   signed offer before the mobile's is revealed. A replayed start cannot
   evict a session: a start that repeats the session's commitment is answered
   idempotently while the reveal is awaited and refused once it has happened,
   and a start with a different commitment replaces the session only if its
   `requested_at` is later than the session's.
2. **The code** is derived from both static keys and both nonces,
   `blake3("rrn-pair-code-v2" ‖ station_pk ‖ mobile_pk ‖ mobile_nonce ‖ station_nonce)`,
   rendered as **10 Crockford base32 characters** (`XXXXX-XXXXX`, 50 bits). It
   still authenticates the two static keys: a substituted key on either side
   changes it. Because it also depends on a nonce each side fixed before seeing
   the other's, an offline key search cannot target it, and an online attacker
   matches the genuine code with probability **2^-50 per operator-confirmed
   attempt**. The station never sends the code; each side computes it.
3. **The station-bound request.** The start names no station, because a phone
   that reached the station by a typed IP address knows none yet. The finish,
   the request that creates the operator's pending row, is signed over the
   station's key, so it cannot be replayed to another station. A client checks
   the offer's station address against what it expected (a pinned key, or a
   discovery claim when it has one) before it verifies the offer's signature.
4. **The operator confirms by code.** Confirming a pending request takes the
   address *and* the code read from the device; the station compares the
   normalized code with its own and refuses a mismatch, leaving the request in
   place. Because pairing is also the enrollment ceremony (ADR-0038 §1), a row
   planted under another address cannot be confirmed by address alone.
5. **v1 is retired with no compatibility window.** The `/pair` route answers
   `410 Gone`; if v1 still worked, an attacker would simply use it. Pairings
   made before this change are unaffected and keep authenticating on the
   request channel. A device that has not been updated cannot pair until it is.
6. **Reading this ADR.** The Consequences' "8-hex confirmation code from the two
   static keys" reads as the 10-character code of point 2, and ADR-0028 §5's
   "`/pair` route" reads as `/pair/start` + `/pair/finish`. Routes, JSON
   bodies, byte layouts, the code alphabet, and error strings are in
   [`docs/spec/pairing.md`](../spec/pairing.md).

### Part B — channel replies are bound to their request and recipient

1. **A v2 reply names who and what it answers.** A version-2 channel request
   gets a reply that carries the requesting member's public key and
   `blake3("rrn-channel-request-v2" ‖ request payload)`, the hash of the exact
   signed request payload it answers. The station signs
   `"rrn-channel-resp-v2" ‖ reply JSON`; the tag separates these signatures from
   every other station signature. The same binding covers the long-poll
   (`/subscribe`), heartbeats included. A v2 client accepts only a v2 reply
   whose recipient is itself and whose hash matches the request it sent, and the
   request's version is inside the member's signature, so nobody can downgrade a
   v2 client.
2. **Transition.** A version-1 request still gets an unbound version-1 reply
   until the app that consumes v2 ships; v1 replies are then retired by a
   separate change. The unbound v1 reply is a recorded residual until then.
3. **The nonce high-water mark never decreases.** The station never lowers a
   member's request-nonce high-water mark, on re-pair or on unpair followed by
   a new pairing. Clients send `max(last + 1, unix_millis)`, so a restored or
   re-paired device stays above any mark it set before, with no extra round
   trip.

## Clarification (2027-01-01) — version 1 is refused

The transition in Part B, point 2, is over. The station answers a channel request
of version 2 only. It refuses any other version, 1 included, as
`unsupported envelope version` (HTTP 400), before it checks the signature or uses
up a nonce. No released app sends version 1. A test build of the app made before
2026-12-28 does, and stops working even where it is already paired. The station
produces no unbound reply, so that residual is closed.

## Clarification (2027-01-01) — a paired member out of time is told the station's time

A phone refused for its timestamp could not tell whether its own clock or the
station's was wrong, and told its member to fix the phone's.

1. **Who is told.** A request that opens, whose signature verifies, that names
   this station, whose signer is paired, and whose `timestamp` is more than the
   allowed skew from the station's clock. Every other refusal is as before and
   carries nothing new: a caller the station does not know learns nothing here.
2. **How.** The answer is the same `401` with the same text, and also the header
   `x-rrn-sealed-reply`: lowercase hex of a reply sealed to the member, signed by
   the station under the v2 reply tag and bound to the request (Part B). Its
   error is code `-32013`, reason `station.clock_skew`, param `station_time`.
3. **It is no verdict on the record.** Nothing was processed and the record
   stays queued. The status and body are unchanged so that a client that does
   not read the header goes on reading it that way. A sealed method error in a
   `200` would read as the station refusing the record.
4. **Every sealed reply** carries `station_time`, the station's clock when it
   signed. A client keeps the latest it has seen from its station in a reply to
   a request the station accepted. **The time in a refusal for the time does not
   count:** it is the one in question. A later one that is more than the skew
   earlier means the station's clock has gone back, or was fast before and has
   been put right. A client whose own clock is more than the skew before the
   latest it has seen is itself slow.
   A client reads code `-32013` as a refusal for the time wherever the reply
   reaches it, since whoever carries it chooses where, and never as a verdict on
   a record.
5. **Pairing is unchanged.** Whoever calls `/pair/start` is nobody the station
   knows yet, so it gets the fixed text.

A captured request replayed late draws a sealed reply that the replayer cannot
open. The time itself is not secret: every HTTP response already carries it,
unsigned, in its `Date` header.

## Alternatives Considered

- **HTTPS with self-signed per-station certs, fingerprint-pinned at pairing**
  (the transport spec's proposal). Rejected on three counts. *Platform dependence:*
  React Native's `fetch` exposes no hook to override certificate trust — iOS ATS
  and NSURLSession reject a self-signed cert outright and Android's OkHttp
  consults the system trust store — so pinning would require a bespoke native
  module per platform, placing a security-critical property inside the vendors'
  stacks and their policy changes. *Lifecycle:* certificates expire, and cert
  rotation under pinning is a known-nasty operational problem for unattended
  Raspberry Pi hardware. *Transport lock-in:* TLS cannot cross LoRa or
  store-and-forward, so Section 10.3's degraded carriers would need this work
  done a second time. It buys a property we can already produce ourselves in
  Rust that we already ship on both platforms.
- **Plain HTTP with signatures but no encryption at all.** Rejected. Signatures
  give authenticity and integrity but not confidentiality, so amounts,
  counterparty addresses, and memos would be readable by anyone on the shared
  community-center WiFi that is our actual deployment environment. It also
  contradicts the threat model's standing commitment to an encrypted channel. The
  saving over the chosen design is small, because the sealing primitive already
  exists.
- **A Noise session (Noise_KK) over TCP.** Rejected *for Phase 1*, not on
  merit — it is a well-analyzed framework, WireGuard-proven, and pairing already
  gives both sides the static keys Noise_KK wants. But it adds handshake state,
  session resumption, and reconnection logic to buy forward secrecy that the transport design
  spec explicitly scopes out, and a session is the thing that cannot cross
  store-and-forward. Retained as the named upgrade path above.
- **Hand-rolled bespoke transport encryption.** Rejected, and worth stating
  explicitly so nobody reads this ADR as license for it. The chosen design is not
  a new construction: it reuses the existing, tested, cross-implementation-
  vetted sealed-box scheme, with a deliberately boring composition (canonical
  dCBOR, sign-then-seal, recipient bound into the signed bytes, nonce and
  timestamp). Novel cryptography remains out of bounds.
- **QUIC or gRPC.** Rejected: more moving parts and thinner React Native
  ecosystem support, for no benefit at our scale — and both carry the same
  session-oriented transport lock-in as TLS.
- **WebSocket as the primary channel.** Rejected: request/response is the
  dominant pattern, and long-poll covers push more simply than
  WebSocket reconnection logic. Revisit in Phase 2 if push rates spike.

## References

- [ADR-0006](0006-m1-client-architecture.md) — the mobile holds the keys and
  authenticates per request; this ADR implements that constraint
- [ADR-0002](0002-canonical-serialization-dcbor.md) — canonical dCBOR, the bytes
  that get signed
- [ADR-0007](0007-rust-mobile-ffi-uniffi.md) — the FFI that already carries the
  sealing primitive to both platforms
- [ADR-0004](0004-own-shamir-implementation.md) — social recovery, whose
  shard-sealing scheme (`rrn-identity/src/recovery/encryption.rs`) this reuses
  unchanged
- Design overview, Section 10.3 "Transport Layer" — the degradation ladder that
  makes a self-contained envelope the load-bearing choice
- Design overview, Section 10.8 "Security Architecture" — per-identity monotonic
  nonce plus timestamp as the replay defense
- `crates/rrn-station/src/rpc.rs` — the IPC envelope this extends
- [`docs/threat-model.md`](../threat-model.md) — mobile–station transport section
- The transport task spec — discovery, pairing, authenticated
  requests, and push; all constrained by this ADR
