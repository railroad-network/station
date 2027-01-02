# Threat Model

This is a **living document**. It grew incrementally as each crate was built:
every crate's task spec included a "threat model entry" acceptance item, which
is where that crate's section was filled in. It has had three end-to-end passes:
at the Phase 0 audit-prep stage, across Phase 1 as each crate landed, and a
**Phase 2 consolidation on 2026-09-13** that reconciled the per-ticket sections
added during single-community resilience work, wrote the [Phase 2
summary](#phase-2-summary--the-resilience-surface), and rewrote [Known
limitations](#known-limitations) to say what Phase 2 closed and what it opened.

**Phase numbering.** This document uses the ADR-0017 numbering throughout:
Phase 2 = single-community resilience (this pass), Phase 3 = multi-community
federation. ADRs 0001–0016 and `security/audit-2026-08.md` are point-in-time
records written under the *old* numbering, where "Phase 2" meant federation;
read them with that in mind. ADRs 0017 onward use the new numbering.

**Auditors should read this document first.** Every mitigation claim is meant to
be traceable to specific code; where a claim names a behavior (`verify_strict`,
`append_raw` re-chaining, idempotent settlement), the corresponding code lives
in the named crate/module and is covered by a unit or property test. If you find
a claim here that the code does not support, that discrepancy is itself a
finding — report it. The companion
[`security/phase-2-redteam.md`](security/phase-2-redteam.md) turns the Phase 2
sections into an attacker-organized checklist with the file and test each
defense lives in.

A note on the mobile-client sections: the client lives in the sibling `mobile`
repository, so the "shipped"/"planned" markers there reflect the state at the
milestone each subsection names and are verified in that repository, not this
one. The station-side halves of every mobile surface (the sealed channel, the
FFI crate, DTN ingest) are verified here.

## Scope

Phase 0 (this repo) covers:

- Cryptographic primitives: Ed25519 signing, Blake3 hashing, canonical CBOR
  (`rrn-crypto`)
- Local storage, CRDT merge (PN-Counter, OR-Set, LWW-Register), and the
  append-only signed log (`rrn-storage`)
- Identity wallet: key storage, address derivation, social vouching
  (`rrn-identity`)
- Shamir-based social recovery (`rrn-identity::recovery`, own implementation
  per ADR-0004)
- Transaction/ledger state machine, settlement, and replay protection
  (`rrn-ledger`)
- The daemon/CLI boundary and local IPC for the two-station demo
  (`rrn-station`, `rrn-cli`)

Phase 1 extends the scope with:

- The **mobile client** as the authoritative key-holder (per
  [ADR-0006](adr/0006-m1-client-architecture.md)) — device-level protection of
  the member's keypair, and the on-device Rust crypto shipped via uniffi-rs
  ([ADR-0007](adr/0007-rust-mobile-ffi-uniffi.md))
- The **mobile↔station transport** — per-request authentication by the mobile's
  signature, and the one-time pairing bond
- **Marketplace** — signed goods/services listings, inquiries, and search
  (`rrn-marketplace`)
- **Reputation** — transaction- and attestation-derived scores with time decay
  (`rrn-reputation`)
- **Governance** — a signed Charter, proposals, and one-established-member-one-vote
  balloting (`rrn-governance`)
- **Dispute resolution** — a deterministic sortition jury with a governance
  backstop (`rrn-dispute`, ADR-0014, ADR-0043)

Phase 2 (single-community resilience, ADR-0017) extends it with — see the
[Phase 2 summary](#phase-2-summary--the-resilience-surface) for the map:

- **Delay-tolerant submission** — per-device outbox chains, bundles, and
  station-signed delivery receipts (`rrn-protocol`, `rrn-storage::{outbox,dtn}`,
  station ingest and receipt relay — ADR-0020)
- **The admission clock** — the station's clock at admission as the only
  window-bearing clock; party timestamps as testimony (ADR-0022)
- **Headroom certificates and equivocation** — escrowed offline spending,
  provable double-commitment, its reputation consequence and jury path
  (`rrn-ledger::escrow`, `rrn-dispute::equivocation` — ADR-0021, ADR-0025)
- **Emergency governance** — a supermajority-declared, self-expiring compressed
  decision window (`rrn-governance::emergency` — ADR-0023, ADR-0027)
- **Carriers** — the Reticulum/LoRa sidecar and transport, SMS, and the paper/QR
  layer, all dumb carriers (`rrn-station::{sidecar,reticulum,sms}`,
  `rrn_protocol::{framing,paper}`, `rrn paper` — ADR-0013, ADR-0026)
- **At-rest encryption** — the optional member-keyed encrypted volume and its
  boot ceremony (`rrn-station::storage` — ADR-0024)

## Out of Scope

Deferred to Phase 3 (multi-community federation) and beyond:

- **Federation protocol** — cross-community sync, treaties, gossip between
  communities, Conductor formalization, cross-replica fork resolution and
  rollback detection. Within one community there is a single log writer
  (ADR-0020), so "no ledger forks" holds by construction; the multi-writer
  questions land at the inter-community boundary.
- **Oracle mechanisms above Tier 2** — physical evidence (Tier 3), and
  cross-community validation / governance approval (Tier 4); see design
  overview Section 4.3. Tier 3+ amounts (≥ 50 Commons) are *refused*, never
  clamped.
- **Governance beyond direct balloting** — non-direct voting
  (liquid/quadratic/consent), ballot secrecy, and a statute→config rule engine.
- **Real-world carrier operation** — multi-hop mesh behavior at scale, antenna
  and RF tuning, regulatory sign-off, and the physical SMS modem gateway (the
  SMS codec, registry, and relay are built against a mock gateway; the modem
  backend is not). These are field work, not code.
- **The mobile client's device surface** — analyzed here from the station's
  side; the device-side implementation is the sibling repository's.

## Trust Assumptions

- The local operating system, filesystem, and kernel are trusted — we
  do not defend against a compromised OS on the user's own device.
- The Rust compiler/toolchain and the cryptographic crates we depend on
  (`ed25519-dalek`, `blake3`, `chacha20poly1305`, `argon2`) are trusted to
  correctly implement their published algorithms. Supply-chain risk is
  mitigated by lock files (`Cargo.lock`, `fuzz/Cargo.lock`, the workflow action
  lock and the hashed Reticulum list), by named versions of the tools CI
  installs, and by `cargo deny`,
  which reports known advisories, including unsound and unmaintained crates.
- The OS-provided CSPRNG (via `getrandom`) provides sufficient entropy
  for key generation and nonces.
- Our own Shamir's Secret Sharing implementation (`rrn-identity`, per
  ADR-0004) is *not* covered by the "trusted dependency" assumption above —
  it is in-scope for audit precisely because it is hand-rolled.

## Attacker Capabilities

- Can observe and record all network traffic between nodes (passive
  eavesdropper on an untrusted network).
- Can run arbitrary code on hardware they control, including a modified
  `station`/`rrn` binary, and can hold one or more valid identities (bounded
  by social vouching — see design overview Section 6, Identity Layer).
- Can replay, reorder, delay, or drop previously observed protocol
  messages.
- Can submit malformed, oversized, or adversarially-crafted CBOR
  payloads to any parsing boundary.
- Cannot break Ed25519, Blake3, or XChaCha20-Poly1305 (assumed
  cryptographically hard); cannot forge a signature without the private key.
- May physically seize a node's storage media, powered off or running (see
  design overview Section 10.8 and [Encrypted at-rest
  storage](#encrypted-at-rest-storage-and-the-boot-ceremony-station-adr-0024)).
- Phase 2 adds: may **carry** any bundle (a courier is untrusted by design);
  may hold a member key and sign **conflicting** records while partitioned; may
  **own the carrier** — the Reticulum sidecar process, the SMS path including
  the sender number, the radio channel (jam, intercept, direction-find), or a
  printed sheet; may step the **station clock** if they are the operator.

## Phase 2 summary — the resilience surface

Phase 2 made one community keep working with no internet: members sign records
on their own devices (today the `rrn wallet` command line; the phone app signs
only while it is connected) and those records travel to the station later, over
whatever carrier still works. Everything below is the consequence of three locked
decisions, and an auditor who holds them in mind can predict most of this
section: **one log, one writer** (ADR-0020 — the station remains the sole
admission point; resilience is delayed *submission*, never a second ledger);
**the admission clock** (ADR-0022 — the station's clock when it appends a record
is the only clock any window, deadline, ordering, or eligibility reads; every
party-asserted timestamp is testimony); and **carriers are dumb** (ADR-0008/0013
— integrity and authenticity are the per-record `SignedPayload` signatures the
station re-verifies at its front door, never a property of any transport). The
new surface, STRIDE by STRIDE:

- **Spoofing.** Nothing new can be forged without a member key. A bundle is
  unsigned and grants nothing; an outbox entry needs the author's key and its
  embedded record needs the record signer's; a Reticulum destination or an SMS
  number is a reachability handle bound to an identity only by that identity's
  own signature (`rrn.net.binding`, `rrn.net.sms_binding`); a delivery receipt,
  a headroom certificate, an equivocation record, and every governance
  attestation are station-signed, and the governance ones are **signer-pinned**
  on replay. Forging the station's *ledger* records (settlement, certificate,
  contract charge) is the one signer-pin gap that remains, reachable only
  through a hostile gossip peer (`rrn-governance`, residual list).
- **Tampering.** The carried bytes are the signed bytes. Tampering with a record
  breaks its signature; with an outbox link, the chain (`ChainBroken`); with a
  frame, the CRC and the Blake3 payload id; with a sheet, the paper reassembler's
  hash check. The **time** a record claims cannot move anything: windows run
  from admission, the sortition and governance electorates are pinned at log
  *positions*, and a clock step by the operator distorts every window uniformly
  and visibly rather than any member's selectively. The one thing a member *can*
  tamper with is their own commitment history — signing two spends against one
  certificate, or two entries at one outbox position — and that is made
  **provable equivocation** rather than prevented (ADR-0021 §5, ADR-0025).
- **Repudiation.** Strengthened, not weakened. A member cannot deny a carried
  record (their signature), a courier cannot suppress one undetectably (the
  chain gap), the station cannot deny admitting one (the signed receipt), and an
  equivocator cannot deny double-committing (the station-signed record embeds
  their own signed proofs and any replica re-verifies them). The jury that hears
  the case is drawn from a content-independent seed and fails to a `Lapsed`
  state that leaves the already-applied penalty standing, never to a verdict no
  juror signed.
- **Information disclosure.** This is where Phase 2 traded most. A carried
  delivery is sealed to the station and a carried receipt to its author
  (ADR-0047). **Vouchers, payment notes, certificate cards and recovery pieces
  are not sealed**: whoever holds a voucher or a note reads who paid whom, how
  much, and the memo, although members' payments are otherwise private from each
  other. SMS exposes to the
  phone network which numbers talk to the station. Reticulum
  encrypts between two stations' adapters, so radio exposes traffic timing and
  the transmitter's location to a listener. The residual is accepted, with
  sealed envelopes, a chosen courier, and the degradation ladder as the
  mitigations (a community under surveillance uses paper). In the other
  direction Phase 2 closed the oldest disclosure residual: the optional
  **encrypted at-rest profile** makes a powered-off station a member-keyed brick
  with no wrapped key and no holder list on the device. A running station is
  still not defended.
- **Denial of service.** Every carrier gets bounded reassembly, bounded
  bundles, bounded evidence, bounded queues, and an airtime budget that sends
  money before anything else; the sidecar cannot take the station down; a
  jammed radio or a withheld receipt is a *legible* connectivity event (a push
  goes `pending` → `abandoned`), never a silent one. What a member can make the
  station store is limited by a daily allowance (ADR-0054). What is still
  missing is a limit on **how often** a member may ask, the same gap Phase 1
  carried, now with more surfaces behind it. The **station is the liveness single point
  of failure** by decision (ADR-0020): members' outboxes preserve everything
  signed while it is down, and the encrypted profile deliberately trades
  availability (a boot ceremony after every power loss) for seizure resistance.
- **Elevation of privilege.** No carrier, courier, or sidecar can gain
  authority by relaying — admission happens at one front door with the same
  checks as a live submission (signature, nonce, tier, floor, the Tier-2 staking
  gate, governance eligibility), with **one deliberate bypass**: a
  certificate-backed spend skips the fresh debt-floor check because the floor
  was debited at issuance, gated on six checks against the signed certificate.
  Emergency governance is the sharpest new lever and is bounded on every axis a
  coup would need — a supermajority to declare, no lowered bar, a raised quorum,
  a frozen charter, a position-pinned electorate, an enforced measure expiry,
  first-crossing-only activation, a declaration TTL, and a hard duty cycle. Its
  residuals (a standing two-thirds faction; a tiny grace electorate; scope as
  testimony) are stated in ADR-0023 and repeated below.

The per-component sections that follow carry the file, function, and test for
each claim above.

## Per-Component Threats

Each subsection uses STRIDE (Spoofing, Tampering, Repudiation, Information
disclosure, Denial of service, Elevation of privilege) as a checklist, without
being rigidly bound by it. Populated as each crate's milestone lands.

### `rrn-crypto`

The audit boundary. Provides Ed25519 signing (`keypair`), Blake3 hashing
(`hash`), canonical deterministic CBOR (`serialize`), and the
`SignedPayload<T>` wrapper (`signed`). Everything downstream trusts these
primitives, so the threats here are the highest-stakes in the system.

**Assets:** Ed25519 secret keys; the integrity of the sign→verify relation;
the byte-for-byte determinism of canonical encoding; the collision resistance
of content hashes.

#### Spoofing — forging a signature / impersonating a signer

- *Threat:* an attacker produces a `SignedPayload` that verifies under a
  victim's public key without holding the secret key.
- *Mitigations:* Ed25519 over `ed25519-dalek` v2 (a reviewed implementation);
  forging requires breaking the discrete-log assumption, which the threat
  model takes as hard. The signed bytes are the *canonical CBOR of the
  payload* (`signed.rs`), never an attacker-malleable wire envelope, so there
  is no encoding wiggle room to exploit.
- *Residual risk:* compromise of the secret key itself (see Information
  disclosure) defeats this entirely — the cryptography assumes the key is
  secret.

#### Tampering — altering a signed value, or signature malleability

- *Threat (payload tampering):* modify `payload` after signing and have it
  still verify.
- *Mitigation:* `verify()` re-serializes the payload to canonical bytes and
  checks the signature against those bytes; any change to the payload changes
  the bytes and fails verification. Property-tested (flip-a-bit in message
  fails verify).
- *Threat (signature malleability):* Ed25519 admits non-canonical `S`
  components and small-order public keys that some verifiers accept, letting a
  third party mint a *different* valid signature for the same message
  (transaction-malleability style).
- *Mitigation:* verification uses `verify_strict`, which rejects non-canonical
  `S` and small-order keys. Property-tested (flip-a-bit in signature fails
  verify).
- *Residual risk:* this crate guarantees a unique encoding *only* for types
  routed through canonical CBOR; a downstream type that signs ad-hoc bytes
  bypasses the guarantee. Enforced by convention (sign via `SignedPayload`),
  not the type system.

#### Repudiation

- *Threat:* a signer denies having signed a value.
- *Mitigation:* a valid Ed25519 signature is non-repudiable evidence under the
  key-secrecy assumption; the append-only log (`rrn-storage`) preserves signed
  history. Largely an `rrn-ledger`/`rrn-storage` concern; `rrn-crypto` only
  supplies the primitive.

#### Information disclosure — secret-key leakage

- *Threat:* secret key material leaks via memory, logs, debug output, or
  accidental serialization.
- *Mitigations:* `SecretKey` holds only the 32-byte seed and is
  `Zeroize + ZeroizeOnDrop` (wiped on drop); its `Debug` prints
  `SecretKey([REDACTED])` and `Keypair`'s `Debug` shows only the public key —
  both unit-tested to never emit key bytes. `SecretKey` deliberately does not
  implement `serde::Serialize`/`Deserialize`, so it cannot be serialized by
  accident. At-rest encryption of persisted keys is `rrn-identity`'s job
  (argon2id + XChaCha20-Poly1305), out of scope here.
- *Residual risk:* secrets are necessarily in plaintext in RAM while in use; a
  compromised OS / memory scraper (out of scope per Trust Assumptions) can
  read them. `zeroize` narrows but does not eliminate the window.

#### Denial of service — malicious inputs at parsing boundaries

- *Threat:* adversarial bytes fed to `PublicKey::from_bytes`,
  `Signature::from_bytes`, `verify`, or canonical decode cause a panic or
  unbounded work.
- *Mitigations:* all parsers return `Result` and never panic on malformed
  input (off-curve keys → `InvalidEncoding`); a `cargo-fuzz` target
  (`verify_signature`) asserts no panic on arbitrary `(pubkey, sig, message)`.
  Ed25519 verify is fixed-cost in the input size. **CBOR nesting depth:**
  `dcbor` decodes recursively with no depth limit of its own, so a short but
  deeply nested payload (a few KiB of nested arrays/maps/tags) would overflow
  the thread stack and *abort the process* before any type or signature check —
  a stack overflow is not a catchable `Result`. `serialize::checked_from_data`
  (and `from_canonical_bytes`, which routes through it) runs an **iterative**
  depth pre-scan first and rejects input nesting deeper than `MAX_CBOR_DEPTH`
  (128 — an order of magnitude above any legitimate payload) as
  `TooDeeplyNested`, never decoding it. Every decode-from-untrusted-bytes
  boundary in the workspace (DTN bundle/receipt, paper spend-voucher, mobile-FFI
  envelope/DTN, recovery-shard parse, wallet-plaintext decode, OR-Set CRDT load,
  station record-kind sniffing) is wired through it; a `proptest` asserts the
  pre-scan never panics on arbitrary bytes and a 50 000-deep vector is refused
  rather than crashing.
- *Residual risk:* other CBOR decode work is bounded by input length; very
  large (but shallow) inputs are a caller/transport concern — the carriage
  layer bounds them (`MAX_BUNDLE_BYTES`, the framing and paper caps in
  `rrn-protocol`, `MOBILE_BODY_LIMIT` on the mobile listener).

#### Elevation of privilege

- Not directly applicable at this layer: `rrn-crypto` has no notion of roles
  or authority. Authorization is built on top of verified signatures in
  `rrn-identity`/`rrn-ledger`. The relevant obligation here is *correctness*:
  a `verify` that wrongly returns `Ok` would let any forged value escalate.

#### Weak randomness

- *Threat:* predictable key generation undermines every guarantee above.
- *Mitigation:* `Keypair::generate` draws from the OS CSPRNG (`OsRng`, backed
  by `getrandom`); no userspace PRNG seeds key material. Per Trust
  Assumptions, the OS CSPRNG is trusted to provide sufficient entropy.

#### Side channels

- *Mitigation:* `ed25519-dalek` performs constant-time scalar arithmetic and
  constant-time signature verification internally; we do not hand-roll
  comparisons of secret-dependent values.
- *Residual risk:* full side-channel resistance (cache/timing/EM) on arbitrary
  hardware is not claimed; physical-access attackers are bounded by the
  device-trust assumption.

### `rrn-storage`

Local persistence (SQLite, `db`/`migrations`), the three CRDTs (`crdt`), and the
hash-chained append-only signed log (`log`). The log is the **source of truth**;
CRDT state is derived by replaying it and is never authoritative on its own.

**Assets:** the integrity and ordering of the append-only log; the deterministic
convergence of CRDT merges; the on-disk schema as a stable contract; durability
of committed writes.

> Populated with the storage layer (SQLite schema, the three CRDTs, and the hash-chained
> log). Replay-derived state and any further residual risks are revisited as the
> ledger builds on this layer.

#### Spoofing

- *Threat:* a forged record (attestation, transaction, log entry) is written as
  though it came from a legitimate identity.
- *Mitigation:* authenticity is not the database's job — every record destined
  for the log is a `rrn-crypto::SignedPayload`, and `AppendLog::append` verifies
  the signature before writing. The raw SQLite tables enforce structure
  (foreign key `attestations.signer → identities.pubkey`), not authenticity.
- *Residual risk:* a row inserted directly via SQL bypasses signature checks;
  that is the Tampering threat below, caught on read by chain verification, not
  prevented at write time.

#### Tampering — database file and log chain

- *Threat (database file):* an attacker with filesystem access edits, inserts,
  or deletes rows directly — altering a balance, rewriting an attestation,
  excising a transaction.
- *Mitigation:* the append-only log chains each entry to the Blake3
  `content_hash` of the previous one (`prev_hash`), so any in-place edit,
  reorder, or deletion breaks the chain. The station checks it before it
  serves: at every start `AppendLog::verify_chain` walks the whole log, one row
  at a time, and requires `seq` to count up from 1 with every content hash and
  link intact, and `verify_tail_signatures` verifies the signatures of the last
  1,024 entries. A log that fails either check is not served. When a backup is
  restored, `verify_chain_deep` verifies every entry's signature as well, before
  the restored ledger replaces anything. The ledger reads no balance table; every balance,
  including the one the debt floor reads, is derived from the log on each
  operation, so there is no derived balance row to tamper with — the log wins. Append operations are wrapped in a single SQLite transaction
  so an entry is never half-written. The transaction takes the write lock before
  it reads the tail, so two connections cannot chain onto the same entry.
- *Residual:* `prev_hash` and `seq` are unsigned, so an attacker with write
  access can excise an entry and renumber and re-link the rest; admission times
  are outside the chain; only members' receipts or a replica detect that. A
  forged signature older than the last 1,024 entries is found at the next
  restore, not at the next start.
- *Threat (schema drift):* the on-disk schema silently diverges from the code's
  expectations — a hand-edited table, a skipped or reordered migration, a partly
  applied migration.
- *Mitigation:* migrations are immutable and versioned, applied once each inside
  a transaction and recorded in `_migrations` with a Blake3 checksum of the SQL
  text; re-running is a no-op. A golden-schema test (`tests/schema.golden.sql`)
  fails CI on any unintended change to table or index definitions. Tables are
  declared `STRICT` so column types are enforced rather than coerced.
- *Threat (full disk):* writes fail, members are told only that the station is
  unavailable, and a restart may not come up.
- *Mitigation:* `status` warns when little room is left where the ledger is
  kept, and after a write has failed for lack of room; a start that fails for
  that reason says so. *Residual:* the operator has to look. Only requests and
  carried deliveries are remembered as failed writes, not the station's own
  timed work.
- *Threat (older build, newer store):* a build that predates a change runs over
  a database a newer one wrote, and derives a different state without saying so.
- *Mitigation:* opening a database that records a migration this build does not
  have is refused, on a writer, a replica and a member wallet alike, before
  anything in it is changed.
- *Residual:* only a change that adds a migration is caught, so a new record
  kind or rule without one is not. Builds from before this check open anything.
  A writer's handshake names its ledger's schema version, and a replica that
  reads less pulls nothing and says so in `status`; one from before that check
  copies the newer records into a database it still accepts.
- *Residual risk:* the hash chain proves *integrity and order within one log*,
  not *uniqueness* — two replicas can still fork (conflicting valid chains).
  Within a community this cannot happen by construction, because only the
  station writes (ADR-0020); across communities, fork detection is Phase 3
  (`rrn-protocol` federation). An attacker who truncates the log to a prior
  valid prefix produces a still-consistent shorter chain; detecting rollback
  needs external anchoring (Phase 3). The chain covers a record's bytes, not its
  signer: someone who can write the file can swap in another valid signature.
  Replay ignores a ledger record whose signer is not the member it names, but a
  vouch names its voucher only by its signature.

#### Repudiation

- *Threat:* a participant denies an action recorded in storage.
- *Mitigation:* log entries carry the signer's `SignedPayload`; the chained,
  append-only structure preserves a tamper-evident signed history. Non-
  repudiation rests on the `rrn-crypto` key-secrecy assumption.

#### Tampering / Repudiation — the admission clock (ADR-0022)

- *Threat:* a party backdates or forward-dates a self-asserted timestamp in a
  signed record to move a window, reorder records against arrival, or otherwise
  bend a deadline in their favour under multi-hop (DTN) carriage, where "signed
  before the deadline" cannot be verified.
- *Mitigation:* each log entry's `created_at` is the *admission time* — the
  admitting station's own clock at the moment it appended the entry, set by
  `AppendLog::append`/`append_raw` from an injected `now`, never from any
  party-asserted field. It is station-local, unsigned metadata: the admitting
  station uses it for window/ordering decisions, and every decision with
  downstream effect is restated in a station-signed record (settlement,
  cancellation) that carries the reading outward (ADR-0005 pattern). Admission
  times are **clamped monotone non-decreasing** in log order
  (`now.max(tail.created_at)`), so a station clock stepping *backwards* cannot
  reorder admission times against the log's own arrival order. Replicas do not
  inherit the origin's reading: `append_raw` re-stamps `created_at` from the
  local clock, since only the admitting station's clock bears on its own
  windows.
- *Residual risk:* the station clock is an operational trust root (ADR-0022 §6,
  already implied by ADR-0005's trusted-attestor model). A station clock set
  wildly wrong stretches or compresses *everyone's* windows uniformly — a
  station-operator trust, not a new per-member attack surface; the operator
  keeps it roughly right (NTP when networked, manual/GPS discipline when not).
  Because the clamp only ratchets *upward*, a single transient forward glitch
  (an NTP step to a far-future instant, one bad injected `now`) is not
  self-correcting: it raises the tail's `created_at`, and every later entry
  inherits `max(now, tail)` even after the clock is fixed, since a log entry's
  admission time is immutable. This is the deliberate cost of the monotone
  guarantee (recovering downward would let a backward step reorder windows,
  the very attack the clamp exists to stop); the mitigation is operational —
  the operator must not step the station clock forward past the true time.
  The station warns, at start and in `status`, while its clock is more than the
  request skew behind the newest record, which is how both a slow clock and a
  past forward glitch look. It refuses nothing on that account, and cannot tell
  that a clock is fast before a record has outrun the true time.
  A replica's re-stamped `created_at` values are cosmetic; any consumer needing
  authoritative times reads the station-signed records, not a replica's log.

#### Tampering / Repudiation — the outbox store (ADR-0020)

- *Threat:* the per-author outbox store (`outbox`) carries a device's own signed
  records store-and-forward to the station. A courier or a filesystem attacker
  could try to drop, reorder, or duplicate carried entries, or the store could be
  fed an entry that breaks its chain — masking suppression of a member's records.
- *Mitigation:* each outbox row records the entry's `entry_hash` and `prev_hash`,
  and `OutboxStore::append` enforces *structural* chain integrity before writing —
  positions must be dense from the chain head (`PositionGap`) and `prev_hash` must
  link to the head's `entry_hash` (`ChainMismatch`), so a gap or a broken link is
  refused at the store boundary and a dropped entry is detectable downstream.
  A carried record cannot occupy two positions among an author's *stored*
  entries (`DuplicateRecord`, backed by the `(author, record_hash)` unique
  index); once an acked entry is pruned this local guard no longer covers it, and
  the authoritative safeguard against a record being *admitted* twice is the
  log's admission-time content-hash dedup (`AppendLog::admission_of`), not this
  store. Authenticity is *not* this
  store's job: it holds opaque, already-validated envelope bytes, and the caller
  (a layer with `rrn-protocol`) verifies the outer and embedded signatures via
  `rrn_protocol::outbox::validate` before handing over columns — the layering
  keeps `rrn-storage` below identity/protocol. Delivery-receipt outcomes are
  applied idempotently, and a station reporting a *different* outcome for a record
  it already answered trips `ConflictingAck` — a tamper/equivocation tripwire the
  ADR-0021 equivocation work builds on.
- *Residual risk:* outbox rows share the database's at-rest posture — plaintext
  under the default profile, inside the member-keyed container under the
  encrypted profile (ADR-0024; see [Information disclosure](#information-disclosure)
  just below) — and a local writer with direct SQL access can still corrupt
  rows (caught by the validating caller on read, not prevented at the row
  level). The `authored_at` column is party testimony (ADR-0022 §3) and is never
  load-bearing for any window or ordering decision.

#### Information disclosure

- *Threat:* the SQLite file is read by anyone with filesystem access, exposing
  balances, transaction graphs, and social-vouch relationships (a privacy-
  sensitive social graph), or a seized device discloses all of it.
- *Mitigation:* at-rest encryption of secret key material is `rrn-identity`'s
  responsibility (argon2id + XChaCha20-Poly1305); this crate stores no secret
  keys. Whole-database encryption is the station's **encrypted at-rest
  profile** (ADR-0024): the database, its WAL, the wallet, the outbox tables,
  the search index, and the Reticulum adapter identity all live inside a
  member-keyed LUKS2 container that a powered-off node cannot open (see
  [Encrypted at-rest storage](#encrypted-at-rest-storage-and-the-boot-ceremony-station-adr-0024)).
  This crate is unchanged by it — SQLite sees an ordinary filesystem.
- *Residual risk:* the encrypted profile is **opt-in and Linux-only**; under the
  default plaintext profile the database is plaintext on disk and its metadata
  is exposed to a local attacker or seized media, accepted per the device-trust
  assumption. Under either profile a node seized *while running* has the data
  mapped and readable.

#### Denial of service

- *Threat:* adversarial input or pathological state — a corrupt/oversized BLOB,
  an enormous log forcing full-scan `verify_chain`/replay, unbounded CRDT growth
  (OR-Set tombstones).
- *Mitigation:* all storage operations return `Result` and do not panic on
  malformed rows; `verify_chain` and replay are O(N) but Phase 0 logs are small,
  with snapshotting deferred (replay supports `from_seq` as the
  foundation). OR-Set tombstone garbage collection is a known, documented
  deferral.
- *Residual risk:* no size limits on log/CRDT growth yet; a local writer can bloat
  the database. Bounded only by disk in Phase 0.

#### Elevation of privilege

- *Threat:* using storage to grant authority not legitimately held (e.g. forging
  a balance or membership to gain standing).
- *Mitigation:* storage has no notion of authority; balances and memberships are
  CRDTs derived from signed log entries, so privilege follows verified
  signatures, not direct row writes (which replay overwrites). Authorization
  rules live in `rrn-ledger`/`rrn-identity`.

### `rrn-identity`

Turns raw keys into identities: bech32m addresses (`address`), the
passphrase-encrypted wallet (`wallet`), the generic signed `Attestation`
(`attestation`), and the first concrete attestation — the `vouch`. Social
recovery (`recovery`, ADR-0004) is the highest-stakes part of this crate and is
populated separately in the social-recovery layer.

**Assets:** the wallet's secret key at rest (the whole identity — lose it or
leak it and the identity is forged or gone); the secret key in memory while
unlocked; the binding between a public key and its human-readable address; the
authenticity of vouches (a forged vouch is a fake social relationship).

> Populated through the identity layer (addresses, wallet encryption, attestation, vouch).
> Shamir social recovery threats are added with social recovery. The in-person vouch
> *mechanism* (handoff, mobile-signed write, directional push, member-scoped
> reads, device-only nicknames) is analyzed in [Vouching surface
>](#vouching-surface); vouch *content* trust — the social-graph /
> Sybil-resistance analysis, as opposed to vouch *authenticity* — remains
> deferred to `rrn-reputation`.

#### Spoofing — forged identity or forged vouch

- *Threat:* an attacker presents a vouch (or other attestation) as though it
  came from a victim's identity, or claims an address that is not theirs.
- *Mitigation:* every attestation is an `rrn-crypto::SignedPayload` signed over
  its canonical CBOR; `create_vouch` signs with the voucher's keypair and
  `SignedPayload::verify` checks it against the signer's public key. An address
  *is* a public key, so claiming an address you don't hold means signing without
  the matching secret key — reducible to the `rrn-crypto` forgery assumption.
- *Residual risk:* authenticity is not authority. A *validly signed* vouch from a
  real-but-malicious identity, or a Sybil cluster of mutually-vouching keys, is
  cryptographically sound; defending against that is `rrn-reputation`'s
  enrollment-gated, rate-capped accrual and chain-of-trust anchoring (ADR-0038)
  and graph analysis (Phase 3), not a signature problem.

#### Tampering — altered wallet, altered address, altered vouch

- *Threat (wallet at rest):* an attacker with filesystem access edits the
  `.rrnwallet` file to corrupt or substitute key material.
- *Mitigation:* the wallet ciphertext is sealed with XChaCha20-Poly1305; any
  edit to the ciphertext, nonce, or KDF params fails the Poly1305 tag and
  `decrypt` returns `WalletError::Decrypt` rather than yielding a tampered key
  (unit-tested: flipping a ciphertext byte fails). The address is *not* stored in
  the wallet — it is re-derived from the decrypted secret key — so a tampered
  address can never disagree with the key it claims to represent.
- *Threat (address typo / wrong network):* a mistyped or cross-network address is
  accepted as a different valid key, sending value to the wrong identity.
- *Mitigation:* bech32m carries a checksum, so a single-character typo is
  rejected at parse time; the HRP must be `rrn` (a `bc1…` address is rejected);
  only a 32-byte payload that decodes to a canonical curve point is accepted; and
  decoding strictly requires the bech32m checksum variant (ADR-0003). Tested with
  bad-checksum, wrong-HRP, wrong-length, and non-m-variant cases.
- *Threat (attestation tampering):* modify a stored vouch and have it still
  verify.
- *Mitigation:* the signature covers the canonical CBOR of the attestation; the
  append-only log stores the exact signed bytes, and altering them fails
  verification (tested: flipping a stored body byte breaks `payload.verify()`).

#### Repudiation

- *Threat:* a voucher denies having issued a vouch.
- *Mitigation:* a vouch is a non-repudiable Ed25519 signature, persisted in the
  hash-chained append-only log (`rrn-storage`); the signed history is
  tamper-evident. Rests on the `rrn-crypto` key-secrecy assumption.

#### Information disclosure — secret-key leakage

- *Threat:* the wallet's secret key leaks — via a weak passphrase brute-forced
  offline, theft of the wallet file, a world-readable file, memory dumps, or
  debug output.
- *Mitigations:*
  - *Passphrase / offline brute force:* the file-encryption key is derived with
    **argon2id** (m_cost 64 MiB, t_cost 3, p_cost 4), making each guess
    expensive; parameters are stored per-wallet and tunable upward via the
    versioned format. A weak passphrase is still the user's risk — passphrase
    *strength enforcement* is a deferred UI concern, noted as residual risk.
  - *File theft / at rest:* the secret key is never on disk in the clear; only
    the argon2id+XChaCha20-Poly1305 ciphertext is. A random 32-byte salt and
    24-byte nonce are generated per save.
  - *File permissions:* the wallet is written `0o600` (owner-only) on Unix, via
    an atomic write-to-temp-then-rename so a crash never leaves a truncated or
    world-readable file at the real path. The temp file is created `0o600` with
    `create_new` after a stale one is removed, so there is no window in which it
    has a wider mode (RRN-A-046). The recovery package is written the same way.
  - *Memory / debug:* `WalletContents` is `Zeroize + ZeroizeOnDrop` (the secret
    key is wiped on drop); the derived AEAD key and the decrypted plaintext
    buffer are explicitly zeroized after use; `WalletContents`' `Debug` redacts
    the secret key, and `SecretKey` itself is non-serde and redacted (per
    `rrn-crypto`).
- *Residual risk:* the key is necessarily plaintext in RAM while the wallet is
  unlocked; a compromised OS or memory scraper (out of scope per Trust
  Assumptions) can read it. `zeroize` narrows but does not close that window. A
  weak user passphrase undermines the KDF regardless of cost parameters.

#### Denial of service — malicious wallet or address input

- *Threat:* adversarial bytes fed to the wallet decoder or address parser cause a
  panic or unbounded work — a corrupt `.rrnwallet`, a hostile bech32 string, a
  malformed attestation CBOR.
- *Mitigation:* all parsers return `Result` and never panic on malformed input
  (corrupt wallet → `WalletError::Corrupt`/`Decrypt`; bad address → an
  `AddressParseError` variant). Canonical CBOR decode is bounded by input length.
  The argon2id costs come from the file, which may be anyone's, so `decrypt`
  refuses more than 256 MiB, 10 passes or 16 lanes before taking any memory;
  this software writes 64 MiB, 3 and 4. The version is checked before key
  derivation too.
- *Residual risk:* a hostile file at those limits still costs a few seconds and
  256 MiB.
- *Addresses:* a key has one lowercase and one uppercase spelling (ADR-0003's
  2026-12-31 Clarification), so a second spelling cannot pass as someone else.

#### Elevation of privilege

- *Threat:* using identity primitives to gain standing not legitimately held.
- *Mitigation:* this crate grants no authority on its own — it produces and
  verifies signatures and stores attestations. Authority derived from vouches
  (reputation, membership) lives in `rrn-ledger` and later governance layers;
  `reputation_stake_centi` is read by nothing and signed as 0: what a vouch costs
  its giver is fixed (ADR-0051). Privilege therefore follows verified
  signatures, not anything mintable here.

### `rrn-identity::recovery` (Shamir social recovery)

Splits the wallet's Ed25519 secret key into `N` shards via an **own**
implementation of Shamir's Secret Sharing over GF(256) (`gf256`, `shamir`, per
ADR-0004), seals each shard to a holder's identity key (`encryption`), and
reconstructs the key from any `K` decrypted shards (`flow`). This is the
highest-stakes code in the crate: it handles the secret key in the clear during
split and reconstruction, and the shards it produces are, in aggregate, the key
itself.

**Assets:** the secret key while it is split / reconstructed in memory; the
`K`-of-`N` confidentiality property (any `K-1` shards must reveal *nothing*); the
confidentiality of each shard in transit and at rest with its holder; the
correctness of the field arithmetic and interpolation (a bug silently corrupts
or leaks the key).

> Populated through the Shamir implementation (GF(256) arithmetic, the split/reconstruct, shard
> encryption, and the recovery package/flow).

#### Tampering / spoofing — the recovery package and flow

- *Threat:* an attacker edits a stored `.rrnrecovery` package — swapping in their
  own shards, lowering the threshold, or substituting the recorded address — so a
  later reconstruction yields a key they control.
- *Mitigation:* the shards are individually sealed (above), so they cannot be
  read or forged without the holders' keys. On reconstruction,
  `reconstruct_wallet` re-derives the address from the recovered key and rejects
  it unless it matches the package's `original_address`
  (`RecoveryError::AddressMismatch`) — wrong, insufficient, or substituted shards
  reconstruct to a *different* key and are caught (unit-tested). The package is
  canonical CBOR, so it decodes deterministically.
- *Residual risk:* the package metadata (threshold, original address, creation
  time) is intentionally plaintext — a reader learns *that* an identity has a
  recovery package and its parameters, but not the key. An attacker who tampers
  with `original_address` itself only causes recovery to fail (denial of service
  against the owner's own backup), not key disclosure. Whole-package
  confidentiality is out of scope by design: secrecy rests on the per-shard
  encryption and the threshold.

#### Information disclosure — the `K-1` confidentiality property

- *Threat:* a holder (or a thief) with fewer than `K` shards learns something
  about the secret key.
- *Mitigation:* Shamir is information-theoretically secure — a degree-`K-1`
  polynomial is undetermined by any `K-1` points, so `K-1` shards are
  consistent with *every* possible secret and reveal nothing (the secret byte at
  index `0` is the polynomial's constant term, and `0` is forbidden as a share
  index so it is never handed out). The random coefficients come from a
  caller-supplied `CryptoRng`, and are zeroized after the shards are evaluated.
- *Residual risk:* the property holds only if the coefficients are truly random;
  a weak RNG breaks it (the caller is trusted to pass a real `CryptoRng`).
  Holder *collusion* up to `K` is by design out of scope — that is the recovery
  trust model, not an attack. One person cannot be given two shards of a split
  (compared by key), which would have let them count twice toward `K`. Circles
  made before that rule are not rewritten; arm again to fix one.

#### Information disclosure / Tampering — shards in distribution and at rest

- *Threat (interception):* an attacker intercepts a shard while it travels to its
  holder, or reads it from a holder's storage. With `K` intercepted shards the
  secret key is reconstructable; even one shard erodes the `K`-of-`N` margin.
- *Mitigation:* a shard is never distributed raw — it is sealed
  (`encryption::encrypt_shard`) to the holder's identity key via X25519 ECDH +
  `blake3::derive_key` + XChaCha20-Poly1305 with a fresh ephemeral keypair and
  random 24-byte nonce per shard. Only the holder's secret key can derive the
  AEAD key, so an interceptor without it learns nothing; fresh ephemerals mean
  shards sealed to the same holder share no key material.
- *Threat (tampering / wrong shard):* an attacker alters a sealed shard, or a
  holder returns a corrupted one, so reconstruction silently yields a wrong key
  (raw Shamir has no integrity check).
- *Mitigation:* XChaCha20-Poly1305 is authenticated and the KDF input binds the
  full transcript (`shared ‖ ephemeral_pub ‖ holder_pub`); any change to the
  ciphertext, nonce, or ephemeral key fails the Poly1305 tag and
  `decrypt_shard` returns an error rather than a wrong shard (unit-tested:
  flipped ciphertext byte and flipped ephemeral key both fail). The AEAD is thus
  the integrity check the bare Shamir layer lacks.
- *Residual risk:* a **compromised holder** (their identity secret key stolen, or
  the holder themselves malicious) can decrypt their own shard — that is inherent
  to entrusting them a shard, and is bounded by the `K`-of-`N` threshold (an
  attacker needs `K` compromised/colluding holders). Choosing trustworthy holders
  and a sound `K` is the user's responsibility. `flow::refresh` re-splits the
  same key to a new holder set and **revokes nothing**: old and new shards cannot
  be mixed, but `K` old shards still rebuild the key. Reuse of the long-term
  Ed25519 identity key for ECDH is an accepted simplification (holders are
  identified by one key); the ephemeral-static construction still gives per-shard
  key separation.

#### Side channels — GF(256) table-lookup cache timing

- *Threat:* field multiplication indexes the `LOG`/`EXP` tables by secret bytes
  (secret values, polynomial coefficients, shard data). The cache line touched
  depends on the secret, so an attacker able to observe this process's cache
  (e.g. a co-resident process measuring cache timing) can learn information about
  the operands.
- *Mitigation:* the *algorithmic* control flow is constant-time — `mul` has no
  data-dependent branch (the zero-operand case is selected branchlessly via
  `subtle`); `inv`/`div` branch only on the *public* shard indices, never on a
  secret. What remains is the data-dependent table *index*.
- *Residual risk (accepted):* full cache-timing resistance is not claimed.
  Recovery is a rare, interactive, local operation: it runs on the user's own
  device, against the user's own shards, with no co-resident remote attacker in
  the Phase 0 deployment model (consistent with the device-trust assumption
  above). Constant-time table-free multiplication is noted as a possible future
  hardening if the deployment model ever admits a co-resident attacker.

### `rrn-identity::recovery::ceremony` — the reconstruction ceremony on member devices

The *arming* half above splits a key into a circle of holders. The
**reconstruction ceremony** is the reverse ritual: the party rebuilding an
identity mints an ephemeral recovery keypair, publishes a request, gathers each
holder's raw share re-sealed to that ephemeral key, and interpolates the key
(`ceremony`, ADR-0016). It runs on whoever holds the identity being recovered —
the station rebuilding its own key, or a **member rebuilding their own key on a
new phone or laptop** (`RecoverySession`, and `rrn wallet recover`). The member
half is the same ceremony with the requester moved to a member device: the key
is reconstructed there and never reaches the station (ADR-0006).

**Assets:** the ephemeral recovery secret (opens the responses); the raw shares
in transit as sealed responses; the reconstructed secret key in memory on the
requester's device before it is re-sealed under a new passphrase.

#### Spoofing — a forged requester

- *Threat (RRN-A-001):* nothing in the wire format proves the requester is the
  identity's true owner. An attacker who can reach `K` holders can run the
  ceremony against *them* — showing a request for a victim's address — and, if
  the holders contribute, reconstruct the victim's key. Two holders shown two
  *different* ceremonies (the attacker's and a real one) have no built-in way to
  notice.
- *Mitigation:* every request carries a **ceremony fingerprint** —
  `blake3("rrn.ceremony.fingerprint.v2" ‖ canonical request)`, 80 bits rendered
  `XXXX-XXXX-XXXX-XXXX` (`ceremony::fingerprint`), binding the ephemeral key and
  the target address; a key search for a colliding code costs ~2^80 (ADR-0016's
  2026-10-14 Clarification). It is the one algorithm every ceremony uses: every
  requester prints it (`rrn wallet recover`, the phone's `RecoverySession`,
  `station recovery restore`, the encrypted profile's unlock console) and every
  holder's confirm screen shows it, through the mobile FFI. The **normative
  procedure** is: a holder contributes a share *only* after confirming, in person
  or over a channel they already trust, that the person is who they claim and is
  really recovering their own key, and after confirming all four groups of the
  fingerprint match their screen. A relayed request (sent as a message) is
  confirmed by the holder reading the code back over a voice channel they already
  trust to reach that person; a code sent in the same message as the request
  proves nothing. Two holders comparing the same code detect a split ceremony. A
  recovery request is exactly as trustworthy as the person presenting it; the
  fingerprint proves holder and requester see the same request, it does not
  prove ownership.
- *Residual risk (accepted):* an attacker who convinces `K` holders in person —
  impersonating the owner well enough that they skip the out-of-band check — can
  still reconstruct the key. That is the social-recovery trust model, bounded by
  `K` and the holders' diligence. RRN-A-001 recommendation #3 (an `M`-of-`N`
  co-acknowledgement before release, or an announced delay logged to the
  community) would raise this bar further and needs its own ADR; it is out of
  scope here.

#### Replay / confidentiality — responses across ceremonies

- *Threat:* an attacker captures a holder's sealed response and replays it into a
  different ceremony, or opens it to recover the raw share.
- *Mitigation:* a response is sealed to the ceremony's *ephemeral* recovery key
  (a fresh keypair per `RecoverySession`), so only that session's secret opens
  it; a response from another ceremony cannot be opened and is rejected
  (`RecoveryError::Corrupt`, tested). The ephemeral secret lives only in memory
  for the life of one ceremony and is zeroized on drop, so a captured set of
  responses without it reveals nothing. An exact repeat of a share is held once,
  so a replayed or double-scanned response cannot masquerade as extra distinct
  shares.

#### Correctness — a below-threshold reconstruction

- *Threat:* the recovering device does not know `K` (the recovery configuration
  died with the lost device), so it might accept an under-threshold set and hand
  back a *wrong* key, which the owner would then try to use as their identity.
- *Mitigation:* `RecoverySession::reconstruct` interpolates over subsets of the
  shares on hand and re-derives the address; fewer than `K` good shares
  reconstruct only *different* keys whose addresses do not match the target, which is reported as
  `NeedMoreResponses` — never returned as success (tested at the crate, FFI, and
  CLI layers). A recovered wallet is treated as *restored*: it refuses to sign
  until one `sync` re-anchors it, so a botched recovery does not sign below what
  the station has seen (ADR-0028 §7). A share numbered outside `1..=16` is rejected at
  `add_response`: no split produces it, and index `0` is the secret itself.
- *Threat (denial of service):* the recovery public key is in the request, so
  anyone who sees it can seal *garbage* to it and produce a response that opens
  (`add_response` cannot tell forged data from a genuine share — only that it was
  sealed to this ceremony). A holder who kept a piece from before a re-arm, or
  holds a damaged or forged one, does the same without meaning to.
- *Mitigation:* a wrong share is left out rather than spoiling the set.
  Reconstruction tries subsets of the shares held, two shares with one number
  included, until the address matches (ADR-0016's 2026-12-31 Clarification), so
  any `K` good shares among them recover the key. The work is bounded: at most 16
  shares are held, so under 65,536 subsets. The station and `rrn` also set aside
  a response they cannot open and name those left out. On a phone,
  `reconstruct_with_unused` searches a copy of the held shares on a thread of its
  own, so the app is not frozen while it works; every copy is wiped when it
  drops, and an abandoned call runs to its end and then wipes the key it rebuilt.
  One window is left: uniffi does not release a finished result that is never
  collected, so a JavaScript runtime torn down between the two leaves that key in
  memory until the process ends.
- *Residual risk:* someone who gets forged responses accepted until the cap is
  full keeps later honest ones out; a fresh ceremony (a new ephemeral key) clears
  them. The list of responses left out is not evidence against a holder: a
  threshold of pieces from an earlier split rebuilds the same key, so the current
  ones may be the ones left out, and forgeries built to cancel one another can
  sit inside the subset that works. A shard payload still carries no proof of who
  made it.

### `rrn-ledger`

The mutual-credit transaction engine: the signed [`transaction`] records, the
`Proposed → Confirmed → Settled`/`Cancelled` state machine, the settlement
window, and the balance changes that close it. It is the most security-sensitive
layer in Phase 0 — it is the code that moves Commons.

**Assets:** the integrity of each balance (no value created or destroyed except
by a settled, doubly-signed transaction); the *exactly-once* application of a
settlement; the per-sender nonce sequence; the authenticity of every lifecycle
transition; the derivability of all state from the log.

> Populated with the ledger. The engine derives all transaction state by replaying the
> append-only log, and every balance is a fold over its station-signed settlement
> and contract-charge records — no balance is stored (ADR-0018). Settlement and
> cancellation entries are signed by the local station — see
> [ADR-0005](adr/0005-station-signed-settlement.md).

#### Spoofing — forging a proposal, confirmation, or settlement

- *Threat:* an attacker submits a proposal that debits someone else, confirms a
  transaction addressed to a different receiver, or fabricates a settlement.
- *Mitigation:* every record is a `rrn-crypto::SignedPayload`, verified at the
  engine boundary *and* re-verified by `AppendLog::append`. A proposal is
  rejected unless its signer is the named `sender` (`Error::SenderMismatch`); a
  confirmation unless its signer is, and it names, the proposal's `receiver`
  (`Error::ConfirmerMismatch`). Settlement and cancellation are signed by the
  station key (ADR-0005), so even those terminal transitions are attributable,
  not anonymous log writes. Replay applies the same rule to a log it is handed:
  a proposal, confirmation, dispute, certificate request or certificate return
  counts only when the member it names signed it, and a confirmation only from
  the receiver. Any other is skipped, never an error. The writer's doors never
  admit one; a replica, a log that was once a replica's, or an edited file can
  hold one.
- *Residual risk (a replica holding only the copy):* someone on the path to a
  replica can leave the genuine record out and serve their copy instead. Replay
  skips the copy, so the record is missing, and where a station-signed
  certificate then names a missing request the ledger does not load under the
  community key, as for any withheld request. A replica pulled under an earlier
  release may hold copies in place of genuine records; delete its log and pull
  again.
- *Residual risk:* anyone holding a party's secret key acts as that party — non-
  repudiation rests on the `rrn-crypto` key-secrecy assumption. The single
  Phase 0 station is trusted to decide *when* to settle (it cannot forge a
  proposal or confirmation); it is the community's sole writer (ADR-0020), and
  multi-station settlement authority is Phase 3.

#### Tampering — altering an amount, a balance, or the lifecycle

- *Threat:* a stored proposal's amount or receiver is edited; a balance row is
  rewritten; a transaction is advanced to `Settled` without a confirmation.
- *Mitigation:* a `TransactionId` is the Blake3 hash of the proposal's canonical
  bytes (content-addressed), and the proposal is signed — altering any field
  breaks both the id and the signature. State is *derived from the log*, not
  from a mutable status column, and the log is hash-chained
  (`verify_chain`), so an edited or reordered entry is detected. A `Settled`
  state is only ever derived from a `Confirmed` state plus a station settlement
  record. The ledger reads no balance table; every balance, including the one
  the debt floor reads, is derived from the log. A running station folds each
  entry into an in-memory snapshot once (`LedgerCache`), which answers exactly as
  a fresh derivation would: it keeps nothing read while a transaction is open,
  and derives again when another connection has written to the database.
- *Residual risk:* integrity is enforced on read (replay and `verify_chain`)
  rather than prevented at write, as in `rrn-storage`. A running station does not
  read an already folded entry again, so a change to the database file made
  beneath SQLite shows in the ledger only after a restart. Logs are plaintext on
  disk under the default profile per the device-trust assumption.

#### Repudiation

- *Threat:* a sender denies proposing, or a receiver denies confirming, a
  transaction that moved their balance.
- *Mitigation:* the settled transaction's `proposal` and `confirmation` are both
  retained in the log as signed payloads; the chained, append-only structure
  preserves a tamper-evident, attributable history of who agreed to what and
  when. `settled_at` and the station signature record who settled it.
- *Threat: a "no" nobody signed, or one signed for another.* A payer is told the
  receiver refused a payment the receiver never refused, or someone ends a
  payment that is not theirs to end.
- *Mitigation:* a proposal is ended on a party's signed `rrn.tx.close`
  (ADR-0057), appended with the station's cancellation in one batch. The signer
  must be the named closer and a party; to anyone else the proposal does not
  exist, so a refusal says nothing about it (ADR-0044). The receiver may close
  any proposal made to them and the sender only a request for money, so a payer
  cannot take a payment back. A `rejected_by_receiver` cancellation with no close
  signed by the receiver shows in the log.
- *Residual risk:* the station signs cancellations and can append one on its own,
  and the payer's device does not check the receiver's signature on a close, as
  it does not check one on a confirmation. A stolen device can refuse its owner's
  incoming payments, as it can already spend their balance. A no frees the
  payer's credit at once, so a member can send again and again to someone who
  keeps refusing; only the daily write allowance (ADR-0054) slows them, and a
  member cannot block another.

#### Information disclosure

- *Threat:* the transaction graph (who paid whom, how much, with what memo) is a
  privacy-sensitive social/economic graph; reading the database exposes it.
- *Mitigation:* this crate stores no secret keys. Amounts and memos live in the
  log; whole-database encryption is the
  station's optional encrypted at-rest profile (ADR-0024, noted under
  `rrn-storage`).
- *Residual risk:* under the default plaintext profile the ledger is plaintext
  on disk and exposed to a local attacker or seized media, accepted per the
  device-trust assumption; the encrypted profile closes this for a powered-off
  node only.

#### Denial of service

- *Threat:* adversarial input or pathological state — a flood of proposals to
  grow the log, malformed records, or a `now` that forces large sweeps; deriving
  state by full log replay is O(N).
- *Mitigation:* all engine/settler operations return `Result` and never panic on
  malformed records (unrecognized log payloads are ignored during replay).
  The station derives the ledger from the whole log once and then folds only
  what was appended (`LedgerCache`), keeps an index of the log by record kind,
  and keeps the standing evidence of up to 32 past log positions. Payments,
  confirmations and their staking gate, standing, dispute, governance,
  marketplace, contract and vouch-list reads, the timers behind them, a waiting
  phone and an idle settlement sweep do not replay the log as it grows.
- *Residual risk:* the log, the snapshot and the index held in memory grow
  without bound. A marketplace or vouch read reads every record of its kinds, so
  its cost grows with the community's market and vouches, and a member can make
  the station do that work by asking. A member's transaction history reads the
  listing records again for each listing its payments name. A sweep reads the
  inquiries or listings again for each one it closes, and for each settled
  payment that names a listing. Those grow faster than the market. A subscribe
  from an old cursor reads on toward the tail, in bounded pages, until its reply
  fills, and the operator's history read loads the whole log. The first question
  about a past position replays the log up to it, and so does every such
  question while more than 32 positions are in use. Nothing kept is persisted,
  so each start replays the log. A row rewritten through the station's own
  database connection, which no writer does, is not noticed until a restart.

#### Elevation of privilege — replay and double-spend

- *Threat:* a signed proposal is a bearer token; replaying it could apply the
  same debit twice (a double-spend), or a settlement could be applied twice.
- *Mitigation:* **replay protection** — each sender has a monotonic
  nonce with no gaps and no duplicates (`Error::BadNonce`), and a proposal whose
  content-addressed id is already in the log is rejected
  (`Error::DuplicateProposal`). A certificate-backed spend is outside the nonce
  sequence (ADR-0041): its id, its certificate's cap and the spend limit protect
  it. A proposal is only valid inside its time window
  `proposed_at <= now <= expires_at`, with **±5 minutes** (`CLOCK_SKEW_TOLERANCE_SECS`)
  of drift tolerance, so a stale capture cannot be replayed indefinitely.
  Settlement is **idempotent**: `Settler::settle` checks the derived state is
  not already `Settled` *before* any balance write, so settling twice can never
  double-apply.
- *Residual risk:* the nonce is per-sender on a single writer; within a
  community that is the only writer (ADR-0020), so a sender "acting on two
  stations" is a Phase 3 federation problem. The ±5 minute drift window is a
  deliberate usability/security trade-off recorded here; under DTN carriage it
  bounds only *future*-dating, since arbitrarily old records are legal
  (ADR-0022 §3).

#### Tampering — backdating `confirmed_at` to shrink the dispute window (retired by ADR-0022)

- *Threat:* the settlement window — which doubles as the Phase-1 dispute
  window — and the dispute-open deadline were originally measured from the
  receiver-supplied, receiver-signed `confirmed_at`. A receiver confirming
  late but inside the proposal's validity window could backdate
  `confirmed_at` toward `proposed_at`, shrinking the sender's dispute window
  or skipping it entirely (the next settlement sweep would see the window
  already elapsed).
- *Mitigation:* **the attack is retired, not merely bounded.** ADR-0019's
  freshness refusal (`Error::StaleConfirmation`) — which capped the shrinkage
  at ±5 minutes but would have refused *every* genuinely old record under
  delay-tolerant carriage — is superseded by the admission clock (ADR-0022;
  see "Tampering / Repudiation — the admission clock" above). Both windows now
  run from the confirmation's **admission time** (`admitted_at(confirmation) +
  window`), the admitting station's own clock reading when it appended the
  confirmation, not from any party-asserted field. `confirmed_at` carries no
  window weight at all, so backdating it moves nothing: `find_eligible` and
  `raise_dispute` read admission metadata (`AdmissionTimes`), and a
  confirmation carried offline for days serves its *full* 24/48-hour window
  from arrival. `confirmed_at` survives only as plausibility-bounded testimony
  — refused only if dated into the future beyond skew (`Error::FutureDated`)
  or if it predates its own proposal (`Error::InconsistentTimestamp`);
  arbitrarily old is legal, because old means carried.
- *Residual risk:* the receiver's `confirmed_at` is still shown to human
  readers (transaction history, receipts) and may be a lie — a late confirmer
  can stamp any non-future, internally consistent value. It decides nothing
  zero-sum, but a UI that presented it as "when the community learned of this"
  would mislead; displays that need an authoritative instant should prefer the
  admission time (`settle_by` is derived from it until the payment settles,
  and is then the settlement record's time) or the station-signed settlement
  record. Before a yes, the member's list gives only the window's length, which
  is the station's setting and an estimate until the yes is admitted. The window-integrity residual is now the station-clock
  trust root recorded in the admission-clock section above, not a per-member
  timestamp attack.
- *Resolution-layer re-anchoring (was a follow-up owed; now closed):* the
  re-anchoring above covers the *ledger's* settlement and dispute-open windows
  (`rrn-ledger`); the dispute *resolution* layer (`rrn-dispute`) is now anchored
  the same way. `disputed_info` (`sortition.rs`) sources `DisputedInfo.opened_at`
  from the snapshot's `AdmissionTimes.dispute_admitted_at` — the station's
  admission time for the dispute entry — never from the raiser's signed
  `opened_at`, which becomes testimony only (ADR-0022 §5). Jury sortition
  (`eligible_pool`/`tier2_stake_centi` at `at_time = opened_at`) and the
  resolution/vote windows (`resolution.rs` `[opened_at, opened_at + window]`)
  therefore key on admitted time, as do the station's live dispute views
  (`dispute_view.rs`), which now call `disputed_info` rather than reconstructing
  it from the party field. A raiser can no longer backdate `opened_at` to grind
  the historical reputation snapshot the jury is drawn from, or shift the ballot
  window — the ADR-0022 §5 forbidden pattern. A `Disputed` state whose admission
  metadata is absent (a corrupt or partially-replayed log) is a hard error
  (`Error::MissingAdmission`), never a silent fall-back to the party value.
  The **escalation sub-path is anchored the same way**: an `EscalationRecord`'s
  own signed `opened_at` no longer enters any arithmetic. `escalation_of` returns
  the record paired with its log entry's admission time (`created_at`), and
  applicability (`escalation_applies`), the sub-window (`escalation_close`), the
  electorate snapshot (`escalation_electorate`), and the ballot-counting window
  (`count_escalation`) all key on that admitted instant — at open time this is the
  `now` the record is appended at, so the two coincide. An initiator therefore
  cannot backdate an escalation to grind the electorate snapshot or move the vote
  window either. Regression coverage:
  `jury.rs::party_opened_at_is_ignored_for_the_pool_and_window` (dispute pool and
  window, signed `opened_at` diverging in both directions) and
  `jury.rs::escalation_opened_at_is_ignored_for_the_window_and_electorate` (a
  backdated escalation whose ballot lands outside the lie's window but inside the
  admitted one still counts). **Verdicts and ballots are anchored the same
  way.** A juror verdict and an escalation ballot count, seat, and time a ruling
  by their log entry's admission time; the signed `cast_at` is testimony, refused
  only when future-dated beyond `CLOCK_SKEW_TOLERANCE_SECS`. A juror is judged by
  admission too: once the jury has its three rulings, a verdict dated before them
  is still refused, and the appeal window runs from the majority verdict's
  admission. Rulings are ordered by log position (ADR-0043). The write gates judge
  at the instant the log will stamp (the monotone clamp of ADR-0022 §6) and replay
  reads the stamped value, so a gated record counts identically on replay; a
  verdict or ballot put on the log without the gate is judged by the same rule
  (so a late one is inert), and
  `verdicts`/`escalation_ballots` count only entries after the dispute or
  escalation they answer, signed by the juror or voter they name.
  `escalation_of` applies the same two rules (after the dispute's admission
  seq, signed by the named initiator), and `dispute_responses` counts a response
  only when its signer is the named responder, so a forged record on a log copy
  can no longer put an escalation or words in a party's name, or hold the
  escalation slot with an entry from before the dispute (regression
  coverage: `jury.rs::an_escalation_signed_by_someone_other_than_the_named_initiator_is_ignored`,
  `jury.rs::an_escalation_entry_before_the_dispute_does_not_count`, and the
  `rrn-ledger` unit test
  `engine::tests::a_response_signed_by_someone_other_than_the_named_responder_is_ignored`).
  *Residual:* `escalation_of` checks the signer against the named initiator but
  not that the initiator is a party. The writer's `open_escalation` refuses a
  non-party initiator, but on a log copy a hostile peer fed to a replica, a
  stranger's self-signed escalation still holds the slot there, and that
  copy's view refuses the real party's escalation (`AlreadyEscalated`).
  `decide` ignores a non-party initiator, so the jury path still runs.
  The equivocation ballot carries the same future-dating bound and the
  round-window bound. Regression coverage:
  `jury.rs::a_late_juror_cannot_backdate_a_verdict_ahead_of_the_jury`,
  `a_raw_appended_backdated_verdict_is_inert_on_replay`,
  `jurors_cannot_backdate_a_ruling_to_erase_the_appeal_window`,
  `a_late_voter_cannot_backdate_an_escalation_ballot`,
  `a_future_dated_verdict_is_refused_and_an_old_one_is_admitted`,
  `a_verdict_entry_before_the_dispute_does_not_count`, and
  `equivocation.rs::a_future_dated_equivocation_ballot_is_refused`,
  `a_ballot_admitted_after_the_round_closed_is_refused`,
  `a_late_ballot_already_on_the_log_is_inert_on_replay`,
  `a_ballot_at_the_close_is_refused_and_one_a_second_before_counts`,
  `the_round_close_is_judged_at_the_admission_instant`,
  `a_raw_ballot_at_the_close_is_inert_and_one_a_second_before_counts`, and
  `late_ballots_in_a_reseated_round_are_refused`. Beyond the
  *time* anchor, the *membership*
  computations are now **prefix-bounded at the anchoring admission seq**: the jury
  pool, its ties to the parties, and every draw weight are computed over the
  log prefix ending at the dispute entry's seq; the escalation electorate over the
  escalation entry's seq; and each equivocation round's pool and re-seat
  eligibility over that round's own anchoring seq (`eligible_pool`/
  `escalation_electorate`/`reseat_eligible` on `grace_electorate_asof` +
  `tier2_stake_centi_asof`, the position-bounded reputation forms). A vouch or
  settlement admitted *after* a round opened — however old the `issued_at`/
  `settled_at` it back-dates to (ADR-0022 §3 makes such testimony legal) — can no
  longer pack a pool, move a candidate down the calling order, or shift a weight
  (ADR-0022 §5),
  closing the back-dated-evidence packing vector for the jury draw, the
  escalation vote, and the equivocation re-seat that the governance path had
  already closed. The residual is now the same station-clock trust
  root as the settlement windows above, not a per-member timestamp attack; verdict
  determinism holds because the sole-writer station (ADR-0020) computes the draw
  and the escalation tally from its own local admission metadata and enacts the
  outcome through station-signed settlement/cancellation records.

#### Elevation of privilege — unbounded debt (ADR-0018)

- *Threat:* mutual credit runs on negative balances, so without a bound a
  member can accept value until arbitrarily negative and stop participating —
  a walk-away subsidy paid by everyone holding the positive balances their
  spending created. The settlement window compounds it: many proposals can be
  stacked inside one window against a balance none of them has touched yet.
- *Mitigation:* the **debt floor** (`rrn-ledger::credit`, default −20 Commons,
  `[credit] debt_floor_centi`). The engine refuses any debit whose signer
  would be committed below the floor, evaluated against the *committed
  position*: settled balance — derived from the log, counting contract
  charges against the buyer and contract income toward the provider
  (ADR-0018 Clarification (2026-10-12) point 1) — minus every pending
  (`Proposed`/`Confirmed`/`Disputed`) debit they already signed. Enforcement
  follows the debtor's signature — proposal time for a sender, confirmation
  time for a payment request's receiver — and pending inflows never add
  headroom. An unconfirmed proposal past its expiry (plus clock-skew
  tolerance) stops counting: the engine refuses its confirmation by the
  station's own clock past that boundary, so a counterparty who ignores a
  proposal cannot permanently consume the sender's headroom. A receiver's
  signed no (ADR-0057) releases it at once. `rrn wallet decline` signs one; the
  phone app does not yet.
- *Mitigation (shipped):* **contract charges are floor-checked** (ADR-0018
  Clarification (2026-10-12) point 2). A service contract is refused at
  signing, at both doors (operator RPC and the paired-member channel), unless
  the buyer's committed position covers its first period. Before the sweep
  appends a period or an early-termination penalty it runs the same floor
  check against the debtor (the buyer, or the provider for a penalty the
  provider owes), counting the charges that sweep already appended. A charge
  that does not fit is not appended; it is retried on later sweeps while due,
  and the contract views report the contract `in_arrears`.
- *Mitigation (shipped):* **a provider who ends an in-arrears contract owes no
  penalty** (ADR-0010 Clarification (2026-12-07)). If a period was due and
  uncharged when the provider's termination was admitted, counting only the
  charges before the termination's log position, the sweep never levies the
  provider's early-termination penalty. A buyer can no longer spend down their
  own headroom so that the provider must serve for free or pay that buyer to
  leave. The overdue periods are still charged once the buyer has headroom.
  Both termination doors charge the contract's due periods before they append
  a provider's termination, without the per-sweep cap and at the termination's
  admission instant, so what reads as arrears is a period the buyer's floor
  refused, never one the sweep had yet to reach. A provider cannot time a
  termination between a period boundary and the next sweep to keep the penalty
  from a buyer who could pay. A ledger that cannot be derived, or a charge the
  log refuses, refuses the termination instead of waiving the penalty.
- *Residual risk:* arrears is judged when the termination is admitted, not
  when it is signed (ADR-0022). A provider who signs a termination while the
  buyer is at the floor may still owe the penalty if the buyer regains headroom
  before the termination is admitted, so a client cannot promise the waiver at
  signing. The door charges at the termination's admission instant, which the
  log never places before its previous entry (ADR-0022 §6). A read replica
  reports every provider termination as `penalty_waived`, because it counts none of the writer's charges; only the
  writer's view is authoritative. Contract terms are now bounded
  — at most 366 periods, each in 1..=49.99 Commons, so under the Tier-3 floor,
  and at most 24 period charges per contract per sweep (see
  [Recurring contracts and the charge sweep](#recurring-contracts-and-the-charge-sweep)).
  The floor is per-station
  config until a governance surface exists, so an operator can weaken it. What
  a community does about a *departed* member's bounded debt remains a
  governance question the floor caps but does not answer.

#### Enrollment — who may go into debt (ADR-0038)

The debt floor bounded debt per *key*, and keys cost nothing to make: the
delay-tolerant door admitted a self-consistent debit from any key, so a person
could mint credit by generating throwaway keys, each taken to the floor
(RRN-A-016). Enrollment binds the floor to a person.

- *Asset:* the walk-away bound ADR-0018 sets — at most one floor's worth of
  unrecoverable debt per person, not per key.
- *The record:* `rrn.member.enrollment` (`rrn-ledger::enrollment`), station-signed,
  with `member`, `action` (`enroll`/`revoke`/`retire`), `fake` (present only when
  the operator states that a revoked key is not a real, separate person), `basis` (`founder`/`pairing`/
  `operator`) and a `recorded_at`, which standing reads as a scoring instant (ADR-0050). The writer appends it at an
  in-person ceremony: at `pair_confirm` (before the paired list is written), at
  `station enroll <address>`, and for the root founder charter's founders in the
  same `LogBatch` as the append at which that charter first clears its threshold.
  An idempotent startup backfill enrolls the founders and paired addresses a log
  written before enrollment never recorded. Only `station enroll <address>
  --retire-key` and `--revoke-fake` end an enrollment; unpairing does not.
  Canonical fixture:
  `crates/rrn-ledger/tests/fixtures/cross_platform_enrollment.json`.
- *The pin:* replay derives the enrolled set from these records alone, in log
  order, and counts a record only when its envelope signer is the community
  station key; any other signer, or a malformed record (an ending whose basis is
  not `operator`, or `fake` on anything but a revocation), is skipped — never a halt. The station's own identity is
  enrolled at every position by derivation and never has a record. A replica,
  deriving under its own key, reads the enrolled set as empty (the same
  loud-failure residual as every station-signed kind until ADR-0035 lineage
  pinning lands).
- *The floor rule:* in `Engine::check_debt_floor` only — the one check every debit
  door (proposal, payment-request confirmation, certificate issuance) already
  calls, so every carrier gets it by construction. An identity enrolled at the
  admission position runs the configured floor and its breach is
  `DebtFloorExceeded`; any other key's floor is
  `max(UNENROLLED_FLOOR_CENTI, debt_floor_centi)` with
  `UNENROLLED_FLOOR_CENTI = 0` a protocol constant, and its breach is
  `NotEnrolled` (receipt slug `not-enrolled`). A cert-backed spend still skips
  the floor (ADR-0021 §4), so a revoked member's outstanding certificate is
  honored.
- *The doors:* DTN ingest over every carrier, the paired channel and the operator
  socket all reach the engine. The only door-level checks are for the two binding
  kinds: an `rrn.net.binding` or `rrn.net.sms_binding` from a key that is not
  enrolled is refused `not-enrolled` (routing-directory pollution, no credit). An
  `rrn.member.enrollment` is never carried: a bundle carrying one is refused
  `unroutable-kind`.
- *What an unenrolled key can do:* receive; spend what it holds, including
  confirming a payment request within it; raise and answer disputes on its own
  transactions; return a certificate, and request one only against positive
  settled headroom. It cannot go below zero or land a binding. One whose
  enrollment was ended also gets no new listing, inquiry, yes or contract
  (below).
- *Self-payments:* a proposal whose sender is its receiver is refused at the
  engine front door (`Error::SelfPayment`, receipt slug `rejected`, ADR-0038
  §7), on every door. One already on a log settles as before, with zero net
  effect, and earns no standing for anyone.
- *Residual:* the operator is the enrollment authority and can enroll one person
  twice — two keys double that person's walk-away exposure; the only control is
  social (every enrollment is on the log, listed by `station enroll --list`).
- *Residual:* a replaced key's debt stays on the old key — a member who lost a
  phone with no recovery has the old key retired and the new one enrolled; the
  old debt is ADR-0018's exit-with-debt residual, now bounded per person.
- *Mitigation (shipped):* the recurring contract charge is floor-checked
  against its debtor before the sweep appends it (ADR-0018 Clarification
  (2026-10-12) point 2), so a revoked member's floor of zero holds for contract
  charges too: a charge that would take them below zero is held back.

#### Ending an enrollment (ADR-0049)

- *Assets:* the vote and jury seat of members somebody else vouched for, and the
  community's ability to remove a fake.
- *Denial of service — one ended key removes other people's votes.* A
  revocation voids every vouch the key took part in. Used on an honest member
  who lost a phone it could unseat most of a young community. *Mitigation:*
  `--retire-key` voids no vouch; neither ending is the default; both show who
  would lose their place and ask. *Residual:* the operator can still revoke
  anyone, and an operator running altered software need not show anything. The
  record is on the log.
- *Elevation of privilege — a thief vouches before the operator acts.* Whoever
  holds the phone signs as the member until it is unpaired, and a retirement
  keeps those vouches. *Mitigation:* the runbook says to unpair first, and a
  vouch is accepted only from a paired device; the command lists the last 30
  days of vouches. *Residual:* the operator can miss one, and voiding it means
  revoking the key, which voids every vouch it gave.
- *Elevation of privilege — ten fakes brought in by one member.* One member
  whose vouch anchors can, with in-person enrollments and seven weeks of trade
  among the fakes, turn a nine-member electorate into nineteen with ten fakes.
  Members get no notice. *Mitigation:* `station enroll --list` shows who is
  established and whose vouch anchors them; `--revoke-fake` on each fake ends
  them, and on the voucher it takes everyone they brought in. Each fake costs
  its voucher (ADR-0051), so ten of them leave the voucher no attestation
  accuracy. *Residual:* the operator is the only one who can see this list or
  remove a fake, nothing raises it unasked, and an operator who takes part in it
  is not stopped.
- *Elevation of privilege — removed people still vote.* Electorates are fixed
  when a proposal opens (ADR-0022), so a fake revoked while a vote runs keeps
  its ballot, and one not yet cast can still be carried in. The same holds for
  an open escalation vote, and for a stolen key after either ending. A dispute
  already open keeps its calling order (ADR-0043), so an ended key can still be
  called to its jury. An emergency's electorate is pinned at activation
  (ADR-0023 §3c), so a key in it votes on emergency proposals opened after it
  was ended. *Mitigation:* the preview lists the open proposals and says when an
  emergency leaves the key a vote; the runbook tells organizers what to do.
  *Residual:* accepted. Dropping voters mid-vote would let the operator change a
  result by removing people.
- *Elevation of privilege — a founder's ended key keeps its seat.* While fewer
  than 3 members are established, a charter founder stays in the electorate and
  jury pool after either ending (ADR-0038 §12), so a stolen founder phone can
  still vote on new proposals by a carried record. *Mitigation:* the preview
  says so. *Residual:* accepted until grace ends; removing a founding seat would
  be a lever for the operator over the founding electorate.
- *Elevation of privilege — an ended key is let back in by a routine pairing.*
  Pairing and `station enroll` enroll whatever key they are given, and a thief
  holding a stolen key can ask to pair it. *Mitigation:* both say how and when
  the key was ended and ask, and the writer refuses either without that
  agreement (`enroll_again`). A pairing for money only (below) needs no such
  agreement, because it enrolls nothing. *Residual:* the operator can say yes. A
  replica cannot tell, and pairs such a key to browse.
- *Spoofing — a holder of a stolen copy asks to be paid out.* A retired key can
  be paired for its money only, so that its owner, having rebuilt it, can move
  what it holds. The station cannot tell the owner's copy from a thief's.
  *Mitigation:* the operator must ask for it by name, the command says to do it
  only for a person they know as the key's owner, and it asks again.
  *Residual:* an operator who is fooled, or takes part, lets that holder read
  the key's balance and payments and pay the balance out over the channel. A
  holder could already pay it out by paper or radio (ADR-0049 §6). The operator
  gains no power to move money: only a holder of the key signs.
- *Elevation of privilege — a money-only pairing does more than pay out.*
  *Mitigation:* the channel serves it a fixed list (own balance, payments, next
  number, receipts, and sending a payment of its own), refusing every other
  method, one added later too; a delivery it presents is judged record by record
  in the same way; a certificate it still holds is not spent through it, so it
  goes no lower than zero; vouches are left out of its push feed; and it is
  served only while the key is retired. *Residual:* every copy of the key shares
  the one pairing until the operator unpairs it. Records carried by paper,
  bundle or radio are judged as before.
- *Tampering — an older build reads the paired list.* *Mitigation:* money-only
  pairings are kept in a list of their own in `paired_mobiles.json`, which an
  older build ignores, so it serves them nothing; if it saves the file, the
  pairing is gone.
- *Elevation of privilege — a restore turns a money-only pairing into a full
  one.* A backup from before the retirement pairs the key in full.
  *Mitigation:* the restore review marks it, as it marks a retirement or a fake
  revocation the backup lacks, and members are held out until the operator
  confirms. *Residual:* the operator can confirm without acting, and a review
  reads only the files the restore replaced.
- *Elevation of privilege — an ended key goes on trading.* Its listings stayed
  on offer for good, and whoever held it could publish, say yes and be signed up
  to. *Mitigation:* the station's views read the ending, so browse, search,
  matches and the listing page show nothing of it on offer, and it admits no new
  listing, update, inquiry, yes or contract with an ended key on either side.
  The preview names the listings, the members with a payment to it still
  waiting, and the other parties of its running contracts. *Residual:* payments
  are unchanged: an ended key can still be paid, and whoever holds it can still
  confirm a waiting payment, by paper too. A running contract charges until a
  party ends it. A replica reads nobody as ended and shows the listings.
- *Information disclosure — others learn that a membership ended.* A member with
  one of its listings or an inquiry with it sees the listing closed by the
  station, or is refused `station.member_ended`. *Mitigation:* the refusal says
  neither which side it means nor how the key ended. *Residual:* accepted. A
  refusal leaves no record, so nobody sees that it was tried.
- *Tampering — two records alike.* A replica and a history verifier hold
  byte-identical entries once, so a key enrolled, ended and enrolled again
  within one second read as still ended there. *Mitigation:* no two records of a
  key carry the same `recorded_at`.
- *Tampering — an older station reads the log.* It cannot decode `retire`, skips
  the record and treats the key as enrolled, with credit and a vote. It never
  reads it as another ending. *Residual:* a build refuses a database that
  records a schema version it does not have (see Storage), but this record came
  with no new version, so an older build still runs over it.

#### Vouching for a fake (ADR-0051)

When the operator ends an enrollment as a fake, every member who vouched for the
key loses what one upheld dispute costs, and what the vouches earned. It is
lifted if the same key is enrolled again.

- *Assets:* the standing of members who vouched, and with it their vote, their
  jury seat, their Tier-2 confirmations and the vouches they have waiting.
- *Denial of service — the operator takes standing from members.* One person,
  alone, can declare any enrolled key a fake and so cost everyone who vouched for
  it. In a young community most members have vouched for most others, so one
  record can take the vote from several members and founders, usually for a week
  or two, and drop the community back under its founders. A proposal or an
  escalation vote opened meanwhile fixes its voters without them, and a jury
  drawn meanwhile leaves them out. *Mitigation:* neither ending is the default;
  the command lists who will lose standing and who will stop being established,
  and asks; only the direct voucher pays, once for each fake. The record is on
  the log. *Residual:* accepted. The operator need not be right, and an operator
  running altered software need not show anything.
- *Denial of service — a member asks to be declared a fake.* A member collects
  vouches, then says they were never a real, separate person, and their vouchers
  pay. *Mitigation:* a request changes nothing by itself. The runbook says a
  member who wants to leave is retired, which costs nobody, and that
  `--revoke-fake` states what the operator believes. *Residual:* accepted. An
  operator who takes the member's word charges their vouchers, and can lift it.
- *Elevation of privilege — a thief vouches with a stolen phone.* The vouch is
  signed by the member's key, so if its subject is later ended as a fake the
  member pays, retired key or not. *Mitigation:* the runbook says to unpair
  first. *Residual:* the operator can only lift it by enrolling the fake again.
- *Repudiation.* *What the log shows:* a station-signed enrollment record, action
  `revoke`, `fake: true`, with its time. It names the key, gives no reason and no
  evidence, and does not name the vouchers, who follow from the vouch records.
- *What members can do:* ask the operator, who can enroll the key again; that
  ends the cost, and the voided vouches have to be given afresh. There is no
  appeal in the protocol, no jury and no vote on it, and no member is told that
  they were charged. Anything more is between the community and whoever runs its
  station.

#### Elevation of privilege — offline overspend and reserved headroom (ADR-0021)

Headroom certificates (`rrn-ledger::escrow`) extend the debt floor to survive a
partition: a member reserves capacity to commit *while connected*, so a later
cert-backed spend can be admitted under partition without a fresh floor check.
Three pieces, all shipped: issuance, return, and the reservation arithmetic;
the cert-backed spend itself — a `TransactionProposal` carrying an additive
`cert_id` (`rrn-ledger::transaction`), admitted against the escrow; and the
equivocation consequences and jury path (ADR-0021 §5, ADR-0025 — the next two
subsections). The record kinds are `rrn.credit.cert_request`,
`rrn.credit.certificate`, and `rrn.credit.cert_return`, with cross-platform
fixtures in `tests/fixtures/cross_platform_certificates.json`.

- *Threat: a certificate reserving headroom the member does not have.* A member
  requests certificates whose caps jointly exceed their floor headroom, so the
  escrow promises spending the floor should forbid.
- *Mitigation:* issuance is an ordinary front-door debit against the committed
  position. `committed_debits_centi` counts every *outstanding* certificate's
  remaining cap for its member exactly as a pending signed debit, so a request
  whose cap would take the projected position below the floor is refused — stacked
  requests can no more breach the floor than stacked proposals can. The
  per-member cap on certificates that still reserve headroom, returned or not
  (`cert_max_outstanding`, default 4), and the
  per-certificate cap (`cert_max_cap_centi`, default 10 Commons) bound both idle
  escrow and the honest-receiver worst-case incident exposure.
- *Threat: reserved headroom that never releases (a self-inflicted denial of
  credit, or a lever to strand headroom forever).* An expired or returned
  certificate keeps its cap reserved, permanently shrinking the member's credit.
- *Mitigation:* the reservation releases the instant a spend against the
  certificate could no longer be admitted — `escrow::spend_admissible_until`
  (`expires_at` + DTN delivery grace + clock-skew tolerance), the **single shared
  boundary** the admission check (`check_cert_backed`) also enforces. Deriving both from one
  function is the coupling that prevents over-reservation (headroom held after
  spends are refused) and under-reservation (a spend admitted after the headroom
  released, which could breach the floor); a dedicated boundary test asserts they
  coincide one second either side. An early `CertificateReturn` declares what was
  spent (`spent_centi`, ADR-0040 §1): `cap − declared` releases at once and
  `declared − consumed` stays reserved to the same boundary, so the two sum to the
  reservation the certificate held. A return without a declaration releases
  nothing early. Because expiry is judged by the *admission clock* (ADR-0022),
  a member cannot backdate their way past the boundary.
- *Threat: forging or replaying a request/certificate/return.* Requesting or
  returning a certificate as another member; replaying a request to consume its
  headroom twice; a stranger's gossiped return releasing someone's escrow.
- *Mitigation:* every record is a `SignedPayload`; the engine checks
  `member == signer` on requests and returns, and replay re-checks that a return's
  member is the certificate's member before honoring it. Requests share the
  member's monotonic ordinary-proposal nonce sequence, so a replayed request is a
  duplicate nonce and refused. A certificate is station-signed and content-addressed, and
  replay rejects a certificate whose request is not already on the log
  (`Error::Invalid`) — a certificate without provable member consent cannot
  reserve headroom.
- *Residual risk:* the two log appends at issuance (request then certificate) are
  not atomic. A crash between them leaves a dangling request, which reserves
  nothing and is harmless — the member simply requests again (the ADR-0005
  settlement-crash-window discipline). The certificate cap default is per-station
  config until governance can tune it, so an operator can raise a community's
  offline exposure up to the Tier-2 ceiling the station enforces. Deliberate,
  *bounded* offline overspend — burning standing to double-commit one
  certificate's cap — is not preventable without connectivity; it is
  provable equivocation and a reputation event (see "Provable equivocation"
  below), and the cap bounds the exposure. The receiver's offline verification
  does not see the spender's earlier spends (ADR-0021); the cap still bounds the
  damage.
- *Threat: the floor-bypass carve-out admitting an unbacked debit.* A
  cert-backed spend is admitted **without a fresh debt-floor check** — the single
  deliberate floor bypass in the codebase (`Engine::submit_proposal`, guarded
  loudly with the ADR-0021 §4 reference). A forged or mismatched `cert_id`, or a
  spend larger than the reserved cap, would let a debit slip past the floor the
  escrow was supposed to have paid for.
- *Mitigation:* the bypass is gated on a closed set of checks, all against the
  signed certificate on the log, before the floor check is skipped:
  (1) the proposal is a positive-amount spend — a payment request (which debits
  the *receiver*) cannot ride an escrow (`CertificateMisuse`); (2) the proposal's
  sender holds the certificate (`UnknownCertificate`, whether nobody holds it or
  another member does); (3) `now` is at or before the shared
  `spend_admissible_until` boundary (`CertificateExpired`); (4) the spend fits
  within `cap − consumed` (`CertificateOverspent`) and, once the certificate is
  returned, within `declared − consumed` (`CertificateReturnExceeded`, ADR-0040
  §3), each carrying its amounts structurally for the equivocation evidence, never
  string-matched; and (5) the certificate has admitted fewer than
  `MAX_CERT_BACKED_SPENDS` spends. Such a spend is outside the nonce sequence
  (ADR-0040 §5, ADR-0041) and skips the proposal's own expiry, which the
  certificate's window replaces (ADR-0040 §6).
  Every *other* proposal check (signature, sender match, memo, tier, inverted or
  future-dated window, duplicate) still applies unchanged, so DTN is not a bypass
  of any of them. The ADR-0021 §6 floor invariant — after every admitted operation, every
  member's `settled − committed ≥ floor` (and hence `settled ≥ floor`) — is
  asserted by a seeded proptest over arbitrary interleavings of issuance, plain and
  cert-backed spends (at any nonce and with short expiries), confirmations,
  cancellations, returns with any declaration, and settlement sweeps. The same
  proptest checks that an admitted return's release plus its residual equals the
  reservation before it, and that no certificate admits past its cap or
  declaration.
- *Threat: the spender voids a spend the receiver already accepted (RRN-A-019).*
  The receiver delivered goods against a spend that verified offline; the spender
  then makes the station refuse it with an ordinary refusal and no record, by
  returning the certificate first, by burning the spend's nonce with another
  record, or by signing a future `proposed_at` or a short `expires_at`.
- *Mitigation (ADR-0040):* (1) **return** — a return declares what was spent;
  spends within the declaration are admitted after it, and a spend past it is
  refused `cert-returned` and recorded as `cert-return` equivocation. A return
  without a declaration holds the whole cap, so omitting it gains nothing.
  `rrn wallet cert return` declares its signed total, or the cap when its history
  is unknown (imported, restored or moved), so an honest copy never under-declares.
  (2) **nonce** — a cert-backed spend that passes the certificate checks skips
  nonce ordering and records no nonce (ADR-0041), so whoever delivers it first
  cannot make the sender's earlier ordinary proposals stale. Ordinary proposals
  and certificate requests keep the rule. Uniqueness, the cap and
  `MAX_CERT_BACKED_SPENDS` bound replay. A cert-backed spend does not cancel a
  refused ordinary proposal, which a courier can deliver until it expires, so
  `rrn wallet` keeps each refused payment until the station shows it dead or
  admitted: an ordinary proposal, a cert-backed spend (which also stays pending
  and is carried again) or the confirmation of a payment request. Meanwhile it
  signs that receiver only what the station can never admit as well: after an
  ordinary proposal, an ordinary one with the same number; after a confirmation,
  a confirmation of the same request; after a cert-backed spend, nothing
  (ADR-0041 decision 3 and its Clarification; an exhaustive search,
  `refused::search`, finds no order that pays a bill twice, and finds one with
  each guard off). One the station turns out to hold stays listed, blocking
  nothing, until it is confirmed or paid nothing and its outbox row is gone. A
  courier that provokes `bad-signature` by wrapping the record badly does not
  lift the block. *Residual:* the record is the wallet's: a lost
  or copied wallet, a backup taken before the latest payment to that receiver,
  and a second payment signed while the first still shows as pending are not
  covered, nor is a payment request confirmed and abandoned before any answer.
  *Residual:* a station clock
  far behind, or a station restored from an older backup, can admit a payment
  the wallet was told was dead. *Residual:* upgrading to this rule can lower a
  member's next nonce and revive refused payments that have not expired; the
  upgrade steps in ADR-0041 prevent it. (3) **window** — such a spend's
  proposal, its confirmation and the floor's release of it while `Proposed` read
  `spend_admissible_until`, not `expires_at + skew`; a future-dated or inverted
  window is still refused, and the receiver's offline check now refuses both
  (see the `rrn-mobile-ffi` section). All tested
  (`cert_backed_spends`, the station's `cert-return` recording tests,
  `wallet_e2e::returning_a_history_unknown_certificate_declares_the_cap`).
- *Residual risk:* a return without a declaration on an existing log now holds
  the remaining cap until the boundary on replay, so a member who returned one
  before ADR-0040 has less headroom for up to the validity plus grace. If that
  member spent the headroom the legacy return freed, the replayed position sits
  past the floor and further spends against the certificate still admit up to
  its cap: the floor invariant does not hold for such a log. The same holds for
  a cert-backed spend still unconfirmed past its own `expires_at` on a
  pre-ADR-0040 log: the older engine stopped counting it, and on replay it counts
  again and is confirmable until the boundary. ADR-0040 makes it an upgrade
  precondition that no certificate with a pre-upgrade return or a
  still-unconfirmed pre-upgrade cert-backed spend is inside its
  `spend_admissible_until`, or that the community starts on a fresh log. A
  cert-backed proposal signed to expire after `spend_admissible_until` can no
  longer be confirmed after that boundary; `rrn wallet pay` signs one only when
  `--expires-in` exceeds the certificate's validity plus the delivery grace.
- *Residual:* two copies of one wallet home that the wallet has not detected as
  copies can convict their member under `cert-return`: one returns the
  certificate declaring its own spends, the other then spends against it. One
  wallet never does this, since it refuses to spend against a certificate it
  returned and records each spend and the return in the transaction that
  appends them to the outbox (ADR-0040 §7). In the other order, the other
  copy's admitted spends pass the declaration and the station keeps refusing
  the return (`rejected`). The wallet marks the certificate returned when it
  appends the return, not when it is admitted, so that home can then neither
  spend against the certificate nor return it again; the remaining cap
  releases at `spend_admissible_until`.
- *Threat: withholding the spend.* A payer hands over a voucher and never
  delivers their own outbox.
- *Mitigation (ADR-0042):* `rrn wallet confirm --from` puts the payer's signed
  proposal in the receiver's outbox ahead of the confirmation, so the receiver
  delivers both. The station judges the proposal by its signer, so an overspend
  is recorded against the payer and never against the carrier, and someone else
  holding the voucher gains nothing: only the named receiver can confirm.
  The receiver's delivery is sealed to the station, so its couriers read none of
  it (ADR-0047); the voucher itself stays readable to whoever holds it.
  *Residual:* the payer's 24 or 48 hours to dispute run from the receiver's
  delivery, and can end while the payer is offline (accepted for the pilot).
  *Residual:* a receiver who uses the phone app, or a wallet from before
  ADR-0042, carries nothing, and is paid only when the payer delivers.
- *Threat: replenishment understating exposure.* If a cancelled cert-backed spend
  gave its allowance back, a spender could commit more than the cap across
  receivers who each saw a valid spend.
- *Mitigation:* consumption is **monotone** — a cert-backed spend its receiver
  refuses (ADR-0057) stops counting as a pending debit but its amount stays `consumed` (derive
  only ever adds; the cancellation path never subtracts). So the cap is never
  spendable beyond its total. The committed position still drops on
  the cancel (the pending debit is gone), so headroom is not double-charged; the
  sum of the pending cert-backed debit and the certificate's remaining reservation
  is invariant across admission and settlement (the proptest guards against
  double-counting).
- *Residual risk (hidden history):* the offline receiver's check sees one spend
  and its certificate; a holder may have used the certificate already, up to the
  cap, and the receiver cannot tell. The cap bounds the damage
  per certificate, the overspend refusal + the equivocation evidence convict the
  equivocator, and the mobile FFI (`offline_spend_verify`) gives receivers a
  verification API. Replay tolerates a hostile log
  copy naming an unknown certificate by counting no consumption and logging a warn
  (replicas re-derive, never re-enforce — ADR-0018); a well-formed single-writer
  log cannot contain such a record, because the engine admits a cert-backed spend
  only against the signer's own outstanding certificate.

#### Provable equivocation (ADR-0021 §5)

Offline double-commitment cannot be *prevented* under a partition, only made
provable, attributable, and costly. When the station refuses a cert overspend or
a spend past a return, it appends a station-signed `EquivocationRecord`
(`rrn-ledger::escrow`) bundling the member-signed artifacts that jointly prove
the conflict. A verified record **zeroes both of the equivocator's live
reputation dimensions** (trade reliability and attestation accuracy — ADR-0009),
de-establishing them, opens a jury case, and disqualifies them from issuing new
certificates until overturned (ADR-0025; the jury path is the next subsection).
The record kinds are `rrn.credit.equivocation` and
`rrn.credit.equivocation_verdict` (fixture `cross_platform_equivocation.json`).

- *Threat: a malicious or buggy station fabricating an equivocation to destroy a
  member's standing.* A station appends an `EquivocationRecord` naming an honest
  member, or one whose evidence does not actually conflict.
- *Mitigation:* the record convicts no one on the station's word. `verify_evidence`
  re-checks **every embedded member signature** and re-derives the conflict from
  the record itself — for cert-overspend, that the member signed distinct
  cert-referenced spends whose amounts sum past the cap (read from the certificate
  on the same log); for cert-return (ADR-0040 §3), that exactly one item is the
  member's return of the named certificate carrying `spent_centi` and the member's
  distinct spends against it sum past that declaration, with nothing read from the
  log. A station cannot forge
  member signatures, so it cannot manufacture the evidence. **Both reputation
  scoring and `LedgerSnapshot` derivation call `verify_evidence` on replay** and
  ignore any record that fails it, so a hostile or peer-gossiped log copy's bogus
  record produces no scoring consequence *and* cannot occupy the
  one-record-per-offence dedup slot (which would otherwise suppress the genuine
  record — a slot-poisoning evasion), nor surface through the counterparty accessor
  (all tested). The jury **overturn** verdict is the human backstop for the residual
  case a bug or a key compromise could still create; the evidence
  re-verification is the standing guard beneath it.
- *Threat: a peer-gossiped member-signed `Overturn` lifting a genuine penalty.*
  Once cross-station sync admits foreign records, a member could relay a self-signed
  `Overturn` to neutralize their own equivocation.
- *Mitigation:* not reachable today — the verdict kind is refused
  (`UnroutableKind`) on DTN and has no RPC surface, so only the station can append
  one — and both reputation (`overturned_equivocations`) and the snapshot honor
  an `Overturn` only when its envelope signer is the **community station key**: the scorer and `LedgerSnapshot::derive` are handed that key and gate
  `signer == station`, so a member's self-signed `Overturn` (even one relayed once
  cross-station sync admits foreign records) is inert.
- *Threat: evidence-size denial of service.* A record padded with many or huge
  evidence blobs bloats the log and every replica's replay.
- *Mitigation:* front-door caps — at most `MAX_EVIDENCE_ITEMS` (17) items, each at
  most `MAX_EVIDENCE_ITEM_BYTES` (64 KiB) — re-enforced inside `verify_evidence`,
  so an over-cap record verifies as false rather than being processed. The station
  builds cert-overspend evidence as a *minimal* proof (the refused spend plus the
  largest admitted spends that carry the sum past the cap) and **appends only a
  record that passes `verify_evidence`** — so an admitted spend bloated past the
  64 KiB item bound (e.g. via a large `memo`, which has no front-door length cap
  today) cannot produce a station-signed record no replica can verify, nor
  dead-lock the one-record-per-certificate dedup slot with such a record.
- *Residual risk (evasion, not exposure):* two count-bounded gaps let a
  *determined* equivocator avoid the reputation consequence (never the exposure —
  the spend is always refused, the cap always bounds the loss). (1) An overspend
  fragmented across more than `MAX_EVIDENCE_ITEMS − 1` admitted cert spends cannot
  be proven within the evidence-count cap, so no record is appended. (2) An
  admitted spend carrying an oversized `memo` cannot be embedded. Both are the DoS
  cap doing its job (a bounded record) at the cost of completeness. **Both gaps
  are now closed** by two front-door admission rules described in the jury
  subsection: the proposal `memo` is capped at `MAX_MEMO_BYTES`, and a
  certificate admits at most `MAX_CERT_BACKED_SPENDS` (15) spends
  (`CertBackedSpendLimit`), so every overspend or declaration breach stays
  provable in ≤ 17 items (the spends, the refused spend and, for `cert-return`,
  the return).
- *Threat: a remembered verdict answering for a different record.* Replay
  re-verifies the same records many times, so `verify_evidence` remembers its
  verdicts for the life of the process. If the memo's key left out an input the
  check reads, a forged record that matched a genuine one on the key would
  inherit the genuine record's pass.
- *Mitigation:* the key is the cap plus a Blake3 digest of every field the check
  reads: `member`, `basis`, `cert_id` with a presence tag, the item count, and
  each item's signer, signature, byte length, and bytes. It leaves out only
  `equivocation_id` and `recorded_at`, which the check never reads. The verdict
  is a pure function of the key, so a remembered verdict is the one a fresh
  check would return. This safety rests on the key covering every input, and
  tests pin it: every single-field edit of a verified record gets the fresh
  verdict, evidence split into items at different points gets a different
  digest, and removing any part of the key fails the suite except the item
  count, which is redundant because each item's fixed-width signer and signature
  and its byte length already delimit it. The memo holds at most 4,096 verdicts
  (a full memo replaces the entry at a slot the new key's digest picks), lives
  only in memory, and is never persisted. The DoS bounds are checked before
  hashing, so an over-cap record is refused without being hashed.
- *Threat: duplicate records amplifying one offence.* Repeated overspend attempts
  appending a record each time.
- *Mitigation:* one record per `(member, basis, certificate)` (the ADR-0025 §1
  case identity) — the snapshot indexes existing
  records and the station consults it
  before appending, so a repeated attempt is refused without a second record
  (tested). A refused spend is never admitted, so it also cannot re-enter via the
  log-dedup path.
- *Design note — the lapse default (ADR-0025).* The reputation penalty applies at
  **record verification**, not at verdict, so the status quo after a verified
  record is already "penalty applied." A jury case therefore has three
  log-derived terminal states — `Confirmed`, `Overturned` (penalty lifts), and
  `Lapsed` (window closed with no ruling, penalty stands and the case is
  re-seatable). A lapse leaving the penalty standing **is ADR-0014's fail-open with
  the status quo correctly identified, not an inversion of it**; it is recorded as
  `Lapsed`, never as a `Confirm` no juror signed, so any consequence heavier than
  the reputation penalty that the jury path later gains requires an affirmative
  `Confirmed`.
- *Design note — the jury path.* The sortition/panel/verdict machinery
  that *produces* an `EquivocationVerdictRecord` is the next
  subsection. **Compensating the stranded receiver** of a refused cert-backed
  spend remains out of scope (a governance question; ADR-0021 residual) — the
  receiver can *see* the proof (`equivocations_for_cert`), but making them whole is
  future work.

#### Who is called to judge a case (ADR-0014, ADR-0043)

A disputed payment and an equivocation case are judged by members called in a
drawn order. The jury is the first three rulings from those called, and two that
agree decide. **Assets:** that no party picks the jury; that both sides are heard
first; that a silent juror cannot stop a ruling.

- *Threat: a party writes the payment or the dispute until the draw suits them.*
- *Mitigation:* the seed covers a digest of the whole log through the case's
  opening, which a party who cannot read the log cannot compute.
- *Residual:* the operator, and anyone who hosts a read-replica, knows every
  earlier record and can still try wordings before sending one. So can anyone who
  can guess every record on a very small log. Only the station's database or its
  backup repeats a draw, since a replica stamps its own admission times. Do not
  host a replica with a member who trades.
- *Threat: a party vouches for the members it does not want, to move them out of
  the way.*
- *Mitigation:* a party's own vouch does not tie a founder or a member already
  established when it was admitted. It still ties an identity the party brought
  in, which is called after every member with no tie.
- *Residual:* a party who vouches for members before they are established still
  has them called after the others in its disputes. Vouching is free and
  one-sided and establishment takes at least 49 days, so a party can tie every
  newcomer but its friends in advance. A member who vouched for a party is called
  after the untied ones, whether the vouch was deliberate or long forgotten. A
  party's friends with no vouch between them are as likely to be called as anyone.
- *Threat: the jury rules before the other side has spoken.*
- *Mitigation:* nobody is called until the other side's response is admitted, or
  two days have passed.
- *Residual:* a party who never looks is judged without their words.
- *Threat: silent jurors run out the window.*
- *Mitigation:* three days without a ruling brings one more call, and the silent
  juror keeps the right to rule. A member tied to a party and a founder outside
  the electorate are reserves, not left out. The station's own identity is not a
  reserve: it has no jury seat after bootstrap grace (ADR-0038 §1).
- *Residual:* the first three rulings count, so a called juror who answers at
  once counts ahead of a slower one, and a party's friends who watch for the call
  have that edge. A late juror can also hold a ruling until just before day 14;
  the appeal then still has its two days. A pool with fewer than two willing
  members never rules: the case lapses on day 14 and the payment stands, with no
  community vote in its place. An operator who is a party and stops the station
  past that day gets the same.
- *Residual:* the parties are not told who has been called ("Who sees a case"),
  but in a small community they can guess, and can lean on whoever they guess.

#### Who sees a case (ADR-0044)

**Assets:** what a contested payment says about two members; each juror's ruling
while the case is open; the payments inside an equivocation's evidence.

- *Threat: information disclosure — a member with no part reads a dispute.*
- *Mitigation:* a dispute is shown to its two parties, to a juror from their call
  until the case closes, and to a voter while a community vote they may vote in is
  open. Once it has closed the `dispute` read answers the two parties alone
  (ADR-0048). To anyone else the `dispute` read, `signed_record` for the payment and the
  four dispute writes answer as for an unknown id, and the ledger answers "unknown
  transaction" to a confirmation, dispute or response signed by anyone but the two
  parties. The list of every dispute is on the operator's socket alone. One
  function decides the part a member has (`rrn-dispute::case`).
- *Residual:* the answer takes longer for a contested payment than for an unknown
  id, since the station draws the jury to learn the asker is not on it. A member
  who already holds the id can measure that.
- *Threat: a juror is swayed by how the others ruled, or a party leans on them.*
- *Mitigation:* while the jury is out a juror sees their own seat alone and the
  count is withheld. No member is sent another juror's name, before or after.
- *Residual:* after the ruling everyone with a role sees the count, and in a small
  community a unanimous one says how each ruled. The operator sees every ruling
  as it arrives.
- *Threat: a member tests a guess of how a juror ruled.* A ruling is the payment,
  the juror, one choice and a time in seconds, and a bundle answers `known` for a
  record the log holds. A party could sign guesses with their own key and carry
  hundreds at a time.
- *Mitigation:* `known` is answered only for the copy the log holds under the key
  that signed the carried record, which nobody but the juror can produce.
- *Threat: tampering — the station shows a juror words a party did not write.*
- *Mitigation:* the `dispute` reply carries each side's signed record, and
  `dispute_statement_open` checks its signature, payment and author.
- *Residual:* the phone app checks them from its next release; an app built
  before 2027-01-01 does not. The station can still withhold an answer.
- *Threat: tampering — a laptop member rules on a payment or words that are not
  the real ones.*
- *Mitigation:* `rrn wallet dispute show`, `rule` and `vote` check the payment
  against its id and its sender's signature, and show a statement only if it is
  signed by one of that payment's two members and names that payment. `rule` and
  `vote` show the case first and sign nothing if the payment cannot be checked.
  Every ruling, ballot and appeal is signed over the id the member typed.
  A case id the station lists is re-encoded from its bytes before it is printed
  in a command to run, and dropped if it is not a hash.
- *Residual:* the stage, the dates, the counts, the member's own seat and which
  statements are sent at all are the station's word, so it can leave one side's
  words out.
- *Threat: a conviction on evidence that does not prove it.*
- *Mitigation:* the accused, the members who were to be paid and the jurors of the
  current round read the record and check it on their own device, with
  `signed_record_open` on the phone or `rrn wallet equivocation show` and `rule`,
  which share one check; `rule` signs nothing until it has shown a checked proof
  of the very offence the case names, unless told to with `--without-proof`.
  Every replica of the scoring re-checks its signatures.
- *Threat: the accused writes what the juror reads.* They choose the words in a
  memo, and what a carried record calls itself.
- *Mitigation:* `rrn wallet` picks each sentence by what decoded, never by what a
  record calls itself, and shows their words quoted, on one line and cut short.
- *Residual:* every other member takes the station's word until a jury rules,
  including a member who asks for a new jury.

#### What waits for a member (ADR-0048)

`my_cases` lists the cases the signer has a part in, what each asks of them and
by when. A dispute's two parties also read it after it closes. **Assets:** that
a member is being asked to judge or vote; that a payment is contested.

- *Threat: information disclosure — the list tells more than the case would.*
- *Mitigation:* the signer is the authenticated member, and a card is built only
  from the part ADR-0044 already gives them. It holds an id, the kind, their
  role, the stage, their move and two dates, and for a closed case the outcome:
  no amount, name, member text or count. An equivocation card goes to the
  accused and the called jurors alone. A replica answers `read_replica`.
- *Residual:* a stage of `ruled` tells a juror that two others agree before they
  open the case, which `dispute` would tell them too. The operator's machine and
  a replica's can derive every card.
- *Threat: a stolen phone's background key reads the list.*
- *Mitigation:* the list says which cases, not what is in them.
- *Residual:* that key signs requests, so it can open each case the list names.
- *Threat: a closed case is read by someone whose part has ended.*
- *Mitigation:* after closing only the two parties are answered, with the result
  and the counts and never a juror's name, and a jury that never ruled shows no
  count. A juror or voter gets the answer for an unknown id.
- *Residual:* the parties can read it for as long as the station has its log.
- *Threat: denial of service — many members, or many cases, make the station
  work for each read.*
- *Mitigation:* every case is folded once for each log entry, so a further read
  filters what is already folded, except that a member who could appeal or ask
  the community has the electorate scored for them. Each jury's calling order is
  worked out once while the log only grows, and the sweep, the dispute reads and
  the write gates use the same one. A reply lists at most 50 cards, the ones
  asking for a move first, so a flood of disputes cannot push those out behind
  finished ones.
- *Threat: a party hides a case from its jurors behind many others.*
- *Mitigation:* `my_cases` takes a count to skip, so every card can be read
  (ADR-0048, clarification).
- *Residual:* a client has to ask for the further cards, and jurors still have
  that many to read.
- *Residual:* the first fold or sweep after a restart replays the log and passes
  over it again for each open case, so it grows with both. A sweep that finds
  many votes closed at once can replay it once for each. Reads have no rate
  limit.
- *Threat: a member is never told.*
- *Residual:* nothing is pushed. `rrn wallet` asks on `sync` and `dispute
  list`. The phone app asks from its next release and shows one notification,
  which depends on background sync that phones often stop; an app built before
  2027-01-01 does not ask.

#### What waits for a member in governance (ADR-0056)

`my_decisions` lists the proposals the signer can co-sign or vote on, the
requests for an emergency or to end one that they can sign, and every emergency
in force. **Assets:** that a member learns in time that their signature or vote
is wanted; who has and has not acted.

- *Threat: information disclosure — the list tells more than the screens would.*
- *Mitigation:* the signer is the authenticated member. A card holds a record id,
  its kind, the move and a date: no text, name or count. A move is listed only
  where the write door would take it from the signer, judged at the same log
  position. A replica answers `read_replica`.
- *Residual:* a card says that the signer has not yet acted, to the signer. The
  operator's machine can derive every member's list.
- *Threat: denial of service — members ask often.*
- *Mitigation:* a proposal whose vote has closed is passed over without scoring
  anyone, a member may hold only five open at once, and a reply lists at most 50
  cards.
- *Residual:* each read passes over the governance records, scores the
  electorate of every open proposal again, and replays every emergency that has
  taken force, so the cost grows with past emergencies even when nothing is
  open. Reads have no rate limit.
- *Threat: a member is never told.*
- *Residual:* nothing is pushed, and no app yet calls it.

#### Appealing a ruling to the community (ADR-0045)

The side a jury ruled against may put the ruling to the established members.
Where fewer than two can be called, either party may ask them instead, once two
can vote. **Assets:** that losing and then
appealing wins nothing by itself; that the losing side always has time to appeal;
that no payment moves while it can still be contested.

- *Threat: the side that lost appeals and counts on silence.*
- *Mitigation:* the ruling stands unless the votes against it outnumber those
  for it, number at least three (two where fewer than five can vote) and make up
  at least 30 % of those who can vote. A tie or no vote changes nothing.
- *Threat: a vote cast for the ruling completes a quorum that overturns it.*
- *Mitigation:* turnout is not counted, only votes against.
- *Threat: a late ruling leaves no time to appeal or vote.*
- *Mitigation:* two days to appeal from the ruling and five to vote from the
  appeal, whatever the day, and nothing is enacted until they have passed.
- *Threat: the side that won uses up the dispute's one vote before the side that
  lost can.*
- *Mitigation:* an appeal is taken only from the side the ruling went against.
- *Threat: the one appeal is spent while nobody could win it.*
- *Mitigation:* none is taken while fewer than two members can vote on it.
- *Residual:* a losing side in that position has no appeal, and the ruling
  stands unless two become able to vote within its two days.
- *Threat: a party uses up the dispute's one vote while nobody could win it.*
- *Mitigation:* the vote with no ruling behind it is not opened while fewer than
  two can vote, and may be asked again until day 14.
- *Residual:* until two can vote, neither side can end the dispute early, and the
  payment stays frozen until day 14.
- *Residual:* the side that wants the payment through can still open it once two
  can vote, before more become able to, and both must then vote to cancel.
- *Residual:* the phone app lists a vote for the member who could cast it from
  its next release; an app built before 2027-01-01 does not. Where most members
  have such an app, even a clearly wrong ruling is hard to overturn. Friends of a party who meet
  the count overturn a ruling if the others stay away: two of four voters, three
  of ten. A party who lost can hold the payment up to seven days from the
  ruling, five more than if they had not appealed. Everyone with a part in the
  dispute sees the running count of the vote. A station stopped through the
  appeal window gives nobody the chance to appeal. The vote with no ruling behind
  it needs two votes, so a community that could not seat a jury can usually not
  cancel the payment either.

#### Equivocation jury (ADR-0025)

A verified equivocation opens a sortition-jury case (`rrn-dispute::equivocation`)
that reuses the ADR-0014 pool and draw (ADR-0043) but has its own case
derivation, seed, ballot kind, and enactment. Jurors cast a member-signed
`EquivocationBallot` (`rrn.dispute.equivocation_ballot`); on a majority the station
appends the terminal, station-signed `EquivocationVerdictRecord`; a `Lapsed` case
is re-seatable by a member-signed `EquivocationReseat`
(`rrn.dispute.equivocation_reseat`). Two new signed record kinds, both with
distinct discriminators, canonical dCBOR, and cross-platform fixtures.

- *Threat: the accused grinds the draw for a friendly panel.* The equivocator
  authors the evidence (the spend set and its ordering), so
  seeding the draw from the record's content address would let them re-mine their
  second commitment until the seed draws sympathisers.
- *Mitigation:* the seed is `Blake3(case identity ‖ **digest of the log through
  the round's opening record** ‖ community anchor)` (ADR-0043). The accused can
  neither re-mine their evidence nor pad the log to a chosen position: the digest
  covers records they cannot read. *Residual:* the operator, or a friend hosting
  a read-replica, reads them all. A fully unforgeable draw would need
  station-held entropy or a VRF, out of scope here.
- *Threat: a juror or the accused forges the terminal ruling.* The station operator
  wallet is itself an eligible juror, so a shared record kind for ballots and the
  terminal ruling would let one station-signed ballot masquerade as the jury
  result — and a peer-relayed member-signed `Overturn` (once cross-station sync
  admits foreign records) could lift a member's own penalty.
- *Mitigation:* ballots are a **distinct kind** reputation never decodes, and both
  the reputation neutralization and the certificate-issuance gate honor only a
  terminal `EquivocationVerdictRecord` **signed by the community station key**
  (`overturned_equivocations` and the snapshot's `equivocation_verdict` both gate
  `signer == station`, the key threaded into the scorer and
  `LedgerSnapshot::derive`). The equivocation record itself is pinned to
  the same key, so the two agree for every genuine record; a member's self-signed
  "overturn" is inert (tested at the ledger and reputation layers). *Mitigated:* this is now a pin to the known community key, not a record-author
  gate, so the vector holds even once cross-station sync admits foreign records — a
  member who self-signs a genuine record of *their own* overspend to win the
  first-wins dedup is skipped at derivation (wrong signer), and a self-signed
  `Overturn` lifts nothing. The surviving cross-cutting residual is the read-replica
  one (a peer deriving under a different key sees no equivocations at all); see the
  `rrn-governance` residual list.
- *Threat: re-seat spam to retry the draw, or to keep a case open forever.* An
  established member repeatedly re-seating a lapsed case to grind for a friendly
  round.
- *Mitigation:* a re-seat is admitted only against a **genuinely lapsed** current
  round (window closed, no majority, no terminal), must open exactly the next
  round, and re-anchors the seed to *its own* admission seq — so each retry costs a
  full window and yields one seed the requester cannot choose, strictly weaker than
  the station's pre-existing coarse-timing influence ADR-0014 already accepts. A
  `Confirmed`/`Overturned` case is final and refuses further re-seats.
- *Threat: a late juror rules a lapsed case.* A called juror keeps the right to
  rule, and one called near the end of a round has days left when it closes.
- *Mitigation:* a ballot counts only when it is admitted before its round's window
  closes. The gate refuses a later ballot and replay ignores one already on the
  log, so a case that reads `Lapsed` stays lapsed until a re-seat.
- *Threat: an equivocator with little reputation to lose shrugs off the penalty and
  keeps issuing offline credit.* Zeroing two already-low dimensions barely bites a
  newcomer.
- *Mitigation:* a verified, un-overturned equivocation also **disqualifies the
  member from issuing new headroom certificates** (`submit_certificate_request` →
  `EquivocationBlocked`), a derived eligibility gate cleared only by an `Overturn`
  (tested). The anchoring cascade (zeroing a sole anchor de-establishes the
  identities they anchored) is the intended chain-of-trust cost, surfaced here.
- *Threat: an overspend too fragmented to prove within one evidence bundle.* A
  member splits a cap into hundreds of tiny within-cap spends so that a later
  overspend would need more admitted spends than `MAX_EVIDENCE_ITEMS` can carry, or
  pads a spend's `memo` past `MAX_EVIDENCE_ITEM_BYTES` so its admitted half cannot
  be embedded.
- *Mitigation (the jury path, step 9):* the ledger caps a proposal's `memo` at
  `MAX_MEMO_BYTES` (well under the evidence-item ceiling) and refuses a
  cert-backed spend past `MAX_CERT_BACKED_SPENDS` per certificate
  (`CertBackedSpendLimit`), reserving slots for the refused spend and a return
  (ADR-0040 §4) — so every breach stays provable in ≤ `MAX_EVIDENCE_ITEMS` items
  (both tested). These are admission-rule refinements under ADR-0021.
- *Known limitation:* Jurors cast ballots and members re-seat lapsed cases over
  the sealed channel (`submit_equivocation_ballot`, `submit_equivocation_reseat`)
  and the operator socket (`rrn dispute equivocation rule | reseat`); neither
  kind is routed over DTN. A ruling needs two ballots from called jurors, and
  the operator CLI casts only the station wallet's, when that wallet is called.
  Member wallets sign and submit their own ballots and re-seats over the sealed
  channel (`rrn wallet equivocation rule | reseat`). The phone app has a
  ballot screen, and from its next release it tells a called juror that the
  case waits. An app built before 2027-01-01 does not, and a case still lapses
  when fewer than two called jurors rule.
  The two channel writes bind the record's signer to the authenticated mobile
  before the gate runs, and the gates alone decide who was called, round and
  eligibility; the operator writes take `round` from the case's derived state.
  Any paired member can list cases and read who is accused, on what basis and
  where each stands, but of a jury only their own seat (ADR-0044). The evidence
  goes to the accused, the members who were to be paid and the current round's
  jurors alone. For a certificate it embeds the conflicting spends with their
  memos. An `outbox-fork` record written before ADR-0052 is on no case: nothing
  decodes it, so it is served to nobody, though it stays on the log and on every
  copy of it, with both entries it embeds.
- *Known limitation:* the per-`(member, certificate)` dedup is first-wins, so after a case is **overturned** a *later*
  genuine overspend on the same certificate is refused by the engine (no ledger
  loss) but records no fresh `EquivocationRecord` — hence no new penalty, gate, or
  proof for the stranded payee. Re-recording after an overturn (a new offence vs.
  the same one) is a policy question left to follow-up work; the debt floor and the
  cap still bound the exposure in the interim.

#### Oracle tiering and the reputation stake

The scrutiny a transaction receives scales with its value across two Phase-1
tiers (ADR-0011). The tier is derived from the absolute amount and cannot be
lowered; the settlement window it serves (24h Tier 1, 48h Tier 2) follows from
it.

- *Threat: escaping scrutiny by shrinking, flipping, or clamping the amount.* A
  party structures a large payment to dodge Tier-2's longer window and stake, or
  flips its sign hoping a refund is classified more leniently, or relies on a
  large transfer being silently *clamped* down to the highest serviceable tier.
- *Mitigation:* the tier is a pure function of the **absolute** amount, so sign
  never lowers it, and a transaction whose effective tier exceeds the Phase-1
  ceiling (Tier 3, ≥ 50 Commons) is **rejected outright** (`Error::TierNotSupported`)
  rather than clamped — the network never records a high-value transfer under
  thin protection. Structuring one payment into several smaller ones is possible,
  but each piece still serves its own window and (for Tier 2) its own stake, and
  the pieces are individually visible on the log.
- *Residual risk:* a determined party can split a large purchase into many
  sub-5-Common transfers to stay in Tier 1, trading the longer window for
  bookkeeping. This is the accepted micro-scale-fraud posture below.

- *Threat: a Tier-2 confirmation by a member with nothing at stake.* A throwaway
  or freshly-minted identity confirms a deliberate purchase to lend it
  legitimacy it has not earned.
- *Mitigation:* confirming a Tier-2 transaction requires clearing a hard
  Member-band reputation floor (composite ≥ 2.0). The staked value is the
  confirmer's raw composite at confirmation time, reconstructible from the log by
  replay (`score_raw_at`) rather than stored, so it cannot be forged after the
  fact. While a community is bootstrapping (< 3 established members) the floor is
  relaxed to *any* member so the community is not deadlocked; that grace sunsets
  automatically by condition.
- *Residual risk:* the stake now **bites through reputation, not through a
  locked balance** (ADR-0014): a dispute upheld against the confirmed
  transaction voids the transfer and folds "confirmation proven wrong" into the
  confirmer's attestation-accuracy dimension on replay, unless the confirmer
  raised the dispute (ADR-0046). There is no separate forfeiture balance, and no penalty yet on a *raiser* who loses a dispute
  opened in bad faith (deferred by ADR-0014). The bootstrap grace is a genuine
  window in which a small colluding founding group can attest to each other's
  Tier-2 transactions; it is bounded by the three-established-member sunset and
  accepted for bootstrap usability.

- *Threat: grinding a member's standing down with many small disputes.* A
  penalty is the same whatever the amount and never ages.
- *Mitigation:* only a false confirmation costs standing, and one proposer can
  cost a confirmer at most one penalty a week (ADR-0046). A member who disputes
  their own confirmation and wins loses nothing. The one other penalty of this
  size is the operator's to cause (see [Vouching for a
  fake](#vouching-for-a-fake-adr-0051)).
- *Residual risk:* several members acting together, or one person with several
  identities the confirmer dealt with, can each cost one penalty a week. A seller
  who cheats through a payment request confirmed nothing, so they lose the money
  and no standing. A confirmer who disputes a false confirmation before the other
  side does loses no standing either, since a payment takes one dispute.

- *Threat: bilateral collusion.* The two counterparties (Tier 1 or Tier 2) simply
  agree to a fraudulent transaction; both "confirm" honestly from the protocol's
  point of view.
- *Mitigation:* none at these tiers by design — bilateral confirmation cannot
  detect a two-party conspiracy. Tier 1 tolerates this as acceptable micro-scale
  loss (the value at risk is small by construction); Tier 2 raises the cost by
  putting the confirmer's reputation on record. Detecting collusion requires
  independent witnesses, which is precisely what Tier 3+ adds in Phase 3.
- *Residual risk:* Tier-1 and Tier-2 collusion is a known, accepted risk for the
  value bands they cover. It is not mitigated in Phase 1.

### `rrn-protocol`

> **Phase 2.** The crate stops being a stub: it now carries the
> delay-tolerant-submission *wire layer* of ADR-0020 — per-device **outbox
> chains**, carriage **bundles**, and station **delivery receipts**
> (`docs/spec/dtn-bundles.md`). This section covers that wire layer as built.
> This is pure data + validation (no storage, ingest, or networking — those are
> elsewhere); the *federation* attack surface (cross-community forks, Sybil
> federation, treaty abuse) remains Phase 3 work and is not pre-filled here.

The layer moves signed member commitments store-and-forward to the community's
single-writer station over untrusted carriers (LoRa, SMS, paper, another
member's phone). The station remains the sole admission point (ADR-0020), so
these records are **carriage and evidence, never a second ledger**: every
integrity and authenticity guarantee rests on the `SignedPayload` signatures of
the carried records and the outbox entries, exactly as at the live front door —
a carrier is a dumb pipe (ADR-0008/0013).

**Assets:** the authenticity of each carried record (unchanged from live
submission — it is the same signed bytes); the tamper-evidence of a device's
outbox chain; the one-identifier property that a carried record's
`record_hash` equals the hash the log admits under; the availability of the
ingest path against oversized carriage.

#### Spoofing — forging a carried record or an outbox entry

- *Threat:* a courier (or anyone along the carriage path) injects a bundle
  claiming a record a member never signed, or an outbox entry attributed to a
  device that did not author it.
- *Mitigation:* an `OutboxEntry` is a `SignedPayload<OutboxEntry>`; `validate`
  checks the outer signature, requires `author == outer signer` (the chain owner
  is the signer — `Error::AuthorSignerMismatch`), and verifies the *embedded*
  record signature (`record_sig` by `record_signer` over `record_bytes` —
  `Error::BadEmbeddedSignature`). The carried record is never re-signed; its
  original signature travels verbatim and is checked at ingest exactly as a live
  record's is. A bundle itself is unsigned and grants no authority — forging one
  can at most carry records that still have to pass `validate`.
- *Residual risk:* anyone holding a device's secret key acts as that device —
  non-repudiation rests on the `rrn-crypto` key-secrecy assumption, unchanged
  from the live path.

#### Tampering — altering a carried record, a chain link, or a bundle

- *Threat:* a carrier edits `record_bytes`, rewrites an entry's `prev_hash` to
  hide a gap, or reorders/edits a bundle's entries.
- *Mitigation:* editing `record_bytes` breaks both the embedded signature and
  the outer entry signature (the body covers `record_bytes`), so the entry fails
  `validate`. Each entry chains by `entry_hash` (Blake3 of the entry body), and
  `validate_chain` requires sequential positions and each `prev_hash` linking to
  the prior `entry_hash` — an edited or dropped mid-chain entry breaks the link
  (`Error::ChainBroken`). A bundle is a dumb carrier: `Bundle::decode` refuses
  same-author entries out of position order (`Error::EntriesOutOfOrder`, a cheap
  courier-tamper tripwire) and a garbage entry, but any surviving tamper only
  produces records that fail `validate` at ingest.
- *Residual risk:* a courier can still *drop* an entry or a whole bundle
  (suppression); the chain makes the gap detectable to the station and the
  member, but delivery itself is best-effort (ADR-0020 accepts this — delayed,
  and re-sendable).

#### Repudiation

- *Threat:* a member denies authoring a record carried on their behalf.
- *Mitigation:* an outbox chain is a signed, hash-linked, per-device authorship
  record — each entry is self-attributed and position-ordered, and the record it
  carries has its own signature.
- *Residual risk:* two entries by one author at one position (`is_fork`) prove
  nothing against them. A position is how a record is carried, not a promise,
  and a member who means to commit twice uses two positions (ADR-0052). What
  stops a second commitment is the payment number, a certificate's cap and the
  log knowing a record it already holds.

#### Information disclosure

- *Threat:* a courier, or anyone who finds or photographs what one carries,
  reads the records in a bundle: who paid whom, how much, and the memo, plus any
  vote or dispute in it. Over the member channel a payment is private to its two
  parties unless it is disputed or is evidence in a case (see **Reading another
  member's money**).
- *Mitigation:* every carrier takes a delivery only sealed to its reader, and a
  receipt is carried sealed to its member (see [Sealed delivery and
  answer](#sealed-delivery-and-answer-adr-0047)).
- *Residual risk:* the station's operator opens every delivery, as they can read
  the log. The holder of a carried delivery or receipt sees its form, its length,
  the delivery a receipt names, and what the carrier itself shows (see [SMS as a
  DTN carrier](#sms-as-a-dtn-carrier-station)). **Vouchers, payment notes,
  certificate cards and recovery pieces are not sealed.** The runbook advises a
  sealed envelope and a courier the member is content to show those to.

#### Denial of service

- *Threat:* a hostile carrier submits a huge or pathological bundle to exhaust
  the station's memory or CPU at decode.
- *Mitigation:* `Bundle::decode` enforces documented bounds — `MAX_BUNDLE_BYTES`
  (4 MiB, checked before the CBOR is walked) and `MAX_BUNDLE_ENTRIES` (512) —
  and refuses non-canonical CBOR (dCBOR rejects non-shortest integers,
  indefinite lengths, unsorted keys). A receipt's refusal reason is a slug of at
  most 64 bytes of `a-z`, `0-9` and `-`, never free text, and one the reader does
  not know is shown as no more than that.
- *Threat: a receipt altered after the station signed it, through a reader that
  reads less than was signed* (ADR-0053).
- *Mitigation:* a reader checks the signature over the body bytes it received,
  which must be canonical dCBOR, in an envelope of exactly signer, signature and
  body. The keys it ignores are signed by the station, so only the station can
  put one there.
- *Residual risk:* a later station could give an added key a meaning an older
  reader does not act on. The rule is that an added key is advisory, and nothing
  enforces it but review.
- *Residual risk:* a carrier can still present many separate in-bound bundles.
  What they make the station store is charged to their authors
  ([ADR-0054](adr/0054-a-members-daily-write-allowance.md)); how often they may
  be presented is a [known limitation](#known-limitations), not this pure-data
  layer's concern.

#### Information disclosure through a refusal's reason

- *Threat:* a member who presents another member's record (a courier, or the
  receiver who delivers a payer's payment) learns from the refusal something
  about its signer: that they already voted, say.
- *Mitigation:* a slug that names an ADR-0037 reason is given only where the
  record's signer is the member who presented it; otherwise the outcome is
  `rejected` or `tx-closed` (ADR-0053; tests:
  `a_carried_payment_or_dispute_is_refused_with_the_live_reason`,
  `a_carried_vote_or_cosign_is_refused_with_the_live_reason`).
- *Accepted:* the slugs older than that rule, such as `debt-floor`,
  `not-enrolled` and `cert-overspent`, still tell the presenter something about
  the signer. That is how a receiver learns why they are not paid (ADR-0042).

#### Elevation of privilege

- *Threat:* a carrier gains authority by relaying.
- *Mitigation:* none is available to gain — a carrier is a dumb pipe. Carriage
  confers no admission authority; only a signed record passing the station's
  front-door checks is admitted, and only the station writes the log (ADR-0020).
  A delivery receipt is transport state, never appended to the community log, so
  it cannot be replayed into ledger state.

#### Sealed delivery and answer (ADR-0047)

*Implemented ([`delivery`](../crates/rrn-protocol/src/delivery.rs),
`docs/spec/sealed-delivery.md`): paper, files, text messages and the radio carry
deliveries and receipts sealed, and take no other form. A member's paired
channel (sealed already) and the station's operator socket (local) take bundles.*

**Assets:** what a bundle and a receipt say, against whoever only carries them.

- *Spoofing.* Anyone who knows a recipient's public key can seal to it. A
  member given a false station address seals to it, and whoever holds that key
  reads what they export: pairing catches it, `rrn wallet export` says so while
  nothing has proved the address, and a member who never pairs must check it. A
  delivery's entries keep their own signatures, checked at ingest. An answer is
  refused unless the expected station signed the receipt inside and it names that
  station.
- *Tampering.* The box is authenticated: a changed byte, another key or the
  other purpose's context does not open it. An answer's delivery id is outside
  the box and unsigned, so a carrier can change it, or put a new delivery's id
  on an older genuine answer for the same records. It is only a hint: a reader
  goes by the signed receipt, its record hashes and its `received_at`.
- *Information disclosure.* Outside the box: the version, the length, an
  answer's delivery id. *Residual:* a length shows roughly how many records or
  outcomes there are. A one-outcome answer has one length for every reason but
  `cert-wrong-member`, `declaration-expired` and `already-activated`; from about
  five outcomes up, the length can also tell admissions from refusals.
  *Residual:*
  no forward secrecy — the recipient's key, taken later, opens everything sealed
  to it that was kept. *Residual:* a relay cannot tell a genuine answer from a
  forged one, and cannot see what a delivery holds, so the radio paces every
  push as money. *Residual:* a delivery sealed to a wrong or replaced station
  opens nowhere, and one that does not open names nobody: couriers write names on
  sheets, and the member exports again.
- *Denial of service.* Size is capped before anything is decrypted (a delivery at
  the largest bundle padded, an answer at 64 KiB) and the bundle limits apply
  after. Junk not properly sealed fails at the box. *Residual:* anyone with the
  public key can seal junk that opens, which costs the recipient a decryption of
  up to 4 MiB, the padding check and a decode. The
  `sealed_delivery` fuzz target opens arbitrary bytes and arbitrary content
  inside a genuine box.

#### Carrier framing and reassembly

*Implemented in the framing layer.* The pluggable transport seam
([`transport::FrameTransport`](../crates/rrn-protocol/src/transport.rs), ADR-0013)
and the carrier-agnostic chunking/reassembly above it
([`framing`](../crates/rrn-protocol/src/framing.rs)) that lets a bundle far larger
than a carrier's frame (LoRa ≈ 250 B) cross it in pieces and reassemble. A frame
is a fixed 76-byte header (`magic | version | payload_id | payload_len |
chunk_index | chunk_count | chunk_len | frame_crc32 | reserved`) plus chunk
bytes. This is **plumbing, not signed content** — the header is a plain
big-endian struct, never dCBOR, and nothing in it is trusted.

**Assets:** the integrity of a reassembled payload (which then faces the full
signed-envelope checks of ADR-0008/0020 above it); the bounded memory of a
reassembler fed by a hostile carrier; the correctness of chunking under loss,
reorder, and duplication.

- *Tampering — a forged or corrupted frame.* A carrier (the seam assumes a
  *dumb, untrusted* one, ADR-0013) may flip bits, forge a header, or inject
  frames. Integrity does not rest on the header being honest: a **CRC-32 over the
  frame's header fields and body** is verified before the frame touches any
  reassembly state (a cheap catch for carrier bit-flips → `ChunkCrc`, frame
  dropped), so a corrupted `chunk_count`/`payload_len`/`chunk_index` is a rejected
  frame, never a *poisoned* in-flight payload. The **payload id is
  `Blake3(payload)`, verified over the fully reassembled bytes** is the
  authoritative check: a chunk placed at a *malicious* forged index (one where the
  attacker recomputed a valid CRC — a dumb carrier cannot) is caught at completion
  (`PayloadHashMismatch`), and the partial is discarded so a clean carriage
  rebuilds it. Beyond this, the records *inside* the payload carry their own author
  signatures (ADR-0020) — independent layers, none relying on the framing header.
  A forged header can therefore at most waste bounded memory or get a frame
  rejected; it can never manufacture a payload that passes as real.
- *Denial of service — reassembly memory.* A hostile carrier streams chunks for
  many distinct `payload_id`s, or partial payloads it never completes, to exhaust
  memory. `Reassembler` is bounded on every axis. The key guard is a per-payload
  **running byte total**: a chunk that would push the stored bytes past the
  claimed `payload_len` is refused *before* it is stored (`chunk_len` and
  `chunk_count` are independent header fields, so without this a forged header
  could store `chunk_count × chunk_len ≫ payload_len`), and `chunk_count` is
  additionally capped at `payload_len + 1`, bounding the slot vector. So one
  partial holds ≤ `payload_len` ≤ `max_payload_bytes` (default 4 MiB) bytes.
  `max_inflight_payloads` (default 64) caps concurrent partials. At the cap, a
  new payload evicts the oldest partial of the source holding the most partials,
  counting the new one for its sender; a tie between sources evicts the oldest
  partial among them. Where no source is named, and on `prune`, eviction is
  oldest-first. `ttl_secs` (default 7 days,
  courier-generous, measured from first sight) prunes stale partials; `MAX_CHUNKS`
  (4096) caps split count; and a bounded `recent_completed` LRU (1024) makes a
  late duplicate of a delivered payload a no-op under the default config. The
  live radio path forgets a completed payload after 1 h (`completed_ttl_secs`),
  so a duplicate after that is rebuilt and delivered again; ingest is
  idempotent, and this is how a lost receipt is re-obtained. Per-frame work is
  O(chunk) — a CRC and a slot write. A flood of forged ids from one source
  evicts that source's own partials before any other source's that holds
  fewer: on the live radio path (32 partials), an honest 1200 B
  bundle completes at 374 s, its quiet-link time, under one forged partial every
  1, 5, 6 or 10 s from one identity. *Residual:* identities are free while LXMF
  stamps are off, and per-source eviction does not hold against a sender with
  many. While an honest sender holds one partial, a flood that uses a new
  identity for each forged partial evicts oldest-first, because every source
  then holds one: in simulation, one such partial every 10 s or faster kept the
  honest bundle from completing for 12 h, and at one every 15 s it completed at
  374 s. When single-partial identities fill the other slots, an honest sender
  with two payloads in flight is the busiest source, so its newer payload
  evicts its own older partial, whatever its age. In simulation, 31 identities
  each parked one forged partial (31 frames per 6 h lifetime) and an honest
  peer sent a 1200 B bulk bundle and then a 1200 B governance bundle: the
  governance bundle completed at 605 s, as with oldest-first eviction, and the
  bulk bundle at 1177 s instead of 985 s. Sixteen identities that each parked
  two forged partials gave the same 1177 s. The worst measured was 1369 s, when
  31 single-partial identities, or 16 identities with two partials each, parked
  after the honest bulk bundle started. Over 10 to 20 % loss, 6 of 12 seeded
  runs were slower than oldest-first by 187 to 2478 s, none was faster, and
  every bundle completed. This is the many-identities residual of the control
  lane (see the Reticulum residuals below). No *admitted* state is affected,
  and a dumb carrier can already drop frames at will.
- *Tampering — the chunk-conflict tripwire.* Two *different* payloads arriving for
  one already-filled `(payload_id, chunk_index)` slot is refused (`ChunkConflict`)
  and the first kept — a carrier cannot overwrite a delivered chunk with different
  bytes to steer reassembly; a byte-identical repeat is idempotent.
- *Repudiation / identity.* An `Endpoint` is a carrier-local routing handle, never
  an RRN identity (ADR-0013 "bind, do not collapse"): the seam carries no identity
  claim, so nothing here can be repudiated or impersonated at the identity layer —
  that lives entirely in the signed records above. The mocks
  ([`transport::mock`](../crates/rrn-protocol/src/transport.rs)) are deterministic
  test carriers (a seeded inline PRNG), not a network surface.

**Residual / out of scope:** transport-level authentication and encryption of the
carrier itself (the per-record signatures above it are the integrity guarantee,
and nothing above it encrypts; the Reticulum sidecar is analyzed below), the federation surface (Phase 3), and
how often a member may present (a known limitation; what is stored for them is
limited at ingest, ADR-0054). The retransmit loop
(`DtnSyncer`'s `RRNC` request-missing/ack over `missing()`) and the airtime
budget (`rrn_protocol::airtime`, consuming `sustained_bytes_per_sec`) are built
and analyzed under [DTN transport over a constrained
carrier](#dtn-transport-over-a-constrained-carrier-station-adr-00130026).

#### Paper / QR text encodings

*Implemented in the paper-codec layer.* The paper-fallback text layer
([`paper`](../crates/rrn-protocol/src/paper.rs), `docs/spec/qr-payloads.md`
§§5–8): multi-part QR chunking for bundles and receipts (`rrnp:`), and single-QR
forms for certificates (`rrncert:`), offline spend vouchers (`rrnspend:`) and
payment notes (`rrnnote:`). Like
the framing layer, this is a **carriage encoding, not signed content** — the paper
chunk header is human-readable plumbing and the `payload_id8` is only 8 base64url
characters of the payload's Blake3 hash. Everything it moves is the same signed
bytes covered above (a bundle's entries, a receipt's station signature, a
voucher's proposal/certificate signatures), and those signatures remain the only
integrity boundary.

**Assets:** the integrity of a reassembled paper payload (which then faces the
full signed-envelope checks above it); the confidence that sheets from two
different documents are not silently merged; availability of the decoder against a
malicious oversized single-QR string.

- *Tampering — a mis-collated or edited sheet set.* A person may scan sheets out
  of order, from the wrong document, or a re-printed sheet with altered bytes. The
  reassembler pins `(kind, payload_id8, count)` from the first chunk and refuses
  any later chunk disagreeing on them (`Mixed`) — two documents' sheets cannot
  merge. A *different* body at an already-held index is refused (`ChunkConflict`),
  a byte-identical repeat is idempotent. At completion the full `Blake3` over the
  concatenation is recomputed and its `payload_id8` must match the sheets' claim
  (`HashMismatch`), and the partial is discarded on mismatch so a clean re-scan
  rebuilds it. A tampered `record_bytes` inside still breaks its own signature at
  ingest/verify, independently. *Residual:* `payload_id8` is a 48-bit accidental-
  mixing guard, not a collision-resistant integrity proof — a caller needing full
  assurance compares the 32-byte `Blake3` of the reassembled payload against an
  independently-known id (a `bundle_id`); the signatures inside are the real
  guarantee, exactly as for the electronic path.
- *Denial of service — decode.* A crafted string could claim an enormous payload.
  `count` is capped at `MAX_CHUNKS` (64) and `encode_chunks` refuses a payload
  needing more (`TooManyChunks`); a single-QR `rrncert:`/`rrnspend:`/`rrnnote:`
  body over `SINGLE_QR_MAX_BYTES` (740) is refused (`Oversized`) as one that could never fit
  a QR; `SpendVoucher::decode` reads two byte strings and rides on dCBOR's
  non-canonical rejection. Per-payload reassembly memory is bounded by
  `count × CHUNK_PAYLOAD_BYTES` ≤ ~46 KiB. Out-of-alphabet input (`+`, `=`, `/`)
  is rejected (`BadAlphabet`), never mis-decoded. A maximally nested payload
  (arrays inside arrays) that would otherwise overflow dCBOR's recursive decoder
  and abort the thread is refused before decoding: `SpendVoucher::decode` goes
  through `rrn_crypto::serialize::checked_from_data`, whose depth pre-scan rejects
  nesting beyond `MAX_CBOR_DEPTH` (see the `rrn-crypto` DoS section) — as does
  every other dCBOR decode boundary in the workspace.
- *Elevation / spoofing.* None available — the codec confers no authority. A paper
  payload is admitted only after the station's front-door signature checks, exactly
  as an electronically-carried one; `classify` routes strictly by known prefix
  (the three carriage forms plus the `rrnrecovery:` shard, `rrn:address?…` URI,
  and bare-address forms) and reports anything else as `Unknown`, never guessing.

*Residual / out of scope:* QR image rendering, PDF layout, and camera scanning
(the paper CLI; mobile repo for phones); sealed/private paper forms.

*Residual (disclosure):* a `rrnspend:` voucher is not encrypted. It carries one
spend and its certificate, so whoever receives, finds or photographs it reads
that payment's payer, receiver, amount and memo. It never carries the payer's
other spends against the certificate, which would show its receiver whom else
the payer paid (ADR-0021). The spend's nonce, as `rrn wallet` sets it, still
shows how many spends came before it. A payment note (`rrnnote:`) is not
encrypted either. It carries one signed payment, in place of the payer's whole
delivery, which holds every other pending payment of the payer and which only the
station can open.

*Threat: a payment note taken for money.* A note is the payer's signature and
nothing else. The payer may never deliver it, or lack the credit when it
arrives, and nothing is recorded against them. *Mitigation:* it is a separate
form from a voucher; `rrn wallet confirm` signs one only with `--unbacked` and
says "You are paid only if the payer delivers this and has the credit"; `rrn
paper show` never reports it `ok`; the wallet carries nothing of the payer's for
it (ADR-0042 §2). *Residual:* a receiver who hands over goods against a note is
trusting the payer. *Residual:* a note is a member-signed proposal, so whoever
holds it can deliver it. The payment also stays signed when the receiver declines
the note: a payer who then pays another way, or pays again after losing the
wallet, can pay twice if the receiver confirms both. A signed no (ADR-0057) ends
that once the note and the no have both reached the station. Until the note
reaches it, its payer can void it by using its number for another record.

*Threat: a no signed over the wrong payment, or both answers to one.*
*Mitigation:* `rrn wallet decline` signs only over a proposal it checked as
`confirm` does, addressed to the member, and `take-back` only over a request the
member sent, so the wallet never signs a close of its member's own payment. Both
ask first. The wallet refuses to sign a yes while its outbox holds a no to the
same proposal, and the reverse, and for one answered by its id it first asks the
station whether it is still waiting. A station restored from a backup lists as
waiting again what it was answered since: there the wallet sends a no or a
take-back again, lets the member answer differently, and asks before a yes to
anything a station once took a no to. *Residual:* one read from a file
(`--from`) has no station's list, only the outbox, which drops what has been
delivered and never held what another copy or the phone signed, and the
wallet's note of a delivered no. A receipt from before a restore also settles a
resent no or take-back that was never sent; giving the answer again sends it. A copy of an abandoned answer that
was already carried can still arrive. Of two answers, the first the station
admits stands.

#### CLI member wallet (`rrn wallet`, ADR-0028)

*Implemented in the member-wallet ticket.* The self-custody wallet
([`wallet`](../crates/rrn-cli/src/wallet.rs)) is the non-mobile member device: a
laptop that holds its own Ed25519 key in an `EncryptedWallet` `member.rrnwallet`
and its own hash-chained outbox in a `wallet.db`, signs records offline, and
pairs/syncs over the ADR-0008 sealed channel. It is the first CLI role to hold a
key and open a database, so it inherits the phone's key-custody threats
(ADR-0006/0007) without the phone's OS keystore.

**Assets:** the member's secret key (in `member.rrnwallet`, argon2id + XChaCha20
at rest); the outbox database (the member's own unsettled signed history and its
cursors); the wallet's trust anchor (the pinned station address).

- *Spoofing (a forged station).* Every station-signed artifact the wallet accepts
  — delivery receipts, issued certificates, the pairing response — is checked
  against the **pinned** station key, not merely self-verified: a receipt must be
  signed by the pin *and* name it (mirroring `rrn_mobile_ffi::dtn::receipt_parse`),
  and `pair` refuses a URL whose station address is not the pin before it even
  verifies the response signature. A forged or wrong-station receipt is rejected
  and the outbox rows stay pending (test: `forged_receipt_is_rejected`,
  `wrong_station_at_pair_refused`). *Residual:* the pin is learned out of band (the
  operator, in person) — a member who pins the wrong address trusts the wrong
  station, exactly as the pairing code depends on an in-person comparison.
- *Spoofing (moving the pin).* `rrn wallet station rrn1…` changes the pinned
  address (ADR-0028, Clarification of 2027-01-01). *Threat:* someone talks a
  member into naming their station, then answers as it: their receipts mark the
  waiting records delivered, so the wallet stops carrying them. *Mitigation:*
  only a command typed on the member's machine moves the pin, after showing both
  addresses, what has proved the current one and the payments at stake; no
  received record moves it (ADR-0035 §6). The pairing is forgotten and nothing
  enters the outbox until a pair and a `sync`. `export` from an address nothing has proved
  prints it and says so (test:
  `a_wrong_station_address_is_corrected_without_losing_the_outbox`). *Residual:*
  the address is learned from a person, as at `init`; and the command asks for no
  passphrase, since the pin is unsigned local metadata that anyone who can write
  the home can already change.
- *Repudiation / double payment across stations.* A payment the previous station
  admitted may be unknown to the one now named. The wallet lists those before the
  change that it still holds, keeps refused payments blocking, puts them and the
  unanswered ones back when their station is named again, keeps a record another station's certificate is
  named in, and applies no receipt of the previous station. *Residual:* a station
  with a new ledger can admit any unexpired record the old one saw, brought by
  whoever holds a copy, and a member can still sign a second payment for a bill
  whose first is unanswered. The wallet knows a station only by its address, so a
  successor reached through a third station does not get the first one's list
  back.
- *Threat: a member pays the same person twice without meaning to,* on one copy
  of their wallet or on two.
- *Mitigation:* `rrn wallet pay` names each earlier payment to that receiver with
  no confirmation it knows of: what this home signed, and after a `sync` what the
  writer lists as unconfirmed, which takes in other copies. It blocks nothing
  more than the refused-payment guard does, and a warning nobody reads does not
  fail the command.
- *Residual:* a payment signed on a copy that has not reached the station is not
  seen, and a `sync` that could not read the writer's list says so and adds
  nothing. One confirmed, cancelled or refused since the last `sync` can still be
  named. A script that drops standard error sees no warning.
- *Tampering / a chain resumed below what the station has seen.* The outbox is
  a single hash chain over `OutboxStore`, which enforces dense positions and
  prev-hash linkage. A restored wallet (`init --restore`) is marked `unknown`
  and refuses every signing verb until one `sync` re-anchors it on the station's
  **highest-seen** position, so it cannot resume into a gap-ahead position the
  station already saw a different entry at (ADR-0028 §7; tests
  `restore_reanchors_above_what_the_station_has_seen`,
  `restore_into_gap_still_admits_and_warns`). There is no manual position/hash
  override. A home that was copied or moved, or restored so that its `wallet.db`
  gets a new inode, is caught at open by its **instance binding** (a hash of the
  home's canonical path and the device and inode of its `wallet.db`, written by
  `init`, `recover` and every sync that ends signable): it drops to `unknown`
  (`moved-or-restored`) until a sync re-anchors it. A home restored or copied
  over itself keeps its binding, so the wallet also keeps a **chain-head guard**
  for each member key outside every wallet home
  ([`wallet_guard`](../crates/rrn-cli/src/wallet_guard.rs)): the outbox head
  position and entry hash, advanced inside the outbox append's transaction
  before it commits (a failed commit puts the old value back) and at the end of
  every sync that ends signable. Every verb that opens an existing home (all but
  `init` and `recover`) compares the home's head with it; a missing, unreadable
  or different guard drops a signable chain to `unknown` (`guard-mismatch`), and
  a chain already `unknown` keeps its reason.
  The guard dir is `0700`, its files `0600`, written by temp file, fsync,
  rename and dir fsync, and marked for exclusion from backups at every open,
  because a guard restored with its home cannot catch that restore: a
  `CACHEDIR.TAG` (honoured by borg and restic only with `--exclude-caches`, and
  by GNU `tar --exclude-caches`), and on macOS Time Machine's sticky exclusion
  attribute (the one `tmutil addexclusion` sets). Any other backup tool must be
  told to skip the guard dir. `sync` treats the guard as a
  second witness: when it is ahead of the local head and the station has not
  seen that far, the sync anchors on the guard, so a re-anchor or a new chain
  never goes below a position some copy on this machine signed, and
  `--start-new-chain` is refused while the guard is ahead of the home or cannot
  be read. A guard at the local head with a different hash stops one `sync`.
  One `rrn wallet` command runs per member key
  per machine, under an OS file lock the OS releases on exit, so two homes of
  one key cannot race the guard. `rrn wallet backup` writes a copy already
  marked `unknown` (`restored`), from a consistent `wallet.db` snapshot with no
  binding and no lock file (tests:
  `in_place_overwrite_restore_is_caught_by_the_guard`,
  `a_recreated_home_that_reuses_the_inode_is_caught`,
  `two_homes_of_one_key_on_one_machine_chain_past_each_other`,
  `a_second_command_on_one_key_waits_for_the_first`,
  `a_signed_home_without_a_guard_is_unknown_until_sync`,
  `start_new_chain_is_refused_while_the_guard_is_ahead_of_the_home`,
  `start_new_chain_is_refused_while_the_guard_is_unreadable`,
  `a_guard_with_another_record_at_the_head_blocks_signing_once`,
  `a_guard_ahead_answered_by_a_replica_stays_unknown`,
  `wallet_backup_restores_as_unknown_restored`). When the station has seen
  positions above the restored chain, that sync anchors on the station's head
  (`OutboxStore::anchor_ahead`) only if it started `unknown`, and only on the
  writer's answer (a replica may lag); an anchored home the station is ahead of
  stops (`behind-station`) and re-anchors on the next sync. A `sync` before
  signing after any restore therefore signs above everything the station has
  seen, whether or not the restore was detected (tests:
  `station_ahead_of_an_anchored_home_blocks_once_naming_what_waits`,
  `a_different_record_at_the_head_position_blocks_signing_once`). A refused transport
  nonce also demotes the chain (`stale-transport-nonce`) instead of reading as
  "not paired". A key the writer has no outbox record for (a phone-only key)
  starts its chain at position 0 only through `sync --start-new-chain`, honoured
  only on an `unknown` chain with nothing pending against an
  `outbox_head` that names the writer; an older station that does not say which
  role answered counts as a replica. A local chain whose every record was
  abandoned before delivery qualifies and continues above its own head, so a
  late-delivered abandoned record keeps its position (tests:
  `a_moved_home_with_only_abandoned_records_can_start_a_new_chain`,
  `an_upgraded_home_with_only_abandoned_records_can_start_a_new_chain`,
  `whole_home_restore_is_caught_and_reanchors_without_a_fork`,
  `copied_home_at_a_new_path_is_unknown`,
  `stale_transport_nonce_is_reported_not_as_unpaired`,
  `phone_export_restores_and_starts_a_chain_on_the_writer`,
  `start_new_chain_is_refused_on_a_replica`). Certificates held across a restore
  or move, and imported ones, are marked history-unknown and cannot be spent
  against, only returned (test: `certificates_do_not_survive_a_restore`).
  *Residual:* a whole-machine snapshot rollback restores the guard with the
  home, so neither notices. A home restored from a whole-user-home copy that
  carried the guard dir (an rsync of `$HOME`, or a backup tool that ignores the
  exclusions) is caught only by the binding, which misses it when the restore
  lands at the same path on the same inode. A crash between the guard's rename
  and the outbox commit leaves the guard one position ahead; the next sync
  anchors on an entry nobody holds and that position stays empty (the §7 gap
  below, with the hole warning; test:
  `a_guard_one_ahead_after_a_crash_reanchors_and_warns`). Copies of the key on
  another machine have their own guard: concurrent use across machines stays
  the ADR-0028 §2 policy residual. The runbook's mitigation for all of these is
  a `sync` against the writer before signing after any restore, which stops a
  home the station is ahead of; a certificate such a home holds keeps its stale
  spend history unless that sync re-anchors, so the runbook says to return
  certificates after any restore. Records an older copy signed that are still
  in carriage stay invisible to the station, and to the guard when that copy
  was on another machine. Signing from an undetected restore before that sync,
  or a wrong `--start-new-chain`, uses a position twice. That is no offence
  (ADR-0052): the station judges each record, and only the payment number and a
  certificate's cap stop a second commitment.
  *Residual:* restoring only the key file of a home whose records were abandoned
  forgets their positions. On the machine that signed them the guard keeps the
  head, so the sync anchors there (test:
  `restoring_only_the_key_on_this_machine_anchors_on_the_guard`). On another
  machine `--start-new-chain` restarts at 0, and an abandoned record a courier
  still delivers is judged like any other (pinned by
  `a_late_abandoned_record_beside_a_chain_restarted_at_zero_is_no_offence`).
  *Residual (upgrade):* a home written before the
  binding existed is bound silently while it has never signed (so a backup of
  such a home restored in place is caught only by the guard), and demoted
  `upgraded` otherwise; a chain already `unknown` keeps its reason. A signed
  home with no guard (every home on the first run after this upgrade) drops to
  `guard-mismatch` the same way. Either demotion makes every held certificate
  return-only, and leaves a paper-only member unable to sign
  until they reach the writer once. A restored wallet re-anchors only against a
  writer new enough to name its role in `outbox_head`.
- *Two copies of one key (ADR-0052).* Two records at one outbox position cost
  the member nothing, so a restored or copied wallet is not convicted by any
  carrier. *Threat:* a thief with a copy of the key signs alongside the member.
  *Mitigation:* `sync` against the writer looks for another copy. An entry in a
  chain head this home did not sign (the station's, or this machine's guard's)
  stops the wallet once and leaves held certificates return-only; a station
  whose next payment number is above every number this home signed is warned
  of, and stops nothing. The warning is recorded as given only after it is
  printed, so a `sync` that fails first says it again. It lists the queued
  payments, and an ordinary one may then be abandoned; the dropped copy stays
  guarded as an unanswered payment is (ADR-0041; the exhaustive search drops
  payments too). The operator ends a stolen key (ADR-0049). Tests: the
  `wallet_e2e::two_copies` module. *Residual:* a thief who signs carelessly no
  longer loses the key its standing, so it keeps its vote, its weight as a
  voucher and new certificates until the operator ends it. The warning sees only
  the station's highest entry and next payment number: it misses another copy's
  record that pays nothing and sits below that entry, and a payment at a number
  this home signed and the station never took. A restored or moved home is not
  told of payments made before its first `sync`, unless the station is ahead of
  its chain and it has a payment queued that the station does not list. A member who only uses paper is never
  warned. A payment from the member's own phone is warned of like any other. One
  bill paid from two copies at two payment numbers is admitted twice if the
  receiver confirms both. Two copies can still cost standing through a
  certificate (the `cert-return` residual above).
- *Spoofing — a forged stale-nonce refusal.* The `401` body that reports a stale
  nonce travels outside the sealed reply, so an on-path party can forge it. The
  wallet then drops the chain to `unknown`, and the next sync makes every held
  certificate return-only. This fails safe (nothing is signed or lost), and the
  demotion is what a genuine stale nonce needs. *Residual:* a network attacker
  can force a member to re-sync and re-request certificates.
- *Information disclosure.* The passphrase is read from `RRN_WALLET_PASSPHRASE`
  or a hidden `rpassword` prompt, never taken on argv (so it is not in `ps` or
  shell history) and never logged; the CLI holds it in a zeroizing buffer. A new
  wallet file needs a passphrase of at least 8 characters (test:
  `short_passphrase_is_refused_at_init`), and the operator runbook no longer
  exports it on a command line. `recover` builds the new home beside the old one
  and renames the old one aside, so a refused passphrase or a crash never
  destroys a key (test:
  `recover_keeps_the_old_home_when_the_passphrase_is_refused`). The secret is
  zeroized on drop (`WalletContents`). *Residual:* no `mlock` — the decrypted key can reach swap or
  a core dump; full-disk encryption is the member's responsibility, as stated in
  the operator runbook. What the wallet exports is sealed to the
  station (ADR-0047); its vouchers and payment notes are not encrypted
  (§Information-disclosure).
- *Elevation / wrong home.* A pre-unlock guard refuses a home that looks like a
  station data directory (`station.db`/`config.toml`/`wallet.rrnwallet`/
  `station.sock`) or whose `wallet_meta.role ≠ member`, before any passphrase is
  read (test: `station_dir_refused`). `--home`/`RRN_WALLET_HOME` still let a member
  point the wallet at an attacker-seeded chain; the pin and the re-anchor rule
  bound the damage to that member's own accountability, not the community's log.
- *Tampering / spoofing — confirming a proposal the member was not shown.*
  `rrn wallet confirm` signs only a proposal it has verified: fetched by id over
  the channel's `signed_record` read, or read from a carried voucher (which must
  also pass the receiver's offline check against the pin) or payment note (which
  needs `--unbacked` and may not spend a certificate). It checks
  id → decode → signature → sender → receiver → expiry (with the station's
  clock-skew tolerance) before it unlocks to sign, prints who pays whom, and refuses a payment request — which debits the
  confirmer, ADR-0018 — without `--accept-debit` (test:
  `confirm_shows_payment_request_and_requires_accept_debit`). A carried file over
  the bundle size cap is refused before it is held in memory. Online, the wallet
  unlocks before the fetch, because the channel request is itself signed by the
  member key; nothing is signed over the id until the checks pass.
- *The new station surface.* The wallet adds one member-signed channel write,
  `cert_request` (signer-bound like `submit_vouch`, calling the existing engine
  door), and one read, `outbox_head` (a read, served on a replica). Neither is a
  new record kind or fixture; the write is refused with `READ_REPLICA` on a
  replica (test: `replica_serves_outbox_head_but_refuses_cert_request`).
  `outbox_head` carries the additive `station_role` (`writer` | `replica`), so a
  replica's empty answer is never taken for the writer's (test:
  `outbox_head_reports_station_role`).
- *Denial of service — a refusal that never resolves.* A non-proposal record
  refused with a transient slug stays pending and is re-carried on every submit
  (ADR-0020 Clarification, receipt idempotency; test:
  `transient_refusal_of_a_confirmation_stays_pending_and_retries`). *Residual:*
  some faults behind a transient slug are permanent for that record — a
  confirmation whose proposal never reaches the writer answers `not-proposed`
  forever, a dispute of a payment that has settled answers `not-confirmed`, a
  record that missed its window answers `dispute-closed`, `voting-closed` or
  `cosign-closed` (a station clock set back would admit it), and
  several catch-all `rejected` faults (a confirmer mismatch, a record another
  member signed) never clear. A confirmation of a transaction that exists
  but is no longer open (already confirmed, settled, cancelled, disputed) is
  instead refused `tx-confirmed` or `tx-closed`, a final answer the wallet acks
  at once (test:
  `a_second_confirmation_of_a_paid_transaction_is_refused_for_good`). The wallet never
  gives up on its own (an absent proposal legitimately arrives days later under
  DTN), but it remembers the last transient refusal on the row, `rrn wallet
  status` counts such rows (`refused for now`), `rrn wallet show` gives each
  one's slug, time and hash, and the submit notice names the command:
  `rrn wallet abandon <hash>` marks the row abandoned, after which it is no longer
  carried and no longer holds back `prune_acked` (test:
  `a_confirmation_whose_payment_never_arrives_can_be_abandoned`). Abandon is
  local bookkeeping, **not a revocation** — the signed record still exists, a copy
  already carried can still be admitted, and a later `admitted`/`known` receipt
  replaces the abandoned mark while the row is still retained (a receipt for a row
  already pruned is dropped; `rrn wallet transactions` still shows the station's
  view). Abandoning a record the station never received leaves that chain position
  empty on the station for good — the ADR-0028 §7 "hole below the head", which
  `sync` reports and the abandon command warns about; admission continues. A
  certificate-backed proposal can never be abandoned, and an ordinary one only
  once `sync` has found another copy of the key (it is in flight; tests:
  `abandon_refuses_a_proposal`,
  `a_queued_payment_can_be_abandoned_once_another_copy_is_found`). *Residual:* until the member
  abandons it, a stuck row still takes one bundle slot per submit and costs the
  station a re-validation per presentation.

**Known limitations.** Concurrent use of one key on two devices cannot be
prevented (ADR-0028 §2 forbids it by policy, not by mechanism). It is no offence
by itself (ADR-0052); see *Two copies of one key* above. The advisory `wallet.lock` is belt-and-braces for one host only. A member whose
station has a hole below its outbox head is told the chain will never be
contiguous again but that admission continues (ADR-0028 §7). **Offline vouching is
not supported** (a vouch is not nonce-tracked and DTN-routing it is a
reputation/sybil-surface change, ADR-0028): `rrn wallet vouch` needs the
station reachable and refuses cleanly otherwise. A member restoring from backup
must reach the station's LAN once before signing again (ADR-0028 §7). Member
social recovery on the CLI (guardian enrollment/reconstruction) is a separate
follow-up (ADR-0028 §9).

### `rrn-station` / `rrn-cli`

The daemon that holds an open database and decrypted wallet, runs the settlement
sweep on a timer, gossips log entries with peers, and serves the `rrn` CLI; plus
the CLI itself. The CLI is the **operator console** here (a thin client over the
socket); the CLI's **member-device** role, which holds its own key and database
and never touches this socket, has its own section above (`rrn wallet`,
ADR-0028). This layer adds three new boundaries the lower crates did not have: a
**local IPC socket** (CLI ↔ daemon), a **peer TCP surface** (the gossip stub),
and a **long-lived process holding key material in memory**.

**Assets:** the in-memory station secret key (held decrypted for the daemon's
lifetime); the integrity of the local log under entries pulled from peers; the
confidentiality and integrity of the CLI↔daemon channel; the availability of the
daemon (one local user, one writer).

Release builds compile with integer **overflow checks on** (`[profile.release]
overflow-checks = true`): an unexpected wrap anywhere in station, ledger, or CLI
code panics loudly instead of producing a silently wrong balance — and in the
core, a panic restarts the station (see the denial-of-service entry below).

> Populated with the daemon/CLI. The CLI and the gossip layer speak the same line-delimited
> JSON envelope ([`rpc`]) over two different transports. The gossip stub is
> deliberately minimal. Phase 2 **retired it in place** rather than
> replacing it (ADR-0020 §7): read-replica gossip still exists for replica
> copies of the chain, but the DTN bundle path is the canonical resilience
> mechanism. The prior "gossip ingest bypasses the front door" bypass is
> **closed** by the station-role split (ADR-0020 §7 Clarification, 2026-09-14): a
> station is a **writer** (owns the chain; never pulls; refuses to start with a
> peer list) or a **replica** (pulls a copy; admits nothing). A writer therefore
> accepts nothing over gossip at all, and a replica re-derives but never
> re-enforces (ADR-0018) and never fronts a write. The Spoofing/Tampering entries
> below are updated to reflect this.

#### Spoofing — impersonating the CLI user, or a peer

- *Threat:* a different local user connects to the daemon's Unix socket and
  issues commands as the station; or a machine on the network impersonates a
  configured peer and feeds the station log entries.
- *Mitigation:* the Unix socket is the authorization boundary — it is created
  with owner-only (`0o600`) permissions, so only the user who launched the
  daemon can call it; there is no in-band CLI auth, by design. The socket is
  bound inside a data dir that `Station::open` narrows to `0o700` first, under
  the daemon's `077` umask, so no other user can reach it between `bind` and
  `chmod` (RRN-A-046). For the peer
  surface, the station role is the boundary (ADR-0020 §7 Clarification): the
  community's **writer never pulls** — it does not run the gossip client and
  refuses to start with a peer list — so a machine impersonating a peer has
  nothing to feed it. Only a **replica** pulls, and a replica **admits nothing**:
  every entry it pulls is still re-verified with `AppendLog::append_raw`
  (`signer.verify(bytes, signature)` before storing), it re-derives but never
  re-enforces (ADR-0018), and every write surface it exposes returns a typed
  read-replica refusal.
- *Residual risk:* a valid signature only proves *authorship*, not *authority* —
  but the front-door bypass this used to enable is closed: a hostile peer can no
  longer land an ungated record on a **writer's** chain, because the writer
  never pulls. A **replica** may copy a semantically-hostile-but-validly-signed
  entry into its local copy, but a replica's chain is not authoritative and it
  admits nothing, so this corrupts only that replica's view (fork detection
  across replicas remains out of scope, below). The peer TCP port still has no
  transport authentication or encryption at all (Phase 3); a replica pulls only
  from the peers its operator configured. Who may *read* the chain over that
  port is the [replica-copy disclosure](#information-disclosure--the-replica-copy)
  entry below. Cross-community authority/fork resolution is Phase 3.

#### Tampering — the IPC channel, and peer-supplied entries

- *Threat:* a request or response on the wire is altered; a peer reorders or
  forks its log so replication corrupts the local chain.
- *Mitigation:* the JSON envelope is operational plumbing, not a signed payload —
  the *authenticated* content is the `StoredPayload` inside, whose signature and
  Blake3 content hash are checked on append. Replicated entries are appended via
  `append_raw`, which re-chains them onto the *local* tail (it does not import a
  peer's `prev_hash`), dedupes by content hash and signer, and leaves
  `verify_chain` intact; a peer cannot splice a break into our chain. A replica
  therefore keeps two records with the same bytes and different signers, so a
  copy signed by someone else cannot keep the genuine record out. The exception
  is a charter, which it holds by its bytes alone: a charter names no author, its
  founders sign inside it, and readers take the latest one on the log. Balances are *derived*
  from settlement records keyed by `proposal_id`, so a replayed or duplicated
  settlement record cannot double-apply.
- *Residual risk:* fork detection across replicas is out of scope (the gossip
  stub logs a warning and skips conflicting entries) — within a community there
  is one writer, so a fork is a Phase 3 inter-community question. The local DB
  is plaintext on disk under the default profile (the encrypted profile,
  ADR-0024, is the alternative).

#### Tampering — terminal output

- *Assets:* what an operator or member reads on screen, above all the summary
  `rrn wallet confirm` shows before signing.
- *Threat:* text someone else wrote (a memo, a listing title, a proposal body, a
  scanned card, a station's error message) carries a line break that forges a
  row, or a control sequence or direction mark that rewrites or reorders what is
  on screen.
- *Mitigation:* `rrn` shows such characters as escapes (`\n`, `\u{1b}`)
  instead of emitting them. A reply is cleaned once, before any text renderer
  sees it, so a field added later is covered; `body`, `description`,
  `initial_message` and `statement` keep their line breaks, with later lines
  indented. What does not come from a reply (scanned cards, the confirm
  summary's memo, a station's error to `rrn wallet`) is cleaned where it is
  formatted. `--format json` writes DEL, C1 and direction marks as `\u` escapes
  and parses to the same values.
- *Residual risk:* wrapping needs no control character: a memo padded with
  spaces can continue at the left edge of the next screen line. Look-alike
  letters are shown as written. An error message from the station behind the
  operator's socket is escaped but may span lines. A program that reads the JSON
  values must make them safe for its own display.

#### Tampering — two processes on one data directory

- *Threat:* a second `station run`, a restore or an `encrypt-in-place` starts on
  a directory a station is using, by accident or from a service manager. It
  takes over the socket, replaces files under the running daemon, or appends to
  the same log.
- *Mitigation:* `station run`, `init`, `restore`, `recovery restore` and
  `encrypt-in-place` first take an exclusive operating-system lock on
  `station.lock` in the data directory, and are refused while another process
  holds it. Under the encrypted profile `run`, `restore` and `recovery restore`
  lock the state directory as well as the boot directory, so naming the state
  directory as `--data-dir` does not get round it. The operating system
  releases the lock when the process ends, however it ends. A disk that cannot
  lock files is refused. In the log itself, an append takes SQLite's write lock
  before it reads the tail.
- *Residual:* the lock binds only processes that take it. An older release takes
  none: a new one notices an older daemon by its live socket, but an older
  `station run` started beside a new daemon is not stopped. Deleting
  `station.lock` under a running station lets a second process in. On a network
  disk, whether a process on another machine is excluded depends on the
  filesystem. `backup`, `recovery setup` and `vmk refresh` take no lock, because
  they run beside a live station.

#### Tampering — backup archives and restore

- *Assets:* the ledger, wallet, pairings and config a restore installs, and the
  data directory it installs them into. The restored `config.toml` names the
  executables the daemon runs, so a restore is also a code-execution surface.
- *Threat (forged archive):* an archive's second key wrap is an anonymous sealed
  box to the station's public key, so it authenticates nobody. Anyone who knows
  the station's address can build an archive that opens under the station's
  secret key, replace the real one where it is kept, and wait for a
  lost-passphrase recovery to restore it.
- *Mitigation:* every archive carries a manifest signed by the station key
  (ADR-0016, Clarification 2026-12-07) that names each file with its length and
  BLAKE3 digest and the tail of the log. Both restore paths verify the signature
  against the station key the archive names. The lost-passphrase path also
  requires that key to be the one the holders reconstructed, and refuses an
  archive with no manifest. Only `station.db`, `wallet.rrnwallet`,
  `paired_mobiles.json` and `config.toml` are accepted; any other name refuses
  the whole archive. The lost-passphrase path never installs the archived
  config: it is written beside as `config.toml.restored`.
- *Threat (damaged or half-applied restore):* a restore that overwrites files in
  place can stop half way, and a stale `station.db-wal` beside a restored
  database is replayed into it.
- *Mitigation:* the archive is unpacked into an owner-only staging directory
  inside the destination, where the ledger's chain, contiguity and every entry's
  signature are verified. A failure removes the staging directory and leaves the
  destination as it was. The swap is renames on one filesystem under an
  interrupted-restore marker, after the stale SQLite sidecars are removed, and
  while the marker exists the station refuses to start, to back up, or to
  migrate to the encrypted profile. Restored files are
  owner-only. A restore is refused while another station process holds the data
  directory, and a forced restore is refused over a directory whose recovery package
  belongs to another station.
- *Threat (a restore lets a shut-out key back in):* a backup holds nothing that
  happened after it was taken, so a key unpaired, retired or ended as a fake
  since then is paired and enrolled again, and a thief's copy syncs and pays on
  its first request.
- *Mitigation:* a restore leaves `restore_review.json`, and while it is there the
  station refuses every paired phone's request (as unavailable, so a phone keeps
  its pairing) and every carried delivery or bundle, by radio, SMS or paper. The
  restore prints, and `station restore-review` prints again, the time of the
  newest record in the backup and every key that is paired or enrolled, with the
  commands that shut one out. Where a forced restore replaces station files that
  are still readable, keys they had unpaired or ended are marked. The operator
  lifts the hold with `station restore-review --confirm`, which is refused while
  a restore is half done. `station encrypt-in-place` moves a pending review into
  the volume with the ledger, where it goes on holding members out.
- *Residual:* the station cannot know what it has forgotten, so on a new machine
  nothing is marked and the operator works from memory. The list names keys, not
  people. A confirmation is not checked against anything. A new pairing is still taken
  during the hold, because the operator confirms each one in person. A key that
  is unpaired but not retired can still submit by paper or radio, as it could
  before the restore.
- *Threat (a restore settles what a member meant to contest):* a dispute
  raised after the backup is gone, and its payment's window may have passed.
- *Mitigation:* while the review is pending the station settles nothing,
  resolves no dispute or equivocation case and charges no service. From the
  operator's confirmation each waiting payment has its whole window again, to
  settle and to be disputed, and service charges wait one window (ADR-0055).
- *Residual:* a dispute already in the backup keeps its jury, appeal and vote
  windows, and one whose time has run out closes at the first sweep. The review
  lists them. An operator can delay payments by restoring, again and again; the
  delay is on no log and shows in `station status` and to members as payments
  that do not settle. Governance is not held.
- *Residual:* a genuine older archive can be substituted for a newer one
  (rollback); it verifies, and the operator sees it only as the backup time and
  ledger length the restore prints. A passphrase holder who also has the wallet
  file holds the station key and can sign a manifest as the station. An archive
  made before manifests existed is still accepted with the passphrase, where the
  passphrase wrap authenticates it.

#### Information disclosure and tampering — the nightly copy

- *Threat:* the Linux timer (`deploy/linux/backup.sh`) puts archives on a second
  drive or machine, with an SSH key that has no passphrase on the station.
  Someone reads or destroys the copies, or the operator believes a copy exists
  that does not.
- *Mitigation:* nothing is copied until the operator names a destination. The
  archive is the sealed one above. A local destination on the filesystem of the
  station or of `/` is refused. Only a backup that finished, its copy included,
  is recorded for `status`, and the script deletes nothing: it replaces a
  day-of-month file, named for the machine, only with a newer complete archive.
- *Residual risk:* a holder of a copy can guess the passphrase offline without
  limit. The station's account, and anything it runs, can use the SSH key to
  overwrite or delete the copies, and under the encrypted profile the key sits
  outside the volume. A second partition of the same disk passes the filesystem
  check, as does an empty mount point on a third filesystem. The `last-backup` record is unsigned and `status` reports it
  as written. Nothing alerts the operator beyond `status` and systemd.

#### Repudiation

- *Threat:* the station denies having authored a settlement or vouch it wrote.
- *Mitigation:* every log entry the station writes — proposals, confirmations,
  vouches, and station-signed settlement/cancellation records — is signed by the
  station key and hash-chained, so authorship is attributable and tamper-evident
  (inherited from `rrn-ledger`/`rrn-storage`). The daemon's `tracing` logs record
  operations but are not themselves authenticated.
- *Residual risk:* as everywhere, non-repudiation rests on key secrecy; a holder
  of the station key acts as the station.

#### Information disclosure — the long-lived in-memory key

- *Threat:* the station secret key, decrypted once at `station run` and held for
  the process lifetime, leaks via a core dump, swap, `/proc`, or a memory-scraping
  attacker on the host.
- *Mitigation:* the passphrase is read without echo (`rpassword`) or from
  `RRN_PASSPHRASE` for non-interactive use; the wallet is argon2id +
  XChaCha20-Poly1305 at rest (`rrn-identity`). The socket's `0o600` mode keeps
  other local users out of the IPC channel. The wire protocol never carries the
  secret key (recovery moves *sealed* shards; reconstruction happens from
  holder-decrypted shards supplied as files).
- *Residual risk:* a daemon necessarily holds the key decrypted in RAM while
  running; per the device-trust assumption an attacker with code execution as the
  same user, or with physical memory access, can recover it. `RRN_PASSPHRASE`, if
  used, is visible in the process environment. The Linux service
  (`deploy/linux/rrn-station.service`) reads the passphrase from
  `/etc/railroad/passphrase`, owned by the account the station runs as, so root,
  that account and anything it runs can read it, and so can whoever holds the
  powered-off disk of a plaintext-profile station. Phase 0 does not lock memory
  or guard against swap.

#### Information disclosure — the replica copy

- *Threat:* someone who can reach a station's peer port (`[network] listen`)
  copies the whole chain with `log_range` — the vouch graph, payment memos,
  dispute statements, inquiry threads — without being a replica the operator
  runs.
- *Mitigation:* the replica method set (`peer_handshake`, `log_tail`,
  `log_range`) is served only to loopback (`127.0.0.0/8`, `::1`, and their
  IPv4-mapped forms) and to the exact addresses listed in `[network] replicas`
  (ADR-0020 Clarification, 2026-10-14); an IPv4 address and its IPv4-mapped
  IPv6 form count as the same address, on both sides. Every other source gets
  `PEER_NOT_ALLOWED` (`-32011`) with a constant message and is served nothing;
  the refusal is logged once per source (`gossip::PeerGate`, covered by
  `gossip::unlisted_source_gets_peer_not_allowed`). The default `listen` is
  loopback; a station bound beyond loopback with no replicas listed warns at
  startup, and `station peers list` prints the allowlist. Federation partners
  are never listed as replicas and never receive `log_range` (ADR-0029).
- *Residual risk:* a source address is network position, not cryptographic
  identity — an attacker who takes over a listed address on the LAN (or spoofs
  it on a path that allows that) is served the chain — and the TCP stream is
  plaintext, so a replica off the LAN should connect through a VPN or SSH
  tunnel. Loopback is always served, so any process on the station's own host
  can read the chain (the same host trust as the at-rest database). Cryptographic
  replica authentication waits for the Phase 3 hello (ADR-0029 §6).

#### Denial of service — malformed input, peer flooding, the single writer

- *Threat:* a malformed CLI line or peer message crashes the daemon; a peer
  floods the gossip port; the single-writer core is starved.
- *Mitigation:* a malformed request line is answered with an `INVALID_REQUEST`
  error and the connection kept open — one bad line never takes down the daemon
  (covered by the `ipc` integration test). The same holds one layer in: a
  malformed **hex field** inside an otherwise well-formed request — from the
  operator socket, a paired mobile, or the unauthenticated pairing routes — is
  rejected as invalid input (`/pair/start` and `/pair/finish` answer `400`), never a panic; the hex
  decoder walks bytes and refuses anything but ASCII hex digit pairs
  (RRN-A-013, covered by `audit_regressions`). Caller-supplied timestamps,
  cursors, and frame lengths use checked or saturating arithmetic. Each
  connection is handled on its own task but funnels through the single-threaded
  core, so there is no data race; the core processes commands serially. Should a
  command handler still panic, the core catches it, answers that caller with an
  internal error, and **exits the process** (status 70) rather than staying up
  with a dead command loop: a panic may have left the core's in-memory state or
  an open SQLite transaction half-applied, and the log on disk is the source of
  truth, so a supervisor restart that re-derives from the log is the recovery
  (the runbook runs `station` under `systemd` with `Restart=on-failure`). Every
  line-JSON surface caps its line (peer requests 4 KiB, local socket ≈ 8.25 MiB,
  peer responses ≈ 34 MiB) and closes the connection on overflow; the peer port
  also caps concurrent connections at 8, closes a connection that sends no
  request for 10 s, and gives a reply 60 s to drain; one `log_range`
  call reads at most 256 entries / 1 MiB in one bounded SQL page, and a replica
  pulls in pages from a cursor (RRN-A-025, covered by `peer_port`). A peer that
  errors only fails *that* gossip round.
- *Residual risk (panic → restart):* a request that reliably panics a handler
  still costs a restart each time it is sent — availability, not integrity. No
  such input is known; one found is a bug to fix, not a mitigation gap to accept.
- *Residual risk:* there is no rate-limiting on the socket, the peer port, or
  the mobile listener: the peer port's connection cap bounds how many are served
  at once, not how often one source reconnects, so a flood of connections can
  still crowd out a replica's round. The mobile listener bounds what a caller
  holds open, not how often it asks (see
  [Mobile–station transport](#mobilestation-transport)). What a member can put
  on the log through these doors is limited by the write allowance (see
  [filling the permanent store](#denial-of-service--filling-the-permanent-store));
  the operator's socket is not. A replica's pull cursor is in memory, so a
  replica restart re-pulls the chain once (deduplicated on append). Phase 2
  bounded the *size* of what each surface accepts (bundle caps,
  `MOBILE_BODY_LIMIT`, framing/paper/SMS reassembly bounds) and the *time* an
  unreachable peer can cost (`PEER_DIAL_TIMEOUT`), but did **not** add rate
  limiting; that remains a [known limitation](#known-limitations).

#### Elevation of privilege

- *Threat:* a CLI client performs an action it should not, or a peer's data
  causes the daemon to take a privileged action.
- *Mitigation:* the CLI has no privileges the socket owner does not already have
  (it *is* the owner); there is no privilege separation to escalate across in
  Phase 0. Peer input can only ever result in appending validly-signed entries
  the derivation layer already constrains (nonce ordering, signer/receiver
  checks, exactly-once settlement) — it cannot invoke arbitrary daemon
  operations, because the gossip surface exposes only `peer_handshake`,
  `log_tail`, and `log_range`.
- *Residual risk:* replay/double-spend protection lives in `rrn-ledger` (see its
  Elevation-of-privilege entry); the station layer adds no new ledger authority.

### `rrn-marketplace`

Discovery and intent on top of the ledger: signed listings, inquiries against
them, and search over open listings. It adds no new money path — a completed
sale settles as an ordinary `rrn-ledger` transaction — so its threats are about
*fraud, gaming, and spam* on the discovery layer rather than about credit
integrity (which the ledger already owns).

**Assets:** the authorship and content integrity of a listing; the binding
between a listing and the transaction that fulfils it; fair discovery (open
listings actually surface); a buyer's protection against a lister who takes
credit and never delivers.

> **Where the marketplace UI work leaves this (supersedes the data-model framing).** The data-model work could say that
> no network surface reached any of this, because nothing in the workspace
> depended on `rrn-marketplace`. **That is no longer true.** The marketplace UI work makes
> `rrn-station` its first dependent: the daemon holds the search index, rebuilds
> it from the log at startup, keeps it in step as listing records are appended or
> replicated, and serves two **read** methods to paired mobiles —
> `marketplace_search` and `marketplace_listing`. Two gaps the data-model work named as deferred
> are closed by that same wiring (the search `limit` clamp and the expiry sweep,
> both below).
>
> **The marketplace RPC work adds the first marketplace writes reachable over a socket**, so the
> earlier note that "every marketplace write is unreachable" no longer holds
> either. `marketplace_create_listing`, `marketplace_close_listing`, and
> `marketplace_announce_need` append listing and need records, signed by the
> **station's own wallet**, and `marketplace_my_listings` / `marketplace_matches`
> read back what the station itself published or sought. All five are on the
> **operator's Unix socket only** — `route_channel_method`'s allowlist is an
> explicit match and none of them appear in it, so no paired mobile can reach a
> marketplace write. That matters for two of the properties below: the close
> path signs `ProviderClosed` and so is bounded by
> `closer_is_entitled` exactly as a member's own close is (the station is the
> provider here, not a third party attesting), and the operator socket is
> already the trust boundary where `propose` and `vouch` spend the station's key.
> Anyone who can reach that socket can already move the station's credit;
> publishing a listing under its name is strictly less than that.
>
> **Correction (October 2026 audit).** The sentence above about paired mobiles
> describes the RPC work as it landed and is no longer true. The mobile channel
> now carries member-signed marketplace writes — `submit_listing`,
> `submit_listing_update`, `submit_listing_close`, `submit_inquiry`,
> `submit_inquiry_message`, `submit_inquiry_close`, `submit_contract`, and
> `submit_contract_termination` — each refusing a record whose signer is not
> the authenticated mobile, and each going through the same append helper (and
> the same replay rules) as the operator path. See
> [Recurring contracts and the charge sweep](#recurring-contracts-and-the-charge-sweep)
> for what a member-signed contract may commit to.
>
> Two things are still deferred and named here rather than in a task doc. A
> **member's** marketplace writes — a phone signing its own listing, which the
> station records without holding the key — arrive later, and are a different
> authorization question from the operator path above: the envelope's signer must
> equal the record's provider, as `submit_vouch` already requires. And the
> `Requirements` enforcement that turns recorded provider intent into an access
> check arrived with the inquiry flow; see *Requirements are asked once, when an
> inquiry is admitted*.

#### Spoofing — publishing or editing as someone else

- *Threat:* a member publishes a listing under another member's name, or edits or
  withdraws a listing that is not theirs, to misdirect trade or damage a rival.
- *Mitigation (shipped):* every marketplace record is a
  `SignedPayload`, and each append helper checks the envelope's signer against
  the claim inside the record before writing.
  `lifecycle::append_listing_created` refuses a listing whose signer is not its
  `provider`; `append_listing_updated` refuses an update whose signer is not the
  listing's provider **and** refuses one whose own `signed_by` disagrees with who
  actually signed it, so a record whose content contradicts its signature is
  rejected rather than resolved in favour of either. `Listing::id` is the Blake3
  of the remaining fields, so a listing cannot be edited into a different offer
  while keeping the identity buyers know it by.
- *Residual risk:* only the write allowance (ADR-0054) limits a member
  publishing under *their own* name — see [Listing spam](#listing-spam).

#### Tampering — a record that never passed the write path

- *Threat:* the append guards above are local. A replicated entry arrives through
  `AppendLog::append_raw` (gossip) and never touches them, so a peer that
  writes whatever it likes into its own log could otherwise export forged updates
  and closes into ours.
- *Mitigation (shipped):* **replay re-applies the same
  authorization rules it would have applied on the write path.**
  `lifecycle::scan` — the single traversal behind both the append guards and the
  state machine — skips any record whose signer was not entitled to write it,
  ignores anything appearing before the listing's creation entry, and refuses a
  creation record that fails `Listing::validate`. An unauthorized record is not
  evidence of anything, so dropping it during replay means the two paths agree by
  construction rather than by two sets of rules kept in step by hand. A test
  appends impostor-signed records directly, bypassing the helpers exactly as
  replication does, and asserts replay reaches the verdict the write path would
  have.
- *Residual risk:* this establishes *who may say what about a listing*, not
  whether what they said is true. A provider is free to describe an offer
  dishonestly; that is [listing fraud](#listing-fraud--the-lister-never-delivers)
  and reputation, not authorization, is what stands against it.

#### Elevation of privilege — the station signing beyond its remit

- *Threat:* the station holds a key and runs unattended, so a compromised or
  misconfigured station could sign marketplace records that look like member
  decisions — most damagingly, withdrawing a member's offer and making it read as
  the member's own choice.
- *Mitigation (shipped):* `lifecycle::closer_is_entitled` splits close
  authority by reason. The provider may close their listing **only** as
  `ProviderClosed`; the station may close it **only** as `ExpirationReached` or
  `StationCleanup`. The station may attest to what happened with no party present
  (ADR-0005) but may never claim a member withdrew an offer, and the reason is
  inside the signed content, so the record itself carries which kind of authority
  produced it. Both directions are enforced on write and again on replay. The
  page of an ended key's listing also reads `StationCleanup` with no close
  record (ADR-0049): the station-signed ending is what it stands on.
- *Residual risk:* a compromised station can still close listings as
  `StationCleanup` — a denial of service against its own members' discovery, but
  one that is attributable in the log and cannot be disguised as a member's
  decision.

#### Tampering — a sale attested for a payment that bought nothing

- *Threat:* a proposal's `listing_id` is the payer's own claim, and every settled
  payment naming a listing used to consume a unit of its stock. A member could
  sell out a competitor's listing — and push it out of browse — by paying a
  second key of their own one centicommon at a time, with the station signing
  each false sale under the authority members trust it with (ADR-0005).
- *Mitigation (shipped):* the settlement sweep signs a `StockConsumed` only for a
  positive payment from a buyer to the listing's provider that matches an agreed
  inquiry on that listing, by that buyer, at exactly that price, which no earlier
  attested payment of the same buyer and amount has used
  (`inquiry::purchases_entitled`, checked in `Core::attest_sale`). The agreement
  is judged by the log up to it (ADR-0010, Clarification 2027-01-01), so neither a
  later price edit nor a change in the buyer's standing stops the sale consuming
  stock. Every other listing-linked payment settles normally and consumes
  nothing; the attestations are re-read per payment, so two payments against one
  agreement in one sweep take one unit. A payment that settles because its
  dispute was rejected or lapsed is attested by the same rule when the dispute
  resolves (ADR-0014 §5, §6); an upheld dispute voids the transfer and consumes
  nothing. Tested in `rrn-station`'s core tests.
- *Residual risk:* attestations already on a log stand — replay still counts every
  station-signed `StockConsumed`, and station-signed history is not rewritten.
  `listing_id` on a proposal remains an unvalidated claim at admission (the
  ledger sits below the marketplace); only the attestation is gated. A zero-price
  goods listing is never decremented by a payment (its provider closes it), and
  neither is a negative-priced commons pool paid as a subsidy (a payment request,
  never a purchase). The
  agreement must exist when the payment settles, not before the payment in log
  order. A listing can expire, sell out or close before a sale settles, and a
  dispute makes that likelier: such a sale is attested all the same, and
  neither reopens the listing nor changes why or when it ended. A provider's
  edit states the units left, and only a sale attested after it comes off
  (ADR-0010, Clarification 2027-01-02), so an edit written from a view read
  before a sale settled leaves the count one unit high for each such sale. Sales left un-attested
  by an earlier build are not backfilled.

#### Tampering — the derived index disagreeing with the log

- *Threat:* search answers from two derived stores rather than from the log. If
  either drifted, the marketplace could show offers that are closed, hide offers
  that are open, or return a listing under an identity nothing else knows it by.
- *Mitigation (shipped):* **the index is authoritative over nothing.**
  Both the `listings_index` table and the tantivy index are rebuilt from a full
  replay by `search::SearchIndex::rebuild`, deleting the tantivy directory is
  always a safe repair, and a test pins that a rebuild reproduces exactly what
  incremental maintenance produced. Rows store only what the log says
  (`active`/`closed`); expiry is applied against the caller's `now` at query time,
  so a row cannot rot into a wrong answer as the clock moves. A listing decoded
  back out of the index takes its id from the row's primary key and never from
  the decoded bytes, because an updated listing deliberately keeps the id it was
  published under while its content moves on — trusting the recomputed id would
  silently detach every edited listing from its own history. The index leaves
  out the listings of ended keys (ADR-0049), and is rebuilt whole at an ending
  and at an enrolling again.
- *Residual risk:* the tantivy index sits outside the SQLite transaction that
  writes the log, so the two **can** diverge — the cost ADR-0010 accepted
  knowingly when it chose tantivy over FTS5. Divergence degrades discovery until
  a rebuild; it cannot corrupt the log or move credit.
- *Mitigation (shipped — closes the earlier gap):* the expiry sweep is
  wired. `Core::do_expire_listings` runs on a timer
  (`timers.listing_expiry_interval_secs`, default 300s), finds every listing whose
  derived state is `Expired`, and appends a station-signed `ListingClosed
  { ExpirationReached }` — the ADR-0005 station-as-signer pattern. The station can
  sign only `ExpirationReached` and `StationCleanup`; `CloseReason::station_may_sign`
  is what stops a station ever claiming a provider withdrew an offer. The log no
  longer accumulates listings that are expired in fact and open on paper.
- *Residual risk:* sweep latency is still latency — a listing can be expired for
  up to one interval before the record exists. This never decides whether a stale
  listing can be bought, because `Expired` remains a real state every reader
  treats as not-for-sale (`compute_state` reports it, `compute_all_active` omits
  it, the index query filters it, and the sweep drops it from the browse index).
  The sweep makes the derivation a fact on the log for peers replicating it; it is
  not what protects a buyer.

#### Denial of service — filling the permanent store

*Assets:* the station's disk, and the replay time of every derived view, neither
of which junk on an append-only log ever gives back.

- *Threat:* a paired member, or their broken phone, submits small valid records
  in a loop. Size limits on each record do not stop it.
- *Mitigation:* a write allowance for each member
  ([ADR-0054](adr/0054-a-members-daily-write-allowance.md)): 4 MiB, refilling at
  1 MiB a day, charged 512 bytes for each record presented plus the bytes newly
  kept on the log, in the outbox chain tables and in the stored receipt.
- *Threat:* a storage limit is turned against a member, so that they cannot
  confirm, dispute, vote or end a contract in time.
- *Mitigation:* records with a deadline are never refused for the allowance.
  Each such kind is bounded by something else (one for each payment, juror,
  voter or inquiry; fifteen spends for each certificate), listed in ADR-0054.
  They are charged, so a member who only sends them still runs out for
  everything else.
- *Threat:* any number of entries can be signed at one outbox position
  ([ADR-0052](adr/0052-an-outbox-position-is-not-a-promise.md)), so a loop needs
  no new position.
- *Mitigation:* each is judged and charged like any other entry. The position
  keeps only its first, and a carried one refused with nothing stored for it
  gets no delivery row.
- *Threat:* entries that verify for nobody, changed by a byte each time, leave
  a stored receipt each time.
- *Mitigation:* a receipt in which no entry verifies is not stored.
- *Threat:* records that cannot wait keep arriving after the allowance is gone,
  each padded with old entries to earn a receipt many times its size.
- *Mitigation:* out of allowance no receipt is stored. The answer goes back at
  once.
- *Threat:* a courier, or whoever picks up a sheet, brings a delivery again and
  again to use up its author's allowance.
- *Mitigation:* a carried delivery is charged to its author only for what it
  newly makes the station keep. The courier pays nothing. An entry whose signatures do not verify charges nobody it names, and
  on the sealed channel a member can present only their own entries (ADR-0047).
- *Threat:* a stranger makes a new key for each delivery over radio, each with a
  full allowance.
- *Mitigation:* every key that is neither paired nor enrolled shares one
  allowance.
- *Residual risks:* the allowance is in memory, so a restart refills it, and a
  replica has none because it admits nothing. The operator's socket is not
  limited. Reading costs the station work and is not charged. Records that are
  taken out of allowance push it below zero, which delays the member's other
  records. Strangers can use up their shared allowance and delay each other's.
  The chain tables are still never pruned; they are now bounded by what is
  charged for them.

#### Denial of service — what a member may write onto a permanent log

- *Threat:* the log is append-only and replicated to every station in the
  community, so an unbounded member-writable field is a community-wide storage
  cost that can never be reclaimed.
- *Mitigation (shipped):* listing text is bounded — `MAX_TITLE_BYTES`
  (200) and `MAX_DESCRIPTION_BYTES` (8 KiB) — and `category` must come from the
  controlled `CATEGORIES` vocabulary rather than being free text. The category
  bound is not only about size: a marketplace category and a reputation
  `DomainTag` are the same namespace, so free-form categories would let a member
  invent a reputation dimension they were the sole participant in. Twelve
  validation rules run on creation, and again on the result of every patch, so an
  update cannot produce a listing that could not have been published.
- *Residual risk:* the bounds cap one record, not how many records a member may
  write. See [Listing spam](#listing-spam).

#### Denial of service — the cost of indexing and searching

- *Threat:* discovery must not become a way to make the station do unbounded work,
  since the core thread is the single writer for everything including payments.
- *Mitigation (shipped):* ranking reads provider standing **only** from
  the reputation snapshot cache (`get_cached_profile`, a tolerance of one day or
  two refresh intervals, whichever is longer) and memoizes it per provider within
  a search, so a page of fifty results from one prolific provider is one lookup
  rather than fifty. A cache miss
  ranks the provider as unscored rather than triggering a replay — scoring is O(N)
  in the log and anchoring made it O(V·N), so a search must never be able to
  provoke one. A hit has to pass both the structured filters, which run in SQLite,
  and the text match.
- *Threat:* search text is a member's input to that one thread. It used to go to
  the index's query parser, which recurses once per level of nesting: about two
  thousand opening parentheses, far under the request size limit, overflowed the
  core thread's stack. A stack overflow aborts the process without unwinding, so
  the core's panic containment never ran, and any paired member could halt the
  station again after each restart.
- *Mitigation (shipped):* search text is plain words, split by the index's own
  tokenizer and never parsed as query syntax. Over 256 bytes or 32 terms it is
  refused, on the operator socket and the member channel alike.
- *Mitigation (shipped — closes the earlier gap):* result size is no longer
  the network caller's choice. `marketplace_view::search` clamps `limit` to
  `MAX_SEARCH_LIMIT` (100) before the query reaches the index, and every caller
  goes through it: the RPC work added a second transport (the operator socket's
  `marketplace_search`) and routed it through the *same* `run_marketplace_search`
  the channel method calls, rather than a parallel path that would have needed its
  own clamp to be remembered. The clamp overrides rather than rejects, so an
  oversized request gets a bounded page instead of an error, and no single request
  can become an unbounded index read.
  Inside the crate `SearchQuery::limit` is still honoured as given — `find_matches`
  passes `usize::MAX` deliberately, to rank the whole candidate set before
  truncating — which is why the clamp lives at the network boundary and not in the
  crate.
- *Residual risk:* `reputation_at_creation` **is** computed by a replay
  (`score_at`), once per listing at index time. That is the one place the cost is
  affordable and it is paid off the search path entirely, but a burst of new
  listings is a burst of replays, and only the write allowance (ADR-0054) bounds
  how many one member can make. **The RPC work
  shipped the first write surface that can produce such a burst and did not add a
  budget** — deliberately, because that surface is the operator's own socket, where
  the only caller who can drive it is the one who already holds the station's key
  and could spend its credit instead. The budget becomes load-bearing with paired mobiles,
  which is the first path letting a *member* publish over the network, and it
  should be a per-identity publication limit rather than a per-request one:
  clamping one request does nothing about a thousand of them. Note also that
  `marketplace_my_listings` derives every listing from the listing records on
  each call, on the same single writer thread, so its cost grows with the market.
- *Residual risk:* the clamp bounds one request, not the **rate** of requests.
  Nothing limits how often a paired mobile may search, and a startup index rebuild
  and each expiry sweep read every listing record on the single writer thread. A
  per-mobile read budget is the same fix already named for the reputation read path
  in the reputation-read surface, and it should cover both.

#### Information disclosure — offers and demand are both public

- *Threat:* a listing states what a member has, and a `Need` states what they
  lack. Both are signed records on a log that replicates to the whole community,
  so both are permanently readable by every member and every station.
- *Mitigation:* none, by design — discovery requires disclosure, and a
  marketplace nobody can read is not a marketplace. What *is* controlled is that
  nothing beyond the offer travels: a listing carries no location, no contact
  route, and no counterparty, and `federation_visible` and
  `requirements.federation_only` must both be `false` in Phase 1 (validation
  rejects `true`), so nothing leaves the community until federation ships a
  mechanism that honours the flag rather than a promise nothing enforces.
- *Residual risk:* a `Need` is a standing, attributable statement that a member
  wants something — useful to a price-gouger or to anyone building a profile of a
  household's circumstances, and it cannot be retracted from the log once said.
  Needs carry no expiry sweep either; `valid_until` only stops them matching.
  Whether needs should be ephemeral rather than logged is worth revisiting when
  the marketplace UI work exposes them and real members start writing them.

#### Requirements are asked once, when an inquiry is admitted

- *Threat:* `Requirements` lets a provider say a buyer must hold a minimum
  reputation or be a community member. A requirement that is displayed but not
  checked is worse than none, because it tells a provider they are protected when
  they are not.
- *Mitigation (shipped):* what the data-model work guarantees is that the requirement is
  *reachable*. `min_reputation` is rejected above the highest composite anyone can
  currently attain (derived from ADR-0009's dormant-dimension weights, never a
  literal), so a provider cannot publish an offer that is arithmetically closed to
  every member; the bound only ever moves up as dimensions come online, so it is a
  create-time gate and is never re-applied on read. It is compared against the
  capped, public composite, never the raw score, which exists only to make
  anchoring computable.
- *Mitigation (shipped):* the station checks both against the buyer when it
  admits an inquiry, through either door (`inquiry::append_inquiry_opened`), with
  the capped composite read from the snapshot cache.
- *Residual risk:* that is the one time they are asked (ADR-0010, Clarification
  2027-01-01). A provider can say yes to a buyer whose standing has since fallen
  below the minimum, and a replay does not check an inquiry that reached the log
  some other way. Nothing binds the provider until the provider signs the grant,
  and any new way to admit an inquiry has to ask there.
- *Residual risk:* every listing and every paired member is in the station's one
  community, so `community_member_only` excludes no paired member.

#### Listing fraud — the lister never delivers

- *Threat:* a member posts a listing, the buyer transacts, and the good or
  service never arrives.
- *Planned mitigation (building on `rrn-ledger`):* a sale is not final on
  posting — it settles through the ledger's bilateral confirmation + settlement
  window (the Tier 1/2 oracle), so credit is not released until the buyer
  confirms delivery, and a non-delivery leaves the transaction
  unconfirmed/disputed and dents the lister's reputation (`rrn-reputation`).
- *Residual risk:* **the binding between a listing and the transaction
  that fulfils it does not exist yet**, so none of the above is wired. ADR-0010
  decided that `listing_id` belongs on `TransactionProposal` and deferred the
  field itself to a later milestone; until it lands, a settled transaction carries no record of
  which offer it answered, and a dispute cannot be tied back to what was promised.
  The field must be **omitted** from a proposal's CBOR when absent rather than
  encoded as null — `TransactionProposal` recomputes its id from its encoded
  bytes, so a new key present in every map would change the recomputed id of every
  proposal already on the log and break the confirmations and settlements
  referencing them.
- *Residual risk:* a scam conducted entirely off-ledger (payment arranged
  outside the system) is out of scope; the first victim of a new defrauder is
  unprotected — reputation only punishes *after* the fact.

#### Reputation gaming via fake transactions

- *Threat:* colluding identities run wash sales against each other's listings to
  manufacture positive transaction history and inflate standing.
- *Mitigation (shipped):* this threat is owned by `rrn-reputation` and its
  answer is in place (ADR-0038) — only events between enrolled identities earn
  standing, the scorer credits at most one event per dimension per trailing
  week, and identity anchoring holds every dimension at 1.0 until a chain of
  vouches from a founder reaches the identity, so a ring of self-dealing
  accounts needs an in-person enrollment per account and scores slowly.
  See [Sybil clusters and manufactured
  standing](#sybil-clusters-and-manufactured-standing), which also records
  what those measures do *not* stop.
- *Mitigation (shipped):* the marketplace side is that standing actually
  affects discovery — search ranks relevance **multiplied** by a provider's
  current composite, so manufactured standing does lift a listing, and the
  reputation defences above are what bound how much of it can be manufactured.
- *Residual risk:* collusion among genuinely-vouched real members is hard to
  distinguish from honest trade; quantitative detection is deferred to Phase 3.
- *Residual risk:* nothing yet feeds marketplace activity *back* into reputation.
  `domain_competence` — the dimension a category was made a controlled vocabulary
  to protect — is still structurally `0.0`, and its first inputs arrive with
  the marketplace transaction flow. Wash sales against listings therefore buy nothing extra
  today, and the moment they could is the moment that dimension goes live.

#### Listing spam

- *Threat:* an identity floods the marketplace with junk listings to bury real
  ones or degrade discovery.
- *Mitigation (shipped):* listings are signed, so every one is
  attributable to an identity whose creation is Sybil-bounded by vouching; each is
  bounded in size (200-byte title, 8 KiB description) and confined to the
  controlled category vocabulary; and ranking multiplies relevance by the
  provider's current standing, so a flood from a new or unvouched identity ranks
  below established members rather than burying them. A listing is content-
  addressed and `append_listing_created` refuses a duplicate id, so the same
  listing cannot simply be posted repeatedly.
- *Residual risk:* **no count limit exists.** A vouched member may publish
  *distinct* listings for as long as their write allowance lasts (ADR-0054),
  each permanently replicated to every station in the community, and low ranking
  hides them from search without removing their storage cost. Ranking is a
  discovery defence, not an admission-control one. The RPC work exposed
  publishing over a socket without adding one, which is defensible only because
  that socket is the operator's own (see the note at the head of this section);
  the paired-mobile work exposes it to paired mobiles, and that is where the budget has to land
  rather than being deferred again.

#### Recurring contracts and the charge sweep

- *Threat:* a service contract is a direct debit. The buyer signs it once and
  the station's charge sweep then appends a station-signed `ContractCharge` per
  period, on the single core thread, with no party present and no pass through
  the transaction engine's tier gate. The October 2026 audit showed what an
  unbounded contract does with that: a one-second cadence, four billion
  periods, and a buyer-chosen `started_at` of zero made one sweep append a
  charge for every second since the epoch — forever, and again after each
  restart. A second chain moved credit the wrong way: a buyer offered a
  *negative* price on a Services listing, the provider accepted it, and every
  period then debited the provider.
- *Mitigation (shipped):* **the terms are bounded, on the write path and again
  on replay.** `Listing::validate` (for a listing's recurring terms) and
  `ServiceContract::validate` (for the contract's snapshot of them) both
  enforce: a custom period of at least `MIN_CUSTOM_PERIOD_SECS` (one hour); at
  most `MAX_DURATION_PERIODS` (366) periods, which is the lifetime bound on
  period charges per contract; a notice period of at most
  `MAX_NOTICE_PERIOD_DAYS` (366); and an early-termination penalty in
  `0..=MAX_CONTRACT_CHARGE_CENTI`. The contract's per-period amount must be in
  `1..=MAX_CONTRACT_CHARGE_CENTI` — positive, and under the Tier-3 floor
  (ADR-0011), because a contract charge is a balance move the tier gate never
  sees. `contract::scan` calls the same `validate`, so a contract admitted
  before these bounds existed is skipped on replay (never a halt), and the
  sweep never charges it.
- *Mitigation (shipped):* **one sweep cannot loop on one contract.** The
  sweep appends at most `MAX_CHARGES_PER_CONTRACT_PER_SWEEP` (24) period
  charges per contract; a longer backlog after downtime lands over successive
  sweeps. The once-only early-termination penalty does not count toward the
  cap, and is levied only once the backlog has cleared — so whether a
  termination counts as early is the same however long the station was down.
  So is whether a provider's penalty is waived: a provider's termination
  charges every overdue period at the door, without the cap, before it is
  appended (ADR-0010 Clarification (2026-12-07) point 4).
- *Mitigation (shipped):* **the schedule and the notice window run from
  admission (ADR-0022).** Period `i` falls due at the contract's admission plus
  `i` periods, and a termination takes effect at its own admission plus the
  notice period, with saturating arithmetic throughout. The buyer's
  `started_at` and the terminator's `requested_at` stay in the signed records
  as testimony and enter no arithmetic, so neither can back-date a backlog of
  charges or shorten a notice window. The contract views report the admission
  anchor as `started_at`, so it agrees with `next_charge_due`.
- *Mitigation (shipped):* **a buyer cannot flip who pays whom.** On Goods and
  Services an opening offer, a counter-offer, and an agreed price must all be
  `>= 0`. On Commons a negative amount is a subsidy, allowed only when the
  provider's own signed listing is priced below zero; a Commons listing at or
  above zero negotiates like Goods. The rule is checked against the listing in
  all three inquiry append paths and in `inquiry::scan`, where a record that
  breaks it is skipped.
- *Mitigation (shipped):* **no self-dealing inquiry.** An inquiry whose buyer
  is the listing's own provider is refused at the front door (before the
  requirements gate, so the error names the reason) and skipped on replay. One
  identity can no longer agree a contract with itself.
- *Mitigation (shipped):* contract charges count toward the debt floor and are
  floor-checked themselves (ADR-0018 Clarification (2026-10-12) point 2; see
  [unbounded debt](#elevation-of-privilege--unbounded-debt-adr-0018)): a
  contract is refused at signing unless its first period fits, and each period
  or penalty is checked against its debtor before it is appended, so a buyer
  with several contracts is held at the floor across all of them. A held-back
  period is retried while due and shows as `in_arrears`.
- *Mitigation (shipped):* a provider who ends a contract while a period is due
  and uncharged owes no early-termination penalty (ADR-0010 Clarification
  (2026-12-07); see
  [unbounded debt](#elevation-of-privilege--unbounded-debt-adr-0018) for the
  residuals). The termination doors charge the due periods first, so only a
  period the buyer's floor refused counts. The contract detail view reports it
  as `penalty_waived`.
- *Residual risk:* an inquiry's TTL still runs on party timestamps
  (`opened_at`, `sent_at`) — only its arithmetic saturates — so a party can
  keep a quiet inquiry from reading stale by dating a message in the future.
  An agreed inquiry still needs the provider's grant, so this delays an
  expiry; it moves no credit.
- *Mitigation (shipped):* **an agreement is judged by the log up to it**
  (ADR-0010, Clarification 2027-01-01). An inquiry is judged by its listing as it
  read at the open's log position, a contract by its inquiry at the contract's,
  and neither by a standing read later. So a price edit, a closed listing, or a
  fallen or unreadable standing cannot hide a contract, stop its charges, block
  its termination, drop an early-termination penalty, or turn a raised price into
  the buyer's offer.
- *Mitigation (shipped):* **a yes to a recurring service has an end** (ADR-0010,
  the second Clarification of 2027-01-01). The buyer has seven days from its
  admission to sign the contract, and until they do the provider may take it
  back. Between a take-back and a contract, log position decides, so a take-back
  cannot undo a signed contract or a late contract revive a withdrawn yes.
- *Residual risk:* the provider is still bound for up to seven days if the buyer
  signs first: whichever the station admits first wins. The seven days are asked
  when the station admits the contract and not on replay, so a replica's
  `sign_up_by` comes from its own admission times. An app that does not read
  `sign_up_by` still offers to sign up after it and is refused, and shows a yes
  taken back as a decline.
- *Mitigation (shipped):* **nobody is held to a member the community has put
  out** (ADR-0010, Clarification 2027-01-01). Once a party's enrollment has
  ended, or a proven equivocation stands against them, the other party may end a
  contract with them at once with no fee, and the put-out party gains nothing.
  A termination is judged by the log up to its own position, and unpairing alone
  counts for nothing.
- *Residual risk:* nothing ends by itself, and the put-out member cannot stop
  their own charges: an unpaired phone can send no termination, and one that can
  still pays notice and fee. Until the other side leaves or the contract runs
  out, a buyer whose enrollment ended is charged from the Commons they hold, and
  one with a proven equivocation down to the debt floor. An ending recorded
  by mistake, or an equivocation a jury has yet to overturn, opens the free exit,
  and a contract left by it stays left. A read replica pins these records to its
  own key, so it reads such a termination as an ordinary one.
- *Residual risk:* a buyer who takes the listed price names no number, so an edit
  admitted just before their open sets a price they may not have seen. No credit
  moves until they sign the payment or the contract, which shows the amount.
- *Residual risk:* replay still validates each record with today's rules. A later
  version with tighter listing or contract limits would drop older records unless
  the limit applies only from a log position on.
- *Mitigation (shipped):* **a fixed-price recurring listing is priced in the
  contract range** (ADR-0010, Clarification 2026-10-09). A recurring listing
  that does not invite offers (`negotiable: false`) must be priced
  `1..=MAX_CONTRACT_CHARGE_CENTI`, since its listed price is the only amount a
  contract on it can carry. `Listing::validate` refuses anything else
  (`RecurringPriceOutOfRange`) at publish and at every patch, and replay skips
  an out-of-range creation record, so no inquiry or contract can attach to such
  a listing. A negotiable recurring listing is unaffected: its price is an
  opening ask, and the contract validator bounds the agreed amount.
- *Residual risk:* that rule is checked on replay against the creation record
  only. A listing admitted before the rule at an out-of-range fixed price and
  later patched into range would have its creation record skipped, hiding any
  contract agreed after the patch. No such listing existed on any log when the
  rule shipped, and no pilot had started. Replay does not re-validate patches
  for any listing rule; that is a standing residual, not specific to this one.
- *Residual risk:* charges already appended for a contract that the new bounds
  now invalidate stay on the log and in balances. Station-signed history is not
  rewritten; the sweep simply stops adding to it.

### `rrn-reputation`

A member's standing, *derived* from signed evidence (settled transactions,
attestations) rather than asserted. Because a score is a computation over the
log, the threats are attempts to poison the evidence set or to manufacture
standing, not to tamper with a stored number (which hash-chaining already
prevents).

**Assets:** the re-derivability of a score from signed, content-addressed
evidence; the honesty of the evidence set; resistance to manufactured or
inherited standing.

> As of the Phase-2 test-suite work, every scoring query is answered from a
> `ScoringContext` (`rrn-reputation::context`): a single in-memory, per-query view
> of the log prefix `[1, max_seq]`, indexed by address and memoized, built once
> and dropped when the query returns. It persists nothing and adds no table, so
> the "reputation is never stored authoritatively" mitigation is unchanged — a
> context is exactly as re-derivable as the profile it produces, and the
> `reputation_snapshots` table remains a droppable cache (ADR-0009).

> As of the marketplace work a score has a second consumer: search ranking multiplies text
> relevance by the provider's current composite, read from the snapshot cache
> ([`rrn-marketplace`](#rrn-marketplace)). That makes standing worth
> manufacturing for commercial reasons as well as social ones, and it is why the
> marketplace section treats the reputation defences here as *its* Sybil
> mitigation rather than restating them.

> Implemented against [ADR-0009](adr/0009-universal-reputation-algorithm.md),
> which locks the algorithm at the federation-protocol level: no station operator
> can retune weights, decay, bands, or the Sybil constants, so "score my community
> generously" is not a reachable configuration.

#### Reputation laundering / whitewashing

- *Threat:* a member with bad standing abandons the identity and starts fresh,
  or attempts to carry standing to a clean identity, to escape a bad history.
- *Mitigation (shipped):* reputation is **non-transferable** — it is
  derived from log evidence bound to the identity keypair
  (`rrn-reputation::scoring`), never a stored token that can be moved, and a fresh
  identity replays to an empty profile.
- *Residual risk:* identity churn is only as expensive as vouching makes it;
  whitewashing by starting over is *mitigated, not eliminated*, and is a known
  limitation carried from the identity layer. Abandoning an identity also costs
  nothing in Phase 1 because there is no negative evidence to escape — cancelled
  transactions score neutral and no fraud finding exists yet.

#### Attestation farming

- *Threat:* colluding identities issue each other positive attestations to
  inflate scores.
- *Partial mitigation (shipped):* the velocity cap below credits at most one
  attestation per trailing week, only vouches and settled confirmations between
  enrolled identities count (ADR-0038 §8, §10), and all inputs decay
  (`rrn-reputation::decay`), so farmed standing has to be continuously re-farmed.
- *Residual risk:* **this is the largest known Phase 1 gap.** With no fraud-finding
  mechanism, every attestation counts as accurate, so attestation accuracy rewards
  sustained activity, not correctness — writing one vouch a week is itself a way
  to raise the dimension (ADR-0009, Consequences). Weighting attestations by the attester's own
  standing and discounting reciprocal or clustered ones needs the graph analysis
  deferred to Phase 3; retroactively marking an attestation wrong needs fraud
  findings (a later phase). Sophisticated collusion inside a real vouch cluster remains
  hard to detect.

#### Time-decay gaming

- *Threat:* a member times their behavior to exploit the decay curve — front-load
  good conduct, then coast on a slowly-decaying score.
- *Mitigation (shipped):* decay is continuous rather than stepped
  (`rrn-reputation::decay`, fractional months), so there is no cliff or reset
  boundary to time behavior against.
- *Residual risk:* the 0.1/month rate is a policy tradeoff; at that rate a maxed
  dimension survives roughly four years of total inactivity before reaching zero,
  so coasting is slow but real. Decay is also uniform, not activity-shaped: a
  member who front-loads and stops is indistinguishable from one who is merely
  quiet, which is deliberate (Phase 3 may add a reentry reward).

#### Sybil clusters and manufactured standing

- *Threat:* an attacker stands up many identities and transacts or vouches among
  them to manufacture standing cheaply — the cluster scoring itself into
  legitimacy without any real member's involvement. The October 2026 audit
  reproduced it (RRN-A-017): self-payments from never-enrolled keys made three
  throwaway keys the community's only established members inside one settlement
  window, ending bootstrap grace.
- *Mitigation (shipped):* **eligibility (ADR-0038 §7–§9).** A positive event
  counts only when every party it names was enrolled before the entry that
  admitted it — both parties of a trade before its confirmation, voucher and
  subject before the vouch — so a key nobody enrolled in person earns nothing and
  lends nothing. A self-payment is refused at the door and earns nothing if
  already on a log. A confirmation is credited only once its transaction settles.
  Events are timed by the station-signed `settled_at` and by a vouch's
  `issued_at`, which both live vouch doors bound to within the clock-skew
  tolerance of the station clock; no event time is a party's unbounded claim.
- *Mitigation (shipped):* **the velocity cap.** The scorer credits at most one
  event per dimension per trailing week (ADR-0038), so standing takes at least
  eight credited events a week apart — 49 days — of activity with enrolled
  counterparties; nothing is penalized automatically. An uncredited event still
  counts as activity for decay. `rrn-reputation::sybil::check_velocity` remains an
  operator log line between consecutive snapshots, no longer the defense.
- *Mitigation (shipped):* **identity anchoring is a chain of trust from the
  founders (ADR-0038 §11).** Every dimension of an identity is held at 1.0 until
  it is anchored, applied inside `ReputationScorer::score_at` so snapshots,
  exports and remote re-verification all see the same capped profile. The roots
  are the identities enrolled with basis `founder`, which only the root founder
  charter grants. A vouch forms an anchoring edge only if, over the log before
  it, the voucher was itself anchored and held a raw composite of at least 2.0;
  a vouch that fails waits and forms its edge at the first later entry at which
  its voucher passes (ADR-0050); a formed edge is never re-judged, so decay
  never unanchors anyone,
  and a revocation of either party voids it for good, cascading to everyone
  anchored only through it. The station identity is never anchored or
  established. A colluding pair of enrolled members no longer anchors itself.
- *Mitigation (shipped):* **ties move a juror down (ADR-0038 §11, ADR-0043).**
  A party's vouchers, and the identities a party vouched for before they were
  established, are called after every member with no tie, so a party cannot seat
  identities it brought in while others will serve.
- *Residual risk:* **a founder is a root of trust.** Whoever the root founder
  charter names anchors others once they have standing. The operator cannot
  mint a root — no console form grants basis `founder` — but the operator is the
  enrollment authority, and a revoked or retired founder stops being a root for
  good.
- *Residual risk:* **a corrupt established member can still anchor others** —
  each anchor still needs its own in-person enrollment and 49 days of capped,
  enrolled activity before it is established. Graph analysis remains the
  federation-scale answer.
- *Residual risk:* **grace lasts at least 49 days**, and a community whose
  founders never reach raw 2.0 and vouch, or whose only founder is the station,
  never leaves it; the founders govern meanwhile (ADR-0038 §12, disclosed in the
  ADR-0015 banner).
- *Residual risk (disclosure):* proving an anchor to a remote station means
  shipping the anchor chain's evidence inside the subject's export
  (`rrn-reputation::portability`): the entries of every voucher on the chain to a
  root, the chain that anchored each voucher when its edge formed, and the
  enrollment records of everyone those entries name, since the verifier must form
  each edge itself. It also carries the vouches anyone who vouched for one of
  them gave to a key before it was ended as a fake (ADR-0051), so it can show
  that a key now enrolled was once ended as one. That exposes several members' trade histories inside another
  member's bundle. A succinct proof of a voucher's standing is the later
  improvement.
- *Residual risk (portable penalties):* an exported history carries the upheld
  disputes (ADR-0046) lost by the member and everyone on their anchor chain, and
  what they and whoever vouched for either paid for vouching for a fake
  (ADR-0051), as of the export. It carries no equivocation record, for anybody,
  so a convicted equivocator reads as unpunished, the member included. Nor does
  it carry a dispute that a voucher off the anchor chain lost over a payment with
  somebody else, which would show a third party's payment. A verifier can read
  such an identity higher than the exporter does, and can then form an anchoring
  edge the exporter did not, reading the subject uncapped. Nothing consumes an
  exported history yet; the portable-standing work (ADR-0032) must close the
  equivocation gap and decide the other before it relies on one.
- *Threat: the exporting station shapes the history.* It signs the selection, so
  it can leave entries out, a lost dispute among them. It also lists which upheld
  disputes the confirmer raised, and the verifier cannot check that list, the
  dispute records staying behind. *Mitigation:* a dispute the list says nothing
  about costs its confirmer, and a list naming a payment with no upheld dispute
  in the history is refused. *Residual:* accepted, as ADR-0032 accepts a home
  station's selective export.
- *Information disclosure — who raised a dispute.* For each upheld dispute a
  history carries, its reader learns which of the two parties raised it: the
  confirmer if the root lists the payment, and the other party otherwise. They
  already see the payment with its parties, amount and note, and that a dispute
  voided it. No word of the dispute, a response or a ruling travels. This is an
  exception to ADR-0044, and it reaches people who did not ask for the history:
  the member's counterparties, and the members of the anchor chain and theirs.

#### Reading a score over the mobile channel

- *Threat:* the read path that shows a member their standing becomes a way to
  enumerate *other* members' reputations, or to make the station do expensive
  work on demand.
- *Mitigation (shipped):* the two reads disclose deliberately different
  amounts. `reputation` (`reputation_view::member_reputation`) is **member-scoped
  to the authenticated signer** — it takes no address param, like `list_vouches`
  and `vouch_counts` — so the five-dimension breakdown, the anchoring state, and
  the anchoring voucher's identity are only ever your own. `reputation_band`
  (`reputation_view::address_band`) does take an address, which is a considered
  exception: a band is what one member shows another in order to be worth trading
  with (marketplace listing cards), and ADR-0009 puts no local policy on who may see a
  score. It returns only the band and composite, never the breakdown. About
  another member the composite is rounded down to a half point
  (`rrn_reputation::model::public_composite`) and the computation time is cut to
  the hour, because the exact score moves when that member trades or loses a
  dispute. Every band edge and whole-number listing minimum is on a half point,
  so no band or comparison with one changes. Listing cards and search apply the
  same rounding to a paired member: the order of results and
  `min_provider_reputation` use the rounded score too. The operator's socket
  reads exact scores. Both ride
  the sealed, signed channel, so only a paired mobile can call either
  ([Mobile–station transport](#mobilestation-transport)).
- *Residual risk (disclosure):* a paired mobile can learn the band of any address
  it already knows. That is by design, and it is not a directory — addresses are
  32-byte public keys, so there is nothing to walk without already holding the
  address — but a member who has collected addresses through ordinary trade can
  score all of them. Reputation is treated as community-visible, not secret. A
  rounded score still changes when it crosses a half point. A provider whose
  listing states a minimum learns from an inquiry that the buyer's exact score met
  it when they opened the inquiry.
- *Mitigation (availability):* a band is read only from the snapshot cache, at
  any age. A miss reads `New` and neither scores nor stores, so asking about
  invented addresses costs one lookup each. The cache is filled when the station
  starts and on the refresh timer.
- *Residual risk (availability):* a member's **own** profile is still recomputed
  when stored more than five minutes ago, and every read scores the community's
  transactions again to answer "who anchored me". No rate limit stands behind
  it.
- *Residual risk (freshness):* a band can be as old as the refresh interval. A
  replica that starts with an empty log reads everyone as `New` until its first
  refresh after it has pulled.

### `rrn-governance`

A community's constitutional layer: a signed immutable Charter, member-authored
proposals and statutes, one-established-member-one-vote balloting, and a
replay-derived tally. Every binding artifact — Charter, proposal, co-signature,
ballot, enactment — is a signed record appended to the same hash-chained log as
everything else, and every piece of governance state (a proposal's phase, a
tally, the effective Charter) is *derived* from that log rather than stored, so
the threats here are attempts to forge a record, manufacture the standing the
gates require, or bend the derivation, not to tamper with a stored verdict.

The defining control is who counts as a voter: the electorate is the community's
**established members** — effective (anchored) composite reputation at or above
the Member band ([`BAND_MEMBER_MIN`](#rrn-reputation) = 2.0), the same standing
`rrn-reputation` gates a Tier-2 confirmation on. One established member, one
vote. This is a deliberate ADR-0012 refinement of the initial scaffold's original
"vote weight is a vouched identity, not reputation" framing: vote *weight* is
still flat (never scaled by score), but vote *eligibility* is reputation-gated,
which means governance inherits `rrn-reputation`'s Sybil posture wholesale.

**Assets:** the one-established-member-one-vote invariant; the re-derivability of
a tally and of the effective Charter from signed records; the legitimacy of a
Charter's founding and amendment lineage; the availability of the proposal
channel.

> Implemented in the governance layer against
> [ADR-0012](adr/0012-charter-format-and-amendments.md), which fixes the Charter
> schema, the founder/amendment rules, and the established-member electorate at
> the design level. Mitigations below are **shipped** unless marked otherwise.
> Only **direct** voting exists in Phase 1; liquid/sortition/quadratic/consent
> and a statute→config rule engine are Phase 3. Vote records carry the voter's
> address in clear — there is **no ballot secrecy** in Phase 1, a tradeoff called
> out under vote buying.

#### Ballot stuffing (Sybil voting) and a captured electorate

- *Threat:* one person casts many votes by controlling many identities, or stands
  up enough fake "members" to swing or manufacture a quorum.
- *Mitigation (shipped; re-anchored to the admission clock per ADR-0022):* only an
  established member may vote — `append_vote` and the `votes` replay both gate
  each ballot on eligibility (composite ≥ 2.0) *as of the proposal's open log
  position* (`is_eligible_asof`; the ballot's own `cast_at` is testimony nothing
  reads) — and a second ballot from the same voter on the same proposal is
  dropped (first ballot wins, `votes` keys by address). The tally's denominator
  is the established-member count at that same position, not the raw identity
  count, so unanchored Sybils inflate neither numerator nor denominator.
- *Residual risk:* **governance is exactly as Sybil-resistant as
  `rrn-reputation`, no more.** Establishing an identity means enrollment, anchoring
  and 49 days of capped activity (ADR-0038), and that section's central residual
  risk — a corrupt anchored member can anchor enrolled identities, each of which
  is established after its own in-person enrollment and 49 days of activity —
  carries straight through to votes: each such identity is one established member
  and gets one vote. Governance adds no independent defence against it.
- *Residual risk (bootstrap electorate):* ADR-0012 accepts that a community with
  only one or two established members has a one- or two-person electorate, in
  which a lone member trivially meets quorum and approval and can pass statutes
  binding everyone (verified in live testing: a two-member electorate passed a
  statute on a single Yes). The stated position is that communities that small do
  not need formal governance yet; there is no floor on electorate size before
  proposals may pass, and adding one is a Phase 3 question.

#### Backdated evidence, spoofed windows, and replica divergence (the admission clock)

- *Threat:* governance windows and eligibility were derived from party-asserted
  timestamps. An author could set a clock back to publish a proposal already
  closing or forward to vote in a window others saw as shut; and — the sharper
  attack — because a member's standing was read at a *wall-clock* instant while
  reputation counts evidence by its own signed `issued_at`/`settled_at` (legal to
  back-date under ADR-0022 §3), a faction could admit **back-dated** vouches
  *after* a proposal opened and retroactively grow that proposal's electorate,
  changing a concluded tally's denominator on replay.
- *Mitigation (shipped, ADR-0022):* governance no longer does author-clock
  arithmetic. A proposal's deliberation/voting window and implementation time are
  derived from the station's **admission** of the proposal and restated in a
  station-signed `rrn.gov.proposal_window` attestation, so the window is a signed,
  replicated fact rather than a per-replica admission-clock computation (the
  ADR-0005 / `ProposalImplemented` pattern). The voting-window bound is enforced on
  the **write path** (`append_vote` takes a ballot only while the admitting station's
  own clock is inside the attested window); replay does **not** re-apply a wall-clock
  close, because `created_at` is re-stamped per replica (ADR-0022 §1) and re-gating on
  it would make a late-syncing replica drop ballots the admitting station accepted and
  split the tally. Instead — exactly as the ledger gates settlement at admission and
  thereafter trusts the settled record on replay (ADR-0022 §2) — replay trusts that a
  ballot on the log was window-gated by the station that took it, and counts every
  ballot admitted after the proposal's **open log position**. Author, co-signer, and
  voter eligibility and the tally quorum denominator are pinned at that open position —
  the seq at which the proposal was admitted (ADR-0022 §5, "ordering is log order") —
  via position-bounded reputation (`score_at_position`, `grace_electorate_asof`), so
  nothing admitted after a proposal opens can enter its electorate, whatever timestamp
  it claims. Two replicas replaying one chain therefore agree on window, electorate, and
  outcome. Regressions:
  `tally.rs::a_back_dated_member_admitted_after_open_does_not_join_the_electorate` and
  `tally.rs::two_replicas_replaying_the_same_log_agree_on_outcome_and_electorate`.
- *Residual risk:* because replay trusts log presence for ballots, a ballot
  **raw-replicated** onto a replica (only via the Phase-0 gossip/replication path
  `append_raw`, which appends a configured static peer's signed bytes without the
  `append_vote` window gate) that was *never* window-gated by an honest station would be
  counted. The vector is a **colluding configured gossip peer**, not an ordinary
  elector: an elector's own submission always goes through `append_vote` (RPC, or DTN →
  `admit_gov_vote`), which gates it; `cast_at` is testimony that nothing reads, so
  back-dating buys nothing. The exposure is narrow: the injected voter must be in the
  electorate pinned at open, and only their first ballot counts. Restating the close in
  a station-signed record (the settlement/`ProposalImplemented` pattern) would close it
  and is a follow-up; the alternative — re-gating on the replica-local clock — is the
  divergence bug this ticket removed, so it is not an option.
  `vote.rs::replay_counts_a_ballot_present_on_the_log` pins the trusted-log behaviour.
  Separately, the window attestation's authority is the station's signature. A forged
  `rrn.gov.proposal_window` injected *before* the genuine one would, if believed, win
  `window_of`'s earliest-match and directly set
  `voting_ends_at`/`implementation_at`/`admitted_at` — moving the outcome gate and the
  eligibility instant. **Closed by station-signer pinning:** the reader now pins the attestation's
  envelope signer to the community station key and skips any other, so the earliest
  *validated* (station-signed) window wins and a forged one is invisible — the same pin
  now applies to `ProposalImplemented` and the three emergency attestations (see
  "Emergency activation + declaration TTL" below for the consolidated residual list).
  The station clock at admission remains the operational trust root
  (ADR-0022 §6). **The dispute-escalation, jury, and equivocation electorates are
  now prefix-bounded too**: `rrn-dispute` computes every pool, electorate,
  and weight over `grace_electorate_asof`/`tier2_stake_centi_asof` at the anchoring
  admission seq, so the back-dating vector the governance path closed is closed for
  the dispute paths as well (see the `rrn-ledger` "Resolution-layer re-anchoring"
  note above).

#### DTN-carried governance records

- *Threat:* extending the DTN router to admit `rrn.gov.*` records could let a
  courier-carried proposal, co-signature, or ballot bypass a gate the live RPC
  enforces.
- *Mitigation (shipped with the ADR-0022 conformance pass; extended for ADR-0023):* `route_dtn_record` admits
  the six member-signed governance kinds — proposal, co-sign, vote, and the
  emergency declaration, co-sign, and lapse — through the **same append
  guards** (`append_proposal`/`append_cosign`/`append_vote`,
  `emergency::append_*`) the RPC uses — identical eligibility, publication,
  window, and duplicate checks — so DTN is not a bypass; the window still
  anchors on *this* admission. Every station-signed governance kind (window,
  enactment, emergency anchor/activation/refusal) and the Charter record are
  `UnroutableKind` on DTN. A re-carried record already on the log is the
  idempotent `known` disposition, not a second admission. The member channel has
  the same three emergency doors on the same guards, for a record the paired
  member signed (ADR-0056). An emergency measure with no emergency in force is
  refused at either door; over DTN it answers `no-emergency`, which is not
  final, so the delivery is kept and presented again.
- *Residual risk:* the same as any DTN ingress — availability depends on couriers,
  and a governance record authored offline is only as timely as its carriage
  (ADR-0020); a proposal carried past its (admission-anchored) window simply
  opens its window on arrival, which is the intended "late knowledge delays, never
  truncates" behaviour.

#### Proposal flooding / governance DoS

- *Threat:* an identity floods the community with proposals to bury real ones or
  force constant voting.
- *Mitigation (shipped):* authorship itself requires established standing
  (`append_proposal` gates the author on eligibility at the proposal's open
  admission position), and a
  proposal does not reach a ballot until at least `DEFAULT_COSIGN_THRESHOLD` (3)
  *distinct established* members other than the author co-sign it (`append_cosign`
  + `proposal_records`). A motion nobody else with standing will endorse never
  opens for voting, so the flood a lone attacker can create is un-cosigned noise
  that `phase` leaves in Deliberation. At every electorate size the threshold is
  clamped to `min(3, electorate − 1)` (`effective_cosign_threshold`, ADR-0039),
  read at the proposal's open log position. During grace a one-member electorate
  publishes with no co-signers, the ADR-0015 grace cost. Outside grace a
  community of exactly three established members publishes on the other two
  members' co-signatures; with four or more the bar is three. The threshold is
  derived, not stored, so a proposal that opened at exactly three established
  members with two co-signatures reads as published once a station runs this
  rule. Until both are upgraded, a writer and a replica disagree about such a
  proposal.
  An author may hold at most `MAX_OPEN_PROPOSALS_PER_AUTHOR` (5) open proposals at
  once: `append_proposal` counts the author's proposals whose station-attested
  window has not closed at the admission instant, every kind included, and refuses
  a sixth with `TooManyOpenProposals` (`too-many-open` over DTN, `rejected` where
  another member presents it). An author may also have at most
  `MAX_WAITING_DECLARATIONS_PER_AUTHOR` (2) emergency declarations waiting for
  signatures (ADR-0056). Both bounds are front-door rules; replay does not
  re-apply them.
- *Residual risk:* a colluding group of established members can hold 5 open
  proposals each. A proposal waits for its
  author's write allowance (ADR-0054) and a co-signature does not, being one for
  each member and proposal. Un-cosigned proposals still occupy the log and the
  derived list even though they cannot pass. The cosign threshold is a
  fixed constant, not Charter-tunable in Phase 1, so a community cannot raise its
  own spam bar.

#### Governance derivation cost

- *Threat:* every governance read and the hourly enactment sweep re-derive each
  proposal from the log, so the one core thread spends time quadratic in the
  number of proposals, and a member who files many proposals slows every phone
  read and sweep.
- *Mitigation (shipped):* a request derives governance state in one log pass plus
  one scoring context per distinct electorate pin it touches, built lazily
  (`rrn_governance::derive::GovernanceState`). An equivalence property test holds
  it to the per-proposal derivation it replaced. The writer memoizes the settled
  facts of every proposal whose window has closed (`ConcludedMemo`), so the hourly
  sweep and phone reads cost O(N · open proposals) for a log of N entries; the
  sweep visits only passed, due, unenacted proposals. The memo is a cache: in
  memory only, empty after a restart, never read by an append guard or on a
  replica, and cleared if the founder charter or the emergency timeline changes,
  or a co-signature or ballot for a memoized proposal is logged after it was
  memoized.
- *Residual risk:* each open proposal still costs a scoring context per request,
  so a colluding group of established members holding 5 open proposals each sets
  the per-request cost; the first derivation after a restart pays for every
  proposal once.

#### Vote buying and coercion

- *Threat:* an actor pays members to vote a chosen way, or coerces/retaliates
  against them for how they voted.
- *Mitigation (shipped):* one-established-member-one-vote caps the
  value of any single vote, lowering the return on buying it, and every ballot is
  a signed record, so a vote is socially accountable.
- *Residual risk:* that same signing means **votes are attributable, not secret**
  — the voter's address is in clear on the record — which cuts both ways: it
  raises the cost of buying an undetectable vote but *enables* coercion and
  retaliation, since anyone replaying the log can see how a member voted.
  Off-system bribery is fundamentally hard to prevent technically and is left to
  community norms plus keeping each vote low-value. Ballot secrecy (which would
  blunt both buying and coercion) is a Phase 3 design question, in tension with
  the replay-verifiability the tally depends on.

#### Tally forgery / fabricated ballots

- *Threat:* an attacker gossips forged ballots, or a station reports a tally its
  ballots do not support, to fake an outcome.
- *Mitigation (shipped):* a tally is never stored — `tally` recomputes it
  from the signed ballots in the log every time, counting only votes that
  `votes` admits (self-signed by the voter, on a published proposal, admitted
  after the proposal's open position, from a member eligible at that position;
  the voting-window close is enforced on the write path, see the admission-clock
  entry above). Quorum and approval are decided by
  integer cross-multiplication (`participation·100 ≥ quorum_pct·eligible`;
  `yes·100 ≥ approval_pct·decisive`, with `decisive > 0` required), so every
  replica reaches a bit-identical verdict with no float drift, and the outcome is
  only `Some` once the window has closed. A forged ballot that never had a valid
  signature simply is not counted; there is no number to tamper with.
- *Residual risk:* correctness rests on log integrity — a fork or rollback that
  hid real ballots or resurrected withdrawn ones would change a tally (see
  [Log fork / rollback](#log-fork--rollback)). The eligible-voter denominator is
  pinned at the proposal's open log position (ADR-0022 §5) so a concluded outcome
  stays stable as the community grows, and the per-kind thresholds are read from
  the charter in force at the proposal's open position, so a concluded outcome is
  fixed; a later amendment can neither enact a failed proposal nor remove an
  enacted one (ADR-0012 Clarification, 2026-12-08).

#### Illegitimate Charter founding and amendment capture

- *Threat:* someone publishes a Charter naming themselves the founders, or pushes
  through an amendment that captures the community's rules.
- *Mitigation (shipped):* a Charter is a `MultiSignedPayload`
  whose `verify_founders` requires valid signatures from at least
  `ceil(founders × 0.75)` of the addresses the Charter itself names as founders —
  signatures from non-founders are verified but **ignored**, so padding the signer
  list does not help — and its `charter_hash` is the Blake3 of the body,
  independent of the signatures. Amendments do not get a second ratification path:
  a `CharterAmendment` proposal runs through the ordinary vote lifecycle at the
  Charter thresholds (default 50% quorum / 75% approval). Every Charter, a
  genesis or an amendment's replacement, must pass `Charter::validate`: quorum
  percentages 1–100, approval percentages 50–100, deliberation windows of at
  least a day, emergency percentages at most 100, a non-empty founder set without
  duplicates, and version 1 exactly when there is no `previous_hash`. A
  replacement must keep the founders and the community id and chain onto the
  charter in force at its admission (`version + 1`, `previous_hash`); admission
  refuses one that does not, the enactment write path will not record it, and
  the charter timeline skips it. The timeline folds an amendment into force at
  its station-signed enactment record only if it re-derives as Passed under the
  charter in force at its own open position, judged only on records logged
  before that record (its proposal record, window, co-signatures, and ballots),
  and chains onto both that charter and the latest one. The proposal view and
  `rrn governance show` carry the replacement charter, its hash, the charter it
  amends, whether it chains, and a
  field-by-field change list, so a member sees what they are voting in. That list
  (`rrn_governance::compare`) compares what members would have: a number the
  software limits by the value in force, a setting fixed at founding as having no
  effect, and a list in another order as reordered. In changed text, a character
  that draws nothing or passes for a plain one, and a letter out of place in its
  word, are written as code points. Two charters that differ in nothing it can
  list are said to, not shown as unchanged.
- *Residual risk (reading the change):* the marking is a short rule, not a
  table of every confusable character. It does not catch two ASCII characters
  that look alike in some typefaces (`l` and `I`), another Latin letter that
  nearly matches (a dotless i), punctuation variants, look-alikes from other
  alphabets (Armenian, Lisu) written as whole words or set in a Greek or
  Cyrillic word, Chinese characters or symbols that resemble a letter (丨, 〇)
  set in a Latin word, or a whole word of Latin letters in a charter mostly
  written in Cyrillic. The change is still listed. Some ordinary text is written
  out too: fullwidth digits and Roman numerals, as in Japanese, and a short
  Russian clause made only of letters that resemble Latin ones.
- *Residual risk (TOFU):* founding is **trust-on-first-use** — the first Charter
  that clears its own founder threshold defines who the founders are, with no
  prior authority to check it against. Whoever publishes the genesis Charter for a
  community effectively names its founders; this is by design (a community has no
  root of trust before its Charter) but means Charter legitimacy rests on
  first-writer honesty plus out-of-band social agreement. Of two competing
  amendments to the same version, the first enacted (by log position) wins; the
  other no longer chains and is never enacted. Principled conflict resolution is
  Phase 3.
- *Residual risk:* a founder re-root is still selected over the whole log, not by
  position (the station refuses a second genesis).
- *Threat (a dropped founding charter comes back):* the operator can drop a
  pending charter and begin again (`charter-begin --replace`). The dropped one
  stays on the log, and a founder may still hold it.
- *Mitigation (shipped):* a signature is over one body. The station adds a
  signature only to the latest pending charter, so the dropped one never gains
  another, stays below its threshold and is skipped by every replay. Each new
  pending charter has a later `created_at`, so two never have the same body even
  when their text is the same. `--replace` is refused once a charter is adopted.
- *Residual risk:* the operator can drop a pending charter at any time, and the
  founders' protection is reading what they sign. The phone app does not show
  when a charter was written, so a replacement with the same text looks the same.

#### The community name is not authority

- *Threat:* a community takes another's name, a station reports a name its
  charter does not give, or a name carries characters that mislead the reader.
- *Mitigation (shipped):* the name on a vouch or listing (`community`) is the
  adopted charter's `community_id`, used for display and as a sanity check only
  (ADR-0032 §7). No rule grants or refuses standing, a vote, money or a place in
  the market by it once a record is on the log: admission takes a new vouch or
  listing only under the current name, and replay never asks. Founding refuses a
  name that shows nothing, is over 64 bytes as a signed record holds it (NFC),
  holds a control or line-break character, or is the placeholder itself, which
  the phone shows as no name.
  Records signed with the placeholder from before the charter keep it and stay
  good.
- *Residual risk:* two communities may share a name; only the charter hash tells
  them apart, and federation is not built. A member's device signs the name its
  paired station gives it, which nothing on the device can check. Founding does
  not refuse look-alike or direction-changing characters, so founders must read
  the name they sign.

#### Founder key disclosure at multi-founder genesis

- *Threat:* the multi-founder `charter-init` path exposes founder secret keys.
- *Mitigation (shipped):* it is a bootstrap-time, operator-run path over
  the station's **local Unix socket** — the CLI reads each founder's hex secret
  from a file and hands it to the daemon, which does all signing; nothing crosses
  the network.
- *Residual risk (disclosure):* the founder secrets nonetheless transit the local
  socket and live briefly in daemon memory, so this assumes the operator legitimately
  holds (or is trusted to marshal) those keys at founding. A distributed
  founder-signing ceremony, where each founder signs on their own device and only
  signatures are collected, is Phase 3. The solo-bootstrap default (station wallet
  as sole founder, threshold 1) avoids the issue entirely.
- *Mitigation (shipped), a station founder signing a shared body:* `rrn governance
  charter-sign` (`governance_charter_sign`) makes the station key sign a body the
  coordinator shares, so it signs only what it can show. The bytes must be exactly
  the canonical encoding of a Charter (an extra map key is refused, so the signed
  bytes can never also carry a `kind` another station-signed record type would
  accept; every station-signed record type requires its `kind`), the charter must
  pass `Charter::validate`, it must be a genesis (version 1, no `previous_hash`), and
  it must name this station as a founder. With `--expect-hash` the charter must
  hash to the value the coordinator announced. The CLI prints the rendered charter
  and its hash above the pubkey and signature.

#### Enactment forgery

- *Threat:* a gossiped "this proposal is now in force" record makes the community
  treat an un-passed or premature proposal as enacted.
- *Mitigation (shipped):* enactment is a guarded, replay-checked record.
  `record_implementation` refuses to write one for a proposal that has not passed,
  is not yet past its `implementation_at`, or is already implemented, and
  `enacted_statutes` re-derives passage and due-time when it builds the
  statutes-in-force list — so a forged `ProposalImplemented` that skipped the
  guards is not believed on read. The hourly `enact_due` sweep is idempotent.
- *Residual risk:* enactment merely *records* that a statute is in force; Phase 1
  has no engine that turns a passed statute into an enforced configuration change,
  so compliance is still a matter of members and operators honoring it (the
  statute→config rule engine is Phase 3).

#### Emergency governance — the coup lever (ADR-0023)

Emergency governance lets a supermajority of the electorate *compress the
deliberation/voting window* for a narrow class of measures during a declared
crisis. It is the one governance mechanism that deliberately spends the §2.4 exit
runway, so it is the sharpest capture surface in the stack. The design's whole job
is to hand a community exactly one new power — *decide faster, for a measure that
then lapses* — and withhold every adjacent one.

- *Assets:* the integrity of the compression gate (nothing compresses without a
  collective act); of the enforced measure-expiry (a fast vote can never make
  permanent law); of the position-pinned electorate (denominator + ballot
  eligibility); and of the station-signed activation boundary (which window
  governed a past vote must be one replica-identical fact).
- *Spoofing / squatting the lever.* A single member, or a bare majority, cannot
  compress anything: activation requires distinct co-signatures reaching a
  two-thirds supermajority of the electorate (`ceil(2N/3)`, the author's own
  signature included), re-derived on replay from the signed declaration and
  co-signatures — a gossiped or forged `emergency_activated` attestation whose
  declaration never actually crossed is ignored. No new privileged declarer role is
  minted; the declarers are the ordinary electorate. *Residual:* a standing
  two-thirds faction is, by construction, able to declare — the supermajority *is*
  the defense, and a small/bootstrap electorate reaches it at two signatures (named
  in ADR-0023 Consequences).
- *Information disclosure — who has signed a request that waits.* A paired member
  is shown who asked and how many have signed, not who (ADR-0056), so nobody is
  pressed for not having signed. A request the limits stopped is listed the same
  way for seven days. `signed_record` serves no co-signature, and of
  the requests to end one emergency only the first, besides the reader's own;
  the live co-sign method answers any other as one it has never seen. Names are
  shown once it is in force. *Residual:* whoever runs the station can read the
  log; the operator's report names the signers of a declaration that expired or
  was refused; and a voter who sends co-signatures of guessed requests in a
  delivery, over the member channel or by courier, while that emergency is the
  first in force, learns from which are taken who asked. However many are sent
  they count as one signature toward ending, so a voter who has already signed
  learns it at no cost.
- *Tampering — a durable measure from a fast vote.* An `Emergency` measure's
  `expires_at` is bounded and **enforced**: refused at admission with no emergency
  in force, if it is not after its own vote closes, or if it exceeds the
  emergency's scheduled expiry + 7 d grace, and dropped kind-wide from
  `enacted_statutes` once expired. Durability always costs the ordinary
  full-window process.
- *Tampering — back-dated evidence packing the electorate.* The emergency tally's
  denominator and ballot eligibility are pinned at the activation co-signature's log
  **position**, not a wall-clock instant, so a vouch admitted after activation but
  back-dated earlier (legal under ADR-0022 §3) cannot enter the pinned set — closing
  the "declare, then manufacture members, then vote" path.
- *Tampering — restructuring under cover of crisis.* The charter is frozen on
  **both** doors while an emergency holds, the activation second included by log
  order, as window compression and the electorate pin are
  (`ActiveEmergency::governs`, ADR-0056): a `CharterAmendment` is
  refused at admission (`CharterFrozenByEmergency`) and its enactment deferred
  until lapse (`record_implementation` / `enact_due`), and a replacement
  founder-authorized charter is refused at admission on **both** founder-charter
  write doors (`CharterError::FrozenByEmergency` via `check_charter_freeze`, called by
  `charter::store_charter` and the ceremony's `store_pending_charter`, judged at
  the monotone-clamped admission instant). `founder_charter` selects the highest
  version, ties broken by the later seq, so the guard keys on "a root already
  exists" rather than a version test — an equal-version re-root is caught too.
  Neither the rules of the game nor the emergency's own legitimacy bars (which
  `emergency_params` reads from that root) can be rewritten during the compressed
  window. All are write-path guards on the sole writer; replay trusts the log
  (ADR-0022 §2). The one surviving vector is a founder charter injected straight
  onto the log through the ungated gossip front door (`append_raw`); closing that
  is the separate gossip-gate follow-up (`[peers] list = []` in the pilot until
  then).
- *Replica divergence.* The activation instant and scheduled expiry are frozen into
  the **station-signed** `emergency_activated` attestation (never recomputed from a
  replica's re-stamped admission clock), and the compressed window is frozen into
  the proposal's signed `ProposalWindow` attestation; the lapse boundary is a log
  position. So every replica — including one re-bootstrapped by outbox replay —
  derives the identical timeline and tally (invariant test:
  `a_late_replica_derives_the_identical_emergency_state_and_tally`).
- *Elevation — a perpetual emergency.* A chain is capped at both a renewal count
  (≤ 2, three activations) and a total active duration (≤ 14 d), both derived from
  log proximity — a self-reset `stated_renewal_index` buys nothing — and a fixed
  14-day cooldown then forces an equal span outside emergency before the next chain
  (a ≤ 50 % duty cycle). A perpetual emergency *state* is impossible.
- *Denial of service / economic protection.* The emergency state is never read by
  `rrn-ledger` or `rrn-reputation`: the settlement and dispute windows, the debt
  floor, certificates, and reputation are untouched, by construction. A flood does
  not authorize economic restructuring.
- *Mitigated — the station signer is now pinned on the attestations.* The
  `emergency_activated` attestation (like ADR-0022's `ProposalWindow` and
  `ProposalImplemented`) was trusted structurally — its declaration must re-derive as
  having crossed the supermajority — and the derivation now **also** verifies the
  attestation's *signer* is the community's station key, skipping any other. This
  closes the last supermajority-free shift: a gossip peer holding a genuine
  supermajority can no longer inject an attestation with an attacker-chosen
  `activation_instant` to shift the active span, because its non-station envelope is
  skipped. The emergency-*legitimacy* parameters (declaration bar, renewal cap,
  community id) are read from the **founder-authorized** charter
  (`charter::founder_charter`, the highest-version one on the log — not
  strictly "genesis") rather than any attestation field or the amendable
  effective charter (defence in depth, and replica-determinism). A duplicate/bogus
  attestation still cannot *block* the real one: the "already activated" check runs only
  after legitimacy passes. The consolidated residual list is under
  "Emergency activation + declaration TTL" below.
- *Residual — a renewal re-pins the electorate at its own activation.* Each activation
  in a chain pins at its own position, so a chain that renews mid-emergency can refresh
  its pinned electorate up to `MAX_CONSECUTIVE_RENEWALS_CEILING` (2) times — ADR-consistent
  (each renewal is a fresh collective act), but a standing supermajority could admit
  members between renewals into the next segment's electorate.
- *Residual risks (stated plainly in ADR-0023):* a standing two-thirds faction can
  still (a) *cycle* emergencies at up to a 50 % duty cycle and (b) file an ordinary
  power measure under a "flood response" declaration — `reason`/`scope` are
  testimony, not machine-enforced germaneness. The backstops are the raised bar, the
  frozen charter, the pinned electorate, the enforced measure-expiry, and full
  visibility (the derived emergency report, the `emergency` field on the
  status/whoami RPC results, `governance_emergency_status` for paired members,
  `rrn governance emergency-status` at the console, and the phone app's banner
  for each emergency in force); a community may adopt a
  mandatory post-emergency review by
  statute. Emergency structurally favours the connected: a co-present supermajority
  of the *reachable* electorate can pass fast, temporary measures partitioned members
  will not see until admitted — an honest cost of deciding in a crisis, mitigated but
  not eliminated by the 24 h window floor.

#### Emergency activation + declaration TTL (ADR-0027)

The emergency activation and TTL work hardens *when* an emergency may fire and *how long* a part-signed
declaration may wait, closing two paths ADR-0027 identified in the emergency-governance
implementation, and adds two station-signed record kinds
(`rrn.gov.emergency_refused`, `rrn.gov.emergency_declaration_admitted`).

- *Assets:* the integrity of the **first-crossing** rule (an emergency activates at
  the first position its supermajority is reached, and only there); of the
  **declaration TTL** (a stale consent cannot be fired months later); and of the new
  station-signed markers, which must be replay-derivable at one attested pin each.
- *Elevation — reviving a cap-refused crisis.* Under the emergency implementation a first crossing that a
  §4 cap refused left **no record**, so a later co-signature (once the cooldown had
  passed) re-satisfied the standing condition and activated on consents gathered for
  the earlier, refused crisis. The activation work writes a station-signed `emergency_refused`
  marker at the refused crossing — in the **same transaction** as the crossing record
  (a batched-append log API; a crash between the two commits would otherwise leave a
  markerless crossing) — and replay maintains a `dead` set: a declaration with a
  validated refusal never activates and no later append revives it. A within-cooldown
  *continuation* that the caps admit still activates normally (renewals are not
  killed). Invariant tests:
  `a_cap_refused_first_crossing_writes_a_refusal_and_never_revives`,
  `an_independent_replay_of_a_refused_chain_never_revives`.
- *Tampering — a stale non-colluding consent.* A member's genuine co-signature on a
  declaration that fell one short could, months later, be the base a different group
  fires an emergency on. The activation work bounds the gathering window: a declaration whose first
  crossing is not reached within `EMERGENCY_DECLARATION_TTL` (7 d) of its
  **station-signed** admission instant (the eager `emergency_declaration_admitted`
  anchor) no longer counts. The TTL is measured against the signed anchor, never the
  per-replica re-stamped `created_at`, so it is replica-identical and survives an
  outbox re-bootstrap. *Residual (stated in ADR-0027 D2):* a **colluding** faction can
  still hold the whole signed bundle off-log and courier it in together (admissions
  near-simultaneous, TTL trivially satisfied); bounding *signature* age — a log-head
  freshness witness — is deferred future work, not closed here.
- *Fail-closed on replay.* An `emergency_activated` with **no** validated admission
  anchor, or one whose crossing is beyond the TTL of that anchor, is ignored on
  replay — a markerless/anchorless declaration never activates (invariant tests
  `an_activation_without_a_validated_anchor_never_activates`,
  `replay_ignores_a_forged_activation_beyond_the_ttl`). Pre-ADR-0027 declarations
  carry no anchor and so can never activate; acceptable pre-pilot, as no live
  emergencies exist.
- *Repudiation — silent dead weight.* A co-signature toward a dead, expired, or
  already-activated declaration is refused **at the front door** with a typed reason
  (`DeclarationDead` / `DeclarationExpired` / `AlreadyActivated`), mapped to matching
  `RefusalReason` variants on the DTN receipt path, so an offline co-signer learns why
  their courier-carried co-sign did nothing. The §6 report surfaces refused and
  expired declarations, not only activations.
- *Mitigated — station-signer pinning, across all five station-signed
  governance kinds.* The residual the activation work carried — that a forged station attestation
  could move a window, an electorate pin, a TTL anchor, or an activation/refusal
  decision — is **closed**. Replay now verifies the envelope signer of every
  station-signed governance record (`ProposalWindow`, `ProposalImplemented`,
  `emergency_declaration_admitted`, `emergency_activated`, `emergency_refused`) is the
  community's station key at **every** read (`window::window_and_seq_of`,
  `statute::{implementation_of, enacted_statutes}`, and the three reads in
  `emergency::{declaration_admitted_at, derive_emergencies}`); a record signed by any
  other key is **skipped** exactly as a forged member record is (the
  `Address::from_public_key(signer) != …` idiom, now a direct `PublicKey` compare).
  This closes the supermajority-free levers the activation work named: a hostile gossip peer that
  learns a declaration's hash can no longer inject an `emergency_declaration_admitted`
  with `admitted_at = 0` (to fake TTL-expiry) or a far-future instant (to defeat the
  TTL), nor a forged `emergency_refused` (to kill a live declaration), nor a forged
  `ProposalWindow`/`ProposalImplemented` (to open a spurious window, move the
  electorate pin, block a genuine enactment, or fold a phantom amendment). A forged
  record is invisible to derivation, never a hard error, so a hostile peer cannot wedge
  replay either (skip-not-halt). The invariant suite is
  `crates/rrn-governance/tests/it/station_signer_pinning.rs`; ADR-0020 (single writer) and ADR-0022 (the station
  attests) already made this decision, so no new ADR was needed.
- *Residual — surviving after the station-signer pinning work.* Items 1 and 2 below are now
  **closed** by the ledger signer-pinning (the sibling of the governance pinning); the read-replica consequence
  and the freshness witness remain:
  1. **Ledger station-signed records — CLOSED.** `SettlementRecord`,
     `CancellationRecord`, `HeadroomCertificate`, `ContractCharge`,
     `EquivocationRecord` and `EquivocationVerdictRecord` (`rrn-ledger`) are now pinned
     to the community station key at every replay reader — `LedgerSnapshot::derive`,
     `balance_of`, `events`, `history`, portability selection, and the reputation
     scorer all gate `signer == station`, threaded in as a parameter exactly as the governance pinning
     did for governance. A forged `SettlementRecord` injected via gossip `append_raw`
     is skipped (moves no balance; leaves the tx `Confirmed`); a forged certificate
     reserves nothing (a spend naming it is refused `UnknownCertificate`); a forged
     equivocation record occupies no dedup slot. Invariant suite in
     `crates/rrn-ledger/tests/it/ledger_signer_pinning.rs`.
  2. **The equivocation verdict community-key pin — CLOSED.**
     `rrn-reputation::scoring::overturned_equivocations` and the snapshot's
     `equivocation_verdict` now gate `signer == station` (the community key), not the
     equivocation record's own signer, so a member cannot self-sign an `Overturn` even
     once cross-station sync admits foreign records.
  3. **A gossip read-replica cannot derive governance *or balances* until it is told
     the writer's key.** Per the signer-pinning decision (a), the pin is against the
     writer's own key; a second-`init`ed peer that derives under a *different* key gets
     the **genesis charter and nothing else** for governance, and — heavier for the
     ledger — **no settlements, certificates or equivocations at all**, so every
     balance reads as zero. This is a **loud, diagnosable** failure, never a silent
     partial (pinned by governance's
     `deriving_under_a_different_key_yields_genesis_and_nothing_else` and the ledger's
     legible-replica test). The pilot runs a single writer station, so no replica
     derives in production. (A `[community] station_pubkey` config field, or an in-log
     genesis station-key binding, would let a replica pin correctly — each needs its
     own ADR and is out of scope; if replica derivation becomes a real deployment need,
     one ADR should switch *both* governance and ledger to the configured key at once.)
  4. **The log-head freshness / stale-signature witness** that ADR-0027 defers is
     unchanged: pinning proves *who* signed, not that the signer's view was fresh.
- *Gossip ingest bypasses the front door — CLOSED (ADR-0020 §7
  Clarification).* Previously `do_append_entries` (the gossip pull path) admitted
  any signature-valid record via `append_raw` with no front-door gate — so a
  member `emergency_cosign` couriered to a hostile peer instead of the station
  could reach the writer's log *markerless*, bypassing eligibility, the
  duplicate-co-sign guard, and the D3 checks. The activation work had already de-fanged the one
  activation consequence (a markerless crossing is not activatable, ADR-0027 D1b).
  The writer/replica split closes the general bypass by role: the community's **writer never
  pulls** (it runs no gossip client and refuses to start with a peer list, so no
  gossiped record — governance or otherwise — can reach the writer's chain at
  all; `do_append_entries` also refuses on a writer as defence in depth), and a
  **replica never admits** (it pulls a copy and re-derives, ADR-0018, but fronts
  no writes and runs no admitting sweep timers). A gossiped `rrn.gov.*`, ledger,
  or marketplace record can therefore land only in a *replica's* non-authoritative
  copy, never on the writer's chain. The markerless-crossing fail-closed rule
  stays as defence in depth (`emergency_activation_ttl.rs`). The residual below
  (a replica's own derived views are empty until it knows the writer's key) is the
  remaining, contained consequence.
- *Residual risk — a disowned activation leaves a declaration open.* The writer
  judges each earlier candidate under the founder root in force at its position,
  but replay judges a past activation under the current root. If a founder-root
  replacement after an emergency ends makes replay drop that activation, the
  declaration shows `Pending` again and can never activate a second time: its
  earlier candidate still crossed under the old root, so the writer fails closed.
  Until the 7-day declaration TTL, the co-sign door keeps admitting co-signatures
  toward it that cannot take effect. It needs a founder-root replacement inside
  that window.

## Mobile client (Phase 1)

The mobile client is new in Phase 1 and, per
[ADR-0006](adr/0006-m1-client-architecture.md), is the **authoritative
key-holder** — the member's Ed25519 secret key lives on the device, not on the
station. That moves the highest-stakes asset in the system into the member's
pocket and onto a consumer OS, which is a materially different environment from
the station's. Two surfaces matter: the device itself, and the link from the
device to the station.

> The subsections below were written as the mobile milestones landed:
> crypto/FFI, auth/UI, transport and pairing, vouching, and DTN
> and certificates. Each states whether its mitigations are **shipped** or
> **planned** as of its milestone; the client code lives in the sibling
> `mobile` repository and is verified there (see the note at the top of this
> document). The station-side halves — the sealed channel, `rrn-mobile-ffi`,
> DTN ingest — are verified here.

### Device attack surface

**Assets:** the member's Ed25519 secret key at rest on the device; the wallet
passphrase; the integrity of the app doing the signing.

- **Device theft.** *Threat:* the phone is stolen and the thief tries to extract
  or use the key. *Planned mitigation:* the key is held in the OS
  secure store (iOS Keychain / Android Keystore), gated behind the device
  biometric/passcode, and the wallet is encrypted at rest (argon2id +
  XChaCha20-Poly1305, the same scheme `rrn-identity` uses on the station); a lost
  device is recovered via Shamir social recovery ([ADR-0004](adr/0004-own-shamir-implementation.md)).
  *Residual risk:* a thief with an *unlocked* device, or who coerces the member,
  acts as the member. Recovery gives back the same key, and pairing is by key, so
  it is for a wallet nobody else can open; a key someone else may open is retired
  and replaced ([ADR-0049](adr/0049-a-lost-key-is-retired-not-revoked.md); runbook
  §4.3).
- **Malware on the phone.** *Threat:* a malicious app or compromised OS reads the
  key or invokes signing. *Planned mitigation:* secure-store access control ties
  key use to our app plus a biometric prompt. *Residual risk:* per the project's
  device-trust assumption (carried from Phase 0), a compromised OS is *outside*
  the trust boundary — app-level controls cannot defend against it.
- **OS-level key extraction.** *Threat:* the secret key is lifted out of secure
  storage. *Planned mitigation:* prefer hardware-backed, non-exportable
  keys (Secure Enclave / StrongBox) where possible. *Residual risk / open design
  question:* our Rust crypto (via uniffi, [ADR-0007](adr/0007-rust-mobile-ffi-uniffi.md))
  must *use* the signing key, so it may not be able to live as a non-exportable
  hardware key. The FFI work must resolve this — likely a hardware-backed wrapping key
  that protects an exportable signing key — and the residual extraction risk
  depends on that resolution. Flagged, not yet settled.
- **Shoulder surfing during passphrase entry.** *Threat:* an observer reads the
  passphrase as it is typed. *Planned mitigation:* secure (non-echoing)
  text entry, with biometric unlock as the default so the passphrase is seldom
  typed at all. *Residual risk:* direct physical observation is reduced, not
  eliminated.
- **Biometric spoofing.** *Threat:* a fake fingerprint or face defeats the
  unlock. *Planned mitigation:* rely on the platform's biometric liveness
  (Face ID / Touch ID / BiometricPrompt); the biometric only *gates access* to
  the key store, it is not itself the key. *Residual risk:* the platform
  biometric's strength is the ceiling — a defeated biometric equals device
  access.

### `mobile/src/crypto/SecureStore`

*Implemented in the mobile FFI.* The one API through which the mobile app writes
sensitive bytes — foremost the wallet secret — to OS-backed storage. A single TS
interface (`save`/`load`/`delete`/`has`) over `react-native-keychain`, with
per-platform hardening. This subsection makes concrete the "secure store"
mitigation referenced above under *Device theft* and *OS-level key extraction*.

**Assets:** the bytes held under each key namespace (`WALLET_SECRET`,
`STATION_PAIRING_TOKEN`, `RECOVERY_SHARDS`); the access-control policy that gates
their retrieval.

- **OS-level protections in force.** *iOS:* items are stored with
  `WHEN_UNLOCKED_THIS_DEVICE_ONLY` (readable only while the device is unlocked;
  never synced to iCloud or migrated to another device) and access-controlled by
  `BIOMETRY_ANY` (Face ID / Touch ID). *Android:* the Keystore entry prefers
  `SECURE_HARDWARE` (TEE / StrongBox), falling back to `SECURE_SOFTWARE` only
  where no secure hardware exists, stored as a biometric-gated AES-GCM key
  (`WHEN_UNLOCKED`). *Residual risk:* on the software-fallback path the key
  material is protected by the OS keystore but not by dedicated hardware; the
  fallback is silent, so a device without secure hardware is not distinguished at
  the API from one with it.
- **Layered with passphrase encryption.** *Threat:* an attacker who extracts the
  stored bytes (see *OS-level key extraction* above) obtains the secret. *Mitigation:*
  double protection — the wallet secret is passphrase-encrypted (argon2id +
  XChaCha20-Poly1305, the `.rrnwallet` format) *before* it is written
  here, so Keychain/Keystore extraction yields ciphertext, not the key.
  SecureStore's job is OS-level isolation and biometric gating; confidentiality
  of the secret does not rest on it alone. *Residual risk:* a weak user passphrase
  narrows the argon2id margin.
- **Biometric bypass.** *Threat:* an attacker defeats the biometric gate (spoofed
  face/fingerprint, or coercion of the member) and calls `load`. *Mitigation:* the
  OS renders and enforces the biometric prompt — the app never draws its own auth
  UI (which would be a phishing vector) — so platform liveness detection is the
  control. `has` deliberately does **not** decrypt, so existence checks never
  surface a prompt or the value. *Residual risk:* the platform biometric's
  strength is the ceiling; a defeated biometric on an unlocked device equals
  access. Biometric only gates access, it is not the key.
- **Jailbreak / root.** *Threat:* on a jailbroken (iOS) or rooted (Android)
  device, the keychain/keystore protections and app sandbox can be subverted, and
  stored items read directly. *Mitigation:* per the project's device-trust
  assumption (carried from Phase 0), a compromised OS is *outside* the trust
  boundary — the passphrase layer above is the only defense that still holds, and
  it holds only as ciphertext-at-rest, not against a keylogger capturing the
  passphrase on the same compromised OS. *Residual risk:* accepted and
  documented; app-level controls cannot defend a rooted device. Runtime
  jailbreak/root *detection* is out of scope for the mobile FFI (deferred to hardening).
- **Data lifetime.** Modern iOS/Android wipe keychain/keystore entries on app
  uninstall, so secrets do not survive removal of the app; and device-only
  accessibility keeps them off backups/other devices. *Residual risk:* none
  beyond the above; noted so the property is not silently relied upon without
  being stated.

### `mobile` crypto FFI surface (`rrn-mobile-ffi`, wallet file)

*Implemented in the mobile FFI.* The mobile app performs **no**
cryptography of its own: address parsing, signing, Blake3 hashing, the
`.rrnwallet` file format, and canonical-dCBOR signed payloads all cross into the
pure-Rust `rrn-crypto` / `rrn-identity` code through a single, narrow uniffi
surface (`rrn-mobile-ffi`, ADR-0007). The TS wrappers (`crypto/address.ts`,
`crypto/sign.ts`, `crypto/hash.ts`, `crypto/cbor.ts`, `crypto/SignedPayload.ts`,
`wallet/Wallet.ts`) marshal bytes and strings; they hold no keys and branch on
no crypto. This subsection covers that boundary; the OS storage it feeds is the
`SecureStore` subsection above.

**Assets:** the wallet secret while decrypted in the identity handle; the
integrity of the `.rrnwallet` bytes; the parity guarantee that mobile and
station agree byte-for-byte on addresses, signatures, and wallet files.

- **Secret never crosses the boundary.** *Threat:* the FFI exports a path to pull
  the raw secret seed into JS, where it cannot be zeroized and may be captured by
  a JS-level compromise. *Mitigation:* `SecretKey` is deliberately **not** in the
  UDL. `WalletContents` is opaque — it exposes `public_key()`, `address()`,
  `created_at()`, `metadata()`, and `keypair()` (for signing), but no accessor
  returns secret bytes; signing happens inside Rust and only a `Signature` comes
  back. The secret lives in the Rust `WalletContents`, which is
  `Zeroize + ZeroizeOnDrop`. *Residual risk:* the decrypted secret exists in
  native memory for the handle's lifetime (unavoidable — it must sign); a native
  memory-scraping attacker on a compromised OS is out of the trust boundary.
- **No divergent second implementation.** *Threat:* a reimplemented bech32 /
  Ed25519 / wallet-format on the mobile side subtly disagrees with the station,
  so a wallet or signature made on one is rejected or misread on the other.
  *Mitigation:* there is exactly one implementation (Rust), reached from both
  sides; mobile carries no parallel codec. The agreement is locked by committed
  cross-platform fixtures generated by the station and consumed by mobile CI —
  `cross_platform_address.json`, `cross_platform_sign.json`
  (byte-identical signatures), `cross_platform_wallet.json` (each
  station-sealed `.rrnwallet` decrypts to its recorded identity), the
  consolidated `ffi_invariants.json` (incl. Blake3 hash determinism), and
  `cross_platform_canonical.json` + `cross_platform_signed_payload.json`
  (canonical dCBOR and a `SignedPayload<TransactionProposal>` that signs to
  byte-identical bytes). *Residual risk:* the fixtures cover the invariants
  enumerated, not the entire input space; the Rust property tests widen
  that coverage.
- **Signed-payload canonicalization is Rust's, not a mobile encoder.** *Threat:*
  the same logical payload canonicalizes to *different* bytes on mobile than on
  the station, so a mobile-signed message is rejected — or, worse, two distinct
  values collide to one signature. *Mitigation:* `canonical_bytes` takes
  a **tagged value model** as transport JSON and re-encodes it with the one dCBOR
  encoder in Rust; the JSON is never itself the signed form. The tagged model
  carries what plain JSON cannot — byte strings (addresses/hashes/keys) and exact
  i64/u64 integers as decimal strings — so a large amount or nonce cannot silently
  round to a different signed value the way a JSON double would. dCBOR then sorts
  map keys and rejects non-canonical encodings, so there is one byte sequence per
  value. *Residual risk:* a payload type whose mobile-built tagged shape does not
  match its station `Into<CBOR>` mapping would diverge; this is pinned per type by
  the signed-payload fixture (proposal today) rather than assumed.
- **Floats forbidden in signed payloads.** *Threat:* a float in a signed amount
  introduces precision/representation ambiguity (ADR-0002), so the "same" amount
  signs inconsistently. *Mitigation:* enforced twice — the TS `int()` builder
  rejects a non-integer `number` before the FFI is called, and the Rust encoder
  has no float tag and returns a named `PayloadError::FloatForbidden`. A malformed
  or unrecognized node is **rejected**, never coerced to a lenient encoding, so a
  bad payload fails loudly instead of signing to an unintended value.
- **Wrong passphrase / tampered wallet bytes.** *Threat:* a corrupted or
  attacker-substituted `.rrnwallet`, or a wrong passphrase, yields a garbage key
  that is then used to sign. *Mitigation:* decryption is the crate's AEAD path —
  a wrong passphrase or any ciphertext/tag alteration fails the Poly1305 tag and
  surfaces as `WalletError` (`Decrypt` / `Corrupt`), never partial or garbage
  plaintext (see `rrn-identity` *Tampering* above). The mobile wrappers propagate
  the error and never fall back to an unauthenticated path. *Residual risk:* a
  weak user passphrase narrows the argon2id margin (shared with SecureStore).
- **Double protection at rest.** The `.rrnwallet` bytes mobile persists are
  already passphrase-encrypted *before* they reach `SecureStore` under
  `WALLET_FILE`, so OS-store extraction yields ciphertext, not the key — the
  layering described in the SecureStore subsection. The address is never stored;
  it is re-derived from the secret on decrypt, so a tampered address cannot
  disagree with the key.
- **Passphrase in the JS heap.** *Threat:* the passphrase is a JS string passed
  into the FFI, and JS strings are immutable and not zeroizable, so it may linger
  in the interpreter heap. *Mitigation:* the passphrase is used only to derive the
  argon2id key inside Rust (where the derived key *is* zeroized); it is not
  retained by the wrappers. *Residual risk:* the passphrase string's lifetime in
  the JS heap is at the runtime's discretion — accepted, and noted so it is not
  silently assumed away. On-device execution of the real bindings is still
  pending the RN-wrapper build (ADR-0007 accepted risk); until then the wrappers
  are exercised against Rust-generated fixtures, not the live native module.

### `mobile` DTN + certificate FFI surface (`rrn-mobile-ffi`)

*Implemented in the mobile DTN FFI.* Extends the crypto FFI above with the primitives
the app needs to participate in delay-tolerant submission (ADR-0020) and escrowed
offline spending (ADR-0021) while partitioned: build and carry its own outbox
chain, assemble/inspect bundles, read station delivery receipts, hold and read
certificates, sign cert-backed spends, and — the security-critical one — **verify
a counterparty's certificate and spend entirely offline**. As with the rest of
this crate there is no cryptography of its own: every function marshals bytes to
`rrn-protocol` (`outbox`, `bundle`, `receipt`) and `rrn-ledger` (`escrow`,
`transaction`), reached through the same code the station runs. Signed records
cross as the portable `{signer, sig, body}` envelope, byte-identical to
`rrn_protocol::receipt::encode_signed` and `EntryEnvelope`. This subsection covers
that boundary; the DTN wire layer's own threats are the `rrn-protocol` section and
the escrow arithmetic's are the `rrn-ledger` section.

**Assets:** the receiver's goods, staked on an offline verification made with no
station to consult; the parity guarantee that the receiver's offline decision and
the station's later admission speak the same rules; the signing secret while
carried through the DTN/cert signers.

- **The offline receiver ritual is Rust's, not a mobile reimplementation.**
  *Threat:* the app re-implements the ADR-0021 §3 receiver check and subtly
  disagrees with the station — accepting a spend the station will refuse (goods
  delivered against nothing) or rejecting one it would admit. *Mitigation:*
  `offline_spend_verify` is one call into the ledger/crypto types the station
  uses: it verifies the station signature on the certificate, the proposal's
  signature *and that its signer is its sender*, `cert.member == sender`, that the
  proposal references this certificate, **that the spend is addressed to the
  verifying receiver** (a proposal naming someone else can only be confirmed by
  that someone else, so accepting it delivers goods against nothing —
  `WrongReceiver`), a positive-debit amount, the proposal's own payload-only
  admissibility (window / memo / tier — the refusals the station judges before the
  certificate carve-out, so an `Ok` cannot promise admission of a spend the
  station would decline anyway), **a `proposed_at` no later than `now` plus the
  engine's skew** (`ProposalFutureDated`: the station admits later, by a clock that
  can only be further ahead, so this is exact) **and an `expires_at` no earlier
  than the certificate's** (`ProposalExpiresBeforeCertificate`, the ADR-0021 §4
  wallet rule), proposal and certificate validity at `now`, and the amount
  against the cap, mirroring the station's `submit_proposal` /
  `check_cert_backed` receiver-facing rules. A receiver's `Ok` therefore excludes
  every station refusal computable from the spend and its certificate; earlier
  spends, including the per-certificate count, stay the residual
  (below); since ADR-0040 the spender's own levers (a return, a burned nonce, a
  short expiry) no longer void a spend the receiver accepted. The verdict is a typed enum,
  not a bool, so a UI states *why*. Locked by `cross_platform_dtn_certs.json`,
  which drives this function over recorded bytes to recorded verdicts. *Residual
  risk:* the fixtures cover the enumerated scenarios, not the whole input space;
  the in-crate matrix tests (good / at and past the cap / cert-expired /
  proposal-expired / future-dated / expires-before-certificate / non-debit /
  wrong-receiver / bad-proposal-signature / forged station sig / member-mismatch /
  malformed cert or proposal / not-referenced) widen it.
- **The clock is testimony, and the receiver's is the best available (ADR-0022).**
  *Threat:* offline, there is no admission clock; a wrong device clock makes the
  receiver accept a just-expired certificate or decline a still-valid one.
  *Mitigation:* `offline_spend_verify` checks `now` against `cert.expires_at` plus
  the station's clock-skew tolerance (300 s), by the receiver's own clock, and
  documents this as the honest boundary; the station applies a delivery grace
  beyond `expires_at`, so a spend the receiver accepts slightly late can still be
  admitted, and the cap bounds the exposure either way.
  *Residual risk:* a receiver whose clock is badly wrong; inherent to offline
  verification, stated plainly.
- **Earlier spends are bounded, not seen (ADR-0021 §3, §6).** *Threat:* a
  spender has used the certificate already, and `offline_spend_verify` returns
  `Ok` for a spend that the station will refuse. *Mitigation:* this is accepted by
  design — a receiver who accepts no more than the cap from one certificate in
  all can lose no more than that to it (the check judges each spend alone and does
  not add up what this receiver already holds), and an overspend is provable
  equivocation the station refuses and records; the FFI's `Ok` carries the cap,
  never a remainder, and is documented as no promise of admission. *Residual
  risk:* the once-per-member deliberate burn ADR-0021 §6 prices out. A spend past
  the per-certificate count is refused with nothing recorded, so a modified wallet
  can repeat that against new receivers.
- **Receipts and certificates are only trusted from the paired station.** *Threat:*
  an attacker forges a delivery receipt ("your spend was admitted") or a certificate
  and feeds it to the app. *Mitigation:* `receipt_parse` and `certificate_parse`
  take the expected 32-byte station key and refuse anything not signed by it (a
  receipt must also name that key in its `station` field); the station signature is
  re-verified against the re-canonicalized body, so a tampered field fails. A
  courier is a dumb carrier — `bundle_parse` performs no admission and surfaces each
  entry's validity for display only. *Residual risk:* the app must hold the correct
  station key (established at pairing, out of this surface's scope).
- **Secret never crosses the boundary (unchanged rule, new signers).** *Threat:*
  the new signing functions (`outbox_next_entry`, `certificate_request_sign`,
  `proposal_sign_with_certificate`) take a raw secret. *Mitigation:* they take an
  opaque `Keypair` handle, never secret bytes (ADR-0006); signing happens inside
  Rust and only signed envelope bytes come back — the same posture as `Keypair.sign`
  and `WalletContents.keypair`. Records are wrapped/carried verbatim and never
  re-signed. *Residual risk:* the decrypted secret's lifetime in native memory,
  identical to the crypto FFI subsection above.
- **Wider audit surface in the mobile binary.** *Threat:* depending on `rrn-ledger`
  pulls its transitive `rrn-storage` (bundled SQLite) into the mobile binary even
  though this crate opens no database, enlarging the compiled attack surface.
  *Mitigation:* the alternative — re-encoding the escrow/transaction records on the
  mobile side — is the divergent-second-implementation risk the whole FFI exists to
  avoid, a worse trade; the pulled code is data-type and encoding logic that is not
  exercised at runtime here (no DB is opened). *Residual risk:* dead code linked
  into the binary; noted, and revisited if a lighter split of the ledger types is
  warranted.

### `mobile` governance records and amendments (`rrn-mobile-ffi`)

`signed_record_open` also opens an emergency declaration and an emergency
ending: the id, the canonical encoding (a field this build does not read is
refused, not dropped), the signature and the author. `charter_amendment_open`
compares a proposal's replacement Charter with the bytes the caller supplies,
after checking that they hash to the `previous_hash` the author signed and
encode back the same, so a station cannot compare against a Charter the author
did not name, or hide a field from an older phone. It refuses rather than return
an empty list for two Charters that differ. Which Charter is in force is not in
either argument: the caller checks that. The work grows in step with the size of
the two Charters, which a hostile station chooses.

The phone app calls both. It offers to co-sign or vote on an amendment only when
this comparison could be made, the amendment is one that can take effect, and the
Charter it replaces is the one in force.

*Residual:* which Charter is in force is the station's word, which nothing on the
phone checks.

### `mobile` social-recovery UI surface

*Implemented in the mobile app.* The wallet UI for Shamir social recovery
([ADR-0004](adr/0004-own-shamir-implementation.md)): the owner splits their key
across a circle of holders and hands each a sealed shard (`ChooseHolders` →
`RecoverySplit` → `DistributeShards`), and a holder receives a shard sent to them
(`HeldShards`). The split, sealing, and shard parsing are the Rust engine's,
reached through the crypto FFI surface above (`RecoveryPackage`,
`parse_shard_payload`); the shards themselves cross device-to-device as QR codes.
This subsection covers the UI/transport of that ceremony — the FFI's guarantees
and `SecureStore`'s at-rest protections are the two subsections above.

**Assets:** the owner's key while split into shards; the confidentiality of each
sealed shard in transit and while held on a holder's device; the recovery
config (holder addresses + local nicknames) persisted on the owner's device.

- **Shard interception during distribution.** *Threat:* an attacker photographs
  or otherwise captures a shard QR as it is shown holder-to-holder. *Mitigation:*
  each shard is **sealed to its holder's public key** (per-holder ephemeral-key
  encryption in `rrn-identity::recovery`), so a captured QR yields ciphertext an
  interceptor cannot open without that holder's secret; and any single shard is
  **below the reconstruction threshold** `K`, so it reveals nothing about the key
  even if opened. Distribution is designed as an in-person, one-at-a-time hand-off
  (`DistributeShards` shows one holder's QR at a time). *Residual risk:* an
  attacker who both compromises a specific holder's key *and* intercepts that
  holder's shard gains one share — still short of `K`; collecting `K` such pairs
  is the threshold assumption itself.
- **Holder app / device compromise.** *Threat:* an attacker with access to a
  holder's device reads the shards it is holding for others
  (`SecureStoreKeys.RECOVERY_SHARDS`). *Mitigation:* held shards are stored as the
  **sealed ciphertext** exactly as received — decryptable only with the holder's
  wallet secret, which is itself passphrase-encrypted and behind the OS
  biometric/passcode (`SecureStore`) — and each is one share below threshold. For
  that reason the held-shard store carries **no biometric gate of its own**
  (`requireBiometric: false`): gating already-sealed, sub-threshold material would
  prompt the holder on every read without adding a defense the payload encryption
  does not already provide. *Residual risk:* a fully compromised OS is outside the
  trust boundary (carried device-trust assumption); even so, the attacker holds
  sealed shares below threshold, not the friend's key.
- **Wallet handle is re-acquired, not carried, for recovery.** *Threat:* keeping
  the decrypted wallet or the passphrase alive after onboarding — so it is around
  when recovery setup runs — widens the window a JS/native compromise could scrape
  it. *Mitigation:* onboarding seals the wallet and immediately drops both the
  passphrase and the in-memory handle; recovery setup **re-unlocks** at its own
  gate (`RecoveryUnlock`, biometric-first with passphrase fallback), the single
  path for both the post-onboarding and the Settings entry points. The handle
  lives only for the duration of the flow and is cleared on completion.
  *Residual risk:* the passphrase's transient lifetime in the JS heap during
  unlock — the same accepted risk noted under the crypto FFI surface.
- **Passphrase kept out of navigation state.** *Threat:* React Navigation
  serializes route params into persisted navigation state, so a passphrase (or
  wallet handle) passed as a param could be written to disk. *Mitigation:* the
  transient recovery secrets are held in an in-memory React context
  (`RecoveryContext`), never in route params; only a non-secret `origin` string
  is routed. *Residual risk:* none beyond the in-heap-lifetime risk above.
- **Malicious or malformed shard fed to a holder.** *Threat:* a holder is tricked
  into scanning a crafted QR (a plain address, an unrelated code, or corrupt
  bytes) that mis-parses into a bad stored entry. *Mitigation:* `HeldShards`
  accepts a QR only if it carries the `rrnrecovery:` scheme *and* the Rust
  `parse_shard_payload` accepts its bytes; anything else is rejected with an
  explanation and nothing is stored. Parsing reads only non-secret routing
  metadata and never decrypts the shard. *Residual risk:* a holder can still be
  socially engineered into storing a validly-formed shard from an impersonator —
  harmless to the holder (they only hold it), and surfaced to the owner as a
  wrong/missing holder at reconstruction time.
- **Self-attested delivery.** *Threat:* the owner believes recovery is in place
  when it is not. *Mitigation:* delivery is explicitly self-attested — the owner
  taps "Scanned" per holder — and finishing is blocked until at least `K` are
  marked delivered, so the config cannot claim a working circle below threshold.
  *Residual risk:* an owner who mis-attests (marks a holder who did not actually
  receive the shard) records a circle that will not reconstruct; this is a
  usability/honesty limit of an offline hand-off, not a confidentiality break.
- **Recovery config is non-secret.** The persisted config
  (`SecureStoreKeys.RECOVERY_CONFIG`) holds holder addresses, local nicknames,
  the threshold, and per-holder delivery flags — **no shard material** — so it is
  stored without a biometric gate (like the held-shard store) and, if extracted,
  discloses only the social graph of the circle, not the key. *Residual risk:*
  that social-graph metadata (who holds for whom) is itself mildly sensitive and
  is accepted as local-only, device-protected data.

### Mobile–station transport

**Assets:** the authenticity of each mobile→station request; the confidentiality
of request/response contents on the wire; the integrity of ledger data
replicated across the link; the pairing bond between a specific mobile and a
specific station.

The transport is **plain HTTP over local TCP** ([ADR-0008](adr/0008-mobile-station-transport.md));
the security boundary is the **application-layer sealed-and-signed envelope**,
not the channel. A request is a canonical-dCBOR envelope
(`method`/`params`/`signer`/`recipient`/`nonce`/`timestamp`) signed by the
mobile's Ed25519 identity key, framed with that signature, then **sealed** to the
station's public key (anonymous X25519→blake3→XChaCha20-Poly1305 box, the same
`rrn-identity::sealed` construction recovery uses). The station opens it, and the
mitigations below are what the shipped `rpc_envelope` / `core::do_rpc_request`
pipeline enforces.

- **MITM on the local network.** *Threat:* an attacker on the same LAN intercepts
  or alters traffic between mobile and station. *Mitigation (shipped):*
  every request carries the mobile's signature over the exact payload bytes, so
  any tampering fails verification regardless of the channel; and the payload is
  sealed to the station's key, so a snooper reads only ciphertext. TLS is
  deliberately *not* used — the envelope already provides both properties and
  survives store-and-forward carriers TLS cannot (ADR-0008). *Residual risk:*
  traffic-analysis metadata (below), and any exposure before pairing completes.
- **Replay.** *Threat:* a captured sealed request is replayed to repeat its
  effect. *Mitigation (shipped):* **two independent nonces** apply. The
  channel enforces a **per-mobile monotonic transport nonce**, persisted in
  `paired_mobiles.json` (`PairedMobiles::accept_nonce`) and checked before
  dispatch, plus a ±5-minute timestamp-skew bound (`TIMESTAMP_SKEW_SECS`) — a
  request must be strictly newer and fresh. Independently, any *transaction* it
  carries is still subject to the ledger's own content-addressing and per-sender
  gap-free nonce (see [Replay across crates](#replay-across-crates)). The nonce
  high-water mark is persisted **before** dispatch, so a replay cannot slip in
  even if the method then fails. The station never lowers a member's nonce
  high-water mark, across re-pairing or unpairing, and `rrn wallet` sends
  `max(last + 1, unix milliseconds)`, so a restored wallet resumes above it; the
  phone app adopts the same rule in its own change (ADR-0008, Clarification
  2026-10-14, Part B; before it, a re-pair reset the mark to 0 and reopened
  every recorded request — RRN-A-024, RRN-A-039).
  *Residual risk:* replay within the ±5-minute
  window is bounded by its width; a request whose transport nonce was burned but
  never reached the ledger is simply refused on retry (the mobile skips to the
  next nonce). A phone app that predates the time-floored nonce and resets its
  counter when it re-pairs is refused as a replay until it counts past the mark
  the station kept. A mark set from a client clock far in the future stays set:
  unpairing no longer clears it and no command shows or resets it, so a device
  that later loses its counter is refused until real time catches up, and the
  only remedy is editing `paired_mobiles.json` by hand. The retained marks also
  make that file a lasting list of every address ever paired (inside the
  container on the encrypted profile, in the clear otherwise). Restoring an
  older backup restores older marks, so "never decreases" does not hold across a
  restore; the client time floor covers `rrn wallet` there.
- **Station impersonation.** *Threat:* a rogue host poses as the member's paired
  station. *Mitigation (shipped):* the request is sealed to the
  paired station's public key, so only the real station can open it; the
  `recipient` key is **bound inside the mobile's signature**, so a station cannot
  peel a signed request out of its envelope and re-seal it to a third party; and
  the station signs its reply, which the mobile verifies against the paired key.
  Since envelope v2 the station's signed reply carries the requesting member's
  key and a hash of the exact request bytes, under a domain tag, so a reply
  recorded for one request (another member's, or the same member's before a
  re-pair or restore) never verifies as the answer to another (RRN-A-024;
  `/subscribe` events and heartbeats included).
  *Residual risk:* see TOFU below — the bind is only as trustworthy as the moment
  pairing was made. A version-1 request, whose reply named no member and no
  request, is refused as `unsupported envelope version` (ADR-0008, Clarification
  2027-01-01). The request's version is inside the member's signature, and a
  client accepts only a tag-signed version-2 reply.
- **Signer impersonation / unpaired access.** *Threat:* a device that is not the
  member — an unpaired key, or one paired mobile trying to act as another —
  submits requests. *Mitigation (shipped):* the station authorizes on the
  `signer` recovered from the verified signature: it must be in
  `paired_mobiles`, and because `signer` is inside the signed bytes a mobile
  cannot claim another's identity. Write methods additionally bind the *submitter*
  to the authenticated signer (a mobile cannot relay a proposal/confirmation
  signed by someone else), and the ledger re-verifies the record's own signature.
  Unpaired or badly-signed requests get a 401-equivalent with no sealed body.
  *Residual risk:* none beyond key compromise (below).
- **Paired-mobile compromise.** *Threat:* an attacker obtains a member's unlocked
  device or identity key and acts as that member until noticed. *Mitigation
  (shipped):* the mobile holds the key sealed at rest (passphrase + keychain) and
  the app gates on a lock screen that drops the unlocked wallet when backgrounded, narrowing the window; either side can revoke the bond at any time
  (operator `station unpair <address>`; unpairing in the mobile's Settings only
  makes that phone forget the station), after which the next request is
  rejected as unpaired, until that key is paired again: a
  recovery restores the same key, so pairing it lets every copy back in.
  *Residual risk:* actions taken with a
  live key before revocation stand — this is the inherent limit of a bearer key,
  the same as any self-custody wallet.
- **Envelope confidentiality / traffic analysis.** *Threat:* an observer learns
  content or metadata from the link. *Mitigation (shipped):* the sealed
  box keeps request and response *contents* confidential to the two endpoints on
  plain HTTP. *Residual risk (accepted):* the seal has **no forward secrecy** —
  it uses the station's long-term key, so a future compromise of that secret
  would open previously-recorded traffic; ADR-0008 scopes per-request FS out for
  Phase 1, with Noise_KK as the named upgrade path (a superseding ADR, since
  pairing already establishes both static keys). Metadata — that a given mobile
  talked to a given station, when, and roughly how much — is **not** hidden and
  is out of scope.
- **Pairing-time TOFU.** *Threat:* pairing is trust-on-first-use, so an attacker
  present at the *first* contact can interpose and become the "trusted" station.
  *Mitigation (shipped):* a commit-then-reveal handshake (ADR-0008, Clarification
  2026-10-14; `docs/spec/pairing.md`): each side's fresh 32-byte nonce is fixed
  before it sees the other's, and the 10-character (50-bit) code is derived from
  both static keys and both nonces, so a key search cannot target it and an
  online attacker matches with probability 2^-50 per operator-confirmed attempt.
  The request that creates the operator's row is signed over the station's key,
  and the operator confirms by typing the code, which the station checks. A
  replayed start cannot evict a session, and a session in either stage expires
  after five minutes. The single-round version-1 handshake (an 8-hex code over
  the static keys alone, searchable offline — RRN-A-023) is retired: `/pair`
  answers `410`. (The spec's QR-scanned-by-CLI was rejected — a headless Pi
  cannot scan, and one QR cannot carry both keys.) *Residual risk:* if users skip
  the comparison — including an operator who copies the code from the station's
  own pending list rather than reading it off the device — TOFU is only as safe as
  the pairing environment; this remains a user-facing risk.
- **Flooding the pairing table.** *Threat:* `/pair/start` needs no pairing, so
  anyone on the network can open sessions with fresh keys. *Mitigation:* one
  source address gets 64 starts in five minutes (`503` after that); the table
  holds at most 16,384 sessions (about 10 MiB), each gone five minutes after it
  last advanced; a device already in it is never refused for its size;
  the operator's list shows the newest 50 and the total, and any session can be
  confirmed by address and code whether listed or not. *Residual risk:* about
  128 source addresses, which one machine on the local network can take, still
  hold the table full, and while it is full a new phone cannot start pairing.
  Devices behind one address translator share its 64 starts. A flood that completes the handshake can also push an honest
  request out of the listed 50.
- **Push updates over the long-poll (`/subscribe`).** *Threat:* the push channel
  could leak a member's events to an eavesdropper, deliver a forged event, or be
  used to exhaust the station. *Mitigation (shipped):* `/subscribe` reuses
  the **same sealed, signed envelope** as `/rpc` — authenticated by the mobile's
  key, sealed to the station, replay-bound by the same per-request transport
  nonce, skew-checked, and gated on the paired list — so all of the MITM, replay,
  impersonation, and confidentiality properties above apply unchanged. Each event
  is derived from an already-signed, engine-verified log entry and delivered
  inside the station-signed sealed reply; the station relays only what it
  cryptographically accepted on ingest (the mobile carries no dCBOR decoder, so it
  does not independently re-verify the embedded originator signature — a
  documented consequence of ADR-0008, not a gap). Directional relevance means a
  member only ever receives events it is a party to (a proposal to it, its own
  proposal confirmed, a settlement or cancellation it is in), so the channel
  cannot be used to enumerate other members' activity. A member holds at most
  four waiting requests, a fifth replacing their oldest, which is answered `429`;
  the station holds at most 256 in all. A reply carries at most 200 events or
  1 MiB of them, oldest first, and its cursor moves only past what it carries, so
  a phone long away catches up over several requests and a failed log read loses
  nothing. A cursor past the end of the log, as after a restore from an older
  backup, is answered with the end of the log, and such a request is held for at
  most 3 seconds (less if the configured hold is shorter), so a phone that checks
  in only from the background and gives up after 8 seconds still learns it. A
  device unpaired while waiting is answered `401` with no events.
  *Residual risk:* after such a restore, a phone is not sent what was appended
  before its next request, and an app that refuses a lower cursor keeps asking
  from its old place, as often as every 3 seconds, so it misses what arrives
  between requests until the log passes that place. Every waiting request
  re-reads the ledger on every append, so
  the cost of an append grows with the number waiting; and members beyond 64,
  each holding four, could fill the 256 places.
- **Slow and large uploads.** *Threat:* the listener reads a body before it can
  know who sent it, so anyone on the network can send headers and stop, or send
  megabytes slowly. *Mitigation:* a body is read under a 30-second limit
  (`408`) before the request takes any place a small request waits for. At most
  32 calls with a small body wait on the core at once. A body over 64 KiB, which
  only `/rpc` accepts and in practice is a bundle, first needs one of four large
  places, which bounds the memory large bodies take. One source address has at
  most one large body in hand, and another is refused `503`. A caller who hangs
  up keeps its place until the core has answered, so the queue behind it stays
  bounded. *Residual risk:* slow uploads from four source addresses, which one
  machine can take, repeated without pause, delay other **large** uploads, which
  answer `503` after waiting 10 seconds. Connections themselves, and request headers, are not bounded or
  timed.
- **Background-sync signing credential (mobile).** *Threat:* draining
  `/subscribe` while the app is backgrounded or killed needs the mobile's signing
  key, but the normal model keeps the key only in memory after a passphrase
  unlock and drops it on background — a headless task has no unlocked wallet.
  Making the key usable in the background is inherently a weakening of that
  posture. *Mitigation (shipped):* the capability is **opt-in and
  default-off**; nothing is provisioned unless the user turns on Background sync.
  When they do, the wallet is re-encrypted under a fresh random secret and the
  blob + secret are stored with no biometric ACL, in the same class as the
  transport nonce and event cursor. iOS stores them
  `WHEN_UNLOCKED_THIS_DEVICE_ONLY` and releases them only while the phone is
  unlocked. Android asks for `WHEN_UNLOCKED`, which the secure-store library
  ignores, so there the copy **opens while the phone is locked too**. The secret
  never leaves Rust in raw form (this is a
  standard `.rrnwallet` envelope under a machine-generated passphrase), the pair
  is device-bound and non-exportable, and it is cleared when the user turns
  background sync off or factory-resets. *Residual risk (accepted, opt-in):* the
  stored pair is a **full-power** signing wallet (there is no read-only subkey),
  so the app process — or malware running as it, on Android even while the phone
  is locked — could use it to sign, not just read. The named hardening is a
  **station-issued, read-scoped background token** minted at pairing, which
  would let the phone
  fetch events without carrying a transacting key; that is a future cross-repo
  change, out of scope for Phase 1.
- **Signing over an id the client did not build.** *Threat:* a confirmation,
  juror verdict, escalation ballot, vote, co-sign, equivocation ballot or
  equivocation re-seat names its subject only by content id. A client that
  signs over an id on the strength of a station-rendered row (or a
  counterparty's "confirm this id, I paid you") can be steered into signing
  something else — a payment *request* that debits the confirmer (ADR-0018), or
  a proposal it was never shown. *Mitigation:* the `signed_record` channel
  read returns the log row's verbatim bytes for an id —
  the canonical body its author signed, the signer and the signature — so a
  client checks that the body hashes to the id it is about to sign over,
  decodes as the expected kind, and is signed by its own author before showing
  or signing anything (`rrn_ledger::transaction::open_signed_proposal`; the FFI's
  `signed_record_open` for the phone; an equivocation record is checked by
  `rrn_ledger::equivocation_proof`, which `rrn wallet equivocation` calls too).
  `rrn wallet confirm` signs only a
  proposal it opened this way (or from a carried voucher or payment note), names who
  pays whom, refuses one not addressed to the member, and requires
  `--accept-debit` for a payment request. Besides the market's records (below),
  the read serves five kinds
  (`rrn.tx.proposal`, `rrn.gov.proposal`, `rrn.gov.emergency_declaration`,
  `rrn.gov.emergency_lapse`, `rrn.credit.equivocation`). It answers an
  unknown id and an unserved kind identically, writes nothing, and is
  replica-safe. An equivocation record is signed by the station, not its
  subject, so `signed_record_open` takes the community station key from the
  caller and refuses a record signed by any other key, then refuses one whose
  evidence does not prove the conflict its basis claims, by the check a replica
  runs (`verify_evidence`). *Residual:* the opener cannot check a
  `cert_overspend` record's cap, which is in the certificate and not the record;
  it checks the spends with the cap taken as zero. A phone must not treat an
  opened `cert_overspend` record as proof the cap was crossed without the
  certificate. A payment proposal is served to its sender and receiver, and
  while it is disputed to its called jurors and open voters, who sign over its
  id; an equivocation record to those with a part in the case (ADR-0044).
  *Residual:* any paired member may read a governance proposal.
- **Signing on a rendered market view.** *Threat:* a member who signs up to a
  service on a station-rendered row can be shown another payee or other terms
  than the provider offered. *Mitigation:* `signed_record` also serves a
  listing and its edits, an inquiry's opening, messages and close, and a
  contract and its terminations, as signed; who may read each is in "Reading
  another member's money". The phone checks the first record against the id it
  signs over with `signed_record_open`, and each later one with
  `signed_followup_open`: kind, signature, the record it speaks of, and that the
  side entitled to write it signed. A contract names its listing and inquiry by
  content id and carries its payee, price, cadence, notice and fee. *Residual:*
  the order of the later records, and whether there are more, are the station's
  word. It can withhold one, and since a listing's edit carries no time and does
  not name the edit before it, a station that serves edits in another order
  shows terms the provider never offered. A contract does not name the
  listing's text: a provider can edit the description after saying yes, and only
  the log's order says which the buyer saw. A member outside the dealing can
  tell that a listing has been edited or sold from, because its view answers and
  this read does not. The count first offered is not secret from them in every
  case: they may have read the listing before it sold, and a replica, which
  counts no sales, serves it.
- **Unsigned refusals.** *Threat:* a refusal from `/rpc`, `/subscribe` or a
  pairing route is plain text over plain HTTP, so whoever answers at the saved
  address writes it, and a client that shows it lends it the app's voice. The
  same holds for any field of a reply that the client has not yet verified.
  *Planned mitigation (a client must):* never show the body or an unverified
  field. The HTTP status, and an exact match of a short body against the
  client's own table, choose one of the client's own sentences. *Residual
  risk:* whoever answers still chooses among those sentences, or blocks the
  request. *Status:* the phone app words each refusal itself and shows no
  unsigned body (RRN-M-024 in its audit report). `rrn wallet` words the not-paired, replay and clock-skew refusals of
  `/rpc` itself and prints the body of every other refusal, pairing included.
  It also prints the station address of a pairing offer that does not match its
  pin, before it checks the signature.
- **Which clock is wrong.** *Threat:* a member refused for the time is sent to
  fix the wrong clock, or a party on the path persuades them to set theirs to a
  false one. *Mitigation (shipped):* a paired member whose request was out of
  time gets the station's clock in a reply sealed to them, station-signed and
  bound to that request, beside the unchanged refusal (ADR-0008, Clarification
  2027-01-01); every sealed reply carries it, and `rrn wallet` keeps the latest
  it has seen. Nobody else learns anything new. *Residual risk:* the station's
  clock is what it is: a member can be told a wrong time truthfully, and a party
  on the path can drop the header, which leaves the plain refusal. The phone app
  does not read either yet.
- **Redirects.** *Threat:* a host at the saved address redirects the request,
  and the client's platform sends it on to a URL of that host's choosing.
  *Planned mitigation (a client must):* not follow a redirect, and treat a 3xx
  status as a refusal. It does not check the reply's URL: a sealed reply and a
  pairing offer count because of their signatures. *Residual risk:* a platform that follows redirects
  anyway, as the phone app's does on iOS, has made the second request before
  the app sees a reply. A 307 or 308 sends the body again, which is sealed on
  `/rpc` and `/subscribe` and readable JSON on the pairing routes. *Status:*
  the phone app refuses a 3xx and on Android does not follow one; on iOS the
  redirected request is still made (RRN-M-024). `rrn wallet` does not follow.
- **Oversized replies.** *Threat:* a reply of unbounded size, compressed or
  not, exhausts memory. *Planned mitigation (a client must):* cap the
  decompressed bytes at the platform layer, before anything buffers the reply,
  then accept at most 8 MiB from `/rpc` or `/subscribe` and 4 KiB from a
  pairing route. The platform cap sits above 8 MiB, so the app can still say
  that an honest reply was too large. *Residual risk:* a platform with no such
  cap, iOS among them, decompresses and buffers whatever arrives before the
  request timer ends. The station does not bound an honest reply either:
  `/subscribe` returns a member's whole event backlog, so a backlog over the
  client's cap is refused on every retry. *Status:* the phone app caps a channel
  reply at 8 MiB and a pairing reply at 4 KiB. Its platform cap, 16 MiB after
  decompression, is on Android only; on iOS a reply is downloaded before the cap
  refuses it (RRN-M-024). `rrn wallet` reads at most 8 MiB of any reply, pairing
  included, and does not decompress.
- **Text the app did not write.** *Threat:* a memo, vouch statement, listing,
  message, proposal title, scanned name or advertised station name is taken for
  the app's words or a person's name, reorders or covers neighbouring text, or
  is read off a locked phone. A look-alike address passes for the recipient
  when only its ends are shown. *Planned mitigation (a client must):* draw such
  text as
  [ADR-0037](adr/0037-localization-codes-on-the-wire-readers-translate.md) §2
  and its 2026-12-31 Clarification require, remove control characters other
  than the line breaks of free-standing text, and keep at most eight
  nonspacing or enclosing marks on one base character, counting across any
  invisible format character between them. Never title a row about a person or
  a payment with such text.
  Keep such text and saved nicknames out of notifications. Show a nickname
  beside an address, never in place of it, and never pre-fill one from a
  scanned code. Show the whole address of whoever is paid before the member
  signs a payment.
  *Residual risk:* what the text says, and a notification still shows the
  amount and a shortened address on a lock screen that allows content.
  *Status:* the phone app does not meet this yet (RRN-M-027). `rrn wallet` shows
  control characters and direction marks as escapes (RRN-A-045) but does not
  limit stacked marks.
- **Reading another member's money.** *Threat:* a paired member, or a client
  they modified, asks the station what another member holds, paid or was paid.
  *Mitigation:* over the channel `balance`, `transactions` and `next_nonce`
  answer for the signer alone, and another address is refused
  (`station.own_ledger_only`). This is what one paired member can read about
  another:

  | Read | About another member |
  |---|---|
  | `balance` (with what is committed and the floor that applies), `transactions`, `next_nonce` | nothing |
  | `signed_record`, a payment by its id | nothing, unless the reader is a juror or voter on its open dispute |
  | `signed_record`, an inquiry or a service contract by its id | nothing, unless the reader is a party: then the opening, messages and close, or the contract and its termination, as signed |
  | `signed_record`, a listing by its id | while it has never been edited and no counted unit has sold, what its view shows, as signed. After that, this read gives its creation (which says how many were first offered) and edits (which say what it said and asked before) only to its provider and to members with an inquiry on it |
  | `subscribe` events | nothing: a member's events are their own |
  | contracts and inquiries | nothing, unless the reader is a party |
  | vouches and vouch counts, own standing, outbox chain, receipts, certificates | nothing: the signer's own |
  | `reputation_band`, listing cards, search | the band, and the score rounded down to a half point ([Reading a score](#reading-a-score-over-the-mobile-channel)) |
  | listings | the provider's address, the offer and its asking price, its requirements, the vouches the provider has received; for goods with a stock count, the units left, also once closed, so a fall shows a sale and, at the asking price, about what it paid; for a sold-out listing, when the last unit went |
  | `dispute` | nothing, unless the reader is a juror or voter on it: then both parties, the reason and responses, their own seat, the count once the jury has ruled, and a community vote's counts. Nothing once it has closed |
  | `equivocation_cases`, `equivocation_case` | the member accused, the basis and where the case stands; no juror but the reader |
  | `my_cases` | nothing: the ids of the reader's own cases and what each asks of them ([What waits for a member](#what-waits-for-a-member-adr-0048)) |
  | `my_decisions` | nothing: ids of proposals and emergency records, and what each asks of the reader |
  | `signed_record`, an equivocation record | nothing, unless the reader was to be paid or is a juror of the current round: then the evidence in full, conflicting payments with amounts and notes |
  | proposals, tallies, the charter, `whoami` | no money; `whoami` counts the established members |

  The operator, anyone hosting a read-replica, and anyone who can open a backup or
  copy the database read **everything**: every balance, payment and note is on
  the log in the clear. The encrypted profile protects the disk from someone
  who takes the machine, not from the operator.
  A read-replica derives no membership, so it answers `read_replica` to the
  dispute and equivocation reads instead of guessing who may see a case.
  A member who holds the id of a payment between two others is told it does not
  exist, by a confirmation, dispute or response of their own as by a read. The
  same holds for another member's headroom certificate (a spend or a return
  that names it) and for another pair's inquiry or contract (a message, a
  close, a termination, or a contract signed over the inquiry): the words and
  the reason code are those for an id nobody has. The refusal can still take
  longer for a record that exists, which someone holding its id can time.
  A member also learns what follows from their own dealings. A contract
  party sees which periods were charged, and an uncharged one says the buyer
  was at the debt floor. A member who carries another's signed payment to the
  station is told whether it was admitted, and if not, the refusal, which may
  be the debt floor.
- **Reason params** (ADR-0037 §1). *Threat:* the `params` beside a refusal's
  `reason` hand a member another member's balance or address, or text a third
  party wrote that a reader then draws inside its own sentence. *Mitigation:*
  `params` hold only the fields each error enum's table names, and a table can
  name only integers (`rrn_reason::Param`), so no address, memo, path or
  storage error fits. A balance in `params` is the signer's own: the member
  channel refuses a record its sender did not sign before any floor is checked.
  A station failure sends `station.internal` with no `params`. *Residual risk:*
  an integer field added to a table is published, so each one needs a reviewer
  to ask whose it is. A dishonest station can name any known reason, as it could
  always refuse falsely. `message` is unchanged and still carries diagnostic
  text, storage errors included, which a reader must not treat as its own words.

### DTN bundle ingest (station, ADR-0020)

*Implemented in the station ingest path.* The station is the **DTN admission point**: it accepts a
[`Bundle`](spec/) of signed outbox entries from any carrier — an operator over
the Unix socket (`delivery_submit` for a carried sheet, `bundle_submit` for a
bundle that stays on the machine), a carrier (Reticulum, SMS), or a paired member
over the sealed `/rpc` channel (`bundle_submit`, that member's own entries) —
opens a sealed delivery, validates each entry, tracks
each author's chain (head and gaps), routes each embedded record through the **same**
engine front door the live path uses, and answers with one station-signed
[`DeliveryReceipt`](spec/). Admission order is arrival order; no claimed timestamp
enters any window (ADR-0022). Ingest is idempotent. Station-role bookkeeping
(seen chains, issued receipts) lives in `rrn-storage::dtn`
(`seen_outbox_*`, `issued_receipts`; `outbox_forks` is for a partner station's
chain, ADR-0029, and a member's station writes nothing to it) — caches, never
community-log state; the log stays the single source of truth (ADR-0020 §1).

**Assets:** the single-writer log's integrity under multi-carrier submission; the
debt-floor and every other front-door invariant applying identically to
DTN-carried records; the idempotency guarantee (no record admitted twice, no
duplicate settlement); the
availability of the single-threaded core.

#### Spoofing / Tampering — a forged or altered bundle

- *Threat:* a courier (or anyone on the LAN) fabricates a bundle, alters a
  carried entry, or re-frames records into a bundle of their choosing, hoping to
  admit a record its purported author never signed.
- *Mitigation:* a `Bundle` is an **unsigned dumb-carrier** envelope (ADR-0008/
  0013) — integrity rides on each entry, never on the bundle. Ingest runs
  `rrn_protocol::outbox::validate` on every entry (outer entry signature, author
  == outer signer, inner record signature) and refuses a failure with
  `bad-signature` before any routing; the engine then **re-verifies** the record
  signature and re-checks sender/party identity at its own front door. A tampered
  entry fails one of these checks. Re-framing is harmless: receipts key on each
  record's content hash (`record_hash`), never on the bundle, so a record's fate
  is identical however it was bundled. `channel_bundle_submit` takes only entries
  the paired member signed, since that channel carries no seal of another
  member's (ADR-0047); a record another key signed rides inside them
  (ADR-0042). A carried delivery may come from anyone: the per-entry signatures
  are the integrity boundary. A delivery is refused by size before it is
  decrypted, and what it holds is then bounded as any bundle is.

#### Elevation of privilege — debits and bindings from keys nobody enrolled

- *Threat:* anyone who can reach a carrier — a courier, a paper sheet the
  operator ingests, a radio in range — signs debits from fresh keys, each
  self-consistent, and mints credit by walking away from all of them
  (RRN-A-016).
- *Mitigation:* membership is enforced in the ledger: only an enrolled identity
  may sign itself below zero (ADR-0038; see the `rrn-ledger` subsection
  "Enrollment — who may go into debt"). Ingest adds no debit check of its own —
  the engine refuses an unenrolled key's debit below zero as `not-enrolled` on
  every carrier. A transport or SMS binding from an unenrolled key is refused
  `not-enrolled` before it reaches the routing directory, and a carried
  enrollment record is refused `unroutable-kind`. The outage harness leg
  `outage_unknown_key_refused` asserts an outsider's proposal admits nothing.

#### Tampering — positions used twice, and gaps

- *Threat:* an author signs two different records at the same outbox position, or
  a courier drops entries, hoping to double-spend or to suppress a member's
  records undetectably.
- *Mitigation:* the station records the first entry it sees at each `(author,
  position)`. A second one with **different** content is judged like any record
  (ADR-0052): a position is not a promise, and the engine's own rules (payment
  number, certificate cap, debt floor) stop a second commitment. A **gap** (a
  position beyond the contiguous head) does not refuse the entry — couriers
  legitimately carry partial chains (ADR-0020 §2) — but the contiguous head does
  not advance past the gap, so a suppressed entry leaves a detectable hole that a
  later carriage can fill (advancing the head across the now-contiguous run).
  Where two copies of a wallet used the same positions, a lost sheet may leave
  no hole. Neither a reused position nor a gap can cause a double
  *admission*: the log's content-hash dedup (`AppendLog::admission_of`) answers an
  already-admitted record `known`, and the debt floor is checked at the one front
  door in arrival order (ADR-0018/0021). *Residual:* that `known` answer, like
  serving a record by its id, looks the bytes up whoever signed them. A writer
  holds only what its doors admitted, unless it was once a replica or wrote its
  log before writers stopped pulling (ADR-0020 §7); there a copy signed by
  someone else can answer for a member's record.

#### Repudiation / replay — receipts and re-ingest

- *Threat:* a captured bundle or receipt is replayed, hoping to double-admit a
  record or to make the station contradict a receipt it already issued.
- *Mitigation:* ingestion never admits a record twice (ADR-0020 §3 and its
  2026-10-13 Clarification). A **presentation** is identified by its exact entry
  envelopes — `issued_receipts` is keyed by the Blake3 of a domain tag and each
  carried envelope's hash (signer, signature and body), in order — so a forged or
  re-wrapped copy of a record is a *different* presentation and can never answer
  for the genuine one. A stored receipt is re-issued **verbatim** only when every
  outcome in it is final (admitted, known, or a refusal re-presentation cannot
  change — `RefusalReason::is_final`, the **Final?** column of
  `docs/spec/dtn-bundles.md` §3). A receipt carrying a *transient* refusal
  (`nonce-gap`, `debt-floor`, `not-enrolled`, `not-proposed`, `tier2-stake`,
  `rejected`) is re-evaluated on re-presentation and the new receipt replaces it,
  so a courier who delivers a confirmation ahead of its proposal does not freeze
  it out forever. Re-evaluation cannot double-admit: an already-admitted record
  answers `known` from the log dedup, and the engine's duplicate guard backs it. A
  receipt is transport state, never appended to the log (ADR-0020 §3), so
  replaying one changes no community state. Over the mobile channel a replayed
  *request* additionally dies at the sealed channel's monotonic nonce check before
  ingest even runs.
- *Threat (spoofing a delivery row):* whoever first presents a record under their
  own valid entry signature (`record_signer` need not equal `author`, spec §1)
  takes over the record's receipt delivery, so its real author's fetch comes up
  empty.
- *Mitigation:* `receipt_deliveries` rows are per `(record_hash, author)`, where
  `author` is the attested outer author of the presenting entry — each presenter's
  answer travels back to that presenter. A row whose answer was transient is
  re-pointed at the re-evaluated receipt and re-armed for delivery; a row whose
  answer was final never has its delivery progress reset.
- *Residual:* a re-evaluated presentation is re-validated in full, so a peer who
  repeatedly re-presents a bundle whose receipt carries a transient refusal costs
  the core a full validation each time — the same per-request work bound as a
  fresh bundle (below), no worse.
- *Denial of service — receipts nothing can fetch.* Every new combination of
  known entries stores another receipt. *Mitigation:* the prune removes each
  stored receipt no delivery row points to; re-presenting its bytes afterwards
  evaluates them again. *Residual:* between prunes (hourly by default) they
  accumulate without a limit.

#### Denial of service — oversize records on the permanent log

- *Threat:* a member writes a record with megabytes in one field, which every
  station then stores and replays for good (RRN-A-037).
- *Mitigation:* both member doors, the sealed channel's record framing and bundle
  ingest, refuse a record over `MAX_MEMBER_RECORD_BYTES` (128 KiB). Bundle ingest
  refuses it before the author's chain records the position, so the envelope is
  not kept, and later entries of the chain still land. An envelope that is kept
  is re-encoded first, because padding a courier adds under an unknown key does
  not break the entry's signature. Below the ceiling, the
  write paths bound the free fields: a vouch's statement and community, a
  contract's metrics, an administrative rule's scope, a replacement charter's
  principles and rights, an emergency declaration's reason and scope. A transport
  binding's destination must be 32 lowercase hex characters. A paired member's
  channel takes that member's own entries only, so what comes over it is theirs.
- *Residual:* these are admission rules; replay never applies them, so a record
  already on a log stays at full size. They bound each record, **not how many a
  member writes**. An entry refused for size is not recorded. What arrives over the operator socket, by radio or
  by SMS has no authenticated sender beyond its entries' signatures. Carrying a record
  already on the log again records its envelope again, at any size, once per
  author and position. A founding charter is not size-limited, so a member's
  amendment of one near the ceiling must cut text to fit.

#### Denial of service — bundle spam on a single-threaded core

- *Threat:* an attacker floods the station with large or numerous bundles. The
  core is single-threaded, and validating a full bundle (up to
  `MAX_BUNDLE_ENTRIES` entries × two Ed25519 verifies each, plus engine routing
  and receipt signing) is far costlier than a read — abuse stalls admission for
  everyone.
- *Mitigation:* `Bundle::decode` enforces documented caps before the CBOR is
  walked — `MAX_BUNDLE_BYTES` (4 MiB) and `MAX_BUNDLE_ENTRIES` (512) — bounding
  per-request work. The mobile route is **pairing-gated exactly like every other
  authenticated request** (sealed, signed, nonce-checked), so only paired members
  can POST a bundle, and the axum body limit is raised precisely to the bundle
  worst case (`MOBILE_BODY_LIMIT`) so an oversize body is rejected at the edge,
  not after buffering unboundedly. The operator Unix-socket path is local-trust.
- *Residual risk (backlog):* there is **no limit on how often** a paired member
  may submit — a loop of well-formed bundles still costs the core its time. What
  it can make the station *store* is bounded by the write allowance
  (ADR-0054, [below](#denial-of-service--filling-the-permanent-store)); at
  20-member pilot scale the pairing gate is the accepted bound on the work. The `seen_outbox_entries` table also grows
  with carried volume (one row per distinct seen position) — pruning of it is
  deferred (only `receipt_deliveries` is
  pruned); their at-rest posture is the database's (plaintext by default, inside
  the container under the encrypted profile — ADR-0024).

#### Elevation of privilege — the Tier-2 confirmation staking gate

- *Threat:* a Tier-2 confirmation carried over DTN could bypass the reputation-
  band **staking eligibility gate** that governs who may confirm a
  Tier-2 payment once bootstrap grace has ended — the gate historically lived in
  the channel/operator handler, not in the engine front door the DTN path shares,
  so an ineligible confirmer could have used DTN as a way around it.
- *Mitigation:* the gate is lifted into one shared pre-engine check,
  `Core::tier2_confirmation_gate`, invoked identically by all three admission
  paths — the operator CLI (`m_confirm`), the mobile channel
  (`channel_submit_confirmation`), and DTN ingest (`route_dtn_record`). A DTN
  confirmation of a Tier-2 proposal by a below-band confirmer past grace is
  refused `tier2-stake`, exactly as the live paths refuse it — no bypass, and no
  admission logic duplicated (all three call the one helper). The engine's own
  admission (signature, state, debt floor, expiry) applies to DTN confirmations
  as well. Covered by `dtn_tier2_confirmation_is_held_to_the_staking_bar`.

#### Receipt pickup and relay

*Implemented in the receipt-relay path.* The outbound half of the DTN loop (ADR-0020 §3:
"receipts travel back by the same carriers"). Once a bundle is ingested, the
station queues one **receipt-delivery** row per reported record
(`receipt_deliveries`, migration 0007), keyed by record hash and pointing at the
already-stored `issued_receipts` row. Two fetch surfaces then let those receipts
travel home: a **courier fetch** — the operator/Unix-socket `receipts_fetch`, or
a bulk empty-`authors` fetch — hands out pending receipts, each sealed to its
author, for records authored by *anyone*, so a device syncing at the station can carry another member's receipt
back to the valley; and an **author fetch** — the paired mobile's sealed-channel
`receipts_fetch`, scoped to the authenticated signer, and the operator's own
`receipts_ack` — which additionally *confirms* delivery. A confirmed row is
pruned after `[dtn] receipt_retention_secs` (30 days default); an unconfirmed one
is kept four times longer (`RETENTION_UNCONFIRMED_MULTIPLIER`), since a courier
may take weeks. Like all of `rrn-storage::dtn` this is station-role local state,
never community-log state (ADR-0020 §1).

**Assets:** the eventual, lossless delivery of every receipt to its author under
a delay-tolerant, courier-carried network; the availability of the
single-threaded core under fetch traffic; the confidentiality boundary of what a
receipt discloses.

- *Disclosure — an anonymous courier reads receipts for others.* A courier fetch
  returns each receipt sealed to its author (ADR-0047), holding that author's
  outcomes alone: where one bundle had several authors, the station signs a
  receipt for each. A delivery row is only ever queued for a record whose
  author is **cryptographically attested** — the ingest queues a row solely for
  an entry that passed `outbox::validate` (author == outer signer; a
  bad-signature entry gets a refusal and *no* row), so a courier can never seed a
  spoofed receipt into a victim's queue, and every disclosed outcome is a fact
  about a record its author genuinely signed. The courier is a dumb carrier by
  design (ADR-0008/0013) — it moves bytes it cannot read, and cannot alter
  without the station signature inside failing. *Residual:* the courier sees
  which delivery an answer names and how long it is, and the operator's screen
  shows which member each is for.
- *Repudiation — a malicious courier drops a receipt it carried.* A courier that
  fetches a receipt and never delivers it, or discards it, cannot suppress it:
  the delivery row stays **unconfirmed** (only the author's own authenticated
  fetch, or the operator's `receipts_ack`, sets `confirmed_delivered`), a courier
  fetch merely bumps a diagnostic counter, and the unconfirmed row is retained
  four times longer precisely so a later carrier re-fetches and re-delivers it.
  The mechanism is lossless in the limit; a dropped receipt also has a
  belt-and-suspenders backstop, since the author's re-submission of the record
  returns a `known` outcome, telling them it was already admitted.
- *Denial of service — fetch flooding.* `receipts_fetch` is far cheaper than
  ingest (no signature verification, no engine routing), but it still reads and
  updates rows on the single-threaded core. Each response is capped at
  `MAX_RECEIPTS_PER_FETCH` (256) distinct receipts with a `truncated` flag and an
  oldest-first `since` cursor, bounding per-request work and response size; the
  paired-mobile surface is sealed, signed, and nonce-checked exactly like every
  other channel request, and the operator Unix-socket surface is local-trust.
  *Residual:* as with the ingest path there is **no limit on how often** — a
  paired member can fetch in a loop; rate limiting stays the same tracked
  backlog. The `receipt_deliveries` table grows with carried volume, but unlike
  `seen_outbox_*` it is **actively pruned** on the retention timer
  (`dtn_prune_timer`), so its footprint is bounded by the retention window rather
  than unbounded. A second residual is *bulk-courier pagination*: a page caps at
  256 distinct receipts, and the only cursor is `since` (exclusive on
  `first_issued_at`, which is not unique). The **author** fetch self-heals — it
  confirms what it returns, so the next page surfaces — but a non-confirming bulk
  courier facing more than 256 simultaneously-pending receipts (only reachable
  after a long partition) cannot drain past the first page, and receipts sharing
  the boundary second can be skipped. At pilot scale the pending queue is far
  below the cap; a tuple `(first_issued_at, record_hash)` cursor is tracked as
  backlog.
- *Tampering — forging a confirmation to force early pruning.* Marking a row
  confirmed only shortens its retention (30 days vs. 120); it never deletes a
  record from the log or drops a not-yet-admitted record. The author fetch is
  scoped to the sealed channel's authenticated signer, so a member can only
  confirm **their own** records' receipts (`envelope.signer`); the operator
  `receipts_ack` is the local-trust Unix socket. A confirmation is idempotent and
  only ever advances a row toward pruning a receipt whose facts remain
  reconstructible from the log — no integrity loss, only the accepted risk that a
  receipt an author wrongly confirmed is reclaimed early and must be re-derived.

### Paper credential layer (station + CLI)

*Implemented in the paper CLI.* The operator/courier side of the Class-4 paper fallback:
the `rrn paper` command family turns station-held payloads into printable QR
sheets (`export-receipts`, `cert`, `credential`, `render`) and turns scanned QR
*text* back into ingested bundles (`ingest`), with an offline inspection path
(`show`). The record codecs and DTN ingest are unchanged — this is a new
*encoding/rendering and input* surface over `delivery_submit`/`receipts_fetch` plus
one read-only `cert_export` RPC. It is the software realization of the
already-recorded decision (see the mobile–station transport note above) that the
CLI consumes QR **text**, not camera images: a headless station cannot scan, so a
commodity scanner app produces the text and the CLI never touches an imaging
library.

**Assets:** the integrity of records admitted from paper (a courier must not be
able to alter or forge a carried record); the availability of the single-threaded
core against malformed scanned input; the invariant that the CLI remains a
**keyless, DB-less** console (it must never become a second member key-holder).

- *Tampering — a courier alters a sheet in transit.* A delivery is sealed, so a
  changed byte does not open, and every carried record keeps its author's
  signature end to end (ADR-0002). `ingest` goes through the **same** front door
  as the radio and SMS — paper adds no bypass. `show` can open no delivery; it
  verifies what a sheet leaves readable (`SignedPayload::verify` for
  certificates) before printing a word. A station-signed artifact (a certificate, a voucher's certificate) is
  reported `verified` only when its signer is the station given with
  `--station`. A carried receipt is sealed to its member, so `show` reports only
  the delivery it names; the member's wallet checks the station's signature
  (ADR-0047). A spend voucher's verdict is the shared receiver check
  (`rrn_ledger::offline_spend::verify_offline_spend`, the one the FFI's
  `offline_spend_verify` calls), run only with both `--station` and `--receiver`.
  A payment note is checked for its sender's signature, its expiry and, with
  `--receiver`, its receiver. It is never reported `verified`, and one that
  would debit its receiver or that spends a certificate says so.
  *Residual:* `show` checks a station-signed artifact against the station key
  only when given `--station`; without it the output says the signer was not
  checked and reports `verified: false`. `show` cannot look inside a delivery;
  the station checks its entries.
- *Spoofing / DoS — malformed or oversized scanned text.* Scanned lines are
  untrusted input. Reassembly and decode run entirely through `rrn-protocol`'s
  bounded codecs — the `MAX_CHUNKS`/`CHUNK_PAYLOAD_BYTES`/`MAX_QR_TEXT_CHARS`
  caps, and the `checked_from_data` recursion-depth pre-scan wired into every
  decode boundary (dCBOR recursion-depth follow-up, PR #35) — so a crafted sheet
  cannot exhaust the stack or allocate unboundedly, and a bad chunk is a
  per-payload error, never a process abort. Ingest of a bundle is then bounded by
  the existing DTN ingest limits (`MAX_BUNDLE_ENTRIES`/`MAX_BUNDLE_BYTES`).
- *Repudiation / replay — re-scanning the same sheet.* Re-ingesting an identical
  sheet never double-admits: the station returns its stored receipt verbatim for
  a repeated *presentation* when every outcome in it is final, re-evaluates one
  carrying a transient refusal (ADR-0020 §3 Clarification), and a different sheet
  re-carrying an already-admitted record yields a `known` outcome from the log's
  own dedup. Paper cannot double-admit.
- *Repudiation — a dropped receipt sheet.* Paper-carried receipts are **never
  marked delivered** at the station (`export-receipts` uses the courier fetch,
  which only bumps a diagnostic counter). A lost sheet is a delay, not a loss:
  the unconfirmed row is retained four times longer and re-exported, and the
  author's re-submission of the record returns `known`. Only the author's own
  device confirms delivery — the CLI never acks receipts it merely carried.
- *Elevation of privilege — key-holding stays out of the courier tools.* The
  paper tools link `rrn-protocol`/`rrn-ledger`/`rrn-crypto` **for decode and
  verification only**: this module holds no key and opens no database, so it
  cannot author or sign a record. The CLI *does* now hold a member key — but in a
  **different module**, `rrn wallet` (ADR-0028), with its own section above. The
  `paper` module's one-directional contract is what keeps that key and its outbox
  database from leaking into the courier tools: the wallet calls `paper`'s render
  helpers, `paper` imports nothing from the wallet (a build-time test,
  `paper_module_stays_keyless`, pins this). Offline *signing* on a phone stays in
  `rrn-mobile-ffi` (ADR-0006).
- *Disclosure — a lost or photographed sheet.* A delivery sheet is sealed to
  the station and a receipt sheet to its member (ADR-0047): each shows its size,
  and a receipt sheet which delivery it answers. A spend voucher or a payment
  note is not sealed and shows who paid whom, how much, and the memo; a
  certificate card shows the member's address and cap; a credential card shows
  an address, and a name if one was given. A lost sheet costs no funds. The
  runbook advises a sealed envelope and a courier the member is content to show
  what is not sealed to.

**Rendering surface.** The PNG (stored/uncompressed DEFLATE) and PDF writers are
hand-rolled over the raw QR module matrix, so **no imaging or compression
dependency enters the audit surface**. Their input is the operator's own
already-encoded QR strings — a rendering fault damages a printout, never a signed
payload.

*Known limitation:* the offline-spend verdict `show` renders on a spend voucher
(`rrnspend:`) is `rrn_ledger::offline_spend::verify_offline_spend`, the same
function the FFI's `offline_spend_verify` calls, and `show` runs it only with
both `--station` and `--receiver`; without them it prints the structural and
signature lines, `"verdict": null` and `verified: false`. Like the phone's
check, it sees this spend only, not the payer's earlier ones (ADR-0021 §3).

### Reticulum transport sidecar (station, ADR-0013 / ADR-0026)

*Supervisor implemented in the sidecar work; the `FrameTransport` wiring over it is the transport work;
the RNode/LoRa radio interface config + field-acceptance tooling is the LoRa bring-up work.* The station may run the Python Reticulum daemon
(`rnsd`) as an **external, supervised, version-pinned OS service** to carry
federation and collapse-mode traffic (ADR-0013). It is off by default
(`[sidecar] enabled = false`); when on, `rrn-station::sidecar` runs it as an
appliance-style managed child — version-pinned, output captured to `tracing`,
restarted with backoff, killed cleanly (SIGTERM→SIGKILL) on shutdown — and mirrors
its posture into the `status` connectivity block. The foundational
property, restated so nothing downstream forgets it: **Reticulum is a dumb
carrier**. It moves records that are signed at the app layer (ADR-0002/0020) and
not encrypted there; it is never the identity, integrity, or encryption boundary
(ADR-0013 non-goals). The spike that ratified this path is
`crates/rrn-station/tests/it/reticulum_spike.rs`.

**Assets:** the availability and clean lifecycle of the daemon (a failed or
failing sidecar must never take the station down); the app-layer integrity
guarantee holding **regardless** of what the carrier does; the absence of any
Reticulum identity leaking into RRN identity or trust; the operator's host, which
now runs a second, unaudited runtime and process.

#### Elevation / process compromise — an attacker who owns `rnsd`

- *Threat:* an attacker compromises the `rnsd` process (a bug in the unaudited
  transport, a supply-chained `rns`/`lxmf` wheel, or host-level access) and hopes
  to forge, alter, or attribute community records, or to pivot into the station.
- *Mitigation (what they cannot do):* neither `rnsd` nor the adapter holds an RRN
  key. The bundles they carry are signed per entry, so a carrier compromise
  **cannot forge a record, alter one undetectably, or impersonate a signer**; a
  tampered byte stream fails `rrn_protocol::outbox::validate` and the engine's
  re-verification at the one front door (see *DTN bundle ingest* above), exactly as
  a hostile courier's bundle does. The station and `rnsd` are separate processes:
  the station drives `rnsd`, never the reverse, and `rnsd` has no RPC into the
  station.
- *Disclosure:* the adapter handles each delivery and receipt as sealed to its
  reader (ADR-0047), so a compromised adapter or `rns`/`lxmf` package reads
  neither. It sees their lengths and the delivery a receipt names.
- *Residual (what they can do):* a carrier compromise is a **carrier** compromise
  only when the sidecar runs as a different OS user; as the same user it can reach
  the station passphrase and the wallet file (see the caveat below). As a
  different user it can drop, delay, reorder, duplicate, and consume host
  resources. A compromised `rnsd` *observes the metadata of* traffic (who is
  talking to whom, when, and how much); a compromised adapter reads no more of
  the contents than any carrier does. This is the same residual as a hostile LAN or a malicious courier,
  and the same mitigation bounds it: availability degrades to a connectivity
  event, never a correctness one. Owning `rnsd` also means owning its Reticulum identity/destinations, but
  those are disposable reachability handles bound under — never collapsed into —
  the RRN identity (ADR-0013 "bind, do not collapse"), so re-binding after a
  compromise costs a signed statement, not recovery. A caveat on "cannot pivot
  into the station": the two processes are a crash/memory-containment boundary, not
  a privilege one — run as the same OS user they share a filesystem, so an attacker
  who owns `rnsd` can read/write whatever that user can (the wallet file is
  passphrase-encrypted at rest, but local metadata is not). `rnsd`, its version
  probe and the LXMF adapter are spawned with a cleared environment plus a fixed
  allowlist (`PATH`, `HOME`, `USER`, `LOGNAME`, locale, `TZ`, `TMPDIR`), so they
  no longer inherit the wallet passphrase in `RRN_PASSPHRASE`. That does not keep
  the passphrase from a compromised child: it runs as the station's user and can
  read the station's own environment (`ps -E -ww -p <station pid>` shows
  `RRN_PASSPHRASE` on macOS; `/proc/<station pid>/environ` should do the same on
  Linux, not tested). This residual is open. `RRN_PASSPHRASE_FILE` keeps the
  passphrase out of the environment, but a same-user child can read that file
  too; only a sidecar under another user closes it, and that is not available
  yet: the station always starts `rnsd` and the adapter itself, as its own user.
  Running the whole station under its own least-privileged account keeps a
  compromised child away from the rest of the machine, not from the station.

#### Denial of service — supervisor and announce budget

- *Threat:* the sidecar crash-loops (bad config, a wedged `rnsd`, a version the
  station will not manage), Reticulum's own control traffic (announcements, their
  repeats by neighbours, path requests) fills the shared link, or a stranger's
  packets fill the station's log through `rnsd`.
- *Mitigation:* the supervisor is failure-tolerant by construction — a missing
  binary, a version-pin mismatch, or an unwritable config each degrade to
  `Degraded` and the daemon **runs on without the carrier**; a crashing child is
  restarted with exponential backoff (base 5s, doubling, cap 300s) so a hard crash
  loop cannot busy-spin. Version drift is *refused* by default (appliance
  discipline: run degraded rather than manage an unpinned carrier). The `status`
  block reports `disabled` / `starting` / `running` / `degraded` /
  `restarting`. The adapter announces when it starts, once more 20 seconds
  later (Reticulum 1.5.2 can drop the first announcement it sees from a
  destination), and then every ten minutes, give or take one. The station's
  pacer does not see Reticulum's own traffic. It repeats announcements that
  reach it, by radio relay or TCP link, so a station with both a radio and TCP
  interfaces puts the TCP side's announcements on the air; Reticulum's own cap
  holds those repeats, other than answers to path requests, to 2 % of the bit
  rate, or to half the duty cycle if that is lower and one is set. By formula,
  not yet measured on a radio, an idle station at SF8 and 125 kHz transmits
  0.11 % of an hour alone, and about 2.4 % however many others it hears
  (`docs/lora-radio-bringup.md`). `rnsd`'s output is read the same way as the
  adapter's: 512 bytes of a line, 20 lines in 10 seconds for each stream,
  control characters escaped.
- *Residual:* the same sender can fill `rnsd`'s rate limit, so its own
  diagnostics, including why a radio did not come up, can be among the lines not
  recorded. Anyone sending more than about 120 new identities an hour (SF8, by
  Reticulum's cap) can fill the repeat cap and stop honest stations further off
  from being repeated at all; stations in radio range are still heard. A
  Reticulum config is never rewritten, so an `announce_cap` or airtime limit
  written into it stays until the operator removes it.

#### Denial of service — a station that stops hearing its adapter

- *Threat:* anyone who can reach the station over Reticulum, by radio or over a
  TCP interface, needs no identity, pairing or membership to make Reticulum or
  LXMF write a log line, for example by sending something it cannot parse. Those
  lines go to standard output, which was also the adapter's frame stream. Once
  the output buffer flushed, log text landed among the frames and the station
  stopped receiving until it was restarted, while its status still showed the
  carrier as running. Payments and receipts sent over that carrier went unheard.
  Nothing already recorded was lost, and nothing could be forged.
- *Mitigation:* the adapter keeps the frame stream on a descriptor of its own and
  points standard output at its log stream before Reticulum or LXMF is imported,
  so what they or Python print cannot reach the frames. An adapter whose output
  ends, fails or holds something that is not a frame counts as down while its
  process still runs: the station restarts it with a growing backoff, and `rrn
  status` shows why. The station reads the log stream to its end whatever it
  holds, keeps at most 512 bytes of a line and 20 lines in 10 seconds, and
  escapes control characters.
- *Residual:* the same sender can fill the rate limit, so the adapter's own
  diagnostics can be among the lines not recorded. Text the Python installation
  itself prints and flushes before the adapter's first line runs would still
  reach the frame stream; the station then restarts the adapter and reports it.
  A restart starts from an empty send queue, as after an adapter crash. Pushes
  this station originated are sent again from the push table. Frames received
  but not yet processed, half-received payloads and queued receipts, acks and
  requests are dropped without being reported; a peer still owed a receipt gets
  one when it sends its bundle again, which for a station's push is its next
  re-scan.

#### Information disclosure — initiator anonymity and truncated-hash addressing

- *Threat:* a network observer correlates traffic to deanonymize members, or
  exploits Reticulum's truncated-hash destination space.
- *Mitigation / residual:* Reticulum packets carry **no source address**, which
  helps pseudonymity but means anything that must be *attributable* — a
  reputation-staked attestation — names and signs its signer at the app layer,
  which RRN already does (ADR-0013). Truncated-hash addressing has a finite
  collision space; fine at community scale, noted here as a residual to revisit if
  a federation ever grows into a regime where destination-hash collisions become
  plausible. The adapter's announcements are not encrypted and carry the name
  `rrn-station`, so a listener learns that the endpoint is one of these stations.
  Deliveries and receipts are sealed to their readers (ADR-0047), which is what
  keeps them from a relay or a listener. Reticulum's link encryption between the
  two adapters (Ed25519/X25519, AES-256-CBC + HMAC) is on top of that; this
  project has not audited it and does not count it as a boundary (ADR-0013). The
  operator of the station a delivery is sealed to reads it.

#### The physical radio interface — spectrum misuse and RF exposure

- *Threat:* enabling a LoRa radio adds a physical **RF transmit** surface the earlier
  TCP-only carrier never had. Misconfiguration can transmit on an illegal frequency
  or above the legal radiated-power cap for the operator's region (a regulatory and
  interference hazard); a wrong region/power can also self-jam the very link it is
  meant to carry. RF is inherently broadcast, so an attacker within radio range can
  record the (link-encrypted) byte stream, jam the channel, or direction-find a
  transmitting station's physical location.
- *Mitigation:* the radio is **off unless deliberately configured** — `[lora.rnode]`
  is absent by default, and `frequency_hz`/`tx_power_dbm` carry **no defaults**, so a
  half-specified radio is a loud config error and an unconfigured station never keys
  up (the generated Reticulum config carries only a *commented* example plus a
  pointer to the bring-up runbook and its regional compliance table). App-layer
  integrity is unchanged by the carrier being a radio: bundles are signed
  per-entry at the app layer (ADR-0002/0020). RF interception yields metadata:
  deliveries and receipts are sealed to their readers (ADR-0047), and Reticulum
  encrypts them between the two stations' adapters besides.
- *Mitigation — airtime:* by default nothing limits how long the radio is on
  air (ADR-0013 Clarification). The station paces the frames it hands to
  Reticulum, by default at half of what the channel carries with the replies
  counted, worked out from the radio settings (about 74 frame bytes a second at
  SF8 and 125 kHz). That keeps the radio's queue from overflowing and leaves
  room for hearing replies and for a second busy station. An operator who sets
  `[lora] duty_cycle_percent` also has the generated radio stanza carry the
  radio's own long-term limit, a 15-second limit of 33 % (or the long-term
  figure if higher) and `announce_cap` at half the duty cycle (at most 2); a
  radio configured with a duty cycle below 0.01 % (which the radio reads as no
  limit) or above 100 % (which Reticulum refuses) stops the station at start.
- *Residual — what pacing does not do (read from Reticulum 1.5.2 and RNode
  firmware 1.86, not observed on a radio):* the radio holds about 6 kB unsent
  and discards the rest without telling the station, whose pushes stay
  `queued`. The pacer counts only the station's own frames, its airtime figures
  are a formula, and it does not know how many other stations are busy. Where a
  limit is set, nothing checks that the radio applied it, older AVR boards
  enforce none, a station whose Reticulum config has no limit lines gets none
  until the operator adds them, and the station does not say when the radio is
  holding back. A radio that never stops transmitting is easier to
  direction-find.
- *Residual risk:* **spectrum compliance is the operator's responsibility per
  geography**. Frequency and power cannot be enforced in code — the runbook
  carries the regional table and citations — and no transmit rule is applied
  unless the operator sets a duty cycle. RF metadata exposure and physical
  location disclosure via direction-finding are inherent to radio and are not
  mitigated; a community under a physical-seizure or RF-hunting threat should
  weigh whether to transmit at all (paper/courier remain the fallback). Jamming
  degrades to a connectivity event, never a correctness one.

**Distribution posture (open-source check, ADR-0013 → ADR-0026).** `rnsd` is a
**separately operator-installed** runtime dependency
(`scripts/reticulum/install.sh`), never a
Cargo dependency and never bundled or linked — so the hermetic, license-clean Rust
workspace and its `cargo deny` allowlist are unaffected. It matters nonetheless
that the reference code is under the non-OSI-approved **"Reticulum License"** (MIT
plus no-harm and no-AI-training field-of-use restrictions) whose conditions attach
to any system that *uses* it; an operator who enables the sidecar runs
field-restricted software. This is documented for operators, not resolved in code;
see ADR-0026.

**What gets installed.** *Threat:* a package is swapped or changed on the Python
package index, or a dependency resolves to something nobody looked at.
*Mitigation:* the install script takes only the files recorded with their SHA-256
in `scripts/reticulum/requirements.txt`, resolves nothing, refuses a list that
lacks a dependency, compiles nothing (so no unlisted build tool is fetched), and
ignores pip settings from the environment and `pip.conf`. CI's Reticulum lane
installs the same way. *Residual:* the hashes show these are the files that were
recorded, not that they are safe. Python, the pip that comes with it and the
operating system are trusted. The list moves only when someone regenerates it, so
a security fix in one of these packages does not arrive by itself.

### DTN transport over a constrained carrier (station, ADR-0013/0026)

*Inbound carriage implemented in the transport work; outbound origination + receipt
correlation + the binding directory in the outbound work.* The `DtnSyncer` moves bundles and receipts over any
`FrameTransport` — the Reticulum sidecar via a supervised Python LXMF adapter
(`rrn-station::reticulum`) in production — pacing outbound frames through a
token-bucket airtime budgeter and reassembling inbound ones, with a small
`RRNC`-framed reliability layer (request-missing / ack). It is still a **dumb
carrier**: integrity and authenticity ride on the per-record signatures the
bundles carry (see *DTN bundle ingest*), never on the transport, the control
frames, or the airtime layer.

**Assets:** the app-layer integrity guarantee holding over a lossy, adversarial
carrier; the availability of *economic* traffic (money must move even when the
channel is saturated or jammed); the honest airtime budget on a shared link; the
correctness of identity→destination routing.

#### Tampering / spoofing — control frames and binding records

- *Threat:* an attacker on the carrier forges `RRNC` control frames (fake
  request-missing / ack) to waste airtime or make a sender drop a cache early, or
  forges a `rrn.net.binding` to redirect a victim's traffic to a destination it
  controls.
- *Mitigation:* control frames move only *unsigned carriage metadata* — a forged
  request-missing at worst causes a redundant resend (deduped, and paced on a
  control lane capped at 20 % of airtime while other traffic waits, backed off and
  capped at eight requests per stalled payload). A forged `ack` makes the sender drop its retransmit cache;
  the residual is that a carrier-level forger can **deny delivery** of that one
  payload (a subsequent request goes unanswered) until app-level tracking
  re-bundles it — a connectivity event, not a forgery. Neither control frame can
  forge, alter, or misattribute a **record**, because a record's integrity is its
  own signature, re-verified at the ingest front door. A `TransportBinding` is
  **self-signed by the bound identity** (`binding::validate` requires signer ==
  bound address): an attacker cannot bind someone else's `rrn1…` to its
  destination. A delivery pushed to a wrong destination is not delivered, and
  whoever receives it can neither open nor forge it (ADR-0047). (The daemon wiring that appends and reads bindings from the log
  landed with the **outbound origination work**: a `rrn.net.binding` is admitted through the same DTN front
  door as any record — self-signed by the bound identity, else a per-record
  `Rejected` refusal — and the routing directory is derived by log replay,
  keeping per address the binding with the highest `issued_at` (log order breaking
  ties). That ordering is a member's choice among their **own** reachability
  handles — never a window, deadline, or eligibility input — so it stays inside
  ADR-0022's trust model while still surviving a stale binding arriving late by
  courier after a fresh one.)
- *Mitigation:* the LXMF adapter forwards only messages whose LXMF signature
  validated, and drops the rest with a line on stderr. So the carrier
  authenticates the source endpoint that receipts and control frames are
  correlated by. It is still never an integrity boundary for records.

#### Outbound origination and receipt correlation

- *Threat:* a malicious carrier **replays or forges a delivery receipt** to make a
  sender believe an undelivered economic bundle landed, so the sender stops
  retrying and the payment is silently lost; or it induces the sender's outbound
  queue to exhaust memory / amplify traffic.
- *Mitigation:* a station that *originates* a push tracks it in a local, unsigned
  `dtn_pushes` row and marks it answered only when a sealed answer naming that
  push's delivery id (the hash of the bytes sent) arrives from the **peer we
  pushed to** (`Completed.source`). Anything else is logged and ignored (dumb
  carrier; ADR-0013). Correlation is idempotent: an answer sent again after a lost
  ack is a no-op, never a second state change. Outbound-queue exhaustion is bounded — the
  wake channel is a fixed-size best-effort signal (a full channel drops the signal,
  never blocks; the durable row is re-scanned), and a re-presented delivery costs the
  receiver only `known` outcomes (ADR-0020 §3), never a second admission.
- *Residual — a forged answer:* the answer is sealed to the member, so the
  sending station **cannot check it** (ADR-0047). The peer, or a radio helper that
  has been taken over, can make up an answer to a push it received; the row then
  reads "answered" and is no longer re-sent. `rrn dtn status` says "not checked",
  and the member learns the truth from their own receipt or `sync`: nothing they
  hold changes until a receipt signed by the station reaches them.
- *Residual — a peer that ingests but withholds a receipt:* an availability
  residual, not an integrity one. The push row stays `pending`, is re-sent on every
  loop start and on the periodic re-scan (`[lora] push_rescan_secs`), and after
  `[lora] push_ttl_secs` is marked **abandoned** and surfaced by `rrn dtn status`
  — economic payload fails **legibly**, never silently; the paper fallback is the
  next rung.
- *Single-writer invariant (ADR-0020):* originating a push appends **nothing** to
  the community log — the carried records were already signed by their authors, and
  only the *receiving* station's front door admits them. The `dtn_pushes` table is
  local delivery metadata, never a second log writer, never replayed by a replica.

#### Denial of service — announce storms, jamming, and backpressure

- *Threat:* Reticulum's own announces/path-requests, or a flood of low-value
  traffic, crowd a slow shared channel and starve ledger traffic; or a radio
  jammer denies the link outright.
- *Mitigation:* the airtime budgeter drains **strict priority** — economic
  (tx/cert/receipt, and every sealed delivery, whose sender cannot see what it
  holds) before governance before bulk — so money keeps moving under
  load; economic frames are never dropped (backpressure is surfaced to the caller,
  not swallowed), while bulk yields (oldest-dropped, starvable) *by design*.
  Reticulum's own control traffic shares the channel outside that budget, and
  **measuring its real cost on a live LoRa link is a field-test item**. Radio jamming is an availability residual with no
  transport-layer fix: the mitigation is the lower rung of the degradation ladder — **paper
  fallback** (paper), which no jammer reaches.
- *Mitigation — forged partials and receipts cannot pin the airtime:* reply
  receipts and `RRNC` control frames share a **control lane** beside the three
  paced queues. While paced traffic waits, the lane may take at most 20 % of the
  station's airtime budget (`CONTROL_SHARE_PERCENT`); it borrows idle capacity
  freely. Within the lane, each destination has its own queue and the destinations take turns, acks
  alternate with requests and receipts, and a full queue never evicts the frame at
  its head, so one peer that makes the station send many control frames cannot
  starve another peer's receipt or ack. A receipt lost to an outage is
  re-obtained: once the reply's 1 h lifetime ends, a re-sent bundle is rebuilt
  and answered again. A stalled
  partial is re-requested once 30 s, or two frames' time at the station's pace if
  longer, pass without a new chunk, then with
  exponential backoff (at most every 30 minutes) and at most eight times; live radio partials expire after 6 h (at most 32 tracked),
  and at the cap the source holding the most partials loses its oldest, so one
  identity's forged partials cannot evict a sender that holds fewer.
  The outbound retransmit cache is capped (256 payloads in total, 16 per peer),
  and a reply receipt is dropped 1 h after the peer last asked for it, or after
  eight unanswered pokes. A frame the
  adapter drops before transmission (an unknown destination identity, or a copy
  of a frame LXMF has not finished sending) is reported back and refunds its
  airtime.
- *Two or three busy stations:* nothing coordinates their pace. In a simulation
  of one shared SF8 channel over real `rnsd` and this adapter, without
  collisions, with ten 1.7 kB bundles from each, one station was done in 5
  minutes, two in 8 and three in 19; all arrived. With three, each bundle cost
  about 60 % more channel time than with two, most of it on repeated requests.
  Collisions on a real channel would add to that. While others keep the channel
  busier than this, frames the pacer has handed over wait in the adapter, and
  Reticulum starts the waiting ones in no set order, so money-before-bulk holds
  only among frames still in the pacer.
- *Residual:* LXMF stamps are off (`enforce_stamps=False`; ADR-0026 §7 is open),
  so an identified sender still pays nothing per message.
  `RNS.Transport.request_path` traffic, which the adapter sends for a message
  from an unrecalled identity, is outside the station's budget. With no duty
  cycle set there is also no hourly ceiling: every reply, request and re-send
  above is bounded in number, but a stranger who keeps asking can keep an
  otherwise idle station transmitting at its default pace. The adapter bounds
  path requests at one request per unknown sender per
  10 minutes and six a minute across all senders, so forged messages cannot set
  its rate, but they can spend the shared six. The request is what makes a
  ten-minute announcement safe: a station that has forgotten a sender (restarted
  before Reticulum saved it) or never heard its announcement learns it by
  asking. Over local TCP with real `rnsd` and this adapter (the manual Reticulum
  lane): after such a restart the peer's retransmission 30 s later was heard,
  without the request it was not heard within 75 s, and a sender that starts
  while forged messages arrive once a second is heard at its first
  retransmission, through its start announcement. A lost request or answer costs
  more than one retransmission, because the sender's Reticulum does not send the
  same request again within 45 s. A forger at once a second does delay the
  restart case: the honest sender competes for the six requests, and was heard
  only after 930 s, through its next announcement (two runs). Announcements from
  5 or more unknown senders a second kept new senders out for as long as they
  lasted (two 600 s runs over TCP, before the interval changed); a 125 kHz radio
  cannot carry that many, a TCP interface can. An honest payload whose partial
  hit the request cap resumes only on its sender's next full re-send. A frame to
  a malformed destination (an operator's raw `dtn push` peer, or a binding
  admitted before destinations were format-checked) is dropped by the adapter
  without a notice, so its airtime is not refunded. Control-lane fairness is per
  destination, so a sender with many identities gets one turn per identity. When
  such a flood fills a class, the destination with the most queued frames loses
  its oldest frame (never the frame next in line to send), and on a tie the
  destination served last loses. So under a flood of single-frame identities, an
  honest peer with two or more queued frames loses first. A lost request is
  re-sent later and does not count toward the eight; a lost receipt is
  re-obtained by re-sending the bundle once the flood ends. For receipts this is
  a regression from the earlier pacer (1ae010c): of the 12 cases measured, the
  honest receipt came later in 8, sooner in 2, and never in either version in
  the other 2. In simulation at a 2.5 B/s budget (a 1 % duty cycle), an honest peer sent a 1200 B bundle, re-sent it
  hourly, and waited for a receipt of the size shown, while a flood sent a
  one-chunk bundle that earns a reply every N seconds, each from a new identity.
  Each cell is the second the honest receipt arrived within a 12 h horizon:

  | Receipt | N | Before (1ae010c) | With the control lane |
  |---|---|---|---|
  | 200 B | 1 s | never | 7758 |
  | 200 B | 5 s | 9732 | 1585 |
  | 200 B | 30 s | 1965 | 14671 |
  | 200 B | 60 s | 1129 | 1661 |
  | 700 B | 1 s | never | never |
  | 700 B | 5 s | 9962 | never |
  | 700 B | 30 s | 2195 | never |
  | 700 B | 60 s | 1359 | 13404 |
  | 1300 B | 1 s | never | never |
  | 1300 B | 5 s | 10263 | never |
  | 1300 B | 30 s | 2496 | never |
  | 1300 B | 60 s | 1660 | never |

  The station side was a `DtnSyncer` with scripted replies, not the station
  binary. Before the control lane, the same flood's replies rode economic
  priority ahead of governance pushes, which is RRN-A-036 itself; the lane caps
  them at 20 % of airtime. Three replacement eviction rules that ignore
  identity were prototyped, and none restored the earlier receipt times, so a
  follow-up tracks an identity-aware design. Partial
  eviction is per source in the same way: a flood that uses a new identity for
  each forged partial evicts honest partials oldest-first, and one every 10 s or
  faster kept an honest 1200 B bundle from completing in simulation; and when
  single-partial identities fill the other slots, an honest sender with two
  payloads in flight evicts its own older partial, which delayed an honest bulk
  bundle from 985 s to 1177 s, and to 1369 s at worst, in simulation (see
  "Carrier framing"). Cache
  eviction ignores priority: when a
  cap is full and no reply is cached, the entry with the oldest activity goes,
  whatever its class, so later bulk pushes can evict an economic push's retransmit
  cache. The push is re-sent from the durable push table on the next hourly
  re-scan, so it is delayed, not lost; in one simulated run over a 30 %-loss link
  it completed at 4187 s instead of 753 s (1 of 5 seeds).

#### Residual — starvation and metadata

- **Bulk starvation is accepted by design:** under sustained economic load, bulk
  traffic (marketplace, reputation gossip) may not move at all on a constrained
  link. That is the intended trade — money over merchandise — and is stated so no
  one reads it as a bug.
- **Metadata:** the carrier still sees traffic volume and timing between
  destinations (initiator anonymity covers source *addresses*, not traffic
  analysis); unchanged from the sidecar section's residual.
- **Adapter identity at rest:** the LXMF adapter's Reticulum identity
  (`<reticulum_dir>/adapter.identity`) is a persisted private key deciding who
  may *receive* for this station (not an RRN key). Under the encrypted profile
  the whole Reticulum directory lives **inside** the container
  (`storage::layout::reticulum_dir`), and `encrypt-in-place` moves and erases
  the plaintext copy (ADR-0024, closing the custody item ADR-0026 §7 assigned
  to it); under the default plaintext profile it is plaintext on disk like the
  rest of the data directory. Losing it to a seizure costs a signed re-bind
  ("bind, do not collapse"), never identity recovery.

### SMS as a DTN carrier (station)

*Implemented (the codec, seam, relay engine, and daemon bridge; the real
modem/gateway backend is a future gateway task).* The design is for a paired
phone with cellular text but no data to encode its outbox into GSM-7-safe `rrnp:`
chunks (`rrn_protocol::paper`, sized to `[sms] max_parts_per_message`) and text
them to the station's number; the phone app does not do this yet. The
`rrn_station::sms::SmsRelay` reassembles per sender, ingests each completed bundle
through the **same** DTN front door as every other carrier (see *DTN bundle
ingest*), and texts the signed delivery receipt back, paced money-first. Like paper
and Reticulum, SMS is a **dumb carrier**: integrity and authenticity ride on the
per-record signatures the carried bundle already verifies, never on the SMS layer.

**Assets:** the app-layer integrity guarantee holding over a carrier whose sender
identifier is trivially forgeable; the availability of the single-threaded core
against SMS-driven ingest spam; the honesty of the sender registry; members'
communication-metadata privacy.

#### Spoofing — a forged sender number

- *Threat:* an MSISDN is forgeable at the carrier level, so an attacker texts the
  station claiming to be a member (or texts *as* the station to a member).
- *Mitigation:* the sender registry (`allowed_senders = "paired"`) is **spam control,
  not authentication** — it processes inbound only from numbers a `rrn.net.sms_binding`
  record names, but the **security boundary is the per-record signature** re-verified
  at the ingest front door. A spoofed sender can at most deliver records that already
  carry valid member signatures (i.e. re-send a real delivery the attacker got hold
  of, which is idempotent and harmless) or junk that is refused. A binding itself is
  **self-signed by the bound identity** (`binding::validate_sms_binding` requires
  signer == the bound address): an attacker cannot bind a victim's `rrn1…` to a number
  it controls. Impersonating the station *toward* a member likewise forges nothing —
  a fake "receipt" text is just bytes that fail the station-signature check the member
  applies. Note that `"paired"` is **not a membership gate**: it means only "a number
  some enrolled identity self-bound over some carrier" — an unenrolled key's binding is
  refused `not-enrolled` at ingest (ADR-0038 §3). Membership is enforced in the ledger:
  only an enrolled identity may sign itself below zero (ADR-0038); the registry is spam
  control only.

#### Denial of service — SMS-flood, truncation, and receipt-cost amplification

- *Threat:* an attacker floods the station's number with texts (each costing the
  station a poll and, in "open" mode, a reassembly slot), or the carrier drops/
  truncates concatenated parts to stall reassembly; or — spoofing a victim's number —
  makes the station *send* receipts to the victim (the station pays per outbound SMS,
  and the victim is nuisance-texted).
- *Mitigation:* a per-sender fixed-1-hour-window cap (`[sms] max_inbound_per_hour`, default
  60) drops the excess with a **single rate-limited log line** (never one per text);
  the per-sender reassembly and rate state are evicted once idle past the window
  and hard-capped at `MAX_TRACKED_SENDERS` (512) distinct senders, so the
  tracking maps stay bounded whatever a spoofed-number flood does; and a truncated or
  corrupt chunk fails its base64/length check or its reassembly hash and is
  **refused**, so the reassembler simply waits for a re-send rather than accepting
  wrong bytes. There is no station-side retransmit protocol: the member re-sends until
  the receipt returns, and the station re-ingests idempotently (ADR-0020 §3).
- *Residual:* **outbound-cost amplification.** A spoofed inbound number whose carried
  bundle decodes (even to all-refused records) still earns a signed receipt texted to
  the *claimed* sender — so an attacker can make the station spend outbound SMS toward
  a victim, bounded by `max_inbound_per_hour` per spoofed number and eliminated in
  `"paired"` mode (an unbound spoof is dropped before ingest). A station on a metered
  SMS plan should run `"paired"` and set the cap to its budget.

#### Residual — carrier surveillance (the §13 sensitivity)

- **Metadata is cleartext to the carrier.** SMS is unencrypted at the
  transport: the carrier (and anyone who compels or taps it) sees *who* texts the
  station, *when*, and the *payload bytes*. A delivery is sealed to the station
  and a receipt to its member (ADR-0047), so of the bytes it reads their lengths
  and the delivery a receipt names, and no payment. A payment note or voucher a
  member texts by hand is not sealed. The **metadata** (a phone number's
  association with a Railroad community, and its activity pattern) is a
  surveillance residual with no transport-layer fix. Stated plainly: SMS trades
  privacy for reach. Where
  that trade is unacceptable, the mitigation is a different rung of the degradation
  ladder — LoRa (no carrier) or paper (no electronic trace). This is the §13
  sensitivity of the design overview, kept factual: a community under surveillance
  pressure should not route sensitive activity over SMS.

#### Out of scope, by decision — custodial feature-phone commands

The feature-phone model (a human texting `PAY 5 TO ALICE`, the station holding
custodial keys) is **explicitly not built**: it would break the keys-stay-with-
members principle (ADR-0006). There is no command parser; SMS carries only
already-signed payloads. Adding custody is a new-ADR decision, not a code change.

### Vouching surface

*Implemented in the vouching work.* The in-person vouch flow and its
persistent record: a member scans (or pastes) another member's address, signs a
vouch attestation on-device, and submits it over the authenticated channel; the
station appends it and pushes a `vouch_received` event to the subject; both
parties can later browse their given/received vouches. This adds no new crypto —
a vouch is the `rrn-identity::vouch` attestation from Phase 0 — but it adds new
*surfaces*: an in-person QR handoff, a mobile-signed write, a directional push,
member-scoped reads, and a device-only nickname. The attestation's own
authenticity guarantees are the `rrn-identity` *Spoofing/Tampering* entries
above; this section covers what the vouching work wraps around them.

**Assets:** the authenticity of a vouch (that it was issued by the named voucher,
about the intended subject); the confidentiality of the vouch social graph (who
trusts whom) beyond its legitimate parties; the member's private, device-local
label for a person; the correctness of the community a vouch is stamped into.

- **Vouching as someone else (spoofing).** *Threat:* a device submits a vouch
  attributed to another member, or relays a vouch signed by a third party.
  *Mitigation (shipped):* a vouch is an `rrn-crypto::SignedPayload` built
  and signed on the voucher's device (`mobile/src/wallet/vouch.ts::createSignedVouch`,
  canonical dCBOR through the one Rust encoder — there is no per-domain vouch FFI);
  the station's `channel_submit_vouch` (`rrn-station::core`) binds the *submitter*
  to the authenticated paired mobile (`signed.signer == envelope.signer`) and calls
  `.verify()` explicitly before `append_vouch`, so a mobile can neither forge a
  voucher nor relay someone else's vouch. *Residual risk:* a valid signature proves
  authorship, not trustworthiness — a real-but-malicious member (or a Sybil cluster
  of mutually-vouching keys) issues cryptographically-sound vouches; content trust
  is `rrn-reputation`'s job, see [No Sybil resistance](#known-limitations).
- **Back-dating a vouch (time spoofing).** *Threat:* a member signs a vouch with
  an `issued_at` far in the past or future, to spread farmed attestation credit
  across fictitious weeks or to judge an anchoring edge at a chosen instant.
  *Mitigation (shipped):* both live vouch doors — channel `submit_vouch` and
  operator `vouch` — refuse a vouch whose `issued_at` is more than the clock-skew
  tolerance (5 minutes) from the station clock, either way (ADR-0038 §9); the
  operator door stamps the station's injected clock itself. Vouches are not
  DTN-routable, so the two-sided bound costs offline members nothing.
  *Residual risk:* a phone whose clock is off by more than the tolerance cannot
  vouch until it is corrected; a later ADR that routes vouches over DTN must
  revisit the bound.
- **Vouching for the wrong subject (handoff substitution).** *Threat:* an attacker
  interposes on the in-person handoff — a swapped QR, a look-alike address — so the
  member unknowingly stakes their word on the attacker's key. *Mitigation (shipped):*
  the flow is in-person and the review step shows the subject
  address (and identicon) before the single signing tap; the address QR is parsed
  by `parseAddressQr`, and any nickname carried in the `rrn:address?…&n=` form is
  treated as a **display hint only, never trusted** (pre-filled but editable
  today; the *Text the app did not write* rule under [Mobile–station
  transport](#mobilestation-transport) ends the pre-fill);
  vouching for your own address is blocked against the *real* wallet address, not
  just the displayed one. *Residual risk:* a member who does not check the on-screen
  address against the person in front of them can still be socially engineered —
  inherent to an in-person trust act; the review step surfaces the subject but
  cannot compel scrutiny.
- **Tampering with a stored or relayed vouch.** *Threat:* a vouch is altered in the
  log or in transit so it reads differently or names a different subject.
  *Mitigation:* the signature covers the attestation's canonical CBOR and the
  append-only log stores the exact signed bytes; the `vouch_id` the browser shows is
  the Blake3 content address of those bytes (`member_vouches`), so any change breaks
  both the signature and the id (inherited from `rrn-identity` *Tampering* and
  `rrn-storage`). Submission rides the sealed, signed transport, so on-wire tampering
  fails there too ([Mobile–station transport](#mobilestation-transport)).
- **A vouch that takes effect later (elevation of privilege).** *Threat:* a
  vouch given before its voucher has standing starts by itself weeks later
  (ADR-0050), so a member can place vouches for many prepared keys early, and
  all of them anchor in the entry at which that member reaches the bar. Nothing
  shows the operator a waiting vouch until then, and its giver cannot take it
  back. *Mitigation (shipped):* each subject still needs its own enrollment and
  49 days of its own activity before it is established; `station enroll --list`
  shows who anchors whom once it starts; revoking either party before then voids
  the vouch. *Residual risk:* accepted. A voucher who has changed their mind
  has to ask the operator, whose only tool ends an enrollment.
- **What a vouch's effect tells its giver.** The given rows of `list_vouches`
  carry `counts`, `waiting`, `not_enrolled` or `never` (ADR-0050), so a voucher
  can learn that the enrollment of someone they vouched for has ended. Received
  rows carry nothing. Members dealing with an ended key in the marketplace learn
  it too ("Ending an enrollment"). *Residual risk:* accepted; the voucher named
  that person themself.
- **Disclosing the vouch social graph.** *Threat:* the read and push surfaces let
  one member enumerate *others'* vouch relationships — a privacy-sensitive social
  graph. *Mitigation (shipped):* the reads are **member-scoped
  to the authenticated signer** — `list_vouches` / `vouch_counts`
  (`member_vouches` / `member_vouch_counts`) take no address param and only ever
  return the caller's own given/received vouches — and the push is **directional**:
  `classify_vouch` (`rrn-station::events`) delivers a `vouch_received` event to the
  *subject only*, never a broadcast, so the channel cannot be used to walk another
  member's graph (the same directional-relevance property the ledger push has).
  *Residual risk:* the vouch records (voucher, subject, statement) are
  plaintext in the station log like all other log content — exposed to a local
  attacker or seized station media, the accepted whole-DB-plaintext limitation.
  *Residual risk (narrows the member-scoping claim above):* the
  `marketplace_listing` detail view returns `provider_vouches_received`, a *count*
  of vouches naming another member, so that a buyer weighing an offer can see
  whether the provider is socially attested. It is deliberately a scalar and not a
  list: no voucher identity or statement leaves the station this way, so
  the graph itself still cannot be walked. But it is the first read that answers a
  question about somebody else's vouches, and it is only reachable for a member who
  has *published a listing* — a member choosing to trade publicly. The
  member-scoped guarantee above should be read as applying to `list_vouches` /
  `vouch_counts`, not to every vouch-derived number on the surface.
- **The private nickname stays private.** *Threat:* the human label a voucher types
  for a subject leaks to the subject, or federates to other stations along with the
  vouch. *Mitigation (shipped):* the nickname is **deliberately not part of
  the signed attestation** — it is persisted device-only
  (`mobile/src/wallet/vouchNicknames.ts`, `SecureStoreKeys.VOUCH_NICKNAMES`), keyed
  by subject address, as a display hint for the voucher's own browser. Because it
  never enters the attestation, it is not in the record the station stores, not in
  the `vouch_received` event the subject receives, and not in anything that would
  federate in Phase 3 — the subject never learns what you called them. It is
  non-secret and carries no biometric gate. *Residual risk:* a local attacker on the
  *voucher's own* device can read their private labels (a device-only social hint,
  bounded by the same device-trust assumption); the label does not survive a wallet
  restore on a new device — a station-side store is a noted future option, weighed
  against the privacy cost of putting the label on the station at all.
- **Vouch spam / malformed vouch (denial of service).** *Threat:* a member floods
  vouches to bloat the log, or feeds a malformed vouch at the parse boundary.
  *Mitigation:* `parse_signed_record` and `.verify()` reject malformed or forged
  vouches with a `Result`, never a panic (inherited crypto parse-boundary property),
  and every accepted vouch is signed by the authenticated paired mobile, so it is
  attributable, and charged to that member's write allowance (ADR-0054).
  *Residual risk:* within the allowance there is no count limit, and the
  append-only log only grows (shared Phase-0 limitation).
- **Manufacturing standing via vouches (elevation of privilege).** *Threat:*
  colluding identities vouch for each other to mint reputation or membership
  standing. *Mitigation:* a vouch grants **no authority on its own**. It anchors
  only as [Sybil clusters and manufactured
  standing](#sybil-clusters-and-manufactured-standing) describes, a vouch for a
  key later ended as a fake costs its giver (ADR-0051), and the `community` a
  vouch is stamped into is read from the station's `whoami` at vouch time
  (authoritative), not chosen by the phone. *Residual risk:* Sybil clusters of
  mutually-vouching keys are cryptographically valid, and nothing finds them but
  the operator ([partial Sybil resistance](#known-limitations)).

Vouches are only ever created in the interactive foreground flow — there is no
background vouch path — so the opt-in background-signing credential
([Mobile–station transport](#mobilestation-transport)) does not sign
vouches; its residual risk is unchanged by the vouching work.

### Encrypted at-rest storage and the boot ceremony (station, ADR-0024)

The optional **encrypted at-rest profile** (`[storage] at_rest = "encrypted"`,
Linux only) wraps the station's mutable and secret state in a member-keyed LUKS2
container (`dm-crypt`) unlocked at boot by a Shamir quorum of member holders. Block
encryption is the kernel's — `rrn-crypto` touches only the 32-byte Volume Master Key
(VMK). Two new surfaces land here: the **root-privileged mount helper**
(`rrn-station::storage::volume`) and the **wallet-free boot ceremony**
(`rrn-station::storage::vmk`). This section is the encrypted profile's STRIDE; the
plaintext profile (still the default) is unchanged and its residual — a seized
powered-off node discloses everything — is the one this profile closes.

**Assets:** the whole data directory at rest (ledger, memos, vouch graph, the
station wallet, the Reticulum adapter identity, the search index — all now *inside*
the container); the VMK, in memory during a ceremony and in the kernel while mapped;
the boot-dir descriptor.

- *Spoofing (forged ceremony):* the boot ceremony is unauthenticated by necessity —
  no station keypair exists before unlock — and the `RecoveryRequest` is itself
  unsigned. A seizer who imaged the boot dir could mint their own ephemeral key and
  phish shares. *Mitigation:* the **ceremony fingerprint** the console prints (the same
  function every holder's device shows, `ceremony::fingerprint`, 80 bits over the whole
  request, pinned in `docs/spec/vmk-boot-ceremony.md`; ADR-0024's 2026-10-14
  Clarification) is the authenticator — holders confirm it out-of-band against the
  operator's console before responding, and a forged ceremony shows a different
  fingerprint. As shipped,
  the ceremony runs at the physical console only (the operator pastes holders'
  responses); the ADR's optional pre-unlock LAN endpoint is a documented divergence,
  not yet implemented, so there is no network listener before unlock. *Residual:*
  relies on holders actually checking the fingerprint; a lazy holder is the weak
  link, stated plainly. A holder on an app older than the 80-bit fingerprint sees a
  code that never matches, and must update before responding.
- *Information disclosure (the whole point):* powered off, the container is a LUKS2
  brick with **zero keyslots** — no wrapped copy of the key on the device (the VMK is
  the volume key). Provisioning kills the throwaway `luksFormat` keyslot and
  post-checks zero keyslots; `DmCryptVolume::open` refuses a container with any
  keyslot. `< K` shards reveal nothing (ADR-0004), and the boot-dir descriptor
  discloses only the VMK address and `K`/`N` — **never the holder set** (a coercion
  map). The brick property is asserted on raw container bytes with a plaintext
  positive control (`crates/rrn-station/tests/it/at_rest_dmcrypt.rs`, `scripts/drill-seizure-recovery.sh`).
- *Information disclosure (key handling):* the reconstructed VMK is never written to
  disk, is held in a `ZeroizeOnDrop` type with a redacting `Debug`, is passed to the
  mount helper **by file descriptor** (`/dev/stdin`, never argv/env/temp file), and is
  zeroized the moment the volume is mapped — from then on the key lives only in kernel
  crypto state.
- *Elevation of privilege (mount helper):* the helper runs `cryptsetup`/`losetup`/
  `mount` via `sudo -n`; the daemon itself stays unprivileged and the mount is
  `chown`ed to it. The helper's transient VMK exposure is the fd above.
- *Tampering / mis-ordered restart:* a daemon that started before the volume was
  unlocked would otherwise create a fresh plaintext `station.db` on the unencrypted
  root and serve it. *Mitigation:* `Station::open` verifies the state dir is a **live
  `dm-crypt` mount** (an unprivileged `/proc/self/mountinfo` check) *before touching
  any file*, and refuses otherwise (`crates/rrn-station/tests/it/at_rest_dmcrypt.rs`,
  `station_open_refuses_an_unmounted_state_dir_and_writes_nothing`).
- *Denial of service:* every power loss unmaps the volume, so the node is a locked
  brick until `K` holders converge — the availability cost, paid by design. A UPS is
  the primary mitigation (runbook); the plaintext profile remains a supported choice.
  With the console-only ceremony there is no pre-unlock network listener to flood; a
  junk pasted response is simply rejected by `open_response`. Were the optional LAN
  endpoint added later, it would be an unauthenticated ingest (junk-blob DoS) bounded
  only by the fingerprint gating real progress — noted for that future work.
- **Not covered — stated plainly:** a node seized **while running** has the volume
  mapped and the key in kernel memory; cold-boot/RAM-remanence and live imaging can
  recover it. The answer is physical (custody, tamper-evident enclosure) plus rapid
  re-bootstrap on new hardware (ADR-0016), not this profile. Swap and core dumps can
  page out VMK bytes or plaintext DB pages — the runbook requires disabling swap (or
  encrypted swap) and suppressing core dumps. Backup/migration temporaries are
  written **inside the container**, never the plaintext root: `station backup`
  snapshots via `VACUUM INTO` a temporary directory under the mounted state dir
  (tmpfs was considered and rejected — RAM-capped, with a silent `/tmp`
  fallback), and the migration snapshots straight into the container. SQLite
  temporary storage is in memory on every connection (`temp_store = MEMORY`),
  so sorts and `VACUUM` never spill pages to a temp file (RRN-A-049).
  `Station::open` refuses to serve while the boot dir holds any plaintext
  leftover: the wallet and its save temp, the ledger and its WAL, SHM and
  journal sidecars, the paired list and its save temp, both recovery packages,
  the Reticulum and marketplace-index dirs, an interrupted restore's marker, or
  a stranded backup-snapshot or restore-staging entry; the migration erases the
  same list. A `state.img` or `vmk.descriptor` beside a missing or plaintext
  config refuses to start rather than fall back to the plaintext profile. The
  station passphrase, which opens the wallet and every archive, comes from an
  owner-only file inside the mounted volume or is typed after unlock; a file
  elsewhere is refused, `encrypt-in-place` re-encrypts the wallet under a new
  passphrase, and `station backup` refuses the boot directory's filesystem and
  the root filesystem (RRN-A-032). `encrypt-in-place` shows every holder share
  and waits for the operator to confirm that each holder stored theirs before
  it switches the config (ADR-0024's Clarification on the shares), so a crash
  at any point leaves either the plaintext station authoritative or an
  encrypted station whose holders hold their shares. After the confirmation it
  re-checks that the container, its descriptor and the migrated ledger are
  still in place, so a teardown during the wait cannot be followed by a switch
  onto nothing; it tears the container down only while the config still
  selects the plaintext profile. An `encrypt-in-place` interrupted before its
  config switch is refused with the instruction to keep the plaintext station
  and tear the container down, unless its confirmation is still waiting; the
  migration flushes the container and the config switch to disk before it
  erases anything. *Residual:* the confirmation is the operator's word that
  every holder stored their share, and a holder who loses one is tolerated
  only up to `N − K` holders. `RRN_PASSPHRASE`
  is still accepted (with a warning), and the pre-migration wallet or a
  passphrase file once kept on the root can survive on wear-levelled flash.
  The backup check compares filesystems, not physical media: another partition
  of the same card or disk, or a btrfs subvolume, is not detected, so the
  operator must use separate media. Restoring a pre-migration archive with the
  old passphrase brings back a wallet sealed under it, and later archives open
  under the old passphrase again; the runbook's step to destroy pre-migration
  archives is the mitigation. Secure
  erase of the old plaintext media is unreliable on wear-levelled flash/SD —
  destroy the card.

## Cross-cutting threats

Some threats are not owned by a single crate — they emerge from how the layers
compose. These are the ones an auditor should reason about end-to-end.

### Replay across crates

Every signed value (`rrn-crypto::SignedPayload`) is, on its own, a bearer token:
holding the bytes lets you re-present them. Replay protection is therefore not a
property of any one signature but of the *log + ledger* enforcing single use:

- A proposal is **content-addressed** (its `TransactionId` is the Blake3 hash of
  its canonical bytes), so a verbatim replay collides with the existing id and
  is rejected (`Error::DuplicateProposal`).
- Each sender carries a **monotonic, gap-free nonce**; a replayed or out-of-order
  proposal fails `Error::BadNonce`. A certificate-backed spend is outside the
  sequence (ADR-0041) and rests on its id, its certificate's cap and the spend
  limit.
- A proposal is valid only inside `proposed_at ≤ now ≤ expires_at` (±5 min skew,
  `CLOCK_SKEW_TOLERANCE_SECS`), so a stale capture cannot be replayed forever.
- Settlement is **idempotent**: `Settler::settle` checks the derived state is not
  already `Settled` before appending, and balances are derived from
  settlement records keyed by `proposal_id`, so a duplicated settlement entry
  (including one re-delivered over gossip) cannot double-apply.
- Replicated entries arrive via `AppendLog::append_raw`, which **dedupes by
  Blake3 content hash and signer** before writing, so a replayed log entry is
  dropped.

*Residual:* the nonce sequence is per-sender on a *single* writer. A sender
acting on two stations, or cross-replica nonce coordination generally, is a
Phase 3 federation problem; within a community ADR-0020 guarantees one writer
and one order. Under DTN the same protections apply to carried records, and
ingest adds a third layer: the envelope-keyed receipt cache and the log's
`admission_of` dedup, so re-carriage can only ever produce `known`.

### Log fork / rollback

The append-only log proves *integrity and order within one log*, not
*uniqueness across replicas*. Within a replica, `verify_chain` detects any edit,
reorder, deletion, or splice (each entry chains to the Blake3 `content_hash` of
the previous), and `append_raw` re-chains replicated entries onto the **local**
tail rather than importing a peer's `prev_hash` — a peer cannot inject a break
into our chain. What is *not* defended:

- **Forking** — two replicas extending into conflicting-but-individually-valid
  chains. Within a community this is ruled out by construction (one writer,
  ADR-0020; the outage harness asserts `assert_no_forks`); the Phase 0 gossip
  stub logs a warning and skips conflicting entries; real fork *resolution*
  is Phase 3 (`rrn-protocol` federation).
- **Rollback / truncation** — truncating the log to an earlier valid prefix
  yields a shorter but still-consistent chain. Detecting this needs external
  anchoring (e.g. cross-replica checkpoints), also Phase 3. A station restored
  from a backup taken at time *T* has genuinely rolled back its DTN bookkeeping
  (seen chains, receipts), and ADR-0024 notes the re-bootstrap drill must
  reconcile members' receipts rather than treat the resulting `ConflictingAck`
  as tampering.

### Key-compromise impact analysis

What an attacker gains by stealing each kind of secret key, since the whole
system reduces to "a valid signature ⇒ authentic" under the key-secrecy
assumption:

- **A user's identity key** (the wallet secret): full impersonation — propose
  payments as them, confirm payments to them, issue vouches as them. Bounded
  only by the ledger rules (nonce/window), not prevented. This is *the* asset;
  it is protected at rest by argon2id + XChaCha20-Poly1305 and in memory by
  `zeroize`. Social recovery (`recovery`) is the mitigation for *loss*, not for
  *theft* — a thief with the live key needs no recovery.
- **The station key**: authority to author settlement/cancellation records
  (ADR-0005), headroom certificates, equivocation records and verdicts,
  delivery receipts, and the governance attestations (windows, enactments,
  emergency anchors/activations/refusals), and to sign gossip handshakes. A
  compromised station can settle eligible confirmed transactions, issue
  certificates (still floor-bounded — issuance is a front-door debit), sign
  receipts for records it never admitted, and serve hostile-but-valid entries
  to peers; it **cannot** forge a sender's proposal, a receiver's confirmation,
  a co-signature, a ballot, or an equivocation's *evidence* (those need the
  parties' keys, and `verify_evidence` re-checks them on every replica). The
  single station is trusted to decide *when* to settle (ADR-0022 §6).
- **The Volume Master Key (encrypted profile)**: opens the at-rest container.
  Never on disk; reconstructed by a `K`-of-`N` holder quorum at boot and
  zeroized once the volume is mapped. `K` colluding holders equal a powered-off
  seizure of a plaintext node — the trust model, not an attack. Distinct from
  the station key, rotated independently (ADR-0024).
- **The Reticulum adapter identity**: decides who may *receive* for this
  station over Reticulum; not an RRN key. Compromise costs a signed re-bind
  (`rrn.net.binding`), never recovery (ADR-0013 "bind, do not collapse").
- **A recovery shard holder's key**: lets that holder decrypt *their own* shard.
  Inherent to entrusting them a shard, and bounded by the `K`-of-`N` threshold —
  an attacker needs `K` compromised/colluding holders to reconstruct the key;
  any `K-1` reveal nothing (Shamir is information-theoretically secure).

Compromise of any key is **non-recoverable by cryptography alone** — there is no
revocation list in Phase 0. Re-keying means creating a new identity, with its own
recovery split. Re-splitting the compromised key with `flow::refresh` does not
help: `K` of the old shards still rebuild it.

## Trust boundaries

The arrows are the boundaries an auditor should focus on: every place untrusted
or lower-trust data crosses into a higher-trust context. In Phase 0 the *only*
network boundary is the gossip stub; the CLI↔daemon boundary is local.

```
                        ┌──────────────────────────────────────────────┐
                        │  User's device (TRUSTED per device-trust       │
                        │  assumption: OS, kernel, RAM, disk)            │
                        │                                                │
   passphrase (no echo) │   ┌────────────┐   Unix socket 0o600          │
   ───────────────────► │   │  rrn (CLI) │◄───────────────┐             │
                        │   └────────────┘   (line-JSON)   │             │
                        │                                  ▼             │
                        │                          ┌───────────────┐     │
                        │   ┌──────────────┐       │ station daemon│     │
   .rrnwallet (disk) ──►│   │ wallet       │──key─► │ (holds key in │     │
   argon2id+AEAD at rest│   │ decrypt      │       │  RAM, decrypted│     │
                        │   └──────────────┘       │  for lifetime) │     │
                        │                          └───────┬───────┘     │
                        │   ┌──────────────────────────────▼─────────┐   │
                        │   │ rrn-ledger  (engine, settlement)        │   │
                        │   │  └─ verifies SignedPayload at boundary  │   │
                        │   ├─────────────────────────────────────────┤   │
                        │   │ rrn-storage (append-only log = truth;   │   │
                        │   │  append/append_raw RE-VERIFY signatures │   │
                        │   │  and hash-chain before writing)         │   │
                        │   │  CRDT/balance state ← replay(log)       │   │
                        │   ├─────────────────────────────────────────┤   │
                        │   │ rrn-crypto  (AUDIT BOUNDARY: sign/verify,│   │
                        │   │  canonical CBOR, hash; no rrn-* deps)    │   │
                        │   └─────────────────────────────────────────┘   │
                        │            ▲   SQLite file (plaintext on disk)   │
                        └────────────┼───────────────────────────────────┘
                                     │
              gossip (TCP) ──────────┘  ◄── UNTRUSTED NETWORK
              peer entries: NOT trusted by source; every entry
              re-verified (signature + content hash) and re-chained
              onto the local tail by append_raw before it is stored.
              No transport auth/encryption (still none; Phase 3).
```

The load-bearing invariant: **untrusted bytes never become trusted state
without passing through `rrn-crypto` verification** — at the ledger boundary
*and* again at the log write (`append`/`append_raw`). State is always *derived
from* the verified log, never written authoritatively around it.

**Phase 1 and Phase 2 added boundaries.** The diagram above is the Phase 0
picture; the boundaries that now exist, each analyzed in its own section:

| Boundary | Enters as | Trust established by | Section |
|---|---|---|---|
| Mobile ↔ station (`/rpc`, `/subscribe`, plain HTTP on the LAN) | a sealed, signed dCBOR envelope | the mobile's signature + the pairing bond; sealed to the station key | [Mobile–station transport](#mobilestation-transport) |
| DTN bundle ingest (`delivery_submit` and `bundle_submit` on the operator socket, `bundle_submit` on the mobile channel, Reticulum, SMS) | a sealed delivery from a carrier; an unsigned bundle of signed outbox entries on the socket and channel | `outbox::validate` per entry, then the engine front door | [DTN bundle ingest](#dtn-bundle-ingest-station-adr-0020) |
| Reticulum: `rnsd` sidecar + LXMF adapter co-process (length-prefixed pipe) | opaque frames | nothing — a dumb carrier; framing CRC/Blake3 then the signatures inside | [Reticulum transport sidecar](#reticulum-transport-sidecar-station-adr-0013--adr-0026), [DTN transport over a constrained carrier](#dtn-transport-over-a-constrained-carrier-station-adr-00130026) |
| SMS gateway (mock today) | GSM-7 `rrnp:` chunks from a forgeable number | nothing at the SMS layer; the registry is spam control; signatures at ingest | [SMS as a DTN carrier](#sms-as-a-dtn-carrier-station) |
| Paper (`rrn paper ingest` on scanned QR text) | `rrnp:`/`rrncert:`/`rrnspend:` text lines | bounded reassembly, then the same ingest | [Paper credential layer](#paper-credential-layer-station--cli) |
| Gossip peer TCP — **replica-only pull** (`[network] role`; a writer never pulls and takes no peers; loopback by default, no peers in the pilot) | line-JSON `WireEntry` | signature + content hash in `append_raw`; a **replica** re-derives but admits nothing, and the **writer** never reads this boundary at all (ADR-0020 §7 Clarification) | [`rrn-station`](#rrn-station--rrn-cli) |
| Encrypted volume: `sudo -n` mount helper, the console unlock ceremony | holders' pasted `rrnrecover-resp:` lines | the ceremony fingerprint, then the reconstructed VMK's address | [Encrypted at-rest storage](#encrypted-at-rest-storage-and-the-boot-ceremony-station-adr-0024) |

Every carrier row shares one property: **the carrier establishes no trust**.
Whatever it delivers is untrusted bytes until `rrn-crypto` verifies the
signatures inside at the station's single front door.

## Known limitations

Things the code explicitly does **not** mitigate, and why. Stating these plainly
is deliberate — the audit covers what is built, and these are the documented
edges of that scope. Rewritten at the Phase 2 consolidation (2026-09-13): the
first group records what Phase 2 closed, the rest is the standing list, every
entry citing its ADR or the section that owns it.

### Supply chain and CI

- **A lock shows which code ran, not that the code is safe.** A pull request
  also runs its own copy of the CI workflows, so review is the control on
  changes to CI, and merge rules are repository settings, not files here. The
  runner image and its system packages are not locked.

### Closed by Phase 2

- **Plaintext at rest is no longer the only option.** The optional encrypted
  profile (ADR-0024, `[storage] at_rest = "encrypted"`) makes a powered-off
  station a member-keyed LUKS2 brick; see the standing entry below for what it
  still does not cover.
- **Backdating a confirmation to shrink the dispute window is retired**, not
  bounded (ADR-0022): windows run from admission time, and the ADR-0019
  freshness bound that would have refused every carried record is gone. The
  same anchoring now covers dispute sortition/resolution, escalation, ordinary
  governance windows and electorates (the ADR-0022 conformance pass), and
  emergency governance.
- **Unbounded offline overspend is bounded and provable** (ADR-0021, ADR-0025):
  the per-certificate cap bounds the exposure, an overspend is refused and
  recorded with the member's own signed proofs, and a jury path exists.
- **Forged station governance attestations are invisible on replay**
  (station-signer pinning; `rrn-governance` residual list for what is still
  unpinned).
- **The daemon's offline posture is tested** (`crates/rrn-station/tests/it/offline_lifecycle.rs`): no
  internet, no NTP, an unreachable peer is bounded by `PEER_DIAL_TIMEOUT` (3 s),
  and `rrn status` exposes a derived `connectivity` block. *Residual:* a peer
  configured as a **hostname** resolves via `getaddrinfo` on a blocking thread
  the dial timeout cannot cancel; if the resolver is dead, process *exit* can
  wait out its timeout. Configure peers by IP.
- **Every untrusted decode boundary is depth-guarded** (`MAX_CBOR_DEPTH`), and
  every carrier bounds what it will reassemble.
- **A member without a smartphone can transact.** `rrn wallet` (ADR-0028) is a
  self-custody sealed-channel client with an offline outbox: it holds the
  member's own key, signs payments/confirmations offline, exports them as QR or a
  DTN bundle, and applies station-signed receipts checked against a pinned key.
  The recorded "no non-mobile member wallet — needs an ADR" blocker on the full
  offline payment round-trip is closed; its residuals (concurrent two-device use,
  the LAN-once-after-restore rule, offline vouching, a hole below the head) are in
  the `rrn wallet` section above.

### Identity, reputation, and governance (standing)

- **Partial Sybil resistance.** Vouch *authenticity* is enforced
  cryptographically; vouch *trust* is not. Enrollment-gated eligibility, the
  one-event-per-week credit cap and chain-of-trust anchoring (ADR-0038) stop
  unenrolled keys and self-anchoring pairs, but a corrupt anchored member can
  still anchor enrolled identities, each at a capped rate (see [Sybil clusters and
  manufactured standing](#sybil-clusters-and-manufactured-standing)). Statistical
  graph analysis is Phase 3.
- **Governance has a thin spam bound, no ballot secrecy, and a capturable bootstrap
  electorate.** A standing member may hold at most five open proposals, but a
  colluding group of established members can hold five each; the
  cosign threshold is a fixed constant, clamped *down* to the electorate at
  every size (ADR-0039) and not Charter-tunable; ballots
  carry the voter's address in clear; a one- or two-member electorate trivially
  passes statutes (ADR-0012, ADR-0015); an enacted statute is only *recorded*
  as in force. See [`rrn-governance`](#rrn-governance).
- **Emergency governance's residuals are structural** (ADR-0023 Consequences,
  ADR-0027 D2): a standing two-thirds faction can cycle emergencies at up to a
  50 % duty cycle and file an ordinary power measure under a crisis label
  (`scope` is testimony); a ≤ 2-member grace electorate declares at two
  signatures; the 7-day declaration TTL does not bound a colluding faction that
  holds a fully-signed bundle off-log. A renewal re-pins the electorate at its
  own activation. (Both charter doors — amendment *and* replacement founder
  charter — are now frozen at admission during an emergency; ADR-0023 §3(b) is
  met. The gossip front-door bypass that once let a gossiped record skip these
  checks is closed by the writer/replica role split — ADR-0020 §7.)
- **The gossip front-door bypass is closed; a replica is a role, not a bypass.** A station is now a **writer** (owns the chain, never pulls, refuses
  to start with peers) or a **read-replica** (pulls a copy, admits nothing —
  every write surface refuses, and the admitting sweep timers do not run). So a
  gossiped record can no longer reach the *writer's* chain ungated (ADR-0020 §7
  Clarification). The surviving residual is decision (a)'s consequence for a
  replica's own derived views: station-signed ledger records (`SettlementRecord`,
  `CancellationRecord`, `HeadroomCertificate`, `ContractCharge`, equivocation
  records and verdicts) and governance attestations are signer-pinned to the
  community station key on replay, and a replica's own key differs from the
  writer's — so a replica sees no station-signed state (every balance reads as
  zero) and its governance view is the genesis charter and nothing else. This is a
  loud, tested failure, never a silent partial; a replica holds the writer's
  records for audit/backup, not a second balance oracle. It is not an exact copy:
  it chains entries in the order it received them and keeps one of each, so where
  the writer holds the same record twice the two chains differ from there on, and
  nothing compares them. The pilot runs a
  single writer and no gossip peers; a configured or in-log community key that
  would let a replica derive correctly needs its own ADR (the `rrn-governance`
  residual list, item 3). The log-head freshness witness ADR-0027 deferred (item
  4) belongs with the emergency residuals above.
- **Equivocation: two count-bounded evasions are closed, two policy gaps
  remain.** After an `Overturn`, a later genuine overspend on the same
  certificate is refused but records no fresh proof or penalty (first-wins
  dedup); compensating the stranded receiver is a governance question
  (ADR-0021). Jurors cast ballots and members re-seat lapsed cases over the
  sealed channel (`submit_equivocation_ballot`, `submit_equivocation_reseat`)
  and the operator socket (`rrn dispute equivocation rule | reseat`); neither
  kind is routed over DTN. The operator CLI casts only the station wallet's
  ballot, one of the two a ruling needs. Member wallets cast their own ballots
  and re-seats (`rrn wallet equivocation rule | reseat`), so two member jurors
  can decide a case. The phone app has a ballot screen, and from its next
  release it tells a called juror that the case waits; an app built before
  2027-01-01 does not. A case still lapses when fewer than two called jurors
  rule.
- **Whoever reads the whole log can try for a jury.** The draw is unknown to
  members, not to the operator or a replica host (ADR-0043). A member called to a
  disputed payment can find and rule on it with `rrn wallet dispute`, and from
  the phone app's next release; an app built before 2027-01-01 cannot.
- **Equivocation cases cost a scoring replay each.** One member can open one
  case per certificate and basis. Each case's jury is drawn from a scoring
  replay of its own log prefix, so the case list read and the hourly sweep are
  quadratic in the number of cases: 64 cases take about 3.5 s to list and 5.3 s
  to sweep (release build, laptop). A follow-up reduces the constant; the
  growth stays quadratic.
- **Debt is bounded, not managed.** The debt floor (ADR-0018) caps how far a
  member can sign themselves into debt, counts contract charges, and holds
  each charge to it (ADR-0018 Clarification (2026-10-12) point 2), but the
  floor and the certificate caps are operator config rather than governance
  (ADR-0021), and exit-with-debt policy is unanswered.

### Resilience surface (standing, opened by Phase 2)

- **Unseen certificate spends.** An offline receiver's verdict does not see the
  spender's earlier spends; the cap bounds the loss and an overspend is later
  provable (ADR-0021 Consequences; `rrn-mobile-ffi` `offline_spend_verify`).
- **The station is the liveness single point of failure** (ADR-0020
  Consequences). Nothing settles, no window runs, and no tally closes while it
  is unreachable; members' outboxes preserve everything signed, and recovery is
  ADR-0016 restore plus outbox replay (or the ADR-0024 ceremony). Multi-station
  availability is Phase 3.
- **Vouchers, payment notes, certificate cards and recovery pieces are readable
  by whoever holds them**; SMS shows the phone network which numbers talk to the
  station. A voucher or a note shows a payment with its amount and memo that
  members cannot otherwise read of each other outside a dispute or a case
  (`rrn-protocol` Information disclosure). Deliveries and receipts are sealed
  (ADR-0047), with no forward secrecy.
- **Radio exposes traffic timing and the transmitter's location**, jamming is
  unmitigable at the transport layer, and spectrum compliance is the operator's
  per geography, with no transmit limit unless they set one
  (`docs/lora-radio-bringup.md`). Bulk traffic may starve under
  sustained economic load by design.
- **Encrypted at-rest storage is opt-in, Linux-only, and defends a powered-off
  node only.** The default plaintext profile leaves the ledger, memos, and vouch
  graph on disk in the clear. The encrypted profile costs a `K`-of-`N` holder
  ceremony after every power loss, requires operator hardening the daemon does
  not enforce (no swap, no core dumps, destroy the old card), relies on holders
  checking the ceremony fingerprint, and does **not** defend a node seized while
  running (ADR-0024 "Not covered").
- **No memory hardening beyond `zeroize`.** Keys are plaintext in RAM while in
  use; no `mlock`. `RRN_PASSPHRASE`, if used, is visible in the process
  environment.
- **No per-member limit on how often.** Phase 2 bounded the *size* of every
  input (bundle, frame, sheet, SMS chunk, mobile body) and the *time* an
  unreachable peer can cost, and a daily allowance bounds what a member can make
  the station *store* (ADR-0054). No surface — bundle submission, receipt fetch,
  the read methods, the socket, the peer port — limits how *often* one identity
  may call it. The transport-level exceptions are the SMS
  per-sender cap and the LoRa airtime budget; governance bounds how many
  proposals one author holds open (five), not how often they call. The pairing
  gate bounds *who*, not *how often*; at pilot scale that is the accepted bound. A replica pulls in
  bounded pages from an in-memory cursor, so a replica restart re-pulls the chain
  once; `seen_outbox_*` is never
  pruned; marketplace, contract and vouch-list reads read every record of their
  kinds per request, the history read and a subscribe from an old cursor read the
  log itself, and nothing derived from the log is persisted across restarts.
- **Some Phase 2 deliverables stop at a software seam.** The SMS *modem
  gateway* is not built (only the codec, registry, relay, and a mock gateway);
  the RNode/LoRa field round-trip is bench-verified but the human field sign-off
  is pending. The
  member-side outbox export the round-trip needed now exists (`rrn wallet export`,
  ADR-0028), so a full propose → confirm → settle payment over radio is provable
  in software; only the human LoRa field sign-off remains. See
  [`phase-2-exit-evidence.md`](phase-2-exit-evidence.md).

### Marketplace and mobile (standing, from Phase 1)

- **The marketplace has no admission control on how much is listed, and asks a
  listing's requirements once.** Listings are size-bounded but not
  count-bounded; `Requirements` are checked when an inquiry is admitted and not
  again. See [`rrn-marketplace`](#rrn-marketplace).
- **The mobile sealed channel has no forward secrecy** (ADR-0008; Noise_KK is
  the named upgrade), the pairing bond is TOFU with an in-person code
  comparison, and the opt-in background-sync credential is a full-power signing
  wallet.

### Cryptographic edges (standing, from Phase 0)

- **GF(256) table-lookup timing in Shamir.** Full cache-timing resistance is not
  claimed; recovery is a rare, local, interactive operation.
- **No key revocation.** Compromise of any key is non-recoverable by
  cryptography alone (see [Key-compromise impact
  analysis](#key-compromise-impact-analysis)); re-keying means a new identity,
  a re-split, or — for the VMK — a new container.
- **No federation security** (Phase 3): eclipse attacks, cross-community ledger
  forks, rollback detection, treaty abuse.
- **No formal verification.** Correctness rests on unit tests, `proptest`,
  cross-crate integration tests, the outage harness, and the fuzz harnesses —
  not on machine-checked proofs.

## Mitigations summary

The mitigations are documented inline per component and per cross-cutting threat
above; this is the index. Anticipated mitigations from the design overview
(Section 10.8, "Security Architecture") map to the built system as follows:

- **Replay attack** → per-sender monotonic nonce + ±5-minute future-dating bound
  + content-addressed ids in `rrn-ledger`, idempotent exactly-once settlement,
  content-hash and signer dedupe on replication (`append_raw`) and on DTN ingest
  (`admission_of`, the envelope-keyed receipt cache). See [Replay across
  crates](#replay-across-crates).
- **Tampering / forgery** → `verify_strict` over canonical CBOR via
  `SignedPayload`, re-verified at the log write; hash-chained log detected by
  `verify_chain`; state derived from the log, never written around it; on every
  carrier, `outbox::validate` then the same front door.
- **Time manipulation** → the admission clock (ADR-0022): windows, deadlines,
  ordering, and eligibility read only the station's clock at admission (clamped
  monotone) or a log *position*; party timestamps are testimony.
- **Offline double-spend** → escrowed headroom certificates (ADR-0021): the cap
  is debited at issuance, spends are admitted in arrival order to the cap, the
  excess is refused and recorded as provable equivocation with a reputation
  consequence, a certificate-issuance gate, and a jury path (ADR-0025).
- **Courier suppression / forgery** → per-device outbox chains (gaps are
  visible), station-signed delivery receipts, idempotent ingest (ADR-0020).
- **Carrier compromise (sidecar, SMS, radio, paper)** → dumb-carrier posture
  (ADR-0013): no key (for the sidecar, only when it runs as another OS user) and
  no authority. Deliveries and receipts are sealed past it; vouchers, notes,
  cards and recovery pieces are not (see **Known limitations**). Bounded reassembly; the airtime budget
  sends money first; a lost carrier is a connectivity event.
- **Governance capture in a crisis** → ADR-0023/0027: supermajority
  declaration, no lowered bar, raised quorum, frozen amendment path, pinned
  electorate, enforced measure expiry, duty-cycle caps, first-crossing
  activation, declaration TTL, station-signer-pinned attestations.
- **Physical node seizure** → wallet key always encrypted at rest (argon2id +
  XChaCha20-Poly1305, `0o600`, atomic write); the optional encrypted profile
  (ADR-0024, Linux) makes a *powered-off* node a member-keyed LUKS2 brick —
  ledger, wallet, and adapter identity inside, no wrapped key on the device,
  unlocked by a `K`-of-`N` boot ceremony. A node seized *while running* is not
  defended by either.
- **Eclipse attack, ledger fork, Sybil federation** → Phase 3
  (`rrn-protocol` federation), out of scope per [Scope](#scope).

## References

- Design overview, Section 4.1 — "The Attack Surface" (oracle attacks)
- Design overview, Section 4.3 — "The Tiered Oracle Model"
- Design overview, Section 10.3 — "Transport Layer — Graceful Degradation"
- Design overview, Section 10.8 — "Security Architecture"
- [`security/phase-2-redteam.md`](security/phase-2-redteam.md) — the Phase 2
  sections of this document as an attacker-organized checklist
- [`security/audit-2026-08.md`](security/audit-2026-08.md) — the August 2026
  internal review (old phase numbering)
- [`security/audit-2026-10.md`](security/audit-2026-10.md) — the October 2026
  internal review of everything through Phase 2 (new phase numbering); several of
  its findings correct claims in this document, and those corrections land with
  the fixes
- [`phase-2-exit-evidence.md`](phase-2-exit-evidence.md) — the 72-hour outage
  harness and the Phase 2 exit statement
- [`spec/dtn-bundles.md`](spec/dtn-bundles.md), [`spec/qr-payloads.md`](spec/qr-payloads.md),
  [`spec/sms-carrier.md`](spec/sms-carrier.md), [`spec/vmk-boot-ceremony.md`](spec/vmk-boot-ceremony.md)
  — the Phase 2 wire and ceremony specs
- [ADR-0001](adr/0001-rust-workspace-and-dual-license.md) — Rust workspace
  and dual license
- [ADR-0017](adr/0017-resilience-before-federation.md) — Phase 2 = resilience
  before federation (and the numbering hazard)
- [ADR-0020](adr/0020-single-writer-log-dtn-submission.md),
  [ADR-0021](adr/0021-escrowed-offline-spending-certificates.md),
  [ADR-0022](adr/0022-admission-clock-time-trust.md) — the three decisions the
  Phase 2 surface follows from
- [ADR-0023](adr/0023-emergency-governance-modes.md),
  [ADR-0027](adr/0027-emergency-declaration-activation-and-ttl.md) — emergency
  governance
- [ADR-0024](adr/0024-station-at-rest-encryption-key-ceremony.md) — at-rest
  encryption and the boot ceremony
- [ADR-0025](adr/0025-equivocation-dispute-cases.md) — equivocation jury cases
- [ADR-0013](adr/0013-federation-transport-reticulum.md),
  [ADR-0026](adr/0026-reticulum-sidecar-ratified.md) — the Reticulum carrier
