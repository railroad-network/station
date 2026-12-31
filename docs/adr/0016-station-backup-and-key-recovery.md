# 0016 — Station backup and key recovery: an encrypted archive whose key survives a lost passphrase

## Status

Accepted

Date: 2026-08-20

## Context

A station's data directory holds two things the community cannot afford to lose
and cannot reconstruct from anywhere else:

- **`wallet.rrnwallet`** — the station's identity key, sealed under a passphrase
  (Argon2id → XChaCha20-Poly1305, [`rrn-identity::wallet`]). This key *is* the
  station's address; every settlement the station has ever signed traces to it.
- **`station.db`** — the ledger: every transaction, dispute, governance
  proposal, vote, and the reputation history derived from them. It runs in WAL
  mode.

Two smaller files matter but are cheaper to lose: `paired_mobiles.json` (losing
it means re-pairing every phone) and `config.toml` (peers, settlement window).
The `marketplace_index/` directory is a derived Tantivy cache the station
rebuilds from the log on startup, so it never needs backing up.

Today there is no supported way to copy this state somewhere safe or to bring it
back on a new machine. Operators have resorted to ad-hoc directory copies, and
the project has twice lost a station passphrase outright — which, because the
wallet KDF is deliberately one-way, meant the identity was gone for good. A
Phase-1 pilot (a real community of 20+ for 90 days) cannot run on that footing:
a dead SD card or a forgotten passphrase would end the community's ledger
permanently.

Two forces shape the fix, and they pull against each other:

1. **A backup must be safe to store off-device.** Operators will keep backups on
   a USB stick, a laptop, or cloud storage. The wallet inside is already
   encrypted, but the ledger is not — it names every member and their whole
   transaction history in the clear. So the archive as a whole must be
   encrypted.

2. **A lost passphrase must still be survivable.** The reason to back up at all
   is disaster, and "I forgot the passphrase" is the most common disaster. But
   if the archive is encrypted *only* under the passphrase, then losing the
   passphrase locks the operator out of their own backup — the backup rescues
   everything except the one failure it most needs to. Encryption-at-rest and
   passphrase-loss recovery are therefore not two independent features; the
   encryption scheme has to be designed so that recovery can open it.

The project already owns the primitive for the recovery half: [ADR-0004]'s
Shamir secret sharing ([`rrn-identity::recovery`]), which splits a 32-byte
secret into `N` shards sealed to trustees such that any `K` reconstruct it and
`K−1` learn nothing. Mobile wallets already arm themselves with it and already
carry sealed shards between phones as `rrnrecovery:`-prefixed payloads. What does
not yet exist anywhere is the *reconstruction* ceremony — gathering `K` trustees'
decrypted shards and rebuilding — on either the station or the phone.

## Decision

Introduce `station backup` / `station restore` and a `station recovery` family,
built on one envelope design that makes encryption-at-rest and passphrase-loss
recovery compose.

### The backup archive and its dual-wrapped key

`station backup` produces a **single encrypted archive** of the irreplaceable
state:

- `station.db`, captured as a **consistent live snapshot via `VACUUM INTO`**
  from a separate read connection. Because the database is in WAL mode, this
  needs no exclusive lock and no daemon downtime — the running station keeps
  serving while the backup is taken.
- `wallet.rrnwallet` (copied verbatim; it is already encrypted).
- `paired_mobiles.json` and `config.toml`.
- The derived `marketplace_index/` is **excluded**; restore lets the station
  rebuild it.

The archive is encrypted with a fresh random 32-byte **data-encryption key
(DEK)** under XChaCha20-Poly1305. The DEK itself is then **wrapped two
independent ways**, and both wraps are stored in the archive header:

1. **Under the passphrase** — Argon2id (the wallet's parameters: 64 MiB, t=3,
   p=4, fresh salt) derives a key-encryption key that seals the DEK. This is the
   ordinary path: `station restore` prompts for the passphrase, re-derives the
   KEK, unwraps the DEK, decrypts.
2. **Sealed to the station's own public key** — the DEK is also sealed with
   [`rrn-identity::sealed`] to the station's identity public key (recorded in
   the header). Whoever can produce the station's *secret* key can open this
   wrap without the passphrase.

The security of the archive is unchanged from a single-wrap design: both wraps
protect the *same* DEK, and each independently requires a secret the attacker
does not have (the passphrase, or the station secret key). The second wrap is
what lets recovery re-enter: reconstructing the secret key via Shamir opens wrap
(2) even when the passphrase — and thus wrap (1) — is gone.

### Recovery: arm, then reconstruct

`station recovery setup --holder <addr>… --threshold K` splits the station's
secret key with `RecoveryPackage::create`, sealing one shard to each trustee's
address, and emits each shard in the existing `rrnrecovery:` payload format so a
trustee's phone can receive and store it exactly as it stores a personal-wallet
shard. The station keeps the non-secret `RecoveryPackage` (metadata + the sealed
shards' public parts) alongside its data dir.

`station recovery restore` is the ceremony that was missing everywhere: it
collects `K` trustees' **decrypted raw shards**, reconstructs the secret key with
`reconstruct_wallet` (which verifies the rebuilt key's address against the
package, so wrong or insufficient shards fail loudly), rewrites
`wallet.rrnwallet` under a new passphrase, and — critically — uses the recovered
secret key to open wrap (2) of a backup archive and restore the ledger. A
trustee produces their decrypted raw shard on their phone through a new
"contribute my shard" capability (new FFI + a mobile screen), returned to the
operator as an `rrnrecovery:`-style payload.

### Restore safety

`station restore` refuses to write into a data directory that already contains a
wallet or database, unless `--force` is given. Bringing a station back is a
new-machine / empty-dir operation by default; clobbering a live station is an
explicit, deliberate act.

## Consequences

- **The pilot becomes backup-safe and passphrase-loss-survivable.** As long as
  an operator keeps *either* their passphrase *or* a threshold of trustees, they
  can recover both the identity and the full ledger.
- **One envelope, two doors.** Encryption-at-rest and recovery share the DEK, so
  there is a single archive format to reason about, and the recovery path is not
  bolted on — it is a second key-wrap that was designed in from the start.
- **Live backups.** WAL + `VACUUM INTO` means routine or scheduled backups need
  no downtime, which is what makes "back up often" realistic advice for a
  non-expert operator.
- **The reconstruction path is net-new work on both repos.** Mobile gains a
  shard-contribution capability (FFI + screen) it did not have; the station
  gains the collect-and-rebuild ceremony. This ADR's scope covers building it.
- **Trustee compromise is a real risk to bound.** Any `K` trustees who collude
  can reconstruct the station key. Threshold choice is the operator's lever;
  the setup command should push a sensible default and refuse `K < 2`. Shards in
  transit and at rest are confidential (sealed per holder), so a single leaked
  shard reveals nothing.
- **The archive still leaks metadata by size/existence, not contents.** The DEK
  design encrypts contents; it does not hide that a backup exists or roughly how
  big the ledger is. That is acceptable for off-device storage.
- **Follow-up:** shard *refresh* (re-issuing to a new trustee set when a
  relationship sours) is already supported by `RecoveryPackage::refresh`; wiring
  a `station recovery refresh` is a small later addition, not required for the
  first cut.

## Clarification (2026-09-17) — the same ceremony runs on a member device for the member's own key

Context says "What does not yet exist anywhere is the *reconstruction* ceremony —
gathering `K` trustees' decrypted shards and rebuilding — on either the station or
the phone", and Decision builds the station half (`station recovery restore`). As
built, that ceremony is a sealed transport rather than the sketched raw-shard
hand-back: the requester mints an ephemeral recovery keypair and publishes an
`rrnrecover-req:` request; each holder (the ADR's trustee) re-seals their raw
share to that key as an `rrnrecover-resp:` response; the requester opens the
responses and interpolates (`rrn-identity::recovery::ceremony`). This clarifies
that the **member half is the same ceremony**, with the requester moved to the
member's own device. It changes neither the decision nor the Status, and adds no
wire format.

A member who lost their device rebuilds their key on a new one — a laptop (`rrn
wallet recover`) or a phone (`RecoverySession` over the mobile FFI; the phone
screen ships in the mobile repo) — from the circle that armed it on their old
phone (arming remains the mobile flow; the CLI wallet recovers a key but does not
yet arm one). The device mints the ephemeral recovery keypair, publishes the same
`rrnrecover-req:` request (the CLI through the single encoder
`rrn_station::recovery::encode_request`; the FFI returns the same canonical-CBOR
request bytes for the app to prefix), opens the holders' `rrnrecover-resp:`
responses, and interpolates the key locally. Two properties are load-bearing:

- **The member's key never touches the station.** ADR-0006 makes the member
  device the key holder; a station-run ceremony targeting a member would hand the
  station that member's secret key, which ADR-0006 forbids. Reconstruction runs on
  the recovering member's own device; the station is not contacted (`--station`
  only pins its address for the later `sync`) and learns nothing. The station half
  is unchanged in behaviour — `begin_restore`/`finish_restore` are now a thin
  wrapper over the same `RecoverySession` — and still rebuilds only the station's
  *own* key.
- **A recovered wallet is a restored wallet.** The requester does not know the
  original threshold `K` (it died with the lost device), so reconstruction is "try
  with what you have": too few or wrong shares interpolate to a *different* key,
  whose address does not match the target; that is reported as needing more
  responses, never returned as success. ADR-0028 §7 names a socially recovered key
  as exactly the case that "would restart at position 0 and self-equivocate on its
  first submission" — a fork at a seen position is equivocation (ADR-0021 §5,
  ADR-0020 §2). So `rrn wallet recover` writes the wallet with chain state
  `unknown` and refuses to sign until one `sync` re-anchors it. The FFI hands the
  app only a `WalletContents` handle; the same re-anchor-before-signing rule binds
  the mobile app, which owns its outbox store, before its first submission.
  Because the recovery key is public, a bystander (or a mixed re-armed circle) can
  add a share that opens but does not belong; it never yields a key (the address
  check fails it closed) but can *stall* the ceremony, whose remedy is a fresh
  request — see the threat model's ceremony residual.

Holder confirmation is procedural. Each request carries a **ceremony
fingerprint** — the first ten hex characters of `blake3("rrn.recovery.fingerprint"
‖ recovery pubkey)`, rendered `xxxxx-xxxxx` — printed by every requester (`rrn
wallet recover`, `station recovery restore`) and shown on every holder's confirm
screen (`RecoveryRequestInfo.fingerprint`), so two holders can detect a split
ceremony (RRN-A-001 recommendation #2). It binds the ephemeral key, not the target
address: it identifies a ceremony, not an identity, and is not an authenticator. A
recovery request is exactly as trustworthy as the person presenting it; the
fingerprint makes a mismatch *detectable*, not impossible. Co-acknowledgement or
an announced delay (RRN-A-001 recommendation #3) remains a future hardening that
needs its own ADR.

## Clarification (2026-10-14) — the ceremony fingerprint commits to the whole request and is 80 bits

*Ratified by the maintainer on 2026-10-14 (the construction as written, and
relayed ceremonies kept with a full read-back); in force with the change that
implements it.*

This supersedes the fingerprint paragraph ("Holder confirmation is procedural…")
of the 2026-09-17 Clarification, which stays above as the record of what shipped
first. Nothing else in that Clarification changes, and the wire formats
(`rrnrecover-req:`, `rrnrecover-resp:`) are unchanged.

The internal security review of October 2026 found the fingerprint too weak for
the job it had taken on. **RRN-A-029:** it was ten hex characters (40 bits) of a
hash over the ephemeral key alone. Once a request is relayed rather than scanned
in person — which both the CLI ("or paste this line") and the app ("in person or
on a call") invite — the fingerprint is the only thing a holder checks. The
genuine request is visible before an attacker chooses a key, so finding an
ephemeral key whose 40-bit code collides with the genuine one is a search of
about 10^12 key derivations, reachable with rented compute inside the hours a
ceremony stays open. Every holder shown the substituted request then sees the
code the owner reads aloud and seals their share to the attacker. **RRN-A-030**
(ADR-0024's Clarification of the same date) found that the encrypted profile's
unlock console printed a second algorithm that no holder's screen could ever
match.

**One construction, for every ceremony.** The ceremony fingerprint is

```
code = human_code::render(
         blake3("rrn.ceremony.fingerprint.v2" ‖ request_bytes),
         16, 4)
```

- `request_bytes` is the canonical dCBOR encoding of the recovery request,
  `RecoveryRequest::to_bytes` — the map `{rk, addr}` of the ephemeral recovery
  key and the target address. Hashing the canonical request commits to every
  field it carries, including any added later, without a hand-written byte
  layout. The holder decodes the request (which enforces canonical form) and
  re-encodes it, so the requester's input and every holder's input are the same
  bytes.
- The tag is ASCII with no terminator, and the `.v2` suffix keeps the new code
  disjoint from the old one.
- `human_code::render` is the Crockford base32 renderer that pairing already
  uses (ADR-0008's 2026-10-14 Clarification; `docs/spec/pairing.md`): the first
  80 bits of the digest, read big-endian, five bits per character, in four groups
  of four — `XXXX-XXXX-XXXX-XXXX`. Taking whole leading bits has no modulo bias.
  Comparison normalizes case, hyphens, whitespace, and the Crockford aliases
  (`O`→`0`, `I`/`L`→`1`).

It is computed in exactly one place, `rrn_identity::recovery::ceremony::fingerprint`,
and every requester and holder reaches that function: `rrn wallet recover`, the
phone's `RecoverySession` and its holder screen (through the mobile FFI; the app
never re-implements it), `station recovery restore`, and the encrypted profile's
unlock and VMK-refresh console (ADR-0024's Clarification). The pinned procedure
and vectors are in `docs/spec/vmk-boot-ceremony.md`.

**What it binds, and the bound.** The code now binds the target address as well
as the ephemeral key: the same ephemeral key aimed at a different identity gives
a different code. An attacker who sees the genuine request must find a fresh
ephemeral key whose request hashes to the same 80 leading bits — a second-preimage
search of about 2^80 — which no ceremony window makes reachable.

**Why length, and not a commitment round.** Pairing defeats the same search with
commit-then-reveal (ADR-0008's 2026-10-14 Clarification), but a recovery
ceremony is one-way: the request goes out as a QR or a pasted line to holders
who may be offline, and nothing comes back to the requester before a share is
sealed. A commitment has no round to run in. Length is the control that fits.

**The normative procedure.** A holder responds only after confirming that the
code on their screen equals the code on the requester's screen, all sixteen
characters. Either:

- **in person** — the holder scans the request from the requester's own
  screen and compares the codes side by side; or
- **relayed** — the request arrives by message, and the holder reads all four
  groups back to the requester over a voice channel the holder already trusts to
  reach that person (a number they already had, a voice they know). A code that
  arrives in the same message as the request proves nothing, because whoever can
  substitute the request can substitute the code beside it.

Two holders comparing codes can also detect a split ceremony, as before. With
the 40-bit search gone, relayed ceremonies stay permitted under the read-back
condition rather than being restricted to in-person scanning.

**What it still is not.** The fingerprint proves that the holder and the
requester are looking at the same request. It does not prove that the requester
is the identity's owner: a recovery request remains exactly as trustworthy as
the person presenting it. Co-acknowledgement or an announced delay (RRN-A-001
recommendation #3) remains open for its own ADR.

**Transition.** The fingerprint is display only — it is not signed, stored, or
sent — so the change touches no record, but it does change the cross-platform
fixture `recovery_fingerprint.json`. A holder whose app still shows the old
ten-character code sees a code that never matches a new requester's. That
failure is the safe one: the holder declines, and must update the app before
responding.

## Clarification (2026-12-07) — archives are authenticated, not only encrypted

*Ratified by the maintainer on 2026-12-07, including the refusal of unsigned
archives on the lost-passphrase path; in force with the change that implements
it. Closes RRN-A-031 and RRN-A-047 of the October 2026 audit.*

The Decision says "the security of the archive is unchanged from a single-wrap
design". That holds for **confidentiality** only. Wrap (2) is an anonymous
sealed box: anyone who knows the station's address can make one, so an archive
that opens under the station's secret key proves nothing about who made it. The
passphrase wrap does authenticate its maker, to anyone who does not hold the
passphrase. The lost-passphrase path has only wrap (2), and it wrote whatever
files the archive carried.

**The manifest.** From bundle format 2, the bundle inside the ciphertext carries
a manifest signed by the station key, a `SignedPayload` over canonical dCBOR
with its own kind. The `DualWrapEnvelope` is unchanged. Every field is required:

| Field | Type | Meaning |
|---|---|---|
| `kind` | text | `rrn.station.backup_manifest` |
| `v` | integer | `2` |
| `station` | 32 bytes | the station's public key |
| `created_at` | integer | the station's clock when the backup was taken |
| `log_seq` | integer | `seq` of the last log entry in the archived ledger, `0` if empty |
| `log_head` | 32 bytes | `content_hash` of that entry, all-zero if empty |
| `files` | map | file name → `{len, blake3}` |

`created_at` is testimony for the operator to read. No check uses it.

**What a restore verifies, in order, before it writes to the destination:**

1. The envelope opens.
2. The manifest's signature verifies under the station key the envelope names,
   and the manifest names that same key. On the lost-passphrase path that key
   must also be the public key of the secret the holders reconstructed.
3. The bundle's file names equal the manifest's, include `station.db` and
   `wallet.rrnwallet`, and are all among the four files this ADR lists. Any
   other name refuses the whole archive.
4. Every file's length and BLAKE3 digest match the manifest.
5. On the passphrase path, the archived wallet opens under the passphrase and
   holds the archive's station key.
6. In a staging directory inside the destination, the ledger's hash chain is
   contiguous from entry 1, every entry's signature verifies, and the chain
   ends at the manifest's `log_seq` and `log_head`.

**The swap.** Before these checks finish, the restore only prepares the
destination: it creates the directory and its parents if they are missing,
removes stale `.rrn-restore-*` staging entries, and builds the staging
directory inside it. Nothing the station reads (the ledger, wallet, config, or
paired-device list) is replaced until every check passes. Then the restore
writes an interrupted-restore marker (`.restore-in-progress`), removes stale SQLite
sidecars (`station.db-wal`, `-shm`, `-journal`), renames the staged files into
place on the same filesystem, and removes the marker. Restored files are
owner-only. While the marker exists a station refuses to start, and
`station backup` and `station encrypt-in-place` refuse to run; running the
restore again with `--force` finishes it. A forced restore over a directory whose recovery
package belongs to a different station is refused. A restore is refused while a
daemon is serving on the data directory.

**`config.toml`.** The lost-passphrase path never adopts the archived
`config.toml`: it is written beside as `config.toml.restored` for the operator
to review. The config names executables the daemon runs, so it is adopted only
on the passphrase path, and only under the plaintext profile, where the restore
target is the directory the config is read from.

**Archives made before this change.** A format-1 bundle has no manifest. The
passphrase path still accepts one, with a warning, and applies checks 3, 5 and 6
and the swap. The lost-passphrase path **refuses** it: an unsigned archive on
that path is exactly the forgery. This breaks compatibility for anyone who lost
the passphrase and holds only an old archive. No real-value archives exist
before the pilot, and the runbook tells operators to take a fresh backup after
they upgrade.

**At every start.** The station verifies the whole hash chain and its
contiguity, and the signatures of the last 1,024 entries, before it serves, and
refuses a log that does not verify. Every signature is verified at restore
rather than at every start, because that costs one Ed25519 verification per
entry.

**What this does not close.** A genuine *older* archive can be put in place of a
newer one. It verifies, and the operator sees the rollback only as the backup
time and ledger length the restore prints. Anyone who holds the station key,
which includes anyone who holds the passphrase and the wallet file, can sign a
manifest as the station. `prev_hash` and `seq` are unsigned, so someone who can
write the database can still remove an entry and renumber and re-link the rest;
only members' receipts or a replica reveal that.

## Alternatives Considered

- **Encrypt the archive under the passphrase only.** Simplest, and rejected as
  the central mistake this ADR exists to avoid: it makes the backup useless
  against the most likely disaster (a forgotten passphrase).
- **Leave the archive in cleartext (rely on the wallet's own encryption).** The
  ledger names every member and their history; a stolen USB stick would expose
  the whole community. Rejected.
- **Recover the passphrase itself** (escrow it, or split *it* with Shamir).
  Rejected: the passphrase is a human-chosen KDF input, not a fixed secret, and
  escrowing it would defeat the wallet's at-rest encryption. Splitting the
  *key* and letting recovery open a key-sealed wrap achieves the same end
  without ever handling the passphrase.
- **Require stopping the daemon to back up.** Bulletproof for consistency but
  hostile to routine use; WAL + `VACUUM INTO` gives the same consistency live,
  so the stop-first rule is unnecessary.
- **Back up over the Unix socket (SQLite Online Backup API in the daemon).**
  More moving parts inside the running server for no gain over an out-of-process
  `VACUUM INTO`; the offline CLI can take a consistent snapshot on its own.
- **Trustees are other stations rather than members' phones.** Rejected for
  Phase 1: a young community's trust lives in its founding members, who already
  hold phones and already understand the `rrnrecovery:` shard format from the
  personal-wallet flow. Reusing that path is far less to build and to explain.

## References

- [ADR-0004 — Own Shamir implementation](0004-own-shamir-implementation.md)
- [ADR-0009 — Universal reputation algorithm](0009-universal-reputation-algorithm.md)
- [`rrn-identity::wallet`], [`rrn-identity::sealed`], [`rrn-identity::recovery`]
- `rrn-storage::db` (WAL configuration)
- Mobile shard wire format: `mobile/src/wallet/recoveryShard.ts`

[ADR-0004]: 0004-own-shamir-implementation.md
[`rrn-identity::wallet`]: ../../crates/rrn-identity/src/wallet.rs
[`rrn-identity::sealed`]: ../../crates/rrn-identity/src/sealed.rs
[`rrn-identity::recovery`]: ../../crates/rrn-identity/src/recovery/mod.rs

## Clarification (2026-12-31) — one wrong piece does not block a recovery

A holder can answer with a wrong piece: one kept from an earlier split, a damaged
one, or a forgery sealed to the ceremony's public key. Combining every answer let
one such piece defeat any number of good ones. Every ceremony (a member's own
key, the station's key, and the encrypted profile's unlock and re-split) now
treats the answers as claims to be tested:

- The requester keeps up to 16 distinct answers, two different ones with the same
  piece number included, and refuses a number outside 1 to 16.
- It tries subsets of them, largest first. The address check, which was already
  the test of a correct key, picks the subset. A wrong key is never returned.
- The station and `rrn` set aside a response they cannot open, instead of ending
  the ceremony, and name the responses the key was rebuilt without. That list
  does not say who is at fault: a threshold of pieces from an earlier split
  rebuilds the same key, and the current ones may then be left out.
- A circle lists a holder once, compared by key. A circle made earlier with a
  repeated holder still recovers.

Enough honest holders are still needed: at least the threshold. No wire format
changes. A piece still carries no proof of who made it.
