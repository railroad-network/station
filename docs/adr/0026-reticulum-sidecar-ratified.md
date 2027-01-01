# 0026 — The Reticulum sidecar is ratified: pinned `rnsd` 1.5, driven from the station, native Rust deferred

## Status

Accepted — ratified 2026-09-07 (the maintainer delegated the decision review,
which returned accept with caveats, and then confirmed the outcome; the caveats
are folded in:
§4's license wording softened to "denied by our current allowlist" — EPL-2.0
revisitable like MPL-2.0, AGPL not — and §7 records the conditions carried into
the Reticulum transport: propagation-node (`PROPAGATED`) delivery and an LXMF-stamp stance as
explicit acceptance criteria, the adapter topology/line-protocol choices, and the
adapter-identity custody handed to the at-rest work). Ratifying the sidecar does not
pre-approve the transport design; see §7.

Date: 2026-09-07

> **Human-review checkpoint.** This ADR records the outcome of the
> Phase-2 spike that [ADR-0013](0013-federation-transport-reticulum.md)
> chartered. The supervisor, the spike, and the threat-model section it references
> landed with it; the *decision* was ratified as above before the transport work begins
> building the `FrameTransport` backend on top of it.
>
> **ADR-number note.** ADR-0013 anticipated this taking number 0023. By the time
> the ticket ran, the README board had reserved 0023 (emergency governance,
> the emergency work) and 0024 (at-rest encryption, the at-rest work), and 0025 was written — so this
> takes the next free number, **0026**. Cross-references (the Reticulum work, threat
> model, the board) point here.

## Context

ADR-0013 committed to Reticulum as the federation/collapse-mode carrier and made
one binding promise it did not yet keep: the *final* choice between the Python
reference daemon (`rnsd`) run as an external sidecar and a native-Rust path would
be "ratified by a **Phase 2 spike** in a follow-up ADR." It named the spike's job
precisely — "confirm the sidecar end-to-end and answer one question that decides
whether the native path is even viable for Phase 3: *does reticulum-rs drive an
RNode over LoRa yet, or is the reference required for the radio story?*" — and
flagged three things to verify before committing: the exact pinned versions, the
Rust↔`rnsd` interface for the transport work, and the Reticulum-License distribution posture.

This ADR is that follow-up. Its inputs are the sidecar spike
(`crates/rrn-station/tests/it/reticulum_spike.rs`, run against a pinned `rnsd`) and a
fresh survey of the Reticulum ecosystem as of the ticket date (2026-09-07); the
out-of-tree Reticulum fit assessment (2026-08-10) is its predecessor and several
of its facts have since moved.

## Decision

**Ratify the sidecar.** The station drives Reticulum as an external, supervised,
version-pinned `rnsd` — exactly ADR-0013's presumptive path — and native Rust
stays a deferred seam-swap target, not the Phase-2/3 integration path. Concretely:

**1. Pin `rns` 1.5, `lxmf` 1.1.** The spike ran green against `rns` 1.5.2 (PyPI,
2026-08-29) and `lxmf` 1.1.1, on CPython 3.11 with `cryptography` 50.0.1 and
`pyserial` 3.5. The station's default version pin is the dotted prefix `"1.5"`
(`DEFAULT_PINNED_RNSD_VERSION`), accepting any `1.5.x` and refusing anything else
unless an operator sets `allow_version_drift`. The CI spike lane installs
`rns==1.5.2 lxmf==1.1.1`.

**2. The integration surface is the in-process Python `RNS` + `LXMF` API, reached
through `rnsd`'s shared instance — not a language-neutral RPC.** The spike
confirmed, and the survey corroborated, that **RNS exposes no application-level
send/receive RPC.** There are two local channels and neither is one: the *shared
instance* socket carries raw HDLC-framed Reticulum packets with no authentication
(a packet carrier, not an API — a non-Python client would have to reimplement the
Reticulum packet/link/crypto layer to use it), and the *control* RPC
(`multiprocessing.connection` on port 37429) serves only status/drop operations
— what `rnstatus`/`rnpath` use — with no message layer. The supported way to send
or receive an LXMF message is an in-process Python program that imports `RNS` and
`LXMF` and attaches transparently to the running `rnsd` shared instance. **This is
the single most important finding for the transport work** and it shapes the Rust↔`rnsd`
interface below.

**3. The transport Rust↔`rnsd` interface: a thin Python LXMF adapter co-process, not
a socket the station speaks directly.** Because there is no neutral RPC, the
station cannot "talk to `rnsd` over its socket" the way it talks to, say,
`postgres`. The transport work therefore implements the `FrameTransport` seam over a **small,
supervised Python adapter** (an evolution of the spike's `scripts/spike/`
helper into a supported component) that the station drives over a local line
protocol — hand it opaque outbound bundle bytes + a destination, receive inbound
bytes — while the adapter attaches to `rnsd` and does the `LXMF.LXMessage` /
`handle_outbound` / delivery-callback dance. `LXMessage` takes opaque `bytes`
content directly (`set_content_from_bytes`), so our sealed/signed bundle rides as
the message body unmodified. The adapter is *carrier plumbing* and holds no RRN
key; the station stays the master process that supervises it (the sidecar
supervisor already manages `rnsd`; the transport work extends the pattern to the adapter, or
folds the adapter into the same supervised subtree). The status/health probe uses
the control RPC (`rnstatus`) that the generated config's shared instance exposes.

**4. Native Rust (reticulum-rs) remains deferred — on capability, and (for the
ports that have closed the capability gap) on our current license allowlist.**
ADR-0013's decisive question was whether reticulum-rs drives an RNode over LoRa
yet. As of 2026-09-07 the answer is still **no** for the seam-swap target we
named: BeechatNetworkSystemsLtd/**Reticulum-rs** (crates.io `reticulum` 0.1.0,
MIT) ships only TCP/serial/Kaonic interfaces — no RNode/LoRa module, no LXMF.
Newer entrants *have* closed the capability gap (FreeTAKTeam **LXMF-rs** v0.11.0
with a bearer-neutral RNode backend and full LXMF; codeberg **leviculum**, "LoRa
radio support … tested against Python Reticulum on real hardware") — but neither
is admitted by our current `cargo deny` allowlist: leviculum is **AGPL-3.0** (a
hard policy block), and LXMF-rs is **EPL-2.0** (OSI-approved, file-scoped weak
copyleft — the same category as the MPL-2.0 we already admit for uniffi, so
*revisitable* by the maintainer, not settled law). Even were LXMF-rs admitted, it
is a young single-vendor port of an unspecified protocol, so ADR-0013's
"chase-the-reference" objection applies with full force — the capability leg, not
the license leg, is what actually defers it. Either way the sidecar keeps
Reticulum's code out of our link/license graph entirely (see §6), a *stronger*
reason for it than when ADR-0013 chose it. reticulum-rs stays the seam-swap target
if it gains RNode/LXMF under a permissively-licensed, non-single-vendor line;
microReticulum (C++, Apache-2.0) remains the embedded escape hatch but still lacks
LXMF.

**5. The spike is faithful to the adoption thesis — with one honest scope note.**
It boots two station-*supervised* `rnsd` instances (asserting each actually
reaches `Running`, and requiring the LXMF helpers to attach to the supervised
shared instance rather than stand in as the RNS instance themselves) linked over
a local TCP interface, and carries a **real signed `Bundle`** (from the DTN bundle work
record types) A→B over LXMF, asserting byte-identical delivery **with the receiver
started only after the send is already in flight** — path request → later announce
→ path discovery → direct delivery. It passed in ~14 s.

The honest note: this exercises *delay-tolerant delivery to an initially-absent
receiver* (the sender holds and retries until the receiver announces), which is
the conductor pattern's shape, but it is **not** the full LXMF store-and-forward
where a message survives with neither endpoint online — that needs a propagation
node (LXMF `PROPAGATED`), and a `DIRECT` message cannot even be constructed until
the recipient's identity has been recalled from an announce. Standing up a
propagation-node variant is folded into the transport work, where the transport layer lands.
The Python side is a <100-line spike-support helper under `scripts/spike/`; the
production Rust↔`rnsd` interfacing choice is §3 above, part of this ADR per
ADR-0013's charter.

**6. Distribution posture: the sidecar is operator-installed, and its license
stays out of our graph — but is disclosed.** ADR-0013 flagged a "new
open-source-posture check": the protocol is public-domain (2016) but the reference
*code* is under the Reticulum License, and it "must be confirmed compatible with
our distribution posture." Confirmed: the reference code is under the **"Reticulum
License"** — the MIT text plus two field-of-use restrictions (the software may not
be used in a system that can "purposefully do harm to human beings," nor "in the
creation of an artificial intelligence, machine learning or language model
training dataset"). It is **not OSI-approved** — the field-of-use restrictions
disqualify it, and it would fail a strict free-software test. We neither bundle nor
link it: `rnsd`/`lxmf` are **operator-installed** runtime
dependencies (`pipx install rns lxmf`), so they never enter the Cargo graph, the
`cargo deny` license allowlist, or the shipped artifact — the workspace stays
Apache-2.0/MIT and license-clean. What we *do* owe is disclosure: an operator who
enables `[sidecar]` runs field-restricted software whose two use-restrictions
attach to any system that uses it. That is documented in the threat model and the
operator runbook (community-setup), not resolved in code. This is a *stronger*
argument for the sidecar over a linked native port than ADR-0013 had — a linked
Reticulum-License (or EPL/AGPL, §4) crate would fail our allowlist outright.

**7. Conditions carried into the transport work (from the ratification review).** Ratifying
the sidecar does not pre-approve the transport design; these are named as acceptance
criteria / open decisions it must settle, none of which reopens *this* decision:

- **Adapter topology is a deliberate choice, not an inheritance from the spike.**
  The adapter may *attach* to a supervised `rnsd` (two co-processes, `require_
  shared_instance`, keeps `rnstatus`/future attachers working) or *be* the RNS
  instance itself (one co-process owning the interfaces, half the supervised
  surface). Pick one on its merits.
- **The line protocol is length-prefixed binary frames**, not the spike's
  hex-per-line — bundles are opaque and can be large. The health probe shells out
  to `rnstatus`; it does not speak the control RPC (Python `multiprocessing`
  pickle) from Rust.
- **Propagation-node store-and-forward (LXMF `PROPAGATED`) is an explicit
  acceptance criterion.** The spike proves delay-tolerant delivery to a late
  receiver, not survival with *neither* endpoint online — and ADR-0013's headline
  "conductor pattern as a protocol primitive" ROI rides on the propagated path. If
  it proves unworkable the sidecar is still right, but the scope-reduction claim
  must be re-stated.
- **LXMF stamps (proof-of-work) need a position.** The spike runs
  `enforce_stamps=False`; the transport work must decide the stance, weighing propagation-node
  abuse resistance against CPU cost on a Pi-class station.
- **The adapter's Reticulum identity is a new persisted secret at rest.** It is
  *not* an RRN key (nothing here holds one), but it is a private key that decides
  who may *receive* for this station: its custody belongs in the at-rest
  scope, and its rotation/re-bind rides ADR-0013's "bind, do not collapse" signed
  association — neither is wired yet.

## Consequences

- **The transport work has a concrete shape.** It builds the `FrameTransport` impl over a
  supervised Python LXMF adapter (§3), not over a mythical neutral `rnsd` socket.
  This is a larger surface than "open a socket" — a second supervised co-process
  and a local line protocol — but it is the only supported programmatic path, and
  the sidecar supervisor is the reusable half of it. Announce-budget/airtime pacing
  (ADR-0013's constrained-link concern) lives in that same layer.
- **The hermetic, license-clean Rust workspace is preserved, and that is now a
  headline benefit.** `rnsd`, `lxmf`, and their Python dependency tree are
  operator-installed (`pipx install`), never Cargo dependencies, so `cargo deny`'s
  allowlist and the pure-Rust CI stay untouched even though the reference code is
  under a license our allowlist would reject (§6).
- **A second runtime and now a second co-process to supervise.** ADR-0013 already
  accepted the operational cost of a supervised Python service on every station
  that enables the carrier; §3 adds the LXMF adapter to that supervised subtree.
  The appliance discipline (version pin, backoff, clean kill, status legibility)
  that the sidecar built for `rnsd` is what contains it, and applies to the adapter
  too.
- **Off by default.** `[sidecar] enabled = false`; a station carries traffic over
  Reticulum only where an operator opts in. No pilot or single-community
  deployment is affected until it chooses to be.
- **The version pin is a maintenance commitment.** `rns` cut 1.5.0→1.5.2 inside a
  week during the spike window; the pin (`"1.5"`) tracks a minor line, and moving
  it is a deliberate, tested step, not an automatic upgrade — exactly the
  no-spec/maintainer-transition mitigation ADR-0013 called for.

## Alternatives Considered

- **reticulum-rs as the Phase-2/3 integration path now.** Rejected, on both
  capability and license: no RNode/LoRa and no LXMF (crates.io `reticulum` 0.1.0),
  so it cannot serve the radio/store-and-forward story the adoption is for.
  Retained as the seam-swap target if it matures under a permissive license.
- **LXMF-rs / leviculum (native Rust, with LoRa + LXMF today).** Rejected as a
  *linked* dependency purely on license — EPL-2.0 and AGPL-3.0-or-later are denied
  by our `cargo deny` allowlist (the AGPL family by policy). Worth re-examining
  only if one relicenses permissively, or if run as an external process (which
  would forfeit the "native, no second runtime" benefit that motivates them).
- **Speak `rnsd`'s shared-instance socket directly from Rust.** Rejected: it
  carries raw HDLC-framed Reticulum packets with no authentication, so using it
  means reimplementing the Reticulum packet/link/crypto layer in Rust — ADR-0013's
  rejected "roll our own RNS," in through the back door.
- **Embed RNS in-process another way (PyO3, a bundled interpreter).** Rejected for
  Phase 2: it drags CPython into the station's own process and license/packaging
  graph, forfeiting the sidecar's central benefit — a separately-installed,
  separately-supervised carrier that cannot compromise the station's integrity or
  its clean license posture.

## References

- [ADR-0013](0013-federation-transport-reticulum.md) — the decision this
  ratifies: pluggable transport seam, Reticulum as carrier-only, the sidecar as
  presumptive path, and the Phase-2 spike charter this ADR closes out.
- [ADR-0008](0008-mobile-station-transport.md) — the dumb-carrier / sealed-envelope
  principle Reticulum extends to the station↔station hop.
- [ADR-0002](0002-canonical-serialization-dcbor.md) — the canonical dCBOR the app
  layer signs, transport-independent.
- The sidecar work — the supervisor (`rrn-station::sidecar`), the spike
  (`crates/rrn-station/tests/it/reticulum_spike.rs`), the spike helper
  (`scripts/spike/lxmf_pingpong.py`), and the CI `reticulum-spike` lane.
- The transport work (next) — the `FrameTransport` backend and announce/airtime budget over
  the interface decided in §3; the RNode/LoRa work — the interface template and hardware
  bring-up.
- [`docs/threat-model.md`](../threat-model.md) — "Reticulum transport sidecar"
  section (process compromise = carrier compromise, announce budget, initiator
  anonymity, truncated-hash addressing, distribution posture).
- The Reticulum fit assessment (out-of-tree planning notes, 2026-08-10) — this
  ADR's predecessor; superseded on the version, RPC-surface, and native-port facts
  by the spike and the 2026-09 survey.

## Clarification (2026-12-31) — how the operator installs Reticulum

§6 and the Consequences name `pipx install` for `rnsd` and `lxmf`. The operator
installs them with `scripts/reticulum/install.sh`, which takes only the files
whose hashes are recorded beside it; they remain separate programs, never bundled
or linked.
