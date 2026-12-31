# Reconciliation decisions for ADR drafts 0029–0036 (apply verbatim)

Numbering follows the consistency review. Each item names the files it touches.
When editing, preserve the ADR's own section numbering; fix cross-citations to the
target ADR's REAL section numbers (read the target's `###` headings first).

## A. Must-fix

A1 (0031, 0034) — Precedence between a home panel and the forum. Rule: an admitted
`rrn.fed.arbitration_request` for a `CaseRef` **supersedes** any home panel for that
case from its admission position: no home jury/tribunal is seated after it, and a home
panel already seated stops counting ballots (its case is recorded `Superseded`, a fourth
derived terminal state beside Confirmed/Overturned/Lapsed — record-only, enacts nothing).
If a home panel has ALREADY reached a terminal ruling, an arbitration request is
admissible only with basis `appeal` and reviews that ruling. 0034's layer table row for
Layer 4 reads "cross-community disputes **on request by either party** (supersedes the
home panel); otherwise the home Layer 2/3 hears them". 0034 §on request timing: keep
"while the home freeze is in force" and add the supersession sentence.

A2 (0031 §11) — "Tier ≥ 3 cross-community disputes are heard by the home tribunal
(ADR-0034 §1) in the first instance; either party may instead request arbitration
(ADR-0034), which supersedes per A1."

A3 (0029 §1) — The lineage ROOT comes from configuration (`[network] writer_key` on a
replica or partner-side pin; a writer uses its own key), per ADR-0035 §5. The log's first
station attestation is a consistency check against the root, not its source. Reword.

A4 (0030, 0031) — No partner testimony in our arithmetic. (a) 0030 `expired-checkpoint`:
compare OUR `received_at` (admission-clock instant we stored the last partner checkpoint)
to now — `now − received_at > checkpoint_ttl_secs` (default 90 d). (b) 0031 receiver-side
pending-exposure release: anchored on the RECEIVER's own admission instant of the carried
prepare, plus `prepare_ttl_secs + settlement_window_secs`; never on `prepared_at`/`expires_at`.

A5 (0030 §6, spine) — Add evidence reason `"writer-unverified"` (a succession or profile
from a key that is not the pinned profile's `successor`, ADR-0035 §7). Lifted ONLY by the
suspending side's `TreatyResume` governance proposal after its operator has verified the
new writer out of band; never automatic. Also list it in 0030's reason enum and state table.

A6 (0029 §3, 0030) — Charter carriage. New writer-signed record `rrn.fed.charter_lineage`
`{ community: CommunityId, charters: [bytes] (canonical `Charter` payload bytes, genesis →
current, in order), issued_at }`, carried in the federation outbox whenever the profile's
`charter_hash` changes and on treaty acceptance; cached in the directory next to the
profile (never on our log). A partner verifies: first charter's hash == pinned genesis
`CommunityId`; each `previous_hash` links; last hash == profile `charter_hash`. Ratification
of each amendment is attested by the writer's signature on the record (the partner cannot
replay the home's votes; stated residual). 0030's lineage walk cites this record.

A7 (0031 §4, spine) — `rrn.fed.abort.reason` enum = `expired | refused | cancelled |
dispute-upheld | witness-quorum | artifact-required | approval-not-met | validation-failed`.

A8 (0031 §9, 0033 §7) — Cross-community Tier 3/4 window on the HOME clock =
`max(treaty.settlement_window_secs, tier window)` where tier window is
`tier3_window_seconds` or the charter-derived W4 (ADR-0033). The receiver mirrors as usual
(its window starts at its admission of the home's final commit).

A9 (0029 §4 is the ONE registry; 0030, 0031, 0034 adopt) — canonical slugs:
`fed-no-treaty` (none exists), `fed-treaty-inactive` (exists, not Active),
`fed-position-limit`, `fed-writer-unpinned` (carrier writer key ≠ pin/lineage),
`fed-foreign-party-unknown` (named foreign party not a home member there),
`fed-not-home` (sender/confirmer not a home member here), `fed-request-unsupported`,
`fed-cert-unsupported`, `fed-contract-unsupported`, `fed-stale-prepare`, `fed-depth`,
`fed-unroutable-kind`, `fed-checkpoint-conflict`, `fed-standing-unavailable`,
`fed-standing-stale`, `fed-members-only`, `forum-not-neutral`, `forum-not-in-treaty`,
`forum-busy`, `tribunal-cannot-seat`, `tier-below-tribunal`, `reasoning-too-short`,
`case-kind-unsupported`, `artifact-required`, `artifact-limit`, `artifact-unavailable`,
`validator-required`, `validator-not-neutral`. Replace: 0031 `fed-limit`→`fed-position-limit`,
`fed-writer-mismatch`→`fed-writer-unpinned`, `fed-unknown-receiver`→`fed-foreign-party-unknown`;
0030 `treaty-not-active`→`fed-treaty-inactive`, `forum-ineligible`→`forum-not-neutral`.
0029 §4's list must contain every slug above.

A10 (0031, 0033) — `CancelReason` gains FIVE variants across the set: `FedAborted`
(introduced by ADR-0031) and `ArtifactRequired`, `WitnessQuorumNotMet`, `ApprovalNotMet`,
`ValidationNotMet` (introduced by ADR-0033). Each ADR names the full five and who owns which.

A11 (0031 §3, spine §1) — "**Home member** of a community" = an address that is
**anchored** on that community's log (ADR-0009 identity anchoring: has an admitted vouch
by an established member — `is_anchored_bounded` at the relevant position) **or** is a
genesis founder of its charter. Unanchored addresses may transact locally today but may
not cross the boundary in either role. Refusals: `fed-not-home` / `fed-foreign-party-unknown`.

A12 (0031 §11) — The home freeze waits `arbitration_wait_secs` (45 d, home clock, ADR-0034),
not "the arbitration window".

## B. Naming / citations

B13 — Fix every "ADR-0029 §…" citation to 0029's real headings; 0032's "ADR-0035 §4" →
§7; 0030's bare "ADR-0034 §" → §7.
B14 (0035 §5) — Name the type `WriterLineage` (in `rrn-storage::lineage`) with
`writer_at(seq) -> PublicKey`, constructed from a root key + ordered `rrn.gov.succession`
records; a PARTNER builds its partner-side `WriterLineage` from the pinned profile writer
+ carried succession records (`at_seq` boundaries on the partner's own seq space). 0029 §4
and 0032 §2 cite that.
B15 (0035) — Name the activation-admitted attestation `rrn.gov.succession_activation_admitted`
`{ activation_hash, admitted_at }` (fixture), mirroring ADR-0027 D2.
B16 (0034) — Own-community appeal forum: F is the `forum` named in some Active Recognition
treaty (home, P) AND F holds an Active Recognition treaty with the home.
B17 (0029 §4) — Pre-treaty carried records = exactly {profile, charter_lineage, hello,
treaty_acceptance}; "treaty proposal" never crosses the wire.

## C. Nits

C18 (0029) — The checkpoint travels as a position-consuming federation outbox entry
(so it is re-sent per bundle and is the first entry).
C19 (0034, 0032) — Charterless station: `dispute_anchor()` stays empty (as today); such a
station cannot federate.
C20 (0033) — Validator must request re-carriage of a missing blob once (`artifact-unavailable`
is a *request*, not a verdict) and answers `invalid` only if it remains missing after
`artifact_recarriage_secs` (default 7 d) on its own clock.
C21 (0036) — Member channel is read-only for forecasts; every request is still signed.
C22 (0031) — A home-raised dispute record IS admitted to the receiver's log as a foreign
record (freeze mirrors); a receiver-raised dispute is admitted to the home log likewise.
C23 (0035) — "first own-authored appends".
C24 (0033) — Foreign witness eligibility is judged at the witness's HOME log's admission
position of the carried proposal.
C25 — Spine updated after fixes (parent does this).
