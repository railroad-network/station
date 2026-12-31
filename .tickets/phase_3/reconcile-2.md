# Ratification-review resolutions (Fable 5.1 reviewer, 2026-09-23) — apply verbatim

Each item: the reviewer's finding → the decision. Cite the target ADR's real `###`
headings when adding cross-references (read them first). Keep each ADR's voice.

## R29 — ADR-0029
- **H1 partner pin on-log.** New station-signed record on OUR log,
  `rrn.fed.partner_pin { community: CommunityId, writer: Address, profile_hash: Hash,
  pinned_at: i64 }`, appended (a) at first pin of a partner profile and (b) at each
  accepted partner succession (in the same `LogBatch` as the admitted foreign
  `rrn.gov.succession` record). The partner-side `WriterLineage` for replay is derived
  from `partner_pin` + admitted foreign `rrn.gov.succession` records that precede the
  record being pinned — never from the directory cache. The directory stays a cache for
  discovery/display. State that a replica or restored station re-derives every partner
  lineage from its own log. Add the kind to §2, the "on our log" list in §4, and §9.
- **H2 rollback ordering.** §5 rule 2 becomes structural: within one partner's
  federation-outbox chain, a checkpoint at a **higher outbox position** carrying a
  **lower `seq`** than an earlier checkpoint is the rollback proof; same-`seq`/different-
  `content_hash` stays the fork proof; `issued_at` is display only. Remove the claim that
  a partner's partner forwards checkpoints (they are not in the forwarded-record set).
- **M1 suppression.** Courier suppression is a gap; partner-*writer* suppression (never
  enqueuing a record it owes us) is undetectable from the chain — a residual, visible
  only to that community's own members/replicas.
- **M2 seq input for pinning.** Every writer-signed federation record (`profile`,
  `charter_lineage`, `treaty_acceptance/suspension/resumption/termination`, `prepare`,
  `refuse`, `commit`, `abort`, `settlement`, `validation`, `history_request`,
  `arbitration_opened/verdict`, `partner_pin` is ours so N/A) gains `home_seq: u64` = the
  issuer's own log seq at which it is appended (known at signing under the single-writer
  lock; appended in the same `LogBatch`). The receiving side pins the record to
  `writer_at(home_seq)` on the partner-side lineage. `checkpoint` already carries `seq`.
- **M3 profile freshness.** Add `profile_seq: u64` (writer-maintained, monotone);
  highest wins; `issued_at` display only.
- **M4 layering.** `CommunityId` and `TreatyId` are newtypes over `Hash` defined in
  `rrn-storage` (not `rrn-crypto`, the audit boundary). The `Treaty` payload struct and
  `ProposalKind::Treaty` live in `rrn-governance`; `rrn-federation` owns the treaty
  *state machine* and every `rrn.fed.*` record. `WriterLineage` and the
  `rrn.gov.succession` record *type* live in `rrn-storage::lineage` (governance
  re-exports it and owns designation/activation). Update §9 and the crate table.
- **M5 §8.** "the home (paying) log for a dispute; the forum for an arbitration".
- **L.** `bundle_submit` is a channel `/rpc` method, not `POST /bundle`; marketplace kinds
  are `rrn.marketplace.*.v1`; an LXMF announce carries only the profile hash (full
  profile fetched over the carriage path); the succession routing carve-out (see R30 M2).

## R30 — ADR-0030
- **M1 partner-first.** Add state `PartnerAccepted` (partner's acceptance admitted, ours
  not yet); `Proposed` = ours only; `Active` = both. Our own acceptance is admitted only
  if our `CommunityId ∈ treaty.parties`.
- **M2 succession carve-out.** In the routing rule (cite ADR-0029 §4): an outbox entry
  whose `author` equals the pinned profile's `successor`, whose FIRST entry (position 0
  of a fresh chain) carries exactly one `rrn.gov.succession`, is dispatched to succession
  verification; on acceptance the new key's per-partner chain continues from that
  position-0 entry; on rejection it is refused `fed-writer-unpinned` and **nothing is
  suspended** (a stranger cannot grief a treaty). `writer-unverified` is raised only when
  the succession record's `previous_writer`/`at_hash` verify but `new_writer ≠ successor`.
- **M3 convergence bound.** `prepare_ttl_secs + settlement_window_secs + dispute window
  (14 d) + tribunal_window_secs (21 d) + arbitration_wait_secs (45 d) + carriage`.
- **L.** Pin location (cache vs on-log acceptance `charter_hash`); remove the auto-memory
  reference; Trade row: "at the forum, if the treaty names one that is Recognition-
  partnered with both".

## R31 — ADR-0031
- **H1 receiver mirrors the terminal record.** The receiver's `rrn.fed.settlement{import}`
  is appended on admission of the home's `rrn.fed.settlement{export}` (the authoritative
  terminal record) — never on a window from the commit. The receiver's own window becomes
  a display estimate. Rewrite §9 and the "one record instead of two" rationale; "B waits
  the home window plus two carriages". Update the dependent sentences in 0030 §10, 0033
  §7, 0034 §10 (their forks do it; this fork fixes 0031 only).
- **H2 late home outcome honored.** After the receiver's provisional commit, any home
  outcome (`settlement{export}` or `abort`) is honored unconditionally: the import settles
  even if released exposure now overshoots the limit; overshoot bounded by the released
  amount, transient, visible in `status`; the local release affects only NEW prepare
  admissions. Stated residual.
- **M1.** Tier 1–2: the home's final commit is appended in the same `LogBatch` as the
  admission of the receiver-carried confirmation. Say it.
- **M2.** B's effective dispute window = W − (Y→X carriage); residual; treaty guidance:
  `settlement_window_secs ≥ 2 × expected carriage latency`.
- **M3 ADR-0009.** `rrn.fed.settlement` scores for `member` exactly as `rrn.tx.settlement`
  does (trade reliability), recorded here as an ADR-0009 formula-input revision.
- **M4.** `is_anchored_bounded(at = the proposal's admission instant, max_seq = its seq,
  station = writer_at(seq))`.
- **L.** §4 `refuse.reason` cites ADR-0029 §4; treaty text vs config wording.

## R32 — ADR-0032
- **M1.** Add to the exhaustive list: ADR-0033 §6(b) — a Tier-4 validator reading each
  witness's recognized standing.
- **L.** `foreign_standing` PK `(subject, home)`; `min_reputation_centi = round_half_up
  (min_reputation × 100)`; state the re-sign cost after `fed-standing-stale`; the history
  pin is at `to_seq` (an old-writer history carried late is valid).

## R33 — ADR-0033
- **M1 validator quorum.** `rrn.fed.validation` is writer-*carried*, not operator-decided:
  it must embed ≥ 2 member-signed `rrn.oracle.validation_attest { tx_id, home_community,
  attestor: Address, checked: { witness_history_roots: [Hash], artifact_blobs: [Hash] },
  verdict: "valid" | "invalid", attested_at }` from established members of the validator
  community (recused: vouchers of either party's recognized history, if any), agreeing
  on the verdict; the writer signs the envelope with `home_seq`. Residual: a seized
  validator writer key can still withhold. Fixture for the new kind.
- **M2.** The Tier ≥ 3 gate applies on EVERY transition into `Settled`, regardless of path
  (incl. `Disputed → Settled` after a lapse/rejection).
- **M3.** Validation from a partner whose treaty is Suspended at arrival → refused under
  ADR-0030 §10 → `ValidationNotMet` at window end; two contradictory validations from one
  validator: first admitted is terminal, later `known`.
- **M4.** Witness eligibility instant = the proposal's admission instant on the judging
  log; attestation-volume farming via opt-up Tier-3 micro-trades bounded by ADR-0009
  velocity — residual.
- **L.** `bundle_submit` not `/bundle`; note the W4-vs-approval-window charter-amendment
  race.

## R34 — ADR-0034
- **M1 tribunal anchor.** Station-signed `rrn.dispute.tribunal_opened { request_hash,
  seq, opened_at }` appended atomically with the request; pool, weights, reserved seat
  and the 21-day window pin to `(seq, opened_at)`.
- **M2 neutrality check.** Home checks `forum == treaty.forum` and home↔forum Active
  Recognition on its own log; forum↔counterparty is judged by the forum; at home at most
  a non-authoritative pre-check against the cached profile.
- **M3 anchor migration.** `dispute_anchor()` = `CommunityId` only for cases whose
  anchoring record is admitted at/after the log's first own `rrn.fed.profile` record;
  earlier cases keep the empty anchor. Stated as migration.
- **M4.** §10: the counterparty settles only on admission of the home's terminal
  `settlement{export}` (ADR-0031 §9 as fixed); §11: home-writer suppression of an
  own-community appeal is a residual visible only to its own members (courier
  suppression is the gap).
- **L.** Appeal-after-cannot-seat: "only if the pool grew"; precedents builder in
  `rrn-dispute`, migration in `rrn-storage`; basis `"first-instance"`; quota residual
  covers the own-community griefer too.

## R35 — ADR-0035
- **H1 attested instant.** Eligibility and `N` are evaluated at `(at_seq, admitted_at)`
  where `admitted_at` is the signed instant in the successor's own
  `rrn.gov.succession_activation_admitted` anchor — never at the re-stamped `created_at`
  of entry `last_seq`. State in §2 and §3 check 2.
- **M1 seized-key redirect.** A profile that CHANGES `successor` relative to the pinned
  one is held unverified (not applied) until the partner's operator confirms out of band
  (`rrn federation confirm-successor <community> <address>`); residual stated: a seized
  writer key can attempt to redirect partner pins, bounded by `credit_limit_centi` and
  human confirmation.
- **M2 residuals.** Dead-branch headroom certificates are void (receivers who accepted
  them offline are stranded); partner-side old-key records past `at_seq` are orphaned and
  re-issued by the successor; `station status` shows a post-succession warning window.
- **M3.** Cite `home_seq` (ADR-0029 §4 as fixed), the routing carve-out (ADR-0030), and
  that the successor's per-partner federation outbox restarts at position 0.
- **L.** Record type in `rrn-storage::lineage` (per R29 M4); planned hand-over: the live
  writer demotes (stops admitting) first, then members sign against the frozen tail.

## R36 — ADR-0036 (Low only)
- `received_at` is station-local; `u64` widening noted; `composite_of` instant =
  `computed_at`; `CommunityId` lives in `rrn-storage` (R29 M4).

## Ratification (parent applies after fixes)
Status of each → `Accepted — ratified 2026-09-23 (maintainer delegated the ratification
review to a Fable 5.1 reviewer, which returned ACCEPT-WITH-CHANGES for the set; the
changes are folded in — see the ratification note)`. Human-review blockquote → a dated
ratification note listing what changed. README rows → Accepted.
