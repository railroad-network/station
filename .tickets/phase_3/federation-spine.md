# Federation design spine — shared vocabulary for ADRs 0029–0036

Every ADR in the set MUST use these names, field shapes, and invariants verbatim.
An ADR may add detail; it may not rename or contradict. Written 2026-09-23 against
`main` @ 12fac42. Maintainer decisions are in auto-memory `phase3-planning-decisions`.

## 0. Code facts the ADRs must respect (verified in tree)

- `Address(PublicKey)`; `PublicKey::from_bytes` validates the curve point. A synthetic
  address from a hash is NOT constructible. Treaty positions therefore live in a
  separate balance space keyed by `treaty_hash`, never as a fake member address.
- `LogEntry { seq (1-based), prev_hash, content_hash, payload: StoredPayload, created_at }`;
  `created_at` is station-local unsigned admission time (ADR-0022), re-stamped by replicas.
- `AppendLog::{append, begin_batch (LogBatch, atomic multi-append), append_raw,
  admission_of(content_hash) -> (seq, admitted_at), tail, iter_from, verify_chain}`.
- Station-signed readers pin the signer to the station key (skip-not-halt), currently the
  runtime key (`ScoringContext::new(db, station_pubkey, max_seq)`). A replica's derived
  views are empty by design (ADR-0020 §7 Clarification residual: "replica-supplied
  expected-writer key at the pinning boundary is a follow-up"). ADR-0035 closes this.
- Governance: `ProposalKind::{Statute, AdministrativeRule{scope}, CharterAmendment{new_charter},
  Emergency{expires_at}}`; `window_for(charter, kind, admitted_at)`; station attestations
  `rrn.gov.proposal_window` / `proposal_implemented`; tally = `tally::tally`; electorate =
  established members (composite ≥ 2.0) or ADR-0015 grace electorate; ADR-0023/0027 co-sign
  machinery: `rrn.gov.emergency_declaration` + `emergency_cosign` records, first-crossing
  activation at `ceil(2N/3)`, station-signed `emergency_activated`/`emergency_refused`
  markers appended atomically with the crossing record (LogBatch), 7-day declaration TTL.
- Charter: `Charter { version, community_id: String, founding_principles, rights_floor,
  governance_structure, amendment_rules, created_at, founders, previous_hash }`;
  `charter_hash = blake3(canonical)`; `founder_charter_hash(db)` = genesis hash;
  `latest_charter(db)`/`tally::effective_charter`. Amendment = CharterAmendment proposal
  at `amendment_rules` bar (default 75 % approval / 50 % quorum / 30-day window).
- Ledger: `TransactionProposal { id, sender, receiver, amount_centi, memo?, listing_id?,
  oracle_tier?, cert_id?, nonce, proposed_at, expires_at }` (optional fields omitted when
  None — ADR-0010 discipline); `TransactionConfirmation { proposal_id, confirmer,
  confirmed_at }`; `SettlementRecord { proposal_id, sender, receiver, amount_centi,
  settled_at }` station-signed `rrn.tx.settlement`; `CancellationRecord` `rrn.tx.cancellation`
  with `CancelReason::{Expired, WithdrawnBySender, RejectedByReceiver, DisputeUpheld}`;
  states `Proposed | Confirmed | Settled | Cancelled | Disputed`; `Engine::{submit_proposal,
  submit_confirmation, submit_certificate_request, submit_certificate_return,
  cancel_proposal, raise_dispute, uphold_dispute, respond_to_dispute}`; `Settler::sweep`.
  Tier floor: `tier_floor(|amount|)`: <500 → 1, <5_000 → 2, <50_000 → 3, else 4;
  `MAX_PHASE1_TIER = 2`, `Error::TierNotSupported` blocks 3+. Debt floor default
  −2_000 centi; committed position = settled − pending signed debits − outstanding cert caps.
- Reputation: five dimensions, weights 0.30/0.25/0.15/0.15/0.15, bands Member ≥ 2.0,
  Trusted ≥ 3.5, Senior ≥ 4.5; anchoring cap 1.0/dim until vouched; velocity 0.5/week;
  decay 0.1/30 d. `portability::{PortableReputationHistory { address, log_entries,
  signed_root: SignedPayload<HistoryRoot> }, HistoryRoot { address, from_seq, to_seq,
  computed_at, merkle_root }, export_history_at(db, addr, signer, at), verify_history(h)}`
  — kind `rrn.reputation.history_root.v1`. `verify_history` does NOT take an expected
  signer today; the caller must compare `signed_root.signer` to the partner station key.
- Dispute (ADR-0014/0025): `PANEL_SIZE = 3`; `sortition_seed(tx_id, anchor)`;
  `Core::dispute_anchor()` returns EMPTY today ("a stable per-community anchor drops in
  here when federation arrives"); `eligible_pool[_excluding]`, `draw_sequence(pool, seed)`,
  `vouchers_of_until`; `JurorVerdict` `rrn.dispute.verdict`; escalation records
  `rrn.dispute.escalation` / `escalation_ballot`; equivocation `rrn.dispute.equivocation_ballot`
  / `equivocation_reseat`. Position-bounded electorates via `*_asof` (ADR-0022 §5).
- Marketplace: `Listing { id, provider, community: String, surface, category (one of
  CATEGORIES = agriculture, construction, education, food, medical, other, tools,
  transportation), title, description, pricing, availability, requirements
  { min_reputation, community_member_only, federation_only }, oracle_tier (1..=2),
  federation_visible (must be false today: `ListingError` "nothing honors it"),
  created_at, expires_at?, recurring? }`; `Need { seeker, category, quantity_needed,
  max_price_centi?, valid_until }` `rrn.marketplace.need_announced.v1`; inquiries
  `inquiry_opened/message/closed.v1`; contracts `service_contract.v1`.
- Identity: `VouchBody { community: String, statement, reputation_stake_centi }`,
  `VOUCH_COMMUNITY = "rrn-phase0"` is a hard-coded constant in core/wallet/tests today.
- Protocol: `OutboxEntry { author, position, prev_hash, record_signer, record_sig,
  record_bytes, authored_at }` `rrn.dtn.outbox`; `Bundle { entries: Vec<EntryEnvelope>,
  assembled_at }` (unsigned, ≤ 512 entries / 4 MiB); `DeliveryReceipt { station,
  outcomes: Vec<Outcome { record_hash, disposition: admitted|known|refused(slug) }>,
  received_at }` `rrn.dtn.receipt`; `TransportBinding` `rrn.net.binding`; `SmsBinding`;
  `FrameTransport` seam (sync, poll-based); `PayloadKind` tag bytes 0x01 Bundle, 0x02
  Receipt; `PaperKind::{Bundle 'b', Receipt 'r', SpendVoucher 's'}`; QR prefixes
  `rrnp:` (multipart), `rrncert:`, `rrnspend:`, `rrnrecovery:`, `rrnrecover-req:/resp:`.
- Station: `[network] role = writer|replica` (ADR-0020 §7); writer never pulls; replica
  never admits; peer port methods `peer_handshake`, `log_tail`, `log_range` (line-JSON,
  same envelope as the operator RPC); `DtnSyncer` (generic over FrameTransport, clock-
  injected) + `DtnLoop` (station-originated push, `dtn_pushes` table, receipt
  correlation, binding directory); `ReticulumTransport` over the Python LXMF adapter
  (DIRECT delivery only; PROPAGATED + stamps deferred from T2.6.2); SMS relay; `rrn paper`;
  `rrn wallet` (ADR-0028); `DtnStore` (seen heads, forks, receipts, deliveries),
  `PushStore`; migrations are named (`outbox_entries`, `dtn_station_state`,
  `receipt_deliveries`, `dtn_pushes`, `wallet_meta` is the latest).
- Mobile FFI (`rrn-mobile-ffi`): crypto/identity, sealed envelopes, DTN
  (`outbox_next_entry`, `bundle_assemble/parse`, `receipt_parse`), certs
  (`certificate_request_sign`, `certificate_parse`, `proposal_sign_with_certificate`,
  `offline_spend_verify`), recovery ceremony. Mobile app (`../mobile`) is online-only;
  screens: Home/Send/Receive/History/Marketplace/Listings/Inquiries/Contracts/Governance/
  Disputes/Vouch/Standing/Community/Settings/recovery.

## 1. Names

| Concept | Name (code) | Type |
|---|---|---|
| Community federation identity | `CommunityId` | `Hash` = genesis charter hash (`founder_charter_hash`). Display: `rrnc1` bech32m over the 32 bytes (HRP `rrnc`), full or 12-char prefix |
| Treaty identity | `TreatyId` | `Hash` = blake3(canonical `Treaty`) |
| Community station key | "the community's **writer key**" | `Address` (PublicKey) |
| Partner | "treaty partner" / "partner station" | — |
| Home | "home community/station" of a member = the community whose log holds their vouches | — |
| Foreign | "foreign member" / "foreign record" = signed by a key that is not a member of this community and not this writer | — |
| Federation outbox | the station's per-partner outbox chain (author = writer key) | reuses `OutboxEntry` |
| Federation ingest | routing of a bundle whose outbox author is a partner writer key | — |
| Treaty position | signed integer centicommons, per `TreatyId`, on each log; positive = this community has exported credit (its members paid partner members) more than imported | `i64` |
| Checkpoint | station-signed commitment to own log tail | record |
| Conductor | a person carrying federation bundles between communities; needs no trust | role |
| Forum | the neutral third community named to arbitrate | `CommunityId` |

New crate: **`rrn-federation`** (after `rrn-dispute`, before `rrn-station`): treaty
records/state machine, community profiles, directory, federation outbox assembly/ingest
rules, cross-community credit state machine, recognition verification, arbitration
records. Layering: `rrn-crypto → rrn-storage → rrn-identity → rrn-ledger →
{rrn-reputation, rrn-governance, rrn-marketplace} → rrn-dispute → rrn-federation →
rrn-station / rrn-cli`. Tier 3/4 oracle records live in `rrn-ledger` (new `oracle` module).
Tribunal lives in `rrn-dispute`. Succession lives in `rrn-governance` + `rrn-storage`
(lineage) + `rrn-station`. Matching lives in `rrn-marketplace` (new `matching` module),
reading federation caches through a trait so `rrn-marketplace` gains no `rrn-federation` dep.

## 2. Record catalogue (kind → signer → fields). All canonical dCBOR, ADR-0002.

Optional fields are OMITTED when absent (ADR-0010 discipline). Every kind gets a fixture.

### 2.1 Federation substrate (ADR-0029) — `rrn.fed.*`
- `rrn.fed.profile` — writer-signed. `{ community: CommunityId, community_id: String
  (display name from charter), charter_hash: Hash (current), charter_version: u32,
  writer: Address, successor?: Address, founded_at: i64 (genesis charter created_at),
  established_members: u32, production: [category], needs: [category], open_to_treaties:
  bool, active_treaties: [TreatyId], bindings: [SignedBinding bytes] (transport
  reachability, may be empty), issued_at: i64 }`. Own profile is a LOG record (republished
  on change, latest admitted wins). Foreign profiles live in the `federation_directory`
  cache table (NOT on our log), keyed by `community`, latest `issued_at` wins, signature
  verified against `writer` — TOFU on first sight, pinned thereafter; a profile whose
  `writer` differs from the pinned one is accepted only via ADR-0035 succession evidence.
- `rrn.fed.checkpoint` — writer-signed. `{ community: CommunityId, seq: u64, content_hash:
  Hash, issued_at: i64 }`. NOT a log record on the issuer's own log (it would be
  self-referential); it travels in every federation bundle and is stored per partner in
  `federation_checkpoints`. Two writer-signed checkpoints with the same `seq` and
  different `content_hash`, or a later-`issued_at` checkpoint with a lower `seq`, are
  **provable partner rollback** — evidence for an automatic treaty suspension (ADR-0030).
- `rrn.fed.hello` — writer-signed, TCP handshake only. `{ community, writer, nonce: [u8;32],
  peer_nonce?: [u8;32], profile_hash: Hash, sent_at }`. Mutual: each side signs the
  other's nonce. Over Reticulum/paper the signed outbox entries ARE the authentication.
- Federation outbox: `OutboxEntry` with `author = our writer address`, one chain per
  partner (`federation_outbox` rows: `partner: CommunityId, position, entry_hash,
  envelope, acked`). Records it carries: our writer-signed fed records, and our members'
  records addressed to the partner (see 2.3, 2.4, 2.6). Partner ingests via the
  EXISTING bundle-ingest path; the router detects `author ∈ partner writer keys` (from
  active treaties, or from the directory for pre-treaty records: profile, treaty
  acceptance, hello) and dispatches to federation ingest. Fork in a partner's federation
  outbox = partner equivocation → automatic suspension evidence.
- Payload kinds (tag bytes) added: `0x03` PortableReputationHistory (evidence, not a
  record), `0x04` Artifact blob (ADR-0033), `0x05` Profile (bare signed profile for
  announce/paper). `PaperKind::Profile 'p'`, `PaperKind::History 'h'`, `PaperKind::Artifact 'a'`.
- Conductor: carries `PaperKind::Bundle` sheets whose entries are a federation outbox
  run, plus `PaperKind::Profile` as a letter of introduction. No new trust.

### 2.2 Treaties (ADR-0030)
- `Treaty` (payload, not itself a log record): `{ version: u32 (1), parties: [CommunityId;2]
  sorted ascending by bytes, depth: "trade" | "recognition", credit_limit_centi: i64 (> 0),
  prepare_ttl_secs: i64, settlement_window_secs: i64, listing_visibility: bool,
  forum?: CommunityId, previous_treaty?: TreatyId, proposed_by: CommunityId, created_at }`.
  `TreatyId = blake3(canonical(Treaty))`.
- `ProposalKind::Treaty { treaty: Treaty }` — governance proposal, runs at the
  **charter-amendment bar** (`amendment_rules`), non-immediate, normal implementation delay.
- `ProposalKind::TreatySuspend { treaty: TreatyId, reason: String }` — statute bar.
- `ProposalKind::TreatyTerminate { treaty: TreatyId }` — charter-amendment bar.
- `rrn.fed.treaty_acceptance` — writer-signed on passage. `{ treaty: Treaty, treaty_id:
  TreatyId, community: CommunityId, proposal_id: Hash, tally: { yes: u32, no: u32,
  abstain: u32, electorate: u32 }, charter_hash: Hash, accepted_at: i64 }`. Appended to
  OWN log at implementation; carried to the partner; partner admits it (foreign record).
- `rrn.fed.treaty_suspension` — writer-signed. `{ treaty_id, community, reason:
  "governance" | "partner-fork" | "partner-rollback" | "charter-reroot" | "expired-checkpoint",
  proposal_id?: Hash, evidence?: [bytes], suspended_at }`.
- `rrn.fed.treaty_resumption` — writer-signed. `{ treaty_id, community, proposal_id, resumed_at }` (statute bar).
- `rrn.fed.treaty_termination` — writer-signed. `{ treaty_id, community, proposal_id, terminated_at }`.
- Treaty state (derived per log): `Proposed` (our acceptance only) → `Active` (both
  acceptances admitted here) → `Suspended` (either side's suspension) → `Active` (both
  sides' resumptions after a governance suspension; NEVER auto-resume from evidence
  suspensions without a resumption record from the *injured* side) → `Terminated`
  (either side's termination; final). Position freezes on Suspended/Terminated; no netting
  mechanism in Phase 3 (documented residual).
- Lineage rule: partner `charter_hash` must chain (via `previous_hash`) to the
  `charter_hash` in their acceptance; a profile whose charter has no lineage to it =
  re-root → automatic `Suspended("charter-reroot")` pending a new treaty.

### 2.3 Cross-community credit (ADR-0031)
- `TransactionProposal` gains additive `receiver_community?: CommunityId` (present ⇒
  cross-community; omitted ⇒ unchanged bytes for every existing proposal). Sender is
  always a HOME member of the admitting station's community (the "paying side" = home =
  authoritative). Amount sign convention unchanged; negative (payment request) across
  communities is REFUSED in Phase 3 (slug `fed-request-unsupported`).
- `rrn.fed.prepare` — home writer-signed. `{ tx_id, treaty_id, sender_community,
  receiver_community, amount_centi, expires_at: i64 (= admission + prepare_ttl_secs,
  station-attested), prepared_at }`.
- `rrn.fed.refuse` — receiver writer-signed. `{ tx_id, treaty_id, reason: slug, refused_at }`.
- `rrn.fed.commit` — writer-signed by BOTH sides in turn. `{ tx_id, treaty_id, community,
  committed_at }`. Receiver side's commit is *provisional* (means: confirmation admitted,
  my rules passed); home side's commit is *final*.
- `rrn.fed.abort` — home writer-signed. `{ tx_id, treaty_id, reason: "expired" |
  "refused" | "cancelled" | "dispute-upheld" | "witness-quorum" | "validation-failed", aborted_at }`.
- `rrn.fed.settlement` — writer-signed, per log. `{ tx_id, treaty_id, member: Address,
  counterparty_community: CommunityId, amount_centi (> 0), direction: "export" |
  "import", settled_at }`. Replay: `export` ⇒ member −amount, position(treaty) +amount;
  `import` ⇒ member +amount, position(treaty) −amount.
- Flow: A@X proposes → X checks (treaty Active, depth ≥ trade, A's debt floor incl. this
  debit, |position_X + pending_exports + amount| ≤ credit_limit) → X admits proposal +
  prepare atomically (LogBatch) → carried to Y → Y admits proposal+prepare as foreign
  (checks treaty Active, B is home member, −(position_Y) + pending_imports + amount ≤
  limit, tier rules for B) or emits `refuse` → B confirms on Y → Y admits confirmation +
  provisional commit (LogBatch) → carried to X → X admits confirmation + commit (final) →
  X's settlement window (from X's admission of the confirmation) → X `settlement(export)`
  → carried to Y → Y admits X's commit (if not yet) and its own window runs from Y's
  admission of X's **commit** → Y `settlement(import)`. Y never settles before X's final
  commit is on Y's log. Expiry: X's prepare `expires_at` judged by X's clock; if X admits
  no confirmation by then it appends `abort(expired)`; Y on admitting an abort cancels
  (nothing moved). Disputes: raised on the receiver's or home's log within the home
  settlement window; the home log's outcome governs; cross-community disputes go to
  the forum (ADR-0034) when either party escalates.
- Treaty position = Σ export settlements − Σ import settlements ± nothing else;
  "pending exposure" = Σ prepared-not-settled-not-aborted amounts, counted at the limit
  check only.

### 2.4 Recognition & cross-community marketplace (ADR-0032)
- Evidence, not records: `PortableReputationHistory` (payload 0x03) requested via
  `rrn.fed.history_request` (writer-signed `{ subject: Address, requested_by: CommunityId,
  nonce, requested_at }`) and answered by the subject's home writer with the export;
  verifier requires `signed_root.signer == partner writer key` (lineage-aware), replays
  with a `ScoringContext` pinned to that key, caches `{ subject, home: CommunityId,
  profile, computed_at, root_hash }` in `foreign_standing`. Stale after 30 days.
- Recognized standing is used ONLY for: listing `requirements.min_reputation` /
  `federation_only` gates on foreign inquirers/payers, display with provenance, and the
  ADR-0033 Tier-4 validator choice. It NEVER enters this community's electorate, jury
  pools, tribunal, or its own members' scores. No cross-community vouch record exists;
  foreign vouches count only inside the foreign replay.
- Marketplace crossing (Trade depth): listings with `federation_visible = true` and needs
  are carried in the federation outbox as-is (member-signed records); partner stores them
  in `foreign_listings` / `foreign_needs` caches (NOT its log), searchable with provenance.
  Inquiries across the boundary: `inquiry_opened/message/closed` records carried both
  ways; admitted to the log of the LISTING's home only; the inquirer's home keeps a cache.
  Payment for a foreign listing = ADR-0031 proposal with `listing_id` + `receiver_community`.
  Service contracts: home-only in Phase 3 (refused across the boundary).

### 2.5 Oracle Tiers 3 and 4 (ADR-0033) — `rrn.oracle.*`, in `rrn-ledger::oracle`
- `rrn.oracle.artifact` — member-signed (either party). `{ tx_id, blob_hash: Hash (blake3
  of bytes), media_type: String, size: u64 (≤ 262_144), caption: String (≤ 280),
  submitted_at }`. Blob = payload 0x04, stored in `artifact_blobs` (station-local, bounded,
  content-addressed; never on the log).
- `rrn.oracle.witness` — member-signed. `{ tx_id, witness: Address, statement: String
  (≤ 500), artifacts: [Hash], witnessed_at }`. Witness must be established, not a party,
  not a voucher of a party (`vouchers_of_until` at the proposal's admission seq); stake =
  the Tier-2 stake formula applied to the witness (derived gate).
- Tier 3 rule: a Tier-3 `Confirmed` transaction settles only if ≥ 3 distinct valid
  witness records are admitted before its settlement window ends (default
  `tier3_window_seconds = 7 d`); otherwise `Cancelled(CancelReason::WitnessQuorumNotMet)`.
  ≥ 1 artifact required. Disputes on Tier 3 go to the tribunal (ADR-0034).
- `ProposalKind::TransactionApproval { tx_id: Hash, amount_centi, parties }` — statute bar.
- `rrn.fed.validation` — validator writer-signed. `{ tx_id, home_community, validator:
  CommunityId, verdict: "valid" | "invalid", reason?, validated_at }`. Validator = a
  Recognition-depth partner named in the proposal's additive `validator_community?` field.
- Tier 4 rule: Tier 3 rule + a passed `TransactionApproval` implemented + a `valid`
  validation admitted, all before the window ends (default `tier4_window_seconds =
  statute deliberation + implementation delay + 7 d, computed from the charter at
  admission`); else cancelled (`ApprovalNotMet` / `ValidationNotMet`).
- Reputation input (ADR-0009 revision, locked here): a witness record on a transaction
  later voided by an upheld tribunal/arbitration verdict is an inaccurate attestation
  (attestation_accuracy); a witness on a settled one is accurate. Nothing else changes.

### 2.6 Tribunal and arbitration (ADR-0034)
- Tribunal (Layer 3, `rrn-dispute::tribunal`): `TRIBUNAL_SIZE = 7`; seats = 6 by
  `draw_sequence` + 1 reserved for the highest-standing eligible member not drawn
  (ties by address bytes); seed = `hash("rrn.dispute.tribunal" ‖ case_id ‖ admission seq
  of the opening record ‖ dispute_anchor)`; `dispute_anchor()` becomes the `CommunityId`.
  Records: `rrn.dispute.tribunal_request { case: CaseRef, requester, basis: "tier3" |
  "appeal", requested_at }` member-signed; `rrn.dispute.tribunal_ballot { case, juror,
  decision: uphold|reject, reasoning: String (≥ 200 chars, ≤ 4000), voted_at }`
  member-signed; station-signed `rrn.dispute.tribunal_verdict { case, outcome, ballots:
  [Hash], reasoning_digest, decided_at }`. Majority of 7 (≥ 4); window
  `tribunal_window_secs = 21 d`; juror response 5 d, no-show redraw; fail-open.
  `CaseRef = { kind: "tx" | "equivocation" | "tribunal", id: Hash }`.
  Precedent: `precedents` cache table indexed by category/outcome from verdict reasoning;
  read RPC `dispute_precedents`. Tier-3+ disputes open directly at the tribunal; Layer-2
  jury verdicts may be appealed to the tribunal (replaces the electorate-vote appeal for
  Tier ≥ 3; Tier 1–2 appeal path unchanged).
- Arbitration (Layer 4, `rrn-federation::arbitration`): forum = `treaty.forum` (must have
  an Active Recognition treaty with BOTH parties' communities at request admission);
  records `rrn.fed.arbitration_request { case: CaseRef, tx_id?, requester, home:
  CommunityId, counterparty_community, forum, basis: "cross-community" | "appeal-own-community",
  requested_at }` member-signed, carried by the home writer; forum writer admits it and
  appends `rrn.fed.arbitration_opened { request_hash, panel_seed_seq, opened_at }`; panel
  = 3 from the FORUM's own established pool by ADR-0014 sortition seeded on the forum's
  admission seq; ballots `rrn.fed.arbitration_ballot { request_hash, juror, decision,
  reasoning }` member-signed (forum members); forum writer signs
  `rrn.fed.arbitration_verdict { request_hash, outcome: uphold|reject, ballots, decided_at }`;
  carried to both homes; each home admits and enacts (void via `abort(dispute-upheld)`
  before settlement, or record-only if already settled — no clawback; residual). Window
  `arbitration_window_secs = 30 d` on the forum's clock; fail-open (status quo). Appeal-
  own-community basis: a member appeals a tribunal verdict of their own community; the
  forum's `uphold` lifts that verdict's reputation effects only (record-only enactment).

### 2.7 Writer succession (ADR-0035) — `rrn.gov.succession*`
- `ProposalKind::Successor { station: Address }` — statute bar; on implementation the
  station appends `rrn.gov.successor_designated { successor, proposal_id, designated_at }`
  and republishes its profile with `successor`. The successor must be a running
  `[network] role = replica` pulling from this writer.
- `rrn.gov.succession_activation` — member-signed. `{ community, successor, last_seq,
  last_hash, signer, reason, signed_at }`. Threshold `ceil(2N/3)` of the electorate pinned
  at `last_seq` (reuse ADR-0023/0027 counting: first crossing, 7-day TTL, `chain_decision`
  semantics replaced by "no succession admitted after `last_seq`"). Admitted on the
  SUCCESSOR's copy (the successor's first admissions). On the crossing the successor
  appends, atomically, `rrn.gov.succession { previous_writer, new_writer, at_seq, at_hash,
  activation_hashes: [Hash], succeeded_at }` signed by the NEW writer key.
- Writer lineage (`rrn-storage::lineage`): `writer_at(seq)` derived from a root key +
  the ordered succession records; every station-signed reader pins to `writer_at(seq)`
  instead of the runtime key. Root key: `[network] writer_key = rrn1…` on replicas
  (REQUIRED once this lands; a writer uses its own key). Closes the ADR-0020 §7 residual.
- Old writer: on startup a writer that finds a `succession` record naming another
  `new_writer` on its own chain refuses to run as writer (`station demote` converts it to
  a replica of the successor). Records the old writer appended after `at_seq` are
  orphaned; members' outboxes re-deliver them to the successor (idempotent ingest).
- Devices: the phone/`rrn wallet` pin the writer key at pairing; a succession requires
  re-pairing (SAS) with the successor — a human step, documented. Partners: accept a
  `succession` from a key equal to the `successor` in the last pinned profile; otherwise
  treaty `Suspended("writer-unverified")` until a governance resumption.

### 2.8 Predictive matching (ADR-0036) — `rrn-marketplace::matching`
- Inputs: local listings/needs from the log + `foreign_listings`/`foreign_needs` caches
  through a `MatchingSource` trait. Period = calendar month (UTC). For each (community,
  category, month): `supply` = Σ listing capacity announced, `demand` = Σ need quantity.
  Projection for next month = same month last year if present else trailing 3-month mean.
  Match = (supplier community, demander community, category) with projected supply > 0
  and projected demand > 0 and an Active treaty (depth ≥ trade) between them or same
  community. Score = `treaty_depth_weight (recognition 1.0 / trade 0.7 / same 1.0) ×
  standing_factor (mean composite of providers, /5) × history_factor (1 + settled trades
  between the two communities in that category, log2, capped 3)`. Output
  `MatchSuggestion { supplier_community, demander_community, category, period, projected_supply,
  projected_demand, score, evidence: [record hashes] }`. Pure function of inputs; cache
  table `match_suggestions`; RPC `marketplace_forecast`; `rrn marketplace forecast`.
  Never signed, never logged.

## 3. Cross-cutting invariants (every ADR restates the ones it touches)

1. One log, one writer per community (ADR-0020). Federation adds NO writer to any log; a
   foreign record is admitted by THIS writer, in arrival order, after verification.
2. Every foreign record on our log is (a) signed by its author, (b) carried in a partner
   writer's federation outbox entry (so the partner attests carriage and its chain proves
   suppression/equivocation), (c) admitted only if the partner writer key matches the
   treaty/directory pin at that position (lineage-aware), (d) routed through the same
   front doors as home records where a home rule applies.
3. Time: each station judges every window by its OWN admission clock (ADR-0022 extension).
   Partner-signed instants (`prepared_at`, `expires_at` in a prepare, `issued_at`) are
   testimony for display and for the *partner's* own accounting, never inputs to ours.
   Where two logs must agree on an outcome, the HOME log (the paying side / the case's
   opening side / the forum for arbitration) is authoritative and the other mirrors it.
4. Floor invariant: no admission sequence lands a member below the debt floor; a
   cross-community debit counts as a pending signed debit from proposal admission.
   Position invariant: no admission sequence lands |position(treaty)| + pending exposure
   above `credit_limit_centi` on EITHER log.
5. Transports are dumb carriers (ADR-0013). Reticulum, TCP, SMS, paper carry the same bytes.
6. Every new kind: distinct discriminator, dCBOR fixture under the crate's `tests/fixtures/`,
   threat-model STRIDE section, mobile handoff note if a device signs or verifies it.
7. Derived state is a cache. Directory, foreign listings, foreign standing, precedents,
   match suggestions, checkpoints-of-partners are caches or local evidence stores, never
   log records of this community, and are documented as such.
8. Amounts are integer centicommons. No floats in signed payloads (matching scores are
   never signed).
9. Nothing here touches `rrn-crypto`'s dependency set or adds `unsafe`.

## 4. Numbering and titles

| ADR | Title |
|---|---|
| 0029 | Federation identity, community profiles, and the federation carriage protocol |
| 0030 | Treaties: ratification, depth, lifecycle, and suspension |
| 0031 | Cross-community credit: treaty accounts and the prepare/commit protocol |
| 0032 | Recognition: portable standing across communities and the cross-community marketplace |
| 0033 | Oracle Tiers 3 and 4: artifact evidence, witnesses, and cross-community validation |
| 0034 | The community tribunal and federation arbitration |
| 0035 | Writer succession and lineage-aware signer pinning |
| 0036 | Predictive matching, version 0 |

Status line for every draft: `Proposed` + `Date: 2026-09-23` + a blockquote
"Human-review checkpoint: drafted by Fable 5.1 for maintainer ratification before any
Phase 3 implementation ticket is written. Maintainer decisions it encodes are marked
**(maintainer decision, 2026-09-23)**."

## 5. Names added during reconciliation (2026-09-23, after the eight drafts)

- `rrn.fed.charter_lineage { community, charters: [bytes], issued_at }` — writer-signed,
  carried when `charter_hash` changes and on treaty acceptance; directory cache, never our log.
- `ProposalKind::TreatyResume { treaty: TreatyId }` (statute bar) + `rrn.fed.treaty_resumption`.
- Treaty evidence suspension reasons: `partner-fork | partner-rollback | charter-reroot |
  expired-checkpoint | writer-unverified` (the last lifted only by the suspending side's
  `TreatyResume`). `expired-checkpoint` judged on OUR `received_at` (`checkpoint_ttl_secs`, 90 d).
- `rrn.fed.abort.reason` = `expired | refused | cancelled | dispute-upheld | witness-quorum |
  artifact-required | approval-not-met | validation-failed`.
- `CancelReason` adds five: `FedAborted` (ADR-0031), `ArtifactRequired`, `WitnessQuorumNotMet`,
  `ApprovalNotMet`, `ValidationNotMet` (ADR-0033).
- **Home member** = anchored on that log (`is_anchored_bounded` at the relevant position) or a
  genesis founder. Unanchored addresses never cross the boundary.
- Cross-community Tier 3/4 window (home clock) = `max(treaty.settlement_window_secs, tier window)`;
  Tier 4 window W4 is charter-derived (statute deliberation + implementation delay) +
  `tier4_extra_seconds` (7 d); `tier3_window_seconds` = 7 d. `MAX_SERVICEABLE_TIER = 4`,
  `TIER_4_FLOOR_CENTI = 50_000` (`TIER_3_FLOOR_CENTI = 5_000` already exists).
- Arbitration supersession: an admitted `arbitration_request` supersedes any home panel for
  that `CaseRef` (derived terminal `Superseded`, record-only); a request against an already
  terminal home ruling is admissible only with basis `appeal`. Home freeze waits
  `arbitration_wait_secs` (45 d, home clock); forum window `arbitration_window_secs` (30 d).
- `rrn.dispute.tribunal_verdict_lifted` (station-signed, on the home log, from an arbitration
  `uphold` with basis `appeal-own-community`); `rrn.gov.succession_refused`,
  `rrn.gov.succession_activation_admitted { activation_hash, admitted_at }`.
- `rrn-storage::lineage::WriterLineage { writer_at(seq) -> PublicKey }` built from a root key
  (`[network] writer_key` on replicas; own key on a writer; the pinned profile writer on a
  partner) + ordered `rrn.gov.succession` records.
- `rrn_reputation::portability::verify_history_from(history, &WriterLineage)`,
  `HistoryError::WrongSigner`; config `foreign_standing_ttl_secs` (30 d),
  `history_refresh_min_secs`, `foreign_listings_max`.
- `federation_outbox` rows carry `acked_at?` (set from the partner's receipt).
- One refusal-slug registry lives in ADR-0029 §4 (full list in scratchpad `reconcile.md` A9).
- `dispute_anchor()` = `CommunityId` when a genesis charter exists, else empty (charterless
  stations cannot federate).
- Validator missing-blob rule: request re-carriage once (`artifact-unavailable` is a request),
  answer `invalid` only after `artifact_recarriage_secs` (7 d) on its own clock.
- `TreatyDepth` for matching = ADR-0030 depth plus a matching-local `Same` sentinel.

## 6. Names added by the ratification review (Fable 5.1, 2026-09-23) — see reconcile-2.md

- `rrn.fed.partner_pin { community, writer, profile_hash, pinned_at }` — station-signed on OUR
  log at first pin and at each accepted partner succession (same LogBatch as the admitted
  foreign `rrn.gov.succession`); the partner-side `WriterLineage` is derived from these on
  replay, never from the directory cache.
- Every writer-signed `rrn.fed.*` record carries `home_seq: u64` (issuer's own log seq,
  appended in the same LogBatch); receivers pin to `writer_at(home_seq)`.
- Checkpoint rollback proof is structural: higher federation-outbox position with lower
  `seq`; `issued_at` display only. Profiles carry monotone `profile_seq`; highest wins.
- Treaty state adds `PartnerAccepted`. Succession routing carve-out: entry authored by the
  pinned `successor`, position 0 of a fresh chain, carrying exactly one `rrn.gov.succession`.
- Receiver's `rrn.fed.settlement{import}` is appended on admission of the home's
  `settlement{export}` (terminal record) — never on a window from the commit; a late home
  outcome after the receiver's provisional commit is honored unconditionally.
- Tier 1–2 home final commit is appended in the LogBatch that admits the confirmation.
- `rrn.fed.settlement` scores for `member` exactly as `rrn.tx.settlement` (ADR-0009 input).
- `rrn.oracle.validation_attest { tx_id, home_community, attestor, checked: { witness_history_roots,
  artifact_blobs }, verdict, attested_at }` — ≥ 2 established validator-community members;
  `rrn.fed.validation` embeds them; the writer only carries.
- Tier ≥ 3 gate applies on every transition into `Settled`.
- `rrn.dispute.tribunal_opened { request_hash, seq, opened_at }` station-signed, atomic with
  the request; everything tribunal pins to it. `dispute_anchor()` = CommunityId only for
  cases anchored at/after the log's first own `rrn.fed.profile`.
- Succession eligibility/N evaluated at `(at_seq, admitted_at)` from
  `rrn.gov.succession_activation_admitted`. A profile changing `successor` is held until
  `rrn federation confirm-successor` (operator, out of band).
- Layering: `CommunityId`/`TreatyId` newtypes over `Hash` in `rrn-storage`; `Treaty` payload +
  `ProposalKind::Treaty` in `rrn-governance`; `WriterLineage` + the `rrn.gov.succession` record
  type in `rrn-storage::lineage`; `rrn-federation` owns the treaty state machine and `rrn.fed.*`.
- `foreign_standing` PK `(subject, home)`; `min_reputation_centi = round_half_up(×100)`.
