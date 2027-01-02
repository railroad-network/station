//! The station core: the one place that touches the database.
//!
//! [`rrn_storage::db::Database`] is `!Sync` — a single-writer model — so rather
//! than wrap it in locks we give it a single owner thread and funnel every
//! operation to it as a [`Command`]. The Unix-socket server, the gossip tasks,
//! and the settlement timer are all *clients* of the core: they build a command,
//! hand it a [`oneshot`] reply channel, and `await` the answer. This both
//! satisfies the storage contract and serializes all log appends through one
//! place, which is exactly what an append-only log wants.
//!
//! The core runs on a dedicated OS thread (the DB calls are blocking SQLite),
//! receiving commands over a [`std::sync::mpsc`] channel and replying over Tokio
//! oneshots — which can be fulfilled from any thread.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ops::ControlFlow;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::mpsc;
use std::sync::Arc;

use anyhow::Context as _;
use tokio::sync::{oneshot, watch};

use rrn_crypto::keypair::Keypair;
use rrn_crypto::serialize::{checked_from_data, from_canonical_bytes, to_canonical_bytes};
use rrn_dispute::case::Case;
use rrn_dispute::docket::Docket;
use rrn_dispute::equivocation::{
    append_equivocation_ballot, append_equivocation_reseat, case_for_record,
    equivocation_case_status, equivocation_cases, resolve_equivocation, EquivCase, EquivCaseStatus,
    EquivResolution, EquivocationBallot, EquivocationReseat, SignedEquivocationBallot,
    SignedEquivocationReseat,
};
use rrn_dispute::escalation::{
    EscalationBallot, EscalationReason, EscalationRecord, SignedEscalation, SignedEscalationBallot,
};
use rrn_dispute::resolution::{
    append_escalation_ballot, append_verdict, find_disputed, open_escalation, resolve, Resolution,
};
use rrn_dispute::verdict::{JurorVerdict, SignedVerdict};
use rrn_dispute::DisputeParams;
use rrn_governance::charter::{
    create_charter, founder_charter, latest_charter, root_founder_charter, store_charter_in,
    store_pending_charter_in, CharterParams, SignedCharter,
};
use rrn_governance::derive::ConcludedMemo;
use rrn_governance::emergency::{self, EmergencyCosign, EmergencyDeclaration, EmergencyLapse};
use rrn_governance::proposal::{
    append_cosign, append_proposal, Proposal, ProposalCosign, ProposalId, ProposalKind,
};
use rrn_governance::tally::effective_charter;
use rrn_governance::vote::{append_vote, Vote, VoteChoice};
use rrn_identity::address::Address;
use rrn_identity::recovery::flow::{reconstruct_wallet, RecoveryPackage};
use rrn_identity::recovery::shamir::{RawShard, ShardIndex};
use rrn_identity::vouch::{
    append_vouch, check_issued_at, create_vouch_at, SignedVouch, VouchAppendError,
};
use rrn_identity::wallet::WalletContents;
use rrn_ledger::cache::ledger;
use rrn_ledger::contract::{ContractCharge, ContractRef, CONTRACT_CHARGE_KIND};
use rrn_ledger::dispute::{DisputeRecord, DisputeResponse, SignedDispute, SignedDisputeResponse};
use rrn_ledger::engine::{Engine, CLOCK_SKEW_TOLERANCE_SECS};
use rrn_ledger::enrollment::{sign_enrollment, EnrollmentAction, EnrollmentBasis};
use rrn_ledger::escrow::{
    CertBreach, CertificateReturn, CertificateStatus, EquivocationBasis, EquivocationId,
    EquivocationRecord, EvidenceItem,
};
use rrn_ledger::settlement::{SettlementConfig, Settler};
use rrn_ledger::state::{LedgerSnapshot, TransactionState};
use rrn_ledger::transaction::{
    ListingRef, SignedConfirmation, SignedProposal, TransactionConfirmation, TransactionId,
    TransactionProposal,
};
use rrn_marketplace::contract::{
    all_contract_records, append_service_contract, check_contract_termination,
    check_service_contract, ContractId, ContractRecords, ContractState, ContractTermination,
    ContractTerms, EndReason, ServiceContract, TerminatedBy,
};
use rrn_marketplace::lifecycle::{
    append_listing_closed, append_stock_consumed, touched_listing, CloseReason, ListingClosed,
    ListingState, StockConsumed,
};
use rrn_marketplace::listing::{Listing, ListingId, Surface};
use rrn_marketplace::search::{SearchIndex, SearchQuery};
use rrn_reason::HasReason;
use rrn_reputation::context::ScoringContext;
use rrn_reputation::model::public_composite;
use rrn_reputation::staking::composite_to_centi;
use rrn_storage::db::Database;
use rrn_storage::dtn::{
    DeliveryKey, DtnStore, NoteOutcome, PendingReceipt, PushStore, StoredReceipt,
};
use rrn_storage::log::{AppendLog, StoredPayload};

use rrn_protocol::airtime::Priority;
use rrn_protocol::binding::{self, TransportBinding};
use rrn_protocol::bundle::Bundle;
use rrn_protocol::delivery::{DeliveryError, SealedAnswer, SealedDelivery};
use rrn_protocol::outbox;
use rrn_protocol::receipt::{
    self, DeliveryReceipt, Disposition, Outcome, RefusalReason, SignedReceipt,
};
use rrn_protocol::transport::Endpoint;

use crate::dtn_loop::{DtnOutbound, PushToSend};
use crate::enrollment_view::{ended, ending_preview, Ending};

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::signed::SignedPayload;

use rrn_identity::sealed::{self, SealedBox, TRANSPORT_CONTEXT};

use crate::clock::Clock;
use crate::contract_view;
use crate::dispute_view;
use crate::events::{self, EventPage};
use crate::gossip::WireEntry;
use crate::governance_view;
use crate::inquiry_view;
use crate::limits::{
    Account, MemberRecord, WriteAllowance, WriteLimits, MAX_MEMBER_RECORD_BYTES,
    RECORD_OVERHEAD_BYTES,
};
use crate::marketplace_view;
use crate::paired::PairedMobiles;
use crate::pairing::{
    self, PairError, PairFinish, PairFinished, PairOffer, PairStart, PendingPair, PendingStage,
};
use crate::reason::StationReason;
use crate::refusal::{is_station_fault, Refusal};
use crate::reputation_view;
use crate::rpc_client::{MAX_LOG_RANGE_ENTRIES, MAX_LOG_RANGE_PAGE_BYTES};
use crate::rpc_envelope::{self, ChannelError, ReplyBinding, RequestEnvelope, ResponseEnvelope};
use crate::transaction_view;
use crate::vouch_view;
use crate::{history, rpc};

/// Community identifier stamped on Phase 0 vouches (a placeholder until real
/// community ids arrive in Phase 1).
const VOUCH_COMMUNITY: &str = "rrn-phase0";

/// The refusal both live vouch doors give a vouch whose `issued_at` is outside
/// the clock-skew tolerance of the station clock (ADR-0038 §9).
const VOUCH_ISSUED_AT_REFUSAL: &str =
    "the vouch's issued_at must be within 5 minutes of the station clock";
// The refusal text names the tolerance; keep the two in step.
const _: () = assert!(CLOCK_SKEW_TOLERANCE_SECS == 5 * 60);

/// How long a proposal stays valid before it auto-expires, in seconds.
const PROPOSAL_TTL_SECS: i64 = 24 * 3600;

/// Bytes of secret data in a raw Shamir shard (the ed25519 seed length). The
/// shamir crate keeps its `SECRET_LEN` private; this mirrors it for the
/// file-format check in [`read_raw_shard`].
const SHARD_DATA_LEN: usize = 32;

/// A unit of work for the core thread. Each carries its own typed reply channel.
pub enum Command {
    /// A public RPC call (the methods the `rrn` CLI invokes).
    Call {
        /// The decoded request envelope.
        request: rpc::Request,
        /// Where to send the `result`-or-`error` payload.
        reply: oneshot::Sender<Result<serde_json::Value, rpc::RpcError>>,
    },
    /// Run a settlement sweep at the core's current clock time; reply with the
    /// number of transactions settled.
    Sweep {
        /// Count of settled transactions.
        reply: oneshot::Sender<usize>,
    },
    /// Refresh every known identity's reputation snapshot at the core's current
    /// clock time; reply with the number of identities refreshed.
    RefreshReputation {
        /// Count of identities refreshed.
        reply: oneshot::Sender<usize>,
    },
    /// Close every listing whose `expires_at` has passed with a station-signed
    /// [`ListingClosed`]; reply with the number closed.
    ExpireListings {
        /// Count of listings closed.
        reply: oneshot::Sender<usize>,
    },
    /// Close every inquiry gone quiet past [`INQUIRY_TTL_SECS`](rrn_marketplace::inquiry::INQUIRY_TTL_SECS)
    /// with a station-signed `InquiryClosed { Expired }`; reply with the number
    /// closed.
    ExpireInquiries {
        /// Count of inquiries closed.
        reply: oneshot::Sender<usize>,
    },
    /// Charge every service contract's periods that have fallen due with a
    /// station-signed [`ContractCharge`], plus the early-termination penalty of a
    /// contract whose notice window has closed; reply with the number of charge
    /// records appended.
    ChargeContracts {
        /// Count of charge records appended.
        reply: oneshot::Sender<usize>,
    },
    /// Put every passed proposal whose implementation delay has run into force with
    /// a station-signed `ProposalImplemented`; reply with the number enacted.
    EnactGovernance {
        /// Count of proposals enacted.
        reply: oneshot::Sender<usize>,
    },
    /// Resolve every disputed transaction whose jury has reached a majority, and
    /// lapse (settle as confirmed) any whose window has closed unresolved; reply
    /// with the number of disputes given a terminal outcome.
    ResolveDisputes {
        /// Count of disputes resolved (upheld, rejected, or lapsed) this pass.
        reply: oneshot::Sender<usize>,
    },
    /// Prune DTN receipt-delivery rows past their retention (ADR-0020 §3);
    /// reply with the number removed.
    PruneReceipts {
        /// Count of delivery rows pruned this pass.
        reply: oneshot::Sender<usize>,
    },
    /// Report this station's own address and current log tail seq (for the peer
    /// handshake).
    Handshake {
        /// `(our_address, log_tail_seq)`.
        reply: oneshot::Sender<(String, u64)>,
    },
    /// The current log tail sequence number.
    LogTail {
        /// Tail seq (0 if empty).
        reply: oneshot::Sender<u64>,
    },
    /// One bounded page of the log entries with `from_seq <= seq <= to_seq`, as
    /// wire entries, plus the seq to resume from.
    LogRange {
        /// Inclusive lower bound.
        from_seq: u64,
        /// Inclusive upper bound.
        to_seq: u64,
        /// The caller's page size; clamped to `1..=MAX_LOG_RANGE_ENTRIES`.
        limit: u32,
        /// The page and the seq after its last entry (`from_seq` when empty);
        /// `None` on a read error.
        reply: oneshot::Sender<Option<(Vec<WireEntry>, u64)>>,
    },
    /// Append replicated entries from a peer; reply with how many were new, or
    /// `None` when a storage error stopped the page part-way.
    AppendEntries {
        /// Entries received from a peer, in the peer's log order.
        entries: Vec<WireEntry>,
        /// How many were newly appended (not already held).
        reply: oneshot::Sender<Option<usize>>,
    },
    /// A device's pairing start (its commitment), from the mobile HTTP
    /// surface. The core verifies it, opens a session awaiting the reveal, and
    /// replies with the station's signed offer.
    PairStart {
        /// The start as it arrived on the wire.
        request: PairStart,
        /// The station's signed offer, or why the start was refused.
        reply: oneshot::Sender<Result<PairOffer, PairError>>,
    },
    /// A device's pairing finish (its reveal), from the mobile HTTP surface.
    /// The core checks it against the session and, if it holds, leaves the
    /// session awaiting the operator's code.
    PairFinish {
        /// The finish as it arrived on the wire.
        request: PairFinish,
        /// Acknowledgement, or why the finish was refused.
        reply: oneshot::Sender<Result<PairFinished, PairError>>,
    },
    /// A paired mobile's authenticated request, from the mobile HTTP
    /// surface. The bytes are the sealed envelope; the reply is the sealed
    /// response bytes, or the rejection reason for the edge to turn into a status.
    RpcRequest {
        /// The sealed request envelope as it arrived on the wire.
        sealed: Vec<u8>,
        /// The sealed response bytes, or why the request was rejected.
        reply: oneshot::Sender<Result<Vec<u8>, ChannelError>>,
    },
    /// A paired mobile's `/subscribe` request: authenticate, then return
    /// pending events sealed, or the context to long-poll on.
    Subscribe {
        /// The sealed subscribe envelope as it arrived on the wire.
        sealed: Vec<u8>,
        /// Pending events (sealed), or the long-poll context, or a rejection.
        reply: oneshot::Sender<Result<SubscribeOutcome, ChannelError>>,
    },
    /// Re-poll events for an already-authenticated long-polling subscriber.
    /// `force` returns a sealed empty heartbeat when still empty.
    CollectEvents {
        /// The subscriber's address.
        member: Address,
        /// The cursor the subscriber is polling from.
        last_seen: u64,
        /// What the reply must answer: the subscribe request's version, nonce,
        /// member key (the reply is sealed to it), and request hash.
        binding: ReplyBinding,
        /// Whether this request has already logged a failed event read.
        reported: bool,
        /// Return a sealed empty batch even with no events (the timeout path).
        force: bool,
        /// The sealed response, `None` when there is still nothing, or why
        /// the subscriber gets no answer.
        reply: oneshot::Sender<Result<Option<Vec<u8>>, ChannelError>>,
    },
    /// Open and ingest a sealed delivery that came over a carrier; reply with
    /// the sealed answers to send back.
    IngestDelivery {
        /// The reassembled delivery.
        bytes: Vec<u8>,
        /// The sealed answer to its author; none where it was not taken.
        reply: oneshot::Sender<Vec<Vec<u8>>>,
    },
    /// The current SMS sender registry (bound MSISDNs), derived from the log.
    SmsBoundSenders {
        /// The set of MSISDNs currently bound to an identity.
        reply: oneshot::Sender<std::collections::HashSet<crate::sms::Msisdn>>,
    },
    /// The undelivered, un-abandoned outbound DTN pushes the loop should (re-)send.
    /// Marks past-TTL rows abandoned first, then hands back the due rows,
    /// recording that they were sent (bumps `attempts`, sets `last_sent_at`).
    DtnPendingPushes {
        /// Rows older than this (from `queued_at`) are abandoned, not returned.
        ttl_secs: i64,
        /// `None` returns every pending row (a loop start, when the syncer's cache
        /// is empty); `Some(gap)` returns only rows last sent longer than `gap`
        /// ago (a periodic re-scan).
        resend_gap: Option<i64>,
        /// The pushes to (re-)send.
        reply: oneshot::Sender<Vec<PushToSend>>,
    },
    /// A sealed answer arrived over the DTN transport: match it to a tracked
    /// outbound push and mark that push answered.
    DtnReceipt {
        /// The sealed answer's bytes.
        receipt: Vec<u8>,
        /// The carrier endpoint the receipt arrived from (must match the push's
        /// peer).
        source: Endpoint,
        /// Whether a pending push was newly marked delivered by this receipt.
        reply: oneshot::Sender<bool>,
    },
    /// Abandon a tracked outbound push that can never be delivered (e.g. a bundle
    /// too large to frame for the carrier) — marked so `rrn dtn status` shows it,
    /// never silently dropped.
    DtnAbandonPush {
        /// The push id to abandon.
        push_id: [u8; 32],
        /// Acknowledges the abandon completed (ordering with the loop).
        reply: oneshot::Sender<()>,
    },
    /// Stop the core loop (graceful shutdown).
    Shutdown,
}

/// The outcome of an authenticated `/subscribe` request: either events
/// were already pending (sealed, return immediately) or the edge should park on
/// the log-tail signal and re-poll with the carried context — no re-auth.
pub enum SubscribeOutcome {
    /// A sealed response carrying at least one event.
    Ready(Vec<u8>),
    /// No events yet; long-poll using this (already-authenticated) context.
    Waiting {
        /// The subscriber's address.
        member: Address,
        /// The cursor to poll from.
        last_seen: u64,
        /// The log was read and ends before the phone's own cursor.
        past_end: bool,
        /// What the eventual reply (events or a heartbeat) must answer — built
        /// when the subscribe request was authenticated.
        binding: ReplyBinding,
        /// Whether a failed event read was already logged for this request.
        reported: bool,
    },
}

/// Why the core command loop stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoreExit {
    /// A [`Command::Shutdown`] arrived, or every handle was dropped.
    Clean,
    /// A command handler panicked; the panic was caught and the caller answered.
    /// [`Core::spawn`] turns this into a process exit.
    Panicked,
}

/// The process exit status after a core handler panic (`EX_SOFTWARE`): non-zero,
/// so a supervisor configured to restart on failure brings the station back up.
pub const CORE_PANIC_EXIT_CODE: i32 = 70;

/// A cloneable handle the async tasks use to talk to the core.
#[derive(Clone)]
pub struct CoreHandle {
    tx: mpsc::Sender<Command>,
    /// Fires whenever the log tail advances — the wake signal a `/subscribe`
    /// long-poll parks on. Carries the current tail seq, but callers
    /// only use it as an edge trigger to re-poll for events.
    log_tail: watch::Receiver<u64>,
}

impl CoreHandle {
    /// Sends a public RPC request and awaits the result/error payload.
    pub async fn call(&self, request: rpc::Request) -> Result<serde_json::Value, rpc::RpcError> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::Call { request, reply }).is_err() {
            return Err(Refusal::internal("core stopped").into());
        }
        rx.await
            .unwrap_or_else(|_| Err(Refusal::internal("core dropped reply").into()))
    }

    /// Triggers a settlement sweep; returns the number settled.
    pub async fn sweep(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::Sweep { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Triggers a reputation-snapshot refresh; returns the number of identities
    /// refreshed.
    pub async fn refresh_reputation(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::RefreshReputation { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Triggers the listing-expiry sweep; returns the number closed.
    pub async fn expire_listings(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::ExpireListings { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Triggers the inquiry-expiry sweep; returns the number closed.
    pub async fn expire_inquiries(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::ExpireInquiries { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Triggers the service-contract charge sweep; returns the number of charge
    /// records appended.
    pub async fn charge_contracts(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::ChargeContracts { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Triggers the governance-enactment sweep; returns the number of proposals
    /// put into force.
    pub async fn enact_governance(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::EnactGovernance { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Triggers the dispute-resolution sweep; returns the number of disputes given
    /// a terminal outcome (upheld, rejected, or lapsed).
    pub async fn resolve_disputes(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::ResolveDisputes { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Triggers the DTN receipt-delivery prune sweep; returns the number of rows
    /// removed.
    pub async fn prune_receipts(&self) -> usize {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::PruneReceipts { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Opens and ingests a sealed delivery that came over a carrier and returns
    /// the sealed answers to send back (ADR-0047). None if the delivery was not
    /// sealed to this station or no entry in it verified, if this station is a
    /// replica, if ingest failed, or if the core stopped. Idempotent (ADR-0020
    /// §3).
    pub async fn ingest_delivery_bytes(&self, bytes: Vec<u8>) -> Vec<Vec<u8>> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::IngestDelivery { bytes, reply })
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// The current SMS sender registry: the set of MSISDNs currently bound to an
    /// identity by a `rrn.net.sms_binding` record, derived from the log.
    /// The SMS relay reads it to gate inbound in `"paired"` mode. An empty set on a
    /// stopped core (fail-closed: unknown senders are simply not "paired").
    pub async fn sms_bound_senders(&self) -> std::collections::HashSet<crate::sms::Msisdn> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::SmsBoundSenders { reply }).is_err() {
            return std::collections::HashSet::new();
        }
        rx.await.unwrap_or_default()
    }

    /// The undelivered, un-abandoned outbound DTN pushes the loop should (re-)send.
    /// Marks past-TTL rows abandoned, then returns the due rows and
    /// records that they were handed out. `resend_gap` is `None` on a loop start
    /// (return everything pending) and `Some(gap)` on a periodic re-scan. Empty on
    /// a stopped core.
    pub async fn dtn_pending_pushes(
        &self,
        ttl_secs: i64,
        resend_gap: Option<i64>,
    ) -> Vec<PushToSend> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::DtnPendingPushes {
                ttl_secs,
                resend_gap,
                reply,
            })
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Matches a sealed answer that arrived over the DTN transport to a tracked
    /// outbound push and marks it answered. Returns whether a pending push was
    /// newly answered by it: `false` for one that names no such push, comes from
    /// another peer or was seen already, and on a stopped core. The answer is the
    /// member's to open, so nothing here tells whether it is genuine.
    pub async fn dtn_receipt(&self, receipt: Vec<u8>, source: Endpoint) -> bool {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::DtnReceipt {
                receipt,
                source,
                reply,
            })
            .is_err()
        {
            return false;
        }
        rx.await.unwrap_or(false)
    }

    /// Abandons a tracked outbound push that can never be delivered — e.g.
    /// a bundle too large to frame for the carrier — so it fails legibly (shown by
    /// `rrn dtn status`) instead of being retried until its TTL.
    pub async fn dtn_abandon_push(&self, push_id: [u8; 32]) {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::DtnAbandonPush { push_id, reply })
            .is_ok()
        {
            let _ = rx.await;
        }
    }

    /// Returns `(our_address, log_tail_seq)`.
    pub async fn handshake(&self) -> Option<(String, u64)> {
        let (reply, rx) = oneshot::channel();
        self.tx.send(Command::Handshake { reply }).ok()?;
        rx.await.ok()
    }

    /// The current log tail seq.
    pub async fn log_tail(&self) -> u64 {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::LogTail { reply }).is_err() {
            return 0;
        }
        rx.await.unwrap_or(0)
    }

    /// Fetches one bounded page of the wire entries in `[from_seq, to_seq]`
    /// and the seq to resume from (see [`MAX_LOG_RANGE_ENTRIES`] and
    /// [`MAX_LOG_RANGE_PAGE_BYTES`]); `None` on a read error or a stopped core.
    pub async fn log_range(
        &self,
        from_seq: u64,
        to_seq: u64,
        limit: u32,
    ) -> Option<(Vec<WireEntry>, u64)> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::LogRange {
                from_seq,
                to_seq,
                limit,
                reply,
            })
            .is_err()
        {
            return None;
        }
        rx.await.ok().flatten()
    }

    /// Appends replicated entries; returns the count newly appended, or `None`
    /// when the page was not fully applied (a storage error, or the core is
    /// gone) — the caller must not advance past it.
    pub async fn append_entries(&self, entries: Vec<WireEntry>) -> Option<usize> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::AppendEntries { entries, reply })
            .is_err()
        {
            return None;
        }
        rx.await.unwrap_or(None)
    }

    /// Submits a device's pairing start; returns the station's signed offer or
    /// the refusal. [`PairError::Unavailable`] means the core is gone.
    pub async fn pair_start(&self, request: PairStart) -> Result<PairOffer, PairError> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::PairStart { request, reply }).is_err() {
            return Err(PairError::Unavailable);
        }
        rx.await.unwrap_or(Err(PairError::Unavailable))
    }

    /// Submits a device's pairing finish; returns the acknowledgement or the
    /// refusal. [`PairError::Unavailable`] means the core is gone.
    pub async fn pair_finish(&self, request: PairFinish) -> Result<PairFinished, PairError> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::PairFinish { request, reply })
            .is_err()
        {
            return Err(PairError::Unavailable);
        }
        rx.await.unwrap_or(Err(PairError::Unavailable))
    }

    /// Submits a paired mobile's sealed request; returns the sealed
    /// response bytes, or the rejection reason. [`ChannelError::Unavailable`]
    /// means the core is gone.
    pub async fn rpc_request(&self, sealed: Vec<u8>) -> Result<Vec<u8>, ChannelError> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::RpcRequest { sealed, reply }).is_err() {
            return Err(ChannelError::Unavailable);
        }
        rx.await.unwrap_or(Err(ChannelError::Unavailable))
    }

    /// Authenticates a paired mobile's `/subscribe` request; returns
    /// pending events (sealed) or the long-poll context. [`ChannelError::Unavailable`]
    /// means the core is gone.
    pub async fn subscribe(&self, sealed: Vec<u8>) -> Result<SubscribeOutcome, ChannelError> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Command::Subscribe { sealed, reply }).is_err() {
            return Err(ChannelError::Unavailable);
        }
        rx.await.unwrap_or(Err(ChannelError::Unavailable))
    }

    /// Re-polls events for a parked subscriber. `Some` is a sealed response to
    /// return (events, or an empty heartbeat when `force`); `None` means there is
    /// still nothing and the caller should keep waiting. A member unpaired since
    /// they asked is [`ChannelError::NotPaired`].
    pub async fn poll_events(
        &self,
        member: Address,
        last_seen: u64,
        binding: ReplyBinding,
        reported: bool,
        force: bool,
    ) -> Result<Option<Vec<u8>>, ChannelError> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(Command::CollectEvents {
                member,
                last_seen,
                binding,
                reported,
                force,
                reply,
            })
            .is_err()
        {
            return Err(ChannelError::Unavailable);
        }
        rx.await.unwrap_or(Err(ChannelError::Unavailable))
    }

    /// A receiver that fires whenever the log tail advances — the wake signal a
    /// `/subscribe` long-poll parks on.
    pub fn log_tail_watch(&self) -> watch::Receiver<u64> {
        self.log_tail.clone()
    }

    /// Asks the core to shut down.
    pub fn shutdown(&self) {
        let _ = self.tx.send(Command::Shutdown);
    }
}

/// The owned state of the station: the database, the wallet, and the knobs the
/// core needs. Lives on its own thread.
pub struct Core {
    db: Database,
    wallet: WalletContents,
    settlement: SettlementConfig,
    /// The debt floor the transaction engine enforces (ADR-0018).
    credit: rrn_ledger::credit::CreditConfig,
    clock: Clock,
    /// Mobiles that have completed pairing — the authorization list for the
    /// mobile HTTP surface. Persisted across restarts.
    paired: PairedMobiles,
    /// Pairing sessions in progress (awaiting the device's reveal or the
    /// operator's code), keyed by mobile address. In-memory only: an
    /// unconfirmed pairing has no standing to survive a restart, and each
    /// session expires [`pairing::PENDING_TTL_SECS`] after entering its stage.
    pending: BTreeMap<String, PendingPair>,
    /// Signers already warned (once per process) for sending an unbound v1
    /// channel envelope, so the deprecation log names each legacy client once.
    legacy_v1_warned: std::collections::HashSet<String>,
    /// Publishes the log tail after every append so a parked `/subscribe`
    /// long-poll wakes and re-polls for events.
    tail_tx: watch::Sender<u64>,
    /// The marketplace's full-text index, kept in step with the log as
    /// listing records are appended or replicated.
    ///
    /// A cache and nothing more: it is rebuilt from the log at startup and can
    /// be deleted at any time (ADR-0010), so a station whose index is corrupt or
    /// absent loses browse until the next boot and loses no marketplace *data*
    /// ever.
    listings: SearchIndex,
    /// How long a *confirmed* DTN delivery receipt is retained before the prune
    /// sweep removes it, in seconds (ADR-0020 §3). Unconfirmed receipts
    /// are kept `RETENTION_UNCONFIRMED_MULTIPLIER`× longer. Set from `[dtn]
    /// receipt_retention_secs`.
    dtn_receipt_retention_secs: i64,
    /// Shared, in-memory connectivity snapshot the `status` RPC reports from —
    /// per-peer reachability and the mobile-listener state, written by
    /// the daemon's gossip loop and startup path. `None` for a bare test core with
    /// no daemon around it — `status` then reports the configured surface with no
    /// live reachability. Purely derived degradation-legibility state.
    connectivity: Option<std::sync::Arc<crate::gossip::ConnectivityState>>,
    /// The wake channel to the Reticulum DTN outbound loop. `Some` only
    /// when a DTN transport is configured (`[lora] adapter_script` set); `None`
    /// otherwise — the `dtn_push` RPC then refuses rather than queue a push
    /// nothing will ever drain. The sender is a best-effort wake signal; the
    /// durable record is the `dtn_pushes` table, which the loop re-scans.
    dtn_outbound: Option<tokio::sync::mpsc::Sender<DtnOutbound>>,
    /// Cached transport-binding directory (address → Reticulum destination),
    /// derived from the log and re-derived only when the log tail advances — a
    /// binding enters only via an append (the `sms_bound_senders`
    /// pattern). `None` until first resolved.
    binding_dir: Option<(u64, std::collections::HashMap<Address, String>)>,
    /// This station's role (ADR-0020 §1/§7). A [`StationRole::Writer`] (the
    /// default) admits records at its front door and appends its own timers'
    /// records; a [`StationRole::Replica`] admits nothing — every write surface
    /// refuses with [`rpc::READ_REPLICA`], and it applies only the writer's
    /// chain it pulls over gossip (`do_append_entries`). Set from
    /// `[network] role`; a bare test core is a writer.
    role: crate::config::StationRole,
    restore_review_dir: Option<PathBuf>,
    /// The writer's concluded-proposal cache; a replica never reads it.
    governance_memo: std::cell::RefCell<ConcludedMemo>,
    allowance: std::cell::RefCell<WriteAllowance>,
}

/// Default DTN receipt retention (30 days), matching `[dtn]
/// receipt_retention_secs`'s default — the value a [`Core`] built without an
/// explicit [`with_receipt_retention_secs`](Core::with_receipt_retention_secs)
/// uses (the test cores).
const DEFAULT_RECEIPT_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;

/// The most distinct receipts one `receipts_fetch` returns (ADR-0020 §3). A
/// courier paging the queue sees `truncated: true` and fetches again;
/// the author's own device confirms only what a page actually returned.
const MAX_RECEIPTS_PER_FETCH: usize = 256;

impl Core {
    /// Builds a core over an opened `db`, decrypted `wallet`, the persisted
    /// paired-mobile list, and the marketplace search index.
    pub fn new(
        mut db: Database,
        wallet: WalletContents,
        settlement: SettlementConfig,
        credit: rrn_ledger::credit::CreditConfig,
        clock: Clock,
        paired: PairedMobiles,
        listings: SearchIndex,
    ) -> Self {
        db.keep_caches();
        let (tail_tx, _) = watch::channel(0u64);
        Core {
            db,
            wallet,
            settlement,
            credit,
            clock,
            paired,
            pending: BTreeMap::new(),
            legacy_v1_warned: std::collections::HashSet::new(),
            tail_tx,
            listings,
            dtn_receipt_retention_secs: DEFAULT_RECEIPT_RETENTION_SECS,
            connectivity: None,
            dtn_outbound: None,
            binding_dir: None,
            restore_review_dir: None,
            role: crate::config::StationRole::Writer,
            governance_memo: std::cell::RefCell::default(),
            allowance: std::cell::RefCell::default(),
        }
    }

    /// The ledger as the log stands now, under the community station-key pin.
    fn ledger(&self) -> rrn_ledger::Result<Arc<LedgerSnapshot>> {
        ledger(&self.db, &self.station_pubkey())
    }

    /// The transaction engine over this core's log, signing as the station.
    fn engine(&self) -> Engine<'_> {
        Engine::new(&self.db, self.station_keypair()).with_credit_config(self.credit)
    }

    fn settler(&self) -> Settler<'_> {
        Settler::new(&self.db, self.station_keypair(), self.settlement)
    }

    /// Sets this station's role (`[network] role`). Builder-style; a core left
    /// unset is a [`StationRole::Writer`] (today's behavior). A replica refuses
    /// every write surface and only replicates the writer's chain (ADR-0020 §7).
    pub fn with_role(mut self, role: crate::config::StationRole) -> Self {
        self.role = role;
        self
    }

    /// Refuses members' phones and carried deliveries while a restore into
    /// `state_dir` awaits the operator's review. Builder-style.
    pub fn with_restore_review(mut self, state_dir: PathBuf) -> Self {
        self.restore_review_dir = Some(state_dir);
        self
    }

    fn awaits_restore_review(&self) -> bool {
        self.restore_review_dir
            .as_deref()
            .is_some_and(crate::restore_review::is_pending)
    }

    /// Attaches the wake channel to the Reticulum DTN outbound loop.
    /// Builder-style; set only when a DTN transport is configured. Left unset, the
    /// `dtn_push` RPC refuses (no transport to drain an outbound push).
    pub fn with_dtn_outbound(mut self, tx: tokio::sync::mpsc::Sender<DtnOutbound>) -> Self {
        self.dtn_outbound = Some(tx);
        self
    }

    /// Sets the confirmed DTN receipt-retention window (seconds), from `[dtn]
    /// receipt_retention_secs`. Builder-style, mirroring the engine's
    /// `with_credit_config`; a core left unset keeps [`DEFAULT_RECEIPT_RETENTION_SECS`].
    pub fn with_receipt_retention_secs(mut self, secs: i64) -> Self {
        self.dtn_receipt_retention_secs = secs;
        self
    }

    /// Sets the members' write allowance, from `[limits]`. Builder-style; a
    /// core left unset has the defaults.
    pub fn with_write_limits(mut self, limits: WriteLimits) -> Self {
        self.allowance = std::cell::RefCell::new(WriteAllowance::new(limits));
        self
    }

    /// Attaches the shared [`ConnectivityState`](crate::gossip::ConnectivityState)
    /// the daemon's gossip loop writes, so the `status` RPC can report live peer
    /// reachability and the mobile-listener state. Builder-style; a core
    /// left unset reports the configured surface with no live reachability.
    pub fn with_connectivity(
        mut self,
        connectivity: std::sync::Arc<crate::gossip::ConnectivityState>,
    ) -> Self {
        self.connectivity = Some(connectivity);
        self
    }

    /// Spawns the core on a dedicated thread and returns a handle to it.
    ///
    /// If a command handler panics, the core answers that caller, stops, and then
    /// ends the **process** with [`CORE_PANIC_EXIT_CODE`]: the core owns the only
    /// database handle and all in-flight state, a panic mid-handler may have left
    /// either half-applied, and the log on disk is the source of truth — so the
    /// safe recovery is a supervisor restart that re-derives everything from the
    /// log, not a daemon that stays up with a dead command loop. A clean
    /// [`Command::Shutdown`] never exits the process.
    pub fn spawn(self) -> CoreHandle {
        let (tx, rx) = mpsc::channel::<Command>();
        let log_tail = self.tail_tx.subscribe();
        std::thread::Builder::new()
            .name("rrn-core".into())
            .spawn(move || {
                // `run` contains each command's panic itself; this outer guard
                // catches one from outside the per-command guard (the startup
                // index rebuild, the tail publish) so it is fatal too, never a
                // live process with a dead core.
                let exit = std::panic::catch_unwind(AssertUnwindSafe(|| self.run(rx)))
                    .unwrap_or(CoreExit::Panicked);
                if exit == CoreExit::Panicked {
                    tracing::error!(
                        code = CORE_PANIC_EXIT_CODE,
                        "core hit an internal error; exiting so the supervisor restarts \
                         the station from its log"
                    );
                    std::process::exit(CORE_PANIC_EXIT_CODE);
                }
            })
            .expect("spawn core thread");
        CoreHandle { tx, log_tail }
    }

    /// The blocking command loop. Returns [`CoreExit::Clean`] when a
    /// [`Command::Shutdown`] arrives or all handles are dropped, and
    /// [`CoreExit::Panicked`] as soon as a command handler panics (the panic is
    /// caught, the caller answered, and the loop stops — see [`Core::spawn`]).
    fn run(mut self, rx: mpsc::Receiver<Command>) -> CoreExit {
        self.rebuild_listing_index();
        // Existing logs (ADR-0038 §6): enroll the founders and paired members a
        // log written before enrollment never recorded. Writer only; a failure
        // is logged, not fatal — the next start retries.
        match self.backfill_enrollments(self.clock.now()) {
            Ok(0) => {}
            Ok(n) => tracing::info!(appended = n, "backfilled member enrollments"),
            Err(e) => tracing::error!(error = %e, "enrollment backfill failed"),
        }
        // Another member's band is only ever read from the snapshot cache, so
        // fill it before the first request rather than an interval later.
        self.do_refresh_reputation();
        while let Ok(cmd) = rx.recv() {
            match std::panic::catch_unwind(AssertUnwindSafe(|| self.dispatch(cmd))) {
                Ok(ControlFlow::Continue(())) => {}
                Ok(ControlFlow::Break(())) => return CoreExit::Clean,
                Err(_) => {
                    // The panic hook has already printed the message and location.
                    // A command's reply sender was dropped with the unwound
                    // closure, so its caller gets that handle's "unavailable"
                    // answer rather than hanging (a `Call` was answered with an
                    // internal error before the unwind continued).
                    tracing::error!("a core command handler panicked; stopping the core");
                    return CoreExit::Panicked;
                }
            }
            // After any command that may have appended to the log (a mobile or
            // operator write, a settlement sweep, a gossip apply), wake parked
            // long-polls if the tail advanced. A no-op for read-only commands.
            self.publish_tail();
        }
        CoreExit::Clean
    }

    /// Handles one command. `Break` means a clean [`Command::Shutdown`].
    fn dispatch(&mut self, cmd: Command) -> ControlFlow<()> {
        match cmd {
            Command::Call { request, reply } => {
                // Answer the operator/DTN caller with an explicit internal
                // error before letting the panic reach the loop's guard, so
                // the reply names what happened instead of "core dropped reply".
                match std::panic::catch_unwind(AssertUnwindSafe(|| self.handle_call(&request))) {
                    Ok(result) => {
                        let _ = reply.send(result.map_err(Into::into));
                    }
                    Err(payload) => {
                        tracing::error!(method = %request.method, "RPC handler panicked");
                        let _ = reply.send(Err(Refusal::internal(
                            "the station hit an internal error and is restarting",
                        )
                        .into()));
                        std::panic::resume_unwind(payload);
                    }
                }
            }
            // The sweep timers admit station-signed records at the front door
            // (settlement/cancellation, expiry, contract charges, governance
            // enactment, dispute resolution), so on a read-replica they must
            // do nothing (ADR-0020 §7): the daemon does not spawn these timers
            // for a replica, and this guard also makes the public test hooks
            // (`Station::sweep`/`charge_contracts`/…) inert on a replica, so a
            // replica cannot fork its own chain by any path. A replica
            // re-derives all of this by replay (ADR-0018).
            Command::Sweep { reply } => {
                let n = if self.role.admits() {
                    self.do_sweep()
                } else {
                    0
                };
                let _ = reply.send(n);
            }
            Command::RefreshReputation { reply } => {
                // Reputation is a derived cache (ADR-0009), not a log append —
                // it runs on both roles.
                let n = self.do_refresh_reputation();
                let _ = reply.send(n);
            }
            Command::ExpireListings { reply } => {
                let n = if self.role.admits() {
                    self.do_expire_listings()
                } else {
                    0
                };
                let _ = reply.send(n);
            }
            Command::ExpireInquiries { reply } => {
                let n = if self.role.admits() {
                    self.do_expire_inquiries()
                } else {
                    0
                };
                let _ = reply.send(n);
            }
            Command::ChargeContracts { reply } => {
                let n = if self.role.admits() {
                    self.do_charge_contracts()
                } else {
                    0
                };
                let _ = reply.send(n);
            }
            Command::EnactGovernance { reply } => {
                let n = if self.role.admits() {
                    self.do_enact_governance()
                } else {
                    0
                };
                let _ = reply.send(n);
            }
            Command::ResolveDisputes { reply } => {
                let n = if self.role.admits() {
                    self.do_resolve_disputes()
                } else {
                    0
                };
                let _ = reply.send(n);
            }
            Command::PruneReceipts { reply } => {
                let n = self.do_prune_receipts();
                let _ = reply.send(n);
            }
            Command::IngestDelivery { bytes, reply } => {
                // A read-replica admits nothing (ADR-0020 §7): a delivery that
                // arrives over a transport (Reticulum or SMS) is not ingested,
                // and no answer is returned. Both carriers already treat an
                // empty reply as "send nothing" — the delivery is a misroute
                // (bindings name the *writer*'s destination), so dropping it
                // silently is correct; the sender re-couriers to the writer.
                if self.role == crate::config::StationRole::Replica {
                    tracing::warn!(
                        "dropping a delivery: this station is a read-replica and admits \
                             nothing (ADR-0020 §7) — deliveries belong to the community's writer"
                    );
                    let _ = reply.send(Vec::new());
                    return ControlFlow::Continue(());
                }
                let now = self.clock.now();
                let answers = self
                    .ingest_delivery(bytes, Payer::Authors, now)
                    .and_then(|(stored, _)| self.sealed_answers(&stored))
                    .unwrap_or_else(|e| {
                        // Nothing goes back to the sender to say why, so log it
                        // (a transient DB error must not vanish silently).
                        tracing::warn!(error = %e, "a carried delivery was not ingested");
                        Vec::new()
                    });
                let _ = reply.send(answers);
            }
            Command::SmsBoundSenders { reply } => {
                let _ = reply.send(sms_bound_senders(&AppendLog::new(&self.db)));
            }
            Command::DtnPendingPushes {
                ttl_secs,
                resend_gap,
                reply,
            } => {
                let _ = reply.send(self.do_dtn_pending_pushes(ttl_secs, resend_gap));
            }
            Command::DtnReceipt {
                receipt,
                source,
                reply,
            } => {
                let _ = reply.send(self.do_dtn_receipt(&receipt, &source));
            }
            Command::DtnAbandonPush { push_id, reply } => {
                if let Err(e) = PushStore::new(&self.db).mark_abandoned(&push_id, self.clock.now())
                {
                    tracing::warn!(error = %e, "could not abandon a DTN push");
                }
                let _ = reply.send(());
            }
            Command::Handshake { reply } => {
                let tail = self.tail_seq();
                let _ = reply.send((self.wallet.address.to_string(), tail));
            }
            Command::LogTail { reply } => {
                let _ = reply.send(self.tail_seq());
            }
            Command::LogRange {
                from_seq,
                to_seq,
                limit,
                reply,
            } => {
                let _ = reply.send(self.do_log_range(from_seq, to_seq, limit));
            }
            Command::AppendEntries { entries, reply } => {
                let _ = reply.send(self.do_append_entries(entries));
            }
            Command::PairStart { request, reply } => {
                let _ = reply.send(self.do_pair_start(request));
            }
            Command::PairFinish { request, reply } => {
                let _ = reply.send(self.do_pair_finish(request));
            }
            Command::RpcRequest { sealed, reply } => {
                let _ = reply.send(self.do_rpc_request(sealed));
            }
            Command::Subscribe { sealed, reply } => {
                let _ = reply.send(self.do_subscribe(sealed));
            }
            Command::CollectEvents {
                member,
                last_seen,
                binding,
                reported,
                force,
                reply,
            } => {
                let _ = reply
                    .send(self.do_collect_events(member, last_seen, &binding, reported, force));
            }
            Command::Shutdown => {
                tracing::info!("core shutting down");
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    }

    /// Publishes the current log tail to `/subscribe` waiters, but only when it
    /// actually advanced — so a read-only command does not spuriously wake them.
    fn publish_tail(&self) {
        let tail = self.tail_seq();
        self.tail_tx.send_if_modified(|current| {
            if *current == tail {
                false
            } else {
                *current = tail;
                true
            }
        });
    }

    // --- public RPC dispatch ------------------------------------------------

    fn handle_call(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        // A read-replica admits nothing (ADR-0020 §7): every write method the
        // operator socket exposes is refused with a typed [`rpc::READ_REPLICA`]
        // error naming the writer as the place to submit. The check is an
        // explicit *read* allowlist rather than a write denylist, so a write
        // method added later cannot silently slip past the gate — it defaults to
        // refused until it is proven a read. Reads, pairing management (no log
        // writes), and receipt *reads* stay available so a replica is a useful
        // audit/backup copy and a phone can pair to it to browse.
        if self.role == crate::config::StationRole::Replica
            && !operator_method_is_replica_safe(&req.method)
        {
            return Err(read_replica_refusal(&req.method));
        }
        match req.method.as_str() {
            // Test-only: a handler that panics, to exercise the core loop's
            // panic containment. Never compiled into a station.
            #[cfg(test)]
            "test_panic" => panic!("test-only handler panic"),
            "whoami" => self.m_whoami(),
            "status" => self.m_status(),
            "balance" => self.m_balance(req),
            "propose" => self.m_propose(req),
            "confirm" => self.m_confirm(req),
            "history" => self.m_history(req),
            "transactions" => self.m_transactions(req),
            "next_nonce" => self.m_next_nonce(req),
            "vouch" => self.m_vouch(req),
            "backup_export" => self.m_backup_export(req),
            "recover_import" => self.m_recover_import(req),
            // Operator-facing marketplace. The reads answer with the
            // same views the mobile channel serves; the writes are signed by
            // this station's own wallet, as `propose` and `vouch` are.
            "marketplace_search" => self.m_marketplace_search(req),
            "marketplace_listing" => self.m_marketplace_listing(req),
            "marketplace_create_listing" => self.m_marketplace_create_listing(req),
            "marketplace_edit_listing" => self.m_marketplace_edit_listing(req),
            "marketplace_close_listing" => self.m_marketplace_close_listing(req),
            "marketplace_my_listings" => self.m_marketplace_my_listings(),
            "marketplace_announce_need" => self.m_marketplace_announce_need(req),
            "marketplace_matches" => self.m_marketplace_matches(req),
            "marketplace_inquire" => self.m_marketplace_inquire(req),
            "marketplace_inquiry_message" => self.m_marketplace_inquiry_message(req),
            "marketplace_inquiry_close" => self.m_marketplace_inquiry_close(req),
            "marketplace_inquiry_thread" => self.m_marketplace_inquiry_thread(req),
            "marketplace_my_inquiries" => self.m_marketplace_my_inquiries(),
            "marketplace_settle_inquiry" => self.m_marketplace_settle_inquiry(req),
            "marketplace_contract" => self.m_marketplace_contract(req),
            "marketplace_contracts" => self.m_marketplace_contracts(),
            "marketplace_contract_show" => self.m_marketplace_contract_show(req),
            "marketplace_contract_terminate" => self.m_marketplace_contract_terminate(req),
            // Operator-facing governance. Reads answer with the same
            // views the mobile channel serves; the writes are signed by this
            // station's own wallet, as `propose` and `vouch` are.
            "governance_charter" => self.m_governance_charter(),
            "governance_proposals" => self.m_governance_proposals(),
            "governance_proposal" => self.m_governance_proposal(req),
            "governance_statutes" => self.m_governance_statutes(),
            "governance_init_charter" => self.m_governance_init_charter(req),
            "governance_charter_begin" => self.m_governance_charter_begin(req),
            "governance_pending_charter" => self.m_governance_pending_charter(),
            "governance_add_charter_signature" => self.m_governance_add_charter_signature(req),
            "governance_charter_sign" => self.m_governance_charter_sign(req),
            "governance_propose" => self.m_governance_propose(req),
            "governance_cosign" => self.m_governance_cosign(req),
            "governance_vote" => self.m_governance_vote(req),
            // Emergency governance (ADR-0023); writes are station-signed by
            // this wallet, whose signature counts toward the supermajority.
            "governance_emergency_declare" => self.m_governance_emergency_declare(req),
            "governance_emergency_cosign" => self.m_governance_emergency_cosign(req),
            "governance_emergency_lapse" => self.m_governance_emergency_lapse(req),
            "governance_emergency_status" => self.m_governance_emergency_status(),
            "governance_emergency_report" => self.m_governance_emergency_report(),
            // Operator-facing disputes. Reads answer with the same
            // views the mobile channel serves; the writes are signed by this
            // station's own wallet, as `propose` and `vouch` are.
            "disputes" => self.m_disputes(),
            "dispute" => self.m_dispute(req),
            "dispute_raise" => self.m_dispute_raise(req),
            "dispute_respond" => self.m_dispute_respond(req),
            "dispute_rule" => self.m_dispute_rule(req),
            "dispute_resolve" => self.m_dispute_resolve(req),
            "dispute_escalate" => self.m_dispute_escalate(req),
            "dispute_escalation_vote" => self.m_dispute_escalation_vote(req),
            "equivocation_cases" => self.m_equivocation_cases(),
            "equivocation_case" => self.m_equivocation_case(req),
            "equivocation_rule" => self.m_equivocation_rule(req),
            "equivocation_reseat" => self.m_equivocation_reseat(req),
            // Operator-facing pairing management, invoked by the
            // `station` binary over this same Unix socket.
            "pair_list_pending" => self.m_pair_list_pending(),
            "pair_confirm" => self.m_pair_confirm(req),
            "list_mobiles" => self.m_list_mobiles(),
            "unpair" => self.m_unpair(req),
            // Enrollment (ADR-0038): who may go into debt.
            "enroll" => self.m_enroll(req),
            "enroll_ended" => self.m_enroll_ended(req),
            "enroll_revoke_fake" => self.m_end_enrollment(req, Ending::RevokeFake),
            "enroll_retire" => self.m_end_enrollment(req, Ending::Retire),
            "enroll_preview" => self.m_enroll_preview(req),
            "list_enrolled" => self.m_list_enrolled(),
            // DTN bundle ingest (ADR-0020): the operator/courier hands the
            // station a bundle over the Unix socket; the station admits each
            // carried record through the same engine front doors the live path
            // uses and answers with a signed delivery receipt, and a sealed answer
            // for each author to carry back.
            "bundle_submit" => self.m_bundle_submit(req),
            "delivery_submit" => self.m_delivery_submit(req),
            // DTN receipt pickup (ADR-0020 §3): a courier fetches pending
            // receipts to carry back (bumps fetched count, never confirms), and
            // the operator confirms delivery of its own-wallet records' receipts.
            "receipts_fetch" => self.m_receipts_fetch(req),
            "receipts_ack" => self.m_receipts_ack(req),
            // Headroom certificates (ADR-0021): reserve offline-spending
            // headroom for the station wallet ahead of a partition, and list a
            // member's outstanding certificates. The request is signed by this
            // station's own wallet, as `propose`/`vouch` are; a member signing on
            // a phone is the mobile FFI path.
            "cert_request" => self.m_cert_request(req),
            "cert_list" => self.m_cert_list(req),
            "cert_export" => self.m_cert_export(req),
            // Station-originated DTN push (ADR-0013, ADR-0020): the operator
            // hands the station a bundle and a peer; the station queues it onto the
            // Reticulum outbound path and matches the answer that comes back.
            // `dtn_bind` publishes the station's own reachability binding;
            // `dtn_pushes` lists the tracked pushes for `rrn dtn status`, and
            // `dtn_answers` hands out their answers.
            "dtn_push" => self.m_dtn_push(req),
            "dtn_bind" => self.m_dtn_bind(req),
            "dtn_pushes" => self.m_dtn_pushes(),
            "dtn_answers" => self.m_dtn_answers(),
            other => Err(Refusal::method_not_found(format!(
                "unknown method: {other}"
            ))),
        }
    }

    fn m_whoami(&self) -> Result<serde_json::Value, Refusal> {
        // Bootstrap-grace status (widened in ADR-0015): while fewer
        // than the threshold of members are established, the community runs under
        // grace across all three subsystems at once — any member may confirm a
        // Tier-2 payment, and the genesis founders stand in as the electorate for
        // governance and dispute juries. `bootstrap_in_grace` is exactly the shared
        // `in_grace` predicate; the count is derived from the log, so it always
        // reflects current standing and the phone can render its grace banner
        // without recomputing it.
        let established = rrn_reputation::staking::established_member_count(
            &self.db,
            self.clock.now(),
            &self.station_pubkey(),
        )
        .map_err(internal)?;
        let threshold = rrn_reputation::staking::BOOTSTRAP_GRACE_THRESHOLD;
        ok(&rpc::WhoamiResult {
            address: self.wallet.address.to_string(),
            community: VOUCH_COMMUNITY.to_string(),
            bootstrap_in_grace: established < threshold,
            established_members: established as u64,
            grace_threshold: threshold as u64,
            emergency: self.active_emergency_status(self.clock.now())?,
        })
    }

    /// `status` — a live, derived degradation-legibility snapshot: the
    /// identity fields `whoami` carries, plus a `connectivity` block reporting
    /// per-peer reachability (from the gossip loop's shared state), the mobile
    /// listener's advertised/bound state, and the pending outbox/receipt depths.
    /// Everything is recomputed here; nothing new is stored.
    fn m_status(&self) -> Result<serde_json::Value, Refusal> {
        use std::sync::atomic::Ordering;
        let now = self.clock.now();
        let established = rrn_reputation::staking::established_member_count(
            &self.db,
            now,
            &self.station_pubkey(),
        )
        .map_err(internal)?;
        let threshold = rrn_reputation::staking::BOOTSTRAP_GRACE_THRESHOLD;

        // Peer/mobile state comes from the shared connectivity snapshot the daemon
        // populates. A bare test core has none: report the configured surface with
        // no live reachability rather than fabricating any.
        let (peers, mobile_listen, mobile_advertising, mobile_bound, sidecar, adapter) =
            match &self.connectivity {
                Some(c) => {
                    let health = c.peer_health.lock().expect("peer_health mutex");
                    let peers = c
                        .peers
                        .iter()
                        .map(|p| {
                            let h = health.get(p).copied().unwrap_or_default();
                            rpc::PeerStatus {
                                address: p.clone(),
                                reachable: h.reachable,
                                last_success_at: h.last_success_at,
                                last_attempt_at: h.last_attempt_at,
                            }
                        })
                        .collect();
                    let (state, version, reason) = c.sidecar_snapshot().describe();
                    let (adapter_state, adapter_reason) = c.adapter_snapshot().describe();
                    (
                        peers,
                        c.mobile_listen.clone(),
                        c.mobile_advertising,
                        c.mobile_bound.load(Ordering::Relaxed),
                        rpc::SidecarStatus {
                            state: state.to_string(),
                            version,
                            reason,
                        },
                        rpc::AdapterStatus {
                            state: adapter_state.to_string(),
                            reason: adapter_reason,
                        },
                    )
                }
                None => (
                    Vec::new(),
                    String::new(),
                    false,
                    false,
                    rpc::SidecarStatus::default(),
                    rpc::AdapterStatus::default(),
                ),
            };

        let pending_outbox = rrn_storage::outbox::OutboxStore::new(&self.db)
            .pending_count()
            .map_err(internal)?;
        let pending_receipts = DtnStore::new(&self.db)
            .pending_receipt_count()
            .map_err(internal)?;

        ok(&rpc::StatusResult {
            address: self.wallet.address.to_string(),
            community: VOUCH_COMMUNITY.to_string(),
            bootstrap_in_grace: established < threshold,
            established_members: established as u64,
            emergency: self.active_emergency_status(self.clock.now())?,
            connectivity: rpc::ConnectivityBlock {
                role: self.role.as_str().to_string(),
                peers,
                mobile_listen,
                mobile_advertising,
                mobile_listener_bound: mobile_bound,
                pending_outbox,
                pending_receipts,
                sidecar,
                adapter,
            },
        })
    }

    fn m_balance(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::BalanceParams = parse_params(req)?;
        let who = match params.address {
            Some(s) => parse_addr(&s)?,
            None => self.wallet.address,
        };
        let balance_centi = self.ledger().map_err(internal)?.balance_of(&who);
        ok(&rpc::BalanceResult { balance_centi })
    }

    fn m_propose(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ProposeParams = parse_params(req)?;
        let receiver = parse_addr(&params.receiver)?;
        let now = self.clock.now();
        let station = self.station_keypair();

        // The next nonce for *this* identity, derived from the log.
        let snapshot = self.ledger().map_err(internal)?;
        let nonce = snapshot.next_nonce(&self.wallet.address.public_key().to_bytes());

        let mut proposal = TransactionProposal::new(
            self.wallet.address,
            receiver,
            params.amount_centi,
            params.memo,
            nonce,
            now,
            now + PROPOSAL_TTL_SECS,
        );
        // Honor a sender's opt-up to a higher oracle tier. `with_tier`
        // drops a request that is not a genuine lift, so a plain pay stays at its
        // amount-derived floor and its bytes are unchanged from before this field.
        if let Some(tier) = params.oracle_tier {
            proposal = proposal.with_tier(tier);
        }
        let tx_id = proposal.id;
        let signed: SignedProposal = SignedProposal::sign(proposal, &station);

        let mut engine = self.engine();
        engine.submit_proposal(signed, now).map_err(ledger_err)?;

        ok(&rpc::ProposeResult {
            tx_id: hex(&tx_id.to_bytes()),
            state: "Proposed".into(),
        })
    }

    fn m_confirm(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ConfirmParams = parse_params(req)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();

        // A Tier-2 transaction is confirmed by staking reputation on it:
        // the confirmer must be an established member, or the community must still
        // be inside its bootstrap grace. Shared with the mobile and DTN paths via
        // `tier2_confirmation_gate`.
        if let Some((composite, established)) = self
            .tier2_confirmation_gate(&tx_id, &self.wallet.address, now)
            .map_err(internal)?
        {
            let member_floor = rrn_reputation::model::BAND_MEMBER_MIN;
            return Err(invalid_params(format!(
                "cannot confirm a Tier-2 payment: your standing is {composite:.2}, \
                 below the Member band ({member_floor:.1}) the community now \
                 requires ({established} members are established, so the bootstrap \
                 grace has ended)"
            ))
            .explained_by(&StationReason::ConfirmationNeedsStanding));
        }

        let confirmation = TransactionConfirmation {
            proposal_id: tx_id,
            confirmer: self.wallet.address,
            confirmed_at: now,
        };
        let signed: SignedConfirmation = SignedConfirmation::sign(confirmation, &station);

        let mut engine = self.engine();
        engine
            .submit_confirmation(signed, now)
            .map_err(ledger_err)?;

        ok(&rpc::ConfirmResult {
            state: "Confirmed".into(),
        })
    }

    fn m_history(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::HistoryParams = parse_params(req)?;
        let entries = history::history(
            &self.db,
            params.limit,
            params.offset,
            &self.station_pubkey(),
        )
        .map_err(internal)?;
        ok(&rpc::HistoryResult { entries })
    }

    /// `transactions` — the member-relative, structured transaction view the
    /// mobile wallet renders. Correlates the log's events into one row
    /// per transaction from the querying member's vantage point.
    fn m_transactions(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::TransactionsParams = parse_params(req)?;
        let member = parse_addr(&params.address)?;
        let log = AppendLog::new(&self.db);
        let snapshot = self.ledger().map_err(internal)?;
        let station_pk = self.station_keypair().public_key();
        let transactions = transaction_view::member_transactions(
            &snapshot,
            &member,
            params.limit,
            &log,
            &station_pk,
            &self.settlement,
            &self.credit,
        );
        ok(&rpc::TransactionsResult { transactions })
    }

    /// `next_nonce` — the nonce a member's next proposal must carry. The
    /// mobile reads this before it signs a proposal, since the nonce is signed
    /// and the ledger requires it to be exactly the next in sequence.
    fn m_next_nonce(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::NextNonceParams = parse_params(req)?;
        let who = match params.address {
            Some(s) => parse_addr(&s)?,
            None => self.wallet.address,
        };
        let snapshot = self.ledger().map_err(internal)?;
        let nonce = snapshot.next_nonce(&who.public_key().to_bytes());
        ok(&rpc::NextNonceResult { nonce })
    }

    /// `cert_request` — reserve a headroom certificate for the station wallet
    /// (ADR-0021). Signs a [`CertificateRequest`] with the station wallet
    /// (the operator's identity on this socket), issues it through the engine, and
    /// returns the certificate's terms.
    fn m_cert_request(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::CertRequestParams = parse_params(req)?;
        let now = self.clock.now();
        let station = self.station_keypair();

        // The next nonce for this identity — certificate requests share the
        // member's proposal nonce sequence (ADR-0021 §1).
        let snapshot = self.ledger().map_err(internal)?;
        let nonce = snapshot.next_nonce(&self.wallet.address.public_key().to_bytes());

        let request = rrn_ledger::escrow::CertificateRequest::new(
            self.wallet.address,
            params.cap_centi,
            nonce,
            now,
        );
        let signed = rrn_ledger::escrow::SignedCertificateRequest::sign(request, &station);

        let mut engine = self.engine();
        let certificate = engine
            .submit_certificate_request(signed, now)
            .map_err(ledger_err)?;
        let c = &certificate.payload;

        ok(&rpc::CertRequestResult {
            cert_id: hex(&c.cert_id.to_bytes()),
            cap_centi: c.cap_centi,
            issued_at: c.issued_at,
            expires_at: c.expires_at,
        })
    }

    /// `cert_list` — a member's certificates still reserving headroom, returned
    /// or not: the set the issuance limit counts (ADR-0040 §1). A derived read,
    /// in content-id order.
    fn m_cert_list(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::CertListParams = parse_params(req)?;
        let who = match params.address {
            Some(s) => parse_addr(&s)?,
            None => self.wallet.address,
        };
        let now = self.clock.now();
        let snapshot = self.ledger().map_err(internal)?;
        let certificates = snapshot
            .certs_of(&who)
            .filter_map(|state| {
                let reserved_centi = state.reserved_centi(now, &self.credit);
                let c = &state.certificate.payload;
                (reserved_centi > 0).then(|| rpc::CertRow {
                    cert_id: hex(&c.cert_id.to_bytes()),
                    cap_centi: c.cap_centi,
                    consumed_centi: state.consumed_centi,
                    remaining_centi: reserved_centi,
                    issued_at: c.issued_at,
                    expires_at: c.expires_at,
                    state: match state.status {
                        rrn_ledger::escrow::CertificateStatus::Outstanding => "outstanding",
                        rrn_ledger::escrow::CertificateStatus::Returned { .. } => "returned",
                    }
                    .to_string(),
                })
            })
            .collect();
        ok(&rpc::CertListResult { certificates })
    }

    /// `cert_export` — the station-signed certificate for `cert_id` as portable
    /// `{signer, sig, body}` envelope bytes, hex-encoded. A read-only
    /// derive: the CLI's paper tools put this on a `rrncert:` wallet card so a
    /// certificate reserved online can back an offline spend. The envelope carries
    /// the station signature, and the bytes are public (a certificate reserves the
    /// member's *own* headroom).
    fn m_cert_export(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::CertExportParams = parse_params(req)?;
        let id = rrn_ledger::escrow::CertId(Hash::from_bytes(parse_record_hash(&params.cert_id)?));
        let now = self.clock.now();
        let snapshot = self.ledger().map_err(internal)?;
        let state = snapshot
            .certificate(&id)
            .ok_or_else(|| invalid_params(format!("unknown certificate {}", params.cert_id)))?;
        let live = matches!(
            state.status,
            rrn_ledger::escrow::CertificateStatus::Outstanding
        ) && now
            <= rrn_ledger::escrow::spend_admissible_until(&state.certificate.payload, &self.credit);
        if !live {
            return Err(invalid_params(format!(
                "certificate {} is not live (returned or expired); nothing to export",
                params.cert_id
            )));
        }
        let envelope = rrn_ledger::escrow::encode_certificate_envelope(&state.certificate);
        ok(&rpc::CertExportResult {
            envelope_hex: hex(&envelope),
        })
    }

    // --- station-originated DTN push (ADR-0013, ADR-0020) -----------------

    /// `dtn_push` (operator / Unix socket): originate an outbound delivery push
    /// to a named peer over the Reticulum transport. The peer is `endpoint_hex` (a
    /// bare Reticulum destination, the bench path) **or** `rrn_address` (resolved
    /// through the log-derived binding directory). Returns an accepted/**queued**
    /// acknowledgement — not a delivery confirmation; the peer's answer comes
    /// later, sealed to the member (see `dtn_pushes` / `rrn dtn status`).
    fn m_dtn_push(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DtnPushParams = parse_params(req)?;
        let bytes =
            unhex(&params.delivery_hex).ok_or_else(|| invalid_params("delivery_hex is not hex"))?;

        // Anything but a sealed delivery is INVALID_PARAMS, never queued: a push
        // goes over a carrier, which takes no plain form (ADR-0047). What it
        // holds is sealed to the peer, so nothing more can be checked here.
        let delivery = SealedDelivery::parse(bytes).map_err(|e| {
            invalid_params(match e {
                DeliveryError::NotSealed => "a push carries a sealed delivery, and this is not \
                     sealed: export it again with `rrn wallet export bundle`"
                    .to_string(),
                e => format!("not a sealed delivery: {e}"),
            })
        })?;
        // The push id is the delivery id, which the peer's answer names.
        let push_id = delivery.id().to_bytes();

        // Resolve the peer: exactly one of endpoint_hex / rrn_address. An
        // operator-supplied destination is normalized to lowercase hex (the
        // adapter reports `source_hash.hex()` lowercase, and the correlation keys
        // on an exact peer match), so an uppercase paste still correlates.
        let (endpoint, expected_station): (String, Option<[u8; 32]>) =
            match (&params.endpoint_hex, &params.rrn_address) {
                (Some(hex), None) => {
                    let hex = normalize_destination_hex(hex)?;
                    (hex, None)
                }
                (None, Some(addr)) => {
                    let address = parse_addr(addr)?;
                    let dest = self.resolve_binding(&address).ok_or_else(|| {
                        invalid_params(format!("no known transport binding for {addr}"))
                    })?;
                    (dest, Some(address.public_key().to_bytes()))
                }
                _ => {
                    return Err(invalid_params(
                        "exactly one of endpoint_hex or rrn_address is required",
                    ))
                }
            };

        // Refuse if no DTN transport is configured: the caller must not be told
        // "queued" for a push nothing will ever drain (the outbound loop is spawned
        // only when the sidecar and the LXMF adapter script are both configured).
        let Some(tx) = self.dtn_outbound.clone() else {
            return Err(invalid_params(
                "no DTN transport configured (the Reticulum sidecar / LXMF adapter is not set up); \
                 cannot originate an outbound push",
            ));
        };

        // A push id names these bytes, so the same bundle re-pushed to a
        // *different* peer (or with a different identity pin) would collide on the
        // one row — refuse that rather than silently keep the first peer. A re-push
        // to the *same* peer just returns the existing row's state (idempotent).
        let now = self.clock.now();
        if let Some(existing) = PushStore::new(&self.db).get(&push_id).map_err(internal)? {
            if existing.peer != endpoint || existing.expected_station != expected_station {
                return Err(invalid_params(
                    "this delivery is already queued to a different peer or identity; \
                     a push is keyed by its bytes",
                ));
            }
            let state = push_state_str(&existing);
            // Re-signal only a still-pending row; a terminal row is reported as-is.
            let signalled = existing.is_pending() && tx.try_send(DtnOutbound::Wake).is_ok();
            return ok(&rpc::DtnPushResult {
                push_id_hex: hex(&push_id),
                queued: existing.is_pending(),
                state: state.to_string(),
                signalled,
            });
        }

        // Insert the durable row BEFORE signalling the loop, so a crash between the
        // two loses nothing (the row is picked up on the next loop start / re-scan).
        PushStore::new(&self.db)
            .insert(
                &push_id,
                &endpoint,
                expected_station.as_ref(),
                delivery.as_bytes(),
                // What it holds cannot be seen from here, and it may be money.
                priority_to_i64(Priority::Economic),
                now,
            )
            .map_err(internal)?;

        // Best-effort wake. A full/closed channel is NOT an error to the caller —
        // the row is durable and the next loop start / periodic re-scan drains it —
        // but it is logged and reported.
        let signalled = tx.try_send(DtnOutbound::Wake).is_ok();
        if !signalled {
            tracing::warn!(
                push = %hex(&push_id),
                "DTN outbound wake channel is full/closed; the push is durable and will be \
                 re-sent on the next loop start / re-scan"
            );
        }

        ok(&rpc::DtnPushResult {
            push_id_hex: hex(&push_id),
            queued: true,
            state: "pending".to_string(),
            signalled,
        })
    }

    /// `dtn_bind` (operator / Unix socket): sign a [`TransportBinding`] for **this
    /// station's own** address at an operator-supplied Reticulum destination,
    /// append it via the same log arm a carried binding uses (so this station's own
    /// directory resolves it), and return the signed record's portable envelope
    /// bytes (hex) for the operator to carry to peers out of band.
    fn m_dtn_bind(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DtnBindParams = parse_params(req)?;
        // Canonicalize to lowercase hex before it enters a signed record peers
        // will resolve and match against a lowercase carrier-reported source.
        let destination = normalize_destination_hex(&params.destination_hex)?;
        if !rrn_protocol::binding::is_destination_hash(&destination) {
            return Err(invalid_params(
                "destination must be 32 hex characters (a Reticulum destination hash)",
            ));
        }
        let now = self.clock.now();
        let station = self.station_keypair();
        let signed = SignedPayload::sign(
            TransportBinding::new(self.wallet.address, destination, now),
            &station,
        );
        let body = to_canonical_bytes(signed.payload.clone());
        self.admit_transport_binding(&body, signed.signer, signed.signature, now)
            .map_err(BundleIngestError::refusal)?;
        ok(&rpc::DtnBindResult {
            binding_hex: hex(&binding::encode_signed(&signed)),
        })
    }

    /// `dtn_pushes` (operator / Unix socket): the tracked outbound pushes for
    /// `rrn dtn status` — peer, state (pending/answered/abandoned) and
    /// attempts. What the answer says is the member's to read.
    fn m_dtn_pushes(&self) -> Result<serde_json::Value, Refusal> {
        let rows = PushStore::new(&self.db).all().map_err(internal)?;
        let pushes = rows
            .into_iter()
            .map(|row| {
                let state = push_state_str(&row);
                rpc::DtnPushRow {
                    push_id_hex: hex(&row.push_id),
                    peer: row.peer,
                    state: state.to_string(),
                    attempts: row.attempts,
                    queued_at: row.queued_at,
                    answered_at: row.delivered_at,
                    abandoned_at: row.abandoned_at,
                }
            })
            .collect();
        ok(&rpc::DtnPushesResult { pushes })
    }

    /// `dtn_answers` (operator / Unix socket): the sealed answers that came back
    /// for pushes, for `rrn dtn answers` to write out for their members.
    fn m_dtn_answers(&self) -> Result<serde_json::Value, Refusal> {
        let answers_hex = PushStore::new(&self.db)
            .all()
            .map_err(internal)?
            .into_iter()
            .filter_map(|row| row.receipt.map(|answer| hex(&answer)))
            .collect();
        ok(&rpc::DtnAnswersResult { answers_hex })
    }

    fn m_vouch(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::VouchParams = parse_params(req)?;
        let subject = parse_addr(&params.subject)?;
        let station = self.station_keypair();

        // Stamped with the station's injected clock, so the instant it stamps is
        // the instant the bound below checks (ADR-0038 §9).
        let now = self.clock.now();
        let vouch = create_vouch_at(&station, &subject, VOUCH_COMMUNITY, &params.statement, now);
        check_issued_at(vouch.payload.issued_at, now, CLOCK_SKEW_TOLERANCE_SECS)
            .map_err(|_| invalid_params(VOUCH_ISSUED_AT_REFUSAL))?;
        let vouch_id = hex(&vouch.payload_hash().to_bytes());
        let mut log = AppendLog::new(&self.db);
        let entry = append_vouch(&mut log, vouch, now).map_err(vouch_append_err)?;
        let standing =
            ScoringContext::unbounded(&self.db, &self.station_pubkey()).map_err(internal)?;
        let effect = standing.vouch_effect(&self.wallet.address, &subject, entry.seq, now);

        ok(&rpc::VouchResult {
            vouch_id,
            effect: effect.as_str().to_string(),
            fake_cost_centi: composite_to_centi(standing.fake_cost(entry.seq)),
        })
    }

    // --- operator marketplace --------------------------------------

    /// `marketplace_search` — browse, for the CLI. The same read the mobile gets.
    fn m_marketplace_search(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        // `null` params (an absent `params` key) is a valid "everything" browse.
        let params: rpc::SearchParams = if req.params.is_null() {
            rpc::SearchParams::default()
        } else {
            parse_params(req)?
        };
        self.run_marketplace_search(params, false)
    }

    /// `marketplace_listing` — one listing in full, for the CLI.
    fn m_marketplace_listing(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ListingParams = parse_params(req)?;
        // The operator socket is anonymous for eligibility — whoever holds the
        // key is not a marketplace member with a standing to weigh.
        self.run_marketplace_listing(&params.listing_id, None)
    }

    /// `marketplace_create_listing` — publish a station-signed listing.
    ///
    /// The station's wallet is the provider, which on the operator's socket is
    /// the operator themselves; a member publishing from a phone signs their own
    /// listing instead. `community` comes from this station rather than
    /// the caller for the same reason `provider` does — both are facts about who
    /// is publishing, not choices the request gets to make.
    fn m_marketplace_create_listing(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::CreateListingParams = parse_params(req)?;
        let surface = Surface::from_tag(&params.surface).ok_or_else(|| {
            invalid_params(format!(
                "unknown surface: {} (goods, services, or commons)",
                params.surface
            ))
        })?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let oracle_tier = params
            .oracle_tier
            .unwrap_or_else(|| suggest_oracle_tier(params.amount_centi));

        let listing = rrn_marketplace::listing::Listing::new(
            self.wallet.address,
            VOUCH_COMMUNITY.to_string(),
            surface,
            params.category,
            params.title,
            params.description,
            rrn_marketplace::listing::Pricing {
                amount_centi: params.amount_centi,
                // A listing that invites offers must say so in both places, or
                // `validate` rejects it as contradictory pricing.
                model: if params.negotiable {
                    rrn_marketplace::listing::PricingModel::Negotiable
                } else {
                    rrn_marketplace::listing::PricingModel::Fixed
                },
                negotiable: params.negotiable,
            },
            availability_for(surface, params.capacity, params.next_slot),
            rrn_marketplace::listing::Requirements {
                min_reputation: params.min_reputation,
                community_member_only: params.community_member_only,
                federation_only: false,
            },
            oracle_tier,
            false,
            now,
            params.expires_at,
        )
        .map_err(domain_refusal)?;

        // A recurring service carries the standing terms a later contract
        // snapshots. `with_recurring` re-derives the id but does not re-validate,
        // so check the whole listing again — this is where "recurring only on a
        // service" and the duration/penalty rules are enforced at the boundary.
        let listing = match params.every {
            Some(ref every) => {
                let terms = recurring_terms_from(
                    every,
                    params.periods,
                    params.notice_days,
                    params.penalty_centi,
                )?;
                let listing = listing.with_recurring(terms);
                listing.validate().map_err(domain_refusal)?;
                listing
            }
            None => listing,
        };

        let listing_id = listing.id;
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::lifecycle::append_listing_created(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(listing, &station),
            now,
        )
        .map_err(marketplace_err)?;
        // Bring browse in step in the same call that published, so a listing is
        // findable the moment the command returns rather than at the next boot.
        self.reindex_listing(&listing_id);

        ok(&rpc::CreateListingResult {
            listing_id: hex(&listing_id.to_bytes()),
            oracle_tier,
        })
    }

    /// `marketplace_close_listing` — withdraw one of the station's own listings.
    ///
    /// Always `ProviderClosed`: this path signs as the provider, and the two
    /// station-signable reasons belong to the sweep and to housekeeping, not to a
    /// person asking for their offer to come down.
    fn m_marketplace_close_listing(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::CloseListingParams = parse_params(req)?;
        let listing_id = parse_listing_id(&params.listing_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();

        let record = ListingClosed {
            listing_id,
            reason: CloseReason::ProviderClosed,
            closed_at: now,
        };
        let mut log = AppendLog::new(&self.db);
        append_listing_closed(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(record, &station),
            &station_pk,
            now,
        )
        .map_err(marketplace_err)?;
        self.reindex_listing(&listing_id);

        ok(&rpc::CloseListingResult {
            listing_id: params.listing_id,
            reason: "provider_closed".into(),
        })
    }

    /// `marketplace_edit_listing` — apply a provider patch to one of the station's
    /// own listings. The listing's content id is fixed at
    /// publication; an update references it and changes only what a
    /// [`ListingPatch`](rrn_marketplace::lifecycle::ListingPatch) permits —
    /// pricing, description, availability, expiry. The current listing is read
    /// back so a partial edit (say, only `--price`) keeps every field the caller
    /// did not mention. `append_listing_updated` re-runs signer-is-provider,
    /// not-closed, non-empty-patch, and the patched listing's own validity.
    fn m_marketplace_edit_listing(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        use rrn_marketplace::lifecycle::{ExpiryPatch, ListingPatch, ListingUpdated};
        use rrn_marketplace::listing::{Pricing, PricingModel};
        let params: rpc::EditListingParams = parse_params(req)?;
        let listing_id = parse_listing_id(&params.listing_id)?;
        let station = self.station_keypair();
        let station_pk = station.public_key();

        let mut log = AppendLog::new(&self.db);
        let records = rrn_marketplace::lifecycle::listing_records(&log, &listing_id, &station_pk)
            .map_err(marketplace_err)?;
        let current = records
            .current()
            .ok_or_else(|| invalid_params(format!("no such listing: {}", params.listing_id)))?;

        // Pricing: patch only when a price or model override was given, carrying
        // the untouched half from the current listing so `--price` alone keeps the
        // model (and a model flip alone keeps the amount).
        let pricing = if params.amount_centi.is_some() || params.negotiable.is_some() {
            let negotiable = params.negotiable.unwrap_or(current.pricing.negotiable);
            Some(Pricing {
                amount_centi: params.amount_centi.unwrap_or(current.pricing.amount_centi),
                model: if negotiable {
                    PricingModel::Negotiable
                } else {
                    PricingModel::Fixed
                },
                negotiable,
            })
        } else {
            None
        };

        // Availability: rebuild from the current values with the given override,
        // clamped to what the surface allows (goods=capacity, services=next_slot).
        let availability = if params.capacity.is_some() || params.next_slot.is_some() {
            let capacity = params.capacity.or(current.availability.capacity);
            let next_slot = params.next_slot.or(current.availability.next_slot);
            Some(availability_for(current.surface, capacity, next_slot))
        } else {
            None
        };

        let expires_at = if params.clear_expiry.unwrap_or(false) {
            ExpiryPatch::Clear
        } else if let Some(t) = params.expires_at {
            ExpiryPatch::Set(t)
        } else {
            ExpiryPatch::Unchanged
        };

        let patch = ListingPatch {
            pricing,
            description: params.description,
            availability,
            expires_at,
        };
        let update = ListingUpdated {
            listing_id,
            patch,
            signed_by: self.wallet.address,
        };
        let now = self.clock.now();
        rrn_marketplace::lifecycle::append_listing_updated(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(update, &station),
            &station_pk,
            now,
        )
        .map_err(marketplace_err)?;
        self.reindex_listing(&listing_id);

        ok(&rpc::EditListingResult {
            listing_id: params.listing_id,
        })
    }

    /// `marketplace_my_listings` — every listing this station has published, in
    /// whatever state, newest first.
    fn m_marketplace_my_listings(&self) -> Result<serde_json::Value, Refusal> {
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        let listings = marketplace_view::my_listings(
            &self.db,
            &self.wallet.address,
            station,
            now,
            self.listings.standing_max_age(),
        )
        .map_err(internal)?;
        ok(&serde_json::json!({ "listings": listings }))
    }

    /// `marketplace_announce_need` — state what this station is looking for.
    ///
    /// Returns the log seq, which is how a need is named: needs are not
    /// content-addressed (see [`rrn_marketplace::need::AnnouncedNeed`]).
    fn m_marketplace_announce_need(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::AnnounceNeedParams = parse_params(req)?;
        let station = self.station_keypair();
        let need = rrn_marketplace::need::Need::new(
            self.wallet.address,
            params.category,
            params.quantity_needed,
            params.max_price_centi,
            params.valid_until,
        )
        .map_err(domain_refusal)?;

        let mut log = AppendLog::new(&self.db);
        let now = self.clock.now();
        let entry = rrn_marketplace::need::append_need_announced(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(need, &station),
            now,
        )
        .map_err(marketplace_err)?;

        ok(&rpc::AnnounceNeedResult { seq: entry.seq })
    }

    /// `marketplace_matches` — the listings answering this station's needs, one
    /// group per need. With no `seq`, every need it has announced; with one, just
    /// that need.
    fn m_marketplace_matches(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::MatchesParams = if req.params.is_null() {
            rpc::MatchesParams::default()
        } else {
            parse_params(req)?
        };
        let now = self.clock.now();
        let log = AppendLog::new(&self.db);
        let mut announced =
            rrn_marketplace::need::announced_needs(&log, &self.wallet.address).map_err(internal)?;
        if let Some(seq) = params.seq {
            announced.retain(|a| a.seq == seq);
            if announced.is_empty() {
                return Err(invalid_params(format!(
                    "no need announced by this station at log seq {seq}"
                )));
            }
        }

        let mut needs = Vec::with_capacity(announced.len());
        for entry in announced {
            // An expired need matches nothing, and `find_matches` says so by
            // returning empty. The row carries `expired` so the difference
            // between "stale" and "nothing on offer" is visible.
            let listings = marketplace_view::matches(&self.listings, &self.db, &entry.need, now)
                .map_err(internal)?;
            let expired = entry.need.has_expired(now);
            needs.push(marketplace_view::NeedMatchRow {
                seq: entry.seq,
                category: entry.need.category,
                quantity_needed: entry.need.quantity_needed,
                max_price_centi: entry.need.max_price_centi,
                valid_until: entry.need.valid_until,
                expired,
                listings,
            });
        }
        ok(&serde_json::json!({ "needs": needs }))
    }

    /// `marketplace_inquire` — open a station-signed inquiry against a listing.
    ///
    /// The station wallet is the buyer, which on the operator's socket is the
    /// operator themselves (a member inquires from a phone with their own key).
    /// The listing's requirements are checked against the operator's own
    /// standing, so an operator below a listing's floor is refused just as a
    /// member would be.
    fn m_marketplace_inquire(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::InquireParams = parse_params(req)?;
        let listing_id = parse_listing_id(&params.listing_id)?;
        let now = self.clock.now();
        let listing = self.active_listing_for_inquiry(&listing_id, now)?;
        let station = self.station_keypair();
        let opened = rrn_marketplace::inquiry::InquiryOpened::new(
            listing_id,
            self.wallet.address,
            params.message,
            params.offer_centi,
            now,
        )
        .map_err(domain_refusal)?;
        let composite = self.capped_composite(&self.wallet.address, now);
        let in_community = listing.community == VOUCH_COMMUNITY;
        let inquiry_id = opened.inquiry_id;

        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::inquiry::append_inquiry_opened(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(opened, &station),
            &listing,
            composite,
            in_community,
            now,
        )
        .map_err(marketplace_err)?;
        ok(&rpc::InquireResult {
            inquiry_id: hex(&inquiry_id.to_bytes()),
        })
    }

    /// `marketplace_inquiry_message` — send a station-signed message (optionally a
    /// counter-offer) in an inquiry the station is a party to.
    fn m_marketplace_inquiry_message(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::InquiryMessageParams = parse_params(req)?;
        let inquiry_id = parse_inquiry_id(&params.inquiry_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();
        let message = rrn_marketplace::inquiry::InquiryMessage {
            inquiry_id,
            sender: self.wallet.address,
            body: params.message,
            counter_offer_centi: params.counter_offer_centi,
            sent_at: now,
        };
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::inquiry::append_inquiry_message(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(message, &station),
            &station_pk,
            now,
        )
        .map_err(marketplace_err)?;
        ok(&rpc::InquireResult {
            inquiry_id: params.inquiry_id,
        })
    }

    /// `marketplace_inquiry_close` — end an inquiry the station is a party to:
    /// agree on a price, or decline the station's own side. A provider's decline
    /// also takes back a yes nobody has signed up to. `expired` is not available
    /// here — that outcome belongs to the sweep alone.
    fn m_marketplace_inquiry_close(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::InquiryCloseParams = parse_params(req)?;
        let inquiry_id = parse_inquiry_id(&params.inquiry_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();

        // Resolve the inquiry to learn the station's role (which decline) and the
        // price listed when the buyer asked (the fallback for an `agreed` with no
        // explicit price).
        let records = {
            let log = AppendLog::new(&self.db);
            rrn_marketplace::inquiry::inquiry_records(&log, &inquiry_id, &station_pk)
                .map_err(internal)?
                .ok_or_else(|| invalid_params("no such inquiry on this station"))?
        };
        let me = self.wallet.address;
        let outcome = match params.outcome.as_str() {
            "agreed" => rrn_marketplace::inquiry::InquiryOutcome::Agreed {
                final_price_centi: params
                    .final_price_centi
                    .unwrap_or(records.listing.pricing.amount_centi),
            },
            "declined" if records.buyer() == me => {
                rrn_marketplace::inquiry::InquiryOutcome::DeclinedByBuyer
            }
            "declined" if records.provider() == me => {
                rrn_marketplace::inquiry::InquiryOutcome::DeclinedBySeller
            }
            "declined" => return Err(invalid_params("not a party to this inquiry")),
            other => {
                return Err(invalid_params(format!(
                    "unknown outcome {other:?} (agreed or declined)"
                )))
            }
        };

        let record = rrn_marketplace::inquiry::InquiryClosed {
            inquiry_id,
            outcome,
            closed_at: now,
        };
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::inquiry::append_inquiry_closed(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(record, &station),
            &station_pk,
            now,
        )
        .map_err(marketplace_err)?;
        ok(&rpc::InquiryStateResult {
            inquiry_id: params.inquiry_id,
            state: "closed".into(),
        })
    }

    /// `marketplace_inquiry_thread` — one inquiry the station is a party to.
    fn m_marketplace_inquiry_thread(
        &self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::InquiryThreadParams = parse_params(req)?;
        self.run_inquiry_thread(&params.inquiry_id, self.wallet.address)
    }

    /// `marketplace_my_inquiries` — every inquiry the station is a party to.
    fn m_marketplace_my_inquiries(&self) -> Result<serde_json::Value, Refusal> {
        self.run_my_inquiries(self.wallet.address)
    }

    /// `marketplace_contract` — sign up to a recurring service, born from an
    /// agreed inquiry.
    ///
    /// The station wallet is the buyer, which on the operator's socket is the
    /// operator themselves (a member signs their own contract from a phone in
    /// Stage 2). The terms are snapshotted from the agreed inquiry — the listing's
    /// standing cadence and the price the two parties settled on — so the request
    /// chooses nothing but the free-form notes: everything binding was already
    /// agreed. [`append_service_contract`] re-checks all of it against the log.
    /// `marketplace_settle_inquiry` — pay for an agreed inquiry, the CLI
    /// counterpart of the mobile "Send payment" step. The station wallet must be
    /// the inquiry's buyer; the payment is a station-signed, listing-linked
    /// proposal at the granted price, which the provider then confirms through the
    /// ordinary payment flow. Idempotent: a payment already on the log for this
    /// agreement is returned rather than duplicated.
    fn m_marketplace_settle_inquiry(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::SettleInquiryParams = parse_params(req)?;
        let inquiry_id = parse_inquiry_id(&params.inquiry_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();
        let me = self.wallet.address;

        // Resolve the agreed inquiry: only its buyer pays, only the price the
        // provider granted, to the provider, linked to the listing.
        let inquiry = {
            let log = AppendLog::new(&self.db);
            rrn_marketplace::inquiry::inquiry_records(&log, &inquiry_id, &station_pk)
                .map_err(internal)?
                .ok_or_else(|| invalid_params("no such inquiry on this station"))?
        };
        if inquiry.buyer() != me {
            return Err(invalid_params("only the inquiry's buyer can settle it"));
        }
        if inquiry.listing.recurring.is_some() {
            return Err(invalid_params(
                "that listing is a recurring service, which is paid through its contract",
            ));
        }
        let final_price_centi = match inquiry.closed.as_ref().map(|c| c.outcome) {
            Some(rrn_marketplace::inquiry::InquiryOutcome::Agreed { final_price_centi }) => {
                final_price_centi
            }
            _ => return Err(invalid_params("that inquiry is not agreed")),
        };
        let provider = inquiry.provider();
        let listing_ref = ListingRef(inquiry.listing.id.to_bytes());
        // Mirror the mobile memo so the two paths read alike in history and share
        // one double-pay key: the listing title, then a short slice of the id.
        let memo = format!(
            "{} · #{}",
            inquiry.listing.title,
            &hex(&inquiry_id.to_bytes())[..8]
        );

        let snapshot = self.ledger().map_err(internal)?;

        // Idempotency: if a payment for this agreement is already on the log, return
        // it instead of signing a second one — the station-side of the guard the
        // mobile thread applies before offering the button. The memo is the key on
        // both sides, so a re-run (or a mobile that already paid) can't double-pay.
        if let Some((tx_id, state)) = snapshot.iter().find_map(|(id, state)| {
            let p = proposal_of(state)?;
            (p.memo.as_deref() == Some(memo.as_str()))
                .then(|| (hex(&id.to_bytes()), state_name(state).to_string()))
        }) {
            return ok(&rpc::ProposeResult { tx_id, state });
        }

        let nonce = snapshot.next_nonce(&me.public_key().to_bytes());
        let proposal = TransactionProposal::new(
            me,
            provider,
            final_price_centi,
            Some(memo),
            nonce,
            now,
            now + PROPOSAL_TTL_SECS,
        )
        .with_listing(listing_ref)
        // Carry the listing's declared oracle tier onto the payment as an opt-up:
        // a Tier-2 listing (e.g. a low-value medical consult) lifts an
        // otherwise Tier-1 amount up to Tier 2. `with_tier` drops the request when
        // it is not a genuine lift, so a Tier-1 listing or an amount already at
        // the listing's tier leaves the proposal at its amount-derived floor.
        .with_tier(inquiry.listing.oracle_tier);
        let tx_id = proposal.id;
        let signed: SignedProposal = SignedProposal::sign(proposal, &station);

        let mut engine = self.engine();
        engine.submit_proposal(signed, now).map_err(ledger_err)?;

        ok(&rpc::ProposeResult {
            tx_id: hex(&tx_id.to_bytes()),
            state: "Proposed".into(),
        })
    }

    fn m_marketplace_contract(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ContractParams = parse_params(req)?;
        let inquiry_id = parse_inquiry_id(&params.inquiry_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();

        // Resolve the agreed inquiry to snapshot the terms the contract commits to:
        // the listing's standing cadence and the price the grant settled on.
        let inquiry = {
            let log = AppendLog::new(&self.db);
            rrn_marketplace::inquiry::inquiry_records(&log, &inquiry_id, &station_pk)
                .map_err(internal)?
                .ok_or_else(|| invalid_params("no such inquiry on this station"))?
        };
        let recurring = inquiry
            .listing
            .recurring
            .ok_or_else(|| invalid_params("that inquiry's listing is not a recurring service"))?;
        let final_price_centi = match inquiry.closed.as_ref().map(|c| c.outcome) {
            Some(rrn_marketplace::inquiry::InquiryOutcome::Agreed { final_price_centi }) => {
                final_price_centi
            }
            _ => return Err(invalid_params("that inquiry is not agreed")),
        };

        let terms = ContractTerms {
            frequency: recurring.frequency,
            duration_periods: recurring.duration_periods,
            commons_per_period_centi: final_price_centi,
            performance_metrics: params.metrics,
            notice_period_days: recurring.notice_period_days,
            early_termination_penalty_centi: recurring.early_termination_penalty_centi,
        };
        let contract = ServiceContract::new(
            inquiry_id,
            inquiry.listing.id,
            self.wallet.address,
            inquiry.provider(),
            terms,
            now,
        )
        .map_err(domain_refusal)?;
        let contract_id = contract.contract_id;
        let signed = rrn_crypto::signed::SignedPayload::sign(contract, &station);
        // Before the floor check, so a buyer short of credit is still told why
        // the agreement itself is refused.
        check_service_contract(&AppendLog::new(&self.db), &signed, &station_pk, now)
            .map_err(marketplace_err)?;
        self.first_period_fits(&signed.payload, now)
            .map_err(|e| ledger_err(e).answered_as_invalid_params())?;

        let mut log = AppendLog::new(&self.db);
        append_service_contract(&mut log, signed, &station_pk, now).map_err(marketplace_err)?;

        // A fresh contract has charged nothing, so it stands `active` at `now`.
        ok(&rpc::ContractStateResult {
            contract_id: hex(&contract_id.to_bytes()),
            state: "active".into(),
        })
    }

    /// `marketplace_contracts` — every contract the station is a party to.
    fn m_marketplace_contracts(&self) -> Result<serde_json::Value, Refusal> {
        self.run_my_contracts(self.wallet.address)
    }

    /// `marketplace_contract_show` — one contract the station is a party to.
    fn m_marketplace_contract_show(
        &self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ContractShowParams = parse_params(req)?;
        self.run_contract_detail(&params.contract_id, self.wallet.address)
    }

    /// `marketplace_contract_terminate` — end a contract the station is a party
    /// to. Either party may; the notice window (and any penalty) is the charge
    /// sweep's to apply. A provider's termination first charges the periods
    /// already due (see [`Self::charge_before_provider_termination`]).
    fn m_marketplace_contract_terminate(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ContractTerminateParams = parse_params(req)?;
        let contract_id = parse_contract_id(&params.contract_id)?;
        let now = self.admission_instant().map_err(internal)?;
        let station = self.station_keypair();
        let station_pk = station.public_key();

        // Resolve the contract to learn which side the station is on — the record
        // must claim the party that actually signed it.
        let records = {
            let log = AppendLog::new(&self.db);
            rrn_marketplace::contract::contract_records(&log, &contract_id, &station_pk)
                .map_err(internal)?
                .ok_or_else(|| invalid_params("no such contract on this station"))?
        };
        let me = self.wallet.address;
        let terminated_by = if records.buyer() == me {
            TerminatedBy::Buyer
        } else if records.provider() == me {
            TerminatedBy::Provider
        } else {
            return Err(invalid_params("not a party to this contract"));
        };

        let signed = rrn_crypto::signed::SignedPayload::sign(
            ContractTermination {
                contract_id,
                terminated_by,
                requested_at: now,
            },
            &station,
        );
        let records =
            check_contract_termination(&AppendLog::new(&self.db), &signed, &station_pk, now)
                .map_err(marketplace_err)?;
        if terminated_by == TerminatedBy::Provider {
            self.charge_before_provider_termination(&records, now)
                .map_err(|e| internal(format!("{e:#}")))?;
        }
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::contract::append_contract_termination(&mut log, signed, &station_pk, now)
            .map_err(marketplace_err)?;

        // Report where it now stands — within its notice window (`terminating`) or
        // already past it (`ended`) — by re-reading the contract with the
        // termination on the log.
        let state = {
            let log = AppendLog::new(&self.db);
            let records =
                rrn_marketplace::contract::contract_records(&log, &contract_id, &station_pk)
                    .map_err(internal)?
                    .ok_or_else(|| internal("contract vanished after termination"))?;
            let charged = charged_periods_by_contract(&log, &self.station_pubkey());
            let periods_charged =
                charged_of(&charged, &contract_id).periods(records.total_periods());
            records.state(now, periods_charged).tag()
        };
        ok(&rpc::ContractStateResult {
            contract_id: params.contract_id,
            state: state.into(),
        })
    }

    fn m_backup_export(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::BackupExportParams = parse_params(req)?;
        let mut holders = Vec::with_capacity(params.holders.len());
        for h in &params.holders {
            holders.push(*parse_addr(h)?.public_key());
        }
        let package = RecoveryPackage::create(&self.wallet, &holders, params.threshold)
            .map_err(|e| invalid_params(format!("recovery: {e}")))?;
        let path = PathBuf::from(&params.output);
        package
            .save_to_file(&path)
            .map_err(|e| internal(format!("save recovery package: {e}")))?;

        ok(&rpc::BackupExportResult {
            recovery_path: params.output,
        })
    }

    fn m_recover_import(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::RecoverImportParams = parse_params(req)?;
        let package = RecoveryPackage::load_from_file(std::path::Path::new(&params.recovery_path))
            .map_err(|e| invalid_params(format!("load recovery package: {e}")))?;

        let mut shards = Vec::with_capacity(params.shards.len());
        for path in &params.shards {
            shards.push(read_raw_shard(path)?);
        }
        let wallet = reconstruct_wallet(&package, &shards)
            .map_err(|e| invalid_params(format!("reconstruct: {e}")))?;

        ok(&rpc::RecoverImportResult {
            restored_address: wallet.address.to_string(),
        })
    }

    // --- internal operations ------------------------------------------------

    /// Settles every transaction whose window has closed, and — for a settled
    /// payment that names a listing — attests the sale against that listing when
    /// it is a purchase the provider agreed to (see [`Core::attest_sale`]). Any
    /// other listing-linked payment settles all the same and consumes no stock.
    fn do_sweep(&mut self) -> usize {
        let now = self.clock.now();

        // Which transactions are due, and the sale each listing-linked one claims.
        // A direct pay carries no link and settles as it always has.
        let due: Vec<(TransactionId, Option<SaleClaim>)> = {
            let snapshot = match self.ledger() {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(error = %e, "settlement sweep could not read the log");
                    return 0;
                }
            };
            match self.settler().find_eligible(now) {
                Ok(ids) => ids
                    .into_iter()
                    .map(|id| (id, snapshot.get(&id).and_then(sale_claim)))
                    .collect(),
                Err(e) => {
                    tracing::warn!(error = %e, "settlement sweep: find_eligible failed");
                    return 0;
                }
            }
        };

        let mut settled = 0;
        for (tx_id, claim) in due {
            if let Err(e) = self.settler().settle(&tx_id, now) {
                tracing::warn!(error = %e, tx = ?tx_id, "could not settle a transaction");
                continue;
            }
            settled += 1;
            if let Some(claim) = claim {
                self.attest_sale(&claim, tx_id, now);
            }
        }
        settled
    }

    /// Appends a station-signed [`StockConsumed`] for a settled payment that is a
    /// purchase the provider agreed to, and refreshes the listing in browse. The
    /// settlement sweep reaches it, and so does a dispute that settles its
    /// transaction (see [`Core::attest_settled_sale`]).
    ///
    /// The station signs this under its ADR-0005 authority, so it attests only
    /// what the provider consented to (ADR-0010 "Linking transactions to
    /// listings"): a positive payment from the buyer to the listing's provider,
    /// matching an agreed inquiry on that listing at exactly that price which no
    /// earlier attested payment has used. A `listing_id` on a proposal is only the
    /// payer's claim, so any other payment naming a listing — to someone else, a
    /// payment request, a price nobody agreed — consumes nothing. Only a listing
    /// still on offer that *tracks* stock is decremented at all.
    ///
    /// The listing's attestations are re-read on every call, so two payments
    /// settling in one sweep against one agreement consume one unit.
    /// Declining to attest is not an error: the settlement it follows already
    /// stands.
    fn attest_sale(&mut self, claim: &SaleClaim, tx_id: TransactionId, now: i64) {
        let station = self.station_keypair();
        let station_pk = station.public_key();

        let log = AppendLog::new(&self.db);
        let listing = match rrn_marketplace::lifecycle::compute_state(
            &log,
            &claim.listing_id,
            &station_pk,
            now,
        ) {
            Ok(Some(ListingState::Active(l))) if l.availability.capacity.is_some() => l,
            _ => return,
        };

        let entitled = match rrn_marketplace::inquiry::all_inquiry_records(&log, &station_pk) {
            Ok(inquiries) => rrn_marketplace::inquiry::purchases_entitled(
                &inquiries,
                &listing,
                &claim.buyer,
                &claim.payee,
                claim.amount_centi,
            ),
            Err(e) => {
                tracing::warn!(error = %e, "could not read inquiries to attest a sale");
                return;
            }
        };
        let consumed =
            match rrn_marketplace::lifecycle::listing_records(&log, &claim.listing_id, &station_pk)
            {
                Ok(records) => records.consumed,
                Err(e) => {
                    tracing::warn!(error = %e, "could not read a listing to attest a sale");
                    return;
                }
            };
        let snapshot = match self.ledger() {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, tx = ?tx_id, "could not read the log to attest a sale");
                return;
            }
        };
        // Units this buyer's agreements at this price have already taken: every
        // distinct attested payment that resolves to the same payer and amount. An
        // attestation whose payment the snapshot does not hold counts toward nothing.
        let mut prior_txs = BTreeSet::new();
        for c in &consumed {
            let same_purchase = snapshot
                .get(&c.tx_id)
                .and_then(proposal_of)
                .is_some_and(|p| p.sender == claim.buyer && p.amount_centi == claim.amount_centi);
            if same_purchase {
                prior_txs.insert(c.tx_id);
            }
        }
        if prior_txs.contains(&tx_id) {
            return; // already attested; a second record would be inert
        }
        if prior_txs.len() >= entitled {
            tracing::info!(
                tx = ?tx_id,
                listing = ?claim.listing_id,
                prior = prior_txs.len(),
                entitled,
                "listing-linked payment consumes no stock: not an agreed purchase from the provider"
            );
            return;
        }

        let record = StockConsumed {
            listing_id: claim.listing_id,
            tx_id,
            consumed_at: now,
        };
        let mut log = AppendLog::new(&self.db);
        match append_stock_consumed(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(record, &station),
            &station_pk,
            now,
        ) {
            Ok(_) => self.reindex_listing(&claim.listing_id),
            Err(e) => tracing::warn!(error = %e, "could not attest a sale"),
        }
    }

    /// [`Core::attest_sale`] for a transaction a dispute has just settled
    /// (ADR-0014 §5, §6).
    fn attest_settled_sale(&mut self, tx_id: TransactionId, now: i64) {
        let claim = match self.ledger() {
            Ok(snapshot) => snapshot.get(&tx_id).and_then(sale_claim),
            Err(e) => {
                tracing::warn!(error = %e, tx = ?tx_id, "could not read the log to attest a disputed sale");
                return;
            }
        };
        if let Some(claim) = claim {
            self.attest_sale(&claim, tx_id, now);
        }
    }

    fn do_refresh_reputation(&mut self) -> usize {
        let now = self.clock.now();
        match rrn_reputation::snapshot::refresh_all_snapshots(&self.db, now, &self.station_pubkey())
        {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(error = %e, "reputation snapshot refresh failed");
                0
            }
        }
    }

    // --- marketplace index maintenance -----------------------------

    /// Rebuilds the listing index from a full log replay.
    ///
    /// Run once at startup, unconditionally. Nothing appends to the log while the
    /// station is down, so the index a previous run left behind is *usually*
    /// still correct — but "usually" is the wrong standard for a derived view
    /// with no transaction binding it to the log (ADR-0010 accepted exactly this
    /// drift when it chose tantivy over FTS5), and the log is the only thing that
    /// can settle it. One replay per boot buys the guarantee that browse never
    /// serves a listing state the log disagrees with.
    ///
    /// A failure here is logged and tolerated: browse degrades to empty, and
    /// every other thing the station does is unaffected. The index is
    /// authoritative over nothing, so it must never be able to keep a station
    /// from starting.
    fn rebuild_listing_index(&mut self) {
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        let log = AppendLog::new(&self.db);
        match self.listings.rebuild(&self.db, &log, station, now) {
            Ok(0) => {}
            Ok(n) => tracing::info!(listings = n, "rebuilt the marketplace index"),
            Err(e) => tracing::warn!(
                error = %e,
                "marketplace index rebuild failed; browse will be empty until the next restart"
            ),
        }
    }

    /// Brings one listing's index entry back in step with the log.
    ///
    /// Called after anything that could have changed a listing — a local append,
    /// a replicated entry — with the id that record named. The state comes from
    /// the log via `compute_state`, so an entry written by someone not entitled
    /// to write it changes nothing here either: this re-derives rather than
    /// applying the record it was told about.
    ///
    /// A listing no longer on offer is *removed* from the index rather than
    /// updated, because the index exists to answer "what can I buy".
    fn reindex_listing(&self, listing_id: &ListingId) {
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        let log = AppendLog::new(&self.db);
        let state = match rrn_marketplace::lifecycle::compute_state(&log, listing_id, station, now)
        {
            Ok(Some(state)) => state,
            // Nothing valid on the log for this id — an impostor's record, or a
            // record about a listing this station never saw created.
            Ok(None) => return,
            Err(e) => {
                tracing::error!(error = %e, "could not compute listing state for reindex");
                return;
            }
        };

        let result = match (&state, state.listing()) {
            (ListingState::Active(_), Some(listing)) => {
                self.listings
                    .upsert(&self.db, listing, &state, &self.station_pubkey())
            }
            _ => self.listings.remove(&self.db, listing_id),
        };
        if let Err(e) = result {
            tracing::error!(error = %e, "could not update the marketplace index");
        }
    }

    /// Closes every listing whose expiry has passed, with a station-signed
    /// [`ListingClosed`] (ADR-0005's station-as-signer pattern).
    ///
    /// `Expired` is a *derived* state, not a record: readers already treat it as
    /// off the market, so this sweep is not what makes an expired listing
    /// unbuyable — it is what turns a derivation everyone recomputes into a fact
    /// on the log, which is what a peer replicating this log later needs. The
    /// station may sign this reason and never `ProviderClosed` (a station must
    /// not be able to claim a provider withdrew an offer).
    fn do_expire_listings(&mut self) -> usize {
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();

        let log = AppendLog::new(&self.db);
        let expired: Vec<ListingId> =
            match rrn_marketplace::lifecycle::compute_all(&log, &station_pk, now) {
                Ok(states) => states
                    .into_iter()
                    .filter(|(_, state)| matches!(state, ListingState::Expired { .. }))
                    .map(|(id, _)| id)
                    .collect(),
                Err(e) => {
                    tracing::warn!(error = %e, "listing expiry sweep could not read the log");
                    return 0;
                }
            };
        if expired.is_empty() {
            return 0;
        }

        let mut closed = 0;
        for listing_id in expired {
            let record = ListingClosed {
                listing_id,
                reason: CloseReason::ExpirationReached,
                closed_at: now,
            };
            let mut log = AppendLog::new(&self.db);
            match append_listing_closed(
                &mut log,
                rrn_crypto::signed::SignedPayload::sign(record, &station),
                &station_pk,
                now,
            ) {
                Ok(_) => closed += 1,
                // Most likely a race with a provider's own close landing first,
                // which is a fine outcome — the listing is closed either way.
                Err(e) => tracing::warn!(error = %e, "could not close an expired listing"),
            }
            // Drop it from browse whether or not the append succeeded: it is
            // past its expiry either way, and an expired listing has no business
            // in the index. Only the listings this sweep found are touched —
            // re-deriving the whole corpus here would cost one index writer per
            // listing on the station's single thread, to change the few that
            // moved.
            if let Err(e) = self.listings.remove(&self.db, &listing_id) {
                tracing::warn!(error = %e, "could not drop an expired listing from the index");
            }
        }
        closed
    }

    /// Closes every inquiry gone quiet past the TTL with a station-signed
    /// `InquiryClosed { Expired }`, mirroring [`Self::do_expire_listings`].
    ///
    /// Inquiries are not indexed, so there is nothing to drop from a cache here —
    /// this only writes the terminal record a stale thread already reads as. A
    /// close that races a party's own decline is a fine outcome: the inquiry is
    /// closed either way, and the loser's append is refused as already-closed.
    fn do_expire_inquiries(&mut self) -> usize {
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();

        let stale: Vec<rrn_marketplace::inquiry::InquiryId> = {
            let log = AppendLog::new(&self.db);
            match rrn_marketplace::inquiry::all_inquiry_records(&log, &station_pk) {
                Ok(all) => all
                    .into_iter()
                    .filter(|(_, records)| records.is_stale(now))
                    .map(|(id, _)| id)
                    .collect(),
                Err(e) => {
                    tracing::warn!(error = %e, "inquiry expiry sweep could not read the log");
                    return 0;
                }
            }
        };
        if stale.is_empty() {
            return 0;
        }

        let mut closed = 0;
        for inquiry_id in stale {
            let record = rrn_marketplace::inquiry::InquiryClosed {
                inquiry_id,
                outcome: rrn_marketplace::inquiry::InquiryOutcome::Expired,
                closed_at: now,
            };
            let mut log = AppendLog::new(&self.db);
            match rrn_marketplace::inquiry::append_inquiry_closed(
                &mut log,
                rrn_crypto::signed::SignedPayload::sign(record, &station),
                &station_pk,
                now,
            ) {
                Ok(_) => closed += 1,
                Err(e) => tracing::warn!(error = %e, "could not close an expired inquiry"),
            }
        }
        closed
    }

    /// Executes every service contract's due periods as direct debits, and levies
    /// the early-termination penalty on a terminated contract once its notice
    /// window has closed.
    ///
    /// The buyer's one `ServiceContract` signature pre-authorized every period, so
    /// no party is present to sign the individual charges: the station appends a
    /// station-signed [`ContractCharge`] per due period, exactly as it signs a
    /// settlement no transacting party is present for. `periods_charged` — the
    /// count this crate treats as an input — is read back from the ledger's own
    /// charge records, not held anywhere, so a boot-time re-sweep replays the same
    /// verdict and the `(contract_ref, period_index)` idempotency key in the
    /// balance fold makes a re-charge inert.
    ///
    /// A charge that races a duplicate (a gossiped record, an overlapping sweep)
    /// costs at most a redundant log entry that folds to nothing.
    ///
    /// No charge takes its debtor below the debt floor (ADR-0018 Clarification
    /// 2026-10-12, point 2): before each period or penalty is appended, the
    /// floor check runs against whoever it debits. A charge that does not fit is
    /// not appended; that contract stops for this sweep and the period is retried
    /// on the next one while it is still due. The snapshot the check reads is
    /// derived once per sweep, and the charges this sweep appends are carried
    /// beside it so a debtor with several contracts is checked against all of
    /// them.
    fn do_charge_contracts(&mut self) -> usize {
        let now = self.clock.now();
        let station = self.station_keypair();
        let station_pk = station.public_key();

        // Every contract on the log, and — per contract — the period indices the
        // ledger has already charged, captured in one pass before we append.
        let (contracts, charged) = {
            let log = AppendLog::new(&self.db);
            let contracts = match all_contract_records(&log, &station_pk) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(error = %e, "contract charge sweep could not read the log");
                    return 0;
                }
            };
            (
                contracts,
                charged_periods_by_contract(&log, &self.station_pubkey()),
            )
        };

        let mut floor = ChargeFloor::default();
        let mut appended = 0;
        for (id, records) in contracts {
            let contract_ref = ContractRef(id.to_bytes());
            let already = charged_of(&charged, &id);
            let mut periods_charged = already.periods(records.total_periods());

            // Catch up periods due since the last sweep — after downtime a
            // contract can owe several at once — but at most
            // `MAX_CHARGES_PER_CONTRACT_PER_SWEEP` of them, so no one contract
            // holds the core thread; the rest of the backlog lands next sweep.
            match self.charge_due_periods(
                &mut floor,
                &records,
                periods_charged,
                MAX_CHARGES_PER_CONTRACT_PER_SWEEP,
                &station,
                now,
            ) {
                Ok(charged_now) => {
                    periods_charged += charged_now;
                    appended += charged_now as usize;
                }
                Err(e) => {
                    tracing::warn!(
                        contract = %hex(&contract_ref.0),
                        error = %e,
                        "contract charge sweep stopped on a station fault"
                    );
                    continue;
                }
            }

            // Once, after the notice window closes on an early termination, levy
            // the penalty on whoever ended it: the buyer pays the provider (the
            // usual direction), or the provider pays the buyer (the reversed sign
            // the balance fold reads as provider→buyer). A contract that ran its
            // full course reads `Completed`, never `Terminated`, so it never pays.
            //
            // Only once every billable period is charged: a sweep stopped by the
            // per-sweep cap reads a `periods_charged` short of what is owed, and
            // a termination taking effect inside the final period would then
            // read as early termination, with a penalty that an up-to-date
            // station would never have charged. Waiting until the backlog clears
            // makes the outcome the same however long the station was down.
            let penalty = records.contract.terms.early_termination_penalty_centi;
            let backlog_clear = records.next_due_charge(now, periods_charged).is_none();
            let waived = records.penalty_waived(already.periods_before_termination(&records));
            let penalty_due = penalty > 0 && backlog_clear && !already.penalty_charged && !waived;
            if penalty_due {
                if let ContractState::Ended {
                    reason: EndReason::Terminated { by, early: true },
                    ..
                } = records.state(now, periods_charged)
                {
                    let amount_centi = match by {
                        TerminatedBy::Buyer => penalty,
                        TerminatedBy::Provider => -penalty,
                    };
                    let charge = ContractCharge {
                        contract_ref,
                        buyer: records.buyer(),
                        provider: records.provider(),
                        amount_centi,
                        period_index: PENALTY_PERIOD_INDEX,
                        charged_at: now,
                    };
                    match self.charge_within_floor(&mut floor, charge, &station, now) {
                        Ok(landed) => appended += usize::from(landed),
                        Err(e) => tracing::warn!(
                            contract = %hex(&contract_ref.0),
                            error = %e,
                            "contract charge sweep could not levy a penalty"
                        ),
                    }
                }
            }
        }
        appended
    }

    /// Refuses a service contract whose buyer's committed position does not cover
    /// its first period (ADR-0018 Clarification 2026-10-12, point 2). Period 0 is
    /// due at admission, so this is the floor check for the charge the contract
    /// makes first; every later period is checked when the sweep charges it.
    /// Runs at every door a contract is admitted through.
    fn first_period_fits(&self, contract: &ServiceContract, now: i64) -> rrn_ledger::Result<()> {
        let snapshot = self.ledger()?;
        rrn_ledger::credit::check_floor(
            &snapshot,
            &contract.buyer,
            contract.terms.commons_per_period_centi,
            now,
            &self.credit,
        )
    }

    /// Charges `records`' periods due at `now`, oldest first, starting after the
    /// `periods_charged` already billed, and returns how many it appended. It
    /// stops when no period is due, after `cap` charges, or at the first period
    /// that would take the buyer below the debt floor, which stays due. A ledger
    /// that cannot be derived or a charge the log will not take is an error, never
    /// a stop: no caller may read a station fault as the buyer's arrears.
    fn charge_due_periods(
        &self,
        floor: &mut ChargeFloor,
        records: &ContractRecords,
        periods_charged: u32,
        cap: u32,
        station: &Keypair,
        now: i64,
    ) -> anyhow::Result<u32> {
        let mut charged_now = 0;
        while charged_now < cap {
            let Some(index) = records.next_due_charge(now, periods_charged + charged_now) else {
                break;
            };
            let charge = ContractCharge {
                contract_ref: ContractRef(records.contract.contract_id.to_bytes()),
                buyer: records.buyer(),
                provider: records.provider(),
                amount_centi: records.contract.terms.commons_per_period_centi,
                period_index: index,
                charged_at: now,
            };
            if !self.charge_within_floor(floor, charge, station, now)? {
                break;
            }
            charged_now += 1;
        }
        Ok(charged_now)
    }

    /// Before a provider's termination is appended, charges every period of its
    /// contract due at `now`, the termination's
    /// [admission instant](Self::admission_instant), so a period the termination
    /// finds uncharged is one the buyer's debt floor refused, not one the sweep
    /// had yet to reach (ADR-0010 Clarification (2026-12-07)).
    fn charge_before_provider_termination(
        &self,
        records: &ContractRecords,
        now: i64,
    ) -> anyhow::Result<()> {
        let charged =
            charged_periods_by_contract(&AppendLog::new(&self.db), &self.station_pubkey());
        let periods_charged =
            charged_of(&charged, &records.contract.contract_id).periods(records.total_periods());
        self.charge_due_periods(
            &mut ChargeFloor::default(),
            records,
            periods_charged,
            records.total_periods(),
            &self.station_keypair(),
            now,
        )?;
        Ok(())
    }

    /// Appends one station-signed [`ContractCharge`] if it keeps its debtor at or
    /// above the debt floor (the buyer for a period or a buyer-paid penalty, the
    /// provider for a provider-paid one), returning whether it landed. The check
    /// reads `floor`'s snapshot, derived on first use, plus the charges appended
    /// against it since. A floor refusal is logged and answered `false`; a ledger
    /// that cannot be derived or an append the log refuses is an error.
    fn charge_within_floor(
        &self,
        floor: &mut ChargeFloor,
        charge: ContractCharge,
        station: &Keypair,
        now: i64,
    ) -> anyhow::Result<bool> {
        anyhow::ensure!(
            !floor.derive_failed,
            "the ledger could not be derived earlier in this pass"
        );
        let snapshot = match floor.snapshot.take() {
            Some(snapshot) => snapshot,
            None => self
                .ledger()
                .inspect_err(|_| floor.derive_failed = true)
                .context("could not derive the ledger for a contract charge")?,
        };
        let (debtor, debit) = if charge.amount_centi >= 0 {
            (charge.buyer, charge.amount_centi)
        } else {
            (charge.provider, charge.amount_centi.saturating_neg())
        };
        let debit = floor.debit_against_snapshot(&debtor, debit);
        let snapshot = floor.snapshot.insert(snapshot);
        if let Err(e) = rrn_ledger::credit::check_floor(snapshot, &debtor, debit, now, &self.credit)
        {
            tracing::info!(
                contract = %hex(&charge.contract_ref.0),
                period = charge.period_index,
                error = %e,
                "contract charge deferred: it would cross the debtor's debt floor"
            );
            return Ok(false);
        }
        AppendLog::new(&self.db)
            .append(
                rrn_crypto::signed::SignedPayload::sign(charge, station),
                now,
            )
            .context("could not append a contract charge")?;
        floor.record(&charge);
        Ok(true)
    }

    /// The `created_at` the log will stamp an entry appended now: the clock
    /// reading, raised to the tail's if the clock stepped backward (ADR-0022 §6).
    /// A termination door charges and admits at this instant, so a period that
    /// reads as due at the termination's admission was due when the door charged.
    fn admission_instant(&self) -> anyhow::Result<i64> {
        let now = self.clock.now();
        let tail = AppendLog::new(&self.db).tail()?;
        Ok(tail.map_or(now, |tail| now.max(tail.created_at)))
    }

    fn tail_seq(&self) -> u64 {
        AppendLog::new(&self.db)
            .tail()
            .ok()
            .flatten()
            .map(|e| e.seq)
            .unwrap_or(0)
    }

    /// One page of the log for the peer port: at most `limit` (clamped to
    /// `1..=MAX_LOG_RANGE_ENTRIES`) entries and about `MAX_LOG_RANGE_PAGE_BYTES`
    /// of payload, read in one bounded SQL query, plus the seq after the last
    /// entry served (`from_seq` when the page is empty). A read error is logged
    /// and answered `None`, so the puller's round fails visibly instead of
    /// reading an empty page as "nothing more".
    fn do_log_range(
        &self,
        from_seq: u64,
        to_seq: u64,
        limit: u32,
    ) -> Option<(Vec<WireEntry>, u64)> {
        let limit = limit.clamp(1, MAX_LOG_RANGE_ENTRIES);
        let page = match AppendLog::new(&self.db).range_within(
            from_seq,
            to_seq,
            limit,
            MAX_LOG_RANGE_PAGE_BYTES,
        ) {
            Ok(page) => page,
            Err(e) => {
                tracing::warn!(error = %e, "log_range read error");
                return None;
            }
        };
        let next_from_seq = page.last().map_or(from_seq, |e| e.seq.saturating_add(1));
        let entries = page
            .iter()
            .map(|e| WireEntry::from_stored(&e.payload))
            .collect();
        Some((entries, next_from_seq))
    }

    fn do_append_entries(&mut self, entries: Vec<WireEntry>) -> Option<usize> {
        // Only a replica applies pulled entries (ADR-0020 §7): this is the
        // read-replica gossip path. A writer never pulls — the daemon does not
        // even spawn the gossip client for a writer — so reaching this on a
        // writer is a bug or a hostile caller; refuse and append nothing, which
        // keeps the single-writer property (ADR-0020 §1) true regardless of how
        // this was reached, not only because the loop was not spawned.
        if self.role != crate::config::StationRole::Replica {
            if !entries.is_empty() {
                tracing::warn!(
                    count = entries.len(),
                    "refusing peer log entries: this station is a writer and never pulls \
                     (ADR-0020 §1/§7)"
                );
            }
            return Some(0);
        }
        let mut appended = 0;
        let mut complete = true;
        // Listings a replicated entry claims to be about, so the browse index
        // can be brought back in step below. Collected rather than reindexed
        // inline because each reindex reads every listing record, and a gossip round can
        // carry many records for one listing.
        let mut touched: Vec<ListingId> = Vec::new();
        // Replicas re-stamp admission time from their own clock (ADR-0022 §1);
        // one reading for the whole gossip round is fine — the log's monotone
        // clamp keeps them non-decreasing in receipt order.
        let now = self.clock.now();
        let mut log = AppendLog::new(&self.db);
        for w in entries {
            let stored = match w.to_stored() {
                Some(s) => s,
                None => {
                    tracing::warn!("dropping malformed peer entry");
                    continue;
                }
            };
            let listing = touched_listing(&stored.bytes);
            let applied = match is_held_charter(&log, &stored.bytes) {
                Ok(true) => Ok(None),
                Ok(false) => log.append_raw(stored, now),
                Err(e) => Err(e),
            };
            match applied {
                Ok(Some(_)) => {
                    appended += 1;
                    if let Some(id) = listing {
                        if !touched.contains(&id) {
                            touched.push(id);
                        }
                    }
                }
                Ok(None) => {} // already held — dedup
                Err(rrn_storage::Error::InvalidSignature) => {
                    // A peer's entry that fails signature verification is
                    // skipped for good — never trust a peer's bytes.
                    tracing::warn!("rejecting peer log entry: invalid signature");
                }
                Err(e) => {
                    // A storage failure is not the entry's fault: stop here and
                    // report the page incomplete, so the puller re-reads it
                    // rather than stepping past entries it never applied.
                    tracing::warn!(error = %e, "failed to apply peer log entry");
                    complete = false;
                    break;
                }
            }
        }
        for listing_id in &touched {
            self.reindex_listing(listing_id);
        }
        complete.then_some(appended)
    }

    // --- governance ----------------------------------------------

    fn m_governance_charter(&self) -> Result<serde_json::Value, Refusal> {
        let station = self.wallet.address.public_key();
        ok(&governance_view::charter_view(&self.db, station).map_err(internal)?)
    }

    fn governance_memo(&self) -> Option<std::cell::RefMut<'_, ConcludedMemo>> {
        (self.role == crate::config::StationRole::Writer).then(|| self.governance_memo.borrow_mut())
    }

    fn m_governance_proposals(&self) -> Result<serde_json::Value, Refusal> {
        let station = self.wallet.address.public_key();
        let mut memo = self.governance_memo();
        let proposals = governance_view::proposals_view(
            &self.db,
            self.clock.now(),
            station,
            memo.as_deref_mut(),
        )
        .map_err(internal)?;
        Ok(serde_json::json!({ "proposals": proposals }))
    }

    fn m_governance_proposal(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovProposalParams = parse_params(req)?;
        let id = parse_proposal_id(&params.proposal_id)?;
        let station = self.wallet.address.public_key();
        let mut memo = self.governance_memo();
        match governance_view::proposal_view(
            &self.db,
            &id,
            self.clock.now(),
            station,
            memo.as_deref_mut(),
        )
        .map_err(internal)?
        {
            Some(detail) => ok(&detail),
            None => Err(invalid_params(format!(
                "no proposal {}",
                params.proposal_id
            ))),
        }
    }

    fn m_governance_statutes(&self) -> Result<serde_json::Value, Refusal> {
        let station = self.wallet.address.public_key();
        let mut memo = self.governance_memo();
        let statutes = governance_view::statutes_view(
            &self.db,
            self.clock.now(),
            station,
            memo.as_deref_mut(),
        )
        .map_err(internal)?;
        Ok(serde_json::json!({ "statutes": statutes }))
    }

    /// `governance_init_charter` — create and publish the genesis Charter. With no
    /// founder keys the station wallet is the sole founder (the solo bootstrap);
    /// otherwise the supplied secret keys are the founding set.
    fn m_governance_init_charter(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovInitCharterParams = parse_params(req)?;
        let station = self.station_keypair();
        let now = self.clock.now();
        self.ensure_charter_not_frozen(now)?;
        // Refuse to mint a second genesis charter (the same guard `charter_begin`
        // carries). Without it, re-running init-charter writes a fresh v1 charter that
        // `founder_charter` (highest-version, latest-seq) would then return, silently
        // moving the community id / founding set that `emergency_timeline` anchors an
        // active emergency's legitimacy on — rewriting past-activation history and
        // breaking the replica-determinism the genesis-charter resolution relies on.
        if latest_charter(&self.db).map_err(internal)?.is_some() {
            return Err(invalid_params(
                "a charter already exists for this community (pending or published)",
            ));
        }

        let founders: Vec<Keypair> = if params.founder_secrets_hex.is_empty() {
            vec![station.clone()]
        } else {
            let mut keys = Vec::with_capacity(params.founder_secrets_hex.len());
            for h in &params.founder_secrets_hex {
                keys.push(parse_secret_keypair(h)?);
            }
            keys
        };

        let charter_params = CharterParams {
            version: 1,
            community_id: params.community_id,
            founding_principles: params.founding_principles,
            rights_floor: params.rights_floor,
            governance_structure: rrn_governance::charter::GovernanceStructure::default(),
            amendment_rules: rrn_governance::charter::AmendmentRules::default(),
            founders: founders
                .iter()
                .map(|k| Address::from_public_key(k.public_key()))
                .collect(),
            created_at: now,
            previous_hash: None,
        };
        let signed = create_charter(charter_params, &founders).map_err(domain_refusal)?;
        let charter_hash = signed.charter_hash().to_string();
        let version = signed.charter().version;

        self.append_charter_enrolling_founders(&signed, true, now)
            .map_err(|e| match e {
                CharterAppendError::Refused(e) => governance_write_err(e),
                CharterAppendError::Internal(e) => internal(e),
            })?;
        ok(&rpc::GovCharterResult {
            charter_hash,
            version,
        })
    }

    /// `governance_charter_begin` — open a distributed founding ceremony. The
    /// operator declares the founders **by address** (not by secret key), so
    /// founders who hold their keys on a phone can take part: the coordinator
    /// station fixes the Charter body (including a single `created_at`), adds its
    /// own signature if it is itself a founder, and appends it as a *pending*
    /// Charter. Each remaining founder then signs the same body on their own
    /// device and submits the signature (`governance_submit_charter_signature`
    /// over the channel, or `governance_add_charter_signature` locally); the
    /// Charter publishes automatically once the founder threshold is met.
    fn m_governance_charter_begin(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovCharterBeginParams = parse_params(req)?;
        if latest_charter(&self.db).map_err(internal)?.is_some() {
            return Err(invalid_params(
                "a charter already exists for this community (pending or published)",
            ));
        }
        let station = self.station_keypair();
        let now = self.clock.now();
        self.ensure_charter_not_frozen(now)?;

        let mut founders = Vec::with_capacity(params.founders.len());
        for a in &params.founders {
            founders.push(parse_addr(a)?);
        }

        let charter_params = CharterParams {
            version: 1,
            community_id: params.community_id,
            founding_principles: params.founding_principles,
            rights_floor: params.rights_floor,
            governance_structure: rrn_governance::charter::GovernanceStructure::default(),
            amendment_rules: rrn_governance::charter::AmendmentRules::default(),
            founders,
            created_at: now,
            previous_hash: None,
        };
        // The coordinator co-signs at once only if it is itself a declared founder.
        let self_signer: Vec<Keypair> = if charter_params.founders.contains(&self.wallet.address) {
            vec![station.clone()]
        } else {
            vec![]
        };
        let signed = create_charter(charter_params, &self_signer).map_err(domain_refusal)?;

        self.append_charter_enrolling_founders(&signed, false, now)
            .map_err(|e| match e {
                CharterAppendError::Refused(e) => governance_write_err(e),
                CharterAppendError::Internal(e) => internal(e),
            })?;
        ok(&self.pending_charter_view(&signed))
    }

    /// `governance_pending_charter` — the state of the founding ceremony: the
    /// Charter body being signed, which founders have signed, the threshold, and
    /// whether it has published. `None` before any `charter-begin`.
    fn m_governance_pending_charter(&self) -> Result<serde_json::Value, Refusal> {
        match latest_charter(&self.db).map_err(internal)? {
            Some(signed) => ok(&self.pending_charter_view(&signed)),
            None => ok(&serde_json::json!({ "exists": false })),
        }
    }

    /// `governance_add_charter_signature` — ingest a founder signature collected
    /// out of band (e.g. another station founder ran `governance charter-sign`).
    /// The channel path (`channel_governance_submit_charter_signature`) is the
    /// same logic keyed off the authenticated mobile instead.
    fn m_governance_add_charter_signature(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovAddCharterSignatureParams = parse_params(req)?;
        let signer = parse_pubkey_hex(&params.signer_pubkey_hex)?;
        let signature = parse_signature_hex(&params.signature_hex)?;
        let signed = self.ingest_charter_signature(signer, signature)?;
        ok(&self.pending_charter_view(&signed))
    }

    /// `governance_charter_sign` — sign a Charter body's canonical bytes with this
    /// station's own wallet, returning the `(signer, signature)` pair with the
    /// charter it signed. A founder station runs this on the body the coordinator
    /// shares (its `body_hex`) and hands the signature back — the CLI counterpart
    /// of a phone signing over the channel. It does not itself touch the log.
    ///
    /// The station key signs only what it can show: the exact canonical encoding
    /// of a valid genesis Charter that names this station as a founder, and, when
    /// the operator supplies one, whose hash is the one they expect.
    fn m_governance_charter_sign(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovCharterSignParams = parse_params(req)?;
        let body = unhex(params.charter_body_hex.trim())
            .ok_or_else(|| invalid_params("charter_body_hex is not valid hex"))?;
        let charter = from_canonical_bytes::<rrn_governance::charter::Charter>(&body)
            .map_err(|_| invalid_params("charter_body_hex is not a valid Charter body"))?;
        if to_canonical_bytes(charter.clone()) != body {
            return Err(invalid_params(
                "charter_body_hex is not the canonical encoding of a Charter",
            ));
        }
        charter
            .validate()
            .map_err(|e| invalid_params(format!("the charter is invalid: {e}")))?;
        if charter.version != 1 || charter.previous_hash.is_some() {
            return Err(invalid_params(
                "only a genesis Charter body can be founder-signed",
            ));
        }
        if !charter.founders.contains(&self.wallet.address) {
            return Err(invalid_params(
                "this station is not a declared founder of that Charter",
            ));
        }
        let charter_hash = charter.hash();
        if let Some(expected) = &params.expected_charter_hash {
            if !expected.trim().eq_ignore_ascii_case(&charter_hash.to_hex()) {
                return Err(invalid_params(format!(
                    "the charter hashes to {charter_hash}, not the expected {}",
                    expected.trim()
                )));
            }
        }
        let station = self.station_keypair();
        let signature = station.sign(&body);
        ok(&rpc::GovCharterSignResult {
            charter_hash: charter_hash.to_hex(),
            charter: governance_view::charter_view_of(&charter),
            signer_pubkey_hex: hex(&station.public_key().to_bytes()),
            signature_hex: hex(&signature.to_bytes()),
        })
    }

    /// Adds one founder's remote signature to the pending Charter and re-appends
    /// it, publishing (a threshold-clearing append) once enough founders have
    /// signed. Shared by the local and channel entry points; returns the updated
    /// Charter.
    fn ingest_charter_signature(
        &mut self,
        signer: PublicKey,
        signature: Signature,
    ) -> Result<SignedCharter, Refusal> {
        let mut signed = latest_charter(&self.db).map_err(internal)?.ok_or_else(|| {
            invalid_params("no founding charter in progress; run governance charter-begin")
        })?;
        if signed.verify_founders().is_ok() {
            return Err(invalid_params(
                "the charter has already published; no more signatures are needed",
            )
            .explained_by(&StationReason::CharterAlreadyPublished));
        }
        signed
            .add_remote_signature(signer, signature)
            .map_err(domain_refusal)?;
        let station = self.station_keypair();
        let now = self.clock.now();
        // §3b founder-charter freeze: do not advance the founding ceremony while an
        // emergency is active (ADR-0023 §3b).
        if emergency::is_emergency_active_now(&self.db, now, &station.public_key())
            .map_err(internal)?
        {
            return Err(invalid_params(
                "the charter is frozen while an emergency is active (ADR-0023 §3b)",
            ));
        }
        // Threshold-clearing appends publish (verify_founders holds) and enroll
        // the founders in the same batch; short of it, the Charter stays pending
        // — both are the same append, gated on reads.
        self.append_charter_enrolling_founders(&signed, false, now)
            .map_err(|e| match e {
                CharterAppendError::Refused(e) => internal(e),
                CharterAppendError::Internal(e) => internal(e),
            })?;
        Ok(signed)
    }

    /// Renders a Charter (pending or published) as the ceremony view.
    fn pending_charter_view(&self, signed: &SignedCharter) -> rpc::GovPendingCharterResult {
        let charter = signed.charter();
        let founders: Vec<String> = charter.founders.iter().map(|a| a.to_string()).collect();
        let signed_founders: Vec<String> = signed
            .signed_founders()
            .iter()
            .map(|a| a.to_string())
            .collect();
        rpc::GovPendingCharterResult {
            exists: true,
            published: signed.verify_founders().is_ok(),
            charter_hash: signed.charter_hash().to_string(),
            community_id: charter.community_id.clone(),
            founding_principles: charter.founding_principles.clone(),
            rights_floor: charter.rights_floor.clone(),
            founders,
            signed_founders,
            threshold: rrn_governance::charter::founder_threshold(charter.founders.len()),
            created_at: charter.created_at,
            version: charter.version,
            body_hex: hex(&to_canonical_bytes(charter.clone())),
        }
    }

    /// `governance_propose` — author a proposal signed by the station wallet. The
    /// author must be an established member, as the governance guard enforces.
    fn m_governance_propose(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovProposeParams = parse_params(req)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let charter = effective_charter(&self.db, &station.public_key())
            .map_err(internal)?
            .ok_or_else(|| invalid_params("no charter published; run governance charter-init"))?;
        let kind = parse_proposal_kind(&params)?;
        let proposal = Proposal::new(self.wallet.address, params.title, params.body, kind, now)
            .map_err(domain_refusal)?;
        let proposal_id = proposal.proposal_id.to_string();

        let mut log = AppendLog::new(&self.db);
        append_proposal(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(proposal, &station),
            &self.db,
            &station,
            &charter,
            now,
        )
        .map_err(governance_write_err)?;
        ok(&rpc::GovProposeResult { proposal_id })
    }

    /// `governance_cosign` — endorse a proposal, signed by the station wallet.
    fn m_governance_cosign(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovCosignParams = parse_params(req)?;
        let id = parse_proposal_id(&params.proposal_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let cosign = ProposalCosign {
            proposal_id: id,
            cosigner: self.wallet.address,
            cosigned_at: now,
        };
        let mut log = AppendLog::new(&self.db);
        append_cosign(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(cosign, &station),
            &self.db,
            &station.public_key(),
            now,
        )
        .map_err(governance_write_err)?;
        let records = rrn_governance::proposal::proposal_records(
            &AppendLog::new(&self.db),
            &id,
            &self.db,
            &station.public_key(),
        )
        .map_err(internal)?;
        ok(&rpc::GovCosignResult {
            cosigner_count: records.cosigner_count(),
        })
    }

    /// `governance_vote` — cast a ballot, signed by the station wallet.
    fn m_governance_vote(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovVoteParams = parse_params(req)?;
        let id = parse_proposal_id(&params.proposal_id)?;
        let choice = parse_vote_choice(&params.choice)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let vote = Vote {
            proposal_id: id,
            voter: self.wallet.address,
            choice,
            cast_at: now,
        };
        let mut log = AppendLog::new(&self.db);
        append_vote(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(vote, &station),
            &self.db,
            &station.public_key(),
            now,
        )
        .map_err(governance_write_err)?;
        Ok(serde_json::json!({ "ok": true }))
    }

    // --- emergency governance (ADR-0023) ---------------------------

    /// Renders a derived [`emergency::ActiveEmergency`] into the RPC/banner shape,
    /// computing `active`/`lapsed` against `now`.
    fn emergency_status(&self, e: &emergency::ActiveEmergency, now: i64) -> rpc::EmergencyStatus {
        rpc::EmergencyStatus {
            declaration_hash: e.declaration_hash.to_string(),
            reason: e.reason.clone(),
            scope: e.scope.clone(),
            activation_instant: e.activation_instant,
            scheduled_expiry: e.scheduled_expiry,
            renewal_count: e.renewal_count,
            // Inclusive at the activation instant (`is_active_at`), so the action
            // that crosses the threshold reports `active: true` on its own tick — not
            // the strict record-positioning `governs`, which would read false until
            // the next second.
            active: e.is_active_at(now),
            lapsed: e.lapsed_at_seq.is_some(),
        }
    }

    /// The active emergency, if one holds now, in the banner shape (for `status`
    /// and `whoami`). Scans the derived timeline with the inclusive `is_active_at`
    /// state predicate so the banner appears from the activation instant.
    fn active_emergency_status(&self, now: i64) -> Result<Option<rpc::EmergencyStatus>, Refusal> {
        Ok(
            emergency::emergency_timeline(&self.db, self.wallet.address.public_key())
                .map_err(internal)?
                .into_iter()
                .find(|e| e.is_active_at(now))
                .map(|e| self.emergency_status(&e, now)),
        )
    }

    /// §3b founder-charter freeze: no founder charter is published (or its ceremony
    /// advanced) while an emergency is active — the effective charter is frozen on
    /// *every* door, not only the amendment-proposal path (ADR-0023 §3b). Latent in
    /// Phase 1 (the ceremony pins version 1 and refuses once a charter exists), but
    /// enforced here so the freeze is on the asset, not one of its doors.
    fn ensure_charter_not_frozen(&self, now: i64) -> Result<(), Refusal> {
        let station = self.wallet.address.public_key();
        if emergency::is_emergency_active_now(&self.db, now, station).map_err(internal)? {
            return Err(invalid_params(
                "the charter is frozen while an emergency is active (ADR-0023 §3b)",
            ));
        }
        Ok(())
    }

    /// `governance_emergency_declare` — raise a declaration, station-signed by the
    /// wallet (whose signature counts toward the supermajority, ADR-0023 §2). If it
    /// alone crosses the threshold (a lone- or two-founder grace community), the
    /// append guard writes the `emergency_activated` attestation.
    fn m_governance_emergency_declare(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovEmergencyDeclareParams = parse_params(req)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        // The declaration names the **genesis** community — the anchor
        // `append_declaration` and `emergency_timeline` both resolve emergency
        // legitimacy against — so a later community-renaming amendment does not make
        // this RPC build a declaration its own append guard would reject.
        let genesis = founder_charter(&self.db)
            .map_err(internal)?
            .ok_or_else(|| invalid_params("no charter published; run governance charter-init"))?;
        let previous_declaration_hash = match &params.previous_declaration_hash {
            Some(s) => Some(Hash::from_hex(s).map_err(|e| invalid_params(e.to_string()))?),
            None => None,
        };
        let decl = EmergencyDeclaration {
            community_id: genesis.charter().community_id.clone(),
            author: self.wallet.address,
            reason: params.reason,
            scope: params.scope,
            duration_secs: params
                .duration_secs
                .unwrap_or(emergency::EMERGENCY_DEFAULT_DURATION_SECS),
            stated_renewal_index: 0,
            previous_declaration_hash,
            created_at: now,
        };
        let declaration_hash = decl.hash();
        let mut log = AppendLog::new(&self.db);
        emergency::append_declaration(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(decl, &station),
            &self.db,
            &station,
            now,
        )
        .map_err(governance_write_err)?;
        let active = self.declaration_active_now(declaration_hash, now)?;
        ok(&rpc::GovEmergencyActionResult {
            declaration_hash: declaration_hash.to_string(),
            active,
        })
    }

    /// Whether the emergency for `declaration_hash` is in force as of `now`, using the
    /// inclusive `is_active_at` state predicate so the crossing action reports it
    /// active on its own tick (see `emergency_status`).
    fn declaration_active_now(&self, declaration_hash: Hash, now: i64) -> Result<bool, Refusal> {
        Ok(
            emergency::emergency_timeline(&self.db, self.wallet.address.public_key())
                .map_err(internal)?
                .iter()
                .any(|e| e.declaration_hash == declaration_hash && e.is_active_at(now)),
        )
    }

    /// `governance_emergency_cosign` — co-sign a declaration (or a lapse), toward its
    /// supermajority. The append guard writes the activation attestation if this
    /// carries a declaration across (ADR-0023 §2).
    fn m_governance_emergency_cosign(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovEmergencyTargetParams = parse_params(req)?;
        let target =
            Hash::from_hex(&params.declaration_hash).map_err(|e| invalid_params(e.to_string()))?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let cosign = EmergencyCosign {
            declaration_hash: target,
            signer: self.wallet.address,
        };
        let mut log = AppendLog::new(&self.db);
        emergency::append_cosign(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(cosign, &station),
            &self.db,
            &station,
            now,
        )
        .map_err(governance_write_err)?;
        let active = self.declaration_active_now(target, now)?;
        ok(&rpc::GovEmergencyActionResult {
            declaration_hash: target.to_string(),
            active,
        })
    }

    /// `governance_emergency_lapse` — raise a lapse against an active emergency; it
    /// takes effect once its own co-signatures reach the supermajority (ADR-0023 §4).
    /// Returns the *lapse's* hash — what its co-signatures target.
    fn m_governance_emergency_lapse(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::GovEmergencyTargetParams = parse_params(req)?;
        let declaration_hash =
            Hash::from_hex(&params.declaration_hash).map_err(|e| invalid_params(e.to_string()))?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let lapse = EmergencyLapse {
            declaration_hash,
            author: self.wallet.address,
        };
        let lapse_hash = lapse.hash();
        let mut log = AppendLog::new(&self.db);
        emergency::append_lapse(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(lapse, &station),
            &self.db,
            &station.public_key(),
            now,
        )
        .map_err(governance_write_err)?;
        let active = self.declaration_active_now(declaration_hash, now)?;
        ok(&rpc::GovEmergencyActionResult {
            declaration_hash: lapse_hash.to_string(),
            active,
        })
    }

    /// `governance_emergency_status` — the active emergency (if any) and the full
    /// derived timeline.
    fn m_governance_emergency_status(&self) -> Result<serde_json::Value, Refusal> {
        let now = self.clock.now();
        let timeline = emergency::emergency_timeline(&self.db, self.wallet.address.public_key())
            .map_err(internal)?;
        let history = timeline
            .iter()
            .map(|e| self.emergency_status(e, now))
            .collect();
        ok(&rpc::GovEmergencyStatusResult {
            active: self.active_emergency_status(now)?,
            history,
        })
    }

    /// `governance_emergency_report` — the derived post-emergency review surface
    /// (ADR-0023 §6): every activation, its co-signers, and the measures passed
    /// under it. No new record kinds — a pure replay of the log.
    fn m_governance_emergency_report(&self) -> Result<serde_json::Value, Refusal> {
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        let activations = emergency::emergency_report(&self.db, station)
            .map_err(internal)?
            .into_iter()
            .map(|a| rpc::EmergencyReportEntry {
                emergency: self.emergency_status(&a.emergency, now),
                cosigners: a.cosigners.iter().map(|c| c.to_string()).collect(),
                measures: a
                    .measures
                    .into_iter()
                    .map(|(id, title, expires_at)| rpc::EmergencyMeasure {
                        proposal_id: id.to_string(),
                        title,
                        expires_at,
                    })
                    .collect(),
            })
            .collect();
        let inert_declarations = emergency::inert_declarations(&self.db, now, station)
            .map_err(internal)?
            .into_iter()
            .map(|d| rpc::EmergencyInertDeclaration {
                declaration_hash: d.declaration_hash.to_string(),
                reason: d.reason,
                scope: d.scope,
                disposition: match d.disposition {
                    emergency::InertDisposition::Refused => "refused".into(),
                    emergency::InertDisposition::Expired => "expired".into(),
                },
                cosigners: d.cosigners.iter().map(|c| c.to_string()).collect(),
            })
            .collect();
        ok(&rpc::GovEmergencyReportResult {
            activations,
            inert_declarations,
        })
    }

    // --- disputes ------------------------------------------------

    /// The dispute-resolution parameters this station runs: the freeze window, a
    /// juror's response deadline, and the panel size. Fixed at the Phase-1 defaults
    /// (ADR-0014 says these are not governance-tunable yet); every dispute call
    /// reads them from here so the draw, the calls, and the resolution all agree.
    fn dispute_params(&self) -> DisputeParams {
        DisputeParams::default()
    }

    /// The community value mixed into a dispute's sortition seed. In Phase 1 —
    /// single community, no federation — an empty anchor is correct (ADR-0014 §2);
    /// a stable per-community anchor drops in here when federation arrives, and
    /// every dispute call routes through this one helper so they never disagree.
    fn dispute_anchor(&self) -> Vec<u8> {
        Vec::new()
    }

    /// The genesis founders of the effective Charter, or an empty set if none is
    /// published. Threaded into every dispute call: founders are in the jury pool
    /// and escalation electorate while the community is in bootstrap grace
    /// (ADR-0015), and afterwards are the jury's last reserves (ADR-0043).
    fn dispute_founders(&self) -> Result<Vec<Address>, Refusal> {
        Ok(
            effective_charter(&self.db, self.wallet.address.public_key())
                .map_err(internal)?
                .map(|c| c.founders)
                .unwrap_or_default(),
        )
    }

    fn m_disputes(&self) -> Result<serde_json::Value, Refusal> {
        let disputes = dispute_view::disputes_view(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            self.clock.now(),
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(serde_json::json!({ "disputes": disputes }))
    }

    fn m_dispute(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeShowParams = parse_params(req)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        match dispute_view::dispute_view(
            &self.db,
            &self.dispute_founders()?,
            &tx_id,
            &self.dispute_params(),
            &self.dispute_anchor(),
            self.clock.now(),
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?
        {
            Some(detail) => ok(&detail),
            None => Err(no_live_dispute(&params.tx_id)),
        }
    }

    /// `dispute_raise` — contest a `Confirmed` transaction, signed by the station
    /// wallet. Freezes settlement across the `Confirmed → Disputed` edge.
    fn m_dispute_raise(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeRaiseParams = parse_params(req)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        let evidence_hash = parse_evidence_hash(&params.evidence_hash)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let record = DisputeRecord {
            proposal_id: tx_id,
            raiser: self.wallet.address,
            reason: params.reason,
            evidence_hash,
            opened_at: now,
        };
        let signed = SignedDispute::sign(record, &station);
        let mut engine = self.engine();
        engine
            .raise_dispute(signed, &self.settlement, now)
            .map_err(ledger_err)?;
        ok(&rpc::DisputeRaiseResult {
            tx_id: params.tx_id,
            state: "Disputed".into(),
        })
    }

    /// `dispute_respond` — file the station wallet's side of a live dispute.
    fn m_dispute_respond(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeRespondParams = parse_params(req)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        let evidence_hash = parse_evidence_hash(&params.evidence_hash)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let record = DisputeResponse {
            proposal_id: tx_id,
            responder: self.wallet.address,
            statement: params.statement,
            evidence_hash,
            responded_at: now,
        };
        let signed = SignedDisputeResponse::sign(record, &station);
        let mut engine = self.engine();
        engine.respond_to_dispute(signed, now).map_err(ledger_err)?;
        ok(&rpc::DisputeRespondResult {
            tx_id: params.tx_id,
        })
    }

    /// `dispute_rule` — cast the station wallet's juror verdict on a dispute. The
    /// wallet must have been called to the case, which [`append_verdict`]
    /// enforces.
    fn m_dispute_rule(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeRuleParams = parse_params(req)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let verdict = JurorVerdict {
            proposal_id: tx_id,
            juror: self.wallet.address,
            uphold: params.uphold,
            cast_at: now,
        };
        let signed = SignedVerdict::sign(verdict, &station);
        append_verdict(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        ok(&rpc::DisputeRuleResult {
            tx_id: params.tx_id,
            uphold: params.uphold,
        })
    }

    /// `dispute_resolve` — enact a terminal outcome, or lapse a dispute whose
    /// window has closed. With a `tx_id`, resolves just that one; without,
    /// sweeps every disputed transaction (the same work the resolution timer does).
    fn m_dispute_resolve(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeResolveParams = parse_params(req)?;
        // A targeted single-tx request surfaces its error to the caller; the
        // unfiltered sweep skips-and-warns per dispute, exactly like the background
        // resolution timer (`do_resolve_disputes`), so one un-resolvable dispute
        // (e.g. a corrupt record yielding `MissingAdmission`) cannot block resolving
        // every other one.
        let targeted = params.tx_id.is_some();
        let ids = match &params.tx_id {
            Some(hex) => vec![parse_tx_id(hex)?],
            None => find_disputed(&self.db, &self.station_pubkey()).map_err(dispute_err)?,
        };
        let now = self.clock.now();
        let station = self.station_keypair();
        let disp_params = self.dispute_params();
        let anchor = self.dispute_anchor();
        let founders = self.dispute_founders()?;
        let mut resolved = Vec::with_capacity(ids.len());
        for id in ids {
            match resolve(
                &self.db,
                &founders,
                &station,
                &id,
                &disp_params,
                &anchor,
                now,
            ) {
                Ok(outcome) => {
                    if settles(outcome) {
                        self.attest_settled_sale(id, now);
                    }
                    resolved.push(rpc::DisputeResolvedRow {
                        tx_id: id.0.to_string(),
                        resolution: resolution_name(outcome).to_string(),
                    });
                }
                Err(e) if targeted => return Err(dispute_err(e)),
                Err(e) => {
                    tracing::warn!(tx = ?id, error = %e, "dispute_resolve sweep: skipping failed dispute");
                }
            }
        }
        resolved.sort_by(|a, b| a.tx_id.cmp(&b.tx_id));
        ok(&rpc::DisputeResolveResult { resolved })
    }

    /// `dispute_escalate` — open an escalation to the established-member electorate,
    /// signed by the station wallet (which must be a party). Used when the jury
    /// cannot seat a panel, or to appeal its ruling (ADR-0014 §5).
    fn m_dispute_escalate(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeEscalateParams = parse_params(req)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        let reason = parse_escalation_reason(&params.reason)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let record = EscalationRecord {
            proposal_id: tx_id,
            initiator: self.wallet.address,
            reason,
            opened_at: now,
        };
        let signed = SignedEscalation::sign(record, &station);
        open_escalation(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        ok(&rpc::DisputeEscalateResult {
            tx_id: params.tx_id,
            reason: params.reason,
        })
    }

    /// `dispute_escalation_vote` — cast the station wallet's ballot in an open
    /// escalation. The wallet must be an eligible, non-party established member,
    /// which [`append_escalation_ballot`] enforces.
    fn m_dispute_escalation_vote(
        &mut self,
        req: &rpc::Request,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeEscalationVoteParams = parse_params(req)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        let now = self.clock.now();
        let station = self.station_keypair();
        let ballot = EscalationBallot {
            proposal_id: tx_id,
            voter: self.wallet.address,
            uphold: params.uphold,
            cast_at: now,
        };
        let signed = SignedEscalationBallot::sign(ballot, &station);
        append_escalation_ballot(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        ok(&rpc::DisputeEscalationVoteResult {
            tx_id: params.tx_id,
            uphold: params.uphold,
        })
    }

    /// Every case as of the admission instant, the one the ballot and re-seat
    /// gates judge at, so a listing never lags a gate after the clock steps
    /// back. The other case reads and the operator writes use it too.
    fn equivocation_case_views(&self) -> Result<Vec<dispute_view::EquivocationCaseView>, Refusal> {
        dispute_view::equivocation_cases_view(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            self.admission_instant().map_err(internal)?,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)
    }

    fn equivocation_case_view(
        &self,
        case_id: &str,
    ) -> Result<dispute_view::EquivocationCaseView, Refusal> {
        let id = parse_equivocation_id(case_id)?;
        dispute_view::equivocation_case_view_for_record(
            &self.db,
            &self.dispute_founders()?,
            &id,
            &self.dispute_params(),
            &self.dispute_anchor(),
            self.admission_instant().map_err(internal)?,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?
        .ok_or_else(|| no_equivocation_case(case_id))
    }

    fn may_read_evidence(&self, id: &EquivocationId, member: &Address) -> Result<bool, Refusal> {
        let Some(case) =
            case_for_record(&self.db, id, &self.station_pubkey()).map_err(dispute_err)?
        else {
            return Ok(false);
        };
        let status = equivocation_case_status(
            &self.db,
            &self.dispute_founders()?,
            &case,
            &self.dispute_params(),
            &self.dispute_anchor(),
            self.admission_instant().map_err(internal)?,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(rrn_dispute::case::may_read_evidence(&case, &status, member))
    }

    fn equivocation_case_at(
        &self,
        case_id: &str,
        now: i64,
    ) -> Result<(EquivCase, EquivCaseStatus), Refusal> {
        let id = parse_equivocation_id(case_id)?;
        let case = case_for_record(&self.db, &id, &self.station_pubkey())
            .map_err(dispute_err)?
            .ok_or_else(|| no_equivocation_case(case_id))?;
        let status = equivocation_case_status(
            &self.db,
            &self.dispute_founders()?,
            &case,
            &self.dispute_params(),
            &self.dispute_anchor(),
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok((case, status))
    }

    fn m_equivocation_cases(&self) -> Result<serde_json::Value, Refusal> {
        Ok(serde_json::json!({ "cases": self.equivocation_case_views()? }))
    }

    fn m_equivocation_case(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::EquivocationCaseParams = parse_params(req)?;
        ok(&self.equivocation_case_view(&params.case_id)?)
    }

    /// `equivocation_rule` — cast the station wallet's ballot in the case's
    /// current round. [`append_equivocation_ballot`] decides whether the wallet
    /// has been called.
    fn m_equivocation_rule(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::EquivocationRuleParams = parse_params(req)?;
        let now = self.admission_instant().map_err(internal)?;
        let (case, status) = self.equivocation_case_at(&params.case_id, now)?;
        let ballot = EquivocationBallot {
            equivocation_id: case.case_id,
            juror: self.wallet.address,
            round: status.round,
            decision: params.decision.into(),
            cast_at: now,
        };
        append_equivocation_ballot(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            SignedEquivocationBallot::sign(ballot, &self.station_keypair()),
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        ok(&rpc::EquivocationRuleResult {
            case_id: case.case_id.0.to_string(),
            round: status.round,
            decision: params.decision,
        })
    }

    /// `equivocation_reseat` — re-seat a lapsed case in the round after its
    /// current one, signed by the station wallet. [`append_equivocation_reseat`]
    /// decides whether the case is lapsed and the wallet may ask.
    fn m_equivocation_reseat(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::EquivocationReseatParams = parse_params(req)?;
        let now = self.admission_instant().map_err(internal)?;
        let (case, status) = self.equivocation_case_at(&params.case_id, now)?;
        let round = status.round + 1;
        let reseat = EquivocationReseat {
            equivocation_id: case.case_id,
            requester: self.wallet.address,
            round,
            requested_at: now,
        };
        append_equivocation_reseat(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            SignedEquivocationReseat::sign(reseat, &self.station_keypair()),
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        ok(&rpc::EquivocationReseatResult {
            case_id: case.case_id.0.to_string(),
            round,
        })
    }

    // --- governance mobile writes --------------------------------

    /// `governance_submit_proposal` — accept a mobile-signed governance
    /// [`Proposal`] and append it. The author signs it on the phone; the station
    /// only validates and records. `params` carries the canonical dCBOR of the
    /// signed proposal, hex-encoded.
    fn channel_governance_submit_proposal(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_proposal")?;
        let signed: rrn_governance::proposal::SignedProposal =
            rpc_envelope::parse_signed_record(&bytes, "proposal")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params(
                "proposal author is not the authenticated mobile",
            ));
        }
        let proposal_id = signed.payload.proposal_id.to_string();
        let now = self.clock.now();
        // The window attestation is computed against the effective Charter at
        // admission (ADR-0022); without a published Charter there is no
        // window to anchor, so governance is not yet operable.
        let station = self.station_keypair();
        let charter = effective_charter(&self.db, &station.public_key())
            .map_err(internal)?
            .ok_or(invalid_params("no Charter has been published"))?;
        let mut log = AppendLog::new(&self.db);
        append_proposal(&mut log, signed, &self.db, &station, &charter, now)
            .map_err(governance_write_err)?;
        Ok(serde_json::json!({ "proposal_id": proposal_id }))
    }

    /// `governance_submit_cosign` — accept a mobile-signed [`ProposalCosign`].
    fn channel_governance_submit_cosign(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_cosign")?;
        let signed: rrn_governance::proposal::SignedCosign =
            rpc_envelope::parse_signed_record(&bytes, "cosign")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("co-signer is not the authenticated mobile"));
        }
        let id = signed.payload.proposal_id;
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        let mut log = AppendLog::new(&self.db);
        append_cosign(&mut log, signed, &self.db, station, now).map_err(governance_write_err)?;
        let records = rrn_governance::proposal::proposal_records(
            &AppendLog::new(&self.db),
            &id,
            &self.db,
            station,
        )
        .map_err(internal)?;
        Ok(serde_json::json!({ "cosigner_count": records.cosigner_count() }))
    }

    /// `governance_submit_charter_signature` — a founder's phone signs the genesis
    /// Charter body on-device and submits its signature (the distributed founding
    /// ceremony). The founder is the authenticated mobile, so the signature is
    /// attributed to `envelope.signer`; the payload carries only the 64-byte
    /// signature over the Charter body's canonical bytes. Publishes the Charter
    /// once the founder threshold is met.
    fn channel_governance_submit_charter_signature(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let sig_bytes = hex_param(&envelope.params, "charter_signature")?;
        let arr: [u8; 64] = sig_bytes
            .as_slice()
            .try_into()
            .map_err(|_| invalid_params("signature must be 64 bytes"))?;
        let signature =
            Signature::from_bytes(arr).map_err(|_| invalid_params("signature is malformed"))?;
        let signed = self.ingest_charter_signature(envelope.signer, signature)?;
        Ok(serde_json::to_value(self.pending_charter_view(&signed)).unwrap_or_default())
    }

    /// `governance_submit_vote` — accept a mobile-signed [`Vote`].
    fn channel_governance_submit_vote(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_vote")?;
        let signed: rrn_governance::vote::SignedVote =
            rpc_envelope::parse_signed_record(&bytes, "vote")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("voter is not the authenticated mobile"));
        }
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        let mut log = AppendLog::new(&self.db);
        append_vote(&mut log, signed, &self.db, station, now).map_err(governance_write_err)?;
        Ok(serde_json::json!({ "ok": true }))
    }

    /// `member`'s part in the open dispute over `tx_id`, if they have one.
    fn dispute_role(
        &self,
        tx_id: &TransactionId,
        member: &Address,
    ) -> Result<Option<rrn_dispute::case::Role>, Refusal> {
        let case = Case::load(
            &self.db,
            &self.dispute_founders()?,
            tx_id,
            &self.dispute_params(),
            &self.dispute_anchor(),
            self.clock.now(),
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(case.and_then(|case| case.role_of(member)))
    }

    /// Refuses a `signer` with no part in a dispute over `tx_id` as ADR-0044
    /// requires: with what a dispute write says of an unknown id.
    fn require_dispute_role(
        &self,
        tx_id: &TransactionId,
        signer: &PublicKey,
    ) -> Result<(), Refusal> {
        match self.dispute_role(tx_id, &Address::from_public_key(*signer))? {
            Some(_) => Ok(()),
            None => Err(dispute_err(rrn_dispute::Error::NotDisputed)),
        }
    }

    fn channel_my_cases(&self, envelope: &RequestEnvelope) -> Result<serde_json::Value, Refusal> {
        let MyCasesParams { skip } = json_params(&envelope.params)?;
        let (params, anchor) = (self.dispute_params(), self.dispute_anchor());
        let station = self.station_pubkey();
        let docket =
            match Docket::kept(&self.db, &params, &anchor, &station).map_err(dispute_err)? {
                Some(docket) => docket,
                None => Docket::fold(
                    &self.db,
                    &self.dispute_founders()?,
                    &params,
                    &anchor,
                    &station,
                )
                .map_err(dispute_err)?,
            };
        let now = self.admission_instant().map_err(internal)?;
        let member = Address::from_public_key(envelope.signer);
        let cases = docket
            .cases_for(&self.db, &station, &member, now, skip)
            .map_err(dispute_err)?;
        ok(&cases)
    }

    /// `dispute` (member channel): the case as the signer may read it. One they
    /// have no part in answers as a transaction that does not exist.
    fn channel_dispute(&self, envelope: &RequestEnvelope) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DisputeShowParams = json_params(&envelope.params)?;
        let tx_id = parse_tx_id(&params.tx_id)?;
        dispute_view::member_dispute_view(
            &self.db,
            &self.dispute_founders()?,
            &tx_id,
            &Address::from_public_key(envelope.signer),
            &self.dispute_params(),
            &self.dispute_anchor(),
            self.clock.now(),
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?
        .map_or_else(|| Err(no_live_dispute(&params.tx_id)), |v| ok(&v))
    }

    /// `equivocation_cases` (member channel): every case, open to all members
    /// since any established one may re-seat it, each with only the signer's
    /// own seat.
    fn channel_equivocation_cases(
        &self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let member = Address::from_public_key(envelope.signer);
        let mut cases = self.equivocation_case_views()?;
        cases.iter_mut().for_each(|case| case.redact_for(&member));
        Ok(serde_json::json!({ "cases": cases }))
    }

    fn channel_equivocation_case(
        &self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let params: rpc::EquivocationCaseParams = json_params(&envelope.params)?;
        let mut case = self.equivocation_case_view(&params.case_id)?;
        case.redact_for(&Address::from_public_key(envelope.signer));
        ok(&case)
    }

    // --- dispute mobile writes -----------------------------------

    /// `submit_dispute` — accept a mobile-signed [`SignedDispute`] and raise it.
    /// The party signs it on the phone; the station validates and records, freezing
    /// the contested transaction. `params` carries the canonical dCBOR of the
    /// signed dispute, hex-encoded.
    fn channel_submit_dispute(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_dispute")?;
        let signed: SignedDispute = rpc_envelope::parse_signed_record(&bytes, "dispute")?;
        // A mobile raises only its own dispute: the raiser must be the
        // authenticated signer. (The engine independently checks the raiser is a
        // party; this binds it to *this* paired mobile.)
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params(
                "dispute raiser is not the authenticated mobile",
            ));
        }
        let tx_id = signed.payload.proposal_id.0.to_string();
        let now = self.clock.now();
        let mut engine = self.engine();
        engine
            .raise_dispute(signed, &self.settlement, now)
            .map_err(ledger_err)?;
        Ok(serde_json::json!({ "tx_id": tx_id, "state": "Disputed" }))
    }

    /// `submit_dispute_response` — accept a mobile-signed [`SignedDisputeResponse`].
    fn channel_submit_dispute_response(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_response")?;
        let signed: SignedDisputeResponse = rpc_envelope::parse_signed_record(&bytes, "response")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("responder is not the authenticated mobile"));
        }
        let tx_id = signed.payload.proposal_id.0.to_string();
        let now = self.clock.now();
        let mut engine = self.engine();
        engine.respond_to_dispute(signed, now).map_err(ledger_err)?;
        Ok(serde_json::json!({ "tx_id": tx_id }))
    }

    /// `submit_verdict` — accept a mobile-signed [`SignedVerdict`] from a called
    /// juror. The signer must be the authenticated mobile, and have been called
    /// to the case (which [`append_verdict`] enforces).
    fn channel_submit_verdict(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_verdict")?;
        let signed: SignedVerdict = rpc_envelope::parse_signed_record(&bytes, "verdict")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("juror is not the authenticated mobile"));
        }
        self.require_dispute_role(&signed.payload.proposal_id, &envelope.signer)?;
        let (tx_id, uphold) = (
            signed.payload.proposal_id.0.to_string(),
            signed.payload.uphold,
        );
        let now = self.clock.now();
        append_verdict(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(serde_json::json!({ "tx_id": tx_id, "uphold": uphold }))
    }

    /// `submit_escalation` — accept a mobile-signed [`SignedEscalation`] and open
    /// it. The party signs it on the phone; the station validates the reason against
    /// the dispute's state and records it (ADR-0014 §5).
    fn channel_submit_escalation(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_escalation")?;
        let signed: SignedEscalation = rpc_envelope::parse_signed_record(&bytes, "escalation")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params(
                "escalation initiator is not the authenticated mobile",
            ));
        }
        self.require_dispute_role(&signed.payload.proposal_id, &envelope.signer)?;
        let tx_id = signed.payload.proposal_id.0.to_string();
        let reason = match signed.payload.reason {
            EscalationReason::Appeal => "appeal",
            EscalationReason::CannotSeat => "cannot_seat",
        }
        .to_string();
        let now = self.clock.now();
        open_escalation(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(serde_json::json!({ "tx_id": tx_id, "reason": reason }))
    }

    /// `submit_escalation_ballot` — accept a mobile-signed [`SignedEscalationBallot`]
    /// from an eligible voter. The signer must be the authenticated mobile, and an
    /// eligible non-party established member ([`append_escalation_ballot`] enforces).
    fn channel_submit_escalation_ballot(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_ballot")?;
        let signed: SignedEscalationBallot =
            rpc_envelope::parse_signed_record(&bytes, "escalation ballot")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("voter is not the authenticated mobile"));
        }
        self.require_dispute_role(&signed.payload.proposal_id, &envelope.signer)?;
        let (tx_id, uphold) = (
            signed.payload.proposal_id.0.to_string(),
            signed.payload.uphold,
        );
        let now = self.clock.now();
        append_escalation_ballot(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(serde_json::json!({ "tx_id": tx_id, "uphold": uphold }))
    }

    /// `submit_equivocation_ballot` — accept a member-signed
    /// [`SignedEquivocationBallot`]. The signer must be the authenticated mobile;
    /// [`append_equivocation_ballot`] decides the seat, round, and window.
    fn channel_submit_equivocation_ballot(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_ballot")?;
        let signed: SignedEquivocationBallot =
            rpc_envelope::parse_signed_record(&bytes, "equivocation ballot")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("juror is not the authenticated mobile"));
        }
        let b = &signed.payload;
        let reply = serde_json::json!({
            "equivocation_id": b.equivocation_id.0.to_string(),
            "round": b.round,
            "decision": b.decision.as_str(),
        });
        let now = self.clock.now();
        append_equivocation_ballot(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(reply)
    }

    /// `submit_equivocation_reseat` — accept a member-signed
    /// [`SignedEquivocationReseat`]. The signer must be the authenticated mobile;
    /// [`append_equivocation_reseat`] decides whether the case is lapsed, the
    /// round is next, and the requester is eligible.
    fn channel_submit_equivocation_reseat(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_reseat")?;
        let signed: SignedEquivocationReseat =
            rpc_envelope::parse_signed_record(&bytes, "equivocation re-seat")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params(
                "re-seat requester is not the authenticated mobile",
            ));
        }
        let reply = serde_json::json!({
            "equivocation_id": signed.payload.equivocation_id.0.to_string(),
            "round": signed.payload.round,
        });
        let now = self.clock.now();
        append_equivocation_reseat(
            &self.db,
            &self.dispute_founders()?,
            &self.dispute_params(),
            &self.dispute_anchor(),
            signed,
            now,
            &self.station_pubkey(),
        )
        .map_err(dispute_err)?;
        Ok(reply)
    }

    /// Puts every passed proposal whose implementation delay has run into force,
    /// appending a station-signed enactment record for each. Returns the
    /// number enacted. Emergencies, whose delay is zero, are enacted the first
    /// sweep after their vote closes.
    fn do_enact_governance(&mut self) -> usize {
        let now = self.clock.now();
        let station = self.station_keypair();
        let swept = match self.governance_memo() {
            Some(mut memo) => {
                rrn_governance::lifecycle::enact_due_with(&self.db, &station, now, &mut memo)
            }
            None => rrn_governance::lifecycle::enact_due(&self.db, &station, now),
        };
        match swept {
            Ok(enacted) => enacted.len(),
            Err(e) => {
                tracing::warn!(error = %e, "governance enactment sweep failed");
                0
            }
        }
    }

    /// Resolves every disputed transaction whose jury has reached a majority, and
    /// lapses (settles as confirmed) any whose window has closed with no ruling.
    /// Returns the number given a terminal outcome. A dispute still
    /// inside its window with no majority is left `Pending` and untouched; a failing
    /// resolution is logged and skipped so one bad dispute cannot stall the sweep.
    fn do_resolve_disputes(&mut self) -> usize {
        let now = self.clock.now();
        let station = self.station_keypair();
        let params = self.dispute_params();
        let anchor = self.dispute_anchor();
        // Founders decide who is called (ADR-0043) and what this sweep enacts is
        // permanent, so if the charter cannot be read it judges nothing and tries
        // again at the next tick.
        let founders = match effective_charter(&self.db, &station.public_key()) {
            Ok(charter) => charter.map(|c| c.founders).unwrap_or_default(),
            Err(e) => {
                tracing::warn!(error = %e, "dispute resolution sweep: reading founders failed");
                return 0;
            }
        };
        let ids = match find_disputed(&self.db, &self.station_pubkey()) {
            Ok(ids) => ids,
            Err(e) => {
                tracing::warn!(error = %e, "dispute resolution sweep: listing disputes failed");
                return 0;
            }
        };
        let mut resolved = 0;
        for id in ids {
            match resolve(&self.db, &founders, &station, &id, &params, &anchor, now) {
                Ok(Resolution::Pending) => {}
                Ok(outcome) => {
                    resolved += 1;
                    if settles(outcome) {
                        self.attest_settled_sale(id, now);
                    }
                }
                Err(e) => {
                    tracing::warn!(tx = ?id, error = %e, "dispute resolution failed");
                }
            }
        }

        // Equivocation cases (ADR-0025) resolve on the same timer, with the same
        // founders/anchor, and enact neutralize-only: a terminal `Overturn` appends
        // the station verdict that lifts the reputation penalty, a `Confirm` records
        // finality, and a lapse (re-seatable) or a still-open round enacts nothing.
        match equivocation_cases(&self.db, &self.station_pubkey()) {
            Ok(mut cases) => {
                // Ruled in the order they opened, so that drawing their juries
                // only reads the log forward.
                cases.sort_by_key(EquivCase::opened_seq);
                // One snapshot for the whole sweep: skip cases that already carry a
                // terminal station ruling so a settled case is neither re-derived nor
                // re-counted on every tick.
                let snapshot = self.ledger();
                for case in cases {
                    if let Ok(snap) = &snapshot {
                        if case
                            .attached
                            .iter()
                            .any(|id| snap.equivocation_terminal(id).is_some())
                        {
                            continue;
                        }
                    }
                    match resolve_equivocation(
                        &self.db, &founders, &station, &case, &params, &anchor, now,
                    ) {
                        // Only a terminal ruling counts as resolved; a lapse leaves
                        // the case open to re-seating.
                        Ok(EquivResolution::Confirmed) | Ok(EquivResolution::Overturned) => {
                            resolved += 1
                        }
                        Ok(EquivResolution::Pending) | Ok(EquivResolution::Lapsed) => {}
                        Err(e) => {
                            tracing::warn!(error = %e, "equivocation case resolution failed");
                        }
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "equivocation resolution sweep: listing cases failed");
            }
        }
        resolved
    }

    /// `bundle_submit` (operator / Unix socket): ingest a DTN bundle, which stays
    /// on this machine, and answer with the signed delivery receipt and the
    /// sealed answers to carry back, both hex.
    fn m_bundle_submit(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::BundleSubmitParams = parse_params(req)?;
        let bundle_bytes =
            unhex(&params.bundle_hex).ok_or_else(|| invalid_params("bundle_hex is not hex"))?;
        let now = self.clock.now();
        let stored = self
            .ingest_bundle(&bundle_bytes, now)
            .map_err(BundleIngestError::refusal)?;
        let answers = self
            .sealed_answers(&stored)
            .map_err(BundleIngestError::refusal)?;
        ok(&rpc::BundleSubmitResult {
            receipt_hex: hex(&stored.envelope),
            answers_hex: answers.iter().map(|a| hex(a)).collect(),
        })
    }

    /// `delivery_submit` (operator / Unix socket): open and ingest a sealed
    /// delivery that a courier brought (ADR-0047). Says whose it was, which only
    /// this station can tell.
    fn m_delivery_submit(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::DeliverySubmitParams = parse_params(req)?;
        let bytes =
            unhex(&params.delivery_hex).ok_or_else(|| invalid_params("delivery_hex is not hex"))?;
        let now = self.clock.now();
        let (stored, author) = self
            .ingest_delivery(bytes, Payer::Nobody, now)
            .map_err(BundleIngestError::refusal)?;
        let answers = self
            .sealed_answers(&stored)
            .map_err(BundleIngestError::refusal)?;
        ok(&rpc::DeliverySubmitResult {
            receipt_hex: hex(&stored.envelope),
            answers_hex: answers.iter().map(|a| hex(a)).collect(),
            author: Address::from_public_key(author).to_string(),
        })
    }

    /// `bundle_submit` (paired mobile / sealed channel): ingest the paired
    /// member's own entries and answer with their receipt. The channel is sealed
    /// already, so the bundle is not, and it takes no other member's entries:
    /// those travel sealed to the station (ADR-0047).
    fn channel_bundle_submit(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bundle_bytes = hex_param(&envelope.params, "bundle_hex")?;
        let bundle = Bundle::decode(&bundle_bytes)
            .map_err(|e| BundleIngestError::Malformed(e.to_string()).refusal())?;
        if bundle.entries.iter().any(|e| e.signer != envelope.signer) {
            return Err(invalid_params(
                "this channel takes the paired member's own records; hand another member's \
                 delivery to the station operator",
            ));
        }
        let now = self.clock.now();
        let member = Address::from_public_key(envelope.signer);
        let (stored, waiting) = self
            .ingest_entries(
                &bundle,
                Hash::of(&bundle_bytes),
                Payer::Presenter(member),
                now,
            )
            .map_err(BundleIngestError::refusal)?;
        let mut reply = serde_json::json!({ "receipt_hex": hex(&stored.envelope) });
        if !waiting.is_empty() {
            // A receipt carries no time, so the reply names these and says
            // until when.
            let retry_after_secs = self.retry_after_secs(Account::Member(member));
            let reason = StationReason::WriteAllowanceExhausted { retry_after_secs }.reason();
            reply["write_allowance"] = serde_json::json!({
                "reason": reason.as_ref().map(|r| r.slug()),
                "params": reason.as_ref().map(|r| r.params()),
                "records": waiting.iter().map(|h| hex(&h.to_bytes())).collect::<Vec<_>>(),
            });
        }
        Ok(reply)
    }

    /// The signed receipt `author` is given: the stored one, unless it also
    /// answers another author's entries, and then the station's receipt of
    /// theirs alone (ADR-0047). Signing is deterministic, so every path hands
    /// out the same bytes.
    fn receipt_for_author(
        &self,
        stored: &StoredReceipt,
        author: &[u8; 32],
    ) -> Result<Vec<u8>, BundleIngestError> {
        let internal = |e: rrn_protocol::Error| BundleIngestError::Internal(e.to_string());
        let whole = receipt::decode_signed(&stored.envelope).map_err(internal)?;
        let not_ours = || {
            BundleIngestError::Internal("the stored receipt is not signed by this station".into())
        };
        whole.verify().map_err(|_| not_ours())?;
        let authors = &stored.outcome_authors;
        if authors.iter().all(|a| a == author || *a == UNATTESTED) {
            return Ok(stored.envelope.clone());
        }
        // What is signed again must be what this station signed before.
        if *whole.signer() != self.station_pubkey() {
            return Err(not_ours());
        }
        let theirs: Vec<bool> = authors.iter().map(|a| a == author).collect();
        let part = whole
            .keeping(&theirs, &self.station_keypair())
            .map_err(internal)?;
        Ok(receipt::encode_signed(&part))
    }

    /// `author`'s receipt of `stored`, sealed to them, naming the delivery it
    /// answered.
    fn sealed_answer(
        &self,
        stored: &StoredReceipt,
        author: &[u8; 32],
    ) -> Result<Vec<u8>, BundleIngestError> {
        let internal = |e: String| BundleIngestError::Internal(e);
        let receipt = receipt::decode_signed(&self.receipt_for_author(stored, author)?)
            .map_err(|e| internal(e.to_string()))?;
        let reader = PublicKey::from_bytes(*author).map_err(|e| internal(e.to_string()))?;
        let delivery = stored.delivery_id.map(Hash::from_bytes);
        let answer =
            SealedAnswer::seal(&receipt, &reader, delivery).map_err(|e| internal(e.to_string()))?;
        Ok(answer.as_bytes().to_vec())
    }

    /// A sealed answer for each author `stored` has outcomes for.
    fn sealed_answers(&self, stored: &StoredReceipt) -> Result<Vec<Vec<u8>>, BundleIngestError> {
        let authors: BTreeSet<&[u8; 32]> = stored
            .outcome_authors
            .iter()
            .filter(|a| **a != UNATTESTED)
            .collect();
        authors
            .into_iter()
            .map(|author| self.sealed_answer(stored, author))
            .collect()
    }

    /// `receipts_fetch` (operator / Unix socket): a **courier** picks up pending
    /// delivery receipts to carry back to their authors (ADR-0020 §3).
    ///
    /// This is deliberately the courier path: it bumps each returned receipt's
    /// `fetched_count` but never marks it confirmed — a courier is not the record's
    /// author (only the author's own authenticated device confirms, via
    /// [`channel_receipts_fetch`](Self::channel_receipts_fetch), and the operator's
    /// own-wallet author path via [`receipts_ack`](Self::m_receipts_ack)). An empty
    /// `authors` list fetches the whole pending queue.
    fn m_receipts_fetch(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ReceiptsFetchParams = parse_params(req)?;
        let authors = parse_author_keys(&params.authors)?;
        let now = self.clock.now();
        let mut dtn = DtnStore::new(&self.db);
        let pending = dtn
            .pending_receipts_for(&authors, params.since, MAX_RECEIPTS_PER_FETCH)
            .map_err(internal)?;
        let (answers, rows) = hand_over(pending.receipts, |owed| {
            let answer = self.sealed_answer(&owed.receipt, &owed.author)?;
            let author = PublicKey::from_bytes(owed.author)
                .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
            Ok(rpc::CourierAnswer {
                answer_hex: hex(&answer),
                author: Address::from_public_key(author).to_string(),
                delivery_id: owed.receipt.delivery_id.map(|id| hex(&id)),
            })
        });
        dtn.bump_fetched(&rows, now).map_err(internal)?;
        ok(&rpc::ReceiptsFetchResult {
            answers,
            truncated: pending.truncated,
        })
    }

    /// `receipts_ack` (operator / Unix socket): the operator confirms delivery of
    /// the receipts for records authored on this station's **own wallet** — the
    /// author-path counterpart to the courier `receipts_fetch`, so the retention
    /// sweep may reclaim those rows (ADR-0020 §3). Delivery rows are per
    /// (record, presenting author), and this confirms only the rows this
    /// station's own wallet presented. Confirming an unknown or
    /// already-confirmed record hash is a no-op, not an error.
    fn m_receipts_ack(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        let params: rpc::ReceiptsAckParams = parse_params(req)?;
        let own = self.station_pubkey().to_bytes();
        let rows = params
            .record_hashes
            .iter()
            .map(|s| parse_record_hash(s).map(|h| (h, own)))
            .collect::<Result<Vec<_>, _>>()?;
        let now = self.clock.now();
        let acked = DtnStore::new(&self.db)
            .mark_confirmed(&rows, now)
            .map_err(internal)?;
        ok(&rpc::ReceiptsAckResult {
            acked: acked as u64,
        })
    }

    /// `receipts_fetch` (paired mobile / sealed channel): the **author** picks up
    /// the delivery receipts for their *own* records and, by doing so, confirms
    /// delivery (ADR-0020 §3).
    ///
    /// Unlike the operator/courier [`m_receipts_fetch`](Self::m_receipts_fetch),
    /// this is strictly scoped to the authenticated identity: it ignores any
    /// `authors` param and fetches only receipts for `envelope.signer`'s records,
    /// then marks exactly the returned rows confirmed. (This is the sealed-channel
    /// stand-in for the ticket's `GET /receipts`: the mobile surface is the signed,
    /// sealed RPC channel, not plain REST — so an authenticated *method* carries
    /// it, keyed to the signer, as every other mobile write is.)
    fn channel_receipts_fetch(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let since = serde_json::from_str::<rpc::ReceiptsFetchParams>(&envelope.params)
            .ok()
            .and_then(|p| p.since);
        let author = envelope.signer.to_bytes();
        let now = self.clock.now();
        let mut dtn = DtnStore::new(&self.db);
        let pending = dtn
            .pending_receipts_for(&[author], since, MAX_RECEIPTS_PER_FETCH)
            .map_err(internal)?;
        let (receipts, rows) = hand_over(pending.receipts, |owed| {
            self.receipt_for_author(&owed.receipt, &author)
                .map(|r| hex(&r))
        });
        dtn.mark_confirmed(&rows, now).map_err(internal)?;
        Ok(serde_json::json!({
            "receipts_hex": receipts,
            "truncated": pending.truncated,
        }))
    }

    /// `outbox_head` (paired member / sealed channel): the station's view of the
    /// authenticated author's DTN outbox chain, so a restored or paper-first
    /// wallet can re-anchor and resume above it (ADR-0028 §5/§7).
    ///
    /// Signer-scoped — any params are ignored; a member reads only their own
    /// chain. `position`/`entry_hash` are the author's highest *seen* position
    /// (the re-anchor target: chaining onto anything below a gap-ahead entry would
    /// re-use a position the station already saw a different entry at).
    /// `contiguous_position` is additively the highest *contiguous*
    /// position, so the wallet can tell the member when a hole sits below the head
    /// (ADR-0028 §7); it is `null` when the chain has never reached position 0
    /// contiguously. A read: served on a replica, so `station_role` says which
    /// answered — only the writer's empty answer means the key has no outbox
    /// history (a replica never sees carried bundles).
    fn channel_outbox_head(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let author = envelope.signer.to_bytes();
        let dtn = DtnStore::new(&self.db);
        let highest = dtn.highest_seen(&author).map_err(internal)?;
        let contiguous = dtn.head(&author).map_err(internal)?;
        Ok(serde_json::json!({
            "position": highest.map(|h| h.position),
            "entry_hash": highest.map(|h| hex(&h.entry_hash)),
            "contiguous_position": contiguous.map(|h| h.position),
            "station_role": self.role.as_str(),
        }))
    }

    /// `signed_record` (paired member / sealed channel): the exact signed bytes
    /// the log holds for a record id — `{"kind", "body_hex", "signer_hex",
    /// "signature_hex", "seq"}`, where `body_hex` is the canonical body its
    /// author signed (so `Hash::of(body)` is the id) and the signer and
    /// signature are the log row's, verbatim. Nothing is re-encoded.
    ///
    /// A client about to sign over a content id it did not build — a
    /// confirmation, verdict or escalation ballot over a transaction id, a vote
    /// or co-sign over a governance proposal id, an equivocation ballot or
    /// re-seat over an equivocation record id — fetches the record here and
    /// checks it, so what it shows is what the id names.
    ///
    /// Serves only `rrn.tx.proposal`, `rrn.gov.proposal` and
    /// `rrn.credit.equivocation`. A payment proposal goes to its sender and its
    /// receiver, and while it is disputed to whoever else has a part in the
    /// dispute. An equivocation record, whose evidence holds payments, goes to
    /// the accused, the members who were to be paid and the jurors of its current
    /// round. A governance proposal goes to any paired member. An unknown id, a
    /// record of another kind and one the signer may not read get the same
    /// answer, so the read is no oracle for which other ids exist (ADR-0044). No
    /// write, no cache row. A read: served on a replica, which holds the pulled
    /// log but derives no membership, and so answers `read_replica` where it
    /// does not serve a record.
    fn channel_signed_record(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        const SERVED_KINDS: [&str; 3] = [
            rrn_ledger::transaction::PROPOSAL_KIND,
            KIND_GOV_PROPOSAL,
            rrn_ledger::escrow::EQUIVOCATION_KIND,
        ];
        let replica = self.role == crate::config::StationRole::Replica;
        let not_servable = || {
            if replica {
                replica_cannot_tell()
            } else {
                invalid_params("no servable record with that id")
            }
        };
        let bytes = hex_param(&envelope.params, "id")?;
        let id: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| invalid_params("id is not a 32-byte hash"))?;
        let log = AppendLog::new(&self.db);
        let seq = match log.admission_of(&Hash::from_bytes(id)).map_err(internal)? {
            Some((seq, _)) => seq,
            None => return Err(not_servable()),
        };
        let entry = log.get(seq).map_err(internal)?.ok_or_else(not_servable)?;
        let kind = match rrn_crypto::serialize::decode_kinded(&entry.payload.bytes) {
            Ok(k) => k.kind,
            Err(_) => None,
        };
        let kind = match kind {
            Some(k) if SERVED_KINDS.contains(&k.as_str()) => k,
            _ => return Err(not_servable()),
        };
        let member = Address::from_public_key(envelope.signer);
        let may_read = match kind.as_str() {
            rrn_ledger::transaction::PROPOSAL_KIND => {
                let proposal: TransactionProposal =
                    from_canonical_bytes(&entry.payload.bytes).map_err(internal)?;
                member == proposal.sender
                    || member == proposal.receiver
                    || (!replica && self.dispute_role(&proposal.id, &member)?.is_some())
            }
            rrn_ledger::escrow::EQUIVOCATION_KIND => {
                !replica
                    && self.may_read_evidence(&EquivocationId(Hash::from_bytes(id)), &member)?
            }
            _ => true,
        };
        if !may_read {
            return Err(not_servable());
        }
        Ok(serde_json::json!({
            "kind": kind,
            "body_hex": hex(&entry.payload.bytes),
            "signer_hex": hex(&entry.payload.signer.to_bytes()),
            "signature_hex": hex(&entry.payload.signature.to_bytes()),
            "seq": entry.seq,
        }))
    }

    /// `cert_request` (paired member / sealed channel): a member submits their
    /// own signed headroom-certificate request and gets back the station-signed
    /// certificate (ADR-0021 §1, ADR-0028 §4).
    ///
    /// Signer-bound like [`channel_submit_vouch`](Self::channel_submit_vouch): the
    /// request's signer must be the authenticated member. The engine independently
    /// re-checks the signature, signer-is-member, nonce, cap, and floor, so this
    /// binds the request to *this* paired member and hands off. The reply is the
    /// portable `{signer, sig, body}` certificate envelope, hex-encoded — the same
    /// bytes a `rrncert:` card carries and `certificate_parse` decodes.
    fn channel_cert_request(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_request")?;
        let signed: rrn_ledger::escrow::SignedCertificateRequest =
            rpc_envelope::parse_signed_record(&bytes, "certificate request")?;
        // A member requests only their own certificate: the requester must be the
        // authenticated signer bound to this paired member.
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params(
                "certificate requester is not the authenticated member",
            ));
        }
        let now = self.clock.now();
        let mut engine = self.engine();
        let certificate = engine
            .submit_certificate_request(signed, now)
            .map_err(ledger_err)?;
        Ok(serde_json::json!({
            "certificate_hex": hex(&rrn_ledger::escrow::encode_certificate_envelope(&certificate)),
        }))
    }

    /// Prunes DTN receipt-delivery rows past their retention (ADR-0020 §3);
    /// returns the number removed. Driven by the daemon's prune timer and
    /// directly by tests.
    fn do_prune_receipts(&self) -> usize {
        let now = self.clock.now();
        match DtnStore::new(&self.db).prune_delivered(now, self.dtn_receipt_retention_secs) {
            Ok(n) => n,
            Err(e) => {
                tracing::warn!(error = %e, "dtn receipt prune failed");
                0
            }
        }
    }

    /// Ingests a DTN bundle (ADR-0020 §3-§4): decode it, then for each carried
    /// outbox entry in bundle order — validate signatures, track the author's
    /// chain (for its head and its gaps), and route the embedded record through
    /// the **same** engine front door the live path uses — and answer with one
    /// station-signed [`SignedReceipt`], returned as a [`StoredReceipt`]: its
    /// envelope, whose entry each outcome answers, and the delivery it answers.
    ///
    /// Never admits a record twice (ADR-0020 Clarification, receipt
    /// idempotency). A presentation is identified by its exact entry envelopes
    /// ([`ingest_presentation_key`]). If that presentation was answered before
    /// and every outcome in the stored receipt is final, the stored receipt is
    /// returned verbatim. Otherwise — never answered, or answered with a refusal
    /// that can change (a nonce gap, the debt floor, a confirmation ahead of its
    /// proposal…) — the whole presentation is evaluated afresh: an
    /// already-admitted record answers `known` via the log's own dedup, and the
    /// new receipt replaces the stored one.
    ///
    /// The whole operation reads and writes only through `&self.db` (SQLite
    /// interior mutability), so it takes `&self`; the caller supplies `now` from
    /// the daemon clock.
    fn ingest_bundle(
        &self,
        bundle_bytes: &[u8],
        now: i64,
    ) -> Result<StoredReceipt, BundleIngestError> {
        let bundle = Bundle::decode(bundle_bytes)
            .map_err(|e| BundleIngestError::Malformed(e.to_string()))?;
        let (stored, _) =
            self.ingest_entries(&bundle, Hash::of(bundle_bytes), Payer::Nobody, now)?;
        Ok(stored)
    }

    /// Opens a delivery sealed to this station and ingests what it holds, under
    /// the id of the sealed bytes. Returns its one author with the receipt.
    fn ingest_delivery(
        &self,
        bytes: Vec<u8>,
        payer: Payer,
        now: i64,
    ) -> Result<(StoredReceipt, PublicKey), BundleIngestError> {
        let delivery = SealedDelivery::parse(bytes).map_err(|e| self.not_taken(e))?;
        let opened = delivery
            .open(self.station_keypair().secret_key())
            .map_err(|e| self.not_taken(e))?;
        let (stored, _) = self.ingest_entries(&opened.bundle, delivery.id(), payer, now)?;
        Ok((stored, opened.author))
    }

    /// Tells the operator what a delivery this station does not take may be,
    /// and what its member should do.
    fn not_taken(&self, why: DeliveryError) -> BundleIngestError {
        let station = self.wallet.address;
        BundleIngestError::NotTaken(match why {
            DeliveryError::NotSealed => "not sealed: it was made by an older wallet. Update `rrn` \
                 and export again"
                .into(),
            DeliveryError::NotForThisKey => format!(
                "this station cannot open it: it was sealed to another station, or altered on the \
                 way. This station is {station}. The member should run `rrn wallet status`, \
                 compare the station address, and export again"
            ),
            DeliveryError::UnknownVersion(version) => format!(
                "sealed in form {version}, which this station does not read: update the station, \
                 or, if the sheet is damaged, have the member export again"
            ),
            DeliveryError::WrongForm => "this is a station's answer on its way back to a member, \
                 not a delivery"
                .into(),
            why => format!("damaged ({why}). The member should export again"),
        })
    }

    /// Returns the receipt, and the records `payer` had no allowance for, which
    /// are refused for now and nothing else remembers (ADR-0054).
    fn ingest_entries(
        &self,
        bundle: &Bundle,
        delivery_id: Hash,
        payer: Payer,
        now: i64,
    ) -> Result<(StoredReceipt, Vec<Hash>), BundleIngestError> {
        if self.awaits_restore_review() {
            return Err(BundleIngestError::NotTaken(
                "this station was restored from a backup and takes nothing from members until \
                 its operator has reviewed who can act: run `station restore-review`"
                    .into(),
            ));
        }
        let delivery_id = Some(delivery_id.to_bytes());

        // Decode each carried entry once, up front, and capture the envelope
        // bytes (for the presentation hash) and the record hash (for dedup and
        // the receipt outcome).
        let mut entries = Vec::with_capacity(bundle.entries.len());
        for env in &bundle.entries {
            let signed = env
                .to_signed()
                .map_err(|e| BundleIngestError::Malformed(e.to_string()))?;
            let record_hash = signed.payload.record_hash();
            entries.push(Prepared {
                signed,
                envelope_bytes: to_canonical_bytes(env),
                record_hash,
            });
        }

        // The receipt-cache key covers every entry's signer, signature and body,
        // in order, so a forged or re-wrapped copy of a record can never answer
        // for the genuine presentation.
        let presentation_hash =
            ingest_presentation_key(entries.iter().map(|pe| pe.envelope_bytes.as_slice()));

        // Re-issue a stored answer verbatim only when nothing in it can change.
        let prior = DtnStore::new(&self.db)
            .receipt_for(&presentation_hash.to_bytes())
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
        let new_presentation = prior.is_none();
        if let Some(stored) = prior {
            match receipt::decode_signed(&stored.envelope) {
                // A stored receipt this station did not sign, as the bytes now
                // stand, is not served: the entries are judged again.
                Ok(prior)
                    if receipt::receipt_is_final(prior.payload())
                        && *prior.signer() == self.station_pubkey()
                        && prior.verify().is_ok() =>
                {
                    // The same entries, maybe in another bundle: the answer
                    // names the one just received.
                    let stored = StoredReceipt {
                        delivery_id,
                        ..stored
                    };
                    DtnStore::new(&self.db)
                        .put_receipt(&presentation_hash.to_bytes(), &stored, now)
                        .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
                    if let Payer::Presenter(member) = payer {
                        let account = Account::Member(member);
                        let funded = self.funded(account);
                        self.charge_records(account, funded, entries.len() as u64, 0);
                    }
                    return Ok((stored, Vec::new()));
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(
                    error = %e,
                    "stored DTN receipt does not decode; re-evaluating the presentation"
                ),
            }
        }

        let mut outcomes = Vec::with_capacity(entries.len());
        let mut waiting = Vec::new();
        let mut receipt_payer = None;
        let (mut ran_short, mut stored_any, mut settles) = (false, false, false);
        // Delivery-tracking candidates (record_hash, author, index of the
        // record's outcome), queued after the receipt is signed. Only entries
        // that passed `outbox::validate`
        // are added: validation enforces `author == outer signer`, so their author
        // is cryptographically attested. A bad-signature entry's `author` field is
        // attacker-controlled — never enqueue a delivery row under it, or a courier
        // could inject junk "refused" receipts into any victim's pending queue.
        let mut deliveries: Vec<([u8; 32], [u8; 32], usize)> = Vec::with_capacity(entries.len());
        // By the same rule, and including entries left waiting, which are
        // still answered to their authors.
        let mut attested: Vec<(usize, [u8; 32])> = Vec::with_capacity(entries.len());
        for pe in &entries {
            let entry = &pe.signed.payload;
            let record_hash = pe.record_hash;

            // Signature validation (outer entry sig, author == signer, inner
            // record sig). A failure is a refusal, never a bundle abort.
            if outbox::validate(&pe.signed).is_err() {
                outcomes.push(refused(record_hash, RefusalReason::BadSignature));
                // Never the named author: anyone can write the name.
                if let Payer::Presenter(member) = payer {
                    let account = Account::Member(member);
                    let funded = self.funded(account);
                    self.charge_records(account, funded, 1, 0);
                }
                continue;
            }

            let account = match payer {
                Payer::Nobody => None,
                Payer::Presenter(member) => Some(Account::Member(member)),
                Payer::Authors => Some(self.account_of(entry.author.public_key())?),
            };
            // Once short, short for the rest of the bundle: a refill partway
            // would judge a payment after one that waited, by its number.
            let funded = account.is_none_or(|account| !ran_short && self.funded(account));
            ran_short |= !funded;
            let author = entry.author.public_key().to_bytes();
            attested.push((outcomes.len(), author));
            match self.ingest_entry(pe, funded, now)? {
                EntryResult::Unnoted(reason) => {
                    if reason != RefusalReason::UnroutableKind {
                        waiting.push(record_hash);
                    }
                    outcomes.push(refused(record_hash, reason));
                }
                EntryResult::Judged {
                    disposition,
                    owes_receipt,
                    stored,
                } => {
                    let carried = matches!(payer, Payer::Authors);
                    let row = if carried {
                        DtnStore::new(&self.db)
                            .delivery_of(&record_hash.to_bytes(), &author)
                            .map_err(|e| BundleIngestError::Internal(e.to_string()))?
                    } else {
                        None
                    };
                    // An answer that can no longer change replaces one that
                    // could, whatever the delivery stored.
                    let settles_this = disposition.is_final()
                        && row.as_ref().is_some_and(|row| !row.outcome_final);
                    settles |= settles_this;
                    // A carried entry refused with nothing kept for it gets no
                    // row of its own: any number can be signed at one position,
                    // and the answer goes straight back.
                    let leaves_nothing = carried
                        && stored == 0
                        && row.is_none()
                        && matches!(disposition, Disposition::Refused { .. });
                    if settles_this || (owes_receipt && !leaves_nothing) {
                        deliveries.push((record_hash.to_bytes(), author, outcomes.len()));
                    }
                    outcomes.push(Outcome {
                        record_hash,
                        disposition,
                    });
                    stored_any |= stored > 0;
                    if let Some(account) = account {
                        // A carried entry that adds nothing is free, so a
                        // courier who brings it again takes nothing.
                        let presented = funded && matches!(payer, Payer::Presenter(_));
                        self.charge_records(account, presented, 1, stored);
                        receipt_payer = Some(account);
                    }
                }
            }
        }

        // Build, sign, persist (keyed by presentation hash, replacing any earlier
        // non-final answer), and return the receipt as portable envelope bytes.
        let finality: Vec<bool> = outcomes.iter().map(|o| o.disposition.is_final()).collect();
        let receipt = DeliveryReceipt {
            station: self.wallet.address,
            outcomes,
            received_at: now,
        };
        let signed = SignedReceipt::sign(receipt, &self.station_keypair());
        let mut outcome_authors = vec![UNATTESTED; signed.payload().outcomes.len()];
        for (at, author) in &attested {
            outcome_authors[*at] = *author;
        }
        let stored = StoredReceipt {
            envelope: receipt::encode_signed(&signed),
            outcome_authors,
            delivery_id,
        };
        // A receipt is kept for a later fetch unless nothing in it verified, as
        // no fetch could hand it out, or `payer` ran short: it can be a hundred
        // times the size of the record that earned it, and records that cannot
        // wait go on arriving. The answer is returned either way. A carried one
        // is kept only if it adds or settles something, or replaces itself:
        // whoever holds an author's entries can seal them again in another
        // order or in part.
        let keep = !attested.is_empty()
            && !ran_short
            && (!matches!(payer, Payer::Authors) || stored_any || settles || !new_presentation);
        if keep {
            let mut dtn = DtnStore::new(&self.db);
            dtn.put_receipt(&presentation_hash.to_bytes(), &stored, now)
                .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
            // Queue a delivery row per reported record with an *attested* author so
            // the receipt can travel back by the same carriers (ADR-0020 §3).
            // `deliveries` holds only entries that passed validation (see
            // its construction above), so a bad-signature entry's spoofable author
            // never gets a row. Must follow `put_receipt`: the row's foreign key
            // references the receipt just stored. Rows are per (record, author):
            // a final row keeps its first receipt and delivery progress; a
            // transient one is re-pointed here and re-armed.
            for (record_hash, author, at) in &deliveries {
                dtn.record_receipt_delivery(
                    record_hash,
                    author,
                    &presentation_hash.to_bytes(),
                    finality[*at],
                    now,
                )
                .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
            }
            if let Some(account) = receipt_payer {
                if matches!(payer, Payer::Presenter(_)) || stored_any || settles {
                    self.charge_writes(account, stored.envelope.len() as u64);
                }
            }
        }
        Ok((stored, waiting))
    }

    /// Notes and routes one entry whose signatures verified. Out of allowance,
    /// it is noted only once its record is admitted, so one that waits leaves
    /// nothing that would stop a later retry.
    fn ingest_entry(
        &self,
        pe: &Prepared,
        funded: bool,
        now: i64,
    ) -> Result<EntryResult, BundleIngestError> {
        let internal = |e: rrn_storage::Error| BundleIngestError::Internal(e.to_string());
        let entry = &pe.signed.payload;
        let record_hash = pe.record_hash;
        // The copy of this record the log holds under its own signer's key.
        // Another key's copy is not it: a ruling is short enough to guess,
        // and `known` for a guess would say how a juror ruled (ADR-0044).
        let held = AppendLog::new(&self.db)
            .entry_signed_by(&record_hash, &entry.record_signer)
            .map_err(internal)?;
        if entry.record_bytes.len() > MAX_MEMBER_RECORD_BYTES && held.is_none() {
            return Ok(EntryResult::Judged {
                disposition: refused_disposition(RefusalReason::Rejected),
                owes_receipt: funded,
                stored: 0,
            });
        }
        if !funded && held.is_none() {
            let record = member_record(&entry.record_bytes);
            let cannot_wait = record.is_some_and(|record| {
                record.taken_over_allowance(|| {
                    from_canonical_bytes::<TransactionProposal>(&entry.record_bytes)
                        .is_ok_and(|p| p.cert_id.is_some())
                })
            });
            if !cannot_wait {
                return Ok(EntryResult::Unnoted(match record {
                    // Named to its signer alone (ADR-0053).
                    Some(_) if entry.record_signer == pe.signed.signer => RefusalReason::WriteLimit,
                    Some(_) => RefusalReason::Rejected,
                    None => RefusalReason::UnroutableKind,
                }));
            }
        }

        let tail = self.tail_seq();
        let mut stored = 0;
        if funded {
            stored += self.note_entry(pe, now)?;
        }

        // Dedup against the log: a record already admitted answers `known`
        // with its sequence — never re-admitted. Otherwise route through the
        // engine front door for the record's kind.
        let disposition = match held {
            Some(held) => Disposition::Known { seq: held.seq },
            None => self.route_dtn_record(&pe.signed, now)?,
        };
        if !funded && matches!(disposition, Disposition::Admitted { .. }) {
            stored += self.note_entry(pe, now)?;
        }
        Ok(EntryResult::Judged {
            disposition,
            owes_receipt: funded || !matches!(disposition, Disposition::Refused { .. }),
            stored: stored + self.log_payload_bytes_after(tail),
        })
    }

    /// Records the entry against its author's seen positions and returns the
    /// bytes newly kept for it. Neither a gap (couriers carry partial chains,
    /// ADR-0020 §2) nor a position another entry holds refuses it; a gap only
    /// stops the contiguous head advancing.
    fn note_entry(&self, pe: &Prepared, now: i64) -> Result<u64, BundleIngestError> {
        let internal = |e: rrn_storage::Error| BundleIngestError::Internal(e.to_string());
        let entry = &pe.signed.payload;
        let author = entry.author.public_key().to_bytes();
        let entry_hash = entry.entry_hash().to_bytes();
        // Re-encoded before it is kept: the signature does not cover a key
        // the entry's decoder ignores.
        let kept = to_canonical_bytes(rrn_protocol::bundle::EntryEnvelope::from_signed(&pe.signed));
        let mut dtn = DtnStore::new(&self.db);
        match dtn
            .note_entry(&author, entry.position, &entry_hash, &kept, now)
            .map_err(internal)?
        {
            NoteOutcome::Fresh => {
                // A gap: this entry sits ahead of the contiguous head
                // (`Some(head)` with `head.position < position`), or there
                // is no head at all yet (`None` — a *leading* gap, the
                // author's position 0 has not been seen). Either way the
                // head did not advance to this entry; log the hole so a
                // suppressed run is visible (ADR-0020 §2).
                let head = dtn.head(&author).map_err(internal)?;
                let at_head = head.map(|h| h.position) == Some(entry.position);
                if !at_head {
                    tracing::info!(
                        author = %entry.author,
                        position = entry.position,
                        contiguous_head = head.map(|h| h.position as i64).unwrap_or(-1),
                        "outbox gap: entry recorded ahead of the contiguous head"
                    );
                }
                Ok(kept.len() as u64)
            }
            NoteOutcome::Duplicate => Ok(0),
            // Two copies of one wallet, usually. A position is how a member's
            // records are carried, not what they promise, so the record is
            // judged like any other (ADR-0052). The position keeps its first.
            NoteOutcome::Fork { .. } => {
                tracing::info!(
                    author = %entry.author,
                    position = entry.position,
                    "outbox position used twice"
                );
                Ok(0)
            }
        }
    }

    /// Routes one validated, not-yet-admitted outbox entry to the matching engine
    /// front door and returns its [`Disposition`]. The engine re-verifies every
    /// signature and enforces every admission rule; this adds no admission logic
    /// of its own, only kind dispatch and error → refusal-slug mapping.
    fn route_dtn_record(
        &self,
        signed: &rrn_protocol::outbox::SignedOutboxEntry,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let entry = &signed.payload;
        let signer = entry.record_signer;
        let signature = entry.record_sig;
        let bytes = &entry.record_bytes;
        // Whether the member presenting this entry signed its record: only
        // then may a refusal say more about it (ADR-0053).
        let own = signer == signed.signer;
        let mut engine = self.engine();

        // Decode the record's payload to its typed form (the `kind` inside the
        // canonical bytes selects the branch), rebuild the signed envelope from
        // the entry's carried signer/signature, and hand it to the engine. A
        // decode failure on a matched kind is a malformed record → `rejected`.
        let Some(record) = member_record(bytes) else {
            return Ok(refused_disposition(RefusalReason::UnroutableKind));
        };
        let result = match record {
            MemberRecord::Payment => match from_canonical_bytes::<TransactionProposal>(bytes) {
                Ok(payload) => engine.submit_proposal(
                    SignedPayload {
                        payload,
                        signer,
                        signature,
                    },
                    now,
                ),
                Err(_) => return Ok(refused_disposition(RefusalReason::Rejected)),
            },
            MemberRecord::Confirmation => {
                match from_canonical_bytes::<TransactionConfirmation>(bytes) {
                    Ok(payload) => {
                        // Enforce the same Tier-2 staking gate the live paths do
                        // — a confirmation must clear it however it is
                        // carried, so DTN is not a bypass. Keyed on the record's
                        // signer.
                        let confirmer = Address::from_public_key(signer);
                        if self
                            .tier2_confirmation_gate(&payload.proposal_id, &confirmer, now)
                            .map_err(|e| BundleIngestError::Internal(e.to_string()))?
                            .is_some()
                        {
                            return Ok(refused_disposition(RefusalReason::Tier2Stake));
                        }
                        engine.submit_confirmation(
                            SignedPayload {
                                payload,
                                signer,
                                signature,
                            },
                            now,
                        )
                    }
                    Err(_) => return Ok(refused_disposition(RefusalReason::Rejected)),
                }
            }
            MemberRecord::Dispute => match from_canonical_bytes::<DisputeRecord>(bytes) {
                Ok(payload) => engine.raise_dispute(
                    SignedPayload {
                        payload,
                        signer,
                        signature,
                    },
                    &self.settlement,
                    now,
                ),
                Err(_) => return Ok(refused_disposition(RefusalReason::Rejected)),
            },
            MemberRecord::DisputeResponse => match from_canonical_bytes::<DisputeResponse>(bytes) {
                Ok(payload) => engine.respond_to_dispute(
                    SignedPayload {
                        payload,
                        signer,
                        signature,
                    },
                    now,
                ),
                Err(_) => return Ok(refused_disposition(RefusalReason::Rejected)),
            },
            // A certificate return releases escrow the station granted, down to
            // what it declares spent; late admission is safe (ADR-0021 §2,
            // ADR-0040 §1), so it rides DTN like any member record.
            MemberRecord::CertificateReturn => {
                match from_canonical_bytes::<CertificateReturn>(bytes) {
                    Ok(payload) => engine.submit_certificate_return(
                        SignedPayload {
                            payload,
                            signer,
                            signature,
                        },
                        now,
                    ),
                    Err(_) => return Ok(refused_disposition(RefusalReason::Rejected)),
                }
            }
            // A certificate request cannot be carried by a store-and-forward
            // bundle: issuance is a live round-trip for the station's signed
            // reply. Refuse it explicitly (not via the catch-all) so the reason is
            // a deliberate `unroutable-kind`, not an incidental one.
            MemberRecord::CertificateRequest => {
                return Ok(refused_disposition(RefusalReason::UnroutableKind))
            }
            // An SMS-reachability binding carries no engine semantics — it is a
            // self-signed statement appended verbatim so the station can derive its
            // inbound SMS sender registry from the log. Handled off to the
            // side and returned early; it never touches the ledger engine below.
            //
            // A binding from a key the community never enrolled is refused: a
            // stranger's reachability claim carries no credit and would only
            // pollute the routing directory (ADR-0038 §3).
            MemberRecord::SmsBinding => {
                if !self.is_enrolled_signer(&signer)? {
                    return Ok(refused_disposition(RefusalReason::NotEnrolled));
                }
                return self.admit_sms_binding(bytes, signer, signature, now);
            }
            // A Reticulum transport binding carries no engine semantics — a
            // self-signed "you can reach me at this destination" appended verbatim
            // so the station can derive its routing directory from the log.
            // Handled off to the side and returned early, exactly like
            // the SMS binding — including its enrollment gate (ADR-0038 §3); it
            // never touches the ledger engine below.
            MemberRecord::TransportBinding => {
                if !self.is_enrolled_signer(&signer)? {
                    return Ok(refused_disposition(RefusalReason::NotEnrolled));
                }
                return self.admit_transport_binding(bytes, signer, signature, now);
            }
            // Governance records ride DTN like any member record (ADR-0020): a
            // proposal, co-signature, or ballot authored offline is admitted on
            // arrival through the same append guards the live RPC uses, so windows
            // and eligibility run on this admission. They do not touch the
            // ledger engine, so each returns its own disposition early.
            MemberRecord::GovernanceProposal => {
                return self.admit_gov_proposal(bytes, signer, signature, now)
            }
            MemberRecord::GovernanceCosign => {
                return self.admit_gov_cosign(bytes, signer, signature, own, now)
            }
            MemberRecord::GovernanceVote => {
                return self.admit_gov_vote(bytes, signer, signature, own, now)
            }
            // Emergency-governance records (ADR-0023) ride DTN like any member
            // record: a declaration, its co-signature, or a lapse authored offline
            // is admitted through the same append guards the live RPC uses, and the
            // station writes the `emergency_activated` attestation on the crossing
            // co-signature just as it does on the live path. Each returns
            // its own disposition early.
            MemberRecord::EmergencyDeclaration => {
                return self.admit_emergency_declaration(bytes, signer, signature, now)
            }
            MemberRecord::EmergencyCosign => {
                return self.admit_emergency_cosign(bytes, signer, signature, now)
            }
            MemberRecord::EmergencyLapse => {
                return self.admit_emergency_lapse(bytes, signer, signature, now)
            }
            // No bundle carries these.
            MemberRecord::Verdict
            | MemberRecord::Escalation
            | MemberRecord::EscalationBallot
            | MemberRecord::EquivocationBallot
            | MemberRecord::EquivocationReseat
            | MemberRecord::Vouch
            | MemberRecord::Listing
            | MemberRecord::ListingUpdate
            | MemberRecord::ListingClose
            | MemberRecord::Inquiry
            | MemberRecord::InquiryMessage
            | MemberRecord::InquiryClose
            | MemberRecord::ServiceContract
            | MemberRecord::ContractTermination
            | MemberRecord::CharterSignature => {
                return Ok(refused_disposition(RefusalReason::UnroutableKind))
            }
        };

        if result.as_ref().is_err_and(is_cert_breach) {
            if let Ok(refused) = from_canonical_bytes::<TransactionProposal>(bytes) {
                self.record_cert_equivocation(
                    &SignedProposal {
                        payload: refused,
                        signer,
                        signature,
                    },
                    now,
                )?;
            }
        }

        match result {
            Ok(()) => match AppendLog::new(&self.db)
                .admission_of(&entry.record_hash())
                .map_err(|e| BundleIngestError::Internal(e.to_string()))?
            {
                Some((seq, _)) => Ok(Disposition::Admitted { seq }),
                // The engine reported success but the record is not in the log:
                // an invariant violation, not a member-visible refusal.
                None => Err(BundleIngestError::Internal(
                    "engine admitted a record absent from the log".into(),
                )),
            },
            // A storage fault is an internal failure, not a refusal — abort the
            // bundle rather than issue a receipt that misrepresents it.
            Err(rrn_ledger::Error::Storage(e)) => Err(BundleIngestError::Internal(e.to_string())),
            Err(e) => {
                if matches!(e, rrn_ledger::Error::Invalid(_)) {
                    tracing::error!(cause = %e, "the station failed a carried record");
                }
                Ok(refused_disposition(refusal_slug(&e, own, map_refusal(&e))))
            }
        }
    }

    /// Whether the key `signer` is enrolled in this community at the next log
    /// position (ADR-0038 §1), derived from the log under the station-key pin.
    fn is_enrolled_signer(&self, signer: &PublicKey) -> Result<bool, BundleIngestError> {
        let snapshot = self
            .ledger()
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
        Ok(snapshot.is_enrolled(&Address::from_public_key(*signer)))
    }

    /// Admits a self-signed `rrn.net.sms_binding` record: validate it is a
    /// well-formed, self-signed binding (signer == the bound address, valid E.164),
    /// then append it to the log **verbatim** via
    /// [`append_raw`](AppendLog::append_raw). It carries no ledger semantics; the
    /// station's inbound SMS sender registry is derived from these records on demand
    /// ([`sms_bound_senders`]). An already-present record answers `Known`
    /// (idempotent, like every DTN record); a malformed or badly-signed one is a
    /// per-record refusal, never a bundle abort.
    fn admit_sms_binding(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        use rrn_protocol::binding::{self, SmsBinding};
        let Ok(payload) = from_canonical_bytes::<SmsBinding>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        // Self-signed + valid-E.164 gate (bad signature, wrong signer, or a
        // malformed number are all refusals — the number the registry trusts must
        // be one the gateway would accept, and the binding must be its owner's).
        if binding::validate_sms_binding(&signed).is_err() {
            return Ok(refused_disposition(RefusalReason::Rejected));
        }
        let stored = StoredPayload {
            bytes: bytes.to_vec(),
            signer: signed.signer,
            signature: signed.signature,
        };
        let mut log = AppendLog::new(&self.db);
        match log
            .append_raw(stored, now)
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?
        {
            Some(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            // Already in the log (idempotent) — report `Known` with its sequence.
            None => match log
                .admission_of(&Hash::of(bytes))
                .map_err(|e| BundleIngestError::Internal(e.to_string()))?
            {
                Some((seq, _)) => Ok(Disposition::Known { seq }),
                None => Err(BundleIngestError::Internal(
                    "append_raw reported a duplicate binding absent from the log".into(),
                )),
            },
        }
    }

    /// Admits a self-signed `rrn.net.binding` record: a near-copy of
    /// [`admit_sms_binding`](Self::admit_sms_binding) for the Reticulum transport
    /// binding. Validate it is well-formed and self-signed by the bound address
    /// ([`binding::validate`]), then append it to the log **verbatim**. It carries
    /// no ledger semantics; the routing directory is derived from these records on
    /// demand ([`binding_directory`]). A malformed or badly-signed one is a
    /// per-record refusal, never a bundle abort; an already-present one is `Known`.
    fn admit_transport_binding(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let Ok(payload) = from_canonical_bytes::<TransportBinding>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        // A bad signature, a signer that is not the bound address, or a
        // destination that is not a Reticulum hash is a refusal (the directory
        // must map an identity to a destination *that identity itself*
        // attested; ADR-0013).
        if binding::validate(&signed).is_err()
            || !binding::is_destination_hash(&signed.payload.destination)
        {
            return Ok(refused_disposition(RefusalReason::Rejected));
        }
        let stored = StoredPayload {
            bytes: bytes.to_vec(),
            signer: signed.signer,
            signature: signed.signature,
        };
        let mut log = AppendLog::new(&self.db);
        match log
            .append_raw(stored, now)
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?
        {
            Some(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            None => match log
                .admission_of(&Hash::of(bytes))
                .map_err(|e| BundleIngestError::Internal(e.to_string()))?
            {
                Some((seq, _)) => Ok(Disposition::Known { seq }),
                None => Err(BundleIngestError::Internal(
                    "append_raw reported a duplicate binding absent from the log".into(),
                )),
            },
        }
    }

    /// Resolves an `rrn1…` address to its Reticulum destination via the
    /// log-derived binding directory, caching it and re-deriving only
    /// when the log tail advanced since (a binding enters only via an append).
    fn resolve_binding(&mut self, address: &Address) -> Option<String> {
        let tail = self.tail_seq();
        let fresh = matches!(&self.binding_dir, Some((cached, _)) if *cached == tail);
        if !fresh {
            let dir = binding_directory(&AppendLog::new(&self.db));
            self.binding_dir = Some((tail, dir));
        }
        self.binding_dir
            .as_ref()
            .and_then(|(_, dir)| dir.get(address).cloned())
    }

    /// The undelivered, un-abandoned outbound DTN pushes to (re-)send.
    /// Marks any past-TTL row abandoned (never dropped — it stays visible to
    /// `rrn dtn status`), then returns the due rows and records that they were
    /// handed to the syncer. All clocks are the injected daemon clock (never a
    /// peer-asserted time; ADR-0022).
    fn do_dtn_pending_pushes(&self, ttl_secs: i64, resend_gap: Option<i64>) -> Vec<PushToSend> {
        let now = self.clock.now();
        let mut store = PushStore::new(&self.db);
        let pending = match store.pending() {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!(error = %e, "could not read pending DTN pushes");
                return Vec::new();
            }
        };
        let mut out = Vec::new();
        for row in pending {
            if now.saturating_sub(row.queued_at) > ttl_secs {
                if let Err(e) = store.mark_abandoned(&row.push_id, now) {
                    tracing::warn!(error = %e, "could not mark a DTN push abandoned");
                } else {
                    tracing::warn!(
                        push = %hex(&row.push_id),
                        peer = %row.peer,
                        attempts = row.attempts,
                        "DTN push abandoned after TTL with no receipt; economic payload \
                         must fail legibly — the paper fallback is the next rung"
                    );
                }
                continue;
            }
            let due = match resend_gap {
                None => true,
                Some(gap) => match row.last_sent_at {
                    None => true,
                    Some(sent) => now.saturating_sub(sent) >= gap,
                },
            };
            if !due {
                continue;
            }
            if let Err(e) = store.mark_sent(&row.push_id, now) {
                tracing::warn!(error = %e, "could not record a DTN push send");
                continue;
            }
            out.push(PushToSend {
                push_id: row.push_id,
                to: Endpoint(row.peer),
                delivery: row.bundle,
                priority: priority_from_i64(row.priority),
            });
        }
        out
    }

    /// Correlates a sealed answer that came back over the carrier to the push it
    /// says it answers, and marks that push answered. The answer is the
    /// member's to open, so nothing here can check it: it is matched by the
    /// delivery id and the peer it came from, and anything else is ignored
    /// (dumb carrier, ADR-0013, ADR-0047). Idempotent: an answer sent again
    /// after a lost ack is a no-op.
    fn do_dtn_receipt(&self, answer_bytes: &[u8], source: &Endpoint) -> bool {
        let now = self.clock.now();
        let answered = match SealedAnswer::parse(answer_bytes.to_vec()) {
            Ok(answer) => answer.delivery_id(),
            Err(e) => {
                tracing::debug!(error = %e, "DTN answer is not a sealed answer; ignored");
                return false;
            }
        };
        let Some(push_id) = answered.map(|id| id.to_bytes()) else {
            tracing::debug!("DTN answer names no delivery; ignored");
            return false;
        };

        let mut store = PushStore::new(&self.db);
        let row = match store.get(&push_id) {
            Ok(Some(r)) => r,
            Ok(None) => {
                tracing::debug!(
                    push = %hex(&push_id),
                    "DTN receipt for an unknown push; ignored"
                );
                return false;
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not look up a DTN push for a receipt");
                return false;
            }
        };
        if row.peer != source.0 {
            tracing::warn!(
                push = %hex(&push_id),
                expected_peer = %row.peer,
                from = %source.0,
                "DTN receipt arrived from a peer we did not push to; ignored"
            );
            return false;
        }
        match store.mark_delivered(&push_id, answer_bytes, now) {
            Ok(true) => {
                tracing::info!(
                    push = %hex(&push_id),
                    peer = %source.0,
                    "DTN push answered"
                );
                true
            }
            // Already answered or abandoned: a no-op, not an error.
            Ok(false) => false,
            Err(e) => {
                tracing::warn!(error = %e, "could not mark a DTN push delivered");
                false
            }
        }
    }

    /// The idempotent `known` disposition for a governance record already on the
    /// log: a benign re-carriage (ADR-0020), reported with its admission seq.
    fn gov_known(
        &self,
        bytes: &[u8],
        otherwise: RefusalReason,
    ) -> Result<Disposition, BundleIngestError> {
        match AppendLog::new(&self.db)
            .admission_of(&Hash::of(bytes))
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?
        {
            Some((seq, _)) => Ok(Disposition::Known { seq }),
            None => Ok(refused_disposition(otherwise)),
        }
    }

    /// Admits a DTN-carried governance [`Proposal`] through the same append guard
    /// the RPC uses, anchoring its window on this admission. Needs a
    /// published Charter for the window attestation; without one governance is not
    /// yet operable, and the record is refused for now.
    fn admit_gov_proposal(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let Ok(payload) = from_canonical_bytes::<Proposal>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        let station = self.station_keypair();
        let Some(charter) = effective_charter(&self.db, &station.public_key())
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?
        else {
            // Not final: the same record can be admitted once there is one.
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let mut log = AppendLog::new(&self.db);
        match append_proposal(&mut log, signed, &self.db, &station, &charter, now) {
            Ok(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            Err(rrn_governance::proposal::ProposalError::AlreadyProposed(_)) => {
                self.gov_known(bytes, RefusalReason::Rejected)
            }
            Err(e) => Ok(refused_disposition(unadmitted(&e))),
        }
    }

    /// Admits a DTN-carried [`ProposalCosign`] through the RPC's append guard.
    fn admit_gov_cosign(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        own: bool,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let Ok(payload) = from_canonical_bytes::<ProposalCosign>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        let mut log = AppendLog::new(&self.db);
        match append_cosign(
            &mut log,
            signed,
            &self.db,
            self.wallet.address.public_key(),
            now,
        ) {
            Ok(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            Err(e @ rrn_governance::proposal::ProposalError::AlreadyCosigned { .. }) => {
                self.gov_known(bytes, refusal_slug(&e, own, RefusalReason::Rejected))
            }
            Err(e) => Ok(refused_disposition(refusal_slug(&e, own, unadmitted(&e)))),
        }
    }

    /// Admits a DTN-carried [`Vote`] through the RPC's append guard; the ballot's
    /// voting window runs on this admission.
    fn admit_gov_vote(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        own: bool,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let Ok(payload) = from_canonical_bytes::<Vote>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        let mut log = AppendLog::new(&self.db);
        match append_vote(
            &mut log,
            signed,
            &self.db,
            self.wallet.address.public_key(),
            now,
        ) {
            Ok(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            Err(e @ rrn_governance::vote::VoteError::AlreadyVoted { .. }) => {
                self.gov_known(bytes, refusal_slug(&e, own, RefusalReason::Rejected))
            }
            Err(e) => Ok(refused_disposition(refusal_slug(&e, own, unadmitted(&e)))),
        }
    }

    /// Admits a DTN-carried [`EmergencyDeclaration`] through the same append guard
    /// the RPC uses (ADR-0023 §2). The station writes the `emergency_activated`
    /// attestation inside the guard if the author's own signature already crosses.
    fn admit_emergency_declaration(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let Ok(payload) = from_canonical_bytes::<EmergencyDeclaration>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        let station = self.station_keypair();
        let mut log = AppendLog::new(&self.db);
        match emergency::append_declaration(&mut log, signed, &self.db, &station, now) {
            Ok(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            Err(emergency::EmergencyError::AlreadyPresent) => {
                self.gov_known(bytes, RefusalReason::Rejected)
            }
            Err(e) => Ok(refused_disposition(unadmitted(&e))),
        }
    }

    /// Admits a DTN-carried [`EmergencyCosign`] (toward a declaration or a lapse)
    /// through the RPC's append guard; the station writes the activation attestation
    /// if this co-signature carries a declaration across its supermajority.
    fn admit_emergency_cosign(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let Ok(payload) = from_canonical_bytes::<EmergencyCosign>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        let station = self.station_keypair();
        let mut log = AppendLog::new(&self.db);
        match emergency::append_cosign(&mut log, signed, &self.db, &station, now) {
            Ok(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            Err(emergency::EmergencyError::AlreadyCosigned { .. }) => {
                self.gov_known(bytes, RefusalReason::Rejected)
            }
            // ADR-0027 D3: a co-sign toward an inert declaration carries a typed
            // reason back to its offline author, not a generic `rejected`.
            Err(emergency::EmergencyError::DeclarationDead { .. }) => {
                Ok(refused_disposition(RefusalReason::DeclarationDead))
            }
            Err(emergency::EmergencyError::DeclarationExpired { .. }) => {
                Ok(refused_disposition(RefusalReason::DeclarationExpired))
            }
            Err(emergency::EmergencyError::AlreadyActivated { .. }) => {
                Ok(refused_disposition(RefusalReason::AlreadyActivated))
            }
            Err(e) => Ok(refused_disposition(unadmitted(&e))),
        }
    }

    /// Admits a DTN-carried [`EmergencyLapse`] through the RPC's append guard
    /// (ADR-0023 §4); its effect is re-derived from later lapse co-signatures.
    fn admit_emergency_lapse(
        &self,
        bytes: &[u8],
        signer: PublicKey,
        signature: Signature,
        now: i64,
    ) -> Result<Disposition, BundleIngestError> {
        let Ok(payload) = from_canonical_bytes::<EmergencyLapse>(bytes) else {
            return Ok(refused_disposition(RefusalReason::Rejected));
        };
        let signed = SignedPayload {
            payload,
            signer,
            signature,
        };
        let mut log = AppendLog::new(&self.db);
        match emergency::append_lapse(
            &mut log,
            signed,
            &self.db,
            self.wallet.address.public_key(),
            now,
        ) {
            Ok(entry) => Ok(Disposition::Admitted { seq: entry.seq }),
            Err(emergency::EmergencyError::AlreadyPresent) => {
                self.gov_known(bytes, RefusalReason::Rejected)
            }
            Err(e) => Ok(refused_disposition(unadmitted(&e))),
        }
    }

    /// Records a station-signed [`EquivocationRecord`] for a cert-backed spend
    /// the engine refused because it breaches its certificate ([`is_cert_breach`])
    /// — unless one already stands for that certificate on that basis. The spend
    /// is refused regardless; this only appends the proof, and only when
    /// `verify_evidence` confirms it (so a within-bounds late spend records
    /// nothing).
    ///
    /// The basis is the bound the spend crosses ([`CertificateState::breach_by`]):
    /// past the cap, `cert-overspend` (ADR-0021 §5); within the cap but past a
    /// return's declaration, `cert-return` (ADR-0040 §3), whose evidence opens
    /// with the member-signed return. Then the largest admitted spends that carry
    /// the running sum past the bound are kept — a minimal proof within
    /// [`MAX_EVIDENCE_ITEMS`] — with the refused spend always included. A lone
    /// spend that exceeds the cap on its own (no prior admitted spend) is a
    /// refusal, not equivocation: there is no second commitment to conflict with,
    /// so no record is appended. A lone spend past a declaration conflicts with
    /// the return itself, so it is recorded.
    ///
    /// [`MAX_EVIDENCE_ITEMS`]: rrn_ledger::escrow::MAX_EVIDENCE_ITEMS
    /// [`CertificateState::breach_by`]: rrn_ledger::escrow::CertificateState::breach_by
    fn record_cert_equivocation(
        &self,
        refused: &SignedProposal,
        now: i64,
    ) -> Result<(), BundleIngestError> {
        let Some(cert_id) = refused.payload.cert_id else {
            return Ok(());
        };
        let member = refused.payload.sender;
        let snapshot = self
            .ledger()
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
        let Some(state) = snapshot.certificate(&cert_id) else {
            return Ok(());
        };
        let attempted = refused.payload.amount_centi;
        let cap = state.certificate.payload.cap_centi;
        let (basis, bound, mut evidence) = match (state.breach_by(attempted), &state.status) {
            (Some(CertBreach::Cap), _) => (EquivocationBasis::CertOverspend, cap, Vec::new()),
            (Some(CertBreach::Declaration), CertificateStatus::Returned { record, .. }) => (
                EquivocationBasis::CertReturn,
                state.spend_limit_centi(),
                vec![EvidenceItem::from_signed(record)],
            ),
            _ => return Ok(()),
        };
        if snapshot.has_cert_equivocation(&cert_id, basis) {
            return Ok(());
        }
        let room = rrn_ledger::escrow::MAX_EVIDENCE_ITEMS - 1 - evidence.len();
        let admitted = snapshot.cert_backed_spends(&cert_id);
        for sp in minimal_breach_proof(admitted, attempted, bound, room) {
            evidence.push(EvidenceItem::from_signed(&sp));
        }
        evidence.push(EvidenceItem::from_signed(refused));
        let Some(record) =
            EquivocationRecord::proven(member, basis, Some(cert_id), evidence, now, Some(cap))
        else {
            tracing::debug!(
                member = %member,
                cert = ?cert_id,
                basis = basis.as_str(),
                "cert breach refused but no self-contained proof assembled; no record"
            );
            return Ok(());
        };
        let signed = SignedPayload::sign(record, &self.station_keypair());
        AppendLog::new(&self.db)
            .append(signed, now)
            .map_err(|e| BundleIngestError::Internal(e.to_string()))?;
        tracing::warn!(
            member = %member,
            cert = ?cert_id,
            basis = basis.as_str(),
            "recorded certificate equivocation (ADR-0021 §5, ADR-0040 §3)"
        );
        Ok(())
    }

    /// The Tier-2 confirmation staking gate, shared by every path that
    /// admits a confirmation — the operator CLI (`m_confirm`), the mobile channel
    /// (`channel_submit_confirmation`), and DTN ingest (`route_dtn_record`) — so
    /// a Tier-2 confirmation clears the same reputation bar however it is carried
    /// (no bypass; ADR-0020 §4 admission parity).
    ///
    /// A confirmation of a Tier-2 proposal requires `confirmer` to clear the
    /// Member band, unless the community is still in bootstrap grace (ADR-0015).
    /// Returns `Ok(None)` when the gate has nothing to say (the proposal is
    /// Tier 1, `confirmer` is not its receiver, or they are eligible) and
    /// `Ok(Some((composite, established)))` when the gate refuses — the confirmer's composite standing
    /// and how many members are established, for the caller's message.
    fn tier2_confirmation_gate(
        &self,
        proposal_id: &TransactionId,
        confirmer: &Address,
        now: i64,
    ) -> anyhow::Result<Option<(f32, usize)>> {
        let snapshot = self.ledger()?;
        let tier = match snapshot.get(proposal_id) {
            Some(rrn_ledger::state::TransactionState::Proposed { proposal })
                if proposal.payload.receiver == *confirmer =>
            {
                proposal.payload.effective_tier()
            }
            // Nobody but its receiver can confirm, and nothing past `Proposed`
            // can be confirmed: let the engine refuse it (carried as a final
            // slug) rather than answer the transient `tier2-stake`.
            Some(_) => return Ok(None),
            // An unknown proposal falls through as Tier 1; the engine is what
            // rejects it authoritatively (UnknownTransaction).
            None => rrn_ledger::tier::MIN_TIER,
        };
        if tier < 2 {
            return Ok(None);
        }
        use rrn_reputation::staking::Tier2Eligibility;
        match rrn_reputation::staking::evaluate_tier2_confirmation(
            &self.db,
            confirmer,
            now,
            &self.station_pubkey(),
        )? {
            Tier2Eligibility::Allowed {
                stake_centi,
                via_grace,
            } => {
                tracing::info!(
                    tx = %hex(&proposal_id.to_bytes()),
                    stake_centi,
                    via_grace,
                    "tier-2 confirmation: reputation staked"
                );
                Ok(None)
            }
            Tier2Eligibility::Refused {
                composite,
                established,
            } => Ok(Some((composite, established))),
        }
    }

    fn station_keypair(&self) -> Keypair {
        Keypair::from_secret(self.wallet.secret_key.clone())
    }

    /// This station's public key — the community station key that pins every
    /// station-signed ledger and governance record on replay (ADR-0020).
    /// On the sole writer this is the community key; a gossip read-replica would
    /// pin against its own (different) key and see no settlements/certificates —
    /// the documented, tested read-replica residual.
    fn station_pubkey(&self) -> PublicKey {
        self.station_keypair().public_key()
    }

    // --- pairing ---------------------------------------------------

    /// A device's pairing start: verifies its signature and clock, opens (or
    /// re-answers) its session, and returns the station's signed offer.
    ///
    /// Starting does **not** pair the device. The offer fixes the station's
    /// nonce against the device's commitment before the device reveals; the
    /// device is added to [`paired`](Self::paired) only when the operator types
    /// the code it shows (`station pair-mobile <address> --code <code>`).
    ///
    /// A start for an address that already has a session: the same commitment
    /// is a retry (the stored offer is re-sent) while the reveal is awaited and
    /// a replay once it has happened; a different commitment replaces the
    /// session only if its `requested_at` is later, so a captured older start
    /// cannot evict a newer session.
    fn do_pair_start(&mut self, request: PairStart) -> Result<PairOffer, PairError> {
        let verified = request.verify()?;

        let now = self.clock.now();
        if now.saturating_sub(verified.requested_at).saturating_abs()
            > pairing::REQUESTED_AT_SKEW_SECS
        {
            return Err(PairError::StaleTimestamp);
        }

        // Drop anything that has aged out before looking, so an expired
        // session neither answers nor blocks a new start.
        self.prune_pending(now);
        let address = verified.mobile_address.to_string();
        // A device already in the table is never refused for its size.
        if self.pending.len() >= pairing::MAX_PENDING_PAIRS && !self.pending.contains_key(&address)
        {
            return Err(PairError::Busy);
        }
        if let Some(current) = self.pending.get(&address) {
            if current.commitment == verified.commitment {
                return match &current.stage {
                    PendingStage::AwaitingReveal { offer, .. } => Ok(offer.clone()),
                    PendingStage::AwaitingOperator { .. } => Err(PairError::Replay),
                };
            }
            if verified.requested_at <= current.requested_at {
                return Err(PairError::Replay);
            }
        }

        let station = self.station_keypair();
        let station_pk = station.public_key();
        let station_nonce = rrn_identity::pairing::fresh_nonce();
        let msg = rrn_identity::pairing::offer_signed_bytes(
            &station_pk.to_bytes(),
            &verified.mobile_pk.to_bytes(),
            &verified.commitment,
            &station_nonce,
        );
        let offer = PairOffer {
            station_address: self.wallet.address.to_string(),
            station_nonce: hex(&station_nonce),
            signature: hex(&station.sign(&msg).to_bytes()),
        };
        self.pending.insert(
            address.clone(),
            PendingPair {
                mobile_address: address,
                commitment: verified.commitment,
                requested_at: verified.requested_at,
                received_at: now,
                stage: PendingStage::AwaitingReveal {
                    mobile_pk: verified.mobile_pk,
                    station_nonce,
                    offer: offer.clone(),
                },
            },
        );
        Ok(offer)
    }

    /// A device's pairing finish: checks, in order, that it names this
    /// station, that a session is awaiting its reveal, that its signature
    /// covers this station's key, the session's commitment and station nonce,
    /// and the revealed nonce, and that the nonce opens the commitment. Then
    /// the session waits for the operator's code. A refused finish leaves the
    /// session as it was.
    fn do_pair_finish(&mut self, request: PairFinish) -> Result<PairFinished, PairError> {
        let finish = request.parse()?;
        let station_pk = self.station_keypair().public_key();
        if finish.station_address.as_ref().map(|a| *a.public_key()) != Some(station_pk) {
            return Err(PairError::WrongStation);
        }

        let now = self.clock.now();
        self.prune_pending(now);
        let address = finish.mobile_address.to_string();
        let session = self.pending.get_mut(&address).ok_or(PairError::NoSession)?;
        let PendingStage::AwaitingReveal {
            mobile_pk,
            station_nonce,
            ..
        } = &session.stage
        else {
            return Err(PairError::NoSession);
        };
        pairing::verify_finish(
            &station_pk,
            mobile_pk,
            &session.commitment,
            station_nonce,
            &finish,
        )?;
        if !rrn_identity::pairing::opens(
            &session.commitment,
            &mobile_pk.to_bytes(),
            &finish.mobile_nonce,
        ) {
            return Err(PairError::CommitmentMismatch);
        }

        let code = rrn_identity::pairing::code(
            &station_pk.to_bytes(),
            &mobile_pk.to_bytes(),
            &finish.mobile_nonce,
            station_nonce,
        );
        session.stage = PendingStage::AwaitingOperator { code };
        session.received_at = now;
        Ok(PairFinished {
            status: pairing::AWAITING_OPERATOR.to_string(),
        })
    }

    // --- authenticated request channel -----------------------------

    /// Opens, authenticates, and dispatches a paired mobile's sealed request,
    /// returning the sealed response bytes.
    ///
    /// The order is deliberate: cheap, stateless checks (open, signature, format)
    /// run before the stateful ones (recipient, paired, skew, nonce), and the
    /// nonce is consumed **before** dispatch so a request cannot be replayed even
    /// if the method itself fails. Auth failures return a [`ChannelError`] with
    /// no sealed body — the edge turns them into a 4xx; an authenticated request
    /// whose *method* fails still gets a sealed error response.
    fn do_rpc_request(&mut self, sealed_bytes: Vec<u8>) -> Result<Vec<u8>, ChannelError> {
        // Authenticate (open, verify, authorize, consume the nonce), then
        // dispatch through the mobile-permitted method surface and seal the reply
        // back to the mobile. A method-level failure still gets a sealed error
        // response; only auth failures return no sealed body (a 4xx at the edge).
        let (envelope, binding) = self.authenticate_envelope(&sealed_bytes)?;
        let response = self.dispatch_channel_call(&envelope, &binding);
        self.seal_reply(&binding, &response)
            .ok_or(ChannelError::Sealed)
    }

    /// Signs `response` as the station and seals it to the member the binding
    /// names — the one sealing path every channel reply (`/rpc` result or error,
    /// `/subscribe` events or heartbeat) goes through. `None` only if sealing
    /// fails.
    fn seal_reply(&self, binding: &ReplyBinding, response: &ResponseEnvelope) -> Option<Vec<u8>> {
        let station = self.station_keypair();
        let reply_frame = rpc_envelope::frame_signed_response(response, &station);
        match sealed::seal(&binding.recipient, &reply_frame, TRANSPORT_CONTEXT) {
            Ok(s) => Some(s.to_bytes()),
            Err(e) => {
                tracing::error!(error = %e, "failed to seal channel reply");
                None
            }
        }
    }

    /// Opens, verifies, and authorizes a sealed request envelope — the auth
    /// preamble shared by `/rpc` and `/subscribe`. On success the
    /// request's transport nonce is consumed and persisted, so a replay is
    /// rejected even if the caller never dispatches, and the [`ReplyBinding`]
    /// every reply to this request is built from is returned with the
    /// envelope. Auth failures return a [`ChannelError`] the edge turns into a
    /// 4xx.
    fn authenticate_envelope(
        &mut self,
        sealed_bytes: &[u8],
    ) -> Result<(RequestEnvelope, ReplyBinding), ChannelError> {
        if self.awaits_restore_review() {
            return Err(ChannelError::Unavailable);
        }

        // 1. Open the seal with the station's secret key.
        let sealed = SealedBox::from_bytes(sealed_bytes).map_err(|_| ChannelError::Sealed)?;
        let frame = sealed::open(&sealed, &self.wallet.secret_key, TRANSPORT_CONTEXT)
            .map_err(|_| ChannelError::Sealed)?;

        // 2. Parse the frame and verify the signature over the exact payload.
        let request = rpc_envelope::parse_signed_request(&frame)?;
        let binding = ReplyBinding::for_request(&request);
        let envelope = request.envelope;

        // 3. Stateful authorization.
        let station = self.station_keypair();
        if envelope.recipient.to_bytes() != station.public_key().to_bytes() {
            return Err(ChannelError::WrongRecipient);
        }
        let signer = Address::from_public_key(envelope.signer).to_string();
        if !self.paired.contains(&signer) {
            return Err(ChannelError::NotPaired);
        }
        let now = self.clock.now();
        if now.saturating_sub(envelope.timestamp).saturating_abs()
            > rpc_envelope::TIMESTAMP_SKEW_SECS
        {
            return Err(ChannelError::StaleTimestamp);
        }
        if !self.paired.accept_nonce(&signer, envelope.nonce) {
            return Err(ChannelError::Replay);
        }
        // Persist the nonce high-water mark so the replay bound survives a
        // restart. If this fails, do not consume the request against a nonce we
        // could not record — surface it as unavailable so the mobile retries.
        if let Err(e) = self.paired.save() {
            tracing::error!(error = %e, "failed to persist mobile request nonce");
            return Err(ChannelError::Unavailable);
        }
        if envelope.v == rpc_envelope::ENVELOPE_V1 && self.legacy_v1_warned.insert(signer.clone()) {
            tracing::warn!(signer = %signer, "legacy unbound channel envelope (v1)");
        }
        Ok((envelope, binding))
    }

    /// Authenticates a `/subscribe` request and either returns pending events
    /// (sealed, ready) or the context to long-poll on. The 30s wait
    /// itself lives in the async edge, not here — the core must not block.
    fn do_subscribe(&mut self, sealed_bytes: Vec<u8>) -> Result<SubscribeOutcome, ChannelError> {
        let (envelope, binding) = self.authenticate_envelope(&sealed_bytes)?;
        if envelope.method != "subscribe" {
            return Err(ChannelError::Malformed);
        }
        let last_seen = parse_subscribe_cursor(&envelope.params);
        let member = Address::from_public_key(envelope.signer);
        let page = self.event_page(&member, last_seen);
        // Logged on arrival: the phone may hang up before a parked request is
        // answered.
        let reported = page.failure.is_some();
        if let Some(cause) = &page.failure {
            log_short_batch(cause);
        }
        if page.events.is_empty() {
            Ok(SubscribeOutcome::Waiting {
                member,
                // Not the phone's own number: one past a restored log would
                // never be sent what arrives while it waits.
                last_seen: page.cursor,
                past_end: page.cursor < last_seen,
                binding,
                reported,
            })
        } else {
            let sealed = self
                .seal_subscribe_reply(&binding, page)
                .ok_or(ChannelError::Sealed)?;
            Ok(SubscribeOutcome::Ready(sealed))
        }
    }

    /// Re-polls for a parked subscriber (already authenticated by [`Self::do_subscribe`]).
    /// Returns `Some(sealed)` when there are events, or when `force` (the timeout
    /// heartbeat — a sealed empty batch); `None` when there is still nothing and
    /// the caller should keep waiting. A member unpaired while waiting is
    /// refused.
    fn do_collect_events(
        &self,
        member: Address,
        last_seen: u64,
        binding: &ReplyBinding,
        reported: bool,
        force: bool,
    ) -> Result<Option<Vec<u8>>, ChannelError> {
        if !self.paired.contains(&member.to_string()) {
            return Err(ChannelError::NotPaired);
        }
        let page = self.event_page(&member, last_seen);
        if page.events.is_empty() && !force {
            return Ok(None);
        }
        if let Some(cause) = page.failure.as_ref().filter(|_| !reported) {
            log_short_batch(cause);
        }
        Ok(self.seal_subscribe_reply(binding, page))
    }

    /// The next page of `member`'s events past `last_seen`, up to the log tail.
    fn event_page(&self, member: &Address, last_seen: u64) -> EventPage {
        match AppendLog::new(&self.db).tail() {
            Ok(entry) => {
                let tail = entry.map_or(0, |e| e.seq);
                events::events_since(&self.db, member, last_seen, tail, &self.station_pubkey())
            }
            // No tail to compare the cursor with, so it stays where it is.
            Err(e) => EventPage {
                events: Vec::new(),
                cursor: last_seen,
                failure: Some(format!("could not read the log tail: {e}")),
            },
        }
    }

    /// Builds the subscribe response (`{last_seen_event_id, events}` as the
    /// `ResponseEnvelope.result` JSON) answering `binding`, then signs and seals
    /// it through the same path as an `/rpc` reply.
    fn seal_subscribe_reply(&self, binding: &ReplyBinding, page: EventPage) -> Option<Vec<u8>> {
        let result =
            serde_json::json!({ "last_seen_event_id": page.cursor, "events": page.events })
                .to_string();
        self.seal_reply(binding, &ResponseEnvelope::ok(binding, result))
    }

    /// Routes an authenticated envelope to the mobile-permitted method surface
    /// and wraps the outcome as a response envelope (a method-level failure
    /// becomes a sealed error, not a transport rejection).
    fn dispatch_channel_call(
        &mut self,
        envelope: &RequestEnvelope,
        binding: &ReplyBinding,
    ) -> ResponseEnvelope {
        match self.route_channel_method(envelope) {
            Ok(result) => ResponseEnvelope::ok(binding, result.to_string()),
            Err(refusal) => {
                if let Some(cause) = refusal.fault() {
                    tracing::error!(
                        method = %envelope.method,
                        %cause,
                        "the station failed a member's request"
                    );
                }
                ResponseEnvelope::err(binding, refusal)
            }
        }
    }

    /// The mobile method allowlist, as an explicit match. Read methods route
    /// through the shared dispatch; the write methods (`submit_proposal` /
    /// `submit_confirmation`) need the *authenticated* signer — a mobile submits
    /// only records it itself signed as sender/receiver — so they are handled
    /// here rather than via the signer-less [`Self::handle_call`]. Everything
    /// else (operator, recovery, station-as-sender `propose`/`confirm`) is
    /// unreachable.
    fn route_channel_method(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        // A read-replica admits nothing (ADR-0020 §7): every mobile write —
        // including `bundle_submit` — is refused
        // with a typed [`rpc::READ_REPLICA`] error. A channel-level error means
        // "no verdict", so the record stays in the device outbox and is
        // re-couriered to the writer, which is the correct semantics (a replica
        // cannot sign a receipt the paired phone would accept anyway). As on the
        // operator socket this is an explicit read allowlist, so a future write
        // defaults to refused. Reads (browse, views, reputation, receipt reads)
        // stay available so a phone can pair to a replica to browse.
        if self.role == crate::config::StationRole::Replica
            && !channel_method_is_replica_safe(&envelope.method)
        {
            return Err(match envelope.method.as_str() {
                "my_cases" | "dispute" | "equivocation_cases" | "equivocation_case" => {
                    replica_cannot_tell()
                }
                method => read_replica_refusal(method),
            });
        }
        if let Some((record, handler)) = channel_write_method(&envelope.method) {
            return self.channel_write(record, handler, envelope);
        }
        match envelope.method.as_str() {
            "vouch_counts" => self.channel_vouch_counts(envelope),
            "list_vouches" => self.channel_list_vouches(envelope),
            "reputation" => self.channel_reputation(envelope),
            "reputation_band" => self.channel_reputation_band(envelope),
            "marketplace_search" => self.channel_marketplace_search(envelope),
            "marketplace_listing" => self.channel_marketplace_listing(envelope),
            "marketplace_my_listings" => self.channel_marketplace_my_listings(envelope),
            "inquiry_thread" => self.channel_inquiry_thread(envelope),
            "my_inquiries" => self.channel_my_inquiries(envelope),
            "marketplace_contracts" => self.channel_marketplace_contracts(envelope),
            "marketplace_contract_show" => self.channel_marketplace_contract_show(envelope),
            // DTN bundle ingest (ADR-0020). Unlike the other channel
            // writes, the paired mobile here is a **courier**, not the author:
            // the carried records may be signed by *other* members, so this
            // deliberately does NOT bind the record signer to the authenticated
            // mobile. The pairing gate is the DoS/accountability boundary; per-
            // entry signatures are the integrity boundary (ADR-0020 §3).
            "bundle_submit" => self.channel_bundle_submit(envelope),
            // DTN receipt pickup by the author (ADR-0020 §3): scoped to the
            // authenticated identity, and confirms delivery of the returned rows —
            // the sealed-channel stand-in for the ticket's `GET /receipts`.
            "receipts_fetch" => self.channel_receipts_fetch(envelope),
            // DTN outbox re-anchor read (ADR-0028 §5): the authenticated member
            // reads the station's view of their own outbox chain so a restored or
            // paper-first wallet resumes without forking. A read; served on a
            // replica.
            "outbox_head" => self.channel_outbox_head(envelope),
            // The canonical signed bytes of a transaction or governance
            // proposal, by content id, so a member signing over that id checks
            // the bytes hash to it first. A read; served on a replica.
            "signed_record" => self.channel_signed_record(envelope),
            "balance" | "transactions" | "next_nonce" => self.channel_own_ledger_read(envelope),
            "my_cases" => self.channel_my_cases(envelope),
            "dispute" => self.channel_dispute(envelope),
            "equivocation_cases" => self.channel_equivocation_cases(envelope),
            "equivocation_case" => self.channel_equivocation_case(envelope),
            "whoami"
            | "governance_charter"
            | "governance_pending_charter"
            | "governance_proposals"
            | "governance_proposal"
            | "governance_statutes" => {
                let params = serde_json::from_str(&envelope.params)
                    .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?;
                let req = rpc::Request {
                    id: envelope.nonce.to_string(),
                    method: envelope.method.clone(),
                    params,
                };
                self.handle_call(&req)
            }
            other => Err(Refusal::method_not_found(format!(
                "method not available to mobiles: {other}"
            ))),
        }
    }

    /// Runs one of the [`channel_write_method`]s for the paired member and
    /// charges them for it (ADR-0054). A member with nothing left is refused
    /// before the record is examined, unless it is one that cannot wait.
    fn channel_write(
        &mut self,
        record: MemberRecord,
        handler: ChannelHandler,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let account = Account::Member(Address::from_public_key(envelope.signer));
        let funded = self.funded(account);
        if !funded && !record.taken_over_allowance(|| names_certificate(envelope)) {
            return Err(self.over_allowance(account));
        }
        let tail = self.tail_seq();
        let result = handler(self, envelope);
        let stored = self.log_payload_bytes_after(tail);
        self.charge_records(account, funded, 1, stored);
        result
    }

    /// Charges for `records` and the bytes `stored` for them. Where nothing was
    /// stored there is a charge only for a `presenter_in_credit`: otherwise
    /// refusals alone would push the wait further and further out.
    fn charge_records(
        &self,
        account: Account,
        presenter_in_credit: bool,
        records: u64,
        stored: u64,
    ) {
        if presenter_in_credit || stored > 0 {
            self.charge_writes(account, RECORD_OVERHEAD_BYTES * records + stored);
        }
    }

    /// Whether `account` may have something new stored.
    fn funded(&self, account: Account) -> bool {
        self.allowance
            .borrow_mut()
            .funded(account, self.clock.now())
    }

    /// Takes `bytes` from `account`, telling the operator when that uses it up.
    fn charge_writes(&self, account: Account, bytes: u64) {
        let now = self.clock.now();
        let mut allowance = self.allowance.borrow_mut();
        if !allowance.charge(account, bytes, now) {
            return;
        }
        let retry_after_secs = allowance.retry_after_secs(account, now);
        match account {
            Account::Member(member) => tracing::warn!(
                %member,
                retry_after_secs,
                "a member's write allowance is used up; their new records wait (ADR-0054)"
            ),
            Account::Strangers => tracing::warn!(
                retry_after_secs,
                "the write allowance shared by keys that are not members is used up (ADR-0054)"
            ),
        }
    }

    /// The account a carried record is charged to: its author's.
    fn account_of(&self, author: &PublicKey) -> Result<Account, BundleIngestError> {
        let address = Address::from_public_key(*author);
        let member =
            self.paired.contains(&address.to_string()) || self.is_enrolled_signer(author)?;
        Ok(if member {
            Account::Member(address)
        } else {
            Account::Strangers
        })
    }

    fn log_payload_bytes_after(&self, tail: u64) -> u64 {
        AppendLog::new(&self.db)
            .iter_from(tail.saturating_add(1))
            .filter_map(Result::ok)
            .map(|entry| entry.payload.bytes.len() as u64)
            .sum()
    }

    fn retry_after_secs(&self, account: Account) -> i64 {
        self.allowance
            .borrow_mut()
            .retry_after_secs(account, self.clock.now())
    }

    fn over_allowance(&self, account: Account) -> Refusal {
        let retry_after_secs = self.retry_after_secs(account);
        Refusal::over_allowance(format!(
            "your write allowance at this station is used up: try again in {}. Confirmations, \
             disputes, votes and other records with a deadline are still taken",
            rounded_wait(retry_after_secs)
        ))
        .explained_by(&StationReason::WriteAllowanceExhausted { retry_after_secs })
    }

    /// `balance`, `transactions` and `next_nonce` for the authenticated member.
    /// An absent `address` means the caller; another member's is refused.
    fn channel_own_ledger_read(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct OwnLedgerParams {
            address: Option<String>,
        }
        let member = Address::from_public_key(envelope.signer);
        let mut request = rpc::Request {
            id: envelope.nonce.to_string(),
            method: envelope.method.clone(),
            params: serde_json::from_str(&envelope.params)
                .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?,
        };
        // The address is written into the params below, which takes an object.
        if !request.params.is_object() {
            return Err(invalid_params("params must be a JSON object"));
        }
        let OwnLedgerParams { address } = parse_params(&request)?;
        if let Some(asked) = address {
            if parse_addr(&asked)? != member {
                return Err(invalid_params(
                    "a paired device reads only its own balance, transactions and next number",
                )
                .explained_by(&StationReason::OwnLedgerOnly));
            }
        }
        request.params["address"] = member.to_string().into();
        self.handle_call(&request)
    }

    /// `submit_proposal` — accept a mobile-signed [`SignedProposal`] and append
    /// it. The member is the sender and signs it on the phone (ADR-0006); the
    /// station only validates and records. `params` carries the canonical dCBOR
    /// of the signed proposal, hex-encoded.
    fn channel_submit_proposal(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_proposal")?;
        let signed: SignedProposal = rpc_envelope::parse_signed_record(&bytes, "proposal")?;
        // A mobile submits only its own transactions: the sender must be the
        // authenticated signer. (The engine independently checks the embedded
        // signature is by the sender; this binds it to *this* paired mobile.)
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params(
                "proposal sender is not the authenticated mobile",
            ));
        }
        let now = self.clock.now();
        let tx_id = signed.payload.id;
        // Keep a copy: a member self-serving an overspend over live RPC is equally
        // provable equivocation (ADR-0021 §5), and the refused spend is one half of
        // the proof.
        let refused_copy = signed.clone();
        let result = {
            let mut engine = self.engine();
            engine.submit_proposal(signed, now)
        };
        if result.as_ref().is_err_and(is_cert_breach) {
            self.record_cert_equivocation(&refused_copy, now)
                .map_err(BundleIngestError::refusal)?;
        }
        result.map_err(ledger_err)?;
        Ok(serde_json::json!({ "tx_id": hex(&tx_id.to_bytes()), "state": "Proposed" }))
    }

    /// `submit_confirmation` — accept a mobile-signed [`SignedConfirmation`] of a
    /// proposal the mobile is the receiver of.
    fn channel_submit_confirmation(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_confirmation")?;
        let signed: SignedConfirmation = rpc_envelope::parse_signed_record(&bytes, "confirmation")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("confirmer is not the authenticated mobile"));
        }
        let now = self.clock.now();

        // A Tier-2 confirmation stakes reputation: gate it on the
        // **authenticated mobile** (`signed.signer`) — the confirmer must clear
        // the Member band, or the community must still be in bootstrap grace.
        // Shared with the operator and DTN paths via `tier2_confirmation_gate`.
        let confirmer = Address::from_public_key(signed.signer);
        if let Some((composite, established)) = self
            .tier2_confirmation_gate(&signed.payload.proposal_id, &confirmer, now)
            .map_err(internal)?
        {
            let member_floor = rrn_reputation::model::BAND_MEMBER_MIN;
            return Err(invalid_params(format!(
                "cannot confirm a Tier-2 payment: your standing is {composite:.2}, \
                     below the Member band ({member_floor:.1}) the community now \
                     requires ({established} members are established, so the bootstrap \
                     grace has ended)"
            ))
            .explained_by(&StationReason::ConfirmationNeedsStanding));
        }

        let mut engine = self.engine();
        engine
            .submit_confirmation(signed, now)
            .map_err(ledger_err)?;
        Ok(serde_json::json!({ "state": "Confirmed" }))
    }

    /// `submit_vouch` — accept a mobile-signed [`SignedVouch`] and append it. The
    /// voucher is the signer and signs it on the phone (ADR-0006); the station
    /// only validates and records. `params` carries the canonical dCBOR of the
    /// signed vouch, hex-encoded (as `submit_proposal` does for a proposal).
    fn channel_submit_vouch(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_vouch")?;
        let signed: SignedVouch = rpc_envelope::parse_signed_record(&bytes, "vouch")?;
        // A mobile submits only vouches it signed: the voucher must be the
        // authenticated signer bound to this paired mobile.
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("voucher is not the authenticated mobile"));
        }
        if signed.payload.body.community != VOUCH_COMMUNITY {
            return Err(invalid_params(
                "vouch community is not this station's community",
            ));
        }
        // Verify the signature over the canonical payload before persisting.
        // Unlike a proposal there is no ledger engine to re-check it, so verify
        // it explicitly here.
        signed
            .verify()
            .map_err(|_| invalid_params("vouch signature does not verify"))?;
        let now = self.clock.now();
        let vouch_id = hex(&signed.payload_hash().to_bytes());
        let mut log = AppendLog::new(&self.db);
        // A vouch is scored at its signed `issued_at`, so the door bounds a new
        // one to the station clock, both ways (ADR-0038 §9). A phone whose clock
        // is off by more than the tolerance cannot vouch until it is corrected.
        let held = log
            .entry_signed_by(&signed.payload_hash(), &signed.signer)
            .map_err(internal)?;
        let voucher = Address::from_public_key(signed.signer);
        let subject = signed.payload.subject;
        let entry = match held {
            Some(entry) => entry,
            None => {
                check_issued_at(signed.payload.issued_at, now, CLOCK_SKEW_TOLERANCE_SECS)
                    .map_err(|_| invalid_params(VOUCH_ISSUED_AT_REFUSAL))?;
                append_vouch(&mut log, signed, now).map_err(vouch_append_err)?
            }
        };
        let standing =
            ScoringContext::unbounded(&self.db, &self.station_pubkey()).map_err(internal)?;
        let effect = standing.vouch_effect(&voucher, &subject, entry.seq, now);
        Ok(serde_json::json!({
            "vouch_id": vouch_id,
            "effect": effect.as_str(),
            "fake_cost_centi": composite_to_centi(standing.fake_cost(entry.seq)),
        }))
    }

    /// `submit_listing` — accept a mobile-signed [`SignedListing`] and publish it.
    /// The member is the provider and signs the listing on the phone,
    /// exactly as they sign a vouch; the station verifies the signature, that the
    /// signer is this paired mobile, and that the listing names this station's
    /// community, then leaves signer-is-provider, self-validity, and
    /// no-duplicate-id to [`append_listing_created`] — so the local write path and
    /// replay's `scan` agree by construction. `params` carries the canonical dCBOR
    /// of the signed listing, hex-encoded.
    fn channel_submit_listing(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_listing")?;
        let signed: rrn_marketplace::listing::SignedListing =
            rpc_envelope::parse_signed_record(&bytes, "listing")?;
        // A mobile submits only listings it signed: the provider must be the
        // authenticated signer bound to this paired mobile.
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("provider is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("listing signature does not verify"))?;
        // A member publishes into the community this station serves, not an
        // arbitrary string they happened to sign — the same reason the operator
        // path stamps the community rather than taking it from the request.
        if signed.payload.community.as_str() != VOUCH_COMMUNITY {
            return Err(invalid_params(format!(
                "listing community {:?} is not this station's community",
                signed.payload.community
            )));
        }
        let listing_id = signed.payload.id;
        let oracle_tier = signed.payload.oracle_tier;
        let mut log = AppendLog::new(&self.db);
        let now = self.clock.now();
        rrn_marketplace::lifecycle::append_listing_created(&mut log, signed, now)
            .map_err(marketplace_write_err)?;
        // Bring browse in step in the same call that published, as the operator
        // path does, so the listing is findable the moment the reply returns.
        self.reindex_listing(&listing_id);
        Ok(serde_json::json!({
            "listing_id": hex(&listing_id.to_bytes()),
            "oracle_tier": oracle_tier,
        }))
    }

    /// `submit_listing_close` — accept a mobile-signed [`SignedListingClose`] and
    /// take the member's own listing off offer. A provider may only sign
    /// `ProviderClosed`; entitlement, existence, and not-already-closed are
    /// [`append_listing_closed`]'s to enforce.
    fn channel_submit_listing_close(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_listing_close")?;
        let signed: rrn_marketplace::lifecycle::SignedListingClose =
            rpc_envelope::parse_signed_record(&bytes, "close")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("closer is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("close signature does not verify"))?;
        let listing_id = signed.payload.listing_id;
        let station_pk = self.station_keypair().public_key();
        let mut log = AppendLog::new(&self.db);
        let now = self.clock.now();
        append_listing_closed(&mut log, signed, &station_pk, now).map_err(marketplace_write_err)?;
        self.reindex_listing(&listing_id);
        Ok(serde_json::json!({
            "listing_id": hex(&listing_id.to_bytes()),
            "reason": "provider_closed",
        }))
    }

    /// `submit_listing_update` — accept a mobile-signed [`SignedListingUpdate`]
    /// and apply the provider's patch to their own listing. The
    /// provider signs a [`ListingPatch`](rrn_marketplace::lifecycle::ListingPatch)
    /// on the phone; the station verifies the signature and that the signer is
    /// this paired mobile, then leaves signer-is-provider, listing-exists,
    /// not-already-closed, non-empty-patch, and the patched listing's own validity
    /// to [`append_listing_updated`] — so the write path and replay's `scan` agree
    /// by construction. The listing's content id is fixed at publication and a
    /// patch never changes it.
    fn channel_submit_listing_update(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_listing_update")?;
        let signed: rrn_marketplace::lifecycle::SignedListingUpdate =
            rpc_envelope::parse_signed_record(&bytes, "update")?;
        // A mobile submits only updates it signed: the provider must be the
        // authenticated signer bound to this paired mobile.
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("editor is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("update signature does not verify"))?;
        let listing_id = signed.payload.listing_id;
        let station_pk = self.station_keypair().public_key();
        let mut log = AppendLog::new(&self.db);
        let now = self.clock.now();
        rrn_marketplace::lifecycle::append_listing_updated(&mut log, signed, &station_pk, now)
            .map_err(marketplace_write_err)?;
        self.reindex_listing(&listing_id);
        Ok(serde_json::json!({
            "listing_id": hex(&listing_id.to_bytes()),
        }))
    }

    /// `marketplace_my_listings` — the authenticated mobile's own listings, in
    /// whatever state, newest first. The member is the signer, not a
    /// param, so a mobile only ever reads its own; the operator's socket keeps its
    /// station-scoped variant ([`Self::m_marketplace_my_listings`]).
    fn channel_marketplace_my_listings(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let address = Address::from_public_key(envelope.signer);
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        let listings = marketplace_view::my_listings(
            &self.db,
            &address,
            station,
            now,
            self.listings.standing_max_age(),
        )
        .map_err(internal)?;
        Ok(serde_json::json!({ "listings": listings }))
    }

    /// `submit_inquiry` — open a mobile-signed inquiry against a listing.
    ///
    /// The buyer signs the [`InquiryOpened`](rrn_marketplace::inquiry::InquiryOpened)
    /// on the phone, as they sign a listing or a vouch. The station verifies the
    /// signature and that the signer is this paired mobile, resolves the listing
    /// (which must be on offer), reads the buyer's capped composite from the
    /// snapshot cache, and lets [`append_inquiry_opened`](rrn_marketplace::inquiry::append_inquiry_opened)
    /// apply the listing's requirements — the first place a listing's `min_reputation`
    /// / `community_member_only` becomes a check against a specific buyer. A
    /// refusal comes back as `INVALID_PARAMS` naming the unmet requirement.
    fn channel_submit_inquiry(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_inquiry")?;
        let signed: rrn_marketplace::inquiry::SignedInquiryOpened =
            rpc_envelope::parse_signed_record(&bytes, "inquiry")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("buyer is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("inquiry signature does not verify"))?;

        let now = self.clock.now();
        let listing = self.active_listing_for_inquiry(&signed.payload.listing_id, now)?;
        let composite = self.capped_composite(&signed.payload.buyer, now);
        // Phase 1: any paired member is in this station's single community.
        let in_community = listing.community == VOUCH_COMMUNITY;
        let inquiry_id = signed.payload.inquiry_id;

        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::inquiry::append_inquiry_opened(
            &mut log,
            signed,
            &listing,
            composite,
            in_community,
            now,
        )
        .map_err(marketplace_write_err)?;
        Ok(serde_json::json!({ "inquiry_id": hex(&inquiry_id.to_bytes()) }))
    }

    fn capped_composite(&self, member: &Address, now: i64) -> f32 {
        let max_age = self.listings.standing_max_age();
        marketplace_view::capped_composite(&self.db, member, now, max_age)
    }

    /// Resolves the listing an inquiry names, requiring it to be on offer right
    /// now — an inquiry against a closed or expired listing is refused, as is one
    /// against a listing this station has never seen. Shared by the mobile and
    /// operator open paths so both refuse the same way.
    fn active_listing_for_inquiry(
        &self,
        listing_id: &ListingId,
        now: i64,
    ) -> Result<Listing, Refusal> {
        let station_pk = self.wallet.address.public_key();
        let log = AppendLog::new(&self.db);
        let state = rrn_marketplace::lifecycle::compute_state(&log, listing_id, station_pk, now)
            .map_err(internal)?;
        match state {
            Some(ListingState::Active(listing)) => Ok(listing),
            Some(_) => Err(invalid_params("listing is not on offer")
                .explained_by(&StationReason::ListingNotOnOffer)),
            None => Err(invalid_params("no such listing on this station")
                .explained_by(&StationReason::ListingNotOnOffer)),
        }
    }

    /// `submit_inquiry_message` — a mobile-signed message in an open inquiry the
    /// member is a party to.
    fn channel_submit_inquiry_message(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_message")?;
        let signed: rrn_marketplace::inquiry::SignedInquiryMessage =
            rpc_envelope::parse_signed_record(&bytes, "message")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("sender is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("message signature does not verify"))?;

        let now = self.clock.now();
        let station_pk = self.wallet.address.public_key();
        let inquiry_id = signed.payload.inquiry_id;
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::inquiry::append_inquiry_message(&mut log, signed, station_pk, now)
            .map_err(marketplace_write_err)?;
        Ok(serde_json::json!({ "inquiry_id": hex(&inquiry_id.to_bytes()) }))
    }

    /// `submit_inquiry_close` — a mobile-signed close of an inquiry the member is
    /// a party to: agreeing on a price, or declining their side.
    fn channel_submit_inquiry_close(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_close")?;
        let signed: rrn_marketplace::inquiry::SignedInquiryClosed =
            rpc_envelope::parse_signed_record(&bytes, "close")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("closer is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("close signature does not verify"))?;

        let now = self.clock.now();
        let station_pk = self.wallet.address.public_key();
        let inquiry_id = signed.payload.inquiry_id;
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::inquiry::append_inquiry_closed(&mut log, signed, station_pk, now)
            .map_err(marketplace_write_err)?;
        Ok(serde_json::json!({ "inquiry_id": hex(&inquiry_id.to_bytes()) }))
    }

    /// `inquiry_thread` — one inquiry's full thread, for the authenticated mobile.
    /// Only a party to the inquiry may read it.
    fn channel_inquiry_thread(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            inquiry_id: String,
        }
        let params: Params = serde_json::from_str(&envelope.params)
            .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?;
        let viewer = Address::from_public_key(envelope.signer);
        self.run_inquiry_thread(&params.inquiry_id, viewer)
    }

    /// `my_inquiries` — the authenticated mobile's own inquiries (as buyer or
    /// provider), newest activity first.
    fn channel_my_inquiries(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let viewer = Address::from_public_key(envelope.signer);
        self.run_my_inquiries(viewer)
    }

    /// `submit_contract` — a mobile-signed [`SignedServiceContract`](rrn_marketplace::contract::SignedServiceContract),
    /// the buyer's recurring mandate born from an agreed inquiry.
    ///
    /// The phone snapshots the terms from the agreed inquiry thread and signs; the
    /// append re-checks every one of them — that the contract is born from an
    /// inquiry closed as agreed for exactly these parties and listing, and that the
    /// terms match the listing's standing cadence and the agreed price — so a phone
    /// cannot forge terms. The operator path signs the same record with the station
    /// wallet; this one is buyer-signed, which is the only difference.
    fn channel_submit_contract(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_contract")?;
        let signed: rrn_marketplace::contract::SignedServiceContract =
            rpc_envelope::parse_signed_record(&bytes, "contract")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("buyer is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("contract signature does not verify"))?;

        let now = self.clock.now();
        let station_pk = self.wallet.address.public_key();
        let contract_id = signed.payload.contract_id;
        // The check below refuses this too; this says it in the door's own words.
        if Address::from_public_key(signed.signer) != signed.payload.buyer {
            return Err(invalid_params("the contract's buyer is not its signer"));
        }
        check_service_contract(&AppendLog::new(&self.db), &signed, station_pk, now)
            .map_err(marketplace_write_err)?;
        self.first_period_fits(&signed.payload, now)
            .map_err(|e| ledger_err(e).answered_as_invalid_params())?;
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::contract::append_service_contract(&mut log, signed, station_pk, now)
            .map_err(marketplace_write_err)?;
        // A fresh contract has charged nothing, so it stands `active` at `now`.
        Ok(serde_json::json!({
            "contract_id": hex(&contract_id.to_bytes()),
            "state": "active",
        }))
    }

    /// `submit_contract_termination` — a mobile-signed
    /// [`SignedContractTermination`](rrn_marketplace::contract::SignedContractTermination)
    /// ending a contract the member is a party to. Either party
    /// may; the notice window and any penalty are the charge sweep's to apply. A
    /// provider's termination first charges the periods already due (see
    /// [`Self::charge_before_provider_termination`]).
    fn channel_submit_contract_termination(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let bytes = hex_param(&envelope.params, "signed_termination")?;
        let signed: rrn_marketplace::contract::SignedContractTermination =
            rpc_envelope::parse_signed_record(&bytes, "termination")?;
        if signed.signer.to_bytes() != envelope.signer.to_bytes() {
            return Err(invalid_params("terminator is not the authenticated mobile"));
        }
        signed
            .verify()
            .map_err(|_| invalid_params("termination signature does not verify"))?;

        let now = self
            .admission_instant()
            .map_err(|e| internal(format!("{e:#}")))?;
        let station_pk = self.wallet.address.public_key();
        let contract_id = signed.payload.contract_id;
        let records =
            check_contract_termination(&AppendLog::new(&self.db), &signed, station_pk, now)
                .map_err(marketplace_write_err)?;
        if signed.payload.terminated_by == TerminatedBy::Provider {
            self.charge_before_provider_termination(&records, now)
                .map_err(|e| internal(format!("{e:#}")))?;
        }
        let mut log = AppendLog::new(&self.db);
        rrn_marketplace::contract::append_contract_termination(&mut log, signed, station_pk, now)
            .map_err(marketplace_write_err)?;
        Ok(serde_json::json!({ "contract_id": hex(&contract_id.to_bytes()) }))
    }

    /// `marketplace_contracts` — the authenticated mobile's own contracts (as
    /// buyer or provider), newest first.
    fn channel_marketplace_contracts(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let viewer = Address::from_public_key(envelope.signer);
        self.run_my_contracts(viewer)
    }

    /// `marketplace_contract_show` — one contract the authenticated mobile is a
    /// party to. Only a party may read it.
    fn channel_marketplace_contract_show(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            contract_id: String,
        }
        let params: Params = serde_json::from_str(&envelope.params)
            .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?;
        let viewer = Address::from_public_key(envelope.signer);
        self.run_contract_detail(&params.contract_id, viewer)
    }

    /// `vouch_counts` — the authenticated mobile's own vouching tallies:
    /// how many vouches it has given (signed) and received (is the subject of).
    /// The member is the authenticated signer, not a param, so a mobile only ever
    /// reads its own counts (see [`vouch_view`]).
    fn channel_vouch_counts(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let member = Address::from_public_key(envelope.signer);
        let counts = vouch_view::member_vouch_counts(&self.db, &member).map_err(internal)?;
        Ok(serde_json::json!({ "given": counts.given, "received": counts.received }))
    }

    /// `list_vouches` — the authenticated mobile's own vouches for the vouching
    /// browser, split into `given` (it signed) and `received` (it is the
    /// subject of), newest first. The member is the authenticated signer, not a
    /// param, so a mobile only ever lists its own vouches. Optional `limit` /
    /// `offset` window each list (client-side search still sees the fetched set;
    /// see [`vouch_view::member_vouches`]).
    fn channel_list_vouches(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let member = Address::from_public_key(envelope.signer);
        // Params are optional: an empty body or `{}` lists everything.
        let params: serde_json::Value = if envelope.params.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&envelope.params)
                .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?
        };
        let limit = params.get("limit").and_then(|v| v.as_u64());
        let offset = params.get("offset").and_then(|v| v.as_u64()).unwrap_or(0);
        let mut lists =
            vouch_view::member_vouches(&self.db, &member, limit, offset).map_err(internal)?;
        // A replica pins station records to its own key and so derives nobody
        // as enrolled: any effect it worked out would be wrong.
        if !lists.given.is_empty() && self.role.admits() {
            let now = self.clock.now();
            let standing =
                ScoringContext::unbounded(&self.db, &self.station_pubkey()).map_err(internal)?;
            for row in &mut lists.given {
                let subject = parse_addr(&row.subject_address)?;
                let effect = standing.vouch_effect(&member, &subject, row.seq, now);
                row.effect = Some(effect.as_str());
            }
        }
        serde_json::to_value(lists).map_err(internal)
    }

    /// `reputation` — the authenticated mobile's own standing: the five
    /// ADR-0009 dimensions, the composite, the band, and whether an anchoring
    /// vouch has lifted the newcomer cap. The member is the authenticated signer,
    /// not a param, so a mobile only ever reads its own full profile; other
    /// members are visible only as a band (see [`Self::channel_reputation_band`]).
    /// Served from the snapshot cache (see [`reputation_view`]).
    fn channel_reputation(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        let member = Address::from_public_key(envelope.signer);
        let now = self.clock.now();
        let view =
            reputation_view::member_reputation(&self.db, &member, now, &self.station_pubkey())
                .map_err(internal)?;
        serde_json::to_value(view).map_err(internal)
    }

    /// `reputation_band` — the band for an arbitrary `address` param, which is
    /// what a marketplace listing card shows about its lister. Only the band and
    /// composite (rounded for another member), never the dimension breakdown:
    /// what one member needs about another is whether to trade with them, not an
    /// audit of their history. An address with no history answers `New` rather
    /// than erroring.
    fn channel_reputation_band(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            address: String,
        }
        let params: Params = serde_json::from_str(&envelope.params)
            .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?;
        let address = parse_addr(&params.address)?;
        let viewer = Address::from_public_key(envelope.signer);
        let view = reputation_view::address_band(&self.db, &viewer, &address).map_err(internal)?;
        serde_json::to_value(view).map_err(internal)
    }

    /// `marketplace_search` — the browse read. Every filter is
    /// optional; an empty `{}` returns the most relevant page of everything on
    /// offer. Results are ranked by text relevance times the provider's standing
    /// and carry the provider's band inline, so a browse screen renders
    /// a page from one round trip (see [`marketplace_view`]).
    ///
    /// `limit` is clamped, not validated — a client asking for more than
    /// [`marketplace_view::MAX_SEARCH_LIMIT`] gets that many rather than an
    /// error, so no request can turn into an unbounded index read.
    fn channel_marketplace_search(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        // An empty body is a valid "show me everything" search.
        let params: rpc::SearchParams = if envelope.params.trim().is_empty() {
            serde_json::from_str("{}")
        } else {
            serde_json::from_str(&envelope.params)
        }
        .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?;
        self.run_marketplace_search(params, true)
    }

    /// `marketplace_listing` — one listing in full, by hex `listing_id`.
    /// Read from the log rather than the index, so a detail screen
    /// cannot be the place a stale cache is taken as authoritative.
    fn channel_marketplace_listing(
        &mut self,
        envelope: &RequestEnvelope,
    ) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            listing_id: String,
        }
        let params: Params = serde_json::from_str(&envelope.params)
            .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?;
        // The authenticated mobile is the viewer, so the detail carries whether
        // *they* may inquire.
        let viewer = Address::from_public_key(envelope.signer);
        self.run_marketplace_listing(&params.listing_id, Some(viewer))
    }

    /// The browse read itself, shared by the mobile channel and the CLI socket.
    /// A member reads each provider's standing as `public_standing` rounds it;
    /// the operator reads it exactly.
    fn run_marketplace_search(
        &self,
        params: rpc::SearchParams,
        public_standing: bool,
    ) -> Result<serde_json::Value, Refusal> {
        // An unknown surface is refused rather than ignored: silently dropping
        // the filter would answer a question the caller did not ask.
        let surface = match params.surface.as_deref() {
            None => None,
            Some(tag) => Some(Surface::from_tag(tag).ok_or_else(|| {
                invalid_params(format!(
                    "unknown surface: {tag} (goods, services, or commons)"
                ))
            })?),
        };

        let default = SearchQuery::default();
        let query = SearchQuery {
            text: params.text,
            surface,
            category: params.category,
            max_price_centi: params.max_price_centi,
            min_provider_reputation: params.min_provider_reputation,
            public_standing,
            limit: params.limit.unwrap_or(default.limit),
            offset: params.offset.unwrap_or(default.offset),
        };
        let now = self.clock.now();
        let listings = marketplace_view::search(&self.listings, &self.db, query, now)
            .map_err(marketplace_err)?;
        ok(&serde_json::json!({ "listings": listings }))
    }

    /// The detail read itself, shared by both transports as
    /// [`Self::run_marketplace_search`] is.
    fn run_marketplace_listing(
        &self,
        listing_id: &str,
        viewer: Option<Address>,
    ) -> Result<serde_json::Value, Refusal> {
        let listing_id = parse_listing_id(listing_id)?;
        let now = self.clock.now();
        let station = self.wallet.address.public_key();
        match marketplace_view::detail(
            &self.db,
            &listing_id,
            station,
            now,
            self.listings.standing_max_age(),
        )
        .map_err(internal)?
        {
            Some(mut view) => {
                // Fill in whether *this* caller qualifies to inquire, so the
                // client can disable the CTA with the reason. An anonymous read
                // (the operator socket) leaves it out.
                if let Some(viewer) = viewer {
                    view.viewer_eligible = Some(self.viewer_eligibility(&view, &viewer, now));
                    view.card.provider_composite = public_composite(view.card.provider_composite);
                }
                ok(&view)
            }
            None => Err(invalid_params("no such listing on this station")),
        }
    }

    /// Whether `viewer` meets a listing detail's requirements, reusing the same
    /// [`check_requirements`](rrn_marketplace::inquiry::check_requirements) the
    /// inquiry write path enforces — so the courtesy the client shows and the
    /// refusal the server would return cannot disagree.
    fn viewer_eligibility(
        &self,
        view: &marketplace_view::ListingDetailView,
        viewer: &Address,
        now: i64,
    ) -> marketplace_view::ViewerEligibility {
        let composite = self.capped_composite(viewer, now);
        let reqs = rrn_marketplace::listing::Requirements {
            min_reputation: view.min_reputation,
            community_member_only: view.community_member_only,
            federation_only: false,
        };
        // Phase 1: any paired member is in this station's single community.
        let in_community = view.community == VOUCH_COMMUNITY;
        marketplace_view::ViewerEligibility::from_check(
            rrn_marketplace::inquiry::check_requirements(
                &reqs,
                &view.community,
                composite,
                in_community,
            ),
        )
    }

    /// The inquiry-thread read, shared by the mobile channel and the CLI socket.
    /// `viewer` must be the inquiry's buyer or provider — a thread is private to
    /// its two parties, so a non-party gets the same "no such inquiry" a missing
    /// one would, rather than a confirmation the inquiry exists.
    fn run_inquiry_thread(
        &self,
        inquiry_id: &str,
        viewer: Address,
    ) -> Result<serde_json::Value, Refusal> {
        let inquiry_id = parse_inquiry_id(inquiry_id)?;
        let now = self.clock.now();
        let station_pk = self.wallet.address.public_key();
        let log = AppendLog::new(&self.db);
        match rrn_marketplace::inquiry::inquiry_records(&log, &inquiry_id, station_pk)
            .map_err(internal)?
        {
            Some(records) if records.buyer() == viewer || records.provider() == viewer => {
                ok(&inquiry_view::thread(&records, now))
            }
            _ => Err(invalid_params("no such inquiry for this member")),
        }
    }

    /// The my-inquiries read, shared by both transports. Returns the inquiries
    /// `viewer` is a party to, newest activity first.
    fn run_my_inquiries(&self, viewer: Address) -> Result<serde_json::Value, Refusal> {
        let now = self.clock.now();
        let station_pk = self.wallet.address.public_key();
        let log = AppendLog::new(&self.db);
        let all =
            rrn_marketplace::inquiry::all_inquiry_records(&log, station_pk).map_err(internal)?;
        let rows = inquiry_view::my_inquiries(all.into_values(), &viewer, now);
        ok(&serde_json::json!({ "inquiries": rows }))
    }

    /// The contract-detail read. `viewer` must be the contract's buyer or
    /// provider — a contract is private to its two parties, so a non-party gets
    /// the same "no such contract" a missing one would.
    fn run_contract_detail(
        &self,
        contract_id: &str,
        viewer: Address,
    ) -> Result<serde_json::Value, Refusal> {
        let contract_id = parse_contract_id(contract_id)?;
        let now = self.clock.now();
        let station_pk = self.wallet.address.public_key();
        let log = AppendLog::new(&self.db);
        match rrn_marketplace::contract::contract_records(&log, &contract_id, station_pk)
            .map_err(internal)?
        {
            Some(records) if records.buyer() == viewer || records.provider() == viewer => {
                let charged = charged_periods_by_contract(&log, &self.station_pubkey());
                let charged = charged_of(&charged, &contract_id);
                ok(&contract_view::detail(
                    &records,
                    charged.periods(records.total_periods()),
                    records.penalty_waived(charged.periods_before_termination(&records)),
                    records.may_leave_at_once(viewer, now),
                    now,
                ))
            }
            _ => Err(invalid_params("no such contract for this member")),
        }
    }

    /// The my-contracts read. Returns the contracts `viewer` is a party
    /// to, newest first, each with the count of periods the ledger has charged so
    /// the state and next-due date are current.
    fn run_my_contracts(&self, viewer: Address) -> Result<serde_json::Value, Refusal> {
        let now = self.clock.now();
        let station_pk = self.wallet.address.public_key();
        let log = AppendLog::new(&self.db);
        let all =
            rrn_marketplace::contract::all_contract_records(&log, station_pk).map_err(internal)?;
        let charged = charged_periods_by_contract(&log, &self.station_pubkey());
        let paired = all.into_iter().map(|(id, records)| {
            let periods_charged = charged_of(&charged, &id).periods(records.total_periods());
            (records, periods_charged)
        });
        let rows = contract_view::my_contracts(paired, &viewer, now);
        ok(&serde_json::json!({ "contracts": rows }))
    }

    /// Fills the pairing table with `n` sessions awaiting the operator, as of
    /// `received_at`.
    #[cfg(test)]
    pub(crate) fn fill_pending_pairs(&mut self, n: usize, received_at: i64) {
        let from = self.pending.len();
        for i in from..from + n {
            let address = format!("flood-{i:06}");
            self.pending.insert(
                address.clone(),
                PendingPair {
                    mobile_address: address,
                    commitment: [0; 32],
                    requested_at: received_at,
                    received_at,
                    stage: PendingStage::AwaitingOperator {
                        code: "00000-00000".into(),
                    },
                },
            );
        }
    }

    /// Removes sessions that have spent more than [`pairing::PENDING_TTL_SECS`]
    /// in their current stage.
    fn prune_pending(&mut self, now: i64) {
        self.pending
            .retain(|_, p| now.saturating_sub(p.received_at) <= pairing::PENDING_TTL_SECS);
    }

    /// `pair_list_pending` — the sessions awaiting the operator, newest first,
    /// each with the confirmation code the operator compares with the device's.
    /// Only the newest [`pairing::LISTED_PENDING_PAIRS`] are listed; `total`
    /// counts them all, and any of them can still be confirmed. A session still
    /// awaiting the device's reveal has no code yet and is not listed.
    fn m_pair_list_pending(&mut self) -> Result<serde_json::Value, Refusal> {
        let now = self.clock.now();
        self.prune_pending(now);
        let mut waiting: Vec<_> = self
            .pending
            .values()
            .filter_map(|p| match &p.stage {
                PendingStage::AwaitingOperator { code } => Some((p, code)),
                PendingStage::AwaitingReveal { .. } => None,
            })
            .collect();
        let total = waiting.len();
        waiting.sort_by_key(|(p, _)| std::cmp::Reverse(p.received_at));
        let snapshot = self.ledger().map_err(internal)?;
        let pending: Vec<_> = waiting
            .into_iter()
            .take(pairing::LISTED_PENDING_PAIRS)
            .map(|(p, code)| {
                let member = p.mobile_address.parse::<Address>().ok();
                serde_json::json!({
                    "address": p.mobile_address,
                    "code": code,
                    "age_secs": now.saturating_sub(p.received_at),
                    "ended": member.and_then(|m| ended(snapshot.enrollments(), &m)),
                })
            })
            .collect();
        ok(&serde_json::json!({ "pending": pending, "total": total, "now": now }))
    }

    /// `pair_confirm` — the operator has compared the code in person, and types
    /// the code the device shows. The station checks it against its own: a
    /// match moves the device from pending to the persisted paired list; a
    /// mismatch is refused and leaves the session in place.
    fn m_pair_confirm(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            address: String,
            code: String,
            #[serde(default)]
            enroll_again: bool,
        }
        let params: Params = parse_params(req)?;
        let address = parse_addr(&params.address)?.to_string();

        let now = self.clock.now();
        self.prune_pending(now);
        let (pending, code) = self
            .pending
            .get(&address)
            .and_then(|p| match &p.stage {
                PendingStage::AwaitingOperator { code } => Some((p.clone(), code.clone())),
                PendingStage::AwaitingReveal { .. } => None,
            })
            .ok_or_else(|| {
                invalid_params(format!(
                    "no pending pairing request from {address} (it may have expired)"
                ))
            })?;
        if rrn_identity::human_code::normalize(&params.code)
            != rrn_identity::human_code::normalize(&code)
        {
            return Err(invalid_params(format!(
                "the code does not match the pending request from {address}; compare again"
            )));
        }

        // Pairing is the enrollment ceremony (ADR-0038 §1): the operator has
        // compared the code in person. The writer enrolls the member *before*
        // the paired list is written — an append failure fails the pairing, and
        // a crash between the two leaves a member enrolled but not paired, which
        // re-pairing repairs. A replica pairs a phone only to browse, and
        // appends nothing.
        if self.role.admits() {
            let member = parse_addr(&pending.mobile_address)?;
            self.refuse_unagreed_enrollment(&member, params.enroll_again)?;
            self.ensure_enrolled(member, EnrollmentBasis::Pairing, now)
                .map_err(internal)?;
        }
        self.pending.remove(&address);
        self.paired.add(pending.mobile_address.clone(), now);
        self.paired.save().map_err(internal)?;
        ok(&serde_json::json!({
            "address": pending.mobile_address,
            "paired_at": now,
        }))
    }

    /// `list_mobiles` — the mobiles currently paired with this station.
    fn m_list_mobiles(&self) -> Result<serde_json::Value, Refusal> {
        let mobiles: Vec<_> = self
            .paired
            .list()
            .iter()
            .map(|m| {
                serde_json::json!({
                    "address": m.address,
                    "paired_at": m.paired_at,
                })
            })
            .collect();
        ok(&serde_json::json!({ "mobiles": mobiles }))
    }

    /// `unpair` — revoke a mobile's pairing. Its next request will be rejected.
    /// Reports whether the address was actually paired.
    fn m_unpair(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            address: String,
        }
        let params: Params = parse_params(req)?;
        let address = parse_addr(&params.address)?.to_string();

        let removed = self.paired.remove(&address);
        if removed {
            self.paired.save().map_err(internal)?;
        }
        ok(&serde_json::json!({ "removed": removed }))
    }

    // --- Enrollment (ADR-0038 Part A) ---------------------------------------

    /// Refuses to enroll a key whose enrollment is ended unless the operator
    /// has agreed to it: it lets every copy of the key back in (ADR-0049).
    fn refuse_unagreed_enrollment(&self, member: &Address, agreed: bool) -> Result<(), Refusal> {
        let snapshot = self.ledger().map_err(internal)?;
        match ended(snapshot.enrollments(), member) {
            Some(ending) if !agreed => Err(invalid_params(format!(
                "{member} is {}; enrolling it again needs enroll_again",
                ending.how.replace('_', " as a ")
            ))),
            _ => Ok(()),
        }
    }

    /// `enroll_ended { address }` — how and when `address`'s enrollment was
    /// ended, if it is ended now, for the operator to read before enrolling it
    /// again.
    fn m_enroll_ended(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            address: String,
        }
        let params: Params = parse_params(req)?;
        let member = parse_addr(&params.address)?;
        let snapshot = self.ledger().map_err(internal)?;
        ok(&serde_json::json!({
            "address": member.to_string(),
            "ended": ended(snapshot.enrollments(), &member),
            "now": self.clock.now(),
        }))
    }

    /// Appends an `Enroll` for `member` with `basis` iff the record would take
    /// effect and the rules of ADR-0038 §1 call for it; returns whether it
    /// appended. Writer only.
    ///
    /// - `pairing` / `operator`: iff `member` is not currently enrolled —
    ///   including one revoked earlier (re-enrolling is a fresh in-person
    ///   decision);
    /// - `founder`: iff `member` has neither a `founder`-basis event nor any
    ///   effective revocation or retirement — an ended founder is never made a
    ///   root again (§5, ADR-0049).
    ///
    /// The station's own identity is enrolled by derivation and never gets a
    /// record.
    fn ensure_enrolled(
        &self,
        member: Address,
        basis: EnrollmentBasis,
        now: i64,
    ) -> anyhow::Result<bool> {
        let snapshot = self.ledger()?;
        if !self.enrollment_owed(&snapshot, &member, basis) {
            return Ok(false);
        }
        let record = sign_enrollment(
            &self.station_keypair(),
            member,
            EnrollmentAction::Enroll,
            basis,
            snapshot.enrollments().next_recorded_at(&member, now),
        )?;
        AppendLog::new(&self.db).append(record, now)?;
        tracing::info!(%member, basis = basis.as_str(), "enrolled member");
        Ok(true)
    }

    /// Whether the writer owes `member` an `Enroll` with `basis` over
    /// `snapshot` (see [`ensure_enrolled`](Self::ensure_enrolled)).
    fn enrollment_owed(
        &self,
        snapshot: &LedgerSnapshot,
        member: &Address,
        basis: EnrollmentBasis,
    ) -> bool {
        if *member == self.wallet.address {
            return false;
        }
        match basis {
            EnrollmentBasis::Founder => !snapshot
                .enrollment_events(member)
                .iter()
                .any(|e| e.action.is_ending() || e.basis == EnrollmentBasis::Founder),
            EnrollmentBasis::Pairing | EnrollmentBasis::Operator => !snapshot.is_enrolled(member),
        }
    }

    /// Appends a founder charter — through the console's threshold-checked door
    /// (`checked`) or the ceremony's pending door — and, when this append is the
    /// one at which the community's root founder charter first clears its
    /// threshold, the `founder` enrollments it owes, in **one** [`LogBatch`]
    /// (ADR-0038 §1). A crash can never leave a published charter whose founders
    /// were not enrolled.
    fn append_charter_enrolling_founders(
        &self,
        signed: &SignedCharter,
        checked: bool,
        now: i64,
    ) -> Result<(), CharterAppendError> {
        let internal = |e: &dyn std::fmt::Display| CharterAppendError::Internal(e.to_string());
        let station = self.station_keypair();
        let publishes = signed.verify_founders().is_ok()
            && root_founder_charter(&self.db)
                .map_err(|e| internal(&e))?
                .is_none();
        let snapshot = self.ledger().map_err(|e| internal(&e))?;
        let log = AppendLog::new(&self.db);
        let mut batch = log.begin_batch().map_err(|e| internal(&e))?;
        if checked {
            store_charter_in(&mut batch, &self.db, &station, signed.clone(), now)
        } else {
            store_pending_charter_in(&mut batch, &self.db, &station, signed.clone(), now)
        }
        .map_err(CharterAppendError::Refused)?;
        let mut enrolled = 0usize;
        if publishes {
            let mut seen = std::collections::HashSet::new();
            for founder in &signed.charter().founders {
                if !seen.insert(founder.public_key().to_bytes())
                    || !self.enrollment_owed(&snapshot, founder, EnrollmentBasis::Founder)
                {
                    continue;
                }
                let record = sign_enrollment(
                    &station,
                    *founder,
                    EnrollmentAction::Enroll,
                    EnrollmentBasis::Founder,
                    snapshot.enrollments().next_recorded_at(founder, now),
                )
                .map_err(|e| internal(&e))?;
                batch.append(record, now).map_err(|e| internal(&e))?;
                enrolled += 1;
            }
        }
        batch.commit().map_err(|e| internal(&e))?;
        if publishes {
            tracing::info!(founders = enrolled, "charter published; founders enrolled");
        }
        Ok(())
    }

    /// The writer's startup backfill (ADR-0038 §6) — run on every writer start,
    /// idempotent, usually a no-op — in one
    /// [`LogBatch`]: a `founder` enrollment for every founder of the root founder
    /// charter that the founder rule covers, and a `pairing` enrollment for every
    /// paired address with **no enrollment record at all** — so a revoked member
    /// who is still paired is not re-enrolled on every restart. Idempotent. The
    /// paired list and the charter are writer-side inputs, never inputs
    /// to replay. A replica appends nothing. Returns how many records it appended.
    fn backfill_enrollments(&self, now: i64) -> anyhow::Result<usize> {
        if !self.role.admits() {
            return Ok(0);
        }
        let snapshot = self.ledger()?;
        let mut owed: Vec<(Address, EnrollmentBasis)> = Vec::new();
        let mut queued = std::collections::HashSet::new();
        if let Some(root) = root_founder_charter(&self.db)? {
            for founder in &root.charter().founders {
                if self.enrollment_owed(&snapshot, founder, EnrollmentBasis::Founder)
                    && queued.insert(founder.public_key().to_bytes())
                {
                    owed.push((*founder, EnrollmentBasis::Founder));
                }
            }
        }
        for mobile in self.paired.list() {
            let Ok(member) = mobile.address.parse::<Address>() else {
                tracing::warn!(address = %mobile.address, "paired entry is not an address; not enrolled");
                continue;
            };
            if member != self.wallet.address
                && snapshot.enrollment_events(&member).is_empty()
                && queued.insert(member.public_key().to_bytes())
            {
                owed.push((member, EnrollmentBasis::Pairing));
            }
        }
        if owed.is_empty() {
            return Ok(0);
        }
        let station = self.station_keypair();
        let log = AppendLog::new(&self.db);
        let mut batch = log.begin_batch()?;
        for (member, basis) in &owed {
            let at = snapshot.enrollments().next_recorded_at(member, now);
            let record = sign_enrollment(&station, *member, EnrollmentAction::Enroll, *basis, at)?;
            batch.append(record, now)?;
        }
        batch.commit()?;
        Ok(owed.len())
    }

    /// `enroll { address }` — the operator enrolls a member who never pairs
    /// (paper-first, radio-only) after the same in-person check (ADR-0038 §1).
    /// Idempotent: an already-enrolled address appends nothing.
    fn m_enroll(&mut self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            address: String,
            #[serde(default)]
            enroll_again: bool,
        }
        let params: Params = parse_params(req)?;
        let member = parse_addr(&params.address)?;
        if member == self.wallet.address {
            return Err(invalid_params(
                "the station's own identity is enrolled by derivation",
            ));
        }
        self.refuse_unagreed_enrollment(&member, params.enroll_again)?;
        let now = self.clock.now();
        let appended = self
            .ensure_enrolled(member, EnrollmentBasis::Operator, now)
            .map_err(internal)?;
        let basis = self
            .ledger()
            .map_err(internal)?
            .enrollment_basis(&member)
            .map(EnrollmentBasis::as_str);
        ok(&serde_json::json!({
            "address": member.to_string(),
            "appended": appended,
            "basis": basis,
        }))
    }

    /// The member `address` names, if `ending` would take effect on it: an
    /// enrolled member, or for a revocation a retired one (ADR-0049). The
    /// station's own identity is never ended.
    fn ending_target(&self, address: &str, ending: Ending) -> Result<Address, Refusal> {
        let member = parse_addr(address)?;
        if member == self.wallet.address {
            return Err(invalid_params(
                "the station's own identity cannot be revoked or retired",
            ));
        }
        let snapshot = self.ledger().map_err(internal)?;
        if !snapshot
            .enrollments()
            .ending_takes_effect(&member, ending.action())
        {
            return Err(invalid_params(format!("{member} is not enrolled")));
        }
        Ok(member)
    }

    /// `enroll_retire { address }` and `enroll_revoke_fake { address }` — the
    /// operator ends an enrollment: from here on the member's floor is zero. A
    /// revocation also voids the vouches the member took part in (ADR-0038 §5);
    /// a retirement keeps them (ADR-0049). Unpairing is separate.
    fn m_end_enrollment(
        &mut self,
        req: &rpc::Request,
        ending: Ending,
    ) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            address: String,
        }
        let params: Params = parse_params(req)?;
        let member = self.ending_target(&params.address, ending)?;
        let now = self.clock.now();
        let snapshot = self.ledger().map_err(internal)?;
        let at = snapshot.enrollments().next_recorded_at(&member, now);
        let record = ending
            .sign(&self.station_keypair(), member, at)
            .map_err(internal)?;
        let entry = AppendLog::new(&self.db)
            .append(record, now)
            .map_err(internal)?;
        tracing::info!(%member, seq = entry.seq, ending = ending.as_str(), "ended enrollment");
        ok(&serde_json::json!({
            "address": member.to_string(),
            "ending": ending.as_str(),
            "seq": entry.seq,
        }))
    }

    /// `enroll_preview { address, ending }` — what `enroll_retire` or
    /// `enroll_revoke_fake` would do, recording nothing. Refuses what they
    /// refuse.
    fn m_enroll_preview(&self, req: &rpc::Request) -> Result<serde_json::Value, Refusal> {
        #[derive(serde::Deserialize)]
        struct Params {
            address: String,
            ending: Ending,
        }
        let params: Params = parse_params(req)?;
        let member = self.ending_target(&params.address, params.ending)?;
        let preview = ending_preview(
            &self.db,
            &self.station_keypair(),
            member,
            params.ending,
            self.clock.now(),
            self.paired.contains(&member.to_string()),
        )
        .map_err(internal)?;
        ok(&preview)
    }

    /// `list_enrolled` — every currently enrolled member with its basis and
    /// enrollment position, whether it is anchored and established, and whose
    /// vouch anchors it, read from the log. The station's own identity is
    /// enrolled by derivation and is not listed.
    fn m_list_enrolled(&self) -> Result<serde_json::Value, Refusal> {
        let snapshot = self.ledger().map_err(internal)?;
        let now = self.clock.now();
        let standing =
            ScoringContext::unbounded(&self.db, &self.station_pubkey()).map_err(internal)?;
        let established: HashSet<Address> = standing.established_members(now).into_iter().collect();
        let mut members: Vec<_> = snapshot
            .enrolled()
            .map(|(address, basis, seq)| {
                serde_json::json!({
                    "address": address.to_string(),
                    "basis": basis.as_str(),
                    "seq": seq,
                    "established": established.contains(address),
                    "anchored": standing.is_anchored(address, now),
                    "anchored_by": standing
                        .anchoring_voucher(address, now)
                        .map(|a| a.to_string()),
                })
            })
            .collect();
        members.sort_by_key(|m| m["seq"].as_u64());
        ok(&serde_json::json!({ "members": members }))
    }
}

/// Why [`Core::append_charter_enrolling_founders`] did not append.
enum CharterAppendError {
    /// The charter door refused it (threshold, emergency freeze).
    Refused(rrn_governance::charter::CharterError),
    /// A storage fault.
    Internal(String),
}

// --- DTN bundle ingest helpers -------------------------------------

/// Wire discriminators of the record kinds the station routes over DTN. These
/// mirror the `pub(crate)` `*_KIND` constants in `rrn-ledger`
/// (`transaction.rs` / `dispute.rs`); they are wire-stable and not exported, so
/// they are restated here as the routing table's keys.
const KIND_PROPOSAL: &str = "rrn.tx.proposal";
const KIND_CONFIRMATION: &str = "rrn.tx.confirmation";
const KIND_DISPUTE: &str = "rrn.tx.dispute";
const KIND_DISPUTE_RESPONSE: &str = "rrn.tx.dispute.response";
/// A member-signed certificate return travels the same DTN bundles as any other
/// member record (ADR-0021 §2): it releases escrow the station already granted,
/// so admitting it late is safe and desirable. Cert-backed *spends* need no
/// entry here — they are ordinary `rrn.tx.proposal`s carrying a `cert_id`.
const KIND_CERT_RETURN: &str = "rrn.credit.cert_return";
/// A certificate *request* is explicitly **not** DTN-routable: issuance is a live
/// round-trip (the station signs and returns the certificate in its reply), which
/// a store-and-forward bundle cannot carry. It is refused as `unroutable-kind`
/// rather than falling through the catch-all, so the reason is deliberate.
const KIND_CERT_REQUEST: &str = "rrn.credit.cert_request";
/// A member-signed SMS-reachability binding. Unlike the ledger records
/// above it carries no engine semantics — it is a self-signed statement appended to
/// the log verbatim, so the station can derive its inbound SMS sender registry from
/// the log (a cache, never authoritative). Admitted via the normal DTN path so a
/// member can register a number over any carrier.
const KIND_SMS_BINDING: &str = rrn_protocol::binding::SMS_BINDING_KIND;
/// A Reticulum transport-reachability binding (`rrn.net.binding`, ADR-0013),
/// self-signed by the bound identity; the station derives its routing directory
/// from these. Admitted via the normal DTN path so a member or peer
/// station can register a destination over any carrier.
const KIND_TRANSPORT_BINDING: &str = rrn_protocol::binding::BINDING_KIND;
// Governance record kinds carried over DTN; the strings mirror the
// `pub(crate)` discriminators in `rrn-governance` (a proposal, its co-signature,
// and a ballot).
const KIND_GOV_PROPOSAL: &str = "rrn.gov.proposal";
const KIND_GOV_COSIGN: &str = "rrn.gov.proposal_cosign";
const KIND_GOV_VOTE: &str = "rrn.gov.vote";
// Emergency-governance record kinds carried over DTN (ADR-0023). The
// member-signed declaration, co-signature, and lapse ride bundles like any member
// record; the station-signed `emergency_activated` attestation is written locally
// and is never member-submitted, so it has no ingest arm.
const KIND_EMERGENCY_DECLARATION: &str = "rrn.gov.emergency_declaration";
const KIND_EMERGENCY_COSIGN: &str = "rrn.gov.emergency_cosign";
const KIND_EMERGENCY_LAPSE: &str = "rrn.gov.emergency_lapse";

/// Every kind a bundle can carry; any other is `unroutable-kind`.
const CARRIED_KINDS: &[&str] = &[
    KIND_PROPOSAL,
    KIND_CONFIRMATION,
    KIND_DISPUTE,
    KIND_DISPUTE_RESPONSE,
    KIND_CERT_RETURN,
    KIND_CERT_REQUEST,
    KIND_SMS_BINDING,
    KIND_TRANSPORT_BINDING,
    KIND_GOV_PROPOSAL,
    KIND_GOV_COSIGN,
    KIND_GOV_VOTE,
    KIND_EMERGENCY_DECLARATION,
    KIND_EMERGENCY_COSIGN,
    KIND_EMERGENCY_LAPSE,
];

/// The kind of member record a bundle entry carries, or `None` for one a
/// bundle cannot carry.
fn member_record(bytes: &[u8]) -> Option<MemberRecord> {
    let kind = dtn_record_kind(bytes).filter(|k| CARRIED_KINDS.contains(&k.as_str()))?;
    Some(match kind.as_str() {
        KIND_PROPOSAL => MemberRecord::Payment,
        KIND_CONFIRMATION => MemberRecord::Confirmation,
        KIND_DISPUTE => MemberRecord::Dispute,
        KIND_DISPUTE_RESPONSE => MemberRecord::DisputeResponse,
        KIND_CERT_RETURN => MemberRecord::CertificateReturn,
        KIND_CERT_REQUEST => MemberRecord::CertificateRequest,
        KIND_SMS_BINDING => MemberRecord::SmsBinding,
        KIND_TRANSPORT_BINDING => MemberRecord::TransportBinding,
        KIND_GOV_PROPOSAL => MemberRecord::GovernanceProposal,
        KIND_GOV_COSIGN => MemberRecord::GovernanceCosign,
        KIND_GOV_VOTE => MemberRecord::GovernanceVote,
        KIND_EMERGENCY_DECLARATION => MemberRecord::EmergencyDeclaration,
        KIND_EMERGENCY_COSIGN => MemberRecord::EmergencyCosign,
        KIND_EMERGENCY_LAPSE => MemberRecord::EmergencyLapse,
        _ => return None,
    })
}

type ChannelHandler = fn(&mut Core, &RequestEnvelope) -> Result<serde_json::Value, Refusal>;

/// The channel methods that put a record on the station, each with the kind of
/// record it takes. A write belongs here, not among the reads in
/// `route_channel_method`, or it is never charged. Each handler binds the
/// record's signer to the authenticated member.
fn channel_write_method(method: &str) -> Option<(MemberRecord, ChannelHandler)> {
    use MemberRecord as R;
    let found: (MemberRecord, ChannelHandler) = match method {
        "submit_proposal" => (R::Payment, Core::channel_submit_proposal),
        "submit_confirmation" => (R::Confirmation, Core::channel_submit_confirmation),
        // Headroom-certificate issuance is a live round-trip (ADR-0021 §1,
        // ADR-0028 §4), so this is a member's only door to a certificate.
        "cert_request" => (R::CertificateRequest, Core::channel_cert_request),
        "submit_vouch" => (R::Vouch, Core::channel_submit_vouch),
        "submit_listing" => (R::Listing, Core::channel_submit_listing),
        "submit_listing_update" => (R::ListingUpdate, Core::channel_submit_listing_update),
        "submit_listing_close" => (R::ListingClose, Core::channel_submit_listing_close),
        "submit_inquiry" => (R::Inquiry, Core::channel_submit_inquiry),
        "submit_inquiry_message" => (R::InquiryMessage, Core::channel_submit_inquiry_message),
        "submit_inquiry_close" => (R::InquiryClose, Core::channel_submit_inquiry_close),
        "submit_contract" => (R::ServiceContract, Core::channel_submit_contract),
        "submit_contract_termination" => (
            R::ContractTermination,
            Core::channel_submit_contract_termination,
        ),
        "governance_submit_proposal" => (
            R::GovernanceProposal,
            Core::channel_governance_submit_proposal,
        ),
        "governance_submit_cosign" => (R::GovernanceCosign, Core::channel_governance_submit_cosign),
        "governance_submit_vote" => (R::GovernanceVote, Core::channel_governance_submit_vote),
        "governance_submit_charter_signature" => (
            R::CharterSignature,
            Core::channel_governance_submit_charter_signature,
        ),
        "submit_dispute" => (R::Dispute, Core::channel_submit_dispute),
        "submit_dispute_response" => (R::DisputeResponse, Core::channel_submit_dispute_response),
        "submit_verdict" => (R::Verdict, Core::channel_submit_verdict),
        "submit_escalation" => (R::Escalation, Core::channel_submit_escalation),
        "submit_escalation_ballot" => (R::EscalationBallot, Core::channel_submit_escalation_ballot),
        "submit_equivocation_ballot" => (
            R::EquivocationBallot,
            Core::channel_submit_equivocation_ballot,
        ),
        "submit_equivocation_reseat" => (
            R::EquivocationReseat,
            Core::channel_submit_equivocation_reseat,
        ),
        _ => return None,
    };
    Some(found)
}

/// Whether a `submit_proposal` request is a certificate-backed spend.
fn names_certificate(envelope: &RequestEnvelope) -> bool {
    hex_param(&envelope.params, "signed_proposal")
        .and_then(|bytes| rpc_envelope::parse_signed_record(&bytes, "proposal"))
        .is_ok_and(|signed: SignedProposal| signed.payload.cert_id.is_some())
}

fn rounded_wait(secs: i64) -> String {
    match secs {
        ..=60 => "a minute".into(),
        61..=5400 => format!("about {} minutes", (secs + 59) / 60),
        _ => format!("about {} hours", (secs + 3599) / 3600),
    }
}

/// Who pays for what an ingest stores (ADR-0054).
#[derive(Clone, Copy, Debug)]
enum Payer {
    /// The operator's own socket, which is not limited.
    Nobody,
    /// The paired member on the sealed channel.
    Presenter(Address),
    /// A carried delivery: each entry's author pays for what it newly stores,
    /// never whoever carried it.
    Authors,
}

/// One entry of a bundle, decoded.
struct Prepared {
    signed: rrn_protocol::outbox::SignedOutboxEntry,
    envelope_bytes: Vec<u8>,
    record_hash: Hash,
}

enum EntryResult {
    /// Refused for want of allowance without being examined or noted.
    Unnoted(RefusalReason),
    Judged {
        disposition: Disposition,
        /// Whether a delivery row is owed to the entry's author.
        owes_receipt: bool,
        /// Bytes newly kept for it: the entry, and what it put on the log.
        stored: u64,
    },
}

/// Why an ingest could not produce a receipt at all (as opposed to a per-record
/// refusal, which *is* part of a receipt). A malformed bundle is the caller's
/// fault (`invalid-params`); a storage fault is the station's (`internal`).
#[derive(Debug)]
enum BundleIngestError {
    /// The bundle bytes did not decode as a valid [`Bundle`].
    Malformed(String),
    /// A delivery that is not one this station opens; says what it may be.
    NotTaken(String),
    /// A storage failure occurred mid-ingest; no trustworthy receipt is possible.
    Internal(String),
}

impl std::fmt::Display for BundleIngestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BundleIngestError::Malformed(m) => write!(f, "malformed bundle: {m}"),
            BundleIngestError::NotTaken(m) | BundleIngestError::Internal(m) => f.write_str(m),
        }
    }
}

impl BundleIngestError {
    fn refusal(self) -> Refusal {
        match self {
            BundleIngestError::Internal(m) => internal(m),
            refused => invalid_params(refused.to_string()),
        }
    }
}

fn vouch_append_err(e: VouchAppendError) -> Refusal {
    match e {
        VouchAppendError::Storage(e) => internal(e),
        e => domain_refusal(e),
    }
}

fn unadmitted(e: &(dyn std::error::Error + 'static)) -> RefusalReason {
    if is_station_fault(e) {
        tracing::error!(cause = %e, "the station failed a carried record");
    }
    RefusalReason::Rejected
}

/// The slug naming `e`'s reason code, for a record of the presenter's `own`
/// where there is one, and `otherwise` (ADR-0053).
fn refusal_slug(e: &impl HasReason, own: bool, otherwise: RefusalReason) -> RefusalReason {
    e.reason()
        .filter(|_| own)
        .and_then(|reason| RefusalReason::for_code(reason.slug()))
        .unwrap_or(otherwise)
}

/// What `hand` makes of each pending receipt, with the delivery rows of those
/// it could. A stored receipt the station cannot read is logged and left
/// pending, so that it does not hold back the others.
fn hand_over<T>(
    pending: Vec<PendingReceipt>,
    hand: impl Fn(&PendingReceipt) -> Result<T, BundleIngestError>,
) -> (Vec<T>, Vec<DeliveryKey>) {
    let mut given = Vec::new();
    let mut rows = Vec::new();
    for owed in pending {
        match hand(&owed) {
            Ok(one) => {
                given.push(one);
                rows.extend(owed.rows);
            }
            Err(e) => tracing::error!(cause = %e, "the station cannot hand over a stored receipt"),
        }
    }
    (given, rows)
}

fn log_short_batch(cause: &str) {
    tracing::error!(method = "subscribe", %cause, "the station failed a member's request");
}

/// Reads a DTN-carried record's `kind` discriminator from its canonical bytes,
/// or `None` if the bytes are not a canonical CBOR map with a text `kind`.
fn dtn_record_kind(bytes: &[u8]) -> Option<String> {
    use dcbor::prelude::*;
    let cbor = checked_from_data(bytes).ok()?;
    match cbor.into_case() {
        CBORCase::Map(map) => map.extract::<&str, String>("kind").ok(),
        _ => None,
    }
}

/// Whether a refused cert-backed spend may breach its certificate, so the
/// station tries to record the proof (ADR-0021 §5, ADR-0040 §3).
///
/// `CertificateExpired` is included: the engine checks the admissibility
/// boundary *before* the cap and the declaration, so a member who lets the
/// breaching spend arrive late (past validity + DTN grace) would otherwise
/// escape the proof. The dishonesty is timing-independent, and the recorder
/// self-gates on `verify_evidence`, so a late spend within bounds records
/// nothing.
fn is_cert_breach(e: &rrn_ledger::Error) -> bool {
    matches!(
        e,
        rrn_ledger::Error::CertificateOverspent { .. }
            | rrn_ledger::Error::CertificateReturnExceeded { .. }
            | rrn_ledger::Error::CertificateExpired
    )
}

/// The admitted spends, largest first and at most `room` of them, that a
/// cert-breach proof carries: each is taken before the running sum is tested
/// against `bound`, so even a refused spend of `attempted` that passes the bound
/// alone is proven against at least one admitted spend.
fn minimal_breach_proof(
    mut admitted: Vec<SignedProposal>,
    attempted: i64,
    bound: i64,
    room: usize,
) -> Vec<SignedProposal> {
    admitted.sort_by_key(|p| std::cmp::Reverse(p.payload.amount_centi));
    let mut proof = Vec::new();
    let mut sum: i64 = 0;
    for spend in admitted {
        if proof.len() >= room {
            break;
        }
        sum = sum.saturating_add(spend.payload.amount_centi);
        proof.push(spend);
        if sum.saturating_add(attempted) > bound {
            break;
        }
    }
    proof
}

/// Maps a ledger admission error to the machine-stable refusal slug carried back
/// in the receipt. `Storage` is handled by the caller (it is internal, not a
/// refusal) and never reaches here.
fn map_refusal(e: &rrn_ledger::Error) -> RefusalReason {
    use rrn_ledger::Error as LE;
    match e {
        // A signature that did not verify.
        LE::BadSignature => RefusalReason::BadSignature,
        // A *valid* signature by the wrong party — an authorization fault, not a
        // verification failure, so it is not `bad-signature` (which would tell
        // the member their signature is broken). No dedicated slug; the catch-all
        // carries it.
        LE::SenderMismatch | LE::ConfirmerMismatch => RefusalReason::Rejected,
        // A payment to oneself (ADR-0038 §7) — final, but no dedicated slug.
        LE::SelfPayment => RefusalReason::Rejected,
        LE::DuplicateProposal => RefusalReason::Duplicate,
        LE::BadNonce { .. } => RefusalReason::NonceGap,
        LE::Expired => RefusalReason::Expired,
        LE::TierNotSupported { .. } => RefusalReason::TierUnsupported,
        LE::DebtFloorExceeded { .. } => RefusalReason::DebtFloor,
        // An unenrolled signer held at its zero floor (ADR-0038 §4).
        LE::NotEnrolled { .. } => RefusalReason::NotEnrolled,
        // The referenced transaction is absent — most commonly a confirmation
        // whose proposal has not yet been admitted (couriers must keep outbox
        // order, ADR-0020 §4). Transient: it may still arrive.
        LE::UnknownTransaction => RefusalReason::NotProposed,
        // The transaction exists but is past `Proposed` (confirmed by another
        // confirmation, settled, cancelled, disputed). It never returns, so the
        // refusal is final.
        LE::AlreadyConfirmed | LE::NoLongerOpen => RefusalReason::TransactionClosed,
        // Certificate-backed spend / return refusals (ADR-0021 §3–§5). Each has a
        // machine-stable slug so a courier's owner (and the evidence
        // assembly) can branch on the exact cause. `UnknownCertificate` and
        // `CertificateNotOutstanding` are shared with the return path; in the
        // cert context they read as "no such certificate" and "already returned".
        LE::CertificateMisuse => RefusalReason::CertMisuse,
        LE::UnknownCertificate => RefusalReason::CertUnknown,
        LE::CertificateNotOutstanding | LE::CertificateReturnExceeded { .. } => {
            RefusalReason::CertReturned
        }
        LE::CertificateExpired => RefusalReason::CertExpired,
        LE::CertificateOverspent { .. } => RefusalReason::CertOverspent,
        // Everything else has no more specific slug: future-dated/inconsistent
        // testimony, wrong dispute state, not-a-party, closed window, over-long
        // reason, already-responded, a signer other than the named member, and
        // the admission bounds (`MemoTooLong`, `CertBackedSpendLimit`,
        // `EquivocationBlocked`) — none of which warrant a new wire slug.
        _ => RefusalReason::Rejected,
    }
}

/// The receipt-cache key of an ingested presentation (ADR-0020 Clarification,
/// receipt idempotency): Blake3 over a domain tag and the Blake3 of each carried
/// entry envelope's canonical bytes (signer, signature and body), in presented
/// order. Two presentations share a key only if they carry the exact same
/// envelopes in the same order — a copy of a record under a different (or
/// forged) outer signature is a different presentation.
///
/// Distinct from the DTN push id, which is the delivery id: the hash of the
/// bundle's bytes, which an answer names.
fn ingest_presentation_key<'a>(envelopes: impl IntoIterator<Item = &'a [u8]>) -> Hash {
    let mut preimage = b"rrn.dtn.presentation.v2".to_vec();
    for envelope in envelopes {
        preimage.extend_from_slice(&Hash::of(envelope).to_bytes());
    }
    Hash::of(&preimage)
}

/// A refused [`Outcome`] for `record_hash` with `reason`.
fn refused(record_hash: Hash, reason: RefusalReason) -> Outcome {
    Outcome {
        record_hash,
        disposition: refused_disposition(reason),
    }
}

/// A refused [`Disposition`] with `reason`.
fn refused_disposition(reason: RefusalReason) -> Disposition {
    Disposition::Refused { reason }
}

// --- helpers ----------------------------------------------------------------

fn ok<T: serde::Serialize>(value: &T) -> Result<serde_json::Value, Refusal> {
    serde_json::to_value(value).map_err(|e| internal(format!("serialize result: {e}")))
}

fn parse_params<T: serde::de::DeserializeOwned>(req: &rpc::Request) -> Result<T, Refusal> {
    serde_json::from_value(req.params.clone())
        .map_err(|e| invalid_params(format!("invalid params: {e}")))
}

fn parse_addr(s: &str) -> Result<Address, Refusal> {
    s.parse::<Address>()
        .map_err(|e| invalid_params(format!("invalid address {s:?}: {e}")))
}

fn json_params<T: serde::de::DeserializeOwned>(params: &str) -> Result<T, Refusal> {
    serde_json::from_str(params).map_err(|e| invalid_params(format!("invalid params: {e}")))
}

/// Reads `last_seen_event_id` from a subscribe request's JSON `params`. A missing
/// or malformed cursor means "from the start" (0) — the station simply returns
/// everything the member has not acked, so a fresh subscriber sees its backlog.
fn parse_subscribe_cursor(params: &str) -> u64 {
    serde_json::from_str::<serde_json::Value>(params)
        .ok()
        .and_then(|v| v.get("last_seen_event_id").and_then(|n| n.as_u64()))
        .unwrap_or(0)
}

fn parse_tx_id(s: &str) -> Result<TransactionId, Refusal> {
    let bytes = unhex(s).ok_or_else(|| invalid_params(format!("invalid tx id {s:?}")))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_params("tx id must be 32 bytes"))?;
    Ok(TransactionId(Hash::from_bytes(arr)))
}

fn parse_equivocation_id(s: &str) -> Result<EquivocationId, Refusal> {
    let bytes = unhex(s).ok_or_else(|| invalid_params(format!("invalid case id {s:?}")))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_params("case id must be 32 bytes"))?;
    Ok(EquivocationId(Hash::from_bytes(arr)))
}

fn no_equivocation_case(case_id: &str) -> Refusal {
    invalid_params(format!("no equivocation case for record {case_id}"))
}

/// Parses a `rrn1…` address list into 32-byte author public keys — the `author`
/// column of `receipt_deliveries`. Each must be a valid address.
fn parse_author_keys(addrs: &[String]) -> Result<Vec<[u8; 32]>, Refusal> {
    addrs
        .iter()
        .map(|s| Ok(parse_addr(s)?.public_key().to_bytes()))
        .collect()
}

/// Parses a hex record hash into 32 bytes (a `receipts_ack` argument).
fn parse_record_hash(s: &str) -> Result<[u8; 32], Refusal> {
    let bytes = unhex(s).ok_or_else(|| invalid_params(format!("invalid record hash {s:?}")))?;
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_params("record hash must be 32 bytes"))
}

/// Decodes an optional hex evidence hash from a dispute raise/response. An absent
/// field means "no evidence attached"; a present one must be a valid 32-byte hash.
fn parse_evidence_hash(s: &Option<String>) -> Result<Option<Hash>, Refusal> {
    let Some(s) = s else { return Ok(None) };
    Ok(Some(Hash::from_hex(s).map_err(|e| {
        invalid_params(format!("invalid evidence hash: {e}"))
    })?))
}

fn parse_proposal_id(s: &str) -> Result<ProposalId, Refusal> {
    let bytes = unhex(s).ok_or_else(|| invalid_params(format!("invalid proposal id {s:?}")))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_params("proposal id must be 32 bytes"))?;
    Ok(ProposalId(Hash::from_bytes(arr)))
}

fn parse_secret_keypair(hex_secret: &str) -> Result<Keypair, Refusal> {
    let bytes = unhex(hex_secret).ok_or_else(|| invalid_params("founder key is not valid hex"))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_params("founder key must be 32 bytes"))?;
    Ok(Keypair::from_secret(
        rrn_crypto::keypair::SecretKey::from_bytes(arr),
    ))
}

/// Parses a hex-encoded 32-byte public key (a founder's identity).
fn parse_pubkey_hex(s: &str) -> Result<PublicKey, Refusal> {
    let bytes = unhex(s.trim()).ok_or_else(|| invalid_params("signer key is not valid hex"))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_params("signer key must be 32 bytes"))?;
    PublicKey::from_bytes(arr).map_err(|_| invalid_params("signer key is not a valid public key"))
}

/// Parses a hex-encoded 64-byte Ed25519 signature.
fn parse_signature_hex(s: &str) -> Result<Signature, Refusal> {
    let bytes = unhex(s.trim()).ok_or_else(|| invalid_params("signature is not valid hex"))?;
    let arr: [u8; 64] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| invalid_params("signature must be 64 bytes"))?;
    Signature::from_bytes(arr).map_err(|_| invalid_params("signature is malformed"))
}

fn parse_proposal_kind(p: &rpc::GovProposeParams) -> Result<ProposalKind, Refusal> {
    match p.kind.as_str() {
        "statute" => Ok(ProposalKind::Statute),
        "administrative_rule" | "admin_rule" | "admin-rule" => {
            let scope = p
                .scope
                .clone()
                .ok_or_else(|| invalid_params("an administrative_rule proposal needs a --scope"))?;
            Ok(ProposalKind::AdministrativeRule { scope })
        }
        "emergency" => {
            let expires_at = p
                .expires_at
                .ok_or_else(|| invalid_params("an emergency proposal needs --expires-at"))?;
            Ok(ProposalKind::Emergency { expires_at })
        }
        other => Err(invalid_params(format!(
            "unknown proposal kind {other:?} (statute, administrative_rule, emergency)"
        ))),
    }
}

fn parse_vote_choice(s: &str) -> Result<VoteChoice, Refusal> {
    match s {
        "yes" => Ok(VoteChoice::Yes),
        "no" => Ok(VoteChoice::No),
        "abstain" => Ok(VoteChoice::Abstain),
        other => Err(invalid_params(format!(
            "vote choice must be yes, no, or abstain, got {other:?}"
        ))),
    }
}

fn read_raw_shard(path: &str) -> Result<RawShard, Refusal> {
    let bytes =
        std::fs::read(path).map_err(|e| invalid_params(format!("read shard {path:?}: {e}")))?;
    if bytes.len() != 1 + SHARD_DATA_LEN {
        return Err(invalid_params(format!(
            "shard {path:?} is {} bytes, expected {}",
            bytes.len(),
            1 + SHARD_DATA_LEN
        )));
    }
    let data: [u8; SHARD_DATA_LEN] = bytes[1..].try_into().expect("checked length");
    Ok(RawShard {
        index: ShardIndex(bytes[0]),
        data,
    })
}

fn invalid_params(message: impl Into<String>) -> Refusal {
    Refusal::invalid_params(message)
}

fn internal(e: impl std::fmt::Display) -> Refusal {
    Refusal::internal(e)
}

fn read_replica_refusal(method: &str) -> Refusal {
    Refusal::read_replica(format!(
        "this station is a read-replica and does not admit records (ADR-0020 §7); \
         `{method}` is a write — submit it to the community's writer instead"
    ))
}

fn replica_cannot_tell() -> Refusal {
    Refusal::read_replica(
        "this station is a read-replica and cannot tell who may see a case (ADR-0044); \
         ask the community's writer",
    )
}

fn no_live_dispute(tx_id: &str) -> Refusal {
    invalid_params(format!("no live dispute for transaction {tx_id}"))
}

/// Whether an operator-socket `method` is safe to serve on a read-replica: the
/// reads, pairing management (which touches no log — a phone may pair to a
/// replica to browse), and receipt *reads*. Everything else is a write and is
/// refused (ADR-0020 §7). An explicit allowlist, so a write method added later
/// defaults to refused until it is proven a read here.
fn operator_method_is_replica_safe(method: &str) -> bool {
    matches!(
        method,
        // Identity / balances / history.
        "whoami"
            | "status"
            | "balance"
            | "history"
            | "transactions"
            | "next_nonce"
            | "backup_export"
            // Marketplace reads.
            | "marketplace_search"
            | "marketplace_listing"
            | "marketplace_my_listings"
            | "marketplace_matches"
            | "marketplace_inquiry_thread"
            | "marketplace_my_inquiries"
            | "marketplace_contracts"
            | "marketplace_contract_show"
            // Governance reads.
            | "governance_charter"
            | "governance_proposals"
            | "governance_proposal"
            | "governance_statutes"
            | "governance_pending_charter"
            | "governance_emergency_status"
            | "governance_emergency_report"
            // Dispute reads.
            | "disputes"
            | "dispute"
            | "equivocation_cases"
            | "equivocation_case"
            // Pairing management (no log writes; lets a phone browse a replica).
            | "pair_list_pending"
            | "pair_confirm"
            | "list_mobiles"
            | "unpair"
            // Enrollment read (the writes are refused here).
            | "list_enrolled"
            | "enroll_ended"
            // Certificate reads.
            | "cert_list"
            | "cert_export"
            // DTN reads (a replica holds no pushes/receipts; these read empty).
            | "dtn_pushes"
            | "dtn_answers"
            | "receipts_fetch"
    )
}

/// Whether a mobile-channel `method` is safe to serve on a read-replica: the
/// browse/view/reputation reads and the receipt read. Every `submit_*` /
/// `bundle_submit` write is refused (ADR-0020 §7). Explicit allowlist, as on the
/// operator socket.
fn channel_method_is_replica_safe(method: &str) -> bool {
    matches!(
        method,
        "whoami"
            | "balance"
            | "transactions"
            | "next_nonce"
            | "vouch_counts"
            | "list_vouches"
            | "reputation"
            | "reputation_band"
            | "marketplace_search"
            | "marketplace_listing"
            | "marketplace_my_listings"
            | "inquiry_thread"
            | "my_inquiries"
            | "marketplace_contracts"
            | "marketplace_contract_show"
            | "governance_charter"
            | "governance_pending_charter"
            | "governance_proposals"
            | "governance_proposal"
            | "governance_statutes"
            | "receipts_fetch"
            | "outbox_head"
            | "signed_record"
    )
}

/// The outcome author of an entry whose signature did not verify.
const UNATTESTED: [u8; 32] = [0; 32];

/// The oracle tier a listing at this price defaults to — the bottom of the
/// oracle-tier ladder for small trades, the next rung above it for the rest.
///
/// Phase 1 supports tiers 1 and 2 only
/// ([`ORACLE_TIER_MAX`](rrn_marketplace::listing::ORACLE_TIER_MAX)), so the
/// ladder's higher rungs cannot be suggested yet however large the amount: a
/// 500-Commons listing gets tier 2 and an explicit `--oracle-tier` is refused
/// above the range by `validate`. Commons-surface subsidies can be negative,
/// which the absolute value folds in with small trades where they belong.
fn suggest_oracle_tier(amount_centi: i64) -> u8 {
    // 5 Commons, the boundary the oracle-tier ladder puts between tier 1 and tier 2.
    const TIER_2_FROM_CENTI: i64 = 500;
    if amount_centi.saturating_abs() < TIER_2_FROM_CENTI {
        1
    } else {
        2
    }
}

/// The availability a new listing records, given what the caller supplied.
///
/// The three surfaces mean different things by "available": Goods have a count,
/// Services have a next slot, and Commons have neither. Each surface keeps only
/// the field that means something to it, so a `--capacity` passed to a Services
/// listing is dropped rather than recorded as a number nothing will read.
/// `capacity: Some(0)` is honored as sold out, since that is a thing a provider
/// may legitimately say.
fn availability_for(
    surface: Surface,
    capacity: Option<u32>,
    next_slot: Option<i64>,
) -> rrn_marketplace::listing::Availability {
    use rrn_marketplace::listing::{Availability, AvailabilityStatus};
    let (capacity, next_slot) = match surface {
        Surface::Goods => (capacity, None),
        Surface::Services => (None, next_slot),
        Surface::Commons => (None, None),
    };
    let status = match capacity {
        Some(0) => AvailabilityStatus::Unavailable,
        _ => AvailabilityStatus::Available,
    };
    Availability {
        status,
        capacity,
        next_slot,
    }
}

/// Builds a listing's [`RecurringTerms`](rrn_marketplace::listing::RecurringTerms)
/// from the `every`/`periods`/`notice`/`penalty` a create request carried. The
/// CLI offers only the three named cadences; a `Custom` interval exists in the
/// model but has no operator surface. `notice` and `penalty` default to zero (no
/// notice, no penalty). The listing's own `validate` enforces the rest — that
/// the surface is a service, the duration is 1..=366 periods, the notice at most
/// 366 days, and the penalty under the Tier-3 floor.
fn recurring_terms_from(
    every: &str,
    periods: Option<u32>,
    notice_days: Option<u32>,
    penalty_centi: Option<i64>,
) -> Result<rrn_marketplace::listing::RecurringTerms, Refusal> {
    use rrn_marketplace::listing::Frequency;
    let frequency = match every {
        "daily" => Frequency::Daily,
        "weekly" => Frequency::Weekly,
        "monthly" => Frequency::Monthly,
        other => {
            return Err(invalid_params(format!(
                "unknown cadence {other:?} (daily, weekly, or monthly)"
            )))
        }
    };
    let duration_periods =
        periods.ok_or_else(|| invalid_params("a recurring listing needs --periods"))?;
    Ok(rrn_marketplace::listing::RecurringTerms {
        frequency,
        duration_periods,
        notice_period_days: notice_days.unwrap_or(0),
        early_termination_penalty_centi: penalty_centi.unwrap_or(0),
    })
}

/// Maps a marketplace error to an RPC error. A rule the caller's own request
/// broke — an unknown category, a listing that is not theirs to close, one
/// already closed — is their mistake to fix; only storage and index trouble is
/// ours.
fn marketplace_err(e: rrn_marketplace::Error) -> Refusal {
    use rrn_marketplace::Error::*;
    match e {
        Storage(_) | Tantivy(_) | Index(_) => internal(e),
        Listing(_) | Lifecycle(_) | Need(_) | Inquiry(_) | Contract(_) | SearchTextTooLong => {
            domain_refusal(e)
        }
    }
}

fn marketplace_write_err(e: rrn_marketplace::Error) -> Refusal {
    marketplace_err(e).answered_as_invalid_params()
}

fn governance_write_err(e: impl std::error::Error + HasReason + 'static) -> Refusal {
    if is_station_fault(&e) {
        internal(e).answered_as_invalid_params()
    } else {
        domain_refusal(e).not_the_stations_fault()
    }
}

fn domain_refusal<E: std::fmt::Display + HasReason>(e: E) -> Refusal {
    invalid_params(e.to_string()).explained_by(&e)
}

/// Maps a ledger error to an RPC error, distinguishing caller mistakes
/// (bad/duplicate/expired inputs → invalid params) from internal failures.
fn ledger_err(e: rrn_ledger::Error) -> Refusal {
    use rrn_ledger::Error::*;
    match e {
        Storage(_) | Invalid(_) => internal(e),
        _ => domain_refusal(e),
    }
}

/// Maps a dispute-layer error to an RPC error, distinguishing caller mistakes
/// (an unseated juror, a duplicate verdict, a transaction that is not disputed)
/// from internal failures (storage, reputation). A nested ledger error routes
/// through [`ledger_err`] so its own caller-vs-infra split is preserved.
fn dispute_err(e: rrn_dispute::Error) -> Refusal {
    use rrn_dispute::Error::*;
    match e {
        Storage(_) | Reputation(_) | MissingAdmission => internal(e),
        Ledger(l) => ledger_err(l),
        NotDisputed
        | BadVerdict
        | NotSeated
        | WindowClosed
        | FutureDated
        | AlreadyVoted
        | BadEscalation
        | NotAParty
        | BadBallot
        | NotEscalatable
        | RuledForYou
        | TooFewVoters { .. }
        | AlreadyEscalated
        | PartyCannotVote
        | VoterNotEstablished
        | NotEscalated
        | NoEquivocationCase
        | BadEquivocationBallot
        | BadReseat
        | NotReseatable
        | SubjectCannotReseat
        | RequesterNotEstablished => domain_refusal(e),
    }
}

/// The wire name for a resolution outcome — a stable string owned here, not a
/// serde derive on the dispute layer's enum.
fn resolution_name(r: Resolution) -> &'static str {
    match r {
        Resolution::Pending => "pending",
        Resolution::AwaitingAppeal => "awaiting_appeal",
        Resolution::Upheld => "upheld",
        Resolution::Rejected => "rejected",
        Resolution::Lapsed => "lapsed",
        Resolution::EscalationPending => "escalation_pending",
        Resolution::EscalationUpheld => "escalation_upheld",
        Resolution::EscalationRejected => "escalation_rejected",
        Resolution::EscalationLapsed => "escalation_lapsed",
    }
}

/// ADR-0014 §5, §6.
fn settles(r: Resolution) -> bool {
    match r {
        Resolution::Rejected
        | Resolution::Lapsed
        | Resolution::EscalationRejected
        | Resolution::EscalationLapsed => true,
        Resolution::Upheld
        | Resolution::EscalationUpheld
        | Resolution::Pending
        | Resolution::AwaitingAppeal
        | Resolution::EscalationPending => false,
    }
}

/// Parses the wire reason string for a `dispute_escalate` call into the typed
/// [`EscalationReason`].
fn parse_escalation_reason(s: &str) -> Result<EscalationReason, Refusal> {
    match s {
        "appeal" => Ok(EscalationReason::Appeal),
        "cannot_seat" => Ok(EscalationReason::CannotSeat),
        other => Err(invalid_params(format!(
            "unknown escalation reason: {other}"
        ))),
    }
}

/// Pulls a hex-string field out of a JSON `params` object and decodes it to
/// bytes, for the write-path handlers that carry a canonical-dCBOR record.
fn hex_param(params: &str, field: &str) -> Result<Vec<u8>, Refusal> {
    let value: serde_json::Value = serde_json::from_str(params)
        .map_err(|e| invalid_params(format!("params not valid JSON: {e}")))?;
    let hex_str = value
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| invalid_params(format!("missing string field: {field}")))?;
    unhex(hex_str).ok_or_else(|| invalid_params(format!("{field} is not hex")))
}

/// Parses a hex [`ListingId`] as it appears in a marketplace view, in the
/// `(code, message)` form the channel handlers build a response envelope from.
fn parse_listing_id(s: &str) -> Result<ListingId, Refusal> {
    let bytes = unhex(s).ok_or_else(|| invalid_params("listing_id is not hex"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid_params("listing_id is not 32 bytes"))?;
    Ok(ListingId(Hash::from_bytes(bytes)))
}

fn parse_inquiry_id(s: &str) -> Result<rrn_marketplace::inquiry::InquiryId, Refusal> {
    let bytes = unhex(s).ok_or_else(|| invalid_params("inquiry_id is not hex"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid_params("inquiry_id is not 32 bytes"))?;
    Ok(rrn_marketplace::inquiry::InquiryId(Hash::from_bytes(bytes)))
}

fn parse_contract_id(s: &str) -> Result<ContractId, Refusal> {
    let bytes = unhex(s).ok_or_else(|| invalid_params("contract_id is not hex"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| invalid_params("contract_id is not 32 bytes"))?;
    Ok(ContractId(Hash::from_bytes(bytes)))
}

/// The `period_index` a contract's early-termination penalty rides on. Chosen
/// past any real period so it neither counts toward `periods_charged` nor
/// collides with a period's own idempotency key — a contract's duration is at
/// most [`MAX_DURATION_PERIODS`](rrn_marketplace::listing::MAX_DURATION_PERIODS),
/// never near `u32::MAX`.
const PENALTY_PERIOD_INDEX: u32 = u32::MAX;

/// The most period charges one contract may receive in a single charge sweep —
/// a day of hourly periods. A contract with a longer backlog (after downtime)
/// catches up over successive sweeps. The early-termination penalty does not
/// count toward it, and is levied only once that backlog has cleared.
const MAX_CHARGES_PER_CONTRACT_PER_SWEEP: u32 = 24;

/// What one charging pass's floor checks read: the ledger snapshot, derived the
/// first time a charge is due, and each party's balance movement from the charges
/// this pass has appended since.
#[derive(Default)]
struct ChargeFloor {
    snapshot: Option<Arc<LedgerSnapshot>>,
    /// The derive failed once this pass: fail every later charge without
    /// replaying the log again.
    derive_failed: bool,
    moved: std::collections::HashMap<Address, i64>,
}

impl ChargeFloor {
    /// Folds an appended charge: the buyer pays `amount_centi` to the provider
    /// (a negative amount is the provider paying the buyer).
    fn record(&mut self, charge: &ContractCharge) {
        let buyer = self.moved.entry(charge.buyer).or_insert(0);
        *buyer = buyer.saturating_sub(charge.amount_centi);
        let provider = self.moved.entry(charge.provider).or_insert(0);
        *provider = provider.saturating_add(charge.amount_centi);
    }

    /// `debit` plus the net debit this pass's appended charges have put on
    /// `debtor` since the snapshot was derived, which the snapshot cannot see.
    fn debit_against_snapshot(&self, debtor: &Address, debit: i64) -> i64 {
        let moved = self.moved.get(debtor).copied().unwrap_or(0);
        debit.saturating_sub(moved)
    }
}

#[derive(Clone, Default)]
struct ChargedPeriods {
    first_charge_seq_by_period: BTreeMap<u32, u64>,
    penalty_charged: bool,
}

impl ChargedPeriods {
    fn periods(&self, total: u32) -> u32 {
        self.first_charge_seq_by_period.range(..total).count() as u32
    }

    fn periods_before_termination(&self, records: &ContractRecords) -> u32 {
        let Some(termination_seq) = records.termination_seq else {
            return 0;
        };
        self.first_charge_seq_by_period
            .range(..records.total_periods())
            .filter(|&(_, &seq)| seq < termination_seq)
            .count() as u32
    }
}

/// The period indices already charged for each contract, with their log
/// positions, in one log pass.
///
/// This is where the station reads back `periods_charged` — the count the
/// contract crate takes as an input rather than deriving — so the charge sweep
/// and every state read agree on what the ledger has actually billed.
///
/// A contract charge is station-signed (ADR-0005); only a charge whose envelope
/// signer is the community `station` counts. A forged charge injected via gossip
/// `append_raw` must not be read as billed — otherwise it would suppress the
/// genuine charge the sweep owes (the station would see the period already charged
/// and never debit the buyer), the inverse of the inert behavior the pin exists to
/// give. Mirrors the pin in [`LedgerSnapshot`], which folds the same record.
fn charged_periods_by_contract(
    log: &AppendLog,
    station: &PublicKey,
) -> BTreeMap<ContractRef, ChargedPeriods> {
    let mut map: BTreeMap<ContractRef, ChargedPeriods> = BTreeMap::new();
    for entry in log.iter_kinds(1, &[CONTRACT_CHARGE_KIND]) {
        let Ok(entry) = entry else { continue };
        if entry.payload.signer != *station {
            continue;
        }
        if let Ok(charge) = from_canonical_bytes::<ContractCharge>(&entry.payload.bytes) {
            let charged = map.entry(charge.contract_ref).or_default();
            if charge.period_index == PENALTY_PERIOD_INDEX {
                charged.penalty_charged = true;
            } else {
                charged
                    .first_charge_seq_by_period
                    .entry(charge.period_index)
                    .or_insert(entry.seq);
            }
        }
    }
    map
}

fn charged_of(charged: &BTreeMap<ContractRef, ChargedPeriods>, id: &ContractId) -> ChargedPeriods {
    charged
        .get(&ContractRef(id.to_bytes()))
        .cloned()
        .unwrap_or_default()
}

/// Whether `bytes` are a charter this log already holds under any key. A charter
/// names no author (its founders sign inside it) and readers take the latest one,
/// so a second copy at the tail would bring an older one back.
fn is_held_charter(log: &AppendLog, bytes: &[u8]) -> rrn_storage::Result<bool> {
    Ok(from_canonical_bytes::<SignedCharter>(bytes).is_ok()
        && log.admission_of(&Hash::of(bytes))?.is_some())
}

/// The station's current SMS sender registry, derived from the log's
/// `rrn.net.sms_binding` records: the set of MSISDNs currently bound to an
/// identity, latest-binding-wins per identity, so a member who rebinds to a new
/// number drops the old one from the set. Self-signing is re-checked here (signer
/// == the bound address) so a record that somehow bypassed admission cannot inject
/// a number. A pure derivation of the log — a cache, never authoritative state
/// (ADR-0020); the `"paired"` mode gates inbound against it.
fn sms_bound_senders(log: &AppendLog) -> std::collections::HashSet<crate::sms::Msisdn> {
    use rrn_protocol::binding::{SmsBinding, SMS_BINDING_KIND};
    // The latest binding (by `bound_at`, log order breaking ties) per identity.
    let mut latest: std::collections::HashMap<Address, (i64, String)> =
        std::collections::HashMap::new();
    for entry in log.iter_kinds(1, &[SMS_BINDING_KIND]) {
        let Ok(entry) = entry else { continue };
        if dtn_record_kind(&entry.payload.bytes).as_deref() != Some(SMS_BINDING_KIND) {
            continue;
        }
        let Ok(binding) = from_canonical_bytes::<SmsBinding>(&entry.payload.bytes) else {
            continue;
        };
        // Self-signed: the log entry's signer must be the bound identity's key.
        if entry.payload.signer != *binding.address.public_key() {
            continue;
        }
        let slot = latest
            .entry(binding.address)
            .or_insert((i64::MIN, String::new()));
        if binding.bound_at >= slot.0 {
            *slot = (binding.bound_at, binding.msisdn);
        }
    }
    latest
        .into_values()
        .filter_map(|(_, msisdn)| crate::sms::Msisdn::parse(msisdn).ok())
        .collect()
}

/// The transport-binding routing directory (address → Reticulum destination),
/// derived from the log. Mirrors [`sms_bound_senders`]: keep only
/// self-signed `rrn.net.binding` records (the log signer must be the bound
/// address's key), and per address keep the binding with the **highest
/// `issued_at`, log order breaking ties**. That is a member's choice among their
/// *own* reachability handles — never a window, deadline, or eligibility input —
/// so it stays inside ADR-0022's trust model while still surviving out-of-order
/// courier delivery of a stale binding after a fresh one.
fn binding_directory(log: &AppendLog) -> std::collections::HashMap<Address, String> {
    // (issued_at, log_seq, destination) per address; higher issued_at wins, then
    // higher log_seq (later admission) as the tiebreak.
    let mut latest: std::collections::HashMap<Address, (i64, u64, String)> =
        std::collections::HashMap::new();
    for entry in log.iter_kinds(1, &[KIND_TRANSPORT_BINDING]) {
        let Ok(entry) = entry else { continue };
        if dtn_record_kind(&entry.payload.bytes).as_deref() != Some(KIND_TRANSPORT_BINDING) {
            continue;
        }
        let Ok(binding) = from_canonical_bytes::<TransportBinding>(&entry.payload.bytes) else {
            continue;
        };
        // Self-signed: the log entry's signer must be the bound identity's key.
        if entry.payload.signer != *binding.address.public_key() {
            continue;
        }
        let slot = latest
            .entry(binding.address)
            .or_insert((i64::MIN, 0, String::new()));
        if (binding.issued_at, entry.seq) >= (slot.0, slot.1) {
            *slot = (binding.issued_at, entry.seq, binding.destination);
        }
    }
    latest
        .into_iter()
        .map(|(addr, (_, _, dest))| (addr, dest))
        .collect()
}

/// The proposal a transaction carries, whatever state it has reached. Every
/// lifecycle state carries the proposal, so this is always `Some`.
fn proposal_of(state: &TransactionState) -> Option<&TransactionProposal> {
    match state {
        TransactionState::Proposed { proposal }
        | TransactionState::Confirmed { proposal, .. }
        | TransactionState::Settled { proposal, .. }
        | TransactionState::Cancelled { proposal, .. }
        | TransactionState::Disputed { proposal, .. } => Some(&proposal.payload),
    }
}

/// The sale a settled payment claims: the listing its payer signed into the
/// proposal, and who paid whom how much. Only a claim — [`Core::attest_sale`]
/// checks it against the listing's agreed inquiries before consuming stock.
struct SaleClaim {
    listing_id: ListingId,
    buyer: Address,
    payee: Address,
    amount_centi: i64,
}

/// The sale a transaction claims, if it names a listing: the `listing_id` the
/// payer signed into the proposal, as a marketplace [`ListingId`], with the
/// proposal's parties and amount. `None` for a direct pay.
fn sale_claim(state: &TransactionState) -> Option<SaleClaim> {
    let proposal = proposal_of(state)?;
    let ListingRef(bytes) = proposal.listing_id?;
    Some(SaleClaim {
        listing_id: ListingId(Hash::from_bytes(bytes)),
        buyer: proposal.sender,
        payee: proposal.receiver,
        amount_centi: proposal.amount_centi,
    })
}

/// The `pending` / `answered` / `abandoned` label for a tracked push.
fn push_state_str(row: &rrn_storage::dtn::PushRow) -> &'static str {
    if row.delivered_at.is_some() {
        "answered"
    } else if row.abandoned_at.is_some() {
        "abandoned"
    } else {
        "pending"
    }
}

/// Canonicalizes an operator-supplied carrier destination to lowercase (trimmed),
/// or a typed error if empty. The field is hex by contract, and the adapter
/// reports its source as lowercase `source_hash.hex()`, while receipt correlation
/// keys on an exact peer match — so an uppercase paste must be folded to lowercase
/// here or a delivered push would never correlate. The value stays otherwise
/// opaque to the transport (ADR-0013): no length or charset is imposed, so any
/// `FrameTransport` endpoint (including the mock carriers) is accepted.
fn normalize_destination_hex(s: &str) -> Result<String, Refusal> {
    let s = s.trim().to_ascii_lowercase();
    if s.is_empty() {
        return Err(invalid_params("destination hex must not be empty"));
    }
    Ok(s)
}

/// The stored `dtn_pushes.priority` discriminant for an airtime [`Priority`].
fn priority_to_i64(p: Priority) -> i64 {
    p as i64
}

/// Reads a stored `dtn_pushes.priority` discriminant back into a [`Priority`].
/// An unknown value is [`Priority::Bulk`] — the safe default, since
/// misclassifying *down* only ever delays a frame, never a settlement.
fn priority_from_i64(i: i64) -> Priority {
    match i {
        0 => Priority::Economic,
        1 => Priority::Governance,
        _ => Priority::Bulk,
    }
}

/// Lowercase hex of a byte slice.
pub fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Decodes lowercase/uppercase hex, or `None` if it is not an even-length run of
/// ASCII hex digit pairs.
///
/// Reached with caller-supplied strings (pre-authentication from the pairing routes), so it
/// must never panic: it walks the *bytes* in pairs rather than slicing the `&str`
/// (a byte-range slice panics when a multi-byte character straddles it), and a
/// non-ASCII byte, whitespace, or a `+`/`-` sign fails the whole decode.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// Reconstructs a [`StoredPayload`] from its three byte fields (used by the
/// gossip wire codec).
pub(crate) fn stored_from_parts(
    signer: &[u8],
    signature: &[u8],
    bytes: Vec<u8>,
) -> Option<StoredPayload> {
    let signer = PublicKey::from_bytes(signer.try_into().ok()?).ok()?;
    let signature = Signature::from_bytes(signature.try_into().ok()?).ok()?;
    Some(StoredPayload {
        bytes,
        signer,
        signature,
    })
}

#[derive(serde::Deserialize)]
struct MyCasesParams {
    #[serde(default)]
    skip: usize,
}

/// A transaction's state as a short string, for the few callers that need it
/// (currently only tests; the RPC handlers return fixed post-op states).
pub fn state_name(state: &TransactionState) -> &'static str {
    match state {
        TransactionState::Proposed { .. } => "Proposed",
        TransactionState::Confirmed { .. } => "Confirmed",
        TransactionState::Settled { .. } => "Settled",
        TransactionState::Cancelled { .. } => "Cancelled",
        TransactionState::Disputed { .. } => "Disputed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::serialize::to_canonical_bytes;
    use rrn_identity::vouch::create_vouch;
    use rrn_ledger::enrollment::{append_enrollment, ENROLLMENT_KIND};
    use rrn_storage::migrations;

    fn balance_of(db: &Database, who: &Address, station: &PublicKey) -> rrn_ledger::Result<i64> {
        let log = AppendLog::new(db);
        Ok(LedgerSnapshot::derive(&log, station)?.balance_of(who))
    }

    fn test_core() -> Core {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        core_on(db)
    }

    /// A core over `db` with the defaults [`test_core`] uses.
    fn core_on(db: Database) -> Core {
        Core::new(
            db,
            WalletContents::create_new(),
            SettlementConfig::default(),
            rrn_ledger::credit::CreditConfig::default(),
            Clock::manual(1_000),
            PairedMobiles::default(),
            SearchIndex::in_memory(),
        )
    }

    /// Test setup: enrolls `kp` under the core's station key (ADR-0038), as
    /// pairing or `station enroll` would, so a member who spends from zero runs
    /// the configured debt floor.
    fn enroll(core: &Core, kp: &Keypair) {
        append_enrollment(
            &mut AppendLog::new(&core.db),
            &core.station_keypair(),
            Address::from_public_key(kp.public_key()),
            EnrollmentAction::Enroll,
            EnrollmentBasis::Pairing,
            core.clock.now(),
        )
        .unwrap();
    }

    /// Builds a wire entry from a freshly-signed vouch, optionally corrupting the
    /// signature so it should be rejected.
    fn wire_vouch(corrupt: bool) -> WireEntry {
        let kp = Keypair::generate();
        let subject = Address::from_public_key(Keypair::generate().public_key());
        let vouch = create_vouch(&kp, &subject, "c", "hi");
        let mut signature = vouch.signature.to_bytes().to_vec();
        if corrupt {
            signature[0] ^= 0xff; // break the signature
        }
        WireEntry {
            signer: vouch.signer.to_bytes().to_vec(),
            signature,
            bytes: to_canonical_bytes(vouch.payload.clone()),
        }
    }

    #[test]
    fn gossip_apply_accepts_valid_and_ignores_bad_signatures() {
        // `do_append_entries` is the read-replica gossip path (ADR-0020 §7), so
        // the core under test is a replica; a writer refuses to pull at all
        // (covered separately).
        let mut core = test_core().with_role(crate::config::StationRole::Replica);
        let good = wire_vouch(false);
        let bad = wire_vouch(true);

        // One good, one tampered: only the good one is appended, and the bad one
        // does not abort the batch or crash.
        let appended = core.do_append_entries(vec![good.clone(), bad]);
        assert_eq!(appended, Some(1));
        assert_eq!(core.tail_seq(), 1);

        // Replaying the same good entry is deduped (idempotent).
        assert_eq!(core.do_append_entries(vec![good]), Some(0));
        assert_eq!(core.tail_seq(), 1);
    }

    #[test]
    fn a_strangers_copy_of_a_pending_charter_does_not_unpublish_it() {
        let mut core = test_core().with_role(crate::config::StationRole::Replica);
        let (writer, f1, f2) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let charter = |signers: &[Keypair]| {
            create_charter(
                CharterParams {
                    version: 1,
                    community_id: "c".into(),
                    founding_principles: vec![],
                    rights_floor: vec![],
                    governance_structure: Default::default(),
                    amendment_rules: Default::default(),
                    founders: vec![addr_of(&f1), addr_of(&f2)],
                    created_at: 900,
                    previous_hash: None,
                },
                signers,
            )
            .unwrap()
        };
        let wire = |charter: SignedCharter, publisher: &Keypair| {
            let signed = SignedPayload::sign(charter, publisher);
            WireEntry {
                signer: signed.signer.to_bytes().to_vec(),
                signature: signed.signature.to_bytes().to_vec(),
                bytes: to_canonical_bytes(signed.payload),
            }
        };
        let pending = charter(std::slice::from_ref(&f1));
        let published = charter(&[f1.clone(), f2.clone()]);

        assert_eq!(
            core.do_append_entries(vec![
                wire(pending.clone(), &writer),
                wire(published, &writer),
                wire(pending, &Keypair::generate()),
            ]),
            Some(2)
        );
        let latest = latest_charter(&core.db).unwrap().unwrap();
        assert!(latest.verify_founders().is_ok());
    }

    #[test]
    fn a_writer_never_pulls() {
        // The writer-never-pulls property holds in code, not only because the
        // daemon does not spawn the gossip client: `do_append_entries` on a
        // writer (the default role) appends nothing, so even a hostile caller
        // handing it signature-valid entries cannot land them on the chain
        // (ADR-0020 §1/§7).
        let mut core = test_core(); // default writer
        let good = wire_vouch(false);
        assert_eq!(
            core.do_append_entries(vec![good.clone(), wire_vouch(false)]),
            Some(0)
        );
        assert_eq!(core.tail_seq(), 0);
    }

    #[test]
    fn log_range_is_one_bounded_page() {
        let mut core = test_core().with_role(crate::config::StationRole::Replica);
        let entries: Vec<WireEntry> = (0..600).map(|_| wire_vouch(false)).collect();
        assert_eq!(core.do_append_entries(entries), Some(600));

        // An oversized `limit` is clamped to one page.
        let (page, next) = core.do_log_range(1, u64::MAX, 10_000).unwrap();
        assert_eq!(page.len(), MAX_LOG_RANGE_ENTRIES as usize);
        assert_eq!(page.len(), 256);
        assert_eq!(next, 257);
        // A page that runs into the tail is partial.
        let (page, next) = core.do_log_range(599, 1_000, 256).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(next, 601);
        // Past the tail: empty, and the cursor stays put.
        let (page, next) = core.do_log_range(700, 800, 10).unwrap();
        assert!(page.is_empty());
        assert_eq!(next, 700);
        // A zero `limit` still serves one entry.
        let (page, next) = core.do_log_range(5, 10, 0).unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(next, 6);
        // The page is the log in order: entry `seq` is the stored entry `seq`.
        let (page, _) = core.do_log_range(300, 300, 1).unwrap();
        let stored = AppendLog::new(&core.db).get(300).unwrap().unwrap();
        assert_eq!(page[0].bytes, stored.payload.bytes);
    }

    #[test]
    fn log_range_respects_the_byte_budget() {
        let core = test_core();
        let kp = Keypair::generate();
        let mut log = AppendLog::new(&core.db);
        let blob = |len: usize| -> SignedPayload<dcbor::CBOR> {
            SignedPayload::sign(dcbor::ByteString::from(vec![7u8; len]).into(), &kp)
        };
        for _ in 0..5 {
            log.append(blob(300 * 1024), 1_000).unwrap();
        }
        log.append(blob(2 * 1024 * 1024), 1_000).unwrap();

        // Three 300 KiB entries fit the 1 MiB budget; a fourth would not.
        let (page, next) = core.do_log_range(1, u64::MAX, 256).unwrap();
        assert_eq!(page.len(), 3);
        assert_eq!(next, 4);
        let served: usize = page.iter().map(|e| e.bytes.len()).sum();
        assert!(served <= MAX_LOG_RANGE_PAGE_BYTES);
        // The remaining two, then the 2 MiB entry stops the page.
        let (page, next) = core.do_log_range(4, u64::MAX, 256).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(next, 6);
        // An entry larger than the whole budget is still served, alone.
        let (page, next) = core.do_log_range(6, u64::MAX, 256).unwrap();
        assert_eq!(page.len(), 1);
        assert!(page[0].bytes.len() > MAX_LOG_RANGE_PAGE_BYTES);
        assert_eq!(next, 7);
    }

    #[test]
    fn unhex_rejects_non_ascii_and_odd_and_sign() {
        // Even byte length with a two-byte character at offset 1: a byte-range
        // `&str` slice would land mid-character and panic. Must be a clean `None`.
        assert_eq!(unhex("a\u{e9}b"), None);
        assert_eq!(unhex("\u{e9}\u{e9}"), None);
        // `from_str_radix` accepted a sign; strict hex does not.
        assert_eq!(unhex("+f"), None);
        assert_eq!(unhex("-0"), None);
        assert_eq!(unhex("0g"), None);
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex(" a"), None);
        assert_eq!(unhex("\0\0"), None);
        assert_eq!(unhex(""), Some(vec![]));
        assert_eq!(unhex("00ff"), Some(vec![0, 255]));
        assert_eq!(unhex("ABcd"), Some(vec![0xab, 0xcd]));
        let bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(unhex(&hex(&bytes)), Some(bytes));
    }

    #[test]
    fn a_panicking_handler_is_contained_and_signals_not_clean() {
        let core = test_core();
        let (tx, rx) = mpsc::channel();
        let (reply, reply_rx) = oneshot::channel();
        tx.send(Command::Call {
            request: rpc::Request {
                id: "1".into(),
                method: "test_panic".into(),
                params: serde_json::Value::Null,
            },
            reply,
        })
        .unwrap();
        // A command queued behind the panic is never run: the loop stops at the
        // panic, and its reply sender is dropped (the caller's "unavailable").
        let (tail_reply, tail_rx) = oneshot::channel();
        tx.send(Command::LogTail { reply: tail_reply }).unwrap();

        // `run` reports the panic instead of unwinding out of the thread. In a
        // station, `Core::spawn` maps `Panicked` to a process exit; the test
        // asserts on the signal so it never exits the test runner.
        assert_eq!(core.run(rx), CoreExit::Panicked);

        // The waiting caller was answered, not left hanging.
        let err = reply_rx
            .blocking_recv()
            .expect("caller answered")
            .unwrap_err();
        assert_eq!(err.code, rpc::INTERNAL_ERROR);
        assert!(
            err.message.contains("restarting"),
            "message: {}",
            err.message
        );
        assert!(tail_rx.blocking_recv().is_err());
    }

    #[test]
    fn a_clean_shutdown_is_not_a_panic_exit() {
        let core = test_core();
        let (tx, rx) = mpsc::channel();
        let (reply, reply_rx) = oneshot::channel();
        tx.send(Command::Call {
            request: rpc::Request {
                id: "1".into(),
                method: "whoami".into(),
                params: serde_json::Value::Null,
            },
            reply,
        })
        .unwrap();
        tx.send(Command::Shutdown).unwrap();
        assert_eq!(core.run(rx), CoreExit::Clean);
        assert!(reply_rx.blocking_recv().unwrap().is_ok());

        // Every handle dropped is also a clean stop.
        let (tx, rx) = mpsc::channel::<Command>();
        drop(tx);
        assert_eq!(test_core().run(rx), CoreExit::Clean);
    }

    #[test]
    fn a_replica_refuses_operator_writes_and_reports_its_role() {
        let mut core = test_core().with_role(crate::config::StationRole::Replica);

        // A write is refused with the typed READ_REPLICA code, before any params
        // are even parsed — the gate is a front-of-dispatch role check.
        let err = core
            .handle_call(&rpc::Request {
                id: "1".into(),
                method: "propose".into(),
                params: serde_json::Value::Null,
            })
            .unwrap_err();
        assert_eq!(err.code(), rpc::READ_REPLICA);
        assert!(
            err.message().contains("read-replica"),
            "message: {}",
            err.message()
        );

        // A DTN bundle submit is a write too.
        let err = core
            .handle_call(&rpc::Request {
                id: "2".into(),
                method: "bundle_submit".into(),
                params: serde_json::Value::Null,
            })
            .unwrap_err();
        assert_eq!(err.code(), rpc::READ_REPLICA);

        // Reads keep working, and `status` reports the replica role.
        let status = core
            .handle_call(&rpc::Request {
                id: "3".into(),
                method: "status".into(),
                params: serde_json::Value::Null,
            })
            .unwrap();
        assert_eq!(status["connectivity"]["role"], "replica");
    }

    #[test]
    fn a_writer_reports_its_role_in_status() {
        let mut core = test_core(); // default writer
        let status = core
            .handle_call(&rpc::Request {
                id: "1".into(),
                method: "status".into(),
                params: serde_json::Value::Null,
            })
            .unwrap();
        assert_eq!(status["connectivity"]["role"], "writer");
    }

    #[test]
    fn a_replica_refuses_mobile_channel_writes_but_serves_browse() {
        let mut core = test_core().with_role(crate::config::StationRole::Replica);
        let member = Keypair::generate();

        // A mobile write (`submit_proposal`) is refused with READ_REPLICA — the
        // record stays in the device outbox to be re-couriered to the writer.
        let env = envelope(&member, "submit_proposal", serde_json::json!({}));
        let (code, msg) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::READ_REPLICA);
        assert!(msg.contains("read-replica"), "message: {msg}");

        // `bundle_submit` over the mobile courier channel is refused too.
        let env = envelope(&member, "bundle_submit", serde_json::json!({}));
        let (code, _) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::READ_REPLICA);

        // A browse read still works.
        let env = envelope(&member, "marketplace_search", serde_json::json!({}));
        let result = core.route_channel_method(&env).unwrap();
        assert!(result["listings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn unknown_method_is_method_not_found() {
        let mut core = test_core();
        let req = rpc::Request {
            id: "1".into(),
            method: "nope".into(),
            params: serde_json::Value::Null,
        };
        let err = core.handle_call(&req).unwrap_err();
        assert_eq!(err.code(), rpc::METHOD_NOT_FOUND);
    }

    #[test]
    fn balance_of_unknown_address_is_zero() {
        let mut core = test_core();
        let other = Address::from_public_key(Keypair::generate().public_key()).to_string();
        let req = rpc::Request {
            id: "1".into(),
            method: "balance".into(),
            params: serde_json::json!({ "address": other }),
        };
        let v = core.handle_call(&req).unwrap();
        assert_eq!(v["balance_centi"], 0);
    }

    // --- disputes -------------------------------------------------

    /// Drives the operator dispute surface end to end without a jury: raise a
    /// dispute over a confirmed transaction, read it back, respond, and let it
    /// lapse to settled once its window closes (the fail-open default). A full
    /// rule→resolve with a seated jury is covered in `rrn-dispute`'s tests, which
    /// need the reputation seeding this unit core lacks.
    #[test]
    fn dispute_lifecycle_over_rpc_raise_read_respond_and_lapse() {
        let mut core = test_core();
        let station_addr = core.wallet.address.to_string();
        let station = core.station_keypair();
        let bob = Keypair::generate();
        let bob_addr = Address::from_public_key(bob.public_key());

        // Station proposes a small (Tier-1) payment to bob; bob confirms it. Bob's
        // confirmation is signed directly — the RPC `confirm` is station-as-receiver
        // only, and here the station is the sender.
        let proposed = call(
            &mut core,
            "propose",
            serde_json::json!({ "receiver": bob_addr.to_string(), "amount_centi": 100 }),
        );
        let tx_id = proposed["tx_id"].as_str().unwrap().to_string();
        let now = core.clock.now();
        let confirmation = TransactionConfirmation {
            proposal_id: parse_tx_id(&tx_id).unwrap(),
            confirmer: bob_addr,
            confirmed_at: now,
        };
        Engine::new(&core.db, station.clone())
            .submit_confirmation(SignedConfirmation::sign(confirmation, &bob), now)
            .unwrap();

        // Raise a dispute over RPC (station-signed; the station is the sender, a party).
        let raised = call(
            &mut core,
            "dispute_raise",
            serde_json::json!({ "tx_id": tx_id, "reason": "never delivered" }),
        );
        assert_eq!(raised["state"], "Disputed");

        // It shows in the browse list and the detail read, pending (no jury seated).
        let list = call(&mut core, "disputes", serde_json::json!({}));
        assert_eq!(list["disputes"].as_array().unwrap().len(), 1);
        let detail = call(&mut core, "dispute", serde_json::json!({ "tx_id": tx_id }));
        assert_eq!(detail["resolution"], "pending");
        assert_eq!(detail["raiser"], station_addr);

        // The station files a response; it appears on the dispute.
        call(
            &mut core,
            "dispute_respond",
            serde_json::json!({ "tx_id": tx_id, "statement": "it was delivered on time" }),
        );
        let detail = call(&mut core, "dispute", serde_json::json!({ "tx_id": tx_id }));
        assert_eq!(detail["responses"].as_array().unwrap().len(), 1);

        // Advance past the freeze window; a resolve sweep lapses it to settled.
        core.clock
            .advance(rrn_dispute::DEFAULT_DISPUTE_WINDOW_SECONDS + 1);
        let resolved = call(&mut core, "dispute_resolve", serde_json::json!({}));
        assert_eq!(resolved["resolved"][0]["resolution"], "lapsed");

        // No longer disputed; it is settled and off the disputes list.
        assert!(
            call(&mut core, "disputes", serde_json::json!({}))["disputes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            Engine::new(&core.db, station)
                .get_state(&parse_tx_id(&tx_id).unwrap())
                .unwrap(),
            Some(TransactionState::Settled { .. })
        ));
    }

    #[test]
    fn raising_a_dispute_on_an_unknown_transaction_is_rejected() {
        let mut core = test_core();
        let err = call_err(
            &mut core,
            "dispute_raise",
            serde_json::json!({ "tx_id": "00".repeat(32), "reason": "x" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn reading_a_dispute_that_does_not_exist_is_rejected() {
        let mut core = test_core();
        let err = call_err(
            &mut core,
            "dispute",
            serde_json::json!({ "tx_id": "00".repeat(32) }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    /// Two members established as of now. Called after a dispute is raised, they
    /// can vote on it without having been in its jury pool.
    fn establish_voters(core: &Core) {
        rrn_reputation::testutil::establish_members(
            &core.db,
            &core.station_keypair(),
            2,
            core.clock.now(),
        );
    }

    /// Drives the escalation surface over RPC. Nobody is established when the
    /// dispute is raised, so it is a genuine cannot-seat case. The station (a
    /// party) cannot put it to the electorate until two members can vote, and
    /// with no ballots it then fails open and the transaction settles. The
    /// electorate-vote paths are covered in `rrn-dispute`'s tests.
    #[test]
    fn escalation_lifecycle_over_rpc_cannot_seat_then_lapses() {
        let mut core = established_core();
        let station = core.station_keypair();
        let bob = Keypair::generate();
        let bob_addr = Address::from_public_key(bob.public_key());

        // Station→bob payment, confirmed, then disputed by the station.
        let proposed = call(
            &mut core,
            "propose",
            serde_json::json!({ "receiver": bob_addr.to_string(), "amount_centi": 100 }),
        );
        let tx_id = proposed["tx_id"].as_str().unwrap().to_string();
        let now = core.clock.now();
        let confirmation = TransactionConfirmation {
            proposal_id: parse_tx_id(&tx_id).unwrap(),
            confirmer: bob_addr,
            confirmed_at: now,
        };
        Engine::new(&core.db, station.clone())
            .submit_confirmation(SignedConfirmation::sign(confirmation, &bob), now)
            .unwrap();
        call(
            &mut core,
            "dispute_raise",
            serde_json::json!({ "tx_id": tx_id, "reason": "never delivered" }),
        );

        // Appealing a ruling that does not exist is refused.
        let err = call_err(
            &mut core,
            "dispute_escalate",
            serde_json::json!({ "tx_id": tx_id, "reason": "appeal" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);

        // With nobody to vote, the vote is not opened.
        let err = call_err(
            &mut core,
            "dispute_escalate",
            serde_json::json!({ "tx_id": tx_id, "reason": "cannot_seat" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert!(err.message.contains("ask again later"), "{}", err.message);

        // Once two can, the same request is accepted.
        establish_voters(&core);
        let escalated = call(
            &mut core,
            "dispute_escalate",
            serde_json::json!({ "tx_id": tx_id, "reason": "cannot_seat" }),
        );
        assert_eq!(escalated["reason"], "cannot_seat");

        // The dispute now reads as an open escalation.
        let detail = call(&mut core, "dispute", serde_json::json!({ "tx_id": tx_id }));
        assert_eq!(detail["resolution"], "escalation_pending");
        assert_eq!(detail["escalation"]["reason"], "cannot_seat");

        // A second escalation on the same dispute is refused.
        let err = call_err(
            &mut core,
            "dispute_escalate",
            serde_json::json!({ "tx_id": tx_id, "reason": "cannot_seat" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);

        // Nobody votes; past the sub-window it fails open and settles.
        core.clock
            .advance(rrn_dispute::DEFAULT_ESCALATION_WINDOW_SECONDS + 1);
        let resolved = call(&mut core, "dispute_resolve", serde_json::json!({}));
        assert_eq!(resolved["resolved"][0]["resolution"], "escalation_lapsed");
        assert!(matches!(
            Engine::new(&core.db, station)
                .get_state(&parse_tx_id(&tx_id).unwrap())
                .unwrap(),
            Some(TransactionState::Settled { .. })
        ));
    }

    // --- marketplace wiring ----------------------------------------

    use rrn_marketplace::lifecycle::append_listing_created;
    use rrn_marketplace::listing::{
        Availability, AvailabilityStatus, Listing, Pricing, PricingModel, Requirements,
    };

    /// The core's manual clock is at 1_000, so a listing created "now" with an
    /// expiry beyond it is on offer and one below it has expired.
    const NOW: i64 = 1_000;

    fn test_listing(provider: &Keypair, title: &str, expires_at: Option<i64>) -> Listing {
        Listing::new(
            Address::from_public_key(provider.public_key()),
            "blue_ridge_collective".into(),
            Surface::Goods,
            "food".into(),
            title.into(),
            "Picked this week.".into(),
            Pricing {
                amount_centi: 250,
                model: PricingModel::Fixed,
                negotiable: false,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: Some(12),
                next_slot: None,
            },
            Requirements {
                min_reputation: 0.0,
                community_member_only: false,
                federation_only: false,
            },
            1,
            false,
            NOW - 100,
            expires_at,
        )
        .unwrap()
    }

    /// Publishes a listing straight onto the core's log, as a provider would, and
    /// brings the index up to date the way an append path will.
    fn publish(core: &mut Core, provider: &Keypair, listing: &Listing) {
        append_to_log(core, provider, listing);
        core.reindex_listing(&listing.id);
    }

    /// Appends a provider's signed listing and nothing else — no reindex. Scoped
    /// so the log's borrow of the core ends before the caller reads back.
    fn append_to_log(core: &Core, provider: &Keypair, listing: &Listing) {
        let mut log = AppendLog::new(&core.db);
        append_listing_created(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(listing.clone(), provider),
            NOW,
        )
        .unwrap();
    }

    fn wire(refusal: Refusal) -> (i32, String) {
        (refusal.code(), refusal.message().to_string())
    }

    /// A channel envelope for `method` with `params`, signed by `signer`. The
    /// marketplace read methods authorize on nothing but being a paired mobile,
    /// so the envelope's other fields do not matter to them.
    fn envelope(signer: &Keypair, method: &str, params: serde_json::Value) -> RequestEnvelope {
        RequestEnvelope {
            v: rpc_envelope::ENVELOPE_V2,
            method: method.into(),
            params: params.to_string(),
            signer: signer.public_key(),
            recipient: signer.public_key(),
            nonce: 1,
            timestamp: NOW,
        }
    }

    #[test]
    fn marketplace_search_finds_a_published_listing_with_its_providers_band() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Winter squash, by the crate", None);
        publish(&mut core, &provider, &listing);

        let env = envelope(&provider, "marketplace_search", serde_json::json!({}));
        let result = core.route_channel_method(&env).unwrap();
        let listings = result["listings"].as_array().unwrap();

        assert_eq!(listings.len(), 1);
        assert_eq!(listings[0]["title"], "Winter squash, by the crate");
        assert_eq!(listings[0]["surface"], "goods");
        assert_eq!(listings[0]["amount_centi"], 250);
        // The card carries the band inline so a browse page is one round trip. An
        // unscored provider reads as `New`, which is what they are.
        assert_eq!(listings[0]["provider_band"], "New");
    }

    /// `core`'s clock set to the wall clock, and a published listing whose
    /// provider's standing was stored `age` seconds ago, as the refresh sweep
    /// stores it. Returns the standing each card shows: browse, then detail.
    fn card_bands_for_a_standing_aged(core: &mut Core, age: i64) -> [String; 2] {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        core.clock.set(now);
        let computed = now - age;
        let station = core.station_keypair();
        let members = rrn_reputation::testutil::establish_members(&core.db, &station, 3, computed);
        let provider = &members[0];
        rrn_reputation::snapshot::refresh_snapshot(
            &core.db,
            &addr_of(provider),
            computed,
            &station.public_key(),
        )
        .unwrap();
        let listing = test_listing(provider, "Eggs", None);
        publish(core, provider, &listing);

        let browse = envelope(provider, "marketplace_search", serde_json::json!({}));
        let browse = core.route_channel_method(&browse).unwrap();
        let detail = envelope(
            provider,
            "marketplace_listing",
            serde_json::json!({ "listing_id": hex(&listing.id.to_bytes()) }),
        );
        let detail = core.route_channel_method(&detail).unwrap();
        [&browse["listings"][0], &detail]
            .map(|card| card["provider_band"].as_str().unwrap().to_string())
    }

    #[test]
    fn a_standing_one_sweep_old_still_shows_on_the_cards() {
        let mut core = test_core();
        core.listings = SearchIndex::in_memory().with_refresh_interval(3_600);
        let one_sweep_and_a_bit = 3_700;

        let bands = card_bands_for_a_standing_aged(&mut core, one_sweep_and_a_bit);

        assert_eq!(bands, ["Member", "Member"]);
    }

    #[test]
    fn a_long_refresh_interval_keeps_the_standings_on_the_cards() {
        let mut core = test_core();
        let two_days = 2 * 86_400;
        core.listings = SearchIndex::in_memory().with_refresh_interval(two_days);

        let bands = card_bands_for_a_standing_aged(&mut core, two_days as i64 - 60);

        assert_eq!(bands, ["Member", "Member"]);
    }

    #[test]
    fn marketplace_search_filters_by_surface_and_refuses_an_unknown_one() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Winter squash", None);
        publish(&mut core, &provider, &listing);

        // The listing is Goods, so a Services tab must not show it.
        let env = envelope(
            &provider,
            "marketplace_search",
            serde_json::json!({ "surface": "services" }),
        );
        let result = core.route_channel_method(&env).unwrap();
        assert!(result["listings"].as_array().unwrap().is_empty());

        // An unknown surface is an error, not a silently-dropped filter: the
        // caller would otherwise get an answer to a question they did not ask.
        let env = envelope(
            &provider,
            "marketplace_search",
            serde_json::json!({ "surface": "livestock" }),
        );
        let (code, message) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert!(message.contains("livestock"), "{message}");
    }

    #[test]
    fn marketplace_search_clamps_an_oversized_limit() {
        let mut core = test_core();
        let provider = Keypair::generate();
        // One more listing than the clamp allows through, so the clamp is what
        // decides the page size rather than the corpus.
        for i in 0..(marketplace_view::MAX_SEARCH_LIMIT + 1) {
            let listing = test_listing(&provider, &format!("Crate {i} of squash"), None);
            publish(&mut core, &provider, &listing);
        }

        let env = envelope(
            &provider,
            "marketplace_search",
            serde_json::json!({ "limit": 100_000 }),
        );
        let result = core.route_channel_method(&env).unwrap();
        assert_eq!(
            result["listings"].as_array().unwrap().len(),
            marketplace_view::MAX_SEARCH_LIMIT
        );
    }

    #[test]
    fn whoami_reports_bootstrap_grace_for_a_fresh_community() {
        let mut core = test_core();
        let who = call(&mut core, "whoami", serde_json::json!({}));
        // A brand-new station has no established members, so the community is in
        // bootstrap grace and the phone will show its "new community" banner.
        assert_eq!(who["bootstrap_in_grace"], true);
        assert_eq!(who["established_members"], 0);
        assert_eq!(
            who["grace_threshold"],
            rrn_reputation::staking::BOOTSTRAP_GRACE_THRESHOLD as u64
        );
    }

    #[test]
    fn a_mobile_confirming_a_tier2_payment_runs_the_stake_gate_and_grace_allows_it() {
        let mut core = test_core();
        let sender = Keypair::generate();
        let receiver = Keypair::generate(); // the confirming mobile
        enroll(&core, &sender);
        enroll(&core, &receiver);
        let receiver_addr = Address::from_public_key(receiver.public_key());

        // A Tier-2 proposal — 15 Commons = 1500 centi, above the 5-Common Tier-2
        // floor but within the sender's −20 Commons debt floor (ADR-0018) —
        // submitted over the channel by its sender.
        let proposal = TransactionProposal::new(
            Address::from_public_key(sender.public_key()),
            receiver_addr,
            1500,
            Some("t2".into()),
            0,
            NOW,
            NOW + 86_400,
        );
        let tx_id = proposal.id;
        let env = envelope(
            &sender,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": record_hex(proposal, &sender) }),
        );
        core.route_channel_method(&env).expect("proposal accepted");

        // The receiver confirms over the channel — the path the gate must cover
        // (the operator `m_confirm` gate does not run here). A brand-new station
        // has no established members, so bootstrap grace lets any member confirm a
        // Tier-2 payment: the gate runs and allows rather than being bypassed.
        let confirmation = TransactionConfirmation {
            proposal_id: tx_id,
            confirmer: receiver_addr,
            confirmed_at: NOW + 10,
        };
        let env = envelope(
            &receiver,
            "submit_confirmation",
            serde_json::json!({ "signed_confirmation": record_hex(confirmation, &receiver) }),
        );
        let result = core
            .route_channel_method(&env)
            .expect("tier-2 confirm allowed in grace");
        assert_eq!(result["state"], "Confirmed");
    }

    #[test]
    fn marketplace_listing_reads_one_in_full_and_rejects_an_unknown_id() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Winter squash", None);
        publish(&mut core, &provider, &listing);

        let env = envelope(
            &provider,
            "marketplace_listing",
            serde_json::json!({ "listing_id": hex(&listing.id.to_bytes()) }),
        );
        let result = core.route_channel_method(&env).unwrap();
        assert_eq!(result["title"], "Winter squash");
        assert_eq!(result["description"], "Picked this week.");
        assert_eq!(result["community"], "blue_ridge_collective");
        assert_eq!(result["state"], "active");
        assert_eq!(result["oracle_tier"], 1);

        let env = envelope(
            &provider,
            "marketplace_listing",
            serde_json::json!({ "listing_id": hex(&[0u8; 32]) }),
        );
        let (code, _) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn expiry_sweep_closes_a_past_expiry_listing_and_drops_it_from_browse() {
        let mut core = test_core();
        let provider = Keypair::generate();
        // Expired at the core's clock: on the log, past its expiry, no close
        // record yet — the `Expired` state the sweep exists to convert.
        let listing = test_listing(&provider, "Last week's squash", Some(NOW - 10));
        append_to_log(&core, &provider, &listing);

        assert_eq!(core.do_expire_listings(), 1);

        // The close is on the log, station-signed, and says why.
        let station = core.wallet.address.public_key();
        let state = rrn_marketplace::lifecycle::compute_state(
            &AppendLog::new(&core.db),
            &listing.id,
            station,
            NOW,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            state,
            ListingState::Closed {
                reason: CloseReason::ExpirationReached,
                ..
            }
        ));

        // And browse no longer offers it.
        let env = envelope(&provider, "marketplace_search", serde_json::json!({}));
        let result = core.route_channel_method(&env).unwrap();
        assert!(result["listings"].as_array().unwrap().is_empty());

        // Nothing left to close: the sweep is idempotent.
        assert_eq!(core.do_expire_listings(), 0);
    }

    #[test]
    fn expiry_sweep_leaves_a_listing_that_is_still_on_offer() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Next week's squash", Some(NOW + 10_000));
        publish(&mut core, &provider, &listing);

        assert_eq!(core.do_expire_listings(), 0);
        let env = envelope(&provider, "marketplace_search", serde_json::json!({}));
        let result = core.route_channel_method(&env).unwrap();
        assert_eq!(result["listings"].as_array().unwrap().len(), 1);
    }

    // --- operator marketplace --------------------------------------

    /// A CLI-style call: the operator's socket, no envelope and no signer, since
    /// the station's own wallet is the identity every write here is signed by.
    fn call(core: &mut Core, method: &str, params: serde_json::Value) -> serde_json::Value {
        let req = rpc::Request {
            id: "1".into(),
            method: method.into(),
            params,
        };
        core.handle_call(&req).unwrap()
    }

    fn call_err(core: &mut Core, method: &str, params: serde_json::Value) -> rpc::RpcError {
        let req = rpc::Request {
            id: "1".into(),
            method: method.into(),
            params,
        };
        core.handle_call(&req).unwrap_err().into()
    }

    // --- headroom certificates (ADR-0021) ---------------------------

    #[test]
    fn cert_request_and_list_over_rpc() {
        let mut core = test_core(); // station wallet, default −2000 floor
        let station_addr = core.wallet.address.to_string();

        // Reserve a 10-Common (1000 centi) certificate for the station wallet.
        let issued = call(
            &mut core,
            "cert_request",
            serde_json::json!({ "cap_centi": 1_000 }),
        );
        assert_eq!(issued["cap_centi"], 1_000);
        let cert_id = issued["cert_id"].as_str().unwrap().to_string();

        // It lists as outstanding with the full remaining allowance.
        let list = call(
            &mut core,
            "cert_list",
            serde_json::json!({ "address": station_addr }),
        );
        let certs = list["certificates"].as_array().unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0]["cert_id"], cert_id);
        assert_eq!(certs[0]["remaining_centi"], 1_000);

        // The reservation shrank spendable headroom: a 1500 proposal — which would
        // fit under the −2000 floor on its own — is now refused (0 − 1000 − 1500 =
        // −2500 < −2000).
        let other = Address::from_public_key(Keypair::generate().public_key()).to_string();
        let err = call_err(
            &mut core,
            "propose",
            serde_json::json!({ "receiver": other, "amount_centi": 1_500 }),
        );
        assert!(
            err.message.to_lowercase().contains("floor"),
            "expected a debt-floor error, got: {}",
            err.message
        );
    }

    #[test]
    fn cert_request_above_the_max_cap_is_rejected_over_rpc() {
        let mut core = test_core(); // default cert_max_cap_centi = 1000
        let err = call_err(
            &mut core,
            "cert_request",
            serde_json::json!({ "cap_centi": 1_001 }),
        );
        assert!(
            err.message.contains("cap"),
            "expected a cap error, got: {}",
            err.message
        );
    }

    // --- member wallet channel arms: outbox_head + cert_request (ADR-0028) ---

    /// Frames a member-signed certificate request the way the wallet's channel
    /// client does: canonical payload bytes + signer + signature.
    fn framed_cert_request(member: &Keypair, cap_centi: i64, nonce: u64, now: i64) -> Vec<u8> {
        let req = rrn_ledger::escrow::CertificateRequest::new(
            Address::from_public_key(member.public_key()),
            cap_centi,
            nonce,
            now,
        );
        let signed = rrn_ledger::escrow::SignedCertificateRequest::sign(req, member);
        rpc_envelope::frame_signed_record(
            &to_canonical_bytes(signed.payload.clone()),
            &signed.signer,
            &signed.signature,
        )
    }

    #[test]
    fn outbox_head_reports_null_contiguous_and_gap_ahead() {
        let mut core = test_core();
        let member = Keypair::generate();

        // An author the station has never seen reads all-null.
        let env = envelope(&member, "outbox_head", serde_json::json!({}));
        let head = core.route_channel_method(&env).unwrap();
        assert!(head["position"].is_null());
        assert!(head["entry_hash"].is_null());
        assert!(head["contiguous_position"].is_null());

        // Admit a contiguous chain (positions 0 and 1): both heads equal 1.
        let receiver = Keypair::generate();
        let p0 = member_proposal(&member, &receiver, 100, 0, 900, 900 + 1_000_000);
        let e0 = outbox_entry(&member, 0, zero(), &p0, 900);
        let p1 = member_proposal(&member, &receiver, 100, 1, 900, 900 + 1_000_000);
        let e1 = outbox_entry(&member, 1, e0.payload.entry_hash(), &p1, 901);
        submit_bundle(&mut core, &[e0.clone(), e1.clone()], 1000);

        let head = core.route_channel_method(&env).unwrap();
        assert_eq!(head["position"], 1);
        assert_eq!(head["contiguous_position"], 1);
        assert_eq!(
            head["entry_hash"].as_str().unwrap(),
            hex(&e1.payload.entry_hash().to_bytes())
        );

        // Admit an entry ahead of a gap (position 3, with 2 absent): the highest
        // seen advances to 3 but the contiguous head stays at 1.
        let p3 = member_proposal(&member, &receiver, 100, 3, 900, 900 + 1_000_000);
        let e3 = outbox_entry(&member, 3, Hash::from_bytes([0x33u8; 32]), &p3, 903);
        submit_bundle(&mut core, std::slice::from_ref(&e3), 1001);

        let head = core.route_channel_method(&env).unwrap();
        assert_eq!(head["position"], 3);
        assert_eq!(head["contiguous_position"], 1);
        assert_eq!(
            head["entry_hash"].as_str().unwrap(),
            hex(&e3.payload.entry_hash().to_bytes())
        );
    }

    #[test]
    fn outbox_head_reports_station_role() {
        let member = Keypair::generate();
        let env = envelope(&member, "outbox_head", serde_json::json!({}));
        let mut writer = test_core();
        assert_eq!(
            writer.route_channel_method(&env).unwrap()["station_role"],
            "writer"
        );
        let mut replica = test_core().with_role(crate::config::StationRole::Replica);
        assert_eq!(
            replica.route_channel_method(&env).unwrap()["station_role"],
            "replica"
        );
    }

    #[test]
    fn cert_request_over_channel_issues_a_station_signed_certificate() {
        let mut core = test_core();
        let member = Keypair::generate();
        enroll(&core, &member);
        let now = core.clock.now();

        let frame = framed_cert_request(&member, 500, 0, now);
        let env = envelope(
            &member,
            "cert_request",
            serde_json::json!({ "signed_request": hex(&frame) }),
        );
        let result = core.route_channel_method(&env).unwrap();
        let cert_hex = result["certificate_hex"].as_str().unwrap();
        let cert =
            rrn_ledger::escrow::decode_certificate_envelope(&unhex(cert_hex).unwrap()).unwrap();

        // The certificate is signed by the station and reserves the member's cap.
        assert!(cert.verify().is_ok());
        assert_eq!(cert.signer.to_bytes(), core.station_pubkey().to_bytes());
        assert_eq!(cert.payload.cap_centi, 500);
        assert_eq!(
            cert.payload.member.to_string(),
            Address::from_public_key(member.public_key()).to_string()
        );
    }

    #[test]
    fn cert_request_over_channel_binds_the_signer() {
        let mut core = test_core();
        let member = Keypair::generate();
        let other = Keypair::generate();
        let now = core.clock.now();

        // A request signed by `other` but presented on `member`'s channel is
        // refused before the engine sees it.
        let frame = framed_cert_request(&other, 500, 0, now);
        let env = envelope(
            &member,
            "cert_request",
            serde_json::json!({ "signed_request": hex(&frame) }),
        );
        let (code, msg) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert!(msg.contains("not the authenticated member"), "{msg}");
    }

    #[test]
    fn cert_request_over_channel_refuses_over_the_max_cap() {
        let mut core = test_core(); // default cert_max_cap_centi = 1000
        let member = Keypair::generate();
        let now = core.clock.now();

        let frame = framed_cert_request(&member, 1_001, 0, now);
        let env = envelope(
            &member,
            "cert_request",
            serde_json::json!({ "signed_request": hex(&frame) }),
        );
        let (_, msg) = wire(core.route_channel_method(&env).unwrap_err());
        assert!(msg.contains("cap"), "expected a cap error, got: {msg}");
    }

    #[test]
    fn replica_serves_outbox_head_but_refuses_cert_request() {
        let mut core = test_core().with_role(crate::config::StationRole::Replica);
        let member = Keypair::generate();

        // The read works on a replica (it reads empty).
        let env = envelope(&member, "outbox_head", serde_json::json!({}));
        let head = core.route_channel_method(&env).unwrap();
        assert!(head["position"].is_null());

        // The write is refused with the typed READ_REPLICA code, before params.
        let env = envelope(&member, "cert_request", serde_json::json!({}));
        let (code, _) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::READ_REPLICA);
    }

    // --- signed_record: the bytes a member signs over ---------------------

    /// Appends a member-signed transaction proposal and a governance proposal
    /// straight onto the log, returning their content ids.
    fn seed_signed_records(core: &Core, member: &Keypair) -> (Hash, Hash) {
        let mut log = AppendLog::new(&core.db);
        let receiver = Keypair::generate();
        let tx = member_proposal(member, &receiver, -500, 0, NOW, NOW + 86_400);
        let tx_id = tx.payload.id.0;
        log.append(tx, NOW).unwrap();
        let gov = Proposal::new(
            Address::from_public_key(member.public_key()),
            "Tool library hours".into(),
            "Open the tool library on Saturdays.".into(),
            ProposalKind::Statute,
            NOW,
        )
        .unwrap();
        let gov_id = gov.proposal_id.0;
        log.append(SignedPayload::sign(gov, member), NOW).unwrap();
        (tx_id, gov_id)
    }

    #[test]
    fn signed_record_returns_bytes_that_hash_to_the_id() {
        let mut core = test_core();
        let member = Keypair::generate();
        let (tx_id, gov_id) = seed_signed_records(&core, &member);
        for (id, kind) in [(tx_id, "rrn.tx.proposal"), (gov_id, "rrn.gov.proposal")] {
            let env = envelope(
                &member,
                "signed_record",
                serde_json::json!({ "id": hex(&id.to_bytes()) }),
            );
            let r = core.route_channel_method(&env).unwrap();
            assert_eq!(r["kind"], kind);
            let body = unhex(r["body_hex"].as_str().unwrap()).unwrap();
            assert_eq!(
                Hash::of(&body),
                id,
                "the body is the content-addressed bytes"
            );
            let signer = PublicKey::from_bytes(
                unhex(r["signer_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
            let sig = rrn_crypto::keypair::Signature::from_bytes(
                unhex(r["signature_hex"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(signer, member.public_key());
            assert!(signer.verify(&body, &sig).is_ok());
            assert!(r["seq"].as_u64().unwrap() >= 1);
        }
        // The transaction proposal opens with the ledger helper a wallet uses.
        let env = envelope(
            &member,
            "signed_record",
            serde_json::json!({ "id": hex(&tx_id.to_bytes()) }),
        );
        let r = core.route_channel_method(&env).unwrap();
        let body = unhex(r["body_hex"].as_str().unwrap()).unwrap();
        let entry = AppendLog::new(&core.db)
            .get(r["seq"].as_u64().unwrap())
            .unwrap()
            .unwrap();
        let opened = rrn_ledger::transaction::open_signed_proposal(
            &entry.payload.signer,
            &entry.payload.signature,
            &body,
            &TransactionId(tx_id),
        )
        .unwrap();
        assert_eq!(opened.payload.amount_centi, -500);
    }

    #[test]
    fn signed_record_refuses_other_kinds_and_unknown_ids_alike() {
        let mut core = test_core();
        let member = Keypair::generate();
        let receiver = Keypair::generate();
        // A confirmation on the log: a real id, of a kind this read does not serve.
        let p = member_proposal(&receiver, &member, 100, 0, NOW, NOW + 86_400);
        let c = member_confirmation(&member, &p, NOW);
        let c_id = c.payload_hash();
        AppendLog::new(&core.db).append(c, NOW).unwrap();

        let ask = |core: &mut Core, id: &str| {
            let env = envelope(&member, "signed_record", serde_json::json!({ "id": id }));
            wire(core.route_channel_method(&env).unwrap_err())
        };
        let other_kind = ask(&mut core, &hex(&c_id.to_bytes()));
        let unknown = ask(&mut core, &hex(&[0x42u8; 32]));
        assert_eq!(
            other_kind, unknown,
            "the two refusals are indistinguishable"
        );
        assert_eq!(
            unknown,
            (
                rpc::INVALID_PARAMS,
                "no servable record with that id".to_string()
            )
        );
        // Nothing was written by the reads.
        assert_eq!(AppendLog::new(&core.db).tail().unwrap().unwrap().seq, 1);
    }

    #[test]
    fn signed_record_serves_an_equivocation_record_signed_by_the_station() {
        let mut core = test_core();
        let (station, f2, f3) = (
            core.station_keypair(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let (alice, _bob, case_id) = overspend_case(&mut core, &[&station, &f2, &f3]);
        let env = envelope(&f2, "signed_record", serde_json::json!({ "id": case_id }));
        let r = core.route_channel_method(&env).unwrap();
        assert_eq!(r["kind"], "rrn.credit.equivocation");
        let body = unhex(r["body_hex"].as_str().unwrap()).unwrap();
        assert_eq!(hex(&Hash::of(&body).to_bytes()), case_id);
        assert_eq!(
            r["signer_hex"],
            hex(&core.station_pubkey().to_bytes()),
            "the station signs equivocation records"
        );
        let record: EquivocationRecord = from_canonical_bytes(&body).unwrap();
        assert_eq!(record.member, Address::from_public_key(alice.public_key()));
    }

    #[test]
    fn replica_serves_signed_record() {
        let mut core = test_core().with_role(crate::config::StationRole::Replica);
        let member = Keypair::generate();
        let (tx_id, _) = seed_signed_records(&core, &member);
        let env = envelope(
            &member,
            "signed_record",
            serde_json::json!({ "id": hex(&tx_id.to_bytes()) }),
        );
        let r = core.route_channel_method(&env).unwrap();
        assert_eq!(r["kind"], "rrn.tx.proposal");
        assert!(channel_method_is_replica_safe("signed_record"));
    }

    fn ask(
        core: &mut Core,
        who: &Keypair,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value, Refusal> {
        core.route_channel_method(&envelope(who, method, params))
    }

    fn wall_clock(core: &mut Core) -> i64 {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        core.clock.set(now);
        now
    }

    fn half_point_below(score: f64) -> f64 {
        (score * 2.0).floor() / 2.0
    }

    #[test]
    fn a_member_reads_only_their_own_money() {
        let mut core = test_core();
        let station = core.station_keypair();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        rrn_reputation::testutil::settle_trade(&core.db, &station, &alice, &bob, 0, NOW);
        let alices = serde_json::json!({ "address": addr_of(&alice).to_string() });
        let stations = serde_json::json!({ "address": core.wallet.address.to_string() });

        for method in ["balance", "transactions", "next_nonce"] {
            let refusal = ask(&mut core, &bob, method, alices.clone())
                .expect_err("another member's money is refused");
            assert_eq!(refusal.code(), rpc::INVALID_PARAMS, "{method}");
            assert_eq!(
                refusal.reason().map(|r| r.slug()),
                Some("station.own_ledger_only"),
                "{method}"
            );

            let named = ask(&mut core, &alice, method, alices.clone()).unwrap();
            assert_ne!(
                call(&mut core, method, stations.clone()),
                named,
                "{method}: an answer for the station wallet is told from Alice's"
            );
            for params in [
                serde_json::json!({}),
                serde_json::json!({ "address": null }),
            ] {
                let unnamed = ask(&mut core, &alice, method, params).unwrap();
                assert_eq!(unnamed, named, "{method} with no address");
            }
            assert_eq!(
                call(&mut core, method, alices.clone()),
                named,
                "the operator reads any member's {method}"
            );
        }
    }

    #[test]
    fn a_money_read_takes_nothing_but_an_object_naming_an_address() {
        let mut core = test_core();
        let member = Keypair::generate();
        let other = addr_of(&Keypair::generate()).to_string();

        for method in ["balance", "transactions", "next_nonce"] {
            for params in [
                serde_json::json!([other]),
                serde_json::json!(null),
                serde_json::json!({ "address": 7 }),
                serde_json::json!({ "address": "" }),
            ] {
                let refusal = ask(&mut core, &member, method, params.clone())
                    .expect_err("not a readable request");
                assert_eq!(refusal.code(), rpc::INVALID_PARAMS, "{method} {params}");
            }
        }
    }

    #[test]
    fn signed_record_keeps_a_disputed_payment_from_a_stranger() {
        let mut core = test_core();
        let station = core.station_keypair();
        let (alice, bob, carol) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let proposal = member_proposal(&alice, &bob, 100, 0, NOW, NOW + 86_400);
        let tx_id = proposal.payload.id;
        AppendLog::new(&core.db)
            .append(proposal.clone(), NOW)
            .unwrap();
        let read = |core: &mut Core, who: &Keypair, id: String| {
            ask(core, who, "signed_record", serde_json::json!({ "id": id }))
                .map(|r| r["kind"].clone())
                .map_err(wire)
        };
        let id = hex(&tx_id.to_bytes());
        let served = Ok(serde_json::json!("rrn.tx.proposal"));

        let unknown = read(&mut core, &carol, hex(&[0x42; 32]));
        assert_eq!(
            read(&mut core, &carol, id.clone()),
            unknown,
            "a third member is told no more than about an unknown id"
        );
        assert_eq!(read(&mut core, &alice, id.clone()), served);
        assert_eq!(read(&mut core, &bob, id.clone()), served);

        let mut engine = Engine::new(&core.db, station.clone());
        engine
            .submit_confirmation(member_confirmation(&bob, &proposal, NOW), NOW)
            .unwrap();
        let dispute = DisputeRecord {
            proposal_id: tx_id,
            raiser: addr_of(&alice),
            reason: "never delivered".into(),
            evidence_hash: None,
            opened_at: NOW,
        };
        engine
            .raise_dispute(SignedDispute::sign(dispute, &alice), &core.settlement, NOW)
            .unwrap();

        assert_eq!(
            read(&mut core, &carol, id),
            unknown,
            "a dispute opens the payment to those with a part in it, not to everyone"
        );
    }

    struct Contested {
        payer: Keypair,
        seller: Keypair,
        tx: TransactionId,
        jurors: Vec<Keypair>,
        uncalled: Vec<Keypair>,
        outsider: Keypair,
    }

    fn framed<T: Clone + Into<dcbor::CBOR>>(signed: &SignedPayload<T>) -> String {
        hex(&rpc_envelope::frame_signed_record(
            &to_canonical_bytes(signed.payload.clone()),
            &signed.signer,
            &signed.signature,
        ))
    }

    fn signed_verdict_hex(juror: &Keypair, tx: TransactionId, uphold: bool) -> String {
        let verdict = JurorVerdict {
            proposal_id: tx,
            juror: addr_of(juror),
            uphold,
            cast_at: NOW,
        };
        framed(&SignedVerdict::sign(verdict, juror))
    }

    fn signed_response_hex(responder: &Keypair, tx: TransactionId) -> String {
        let response = DisputeResponse {
            proposal_id: tx,
            responder: addr_of(responder),
            statement: "it was left on the porch".into(),
            evidence_hash: None,
            responded_at: NOW,
        };
        framed(&SignedDisputeResponse::sign(response, responder))
    }

    fn signed_appeal_hex(initiator: &Keypair, tx: TransactionId) -> String {
        let record = EscalationRecord {
            proposal_id: tx,
            initiator: addr_of(initiator),
            reason: EscalationReason::Appeal,
            opened_at: NOW,
        };
        framed(&SignedEscalation::sign(record, initiator))
    }

    fn signed_escalation_ballot_hex(voter: &Keypair, tx: TransactionId) -> String {
        let ballot = EscalationBallot {
            proposal_id: tx,
            voter: addr_of(voter),
            uphold: true,
            cast_at: NOW,
        };
        framed(&SignedEscalationBallot::sign(ballot, voter))
    }

    fn five_founders(core: &mut Core) -> Vec<Keypair> {
        let founders: Vec<Keypair> = (0..5).map(|_| Keypair::generate()).collect();
        let secrets: Vec<String> = founders
            .iter()
            .map(|k| hex(&k.secret_key().to_bytes()))
            .collect();
        call(
            core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
        );
        founders
    }

    fn called_in(panel: &serde_json::Value, members: Vec<Keypair>) -> (Vec<Keypair>, Vec<Keypair>) {
        let named: Vec<&str> = panel
            .as_array()
            .unwrap()
            .iter()
            .map(|seat| seat["juror"].as_str().unwrap())
            .collect();
        members
            .into_iter()
            .partition(|m| named.contains(&addr_of(m).to_string().as_str()))
    }

    fn contested(core: &mut Core) -> Contested {
        let founders = five_founders(core);
        let (payer, seller) = (Keypair::generate(), Keypair::generate());
        enroll(core, &payer);
        enroll(core, &seller);
        let proposal = member_proposal(&payer, &seller, 100, 0, NOW, NOW + 86_400);
        let tx = proposal.payload.id;
        AppendLog::new(&core.db)
            .append(proposal.clone(), NOW)
            .unwrap();
        let mut engine = Engine::new(&core.db, core.station_keypair());
        engine
            .submit_confirmation(member_confirmation(&seller, &proposal, NOW), NOW)
            .unwrap();
        let dispute = DisputeRecord {
            proposal_id: tx,
            raiser: addr_of(&payer),
            reason: "never delivered".into(),
            evidence_hash: None,
            opened_at: NOW,
        };
        engine
            .raise_dispute(SignedDispute::sign(dispute, &payer), &core.settlement, NOW)
            .unwrap();
        ask(
            core,
            &seller,
            "submit_dispute_response",
            serde_json::json!({ "signed_response": signed_response_hex(&seller, tx) }),
        )
        .unwrap();
        let detail = call(
            core,
            "dispute",
            serde_json::json!({ "tx_id": tx.0.to_string() }),
        );
        let (jurors, uncalled) = called_in(&detail["panel"], founders);
        assert_eq!((jurors.len(), uncalled.len()), (3, 2));
        Contested {
            payer,
            seller,
            tx,
            jurors,
            uncalled,
            outsider: Keypair::generate(),
        }
    }

    fn rule_over_channel(core: &mut Core, juror: &Keypair, tx: TransactionId, uphold: bool) {
        ask(
            core,
            juror,
            "submit_verdict",
            serde_json::json!({ "signed_verdict": signed_verdict_hex(juror, tx, uphold) }),
        )
        .unwrap();
    }

    fn read_dispute(
        core: &mut Core,
        who: &Keypair,
        tx: TransactionId,
    ) -> Result<serde_json::Value, Refusal> {
        ask(
            core,
            who,
            "dispute",
            serde_json::json!({ "tx_id": tx.0.to_string() }),
        )
    }

    fn said(refusal: Refusal, id: TransactionId) -> (i32, String, Option<&'static str>) {
        (
            refusal.code(),
            refusal.message().replace(&id.0.to_string(), "<id>"),
            refusal.reason().map(|r| r.slug()),
        )
    }

    fn assert_no_dispute(core: &mut Core, who: &Keypair, tx: TransactionId) {
        let unknown = TransactionId(Hash::of(b"no such payment"));
        let theirs = read_dispute(core, who, tx).expect_err("no part in this dispute");
        let none = read_dispute(core, who, unknown).expect_err("an unknown id");
        assert_eq!(said(theirs, tx), said(none, unknown));
    }

    #[test]
    fn a_member_with_no_part_in_a_dispute_hears_only_what_an_unknown_id_says() {
        let mut core = test_core();
        let case = contested(&mut core);
        let unknown = TransactionId(Hash::of(b"no such payment"));

        for who in [&case.outsider, &case.uncalled[0]] {
            assert_no_dispute(&mut core, who, case.tx);

            let mut answers =
                |tx: TransactionId| {
                    let confirmation = TransactionConfirmation {
                        proposal_id: tx,
                        confirmer: addr_of(who),
                        confirmed_at: NOW,
                    };
                    let dispute = DisputeRecord {
                        proposal_id: tx,
                        raiser: addr_of(who),
                        reason: "mine".into(),
                        evidence_hash: None,
                        opened_at: NOW,
                    };
                    [
                    ("signed_record", serde_json::json!({ "id": tx.0.to_string() })),
                    (
                        "submit_verdict",
                        serde_json::json!({ "signed_verdict": signed_verdict_hex(who, tx, true) }),
                    ),
                    (
                        "submit_dispute_response",
                        serde_json::json!({ "signed_response": signed_response_hex(who, tx) }),
                    ),
                    (
                        "submit_escalation",
                        serde_json::json!({ "signed_escalation": signed_appeal_hex(who, tx) }),
                    ),
                    (
                        "submit_escalation_ballot",
                        serde_json::json!({
                            "signed_ballot": signed_escalation_ballot_hex(who, tx)
                        }),
                    ),
                    (
                        "submit_dispute",
                        serde_json::json!({
                            "signed_dispute": framed(&SignedDispute::sign(dispute, who))
                        }),
                    ),
                    (
                        "submit_confirmation",
                        serde_json::json!({
                            "signed_confirmation":
                                framed(&SignedConfirmation::sign(confirmation, who))
                        }),
                    ),
                ]
                .map(|(method, params)| {
                    let refusal = ask(&mut core, who, method, params).expect_err(method);
                    (method, said(refusal, tx))
                })
                };

            assert_eq!(answers(case.tx), answers(unknown));
        }

        let refusal = ask(&mut core, &case.payer, "disputes", serde_json::json!({}))
            .expect_err("no member lists disputes");
        assert_eq!(refusal.code(), rpc::METHOD_NOT_FOUND);
        assert_eq!(
            call(&mut core, "disputes", serde_json::json!({}))["disputes"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }

    #[derive(Debug, PartialEq)]
    struct Count {
        uphold: u64,
        reject: u64,
        awaiting: u64,
        votes_hidden: bool,
    }

    fn shown(core: &mut Core, who: &Keypair, tx: TransactionId) -> (Vec<(String, String)>, Count) {
        let detail = read_dispute(core, who, tx).unwrap();
        let seats = detail["panel"]
            .as_array()
            .unwrap()
            .iter()
            .map(|seat| {
                let field = |name: &str| seat[name].as_str().unwrap().to_string();
                (field("juror"), field("verdict"))
            })
            .collect();
        let tally = &detail["tally"];
        let count = |name: &str| tally[name].as_u64().unwrap();
        let shown = Count {
            uphold: count("uphold"),
            reject: count("reject"),
            awaiting: count("awaiting"),
            votes_hidden: tally["votes_hidden"].as_bool().unwrap(),
        };
        (seats, shown)
    }

    fn own_seat(juror: &Keypair, verdict: &str) -> Vec<(String, String)> {
        vec![(addr_of(juror).to_string(), verdict.to_string())]
    }

    #[test]
    fn while_the_jury_is_out_nobody_sees_how_another_ruled() {
        let mut core = test_core();
        let case = contested(&mut core);
        rule_over_channel(&mut core, &case.jurors[0], case.tx, true);
        let hidden = || Count {
            uphold: 0,
            reject: 0,
            awaiting: 0,
            votes_hidden: true,
        };

        assert_eq!(
            shown(&mut core, &case.jurors[0], case.tx),
            (own_seat(&case.jurors[0], "uphold"), hidden()),
            "a juror reads their own ruling back"
        );
        assert_eq!(
            shown(&mut core, &case.jurors[1], case.tx),
            (own_seat(&case.jurors[1], "awaiting"), hidden())
        );
        for party in [&case.payer, &case.seller] {
            assert_eq!(shown(&mut core, party, case.tx), (vec![], hidden()));
        }

        let operator = call(
            &mut core,
            "dispute",
            serde_json::json!({ "tx_id": case.tx.0.to_string() }),
        );
        assert_eq!(operator["panel"].as_array().unwrap().len(), 3);
        assert_eq!(operator["tally"]["uphold"], 1);
    }

    #[test]
    fn once_the_jury_has_ruled_the_count_is_shown_and_no_juror_is_named() {
        let mut core = test_core();
        let case = contested(&mut core);
        rule_over_channel(&mut core, &case.jurors[0], case.tx, true);
        rule_over_channel(&mut core, &case.jurors[1], case.tx, true);
        let count = || Count {
            uphold: 2,
            reject: 0,
            awaiting: 1,
            votes_hidden: false,
        };

        for party in [&case.payer, &case.seller] {
            assert_eq!(shown(&mut core, party, case.tx), (vec![], count()));
            let detail = read_dispute(&mut core, party, case.tx).unwrap();
            assert_eq!(detail["resolution"], "awaiting_appeal");
            for juror in &case.jurors {
                assert!(!detail.to_string().contains(&addr_of(juror).to_string()));
            }
        }
        assert_eq!(
            shown(&mut core, &case.jurors[2], case.tx),
            (own_seat(&case.jurors[2], "awaiting"), count())
        );
    }

    #[test]
    fn a_voter_sees_a_dispute_only_while_the_community_vote_is_open() {
        let mut core = test_core();
        let case = contested(&mut core);
        let voter = &case.uncalled[0];
        rule_over_channel(&mut core, &case.jurors[0], case.tx, false);
        rule_over_channel(&mut core, &case.jurors[1], case.tx, false);
        assert_no_dispute(&mut core, voter, case.tx);

        ask(
            &mut core,
            &case.payer,
            "submit_escalation",
            serde_json::json!({ "signed_escalation": signed_appeal_hex(&case.payer, case.tx) }),
        )
        .unwrap();
        let appealed = Count {
            uphold: 0,
            reject: 2,
            awaiting: 1,
            votes_hidden: false,
        };
        assert_eq!(shown(&mut core, voter, case.tx), (vec![], appealed));
        assert_no_dispute(&mut core, &case.outsider, case.tx);
        let ballot = serde_json::json!({
            "signed_ballot": signed_escalation_ballot_hex(voter, case.tx)
        });
        ask(&mut core, voter, "submit_escalation_ballot", ballot).unwrap();
        read_dispute(&mut core, voter, case.tx).expect("having voted, the vote is still theirs");

        core.clock
            .advance(rrn_dispute::DEFAULT_ESCALATION_WINDOW_SECONDS + 1);
        assert_no_dispute(&mut core, voter, case.tx);
        read_dispute(&mut core, &case.jurors[0], case.tx).expect("a juror keeps the case");
    }

    #[test]
    fn a_dispute_carries_each_sides_statement_with_its_signature() {
        let mut core = test_core();
        let case = contested(&mut core);
        let payment = serde_json::json!({ "id": case.tx.0.to_string() });
        let record = ask(&mut core, &case.jurors[0], "signed_record", payment).unwrap();
        assert_eq!(
            record["kind"], "rrn.tx.proposal",
            "a juror checks the payment"
        );
        let detail = read_dispute(&mut core, &case.jurors[0], case.tx).unwrap();
        let statements = detail["statements"].as_array().expect("statements");

        let authors: Vec<PublicKey> = statements
            .iter()
            .map(|s| {
                let bytes = |name: &str| unhex(s[name].as_str().unwrap()).unwrap();
                let signer =
                    PublicKey::from_bytes(bytes("signer_hex").try_into().unwrap()).unwrap();
                let signature = rrn_crypto::keypair::Signature::from_bytes(
                    bytes("signature_hex").try_into().unwrap(),
                )
                .unwrap();
                signer
                    .verify(&bytes("body_hex"), &signature)
                    .expect("signed by its author");
                signer
            })
            .collect();
        assert_eq!(
            authors,
            [case.payer.public_key(), case.seller.public_key()],
            "the raiser's grievance, then the answer"
        );
    }

    /// A bundle answers `known` for a record the log holds. A ruling is short
    /// enough to guess, so only its own signer's copy may be answered that way.
    #[test]
    fn a_bundle_cannot_test_a_guess_of_how_a_juror_ruled() {
        let mut core = test_core();
        let case = contested(&mut core);
        rule_over_channel(&mut core, &case.jurors[0], case.tx, true);

        let guess = |uphold| {
            let verdict = JurorVerdict {
                proposal_id: case.tx,
                juror: addr_of(&case.jurors[0]),
                uphold,
                cast_at: NOW,
            };
            SignedVerdict::sign(verdict, &case.payer)
        };
        let right = outbox_entry(&case.payer, 0, zero(), &guess(true), NOW);
        let wrong = outbox_entry(
            &case.payer,
            1,
            right.payload.entry_hash(),
            &guess(false),
            NOW,
        );
        let bundle = serde_json::json!({ "bundle_hex": encode_bundle(&[right, wrong], NOW) });
        let reply = ask(&mut core, &case.payer, "bundle_submit", bundle).unwrap();
        let receipt = unhex(reply["receipt_hex"].as_str().unwrap()).unwrap();
        let outcomes = receipt::decode_signed(&receipt)
            .unwrap()
            .into_payload()
            .outcomes;
        assert_eq!(outcomes[0].disposition, outcomes[1].disposition);
    }

    #[test]
    fn a_stranger_confirming_a_large_pending_payment_hears_it_is_unknown() {
        let mut core = test_core();
        let now = wall_clock(&mut core);
        five_founders(&mut core);
        let (payer, payee, stranger) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        enroll(&core, &payer);
        let proposal = member_proposal(&payer, &payee, 1_500, 0, now, now + 86_400);
        AppendLog::new(&core.db)
            .append(proposal.clone(), now)
            .unwrap();
        // The community has left bootstrap grace, so a large confirmation needs
        // standing.
        let station = core.station_keypair();
        rrn_reputation::testutil::establish_members(&core.db, &station, 3, now);

        let mut answer = |tx: TransactionId| {
            let confirmation = TransactionConfirmation {
                proposal_id: tx,
                confirmer: addr_of(&stranger),
                confirmed_at: now,
            };
            let signed = framed(&SignedConfirmation::sign(confirmation, &stranger));
            let params = serde_json::json!({ "signed_confirmation": signed });
            let refusal = ask(&mut core, &stranger, "submit_confirmation", params)
                .expect_err("not their payment");
            said(refusal, tx)
        };
        assert_eq!(
            answer(proposal.payload.id),
            answer(TransactionId(Hash::of(b"no such payment")))
        );
    }

    struct Accused {
        alice: Keypair,
        bob: Keypair,
        case_id: String,
        jurors: Vec<Keypair>,
        uncalled: Vec<Keypair>,
    }

    fn overspend_before_five_founders(core: &mut Core) -> Accused {
        let founders: Vec<Keypair> = (0..5).map(|_| Keypair::generate()).collect();
        let (alice, bob, case_id) = overspend_case(core, &founders.iter().collect::<Vec<_>>());
        let panel = call(
            core,
            "equivocation_case",
            serde_json::json!({ "case_id": case_id }),
        )["panel"]
            .clone();
        let (jurors, uncalled) = called_in(&panel, founders);
        assert_eq!((jurors.len(), uncalled.len()), (3, 2));
        Accused {
            alice,
            bob,
            case_id,
            jurors,
            uncalled,
        }
    }

    #[test]
    fn equivocation_evidence_goes_only_to_those_with_a_part_in_the_case() {
        let mut core = test_core();
        let case = overspend_before_five_founders(&mut core);
        let record = |core: &mut Core, who: &Keypair, id: &str| {
            ask(core, who, "signed_record", serde_json::json!({ "id": id }))
                .map(|r| r["kind"].clone())
                .map_err(wire)
        };
        let served = Ok(serde_json::json!("rrn.credit.equivocation"));
        for who in [&case.alice, &case.bob, &case.jurors[0]] {
            assert_eq!(record(&mut core, who, &case.case_id), served);
        }
        for who in [&case.uncalled[0], &Keypair::generate()] {
            let unknown = record(&mut core, who, &hex(&[0x42; 32]));
            assert!(unknown.is_err());
            assert_eq!(record(&mut core, who, &case.case_id), unknown);
        }
    }

    #[test]
    fn every_member_reads_an_equivocation_case_and_only_their_own_seat() {
        let mut core = test_core();
        let case = overspend_before_five_founders(&mut core);
        let ballot = overturn_ballot_hex(&case.jurors[0], &case.case_id, 0);
        ask(
            &mut core,
            &case.jurors[0],
            "submit_equivocation_ballot",
            serde_json::json!({ "signed_ballot": ballot }),
        )
        .unwrap();
        let one = serde_json::json!({ "case_id": case.case_id });
        for who in [
            &case.uncalled[0],
            &case.alice,
            &case.bob,
            &case.jurors[0],
            &case.jurors[1],
        ] {
            let listed = ask(&mut core, who, "equivocation_cases", serde_json::json!({})).unwrap();
            let shown = ask(&mut core, who, "equivocation_case", one.clone()).unwrap();
            assert_eq!(listed["cases"][0], shown);
            assert_eq!(shown["subject"], addr_of(&case.alice).to_string());
            assert_eq!(shown["basis"], "cert_overspend");
            assert_eq!(shown["resolution"], "pending");
            assert_eq!(shown["votes_hidden"], true);
            let me = addr_of(who).to_string();
            for seat in shown["panel"].as_array().unwrap() {
                assert_eq!(seat["juror"], me.as_str(), "only the reader's own seat");
            }
        }
        let own = ask(&mut core, &case.jurors[0], "equivocation_case", one).unwrap();
        assert_eq!(own["panel"][0]["verdict"], "overturn");
    }

    #[test]
    fn a_replica_says_it_cannot_tell_who_may_see_a_case() {
        let mut core = test_core();
        let case = contested(&mut core);
        let mut core = core.with_role(crate::config::StationRole::Replica);
        let tx = serde_json::json!({ "tx_id": case.tx.0.to_string() });
        let record = serde_json::json!({ "id": case.tx.0.to_string() });
        let unknown = serde_json::json!({ "id": hex(&[0x42; 32]) });

        let reads = [
            (&case.payer, "dispute", tx.clone()),
            (&case.jurors[0], "dispute", tx),
            (&case.outsider, "signed_record", record.clone()),
            (&case.outsider, "signed_record", unknown),
            (&case.outsider, "equivocation_cases", serde_json::json!({})),
            (
                &case.outsider,
                "equivocation_case",
                serde_json::json!({ "case_id": hex(&[0x42; 32]) }),
            ),
        ];
        for (who, method, params) in reads {
            let refusal = ask(&mut core, who, method, params).expect_err(method);
            assert_eq!(refusal.code(), rpc::READ_REPLICA, "{method}");
        }
        assert!(
            ask(&mut core, &case.payer, "signed_record", record).is_ok(),
            "a party's own payment needs no membership"
        );
    }

    #[test]
    fn another_members_band_carries_a_rounded_score() {
        let mut core = test_core();
        let now = wall_clock(&mut core);
        let station = core.station_keypair();
        let member =
            rrn_reputation::testutil::establish_members(&core.db, &station, 3, now).remove(0);
        rrn_reputation::snapshot::refresh_snapshot(
            &core.db,
            &addr_of(&member),
            now,
            &station.public_key(),
        )
        .unwrap();
        let params = serde_json::json!({ "address": addr_of(&member).to_string() });

        let own = ask(&mut core, &member, "reputation_band", params.clone()).unwrap();
        let exact = own["composite"].as_f64().unwrap();
        let rounded = half_point_below(exact);
        assert_ne!(exact, rounded, "the fixture sits between two half points");
        assert_eq!(own["computed_at"], now);

        let theirs = ask(&mut core, &Keypair::generate(), "reputation_band", params).unwrap();
        assert_eq!(theirs["composite"].as_f64(), Some(rounded));
        assert_eq!(theirs["band"], own["band"]);
        assert_eq!(theirs["computed_at"], now - now % 3_600);
    }

    struct ScoredListing {
        provider: Keypair,
        listing: Listing,
        exact_composite: f64,
    }

    fn scored_listing(core: &mut Core) -> ScoredListing {
        let now = wall_clock(core);
        let station = core.station_keypair();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        for member in [&provider, &buyer] {
            rrn_reputation::testutil::enroll(
                &core.db,
                &station,
                &addr_of(member),
                EnrollmentBasis::Pairing,
                0,
            );
        }
        let traded = now - rrn_reputation::testutil::WEEK;
        rrn_reputation::testutil::settle_trade(&core.db, &station, &provider, &buyer, 0, traded);
        let exact = rrn_reputation::snapshot::refresh_snapshot(
            &core.db,
            &addr_of(&provider),
            now,
            &station.public_key(),
        )
        .unwrap()
        .composite();
        assert!(exact > 0.0 && exact < 0.5, "got {exact}");
        let listing = test_listing(&provider, "Eggs", None);
        publish(core, &provider, &listing);
        ScoredListing {
            provider,
            listing,
            exact_composite: f64::from(exact),
        }
    }

    /// A listing of `provider`'s that sorts before `other` where two results tie
    /// and the listing id decides.
    fn listing_winning_the_id_tie(provider: &Keypair, other: &Listing) -> Listing {
        (0..)
            .map(|n| test_listing(provider, &format!("Eggs {n}"), None))
            .find(|l| l.id < other.id)
            .unwrap()
    }

    #[test]
    fn listing_cards_carry_a_rounded_score_to_members_and_the_exact_one_to_the_operator() {
        let mut core = test_core();
        let ScoredListing {
            provider,
            listing,
            exact_composite: exact,
        } = scored_listing(&mut core);
        let id = serde_json::json!({ "listing_id": hex(&listing.id.to_bytes()) });
        let viewer = Keypair::generate();

        let browse = ask(
            &mut core,
            &viewer,
            "marketplace_search",
            serde_json::json!({}),
        )
        .unwrap();
        let detail = ask(&mut core, &viewer, "marketplace_listing", id.clone()).unwrap();
        assert_eq!(
            browse["listings"][0]["provider_composite"].as_f64(),
            Some(0.0)
        );
        assert_eq!(detail["provider_composite"].as_f64(), Some(0.0));

        let browse = call(&mut core, "marketplace_search", serde_json::json!({}));
        let detail = call(&mut core, "marketplace_listing", id);
        assert_eq!(
            browse["listings"][0]["provider_composite"].as_f64(),
            Some(exact)
        );
        assert_eq!(detail["provider_composite"].as_f64(), Some(exact));

        let mine = ask(
            &mut core,
            &provider,
            "marketplace_my_listings",
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(
            mine["listings"][0]["provider_composite"].as_f64(),
            Some(exact)
        );
    }

    #[test]
    fn a_members_search_filters_and_ranks_by_the_rounded_score() {
        let mut core = test_core();
        let ScoredListing {
            listing: scored,
            exact_composite: exact,
            ..
        } = scored_listing(&mut core);
        let unscored_provider = Keypair::generate();
        let unscored = listing_winning_the_id_tie(&unscored_provider, &scored);
        publish(&mut core, &unscored_provider, &unscored);
        let viewer = Keypair::generate();
        let ids = |reply: serde_json::Value| -> Vec<String> {
            reply["listings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|l| l["listing_id"].as_str().unwrap().to_string())
                .collect()
        };
        let (scored, unscored) = (hex(&scored.id.to_bytes()), hex(&unscored.id.to_bytes()));

        let all = ask(
            &mut core,
            &viewer,
            "marketplace_search",
            serde_json::json!({}),
        )
        .unwrap();
        assert_eq!(ids(all), [unscored.clone(), scored.clone()]);
        let floor = serde_json::json!({ "min_provider_reputation": exact });
        let filtered = ask(&mut core, &viewer, "marketplace_search", floor.clone()).unwrap();
        assert_eq!(ids(filtered), Vec::<String>::new());

        let all = call(&mut core, "marketplace_search", serde_json::json!({}));
        assert_eq!(ids(all), [scored.clone(), unscored]);
        let filtered = call(&mut core, "marketplace_search", floor);
        assert_eq!(ids(filtered), [scored]);
    }

    // --- DTN bundle ingest (ADR-0020) -------------------------------

    use rrn_protocol::bundle::{Bundle, EntryEnvelope};
    use rrn_protocol::outbox::{OutboxEntry, SignedOutboxEntry};

    fn zero() -> Hash {
        Hash::from_bytes([0u8; 32])
    }

    /// Wraps an already-signed application record as a signed outbox entry for
    /// `device` (author == outer signer, as `outbox::validate` requires).
    fn outbox_entry<T: Clone + Into<dcbor::CBOR>>(
        device: &Keypair,
        position: u64,
        prev: Hash,
        record: &SignedPayload<T>,
        authored_at: i64,
    ) -> SignedOutboxEntry {
        let entry = OutboxEntry::wrapping(
            Address::from_public_key(device.public_key()),
            position,
            prev,
            record,
            authored_at,
        );
        SignedPayload::sign(entry, device)
    }

    fn encode_bundle(entries: &[SignedOutboxEntry], assembled_at: i64) -> String {
        let envs: Vec<EntryEnvelope> = entries.iter().map(EntryEnvelope::from_signed).collect();
        hex(&Bundle::new(envs, assembled_at).encode())
    }

    /// Submits a bundle through the operator `bundle_submit` RPC and returns the
    /// decoded, signature-verified receipt.
    fn submit_bundle(
        core: &mut Core,
        entries: &[SignedOutboxEntry],
        assembled_at: i64,
    ) -> SignedReceipt {
        let result = call(
            core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": encode_bundle(entries, assembled_at) }),
        );
        let receipt_hex = result["receipt_hex"].as_str().unwrap();
        let signed = receipt::decode_signed(&unhex(receipt_hex).unwrap()).unwrap();
        assert!(signed.verify().is_ok(), "the station receipt must verify");
        signed
    }

    fn member_proposal(
        sender: &Keypair,
        receiver: &Keypair,
        amount: i64,
        nonce: u64,
        proposed_at: i64,
        expires_at: i64,
    ) -> SignedProposal {
        let p = TransactionProposal::new(
            Address::from_public_key(sender.public_key()),
            Address::from_public_key(receiver.public_key()),
            amount,
            None,
            nonce,
            proposed_at,
            expires_at,
        );
        SignedProposal::sign(p, sender)
    }

    fn member_confirmation(
        receiver: &Keypair,
        proposal: &SignedProposal,
        confirmed_at: i64,
    ) -> SignedConfirmation {
        let c = TransactionConfirmation {
            proposal_id: proposal.payload.id,
            confirmer: Address::from_public_key(receiver.public_key()),
            confirmed_at,
        };
        SignedConfirmation::sign(c, receiver)
    }

    // --- a carried refusal says why (ADR-0053) ---------------------------

    /// One record refused both ways: live, on its signer's channel, and carried.
    struct BothWays {
        /// The kind of record.
        kind: String,
        /// The reason code the live method answers with.
        live: Option<String>,
        /// The slug in the receipt.
        slug: &'static str,
        /// Whether presenting it again cannot change the answer.
        is_final: bool,
    }

    /// The next entry `device` signs, at a position of its own so that no two
    /// entries here share one.
    fn next_entry<T: Clone + Into<dcbor::CBOR>>(
        device: &Keypair,
        record: &SignedPayload<T>,
    ) -> SignedOutboxEntry {
        static POSITION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let position = POSITION.fetch_add(2, std::sync::atomic::Ordering::Relaxed);
        outbox_entry(device, position, zero(), record, 1000)
    }

    fn carried_outcome(core: &mut Core, entry: SignedOutboxEntry) -> Disposition {
        let now = core.clock.now();
        submit_bundle(core, &[entry], now).payload().outcomes[0].disposition
    }

    fn admit<T: Clone + Into<dcbor::CBOR>>(
        core: &mut Core,
        by: &Keypair,
        record: &SignedPayload<T>,
    ) {
        let disposition = carried_outcome(core, next_entry(by, record));
        assert!(
            matches!(disposition, Disposition::Admitted { .. }),
            "{disposition:?}"
        );
    }

    fn both_ways<T: Clone + Into<dcbor::CBOR>>(
        core: &mut Core,
        by: &Keypair,
        method: &str,
        param: &str,
        record: &SignedPayload<T>,
    ) -> BothWays {
        let frame = rpc_envelope::frame_signed_record(
            &to_canonical_bytes(record.payload.clone()),
            &record.signer,
            &record.signature,
        );
        let refusal = ask(core, by, method, serde_json::json!({ param: hex(&frame) }))
            .expect_err("the live method refuses it");
        let Disposition::Refused { reason } = carried_outcome(core, next_entry(by, record)) else {
            panic!("carried, it is refused too");
        };
        BothWays {
            kind: dtn_record_kind(&to_canonical_bytes(record.payload.clone())).unwrap(),
            live: refusal.reason().map(|r| r.slug().to_string()),
            slug: reason.as_slug(),
            is_final: reason.is_final(),
        }
    }

    /// Each slug the tests below drive, by the kind of record it answers.
    const LEDGER_NAMES: &[(&str, &str)] = &[
        (KIND_CONFIRMATION, "tx-confirmed"),
        (KIND_DISPUTE, "not-confirmed"),
        (KIND_DISPUTE, "text-too-long"),
        (KIND_DISPUTE, "dispute-closed"),
        (KIND_DISPUTE_RESPONSE, "not-disputed"),
        (KIND_DISPUTE_RESPONSE, "text-too-long"),
        (KIND_DISPUTE_RESPONSE, "already-answered"),
    ];
    const GOVERNANCE_NAMES: &[(&str, &str)] = &[
        (KIND_GOV_COSIGN, "not-a-cosigner"),
        (KIND_GOV_COSIGN, "already-cosigned"),
        (KIND_GOV_COSIGN, "cosign-closed"),
        (KIND_GOV_VOTE, "not-a-voter"),
        (KIND_GOV_VOTE, "already-voted"),
        (KIND_GOV_VOTE, "voting-closed"),
    ];

    fn pairs(names: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        names
            .iter()
            .map(|(kind, slug)| (kind.to_string(), slug.to_string()))
            .collect()
    }

    /// The receipt names the refusal by a slug that stands for the live code.
    #[track_caller]
    fn names_the_live_reason(
        told: BothWays,
        code: &str,
        slug: &str,
        is_final: bool,
    ) -> (String, String) {
        assert_eq!(told.live.as_deref(), Some(code), "live");
        assert_eq!((told.slug, told.is_final), (slug, is_final), "carried");
        assert_eq!(
            RefusalReason::from_slug(told.slug).and_then(|r| r.code()),
            Some(code)
        );
        (told.kind, told.slug.to_string())
    }

    fn slug_for_another(core: &mut Core, record_of: SignedOutboxEntry) -> &'static str {
        match carried_outcome(core, record_of) {
            Disposition::Refused { reason } => reason.as_slug(),
            other => panic!("{other:?}"),
        }
    }

    fn confirmation_at(receiver: &Keypair, of: &SignedProposal, at: i64) -> SignedConfirmation {
        member_confirmation(receiver, of, at)
    }

    fn dispute_by(raiser: &Keypair, of: &SignedProposal, reason: &str) -> SignedDispute {
        SignedPayload::sign(
            DisputeRecord {
                proposal_id: of.payload.id,
                raiser: Address::from_public_key(raiser.public_key()),
                reason: reason.into(),
                evidence_hash: None,
                opened_at: 1000,
            },
            raiser,
        )
    }

    fn response_by(who: &Keypair, to: &SignedProposal, statement: &str) -> SignedDisputeResponse {
        SignedPayload::sign(
            DisputeResponse {
                proposal_id: to.payload.id,
                responder: Address::from_public_key(who.public_key()),
                statement: statement.into(),
                evidence_hash: None,
                responded_at: 1000,
            },
            who,
        )
    }

    #[test]
    fn a_carried_payment_or_dispute_is_refused_with_the_live_reason() {
        let mut driven = BTreeSet::new();
        let mut core = test_core(); // clock = 1000
        let (alice, bob, courier) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        enroll(&core, &alice);
        enroll(&core, &bob);
        let mut number = 0;
        let mut payment = |core: &mut Core| {
            let p = member_proposal(&alice, &bob, 100, number, 900, 900 + 100_000_000);
            number += 1;
            admit(core, &alice, &p);
            p
        };

        let pending = payment(&mut core);
        let early = dispute_by(&bob, &pending, "never came");
        let told = both_ways(&mut core, &bob, "submit_dispute", "signed_dispute", &early);
        driven.insert(names_the_live_reason(
            told,
            "ledger.not_confirmed",
            "not-confirmed",
            false,
        ));

        let confirmed = payment(&mut core);
        admit(&mut core, &bob, &confirmation_at(&bob, &confirmed, 1000));
        let again = confirmation_at(&bob, &confirmed, 1001);
        let told = both_ways(
            &mut core,
            &bob,
            "submit_confirmation",
            "signed_confirmation",
            &again,
        );
        driven.insert(names_the_live_reason(
            told,
            "ledger.already_confirmed",
            "tx-confirmed",
            true,
        ));
        let long = dispute_by(&bob, &confirmed, &"x".repeat(3000));
        let told = both_ways(&mut core, &bob, "submit_dispute", "signed_dispute", &long);
        driven.insert(names_the_live_reason(
            told,
            "ledger.dispute_reason_too_long",
            "text-too-long",
            true,
        ));
        let long_answer = response_by(&bob, &confirmed, &"x".repeat(3000));
        let told = both_ways(
            &mut core,
            &bob,
            "submit_dispute_response",
            "signed_response",
            &long_answer,
        );
        driven.insert(names_the_live_reason(
            told,
            "ledger.dispute_reason_too_long",
            "text-too-long",
            true,
        ));
        let answer = response_by(&bob, &confirmed, "it did");
        let told = both_ways(
            &mut core,
            &bob,
            "submit_dispute_response",
            "signed_response",
            &answer,
        );
        driven.insert(names_the_live_reason(
            told,
            "ledger.not_disputed",
            "not-disputed",
            false,
        ));
        // Carried by somebody else, it is told what it was before.
        assert_eq!(
            slug_for_another(&mut core, next_entry(&courier, &answer)),
            "rejected"
        );
        assert_eq!(
            slug_for_another(&mut core, next_entry(&courier, &again)),
            "tx-closed"
        );

        let disputed = payment(&mut core);
        admit(&mut core, &bob, &confirmation_at(&bob, &disputed, 1000));
        admit(
            &mut core,
            &alice,
            &dispute_by(&alice, &disputed, "never came"),
        );
        admit(&mut core, &bob, &response_by(&bob, &disputed, "it did"));
        let second = response_by(&bob, &disputed, "it really did");
        let told = both_ways(
            &mut core,
            &bob,
            "submit_dispute_response",
            "signed_response",
            &second,
        );
        driven.insert(names_the_live_reason(
            told,
            "ledger.already_responded",
            "already-answered",
            true,
        ));

        let late = payment(&mut core);
        admit(&mut core, &bob, &confirmation_at(&bob, &late, 1000));
        core.clock.advance(3 * 86_400);
        let dispute = dispute_by(&bob, &late, "never came");
        let told = both_ways(
            &mut core,
            &bob,
            "submit_dispute",
            "signed_dispute",
            &dispute,
        );
        driven.insert(names_the_live_reason(
            told,
            "ledger.dispute_window_closed",
            "dispute-closed",
            false,
        ));
        assert_eq!(
            slug_for_another(&mut core, next_entry(&courier, &dispute)),
            "rejected"
        );
        assert_eq!(driven, pairs(LEDGER_NAMES));
    }

    #[test]
    fn a_carried_vote_or_cosign_is_refused_with_the_live_reason() {
        let mut driven = BTreeSet::new();
        let mut core = test_core(); // clock = 1000
        let founders: Vec<Keypair> = (0..5).map(|_| Keypair::generate()).collect();
        let (outsider, courier) = (Keypair::generate(), Keypair::generate());
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": founders
                    .iter()
                    .map(|f| hex(&f.secret_key().to_bytes()))
                    .collect::<Vec<_>>(),
            }),
        );
        let [author, second, third, fourth, fifth] = [0, 1, 2, 3, 4].map(|i| &founders[i]);
        let proposal = Proposal::new(
            addr_of(author),
            "Quiet hours".into(),
            "No power tools after 9pm.".into(),
            ProposalKind::Statute,
            900,
        )
        .unwrap();
        admit(
            &mut core,
            author,
            &SignedPayload::sign(proposal.clone(), author),
        );
        let cosign = |by: &Keypair, at: i64| {
            SignedPayload::sign(
                ProposalCosign {
                    proposal_id: proposal.proposal_id,
                    cosigner: addr_of(by),
                    cosigned_at: at,
                },
                by,
            )
        };
        let vote = |by: &Keypair, choice: VoteChoice| {
            SignedPayload::sign(
                Vote {
                    proposal_id: proposal.proposal_id,
                    voter: addr_of(by),
                    choice,
                    cast_at: 1000,
                },
                by,
            )
        };
        let (cosigning, voting) = ("governance_submit_cosign", "governance_submit_vote");

        let told = both_ways(
            &mut core,
            &outsider,
            cosigning,
            "signed_cosign",
            &cosign(&outsider, 1000),
        );
        driven.insert(names_the_live_reason(
            told,
            "governance.proposal.cosigner_not_established",
            "not-a-cosigner",
            true,
        ));
        admit(&mut core, second, &cosign(second, 1000));
        // The same member again, signed a second later: not the bytes on the log.
        let told = both_ways(
            &mut core,
            second,
            cosigning,
            "signed_cosign",
            &cosign(second, 1001),
        );
        driven.insert(names_the_live_reason(
            told,
            "governance.proposal.already_cosigned",
            "already-cosigned",
            true,
        ));

        // Two more, and it opens for voting.
        admit(&mut core, third, &cosign(third, 1000));
        admit(&mut core, fourth, &cosign(fourth, 1000));
        let told = both_ways(
            &mut core,
            &outsider,
            voting,
            "signed_vote",
            &vote(&outsider, VoteChoice::Yes),
        );
        driven.insert(names_the_live_reason(
            told,
            "governance.vote.voter_not_established",
            "not-a-voter",
            true,
        ));
        admit(&mut core, author, &vote(author, VoteChoice::Yes));
        let changed = vote(author, VoteChoice::No);
        let told = both_ways(&mut core, author, voting, "signed_vote", &changed);
        driven.insert(names_the_live_reason(
            told,
            "governance.vote.already_voted",
            "already-voted",
            true,
        ));
        assert_eq!(
            slug_for_another(&mut core, next_entry(&courier, &changed)),
            "rejected"
        );

        // Another member's co-signature, carried, is told what it was before.
        assert_eq!(
            slug_for_another(&mut core, next_entry(&courier, &cosign(second, 1002))),
            "rejected"
        );

        core.clock.advance(8 * 86_400);
        let told = both_ways(
            &mut core,
            second,
            voting,
            "signed_vote",
            &vote(second, VoteChoice::Yes),
        );
        driven.insert(names_the_live_reason(
            told,
            "governance.vote.outside_voting_window",
            "voting-closed",
            false,
        ));
        let told = both_ways(
            &mut core,
            fifth,
            cosigning,
            "signed_cosign",
            &cosign(fifth, 2000),
        );
        driven.insert(names_the_live_reason(
            told,
            "governance.proposal.window_closed",
            "cosign-closed",
            false,
        ));
        assert_eq!(driven, pairs(GOVERNANCE_NAMES));
    }

    /// A kind the station takes by courier either has its names driven above or
    /// is listed here as having none.
    #[test]
    fn every_carried_kind_says_what_it_names() {
        let nameless = [
            KIND_PROPOSAL,
            KIND_CERT_RETURN,
            KIND_CERT_REQUEST,
            KIND_SMS_BINDING,
            KIND_TRANSPORT_BINDING,
            KIND_GOV_PROPOSAL,
            KIND_EMERGENCY_DECLARATION,
            KIND_EMERGENCY_COSIGN,
            KIND_EMERGENCY_LAPSE,
        ];
        let named: BTreeSet<&str> = LEDGER_NAMES
            .iter()
            .chain(GOVERNANCE_NAMES)
            .map(|(kind, _)| *kind)
            .collect();
        assert!(nameless.iter().all(|kind| !named.contains(kind)));
        assert_eq!(
            named.into_iter().chain(nameless).collect::<BTreeSet<_>>(),
            CARRIED_KINDS.iter().copied().collect()
        );
    }

    #[test]
    fn a_proposal_carried_before_the_charter_is_tried_again() {
        let mut core = test_core();
        let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let proposal = Proposal::new(
            addr_of(&founders[0]),
            "Quiet hours".into(),
            "No power tools after 9pm.".into(),
            ProposalKind::Statute,
            900,
        )
        .unwrap();
        let entry = next_entry(&founders[0], &SignedPayload::sign(proposal, &founders[0]));

        let Disposition::Refused { reason } = carried_outcome(&mut core, entry.clone()) else {
            panic!("there is no charter to propose under");
        };
        assert_eq!((reason.as_slug(), reason.is_final()), ("rejected", false));

        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": founders
                    .iter()
                    .map(|f| hex(&f.secret_key().to_bytes()))
                    .collect::<Vec<_>>(),
            }),
        );
        let disposition = carried_outcome(&mut core, entry);
        assert!(
            matches!(disposition, Disposition::Admitted { .. }),
            "{disposition:?}"
        );
    }

    #[test]
    fn a_damaged_stored_receipt_does_not_hold_back_the_others() {
        let (mut core, dir) = core_on_disk();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let receipts: Vec<SignedReceipt> = (0..3)
            .map(|nonce| {
                let p = member_proposal(&alice, &bob, 100, nonce, 900, 900 + 100_000);
                submit_bundle(&mut core, &[next_entry(&alice, &p)], 1000)
            })
            .collect();
        // One is no receipt at all, and one no longer bears its signature.
        let mut forged = receipt::encode_signed(&receipts[1]);
        let signature = receipts[1].signature().to_bytes();
        let at = forged
            .windows(signature.len())
            .position(|w| w == signature)
            .expect("the envelope holds the signature");
        forged[at] ^= 1;
        for (whole, damaged) in [(&receipts[0], vec![0u8]), (&receipts[1], forged)] {
            let changed = rusqlite::Connection::open(dir.path().join("station.db"))
                .unwrap()
                .execute(
                    "UPDATE issued_receipts SET receipt_envelope = ?1 WHERE receipt_envelope = ?2",
                    [damaged, receipt::encode_signed(whole)],
                )
                .unwrap();
            assert_eq!(changed, 1);
        }

        let carried = call(
            &mut core,
            "receipts_fetch",
            serde_json::json!({ "authors": [] }),
        );
        assert_eq!(carried["answers"].as_array().unwrap().len(), 1);
        let own = ask(&mut core, &alice, "receipts_fetch", serde_json::json!({})).unwrap();
        assert_eq!(
            own["receipts_hex"],
            serde_json::json!([hex(&receipt::encode_signed(&receipts[2]))])
        );
        // Only what was handed over is confirmed.
        let pending = DtnStore::new(&core.db)
            .pending_receipts_for(&[alice.public_key().to_bytes()], None, 256)
            .unwrap();
        assert_eq!(pending.receipts.len(), 2);
    }

    // --- standing accrual (ADR-0038 Part B) --------------------------

    fn kaddr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    #[test]
    fn a_self_payment_over_dtn_is_rejected() {
        let mut core = test_core();
        let alice = Keypair::generate();
        enroll(&core, &alice);
        let p = member_proposal(&alice, &alice, 100, 0, 900, 900 + 1_000_000);
        let receipt = submit_bundle(&mut core, &[outbox_entry(&alice, 0, zero(), &p, 900)], 1000);
        assert_eq!(
            receipt.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::Rejected
            }
        );
        assert!(tx_state(&core, &p.payload.id).is_none());
    }

    /// The October 2026 audit's manufactured-standing reproduction, with every
    /// key enrolled — the strongest case. Self-sends are refused at the door; the same
    /// records forced onto the log past every door and settled earn nothing; and
    /// one member's vouches for three keys leave grace in force.
    #[test]
    fn manufactured_standing_does_not_end_grace() {
        let mut core = test_core();
        let station_pk = core.station_pubkey();
        let m = Keypair::generate();
        let sybils: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let everyone: Vec<&Keypair> = std::iter::once(&m).chain(sybils.iter()).collect();
        for k in &everyone {
            enroll(&core, k);
        }

        // Each identity pays itself 0.01 ten times and confirms, all in a bundle.
        let mut records = Vec::new();
        for k in &everyone {
            let mut entries = Vec::new();
            let mut prev = zero();
            for nonce in 0..10u64 {
                let p = member_proposal(k, k, 1, nonce, 900, 900 + 1_000_000);
                let pe = outbox_entry(k, 2 * nonce, prev, &p, 900);
                prev = pe.payload.entry_hash();
                let c = member_confirmation(k, &p, 950);
                let ce = outbox_entry(k, 2 * nonce + 1, prev, &c, 950);
                prev = ce.payload.entry_hash();
                entries.push(pe);
                entries.push(ce);
                records.push((p, c));
            }
            let receipt = submit_bundle(&mut core, &entries, 1000);
            for (i, outcome) in receipt.payload().outcomes.iter().enumerate() {
                let reason = if i % 2 == 0 {
                    RefusalReason::Rejected
                } else {
                    RefusalReason::NotProposed
                };
                assert_eq!(outcome.disposition, Disposition::Refused { reason });
            }
        }

        // The same records, appended past every door, then settled.
        {
            let mut log = AppendLog::new(&core.db);
            for (p, c) in &records {
                log.append(p.clone(), 1000).unwrap();
                log.append(c.clone(), 1000).unwrap();
            }
        }
        core.clock.set(1_000 + 2 * 86_400);
        assert_eq!(
            core.do_sweep(),
            records.len(),
            "the forced self-sends settle"
        );
        let now = core.clock.now();
        let ctx =
            rrn_reputation::context::ScoringContext::unbounded(&core.db, &station_pk).unwrap();
        for k in &everyone {
            assert_eq!(ctx.score_raw(&kaddr(k), now).composite(), 0.0);
        }

        // M vouches for the three keys (each an eligible attestation for M, and
        // nothing more: M is not anchored, so its vouches anchor no one).
        for s in &sybils {
            let v = create_vouch_at(&m, &kaddr(s), VOUCH_COMMUNITY, "ok", now);
            append_vouch(&mut AppendLog::new(&core.db), v, now).unwrap();
        }
        assert!(
            rrn_reputation::staking::established_members(&core.db, now, &station_pk)
                .unwrap()
                .is_empty()
        );
        assert!(rrn_reputation::staking::in_grace(&core.db, now, &station_pk).unwrap());
    }

    #[test]
    fn a_resent_vouch_is_answered_and_recorded_once() {
        let mut core = test_core();
        let voucher = Keypair::generate();
        let subject = kaddr(&Keypair::generate());
        let issued_at = core.clock.now();
        let v = create_vouch_at(&voucher, &subject, VOUCH_COMMUNITY, "known", issued_at);
        let frame = rpc_envelope::frame_signed_record(
            &to_canonical_bytes(v.payload.clone()),
            &v.signer,
            &v.signature,
        );
        let env = envelope(
            &voucher,
            "submit_vouch",
            serde_json::json!({ "signed_vouch": hex(&frame) }),
        );

        let first = core.route_channel_method(&env).unwrap();
        let tail = core.tail_seq();
        core.clock.advance(CLOCK_SKEW_TOLERANCE_SECS + 60);
        let resent = core.route_channel_method(&env).unwrap();

        assert_eq!(resent["vouch_id"], first["vouch_id"]);
        assert_eq!(core.tail_seq(), tail);
    }

    #[test]
    fn a_vouch_with_a_stale_issued_at_is_refused() {
        let mut core = test_core();
        let now = core.clock.now();
        let voucher = Keypair::generate();
        let subject = kaddr(&Keypair::generate());
        let submit = |core: &mut Core, issued_at: i64| {
            let v = create_vouch_at(&voucher, &subject, VOUCH_COMMUNITY, "known", issued_at);
            let frame = rpc_envelope::frame_signed_record(
                &to_canonical_bytes(v.payload.clone()),
                &v.signer,
                &v.signature,
            );
            let params = serde_json::json!({ "signed_vouch": hex(&frame) });
            let env = RequestEnvelope {
                v: rpc_envelope::ENVELOPE_V2,
                method: "submit_vouch".into(),
                params: params.to_string(),
                signer: voucher.public_key(),
                recipient: voucher.public_key(),
                nonce: 1,
                timestamp: now,
            };
            core.route_channel_method(&env)
        };

        // Channel: past or future beyond the tolerance is refused, and nothing
        // is written; within it, admitted.
        let tail = core.tail_seq();
        for stale in [
            now - CLOCK_SKEW_TOLERANCE_SECS - 1,
            now + CLOCK_SKEW_TOLERANCE_SECS + 1,
        ] {
            let (code, message) = wire(submit(&mut core, stale).unwrap_err());
            assert_eq!(code, rpc::INVALID_PARAMS);
            assert_eq!(message, VOUCH_ISSUED_AT_REFUSAL);
        }
        assert_eq!(core.tail_seq(), tail);
        for fresh in [
            now - CLOCK_SKEW_TOLERANCE_SECS,
            now + CLOCK_SKEW_TOLERANCE_SECS,
        ] {
            assert!(submit(&mut core, fresh).is_ok());
        }

        // Operator: the vouch is stamped with the station's own clock (here far
        // from the system clock), so it is within the bound and admitted.
        call(
            &mut core,
            "vouch",
            serde_json::json!({ "subject": subject.to_string(), "statement": "known" }),
        );
        let entry = AppendLog::new(&core.db).tail().unwrap().unwrap();
        let vouch: SignedVouch = SignedPayload {
            payload: rrn_crypto::serialize::from_canonical_bytes(&entry.payload.bytes).unwrap(),
            signer: entry.payload.signer,
            signature: entry.payload.signature,
        };
        assert_eq!(vouch.payload.issued_at, now);
    }

    fn tx_state(core: &Core, id: &TransactionId) -> Option<TransactionState> {
        rrn_ledger::state::LedgerSnapshot::derive(&AppendLog::new(&core.db), &core.station_pubkey())
            .unwrap()
            .get(id)
            .cloned()
    }

    /// End-to-end via DTN only: two members sign a proposal and confirmation
    /// offline, the station admits both from a single ingested bundle, and the
    /// transaction settles a full window after **ingest** — never after the
    /// (earlier) claimed `confirmed_at`. Proves the admission-clock
    /// integration: no live submission RPC is used.
    #[test]
    fn dtn_happy_path_admits_and_settles_from_admission() {
        let mut core = test_core(); // clock = 1000
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);

        // Signed offline: proposed/confirmed well before ingest (testimony only).
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let confirmation = member_confirmation(&bob, &proposal, 950);
        let entries = [
            outbox_entry(&alice, 0, zero(), &proposal, 900),
            outbox_entry(&bob, 0, zero(), &confirmation, 950),
        ];

        let receipt = submit_bundle(&mut core, &entries, 1000);
        assert!(matches!(
            receipt.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));
        assert!(matches!(
            receipt.payload().outcomes[1].disposition,
            Disposition::Admitted { .. }
        ));
        assert_eq!(receipt.payload().received_at, 1000);

        // The transaction is Confirmed purely from the DTN path.
        assert!(matches!(
            tx_state(&core, &proposal.payload.id),
            Some(TransactionState::Confirmed { .. })
        ));

        // Window (Tier 1: 86_400s) runs from admission (1000), NOT from the
        // claimed confirmed_at (950). Past confirmed_at+window but before
        // admission+window, it must still be unsettled.
        core.clock.advance(950 + 86_400 + 10 - 1000); // clock = 87_360
        core.do_sweep();
        assert!(
            matches!(
                tx_state(&core, &proposal.payload.id),
                Some(TransactionState::Confirmed { .. })
            ),
            "settling from confirmed_at would be premature — window anchors on admission"
        );

        // Past admission+window: it settles and the balances move.
        core.clock.advance(1000 + 86_400 + 10 - 87_360); // clock = 87_410
        core.do_sweep();
        assert!(matches!(
            tx_state(&core, &proposal.payload.id),
            Some(TransactionState::Settled { .. })
        ));
        let alice_addr = Address::from_public_key(alice.public_key());
        let bob_addr = Address::from_public_key(bob.public_key());
        assert_eq!(
            balance_of(&core.db, &alice_addr, &core.station_pubkey()).unwrap(),
            -300
        );
        assert_eq!(
            balance_of(&core.db, &bob_addr, &core.station_pubkey()).unwrap(),
            300
        );
    }

    /// End-to-end via DTN only: the `rrn.gov.*` kinds ride a bundle.
    /// A founder signs a statute proposal and a ballot offline; the station
    /// admits each from an ingested bundle through `admit_gov_proposal` /
    /// `admit_gov_vote` — no live governance RPC — writing the station-signed window
    /// attestation on admission. The window and the counted ballot both anchor on
    /// admission, so the statute carries.
    #[test]
    fn dtn_governance_proposal_and_vote_route_end_to_end() {
        let mut core = test_core(); // clock = 1000
                                    // A phone-held founder: signs governance records offline, submits over DTN.
                                    // Sole founder ⇒ bootstrap grace lets it publish and carry a statute alone
                                    // (ADR-0015), so no co-signers are needed to drive the end-to-end path.
        let founder = Keypair::generate();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": [hex(&founder.secret_key().to_bytes())],
            }),
        );

        // Authored offline at 900 (testimony); the window will anchor on *admission*.
        let proposal = Proposal::new(
            Address::from_public_key(founder.public_key()),
            "Quiet hours in the workshop".into(),
            "No power tools after 9pm.".into(),
            ProposalKind::Statute,
            900,
        )
        .unwrap();
        let signed_proposal = SignedPayload::sign(proposal.clone(), &founder);
        let e_prop = outbox_entry(&founder, 0, zero(), &signed_proposal, 900);

        let receipt = submit_bundle(&mut core, std::slice::from_ref(&e_prop), 1000);
        assert!(
            matches!(
                receipt.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ),
            "the DTN-carried proposal is admitted through admit_gov_proposal"
        );

        // It rode DTN onto queryable governance state, published under grace, and its
        // window anchored on admission (1000), not the authored-at 900.
        let listed = call(&mut core, "governance_proposals", serde_json::json!({}));
        let rows = listed["proposals"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["proposal_id"], proposal.proposal_id.to_string());
        assert_eq!(rows[0]["published"], true);
        assert_eq!(
            rows[0]["voting_ends_at"].as_i64().unwrap(),
            1000 + 7 * 86_400,
            "the window runs from admission, not the authored-at timestamp"
        );

        // The founder votes Yes offline; a second bundle carries the ballot, chained
        // at outbox position 1. Admit it within the admission-anchored window.
        core.clock.advance(3600); // clock = 4600, still inside the window
        let ballot = Vote {
            proposal_id: proposal.proposal_id,
            voter: Address::from_public_key(founder.public_key()),
            choice: VoteChoice::Yes,
            cast_at: 4600,
        };
        let signed_vote = SignedPayload::sign(ballot, &founder);
        let e_vote = outbox_entry(&founder, 1, e_prop.payload.entry_hash(), &signed_vote, 4600);
        let assembled_at = core.clock.now();
        let vote_receipt = submit_bundle(&mut core, &[e_vote], assembled_at);
        assert!(
            matches!(
                vote_receipt.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ),
            "the DTN-carried ballot is admitted through admit_gov_vote"
        );

        // Past the close, the statute has carried on the strength of the DTN ballot.
        core.clock.advance(7 * 86_400); // clock = 4600 + 7d, past voting_ends_at
        let detail = call(
            &mut core,
            "governance_proposal",
            serde_json::json!({ "proposal_id": proposal.proposal_id.to_string() }),
        );
        assert_eq!(detail["tally"]["yes"], 1);
        assert_eq!(detail["tally"]["outcome"], "passed");
    }

    /// Emergency governance end-to-end via DTN only (ADR-0023):
    /// a founder declares an emergency offline and submits it in a bundle; the
    /// station admits it through `admit_emergency_declaration`, writing the
    /// `emergency_activated` attestation on the crossing (a sole founder is its own
    /// two-thirds). A DTN-carried Emergency proposal then rides the *compressed*
    /// 24 h window, and a DTN-carried ballot inside that window carries it. Same
    /// admission-anchored behaviour as the live RPC path.
    #[test]
    fn dtn_emergency_declaration_and_measure_route_end_to_end() {
        let mut core = test_core(); // clock = 1000
        let founder = Keypair::generate();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": [hex(&founder.secret_key().to_bytes())],
            }),
        );

        // The founder declares an emergency offline; N=1 grace ⇒ the declaration's
        // own signature crosses the two-thirds bar, so admitting it activates.
        let decl = EmergencyDeclaration {
            community_id: "commons".into(),
            author: Address::from_public_key(founder.public_key()),
            reason: "storm".into(),
            scope: "flood".into(),
            duration_secs: 72 * 3600,
            stated_renewal_index: 0,
            previous_declaration_hash: None,
            created_at: 900,
        };
        let signed_decl = SignedPayload::sign(decl.clone(), &founder);
        let e_decl = outbox_entry(&founder, 0, zero(), &signed_decl, 900);
        let receipt = submit_bundle(&mut core, std::slice::from_ref(&e_decl), 1000);
        assert!(
            matches!(
                receipt.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ),
            "the DTN-carried declaration is admitted through admit_emergency_declaration"
        );

        // The station wrote the activation attestation on admission: the emergency
        // is live, surfaced over the status RPC. (The activation boundary is strict —
        // a record admitted *after* the activation instant is governed, §5 — so read
        // status a tick later, as an operator would.)
        core.clock.advance(1); // clock = 1001
        let status = call(
            &mut core,
            "governance_emergency_status",
            serde_json::json!({}),
        );
        assert!(status["active"].is_object(), "an emergency is active");
        assert_eq!(status["active"]["scheduled_expiry"], 1000 + 72 * 3600);

        // A DTN-carried Emergency proposal now rides the compressed 24 h window.
        core.clock.advance(999); // clock = 2000, inside the emergency span
        let measure = Proposal::new(
            Address::from_public_key(founder.public_key()),
            "Authorize fuel run".into(),
            "Buy diesel.".into(),
            ProposalKind::Emergency {
                expires_at: 2000 + 3600,
            },
            1500,
        )
        .unwrap();
        let signed_measure = SignedPayload::sign(measure.clone(), &founder);
        let e_measure = outbox_entry(
            &founder,
            1,
            e_decl.payload.entry_hash(),
            &signed_measure,
            2000,
        );
        let now = core.clock.now();
        let m_receipt = submit_bundle(&mut core, std::slice::from_ref(&e_measure), now);
        assert!(matches!(
            m_receipt.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));
        let detail = call(
            &mut core,
            "governance_proposal",
            serde_json::json!({ "proposal_id": measure.proposal_id.to_string() }),
        );
        assert_eq!(
            detail["voting_ends_at"].as_i64().unwrap(),
            2000 + 24 * 3600,
            "the DTN-carried emergency measure rides the compressed 24 h window"
        );

        // A DTN-carried ballot inside the compressed window carries the measure.
        core.clock.advance(60); // clock = 2060, well inside the 24 h window
        let ballot = Vote {
            proposal_id: measure.proposal_id,
            voter: Address::from_public_key(founder.public_key()),
            choice: VoteChoice::Yes,
            cast_at: 2060,
        };
        let signed_vote = SignedPayload::sign(ballot, &founder);
        let e_vote = outbox_entry(
            &founder,
            2,
            e_measure.payload.entry_hash(),
            &signed_vote,
            2060,
        );
        let now = core.clock.now();
        let v_receipt = submit_bundle(&mut core, std::slice::from_ref(&e_vote), now);
        assert!(matches!(
            v_receipt.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));

        // Past the compressed close, the emergency measure has carried, and the
        // derived report attributes it to the emergency that governed it.
        core.clock.advance(24 * 3600); // past voting_ends_at
        let detail = call(
            &mut core,
            "governance_proposal",
            serde_json::json!({ "proposal_id": measure.proposal_id.to_string() }),
        );
        assert_eq!(detail["tally"]["outcome"], "passed");
        let report = call(
            &mut core,
            "governance_emergency_report",
            serde_json::json!({}),
        );
        let acts = report["activations"].as_array().unwrap();
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0]["measures"].as_array().unwrap().len(), 1);
        assert_eq!(
            acts[0]["measures"][0]["proposal_id"],
            measure.proposal_id.to_string()
        );
    }

    /// ADR-0027 D3 over DTN: a co-signature toward a declaration that has expired
    /// past its TTL comes back on the receipt with the typed `DeclarationExpired`
    /// reason, not a generic `rejected`, so the offline co-signer learns why.
    #[test]
    fn dtn_cosign_toward_an_expired_declaration_is_refused_with_a_typed_reason() {
        let mut core = test_core(); // clock = 1000
        let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": founders
                    .iter()
                    .map(|k| hex(&k.secret_key().to_bytes()))
                    .collect::<Vec<_>>(),
            }),
        );

        // founder0 declares; with three founders the bar is two, so the lone
        // declaration does not activate — it sits part-signed, anchored at ~1000.
        let decl = EmergencyDeclaration {
            community_id: "commons".into(),
            author: Address::from_public_key(founders[0].public_key()),
            reason: "storm".into(),
            scope: "flood".into(),
            duration_secs: 72 * 3600,
            stated_renewal_index: 0,
            previous_declaration_hash: None,
            created_at: 900,
        };
        let signed_decl = SignedPayload::sign(decl.clone(), &founders[0]);
        let e_decl = outbox_entry(&founders[0], 0, zero(), &signed_decl, 900);
        let receipt = submit_bundle(&mut core, std::slice::from_ref(&e_decl), 1000);
        assert!(matches!(
            receipt.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));

        // Past the 7-day declaration TTL, a crossing co-signature is dead weight:
        // the front door refuses it and the DTN reply carries the typed reason.
        core.clock.advance(7 * 86_400 + 1); // now = 1000 + TTL + 1
        let now = core.clock.now();
        let cosign = EmergencyCosign {
            declaration_hash: decl.hash(),
            signer: Address::from_public_key(founders[1].public_key()),
        };
        let signed_cosign = SignedPayload::sign(cosign, &founders[1]);
        let e_cosign = outbox_entry(&founders[1], 0, zero(), &signed_cosign, now);
        let c_receipt = submit_bundle(&mut core, std::slice::from_ref(&e_cosign), now);
        assert_eq!(
            c_receipt.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::DeclarationExpired
            },
            "a co-sign toward an expired declaration returns the typed DTN reason"
        );
    }

    /// Issues a headroom certificate for `member` through the engine (the live,
    /// connected path a member uses before going offline), returning its content
    /// id. The DTN cert-backed spends below then draw against it.
    fn issue_cert_for(
        core: &Core,
        member: &Keypair,
        cap_centi: i64,
        now: i64,
    ) -> rrn_ledger::escrow::CertId {
        let nonce = rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey(),
        )
        .unwrap()
        .next_nonce(&member.public_key().to_bytes());
        let req = rrn_ledger::escrow::CertificateRequest::new(
            Address::from_public_key(member.public_key()),
            cap_centi,
            nonce,
            now,
        );
        let mut engine =
            Engine::new(&core.db, core.station_keypair()).with_credit_config(core.credit);
        engine
            .submit_certificate_request(SignedPayload::sign(req, member), now)
            .unwrap()
            .payload
            .cert_id
    }

    /// A cert-backed spend from `sender` drawing `amount` against `cert`.
    fn cert_backed_proposal(
        sender: &Keypair,
        receiver: &Keypair,
        amount: i64,
        cert: rrn_ledger::escrow::CertId,
        nonce: u64,
        proposed_at: i64,
        expires_at: i64,
    ) -> SignedProposal {
        let p = TransactionProposal::new(
            Address::from_public_key(sender.public_key()),
            Address::from_public_key(receiver.public_key()),
            amount,
            None,
            nonce,
            proposed_at,
            expires_at,
        )
        .with_certificate(cert);
        SignedProposal::sign(p, sender)
    }

    fn consumed_of(core: &Core, cert: &rrn_ledger::escrow::CertId) -> i64 {
        rrn_ledger::state::LedgerSnapshot::derive(&AppendLog::new(&core.db), &core.station_pubkey())
            .unwrap()
            .certificate(cert)
            .unwrap()
            .consumed_centi
    }

    /// The ticket's §4 acceptance: an offline-signed cert-backed proposal and its
    /// confirmation admit from a bundle even though the sender has **no floor
    /// headroom left** — the escrow reserved at issuance honors the spend — and
    /// the amount is consumed from the certificate.
    #[test]
    fn dtn_cert_backed_spend_is_admitted_with_no_floor_headroom() {
        let mut core = test_core(); // clock 1000, floor -2000, cert cap max 1000
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);

        // Alice reserves a 1000 certificate (nonce 0) while connected, then a
        // plain 1000 debit (nonce 1) takes her committed position to the -2000
        // floor: zero online headroom remains.
        let cert = issue_cert_for(&core, &alice, 1_000, 1000);
        {
            let mut engine =
                Engine::new(&core.db, core.station_keypair()).with_credit_config(core.credit);
            engine
                .submit_proposal(
                    member_proposal(&alice, &bob, 1_000, 1, 1000, 1_001_000),
                    1000,
                )
                .unwrap();
            // Any further *plain* debit now breaches the floor…
            let over = member_proposal(&alice, &bob, 1, 2, 1000, 1_001_000);
            assert!(matches!(
                engine.submit_proposal(over, 1000),
                Err(rrn_ledger::Error::DebtFloorExceeded { .. })
            ));
        }

        // …but a cert-backed 300 spend (nonce 2), signed offline, admits over DTN
        // together with bob's confirmation — the escrow is honored.
        let spend = cert_backed_proposal(&alice, &bob, 300, cert, 2, 900, 901_000);
        let confirmation = member_confirmation(&bob, &spend, 950);
        let receipt = submit_bundle(
            &mut core,
            &[
                outbox_entry(&alice, 0, zero(), &spend, 900),
                outbox_entry(&bob, 0, zero(), &confirmation, 950),
            ],
            1000,
        );
        assert!(
            matches!(
                receipt.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ),
            "the escrow honors the spend though no floor headroom remains"
        );
        assert!(matches!(
            receipt.payload().outcomes[1].disposition,
            Disposition::Admitted { .. }
        ));
        assert_eq!(consumed_of(&core, &cert), 300);
    }

    #[test]
    fn a_breach_proof_keeps_the_largest_admitted_spends_until_the_sum_passes_the_bound() {
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        let cert = rrn_ledger::escrow::CertId(Hash::of(b"cert"));
        let admitted: Vec<_> = [50, 200, 100, 30]
            .into_iter()
            .enumerate()
            .map(|(n, amount)| cert_backed_proposal(&alice, &bob, amount, cert, n as u64, 0, 1))
            .collect();
        let amounts = |proof: Vec<SignedProposal>| -> Vec<i64> {
            proof.iter().map(|p| p.payload.amount_centi).collect()
        };
        assert_eq!(
            amounts(minimal_breach_proof(admitted.clone(), 100, 300, 16)),
            vec![200, 100]
        );
        assert_eq!(
            amounts(minimal_breach_proof(admitted, 100, 300, 1)),
            vec![200]
        );
    }

    #[test]
    fn a_refused_spend_past_the_bound_alone_still_carries_an_admitted_spend() {
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        let cert = rrn_ledger::escrow::CertId(Hash::of(b"cert"));
        let admitted = vec![
            cert_backed_proposal(&alice, &bob, 50, cert, 0, 0, 1),
            cert_backed_proposal(&alice, &bob, 100, cert, 1, 0, 1),
        ];
        let proof = minimal_breach_proof(admitted, 600, 500, 16);
        assert_eq!(proof.len(), 1);
        assert_eq!(proof[0].payload.amount_centi, 100);
    }

    #[test]
    fn dtn_routes_cert_return_and_refuses_overspend_and_request() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);

        let cert = issue_cert_for(&core, &alice, 500, 1000); // alice nonce 0

        // Alice's offline outbox chain: a 300 spend (admits, consumes 300), a
        // second 300 spend (overspent — 600 > cap 500), then a return.
        let spend0 = cert_backed_proposal(&alice, &bob, 300, cert, 1, 900, 901_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, 900);
        let spend1 = cert_backed_proposal(&alice, &bob, 300, cert, 2, 900, 901_000);
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &spend1, 901);
        let ret = SignedPayload::sign(
            rrn_ledger::escrow::CertificateReturn {
                member: Address::from_public_key(alice.public_key()),
                cert_id: cert,
                returned_at: 902,
                spent_centi: None,
            },
            &alice,
        );
        let e2 = outbox_entry(&alice, 2, e1.payload.entry_hash(), &ret, 902);

        let receipt = submit_bundle(&mut core, &[e0, e1, e2], 1000);
        let d: Vec<_> = receipt
            .payload()
            .outcomes
            .iter()
            .map(|o| o.disposition)
            .collect();
        assert!(matches!(d[0], Disposition::Admitted { .. }), "first spend");
        assert!(
            matches!(
                d[1],
                Disposition::Refused {
                    reason: RefusalReason::CertOverspent
                }
            ),
            "overspend refused with the cert-overspent slug"
        );
        assert!(matches!(d[2], Disposition::Admitted { .. }), "return");

        // The return took effect: the certificate is no longer outstanding.
        assert!(rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey()
        )
        .unwrap()
        .outstanding_certs_of(&Address::from_public_key(alice.public_key()))
        .is_empty());

        // A certificate *request* cannot ride a store-and-forward bundle.
        let req = SignedPayload::sign(
            rrn_ledger::escrow::CertificateRequest::new(
                Address::from_public_key(bob.public_key()),
                100,
                0,
                900,
            ),
            &bob,
        );
        let receipt2 = submit_bundle(&mut core, &[outbox_entry(&bob, 0, zero(), &req, 900)], 1100);
        assert!(matches!(
            receipt2.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::UnroutableKind
            }
        ));
    }

    /// Every equivocation record on the log, in content order.
    fn equivocations(core: &Core) -> Vec<rrn_ledger::escrow::SignedEquivocationRecord> {
        rrn_ledger::state::LedgerSnapshot::derive(&AppendLog::new(&core.db), &core.station_pubkey())
            .unwrap()
            .equivocations()
            .cloned()
            .collect()
    }

    /// A cert overspend carried by DTN appends exactly one station-signed
    /// equivocation record (ADR-0021 §5): the receipt reports `[admitted,
    /// refused/cert-overspent]`, the record's evidence self-verifies, the
    /// stranded receiver can see it, and re-presenting the refused spend appends
    /// no second record.
    #[test]
    fn dtn_overspend_records_exactly_one_equivocation() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000); // alice nonce 0

        // 300 admits (consumes 300); 201 overspends (501 > cap 500) → refused.
        let spend0 = cert_backed_proposal(&alice, &bob, 300, cert, 1, 900, 901_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, 900);
        let spend1 = cert_backed_proposal(&alice, &bob, 201, cert, 2, 900, 901_000);
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &spend1, 901);
        let receipt = submit_bundle(&mut core, &[e0, e1], 1000);
        let d: Vec<_> = receipt
            .payload()
            .outcomes
            .iter()
            .map(|o| o.disposition)
            .collect();
        assert!(matches!(d[0], Disposition::Admitted { .. }));
        assert!(matches!(
            d[1],
            Disposition::Refused {
                reason: RefusalReason::CertOverspent
            }
        ));

        // Exactly one equivocation record; basis cert-overspend; it names alice;
        // its evidence verifies against the certificate's cap.
        let snap = rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey(),
        )
        .unwrap();
        let recs: Vec<_> = snap.equivocations().collect();
        assert_eq!(recs.len(), 1, "one record for the overspend");
        let rec = &recs[0].payload;
        assert_eq!(
            rec.basis,
            rrn_ledger::escrow::EquivocationBasis::CertOverspend
        );
        assert_eq!(rec.member, Address::from_public_key(alice.public_key()));
        assert!(recs[0].verify().is_ok(), "station signed the record");
        let cap = snap
            .certificate(&cert)
            .unwrap()
            .certificate
            .payload
            .cap_centi;
        assert!(
            rec.verify_evidence(Some(cap)),
            "evidence proves the overspend"
        );

        // The stranded receiver can see the proof behind their refused spend.
        assert_eq!(snap.equivocations_for_cert(&cert).count(), 1);

        // Re-present the refused spend as a fresh outbox entry (a new
        // presentation, so not idempotent-served): it is refused again, and no
        // second equivocation record is appended.
        let e1_again = outbox_entry(&alice, 2, zero(), &spend1, 902);
        let receipt2 = submit_bundle(&mut core, &[e1_again], 1100);
        assert!(matches!(
            receipt2.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertOverspent
            }
        ));
        assert_eq!(
            equivocations(&core).len(),
            1,
            "a repeated overspend appends no second record"
        );
    }

    /// A used position is no reason to refuse a record or to record anything:
    /// each is judged on its own (ADR-0052).
    #[test]
    fn dtn_records_at_a_used_position_are_judged_on_their_own() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let mut at_position_zero = |amount, nonce, now| {
            let proposal = member_proposal(&alice, &bob, amount, nonce, 900, 900 + 1_000_000);
            let entry = outbox_entry(&alice, 0, zero(), &proposal, now);
            let receipt = submit_bundle(&mut core, &[entry], now);
            receipt.payload().outcomes[0].disposition
        };

        let first = at_position_zero(100, 0, 1000);
        let same_number = at_position_zero(200, 0, 1001);
        let next_number = at_position_zero(300, 1, 1002);

        assert!(matches!(first, Disposition::Admitted { .. }));
        assert_eq!(
            same_number,
            Disposition::Refused {
                reason: RefusalReason::NonceGap
            }
        );
        assert!(matches!(next_number, Disposition::Admitted { .. }));
        assert!(equivocations(&core).is_empty());
        let author = alice.public_key().to_bytes();
        assert_eq!(DtnStore::new(&core.db).fork_at(&author, 0).unwrap(), None);
    }

    /// A certificate overspend carried at a used position is recorded as what
    /// it is.
    #[test]
    fn dtn_overspend_at_a_used_position_is_recorded_as_cert_overspend() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000); // alice nonce 0

        let spend0 = cert_backed_proposal(&alice, &bob, 300, cert, 1, 900, 901_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, 900);
        let spend1 = cert_backed_proposal(&alice, &bob, 201, cert, 2, 900, 901_000);
        let e1 = outbox_entry(&alice, 0, zero(), &spend1, 901);
        let receipt = submit_bundle(&mut core, &[e0, e1], 1000);

        assert_eq!(
            receipt.payload().outcomes[1].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertOverspent
            }
        );
        let recs = equivocations(&core);
        assert_eq!(recs.len(), 1);
        assert_eq!(
            recs[0].payload.basis,
            rrn_ledger::escrow::EquivocationBasis::CertOverspend
        );
    }

    /// A log written before ADR-0052 may hold an outbox-fork record against a
    /// member.
    #[test]
    fn a_retired_outbox_fork_record_convicts_nobody() {
        let json: serde_json::Value = serde_json::from_str(include_str!(
            "../../rrn-ledger/tests/fixtures/retired_outbox_fork.json"
        ))
        .unwrap();
        let bytes = unhex(json["canonical_hex"].as_str().unwrap()).unwrap();
        let seed = Hash::of(b"rrn-equiv-fixture:v1:member:").to_bytes();
        let member = Keypair::from_secret(rrn_crypto::keypair::SecretKey::from_bytes(seed));
        assert_eq!(
            json["member_pubkey"],
            hex(&member.public_key().to_bytes()),
            "the member the retired record names"
        );
        // The record is dated 1_700_100_000, and one dated after the instant
        // scored counts for nothing, so score later than that.
        let (vouched_at, recorded, scored) = (1_700_000_000, 1_700_100_000, 1_700_200_000);
        let mut core = test_core();
        enroll(&core, &member);
        let vouched = Keypair::generate();
        enroll(&core, &vouched);
        let subject = addr_of(&vouched);
        AppendLog::new(&core.db)
            .append(
                rrn_identity::vouch::create_vouch_at(
                    &member,
                    &subject,
                    "c",
                    "knows them",
                    vouched_at,
                ),
                vouched_at,
            )
            .unwrap();
        let standing = |core: &Core| {
            ScoringContext::unbounded(&core.db, &core.station_pubkey())
                .unwrap()
                .score_raw(&addr_of(&member), scored)
                .attestation_accuracy
        };
        let before = standing(&core);
        assert!(before > 0.0);

        let station = core.station_keypair();
        AppendLog::new(&core.db)
            .append_raw(
                rrn_storage::log::StoredPayload {
                    signature: station.sign(&bytes),
                    signer: station.public_key(),
                    bytes,
                },
                recorded,
            )
            .unwrap()
            .expect("the record is on the log");

        assert!(equivocations(&core).is_empty());
        let cases = call(&mut core, "equivocation_cases", serde_json::json!({}));
        assert_eq!(cases["cases"], serde_json::json!([]));
        assert_eq!(standing(&core), before);
        issue_cert_for(&core, &member, 100, scored);
    }

    /// An overspend whose *refused* half alone exceeds the cap is still a
    /// double-commitment when a prior spend was admitted — the record carries the
    /// prior spend, so the proof verifies.
    #[test]
    fn dtn_overspend_with_refused_half_over_cap_still_records() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000); // alice nonce 0

        let spend0 = cert_backed_proposal(&alice, &bob, 100, cert, 1, 900, 901_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, 900);
        // 600 alone exceeds cap 500, but with the admitted 100 it is a genuine
        // 700-against-500 double-commitment.
        let spend1 = cert_backed_proposal(&alice, &bob, 600, cert, 2, 900, 901_000);
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &spend1, 901);
        let receipt = submit_bundle(&mut core, &[e0, e1], 1000);
        assert!(matches!(
            receipt.payload().outcomes[1].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertOverspent
            }
        ));
        let recs = equivocations(&core);
        assert_eq!(recs.len(), 1, "the prior admitted spend makes it provable");
        assert!(recs[0].payload.verify_evidence(Some(500)));
    }

    /// A single cert-backed spend that exceeds the cap with no prior admitted
    /// spend is a plain refusal, not equivocation — there is no second commitment
    /// to conflict with, so no record is appended.
    #[test]
    fn dtn_lone_over_cap_spend_records_nothing() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000);

        let spend = cert_backed_proposal(&alice, &bob, 600, cert, 1, 900, 901_000);
        let receipt = submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 0, zero(), &spend, 900)],
            1000,
        );
        assert!(matches!(
            receipt.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertOverspent
            }
        ));
        assert_eq!(
            equivocations(&core).len(),
            0,
            "a lone over-cap spend is not equivocation"
        );
    }

    #[test]
    fn dtn_cert_backed_spends_are_capped_to_keep_overspends_provable() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000); // alice nonce 0

        let max = rrn_ledger::escrow::MAX_CERT_BACKED_SPENDS;
        let mut entries = Vec::new();
        let mut prev = zero();
        for i in 0..max as u64 {
            let sp = cert_backed_proposal(&alice, &bob, 30, cert, i + 1, 900, 901_000);
            let e = outbox_entry(&alice, i, prev, &sp, 900 + i as i64);
            prev = e.payload.entry_hash();
            entries.push(e);
        }
        // The next cert-backed spend is within the remaining cap, but the count cap
        // refuses it so a later overspend can never outrun the evidence bundle.
        let capped = cert_backed_proposal(&alice, &bob, 30, cert, max as u64 + 1, 900, 901_000);
        entries.push(outbox_entry(
            &alice,
            max as u64,
            prev,
            &capped,
            901 + max as i64,
        ));

        let receipt = submit_bundle(&mut core, &entries, 1000);
        for outcome in &receipt.payload().outcomes[..max] {
            assert!(matches!(outcome.disposition, Disposition::Admitted { .. }));
        }
        assert!(
            matches!(
                receipt.payload().outcomes[max].disposition,
                Disposition::Refused {
                    reason: RefusalReason::Rejected
                }
            ),
            "the spend past the count cap is refused"
        );
        assert_eq!(
            equivocations(&core).len(),
            0,
            "a count-cap refusal is not an equivocation (no cap breached)"
        );
    }

    /// A member self-serving an overspend over the **live channel** (not DTN) is
    /// equally provable equivocation: `channel_submit_proposal` records it on the
    /// same path (ADR-0021 §5).
    #[test]
    fn live_rpc_overspend_records_equivocation() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000); // alice nonce 0
        let alice_addr = Address::from_public_key(alice.public_key());
        let bob_addr = Address::from_public_key(bob.public_key());

        // First cert-backed 300 spend over the channel → admitted.
        let spend0 =
            TransactionProposal::new(alice_addr, bob_addr, 300, None, 1, NOW, NOW + 86_400)
                .with_certificate(cert);
        let env = envelope(
            &alice,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": record_hex(spend0, &alice) }),
        );
        core.route_channel_method(&env)
            .expect("first spend admitted");

        // Second 300 spend overspends (600 > cap 500) → refused, and the station
        // records the equivocation just as the DTN path does.
        let spend1 =
            TransactionProposal::new(alice_addr, bob_addr, 300, None, 2, NOW, NOW + 86_400)
                .with_certificate(cert);
        let env = envelope(
            &alice,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": record_hex(spend1, &alice) }),
        );
        assert!(
            core.route_channel_method(&env).is_err(),
            "overspend refused over live RPC"
        );

        let recs = equivocations(&core);
        assert_eq!(recs.len(), 1, "live-RPC overspend records one equivocation");
        assert!(recs[0].payload.verify_evidence(Some(500)));
    }

    /// An over-cap spend that arrives *after* the certificate's spend-admissibility
    /// boundary is refused `CertExpired` (the engine checks expiry before the cap),
    /// yet it is still provable equivocation with the admitted spend — so it is
    /// recorded, closing the "delay the overspending bundle" evasion.
    #[test]
    fn dtn_late_over_cap_spend_still_records_equivocation() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000); // alice nonce 0

        // A 300 spend admits on time.
        let spend0 = cert_backed_proposal(&alice, &bob, 300, cert, 1, 900, 901_000);
        submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 0, zero(), &spend0, 900)],
            1000,
        );

        // The over-cap 300 spend arrives past the admissibility boundary. Its own
        // window is still open (`expires_at` beyond `late`), so the refusal is
        // `CertExpired`, not the ordinary window `Expired`.
        let boundary = {
            let snap = rrn_ledger::state::LedgerSnapshot::derive(
                &AppendLog::new(&core.db),
                &core.station_pubkey(),
            )
            .unwrap();
            let c = snap.certificate(&cert).unwrap().certificate.payload.clone();
            rrn_ledger::escrow::spend_admissible_until(&c, &core.credit)
        };
        let late = boundary + 1;
        // Admission `now` is the station clock, not the bundle's assembly time —
        // advance it past the boundary so the engine judges the spend expired.
        core.clock.advance(late - core.clock.now());
        let spend1 = cert_backed_proposal(&alice, &bob, 300, cert, 2, 900, late + 1_000_000);
        let receipt = submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 1, zero(), &spend1, 900)],
            late,
        );
        assert!(
            matches!(
                receipt.payload().outcomes[0].disposition,
                Disposition::Refused {
                    reason: RefusalReason::CertExpired
                }
            ),
            "got {:?}",
            receipt.payload().outcomes[0].disposition
        );
        let recs = equivocations(&core);
        assert_eq!(recs.len(), 1, "a late over-cap spend is still recorded");
        assert!(recs[0].payload.verify_evidence(Some(500)));
    }

    fn seed_attestation_baseline(core: &Core, voucher: &Keypair, now: i64) {
        let week = 7 * 86_400;
        for w in 0..3 {
            let subject = Keypair::generate();
            enroll(core, &subject);
            let at = now - (2 - w) * week;
            let vouch = rrn_identity::vouch::create_vouch_at(
                voucher,
                &Address::from_public_key(subject.public_key()),
                "c",
                "known in person",
                at,
            );
            AppendLog::new(&core.db).append(vouch, at).unwrap();
        }
    }

    fn cert_return(
        member: &Keypair,
        cert: rrn_ledger::escrow::CertId,
        spent_centi: Option<i64>,
        returned_at: i64,
    ) -> SignedPayload<CertificateReturn> {
        SignedPayload::sign(
            CertificateReturn {
                member: Address::from_public_key(member.public_key()),
                cert_id: cert,
                returned_at,
                spent_centi,
            },
            member,
        )
    }

    /// A spend that lands after its signer's return and passes the declared
    /// amount, within the cap, is refused `cert-returned` and recorded as
    /// `cert-return` equivocation (ADR-0040 §3): the record verifies from the
    /// member-signed evidence alone, zeroes the member's reputation, and blocks
    /// their next certificate (ADR-0025 §7).
    #[test]
    fn a_spend_beyond_the_declared_return_is_recorded_as_equivocation() {
        let mut core = test_core();
        let week = 7 * 86_400;
        core.clock.advance(10 * week);
        let now = core.clock.now();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let alice_addr = Address::from_public_key(alice.public_key());

        seed_attestation_baseline(&core, &alice, now);
        let score = |core: &Core| {
            rrn_reputation::context::ScoringContext::unbounded(&core.db, &core.station_pubkey())
                .unwrap()
                .score_raw(&alice_addr, core.clock.now())
        };
        assert!(score(&core).attestation_accuracy > 0.0);

        let cert = issue_cert_for(&core, &alice, 500, now);

        let spend0 = cert_backed_proposal(&alice, &bob, 200, cert, 1, now, now + 900_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, now);
        let ret = cert_return(&alice, cert, Some(200), now);
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &ret, now);
        let spend1 = cert_backed_proposal(&alice, &bob, 100, cert, 2, now, now + 900_000);
        let e2 = outbox_entry(&alice, 2, e1.payload.entry_hash(), &spend1, now);
        let receipt = submit_bundle(&mut core, &[e0, e1, e2], now);
        let d: Vec<_> = receipt
            .payload()
            .outcomes
            .iter()
            .map(|o| o.disposition)
            .collect();
        assert!(matches!(d[0], Disposition::Admitted { .. }), "spend");
        assert!(matches!(d[1], Disposition::Admitted { .. }), "return");
        assert_eq!(
            d[2],
            Disposition::Refused {
                reason: RefusalReason::CertReturned
            }
        );

        let recs = equivocations(&core);
        assert_eq!(recs.len(), 1, "one record for the breach");
        let rec = &recs[0].payload;
        assert_eq!(rec.basis, EquivocationBasis::CertReturn);
        assert_eq!(rec.member, alice_addr);
        assert_eq!(rec.cert_id, Some(cert));
        assert_eq!(
            rec.evidence.len(),
            3,
            "return, admitted spend, refused spend"
        );
        assert!(
            rec.verify_evidence(None),
            "verifies with no cap from the log"
        );

        let after = score(&core);
        assert_eq!(after.attestation_accuracy, 0.0);
        assert_eq!(after.trade_reliability, 0.0);
        let nonce = rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey(),
        )
        .unwrap()
        .next_nonce(&alice.public_key().to_bytes());
        let req = rrn_ledger::escrow::CertificateRequest::new(alice_addr, 100, nonce, now);
        let mut engine =
            Engine::new(&core.db, core.station_keypair()).with_credit_config(core.credit);
        assert!(matches!(
            engine.submit_certificate_request(SignedPayload::sign(req, &alice), now),
            Err(rrn_ledger::Error::EquivocationBlocked)
        ));

        let spend2 = cert_backed_proposal(&alice, &bob, 50, cert, 4, now, now + 900_000);
        submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 3, zero(), &spend2, now)],
            now + 1,
        );
        assert_eq!(equivocations(&core).len(), 1);
    }

    #[test]
    fn live_rpc_spend_beyond_the_declared_return_records_equivocation() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, NOW);
        let alice_addr = Address::from_public_key(alice.public_key());
        let bob_addr = Address::from_public_key(bob.public_key());

        let mut engine =
            Engine::new(&core.db, core.station_keypair()).with_credit_config(core.credit);
        engine
            .submit_certificate_return(cert_return(&alice, cert, Some(0), NOW), NOW)
            .unwrap();

        let spend = TransactionProposal::new(alice_addr, bob_addr, 100, None, 1, NOW, NOW + 86_400)
            .with_certificate(cert);
        let env = envelope(
            &alice,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": record_hex(spend, &alice) }),
        );
        assert!(core.route_channel_method(&env).is_err(), "refused");

        let recs = equivocations(&core);
        assert_eq!(recs.len(), 1, "live-RPC breach records one equivocation");
        assert_eq!(recs[0].payload.basis, EquivocationBasis::CertReturn);
        assert!(recs[0].payload.verify_evidence(None));
    }

    #[test]
    fn dtn_late_spend_beyond_the_declared_return_still_records() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000);
        submit_bundle(
            &mut core,
            &[outbox_entry(
                &alice,
                0,
                zero(),
                &cert_return(&alice, cert, Some(0), 1000),
                1000,
            )],
            1000,
        );
        let boundary = {
            let snap = rrn_ledger::state::LedgerSnapshot::derive(
                &AppendLog::new(&core.db),
                &core.station_pubkey(),
            )
            .unwrap();
            let c = snap.certificate(&cert).unwrap().certificate.payload.clone();
            rrn_ledger::escrow::spend_admissible_until(&c, &core.credit)
        };
        core.clock.advance(boundary + 1 - core.clock.now());
        let spend = cert_backed_proposal(&alice, &bob, 100, cert, 1, 900, 901_000);
        let receipt = submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 1, zero(), &spend, 900)],
            boundary + 1,
        );
        assert_eq!(
            receipt.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertExpired
            }
        );
        let recs = equivocations(&core);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].payload.basis, EquivocationBasis::CertReturn);
    }

    #[test]
    fn a_certificate_breached_on_both_bases_shows_both_records() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000);
        let spend0 = cert_backed_proposal(&alice, &bob, 100, cert, 1, 900, 901_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, 1000);
        let ret = cert_return(&alice, cert, Some(100), 1000);
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &ret, 1000);
        let past_declaration = cert_backed_proposal(&alice, &bob, 50, cert, 2, 900, 901_000);
        let e2 = outbox_entry(&alice, 2, e1.payload.entry_hash(), &past_declaration, 1000);
        let past_cap = cert_backed_proposal(&alice, &bob, 450, cert, 3, 900, 901_000);
        let e3 = outbox_entry(&alice, 3, e2.payload.entry_hash(), &past_cap, 1000);
        submit_bundle(&mut core, &[e0, e1, e2, e3], 1000);

        let snap = rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey(),
        )
        .unwrap();
        let mut bases: Vec<_> = snap
            .equivocations_for_cert(&cert)
            .map(|r| r.payload.basis)
            .collect();
        bases.sort_by_key(|b| b.as_str());
        assert_eq!(
            bases,
            [
                EquivocationBasis::CertOverspend,
                EquivocationBasis::CertReturn
            ]
        );
    }

    /// After a return without a declaration, a spend within the cap admits
    /// over DTN and the station records nothing (ADR-0040 §2).
    #[test]
    fn dtn_spend_after_a_return_without_spent_admits_and_records_nothing() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000);
        let ret = outbox_entry(
            &alice,
            0,
            zero(),
            &cert_return(&alice, cert, None, 1000),
            1000,
        );
        let spend = cert_backed_proposal(&alice, &bob, 500, cert, 1, 900, 901_000);
        let e1 = outbox_entry(&alice, 1, ret.payload.entry_hash(), &spend, 1000);
        let receipt = submit_bundle(&mut core, &[ret, e1], 1000);
        for outcome in &receipt.payload().outcomes {
            assert!(matches!(outcome.disposition, Disposition::Admitted { .. }));
        }
        assert_eq!(consumed_of(&core, &cert), 500);
        assert!(equivocations(&core).is_empty());
    }

    fn overspend_case(core: &mut Core, founders: &[&Keypair]) -> (Keypair, Keypair, String) {
        let secrets: Vec<String> = founders
            .iter()
            .map(|k| hex(&k.secret_key().to_bytes()))
            .collect();
        call(
            core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
        );
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(core, &alice);
        enroll(core, &bob);
        let cert = issue_cert_for(core, &alice, 500, core.clock.now());
        let spend0 = cert_backed_proposal(&alice, &bob, 300, cert, 1, 900, 901_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, 900);
        let spend1 = cert_backed_proposal(&alice, &bob, 201, cert, 2, 900, 901_000);
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &spend1, 901);
        submit_bundle(core, &[e0, e1], 1000);
        let cases = call(core, "equivocation_cases", serde_json::json!({}));
        let case_id = cases["cases"][0]["case_id"].as_str().unwrap().to_string();
        (alice, bob, case_id)
    }

    fn equivocation_id(case_id: &str) -> rrn_ledger::escrow::EquivocationId {
        parse_equivocation_id(case_id).unwrap()
    }

    fn overturn_ballot_hex(juror: &Keypair, case_id: &str, round: u64) -> String {
        let ballot = EquivocationBallot {
            equivocation_id: equivocation_id(case_id),
            juror: Address::from_public_key(juror.public_key()),
            round,
            decision: rrn_ledger::escrow::VerdictDecision::Overturn,
            cast_at: NOW,
        };
        let signed = SignedEquivocationBallot::sign(ballot, juror);
        hex(&rpc_envelope::frame_signed_record(
            &to_canonical_bytes(signed.payload.clone()),
            &signed.signer,
            &signed.signature,
        ))
    }

    fn signed_reseat_hex(requester: &Keypair, case_id: &str, round: u64) -> String {
        let reseat = EquivocationReseat {
            equivocation_id: equivocation_id(case_id),
            requester: Address::from_public_key(requester.public_key()),
            round,
            requested_at: NOW,
        };
        let signed = SignedEquivocationReseat::sign(reseat, requester);
        hex(&rpc_envelope::frame_signed_record(
            &to_canonical_bytes(signed.payload.clone()),
            &signed.signer,
            &signed.signature,
        ))
    }

    fn request_cert(core: &Core, member: &Keypair) -> Result<(), rrn_ledger::Error> {
        let nonce = LedgerSnapshot::derive(&AppendLog::new(&core.db), &core.station_pubkey())
            .unwrap()
            .next_nonce(&member.public_key().to_bytes());
        let now = core.clock.now();
        let req = rrn_ledger::escrow::CertificateRequest::new(
            Address::from_public_key(member.public_key()),
            100,
            nonce,
            now,
        );
        Engine::new(&core.db, core.station_keypair())
            .with_credit_config(core.credit)
            .submit_certificate_request(SignedPayload::sign(req, member), now)
            .map(|_| ())
    }

    #[test]
    fn an_equivocation_case_is_overturned_over_rpc_and_the_channel() {
        let mut core = test_core();
        let (station, f2, f3) = (
            core.station_keypair(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let (alice, _bob, case_id) = overspend_case(&mut core, &[&station, &f2, &f3]);

        let cases = call(&mut core, "equivocation_cases", serde_json::json!({}));
        let cases = cases["cases"].as_array().unwrap();
        assert_eq!(cases.len(), 1);
        let case = &cases[0];
        assert_eq!(case["basis"], "cert_overspend");
        assert!(case["cert_id"].is_string());
        assert_eq!(case["round"], 0);
        assert_eq!(case["resolution"], "pending");
        assert_eq!(case["next_reseat_round"], serde_json::Value::Null);
        let seats = case["panel"].as_array().unwrap();
        assert_eq!(seats.len(), 3);
        assert!(seats.iter().all(|s| s["verdict"] == "awaiting"));
        assert!(matches!(
            request_cert(&core, &alice),
            Err(rrn_ledger::Error::EquivocationBlocked)
        ));

        let ruled = call(
            &mut core,
            "equivocation_rule",
            serde_json::json!({ "case_id": case_id, "decision": "overturn" }),
        );
        assert_eq!(ruled["round"], 0);
        assert_eq!(ruled["decision"], "overturn");

        let env = envelope(
            &f2,
            "submit_equivocation_ballot",
            serde_json::json!({ "signed_ballot": overturn_ballot_hex(&f2, &case_id, 0) }),
        );
        core.route_channel_method(&env).unwrap();

        assert!(core.do_resolve_disputes() >= 1);
        let view = call(
            &mut core,
            "equivocation_case",
            serde_json::json!({ "case_id": case_id }),
        );
        assert_eq!(view["resolution"], "overturned");
        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(&core.db), &core.station_pubkey()).unwrap();
        assert_eq!(
            snapshot.equivocation_terminal(&equivocation_id(&case_id)),
            Some(rrn_ledger::escrow::VerdictDecision::Overturn)
        );
        assert!(
            request_cert(&core, &alice).is_ok(),
            "an overturn lifts the certificate block"
        );
    }

    #[test]
    fn a_lapsed_equivocation_case_is_reseated_over_the_channel() {
        let mut core = test_core();
        let (station, f2, f3) = (
            core.station_keypair(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let (_alice, _bob, case_id) = overspend_case(&mut core, &[&station, &f2, &f3]);

        core.clock
            .advance(DisputeParams::default().window_seconds + 1);
        let lapsed = call(
            &mut core,
            "equivocation_case",
            serde_json::json!({ "case_id": case_id }),
        );
        assert_eq!(lapsed["resolution"], "lapsed");
        assert_eq!(lapsed["next_reseat_round"], 1);

        let env = envelope(
            &f2,
            "submit_equivocation_reseat",
            serde_json::json!({ "signed_reseat": signed_reseat_hex(&f2, &case_id, 1) }),
        );
        core.route_channel_method(&env).unwrap();
        let admitted_at = AppendLog::new(&core.db).tail().unwrap().unwrap().created_at;

        let reseated = call(
            &mut core,
            "equivocation_case",
            serde_json::json!({ "case_id": case_id }),
        );
        assert_eq!(reseated["round"], 1);
        assert_eq!(reseated["resolution"], "pending");
        assert_eq!(reseated["round_opened_at"], admitted_at);
        assert_eq!(reseated["next_reseat_round"], serde_json::Value::Null);
    }

    /// The reads and the operator writes judge the case at the instant the
    /// gates do: after the station clock steps back below the log tail, the
    /// view still shows the round the re-seat opened and `equivocation_rule`
    /// signs a ballot in it.
    #[test]
    fn equivocation_reads_and_rule_use_the_admission_instant_after_a_clock_step_back() {
        let mut core = test_core();
        let (station, f2, f3) = (
            core.station_keypair(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let (_alice, _bob, case_id) = overspend_case(&mut core, &[&station, &f2, &f3]);
        core.clock
            .advance(DisputeParams::default().window_seconds + 1);
        let env = envelope(
            &f2,
            "submit_equivocation_reseat",
            serde_json::json!({ "signed_reseat": signed_reseat_hex(&f2, &case_id, 1) }),
        );
        core.route_channel_method(&env).unwrap();
        let tail = AppendLog::new(&core.db).tail().unwrap().unwrap().created_at;

        core.clock.set(tail - 60);
        let listed = core
            .route_channel_method(&envelope(
                &Keypair::generate(),
                "equivocation_cases",
                serde_json::json!({}),
            ))
            .unwrap();
        assert_eq!(listed["cases"][0]["round"], 1);
        let case = call(
            &mut core,
            "equivocation_case",
            serde_json::json!({ "case_id": case_id }),
        );
        assert_eq!(
            (&case["round"], &case["resolution"]),
            (&1.into(), &"pending".into())
        );

        let ruled = call(
            &mut core,
            "equivocation_rule",
            serde_json::json!({ "case_id": case_id, "decision": "confirm" }),
        );
        assert_eq!(ruled["round"], 1);
        let case = call(
            &mut core,
            "equivocation_case",
            serde_json::json!({ "case_id": case_id }),
        );
        let me = Address::from_public_key(station.public_key()).to_string();
        let seat = case["panel"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["juror"] == me.as_str())
            .expect("the station wallet is seated in round 1");
        assert_eq!(seat["verdict"], "confirm");
    }

    #[test]
    fn equivocation_channel_writes_bind_the_signer() {
        let mut core = test_core();
        let (station, f2, f3) = (
            core.station_keypair(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let (_alice, _bob, case_id) = overspend_case(&mut core, &[&station, &f2, &f3]);

        let env = envelope(
            &f2,
            "submit_equivocation_ballot",
            serde_json::json!({ "signed_ballot": overturn_ballot_hex(&f3, &case_id, 0) }),
        );
        let (code, msg) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert_eq!(msg, "juror is not the authenticated mobile");

        core.clock
            .advance(DisputeParams::default().window_seconds + 1);
        let env = envelope(
            &f2,
            "submit_equivocation_reseat",
            serde_json::json!({ "signed_reseat": signed_reseat_hex(&f3, &case_id, 1) }),
        );
        let (code, msg) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert_eq!(msg, "re-seat requester is not the authenticated mobile");
    }

    #[test]
    fn equivocation_rule_refuses_an_unseated_wallet_and_an_unknown_decision() {
        let mut core = test_core();
        let (f1, f2, f3) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let (_alice, _bob, case_id) = overspend_case(&mut core, &[&f1, &f2, &f3]);

        let err = call_err(
            &mut core,
            "equivocation_rule",
            serde_json::json!({ "case_id": case_id, "decision": "overturn" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert_eq!(err.message, rrn_dispute::Error::NotSeated.to_string());

        let err = call_err(
            &mut core,
            "equivocation_rule",
            serde_json::json!({ "case_id": case_id, "decision": "maybe" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);

        let unknown = hex(&[0x11; 32]);
        let err = call_err(
            &mut core,
            "equivocation_rule",
            serde_json::json!({ "case_id": unknown, "decision": "confirm" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert!(
            err.message.contains("no equivocation case"),
            "{}",
            err.message
        );
    }

    #[test]
    fn a_replica_serves_equivocation_cases_to_the_operator_alone() {
        let mut core = test_core();
        let (station, f2, f3) = (
            core.station_keypair(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let (_alice, _bob, case_id) = overspend_case(&mut core, &[&station, &f2, &f3]);
        let mut core = core.with_role(crate::config::StationRole::Replica);

        let cases = call(&mut core, "equivocation_cases", serde_json::json!({}));
        assert_eq!(cases["cases"].as_array().unwrap().len(), 1);
        let case = serde_json::json!({ "case_id": case_id });
        assert_eq!(
            call(&mut core, "equivocation_case", case.clone())["case_id"],
            case_id.as_str()
        );
        for (method, params) in [
            ("equivocation_cases", serde_json::json!({})),
            ("equivocation_case", case.clone()),
        ] {
            let refusal = ask(&mut core, &f2, method, params).expect_err(method);
            assert_eq!(refusal.code(), rpc::READ_REPLICA, "{method}");
        }

        for method in ["equivocation_rule", "equivocation_reseat"] {
            let params = serde_json::json!({ "case_id": case_id, "decision": "overturn" });
            assert_eq!(call_err(&mut core, method, params).code, rpc::READ_REPLICA);
        }
        let ballot = envelope(
            &f2,
            "submit_equivocation_ballot",
            serde_json::json!({ "signed_ballot": overturn_ballot_hex(&f2, &case_id, 0) }),
        );
        let reseat = envelope(
            &f2,
            "submit_equivocation_reseat",
            serde_json::json!({ "signed_reseat": signed_reseat_hex(&f2, &case_id, 1) }),
        );
        for env in [ballot, reseat] {
            assert_eq!(
                core.route_channel_method(&env).unwrap_err().code(),
                rpc::READ_REPLICA
            );
        }
    }

    #[test]
    fn a_cert_return_case_reads_with_its_basis() {
        let mut core = test_core();
        let now = core.clock.now();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, now);
        let spend0 = cert_backed_proposal(&alice, &bob, 200, cert, 1, now, now + 900_000);
        let e0 = outbox_entry(&alice, 0, zero(), &spend0, now);
        let ret = cert_return(&alice, cert, Some(200), now);
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &ret, now);
        let spend1 = cert_backed_proposal(&alice, &bob, 100, cert, 2, now, now + 900_000);
        let e2 = outbox_entry(&alice, 2, e1.payload.entry_hash(), &spend1, now);
        submit_bundle(&mut core, &[e0, e1, e2], now);

        let cases = call(&mut core, "equivocation_cases", serde_json::json!({}));
        let case = &cases["cases"][0];
        assert_eq!(case["basis"], "cert_return");
        assert_eq!(case["cert_id"], cert.0.to_string());
        assert!(case.get("position").is_none());
    }

    /// `cert_list` lists exactly what the issuance limit counts (ADR-0040 §1):
    /// a returned certificate whose declaration still reserves headroom, but
    /// not one spent to its cap. The returned one stays unexportable.
    #[test]
    fn cert_list_shows_every_certificate_that_still_reserves_headroom() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let held = issue_cert_for(&core, &alice, 300, 1000);
        let returned = issue_cert_for(&core, &alice, 500, 1000);
        let spent = issue_cert_for(&core, &alice, 100, 1000);
        let e0 = outbox_entry(
            &alice,
            0,
            zero(),
            &cert_backed_proposal(&alice, &bob, 100, returned, 3, 900, 901_000),
            1000,
        );
        let e1 = outbox_entry(
            &alice,
            1,
            e0.payload.entry_hash(),
            &cert_return(&alice, returned, Some(300), 1000),
            1000,
        );
        let e2 = outbox_entry(
            &alice,
            2,
            e1.payload.entry_hash(),
            &cert_backed_proposal(&alice, &bob, 100, spent, 4, 900, 901_000),
            1000,
        );
        let receipt = submit_bundle(&mut core, &[e0, e1, e2], 1000);
        for outcome in &receipt.payload().outcomes {
            assert!(matches!(outcome.disposition, Disposition::Admitted { .. }));
        }

        let list = call(
            &mut core,
            "cert_list",
            serde_json::json!({ "address": Address::from_public_key(alice.public_key()).to_string() }),
        );
        let mut rows: Vec<(String, String, i64)> = list["certificates"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["cert_id"].as_str().unwrap().to_string(),
                    r["state"].as_str().unwrap().to_string(),
                    r["remaining_centi"].as_i64().unwrap(),
                )
            })
            .collect();
        rows.sort();
        let mut want = vec![
            (hex(&held.to_bytes()), "outstanding".to_string(), 300),
            (hex(&returned.to_bytes()), "returned".to_string(), 200),
        ];
        want.sort();
        assert_eq!(rows, want, "{list}");

        let err = call_err(
            &mut core,
            "cert_export",
            serde_json::json!({ "cert_id": hex(&returned.to_bytes()) }),
        );
        assert!(err.message.contains("not live"), "got: {}", err.message);
    }

    /// A bundle mixing a good record, a bad signature, an already-admitted
    /// duplicate, and an unroutable kind — each answered independently, the good
    /// record unaffected.
    #[test]
    fn dtn_mixed_bundle_reports_per_record_outcomes() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let charlie = Keypair::generate();
        let dave = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        enroll(&core, &charlie);
        enroll(&core, &dave);

        // Pre-admit charlie's proposal so the mixed bundle can re-carry it as a
        // known duplicate.
        let dup = member_proposal(&charlie, &bob, 100, 0, 900, 900 + 1_000_000);
        let dup_entry = outbox_entry(&charlie, 0, zero(), &dup, 900);
        submit_bundle(&mut core, std::slice::from_ref(&dup_entry), 1000);

        // The four mixed entries (distinct authors, so bundle order is trivially
        // valid).
        let good = member_proposal(&alice, &bob, 200, 0, 900, 900 + 1_000_000);
        let good_entry = outbox_entry(&alice, 0, zero(), &good, 900);

        let mut bad_entry = outbox_entry(
            &bob,
            0,
            zero(),
            &member_proposal(&bob, &alice, 50, 0, 900, 900 + 1_000_000),
            900,
        );
        bad_entry.signature = bob.sign(b"not the entry body"); // outer sig no longer verifies

        let vouch = create_vouch(
            &dave,
            &Address::from_public_key(bob.public_key()),
            "c",
            "hi",
        );
        let unroutable_entry = outbox_entry(&dave, 0, zero(), &vouch, 900);

        let receipt = submit_bundle(
            &mut core,
            &[good_entry, bad_entry, dup_entry, unroutable_entry],
            2000,
        );
        let d: Vec<_> = receipt
            .payload()
            .outcomes
            .iter()
            .map(|o| o.disposition)
            .collect();
        assert!(
            matches!(d[0], Disposition::Admitted { .. }),
            "good admitted"
        );
        assert!(
            matches!(
                d[1],
                Disposition::Refused {
                    reason: RefusalReason::BadSignature
                }
            ),
            "bad signature refused"
        );
        assert!(matches!(d[2], Disposition::Known { .. }), "duplicate known");
        assert!(
            matches!(
                d[3],
                Disposition::Refused {
                    reason: RefusalReason::UnroutableKind
                }
            ),
            "unroutable kind refused"
        );

        // The good record really did land.
        assert!(tx_state(&core, &good.payload.id).is_some());
    }

    /// Re-ingesting a byte-identical presentation returns a byte-identical
    /// receipt and admits nothing new. (Alice is not enrolled here, so her
    /// outcome is a transient `not-enrolled` and the second submit is a
    /// re-evaluation that reproduces the same bytes on an unmoved clock; the
    /// verbatim re-issue of a final receipt is
    /// `a_final_receipt_is_reissued_verbatim`.)
    #[test]
    fn dtn_ingest_is_idempotent() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let entries = [outbox_entry(&alice, 0, zero(), &proposal, 900)];
        let bundle_hex = encode_bundle(&entries, 1000);

        let first = call(
            &mut core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": bundle_hex }),
        );
        let len_after_first = core.tail_seq();

        let second = call(
            &mut core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": bundle_hex }),
        );
        assert_eq!(
            first["receipt_hex"], second["receipt_hex"],
            "an identical presentation returns a byte-identical receipt"
        );
        assert_eq!(
            core.tail_seq(),
            len_after_first,
            "no record is re-admitted on re-ingest"
        );
    }

    /// A final answer is re-issued from the store only while the station's
    /// signature on it still verifies.
    #[test]
    fn a_stored_receipt_with_a_broken_signature_is_answered_afresh() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let entries = [outbox_entry(&alice, 0, zero(), &proposal, 900)];
        let first = submit_bundle(&mut core, &entries, 1000);
        let envelope = to_canonical_bytes(rrn_protocol::bundle::EntryEnvelope::from_signed(
            &entries[0],
        ));
        let key = ingest_presentation_key([envelope.as_slice()]).to_bytes();
        let mut store = DtnStore::new(&core.db);
        let mut stored = store.receipt_for(&key).unwrap().unwrap();
        let signature = first.signature().to_bytes();
        let at = stored
            .envelope
            .windows(signature.len())
            .position(|w| w == signature)
            .unwrap();
        stored.envelope[at] ^= 1;
        store.put_receipt(&key, &stored, 1000).unwrap();

        let again = submit_bundle(&mut core, &entries, 1000);

        assert!(again.verify().is_ok());
    }

    /// A third party re-presents a member's record bytes under a forged outer
    /// signature. The forged copy is refused `bad-signature`, and the member's
    /// genuine presentation is still evaluated (not answered from the forged
    /// copy's cached refusal): the receipt cache keys on the entry envelopes.
    #[test]
    fn a_forged_presentation_cannot_poison_the_genuine_one() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        let before = core.tail_seq();
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let genuine = outbox_entry(&alice, 0, zero(), &proposal, 900);
        let mut forged = genuine.clone();
        forged.signature = rrn_crypto::keypair::Signature::from_bytes([0u8; 64]).unwrap();

        let first = submit_bundle(&mut core, &[forged], 1000);
        assert_eq!(
            first.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::BadSignature
            }
        );
        let second = submit_bundle(&mut core, &[genuine], 1000);
        assert_eq!(
            second.payload().outcomes[0].disposition,
            Disposition::Admitted { seq: before + 1 }
        );
        assert_eq!(core.tail_seq(), before + 1, "admitted exactly once");
    }

    /// Mallory wraps Alice's signed proposal in Mallory's own (valid) outbox
    /// entry and presents it first. Alice's genuine presentation afterwards gets
    /// its own delivery row, and Alice's fetch returns the receipt of *her*
    /// presentation — the first presenter does not own the record's row.
    #[test]
    fn a_rewrapped_record_does_not_answer_for_its_author() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mallory = Keypair::generate();
        enroll(&core, &alice);
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);

        let rewrapped = submit_bundle(
            &mut core,
            &[outbox_entry(&mallory, 0, zero(), &proposal, 900)],
            1000,
        );
        let record_hash = rewrapped.payload().outcomes[0].record_hash.to_bytes();
        assert!(matches!(
            rewrapped.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));
        let genuine = submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 0, zero(), &proposal, 900)],
            1000,
        );
        assert!(matches!(
            genuine.payload().outcomes[0].disposition,
            Disposition::Known { .. }
        ));

        let (alice_key, mallory_key) = (
            alice.public_key().to_bytes(),
            mallory.public_key().to_bytes(),
        );
        let dtn = DtnStore::new(&core.db);
        assert!(dtn
            .delivery_of(&record_hash, &mallory_key)
            .unwrap()
            .is_some());
        assert!(dtn.delivery_of(&record_hash, &alice_key).unwrap().is_some());
        let pending = dtn.pending_receipts_for(&[alice_key], None, 256).unwrap();
        assert_eq!(
            pending
                .receipts
                .iter()
                .map(|p| p.receipt.envelope.clone())
                .collect::<Vec<_>>(),
            vec![receipt::encode_signed(&genuine)],
            "Alice gets the receipt of her own presentation"
        );
        assert_eq!(pending.receipts[0].rows, vec![(record_hash, alice_key)]);
    }

    #[test]
    fn a_carried_cert_spend_is_judged_by_its_signer() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000);
        let spend = cert_backed_proposal(&alice, &bob, 300, cert, 0, 1000, 901_000);
        let past_cap = cert_backed_proposal(&alice, &bob, 300, cert, 1, 1000, 901_000);

        let first = outbox_entry(&bob, 0, zero(), &spend, 1000);
        let second = outbox_entry(&bob, 1, first.payload.entry_hash(), &past_cap, 1000);
        let carried = submit_bundle(&mut core, &[first, second], 1000);

        assert!(matches!(
            carried.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));
        assert_eq!(
            carried.payload().outcomes[1].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertOverspent
            }
        );
        let blamed: Vec<Address> = equivocations(&core)
            .iter()
            .map(|r| r.payload.member)
            .collect();
        assert_eq!(blamed, [Address::from_public_key(alice.public_key())]);
        let own = submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 0, zero(), &spend, 1000)],
            1000,
        );
        assert!(matches!(
            own.payload().outcomes[0].disposition,
            Disposition::Known { .. }
        ));
    }

    fn refusal_with_id_blanked(
        core: &mut Core,
        signer: &Keypair,
        method: &str,
        param: &str,
        record: String,
        id: &str,
    ) -> (i32, String, Option<String>) {
        let env = envelope(signer, method, serde_json::json!({ param: record }));
        let refusal = core.route_channel_method(&env).unwrap_err();
        (
            refusal.code(),
            refusal.message().replace(id, "ID"),
            refusal.reason().map(|r| r.slug().to_string()),
        )
    }

    #[test]
    fn another_members_certificate_reads_as_unknown_live_and_carried() {
        let mut core = test_core();
        let (alice, mallory, bob) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        for member in [&alice, &mallory, &bob] {
            enroll(&core, member);
        }
        let theirs = issue_cert_for(&core, &alice, 500, 1000);
        let nobodys = rrn_ledger::escrow::CertId(Hash::of(b"no such certificate"));
        let spend =
            |cert, nonce| cert_backed_proposal(&mallory, &bob, 100, cert, nonce, 1000, 901_000);

        let [live_theirs, live_nobodys] = [theirs, nobodys].map(|cert| {
            let record = record_hex(spend(cert, 0).payload, &mallory);
            let id = hex(&cert.0.to_bytes());
            refusal_with_id_blanked(
                &mut core,
                &mallory,
                "submit_proposal",
                "signed_proposal",
                record,
                &id,
            )
        });
        assert_eq!(live_theirs, live_nobodys);

        let first = outbox_entry(&mallory, 0, zero(), &spend(theirs, 1), 1000);
        let second = outbox_entry(
            &mallory,
            1,
            first.payload.entry_hash(),
            &spend(nobodys, 2),
            1000,
        );
        let third = outbox_entry(
            &mallory,
            2,
            second.payload.entry_hash(),
            &cert_return(&mallory, theirs, Some(0), 1000),
            1000,
        );
        let fourth = outbox_entry(
            &mallory,
            3,
            third.payload.entry_hash(),
            &cert_return(&mallory, nobodys, Some(0), 1000),
            1000,
        );
        let receipt = submit_bundle(&mut core, &[first, second, third, fourth], 1000);
        for outcome in &receipt.payload().outcomes {
            assert_eq!(
                outcome.disposition,
                Disposition::Refused {
                    reason: RefusalReason::CertUnknown
                }
            );
        }
        assert!(equivocations(&core).is_empty());
        assert_eq!(consumed_of(&core, &theirs), 0);
    }

    /// The receiver who carries a payer's spend does not hold the certificate it
    /// names, and is still told what became of the payment (ADR-0042).
    #[test]
    fn a_receiver_carrying_a_payers_spend_learns_why_it_was_refused() {
        let mut core = test_core();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let cert = issue_cert_for(&core, &alice, 500, 1000);
        let returned = cert_return(&alice, cert, Some(100), 1000);
        submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 0, zero(), &returned, 1000)],
            1000,
        );
        let declared = cert_backed_proposal(&alice, &bob, 100, cert, 0, 1000, 901_000);
        let past_it = cert_backed_proposal(&alice, &bob, 50, cert, 1, 1000, 901_000);

        let first = outbox_entry(&bob, 0, zero(), &declared, 1000);
        let second = outbox_entry(&bob, 1, first.payload.entry_hash(), &past_it, 1000);
        let third_prev = second.payload.entry_hash();
        let carried = submit_bundle(&mut core, &[first, second], 1000);
        assert!(matches!(
            carried.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));
        assert_eq!(
            carried.payload().outcomes[1].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertReturned
            }
        );

        core.clock.advance(365 * 86_400);
        let now = core.clock.now();
        let late = cert_backed_proposal(&alice, &bob, 25, cert, 2, 1000, 901_000);
        let expired = submit_bundle(
            &mut core,
            &[outbox_entry(&bob, 2, third_prev, &late, 1000)],
            now,
        );
        assert_eq!(
            expired.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::CertExpired
            }
        );
    }

    /// A confirmation carried ahead of its proposal is refused `not-proposed`.
    /// Once the proposal lands, the **same bytes** re-presented are evaluated
    /// afresh and admitted; Bob's delivery row is re-pointed at the new answer
    /// and re-armed, even though he had already fetched the refusal.
    #[test]
    fn an_order_dependent_refusal_is_re_evaluated() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let confirmation = member_confirmation(&bob, &proposal, 950);
        let bob_bundle = encode_bundle(&[outbox_entry(&bob, 0, zero(), &confirmation, 950)], 990);
        let submit = |core: &mut Core| {
            let r = call(
                core,
                "bundle_submit",
                serde_json::json!({ "bundle_hex": bob_bundle }),
            );
            receipt::decode_signed(&unhex(r["receipt_hex"].as_str().unwrap()).unwrap()).unwrap()
        };

        let early = submit(&mut core);
        assert_eq!(
            early.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::NotProposed
            }
        );
        let record_hash = early.payload().outcomes[0].record_hash.to_bytes();
        let bob_key = bob.public_key().to_bytes();
        // Bob's device picks up the refusal and confirms its delivery.
        let env = envelope(&bob, "receipts_fetch", serde_json::json!({}));
        core.route_channel_method(&env).unwrap();
        let row = DtnStore::new(&core.db)
            .delivery_of(&record_hash, &bob_key)
            .unwrap()
            .unwrap();
        assert!(row.confirmed_delivered);
        assert!(!row.outcome_final);

        submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 0, zero(), &proposal, 900)],
            1000,
        );
        core.clock.advance(60);
        let later = submit(&mut core);
        assert!(
            matches!(
                later.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ),
            "the same bytes are re-evaluated once the proposal has landed"
        );

        let dtn = DtnStore::new(&core.db);
        let row = dtn.delivery_of(&record_hash, &bob_key).unwrap().unwrap();
        assert!(row.outcome_final);
        assert!(
            !row.confirmed_delivered,
            "the changed answer is delivered again"
        );
        assert_eq!(
            dtn.receipt_for(&row.receipt_presentation)
                .unwrap()
                .map(|r| r.envelope),
            Some(receipt::encode_signed(&later)),
            "the row points at the new receipt"
        );
    }

    /// A confirmation of a transaction that is no longer open is refused for
    /// good — `tx-confirmed` while it is confirmed, `tx-closed` once settled:
    /// re-presenting it is served the stored receipt verbatim. A confirmation
    /// whose proposal is merely absent stays `not-proposed`.
    #[test]
    fn a_confirmation_of_a_settled_transaction_is_refused_for_good() {
        let mut core = test_core(); // clock = 1000
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let first = member_confirmation(&bob, &proposal, 950);
        let receipt = submit_bundle(
            &mut core,
            &[
                outbox_entry(&alice, 0, zero(), &proposal, 900),
                outbox_entry(&bob, 0, zero(), &first, 950),
            ],
            1000,
        );
        assert!(matches!(
            receipt.payload().outcomes[1].disposition,
            Disposition::Admitted { .. }
        ));
        let bob_head = outbox_entry(&bob, 0, zero(), &first, 950)
            .payload
            .entry_hash();

        // A second confirmation while the transaction is Confirmed.
        let second = member_confirmation(&bob, &proposal, 960);
        let closed = Disposition::Refused {
            reason: RefusalReason::TransactionClosed,
        };
        let r = submit_bundle(
            &mut core,
            &[outbox_entry(&bob, 1, bob_head, &second, 960)],
            1000,
        );
        assert_eq!(
            r.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::AlreadyConfirmed
            }
        );

        // Settle it, then a third confirmation.
        core.clock.advance(86_400 + 10);
        core.do_sweep();
        assert!(matches!(
            tx_state(&core, &proposal.payload.id),
            Some(TransactionState::Settled { .. })
        ));
        let third = member_confirmation(&bob, &proposal, 970);
        let entries = [outbox_entry(
            &bob,
            2,
            outbox_entry(&bob, 1, bob_head, &second, 960)
                .payload
                .entry_hash(),
            &third,
            970,
        )];
        let bundle_hex = encode_bundle(&entries, 1000);
        let first_answer = call(
            &mut core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": bundle_hex }),
        );
        let decoded =
            receipt::decode_signed(&unhex(first_answer["receipt_hex"].as_str().unwrap()).unwrap())
                .unwrap();
        assert_eq!(decoded.payload().outcomes[0].disposition, closed);
        let record_hash = decoded.payload().outcomes[0].record_hash.to_bytes();
        assert!(
            DtnStore::new(&core.db)
                .delivery_of(&record_hash, &bob.public_key().to_bytes())
                .unwrap()
                .unwrap()
                .outcome_final,
            "a tx-closed answer is final"
        );

        // Final: re-presented later, the stored receipt is re-issued verbatim.
        let tail = core.tail_seq();
        core.clock.advance(3600);
        let again = call(
            &mut core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": bundle_hex }),
        );
        assert_eq!(first_answer["receipt_hex"], again["receipt_hex"]);
        assert_eq!(core.tail_seq(), tail);

        // An absent proposal is still the transient `not-proposed`.
        let carol = Keypair::generate();
        let unseen = member_proposal(&carol, &bob, 100, 0, 900, 900 + 1_000_000);
        let orphan = member_confirmation(&bob, &unseen, 980);
        let r = submit_bundle(
            &mut core,
            &[outbox_entry(&carol, 0, zero(), &orphan, 980)],
            1000,
        );
        assert_eq!(
            r.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::NotProposed
            }
        );
    }

    /// A receipt whose every outcome is final (admitted, expired) is re-issued
    /// byte-identical on re-presentation — even with the clock moved on, so a
    /// re-evaluation would have shown — and admits nothing new.
    #[test]
    fn a_final_receipt_is_reissued_verbatim() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);

        let admitted = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let expired = member_proposal(&bob, &alice, 100, 0, 0, 1);
        let entries = [
            outbox_entry(&alice, 0, zero(), &admitted, 900),
            outbox_entry(&bob, 0, zero(), &expired, 900),
        ];
        let bundle_hex = encode_bundle(&entries, 1000);
        let first = call(
            &mut core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": bundle_hex }),
        );
        let decoded =
            receipt::decode_signed(&unhex(first["receipt_hex"].as_str().unwrap()).unwrap())
                .unwrap();
        let dispositions: Vec<_> = decoded
            .payload()
            .outcomes
            .iter()
            .map(|o| o.disposition)
            .collect();
        assert!(matches!(dispositions[0], Disposition::Admitted { .. }));
        assert_eq!(
            dispositions[1..],
            [Disposition::Refused {
                reason: RefusalReason::Expired
            }]
        );
        let tail = core.tail_seq();

        core.clock.advance(3600);
        let second = call(
            &mut core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": bundle_hex }),
        );
        assert_eq!(
            first["receipt_hex"], second["receipt_hex"],
            "a final receipt is re-issued byte-identical"
        );
        assert_eq!(core.tail_seq(), tail, "nothing admitted on re-presentation");
    }

    /// A gap in an author's carried positions does not refuse the entry; the
    /// contiguous head simply does not advance past the gap, and a later ingest
    /// that fills the gap advances it across every position already seen.
    #[test]
    fn dtn_gap_holds_head_then_fills() {
        let mut core = test_core();
        let alice = Keypair::generate();
        // A 3-entry chain wrapping unroutable records (vouches): this test is
        // about outbox positions, not admission. Correctly linked so each entry
        // validates.
        let subj = Address::from_public_key(Keypair::generate().public_key());
        let v0 = create_vouch(&alice, &subj, "c", "a");
        let e0 = outbox_entry(&alice, 0, zero(), &v0, 900);
        let v1 = create_vouch(&alice, &subj, "c", "b");
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &v1, 901);
        let v2 = create_vouch(&alice, &subj, "c", "d");
        let e2 = outbox_entry(&alice, 2, e1.payload.entry_hash(), &v2, 902);

        let author = alice.public_key().to_bytes();

        // Carry positions 0 and 2 (gap at 1): both processed, head stays at 0.
        submit_bundle(&mut core, &[e0.clone(), e2.clone()], 1000);
        assert_eq!(
            DtnStore::new(&core.db)
                .head(&author)
                .unwrap()
                .unwrap()
                .position,
            0
        );

        // Position 1 arrives later → the head jumps across the now-contiguous run
        // to 2.
        submit_bundle(&mut core, std::slice::from_ref(&e1), 1100);
        assert_eq!(
            DtnStore::new(&core.db)
                .head(&author)
                .unwrap()
                .unwrap()
                .position,
            2
        );
    }

    /// A bundle of two authors is answered to each with a receipt of their own
    /// records alone, the same bytes on every path (ADR-0047).
    #[test]
    fn each_author_of_a_bundle_gets_only_their_own_outcomes() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let courier = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let pays = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let asks = member_proposal(&bob, &alice, 200, 0, 900, 900 + 1_000_000);
        let entries = [
            outbox_entry(&alice, 0, zero(), &pays, 900),
            outbox_entry(&bob, 0, zero(), &asks, 900),
        ];
        let station = *core.wallet.address.public_key();
        let records: Vec<Hash> = entries.iter().map(|e| e.payload.record_hash()).collect();
        // Who an answer opens for, and the records its receipt names.
        let read = |answer: &str| {
            let answer = SealedAnswer::parse(unhex(answer).unwrap()).unwrap();
            let (reader, opened) = [(0, &alice), (1, &bob)]
                .into_iter()
                .find_map(|(i, m)| Some((i, answer.open(m.secret_key(), &station).ok()?)))
                .expect("an answer opens for an author");
            let named: Vec<Hash> = opened
                .receipt
                .payload()
                .outcomes
                .iter()
                .map(|o| o.record_hash)
                .collect();
            assert_eq!(named, [records[reader]]);
            (reader, hex(&opened.receipt_bytes))
        };

        // The paired channel takes a member's own records, so neither a third
        // member nor one of the two authors can carry it there.
        let bundle_hex = encode_bundle(&entries, 1000);
        let before = AppendLog::new(&core.db).tail().unwrap();
        for member in [&courier, &alice] {
            let env = envelope(
                member,
                "bundle_submit",
                serde_json::json!({ "bundle_hex": bundle_hex }),
            );
            let refusal = core.route_channel_method(&env).unwrap_err();
            assert_eq!(refusal.code(), rpc::INVALID_PARAMS);
        }
        assert_eq!(AppendLog::new(&core.db).tail().unwrap(), before);

        let params = serde_json::json!({ "bundle_hex": bundle_hex });
        let reply = call(&mut core, "bundle_submit", params);
        let mut carried: Vec<(usize, String)> = reply["answers_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| read(a.as_str().unwrap()))
            .collect();
        carried.sort();
        assert_eq!(carried.len(), 2);

        // The courier fetch seals the same two receipts.
        let fetched = call(&mut core, "receipts_fetch", serde_json::json!({}));
        let mut by_courier: Vec<(usize, String)> = fetched["answers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| read(a["answer_hex"].as_str().unwrap()))
            .collect();
        by_courier.sort();
        assert_eq!(by_courier, carried);

        // So does an author's own fetch, unsealed on their sealed channel.
        for (reader, member) in [&alice, &bob].into_iter().enumerate() {
            let env = envelope(member, "receipts_fetch", serde_json::json!({}));
            let mine = core.route_channel_method(&env).unwrap();
            assert_eq!(
                mine["receipts_hex"],
                serde_json::json!([carried[reader].1]),
                "{mine}"
            );
        }
    }

    /// The receipt round trip (ADR-0020 §3): Bob signs a proposal offline;
    /// a **courier** (neither transacting party) submits the bundle and fetches
    /// the receipt to carry home — bumping the fetch count but leaving it
    /// unconfirmed; Bob's own device then fetches over the authenticated channel
    /// and confirms; and the prune sweep reclaims the row only once the confirmed
    /// retention has elapsed. The receipt travels back byte-identical.
    #[test]
    fn dtn_receipt_travels_back_by_courier_then_author_confirms() {
        let mut core = test_core(); // clock = 1000, default 30-day retention
        let alice = Keypair::generate();
        let bob = Keypair::generate();

        // Bob signs a proposal offline; it is bundled and admitted at ingest 1000.
        let proposal = member_proposal(&bob, &alice, 200, 0, 900, 900 + 1_000_000);
        let entry = outbox_entry(&bob, 0, zero(), &proposal, 900);
        let issued = submit_bundle(&mut core, std::slice::from_ref(&entry), 1000);
        let record_hash = issued.payload().outcomes[0].record_hash.to_bytes();
        let bob_key = bob.public_key().to_bytes();
        let bob_addr = Address::from_public_key(bob.public_key()).to_string();

        // A courier fetches Bob's pending receipt (operator/Unix-socket surface).
        // It is sealed to Bob, and inside are the exact bytes the station signed.
        let fetched = call(
            &mut core,
            "receipts_fetch",
            serde_json::json!({ "authors": [bob_addr] }),
        );
        let receipts = fetched["answers"].as_array().unwrap();
        assert_eq!(receipts.len(), 1, "the courier picks up Bob's receipt");
        assert_eq!(fetched["truncated"], false);
        assert_eq!(receipts[0]["author"], bob_addr.as_str());
        let carried = unhex(receipts[0]["answer_hex"].as_str().unwrap()).unwrap();
        let opened = SealedAnswer::parse(carried)
            .unwrap()
            .open(bob.secret_key(), &core.wallet.address.public_key().clone())
            .unwrap();
        assert_eq!(opened.receipt_bytes, receipt::encode_signed(&issued));

        // A courier fetch bumps the count but does NOT confirm — a courier is not
        // the author (ADR-0020 §3). The row is still pending.
        let row = DtnStore::new(&core.db)
            .delivery_of(&record_hash, &bob_key)
            .unwrap()
            .unwrap();
        assert_eq!(row.fetched_count, 1);
        assert!(
            !row.confirmed_delivered,
            "a courier fetch never confirms delivery"
        );

        // Bob's own device fetches over the authenticated channel — scoped to his
        // identity, and this confirms delivery.
        let env = envelope(&bob, "receipts_fetch", serde_json::json!({}));
        let mine = core.route_channel_method(&env).unwrap();
        assert_eq!(mine["receipts_hex"].as_array().unwrap().len(), 1);
        let row = DtnStore::new(&core.db)
            .delivery_of(&record_hash, &bob_key)
            .unwrap()
            .unwrap();
        assert!(
            row.confirmed_delivered,
            "the author's own fetch confirms delivery"
        );

        // Now confirmed, the receipt no longer shows as pending to a courier.
        let after = call(
            &mut core,
            "receipts_fetch",
            serde_json::json!({ "authors": [] }),
        );
        assert!(
            after["answers"].as_array().unwrap().is_empty(),
            "a confirmed receipt is no longer pending"
        );

        // The prune sweep keeps the confirmed row until its retention elapses...
        core.clock.advance(DEFAULT_RECEIPT_RETENTION_SECS - 100); // still within
        assert_eq!(core.do_prune_receipts(), 0, "kept before retention");
        assert!(DtnStore::new(&core.db)
            .delivery_of(&record_hash, &bob_key)
            .unwrap()
            .is_some());

        // ...and reclaims it once past retention (measured from first issue, 1000).
        core.clock.advance(200);
        assert_eq!(core.do_prune_receipts(), 1, "pruned after retention");
        assert!(DtnStore::new(&core.db)
            .delivery_of(&record_hash, &bob_key)
            .unwrap()
            .is_none());
    }

    /// The operator's own-wallet author path: `receipts_ack` confirms a receipt by
    /// record hash, the CLI counterpart to the mobile author fetch. It confirms
    /// only the rows the station's own wallet presented.
    #[test]
    fn dtn_receipts_ack_confirms_by_record_hash() {
        let mut core = test_core();
        let operator = core.station_keypair();
        let own = operator.public_key().to_bytes();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let proposal = member_proposal(&operator, &bob, 150, 0, 900, 900 + 1_000_000);
        let entry = outbox_entry(&operator, 0, zero(), &proposal, 900);
        let issued = submit_bundle(&mut core, std::slice::from_ref(&entry), 1000);
        let record_hash = issued.payload().outcomes[0].record_hash;

        // A member's record is not the operator's to confirm.
        let theirs = outbox_entry(
            &alice,
            0,
            zero(),
            &member_proposal(&alice, &bob, 150, 0, 900, 900 + 1_000_000),
            900,
        );
        let theirs_hash = submit_bundle(&mut core, std::slice::from_ref(&theirs), 1000)
            .payload()
            .outcomes[0]
            .record_hash
            .to_bytes();
        let none = call(
            &mut core,
            "receipts_ack",
            serde_json::json!({ "record_hashes": [hex(&theirs_hash)] }),
        );
        assert_eq!(none["acked"], 0, "only the operator wallet's own rows");
        assert!(
            !DtnStore::new(&core.db)
                .delivery_of(&theirs_hash, &alice.public_key().to_bytes())
                .unwrap()
                .unwrap()
                .confirmed_delivered
        );

        // Ack by hash confirms exactly that delivery row.
        let acked = call(
            &mut core,
            "receipts_ack",
            serde_json::json!({ "record_hashes": [hex(&record_hash.to_bytes())] }),
        );
        assert_eq!(acked["acked"], 1);
        let row = DtnStore::new(&core.db)
            .delivery_of(&record_hash.to_bytes(), &own)
            .unwrap()
            .unwrap();
        assert!(row.confirmed_delivered);

        // A second ack is a no-op (already confirmed), and an unknown hash counts
        // for nothing.
        let again = call(
            &mut core,
            "receipts_ack",
            serde_json::json!({ "record_hashes": [hex(&record_hash.to_bytes()), hex(&[9u8; 32])] }),
        );
        assert_eq!(again["acked"], 0);
    }

    /// A bad-signature entry is refused and seeds **no** delivery row: its `author`
    /// field is not attested (validation, which enforces author == signer, failed),
    /// so it must never inject a receipt into a claimed author's pending queue.
    #[test]
    fn dtn_bad_signature_entry_seeds_no_delivery_row() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let mut bad = outbox_entry(
            &bob,
            0,
            zero(),
            &member_proposal(&bob, &alice, 50, 0, 900, 900 + 1_000_000),
            900,
        );
        // Break the outer signature so validation fails — `author` is now unproven.
        bad.signature = bob.sign(b"not the entry body");
        let record_hash = bad.payload.record_hash().to_bytes();

        let receipt = submit_bundle(&mut core, std::slice::from_ref(&bad), 1000);
        assert!(matches!(
            receipt.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::BadSignature
            }
        ));
        // No delivery row, and nothing pending for anyone.
        assert!(
            DtnStore::new(&core.db)
                .delivery_of(&record_hash, &bob.public_key().to_bytes())
                .unwrap()
                .is_none(),
            "a bad-signature entry must not seed a delivery row"
        );
        let pending = DtnStore::new(&core.db)
            .pending_receipts_for(&[], None, 256)
            .unwrap();
        assert!(pending.receipts.is_empty());
    }

    /// The authenticated channel fetch is scoped to the signer: a member cannot
    /// confirm delivery of *another* member's records by fetching over the channel.
    #[test]
    fn dtn_channel_fetch_cannot_confirm_another_members_records() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let carol = Keypair::generate();
        let proposal = member_proposal(&bob, &alice, 200, 0, 900, 900 + 1_000_000);
        let entry = outbox_entry(&bob, 0, zero(), &proposal, 900);
        let issued = submit_bundle(&mut core, std::slice::from_ref(&entry), 1000);
        let record_hash = issued.payload().outcomes[0].record_hash.to_bytes();

        // Carol fetches over the channel — scoped to her own identity, so she gets
        // nothing, and Bob's row is left unconfirmed.
        let env = envelope(&carol, "receipts_fetch", serde_json::json!({}));
        let carol_result = core.route_channel_method(&env).unwrap();
        assert!(carol_result["receipts_hex"].as_array().unwrap().is_empty());
        assert!(
            !DtnStore::new(&core.db)
                .delivery_of(&record_hash, &bob.public_key().to_bytes())
                .unwrap()
                .unwrap()
                .confirmed_delivered,
            "Carol's fetch must not confirm Bob's record"
        );
    }

    /// Within a bundle, a confirmation admitted after its proposal admits both;
    /// the reversed order refuses the confirmation `not-proposed` (couriers must
    /// keep outbox order — the proposal has not been admitted first).
    #[test]
    fn dtn_confirmation_needs_its_proposal_admitted_first() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        enroll(&core, &bob);
        let proposal = member_proposal(&alice, &bob, 300, 0, 900, 900 + 1_000_000);
        let confirmation = member_confirmation(&bob, &proposal, 950);
        let p_entry = outbox_entry(&alice, 0, zero(), &proposal, 900);
        let c_entry = outbox_entry(&bob, 0, zero(), &confirmation, 950);

        // Reversed: confirmation before proposal in the same bundle.
        let receipt = submit_bundle(&mut core, &[c_entry, p_entry], 1000);
        assert!(
            matches!(
                receipt.payload().outcomes[0].disposition,
                Disposition::Refused {
                    reason: RefusalReason::NotProposed
                }
            ),
            "a confirmation whose proposal is not yet admitted is refused not-proposed"
        );
        assert!(
            matches!(
                receipt.payload().outcomes[1].disposition,
                Disposition::Admitted { .. }
            ),
            "the proposal still admits"
        );
        // The transaction is Proposed (not Confirmed) — the confirmation did not
        // land. A courier that keeps outbox order (proposal first) would settle
        // it; that forward path is the happy-path test.
        assert!(matches!(
            tx_state(&core, &proposal.payload.id),
            Some(TransactionState::Proposed { .. })
        ));
    }

    /// A Tier-2 confirmation carried over DTN is held to the **same** reputation-
    /// staking bar the live paths enforce: once bootstrap grace has
    /// ended, a confirmer below the Member band is refused `tier2-stake` — the
    /// DTN path is not a way around the gate. Pins the shared
    /// `tier2_confirmation_gate`.
    #[test]
    fn dtn_tier2_confirmation_is_held_to_the_staking_bar() {
        let mut core = established_core(); // clock = TEN_MONTHS
        let now = core.clock.now();
        // End bootstrap grace: three established members exist.
        rrn_reputation::testutil::establish_members(&core.db, &core.station_keypair(), 3, now);

        let sender = Keypair::generate();
        let alice = Keypair::generate(); // fresh — below the Member band; the confirmer
        enroll(&core, &sender);
        enroll(&core, &alice);
        // A Tier-2 payment (10 Commons ≥ 5) to alice, signed offline.
        let proposal = member_proposal(&sender, &alice, 1000, 0, now - 1000, now + 1_000_000);
        assert_eq!(proposal.payload.effective_tier(), 2, "a Tier-2 amount");
        let confirmation = member_confirmation(&alice, &proposal, now - 500);
        let entries = [
            outbox_entry(&sender, 0, zero(), &proposal, now - 1000),
            outbox_entry(&alice, 0, zero(), &confirmation, now - 500),
        ];

        let receipt = submit_bundle(&mut core, &entries, now);
        assert!(
            matches!(
                receipt.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ),
            "the proposal admits"
        );
        assert!(
            matches!(
                receipt.payload().outcomes[1].disposition,
                Disposition::Refused {
                    reason: RefusalReason::Tier2Stake
                }
            ),
            "the confirmation is gated by the Tier-2 staking bar, not bypassed"
        );
        // The confirmation did not land — the transaction stays Proposed.
        assert!(matches!(
            tx_state(&core, &proposal.payload.id),
            Some(TransactionState::Proposed { .. })
        ));
    }

    /// The Tier-2 staking gate judges only a transaction still open to
    /// confirmation: a confirmation of a closed Tier-2 transaction by a confirmer
    /// below the Member band is refused the final `tx-closed`, never the
    /// transient `tier2-stake` (which would keep a wallet carrying it forever).
    #[test]
    fn a_tier2_confirmation_of_a_closed_transaction_is_tx_closed_not_tier2_stake() {
        let mut core = established_core(); // clock = TEN_MONTHS
        let now = core.clock.now();
        rrn_reputation::testutil::establish_members(&core.db, &core.station_keypair(), 3, now);

        let sender = Keypair::generate();
        let alice = Keypair::generate(); // fresh — below the Member band
        enroll(&core, &sender);
        enroll(&core, &alice);
        let proposal = member_proposal(&sender, &alice, 1000, 0, now - 1000, now + 1_000_000);
        assert_eq!(proposal.payload.effective_tier(), 2);
        let r = submit_bundle(
            &mut core,
            &[outbox_entry(&sender, 0, zero(), &proposal, now - 1000)],
            now,
        );
        assert!(matches!(
            r.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));
        // The sender withdraws it: the transaction is closed.
        Engine::new(&core.db, core.station_keypair())
            .cancel_proposal(
                &proposal.payload.id,
                rrn_ledger::state::CancelReason::WithdrawnBySender,
                now,
            )
            .unwrap();

        let confirmation = member_confirmation(&alice, &proposal, now - 500);
        let r = submit_bundle(
            &mut core,
            &[outbox_entry(&alice, 0, zero(), &confirmation, now - 500)],
            now,
        );
        assert_eq!(
            r.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::TransactionClosed
            }
        );
    }

    /// The params a `rrn list` invocation sends for a plain Goods listing.
    fn create_params(title: &str) -> serde_json::Value {
        serde_json::json!({
            "surface": "goods",
            "category": "food",
            "title": title,
            "description": "Picked this week.",
            "amount_centi": 250,
            "capacity": 12,
        })
    }

    #[test]
    fn cli_creates_a_listing_that_browse_finds_immediately() {
        let mut core = test_core();
        let created = call(
            &mut core,
            "marketplace_create_listing",
            create_params("Squash"),
        );
        let listing_id = created["listing_id"].as_str().unwrap().to_string();
        assert_eq!(listing_id.len(), 64, "a content address in hex");

        // Findable in the same process, without waiting for the boot rebuild —
        // the create path reindexes rather than leaving that to the next start.
        let browsed = call(&mut core, "marketplace_search", serde_json::Value::Null);
        let rows = browsed["listings"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["title"], "Squash");
        assert_eq!(rows[0]["listing_id"], listing_id);
        // The station is the provider on this path: an operator's listing is
        // published under the station's own identity.
        assert_eq!(rows[0]["provider"], core.wallet.address.to_string());

        // And the detail read agrees with the card.
        let detail = call(
            &mut core,
            "marketplace_listing",
            serde_json::json!({ "listing_id": listing_id }),
        );
        assert_eq!(detail["state"], "active");
        assert_eq!(detail["description"], "Picked this week.");
        assert_eq!(detail["availability"]["capacity"], 12);
    }

    #[test]
    fn cli_edits_a_listing_and_the_id_holds_while_the_fields_change() {
        let mut core = test_core();
        let created = call(
            &mut core,
            "marketplace_create_listing",
            create_params("Squash"),
        );
        let listing_id = created["listing_id"].as_str().unwrap().to_string();

        // Patch price and description; leave capacity and everything else alone.
        let edited = call(
            &mut core,
            "marketplace_edit_listing",
            serde_json::json!({
                "listing_id": listing_id,
                "amount_centi": 999,
                "description": "Now half price.",
            }),
        );
        // A listing's content address is its identity — an edit never moves it.
        assert_eq!(edited["listing_id"], listing_id);

        let detail = call(
            &mut core,
            "marketplace_listing",
            serde_json::json!({ "listing_id": listing_id }),
        );
        assert_eq!(detail["amount_centi"], 999);
        assert_eq!(detail["description"], "Now half price.");
        // A field the patch did not name is carried from the current listing.
        assert_eq!(detail["availability"]["capacity"], 12);
        assert_eq!(detail["state"], "active");

        // An empty patch is refused rather than written as a no-op.
        let err = call_err(
            &mut core,
            "marketplace_edit_listing",
            serde_json::json!({ "listing_id": listing_id }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);

        // So is editing a listing that does not exist.
        let err = call_err(
            &mut core,
            "marketplace_edit_listing",
            serde_json::json!({ "listing_id": "00".repeat(32), "amount_centi": 100 }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn editing_a_price_alone_keeps_the_pricing_model() {
        let mut core = test_core();
        // A negotiable listing, edited with only a new price, stays negotiable —
        // the untouched half of pricing is carried from the current listing.
        let mut params = create_params("Firewood, make an offer");
        params["negotiable"] = serde_json::json!(true);
        let listing_id = call(&mut core, "marketplace_create_listing", params)["listing_id"]
            .as_str()
            .unwrap()
            .to_string();

        call(
            &mut core,
            "marketplace_edit_listing",
            serde_json::json!({ "listing_id": listing_id, "amount_centi": 250 }),
        );
        let detail = call(
            &mut core,
            "marketplace_listing",
            serde_json::json!({ "listing_id": listing_id }),
        );
        assert_eq!(detail["amount_centi"], 250);
        assert_eq!(detail["pricing_model"], "negotiable");
        assert_eq!(detail["negotiable"], true);
    }

    #[test]
    fn a_created_listings_oracle_tier_follows_the_price_unless_it_is_given() {
        let mut core = test_core();
        // Under 5 Commons → tier 1; at or above → tier 2 (the oracle-tier ladder).
        let mut params = create_params("Cheap squash");
        params["amount_centi"] = serde_json::json!(499);
        assert_eq!(
            call(&mut core, "marketplace_create_listing", params)["oracle_tier"],
            1
        );

        let mut params = create_params("Dear squash");
        params["amount_centi"] = serde_json::json!(500);
        assert_eq!(
            call(&mut core, "marketplace_create_listing", params)["oracle_tier"],
            2
        );

        // An explicit tier overrides the suggestion.
        let mut params = create_params("Squash, tier by hand");
        params["amount_centi"] = serde_json::json!(100);
        params["oracle_tier"] = serde_json::json!(2);
        assert_eq!(
            call(&mut core, "marketplace_create_listing", params)["oracle_tier"],
            2
        );

        // And one outside the Phase-1 range is the caller's mistake.
        let mut params = create_params("Squash, tier 9");
        params["oracle_tier"] = serde_json::json!(9);
        assert_eq!(
            call_err(&mut core, "marketplace_create_listing", params).code,
            rpc::INVALID_PARAMS
        );
    }

    #[test]
    fn creating_a_listing_refuses_a_bad_surface_category_and_price() {
        let mut core = test_core();

        let mut params = create_params("Squash");
        params["surface"] = serde_json::json!("livestock");
        let err = call_err(&mut core, "marketplace_create_listing", params);
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert!(err.message.contains("livestock"), "{}", err.message);

        let mut params = create_params("Squash");
        params["category"] = serde_json::json!("cryptocurrency");
        let err = call_err(&mut core, "marketplace_create_listing", params);
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert!(err.message.contains("cryptocurrency"), "{}", err.message);

        // A negative price is a subsidy, legal only on the Commons surface.
        let mut params = create_params("Squash, but we pay you");
        params["amount_centi"] = serde_json::json!(-250);
        assert_eq!(
            call_err(&mut core, "marketplace_create_listing", params).code,
            rpc::INVALID_PARAMS
        );

        let mut params = create_params("Watch the grain store");
        params["surface"] = serde_json::json!("commons");
        params["amount_centi"] = serde_json::json!(-250);
        call(&mut core, "marketplace_create_listing", params);
    }

    #[test]
    fn a_fixed_price_recurring_listing_must_be_priced_in_the_contract_range() {
        let mut core = test_core();
        // `rrn list services ... --every weekly --price 60`: no contract could
        // charge 60 Commons a period, and nothing else could be agreed, so the
        // listing is refused up front (ADR-0010, Clarification 2026-10-09).
        let weekly_at = |amount_centi: i64| {
            let mut params = create_params("Weekly house clean");
            params["surface"] = serde_json::json!("services");
            params["category"] = serde_json::json!("education");
            params["amount_centi"] = serde_json::json!(amount_centi);
            params["every"] = serde_json::json!("weekly");
            params["periods"] = serde_json::json!(4);
            params
        };
        let err = call_err(&mut core, "marketplace_create_listing", weekly_at(6_000));
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert!(
            err.message.contains("fixed-price recurring"),
            "{}",
            err.message
        );

        // Inviting offers makes 60 Commons an opening ask, which is allowed; the
        // contract bounds whatever is agreed.
        let mut params = weekly_at(6_000);
        params["negotiable"] = serde_json::json!(true);
        call(&mut core, "marketplace_create_listing", params);

        // Inside the range a fixed price is fine.
        call(&mut core, "marketplace_create_listing", weekly_at(4_999));
    }

    #[test]
    fn availability_keeps_only_what_the_surface_means_by_it() {
        let mut core = test_core();
        // A Services listing's capacity is dropped and its slot kept; the Goods
        // case is covered by the create test above.
        let mut params = create_params("Cart repair, by appointment");
        params["surface"] = serde_json::json!("services");
        params["category"] = serde_json::json!("tools");
        params["next_slot"] = serde_json::json!(NOW + 3_600);
        let created = call(&mut core, "marketplace_create_listing", params);

        let detail = call(
            &mut core,
            "marketplace_listing",
            serde_json::json!({ "listing_id": created["listing_id"] }),
        );
        assert!(detail["availability"]["capacity"].is_null());
        assert_eq!(detail["availability"]["next_slot"], NOW + 3_600);

        // Zero units is a provider saying "sold out", not an error.
        let mut params = create_params("Squash, all gone");
        params["capacity"] = serde_json::json!(0);
        let created = call(&mut core, "marketplace_create_listing", params);
        let detail = call(
            &mut core,
            "marketplace_listing",
            serde_json::json!({ "listing_id": created["listing_id"] }),
        );
        assert_eq!(detail["availability"]["status"], "unavailable");
    }

    #[test]
    fn closing_a_listing_takes_it_off_browse_and_keeps_it_in_my_listings() {
        let mut core = test_core();
        let created = call(
            &mut core,
            "marketplace_create_listing",
            create_params("Squash"),
        );
        let listing_id = created["listing_id"].as_str().unwrap().to_string();

        let closed = call(
            &mut core,
            "marketplace_close_listing",
            serde_json::json!({ "listing_id": listing_id }),
        );
        // Never `expiration_reached`: a station may not claim a provider
        // withdrew, and this path is the provider withdrawing.
        assert_eq!(closed["reason"], "provider_closed");

        let browsed = call(&mut core, "marketplace_search", serde_json::Value::Null);
        assert!(browsed["listings"].as_array().unwrap().is_empty());

        // Off offer but not gone: a closed listing that vanished would read as
        // deleted to the provider who closed it.
        let mine = call(
            &mut core,
            "marketplace_my_listings",
            serde_json::Value::Null,
        );
        let rows = mine["listings"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["state"], "closed");
        assert_eq!(rows[0]["close_reason"], "provider_closed");

        // Closing it twice is the caller's mistake, reported as such.
        let err = call_err(
            &mut core,
            "marketplace_close_listing",
            serde_json::json!({ "listing_id": listing_id }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn closing_someone_elses_listing_is_refused() {
        let mut core = test_core();
        // Published by another member, so the station is not its provider.
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Not yours to withdraw", None);
        publish(&mut core, &provider, &listing);

        let err = call_err(
            &mut core,
            "marketplace_close_listing",
            serde_json::json!({ "listing_id": hex(&listing.id.to_bytes()) }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        // Still on offer.
        let browsed = call(&mut core, "marketplace_search", serde_json::Value::Null);
        assert_eq!(browsed["listings"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn my_listings_shows_only_the_stations_own_newest_first() {
        let mut core = test_core();
        let other = Keypair::generate();
        let theirs = test_listing(&other, "Someone else's squash", None);
        publish(&mut core, &other, &theirs);

        // The core's clock does not move, so both of these are created at NOW and
        // the tie-break on listing id is what orders them deterministically.
        call(
            &mut core,
            "marketplace_create_listing",
            create_params("Mine A"),
        );
        call(
            &mut core,
            "marketplace_create_listing",
            create_params("Mine B"),
        );

        let mine = call(
            &mut core,
            "marketplace_my_listings",
            serde_json::Value::Null,
        );
        let rows = mine["listings"].as_array().unwrap();
        assert_eq!(rows.len(), 2, "another member's listing is not mine");
        let titles: Vec<&str> = rows.iter().map(|r| r["title"].as_str().unwrap()).collect();
        assert!(titles.contains(&"Mine A") && titles.contains(&"Mine B"));
        for row in rows {
            assert_eq!(row["provider"], core.wallet.address.to_string());
            assert_eq!(row["state"], "active");
        }
    }

    #[test]
    fn a_need_matches_the_listing_that_answers_it() {
        let mut core = test_core();
        // Someone else is offering food; the station announces it wants food.
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Winter squash, by the crate", None);
        publish(&mut core, &provider, &listing);

        let announced = call(
            &mut core,
            "marketplace_announce_need",
            serde_json::json!({
                "category": "food",
                "quantity_needed": 6,
                "max_price_centi": 300,
                "valid_until": NOW + 10_000,
            }),
        );
        let seq = announced["seq"].as_u64().unwrap();
        assert!(seq > 0, "a need is named by its log seq");

        let matched = call(&mut core, "marketplace_matches", serde_json::Value::Null);
        let needs = matched["needs"].as_array().unwrap();
        assert_eq!(needs.len(), 1);
        assert_eq!(needs[0]["seq"], seq);
        assert_eq!(needs[0]["expired"], false);
        let listings = needs[0]["listings"].as_array().unwrap();
        assert_eq!(listings.len(), 1);
        assert_eq!(listings[0]["title"], "Winter squash, by the crate");

        // Asking for that one need by seq is the same answer.
        let one = call(
            &mut core,
            "marketplace_matches",
            serde_json::json!({ "seq": seq }),
        );
        assert_eq!(one["needs"].as_array().unwrap().len(), 1);

        // A seq that is not one of ours is a caller mistake, not an empty list.
        let err = call_err(
            &mut core,
            "marketplace_matches",
            serde_json::json!({ "seq": 9_999 }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn a_needs_price_ceiling_and_expiry_both_bound_its_matches() {
        let mut core = test_core();
        let provider = Keypair::generate();
        // Priced at 250 by `test_listing`.
        let listing = test_listing(&provider, "Winter squash", None);
        publish(&mut core, &provider, &listing);

        // A ceiling under the asking price matches nothing.
        call(
            &mut core,
            "marketplace_announce_need",
            serde_json::json!({
                "category": "food",
                "quantity_needed": 1,
                "max_price_centi": 100,
                "valid_until": NOW + 10_000,
            }),
        );
        // An expired need matches nothing whatever is on offer, and says why.
        call(
            &mut core,
            "marketplace_announce_need",
            serde_json::json!({
                "category": "food",
                "quantity_needed": 1,
                "valid_until": NOW - 1,
            }),
        );

        let matched = call(&mut core, "marketplace_matches", serde_json::Value::Null);
        let needs = matched["needs"].as_array().unwrap();
        assert_eq!(needs.len(), 2);
        assert_eq!(needs[0]["expired"], false);
        assert!(needs[0]["listings"].as_array().unwrap().is_empty());
        assert_eq!(needs[1]["expired"], true);
        assert!(needs[1]["listings"].as_array().unwrap().is_empty());
    }

    #[test]
    fn announcing_a_need_refuses_an_unknown_category_and_a_zero_quantity() {
        let mut core = test_core();
        let err = call_err(
            &mut core,
            "marketplace_announce_need",
            serde_json::json!({
                "category": "cryptocurrency",
                "quantity_needed": 1,
                "valid_until": NOW + 10_000,
            }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);

        let err = call_err(
            &mut core,
            "marketplace_announce_need",
            serde_json::json!({
                "category": "food",
                "quantity_needed": 0,
                "valid_until": NOW + 10_000,
            }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn the_cli_and_the_mobile_read_the_same_browse() {
        let mut core = test_core();
        call(
            &mut core,
            "marketplace_create_listing",
            create_params("Squash"),
        );

        // Same query, two transports, one answer — the point of routing both
        // through `run_marketplace_search`.
        let over_socket = call(&mut core, "marketplace_search", serde_json::json!({}));
        let mobile = Keypair::generate();
        let env = envelope(&mobile, "marketplace_search", serde_json::json!({}));
        let over_channel = core.route_channel_method(&env).unwrap();
        assert_eq!(over_socket, over_channel);
    }

    #[test]
    fn browse_over_the_socket_clamps_an_oversized_limit_too() {
        let mut core = test_core();
        let provider = Keypair::generate();
        for i in 0..(marketplace_view::MAX_SEARCH_LIMIT + 1) {
            let listing = test_listing(&provider, &format!("Crate {i} of squash"), None);
            publish(&mut core, &provider, &listing);
        }
        let browsed = call(
            &mut core,
            "marketplace_search",
            serde_json::json!({ "limit": 100_000 }),
        );
        assert_eq!(
            browsed["listings"].as_array().unwrap().len(),
            marketplace_view::MAX_SEARCH_LIMIT
        );
    }

    #[test]
    fn a_replicated_listing_reaches_browse_but_an_impostors_does_not() {
        // Replication is the replica's job (ADR-0020 §7).
        let mut core = test_core().with_role(crate::config::StationRole::Replica);
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Winter squash", None);

        // Arriving by gossip rather than by a local append — the path that
        // bypasses every append guard.
        let signed = rrn_crypto::signed::SignedPayload::sign(listing.clone(), &provider);
        let entry = WireEntry {
            signer: signed.signer.to_bytes().to_vec(),
            signature: signed.signature.to_bytes().to_vec(),
            bytes: to_canonical_bytes(listing.clone()),
        };
        assert_eq!(core.do_append_entries(vec![entry]), Some(1));

        let env = envelope(&provider, "marketplace_search", serde_json::json!({}));
        let result = core.route_channel_method(&env).unwrap();
        assert_eq!(result["listings"].as_array().unwrap().len(), 1);

        // A listing someone else signed in the provider's name is validly
        // *signed* — so gossip accepts the entry — and is still not a listing,
        // because replay refuses a creation record whose signer is not the
        // provider. It must not reach browse.
        let impostor = Keypair::generate();
        let forged = test_listing(&provider, "Squash that is not on offer", None);
        let signed = rrn_crypto::signed::SignedPayload::sign(forged.clone(), &impostor);
        let entry = WireEntry {
            signer: signed.signer.to_bytes().to_vec(),
            signature: signed.signature.to_bytes().to_vec(),
            bytes: to_canonical_bytes(forged),
        };
        assert_eq!(core.do_append_entries(vec![entry]), Some(1));

        let result = core.route_channel_method(&env).unwrap();
        let listings = result["listings"].as_array().unwrap();
        assert_eq!(listings.len(), 1);
        assert_eq!(listings[0]["title"], "Winter squash");
    }

    #[test]
    fn the_index_is_rebuilt_from_the_log_at_startup() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let listing = test_listing(&provider, "Winter squash", None);

        // Appended with no reindex — the state a station is in when its index
        // directory was deleted, or written by a version that did not maintain
        // one. Browse is empty until the rebuild runs.
        append_to_log(&core, &provider, &listing);

        let env = envelope(&provider, "marketplace_search", serde_json::json!({}));
        let before = core.route_channel_method(&env).unwrap();
        assert!(before["listings"].as_array().unwrap().is_empty());

        core.rebuild_listing_index();

        let after = core.route_channel_method(&env).unwrap();
        assert_eq!(after["listings"].as_array().unwrap().len(), 1);
    }

    // --- service contract charge sweep ----------------------

    use rrn_marketplace::contract::{
        append_contract_termination, append_service_contract, ContractId, ContractTermination,
        ContractTerms, ServiceContract, TerminatedBy,
    };
    use rrn_marketplace::inquiry::{
        append_inquiry_closed, append_inquiry_opened, InquiryClosed, InquiryOpened, InquiryOutcome,
    };
    use rrn_marketplace::listing::{Frequency, RecurringTerms};

    const CONTRACT_PRICE: i64 = 500;
    const CONTRACT_PERIODS: u32 = 4;
    const CONTRACT_NOTICE_DAYS: u32 = 7;
    const CONTRACT_PENALTY: i64 = 300;
    const WEEK_SECS: i64 = 7 * 86_400;
    /// A debt floor deep enough that a long contract's charges never reach it,
    /// for the tests about billing cadence rather than the floor.
    const DEEP_FLOOR: i64 = -1_000_000;

    /// A recurring weekly services listing in the station's own community, open
    /// to a fresh buyer (min reputation 0).
    fn recurring_listing(provider: &Keypair) -> Listing {
        Listing::new(
            Address::from_public_key(provider.public_key()),
            VOUCH_COMMUNITY.into(),
            Surface::Services,
            "education".into(),
            "Weekly house clean".into(),
            "Every Tuesday.".into(),
            Pricing {
                amount_centi: CONTRACT_PRICE,
                model: PricingModel::Fixed,
                negotiable: false,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: None,
                next_slot: Some(NOW + WEEK_SECS),
            },
            Requirements {
                min_reputation: 0.0,
                community_member_only: false,
                federation_only: false,
            },
            2,
            false,
            NOW,
            None,
        )
        .unwrap()
        .with_recurring(RecurringTerms {
            frequency: Frequency::Weekly,
            duration_periods: CONTRACT_PERIODS,
            notice_period_days: CONTRACT_NOTICE_DAYS,
            early_termination_penalty_centi: CONTRACT_PENALTY,
        })
    }

    /// Stands up a whole valid contract on the core's log — recurring listing,
    /// buyer's inquiry, provider's grant at the listed price, buyer's signed
    /// contract starting at `NOW` — and returns the contract's id and parties.
    /// Seeds the chain a contract is born from — a recurring listing, the buyer's
    /// inquiry, and the provider's agreed close — and returns the listing and the
    /// inquiry's id. Both [`seed_contract`] and the channel test build a contract
    /// on top of this, one appending it directly and one routing a buyer-signed
    /// one through the mobile channel.
    fn seed_agreed_inquiry(
        core: &Core,
        provider: &Keypair,
        buyer: &Keypair,
    ) -> (Listing, rrn_marketplace::inquiry::InquiryId) {
        let station_pk = core.station_keypair().public_key();
        let listing = recurring_listing(provider);
        let buyer_addr = Address::from_public_key(buyer.public_key());

        let mut log = AppendLog::new(&core.db);
        append_listing_created(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(listing.clone(), provider),
            NOW,
        )
        .unwrap();

        let opened =
            InquiryOpened::new(listing.id, buyer_addr, "Sign me up.".into(), None, NOW).unwrap();
        let inquiry_id = opened.inquiry_id;
        append_inquiry_opened(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(opened, buyer),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap();
        append_inquiry_closed(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(
                InquiryClosed {
                    inquiry_id,
                    outcome: InquiryOutcome::Agreed {
                        final_price_centi: CONTRACT_PRICE,
                    },
                    closed_at: NOW,
                },
                provider,
            ),
            &station_pk,
            NOW,
        )
        .unwrap();
        (listing, inquiry_id)
    }

    /// The terms every seeded contract commits to, matching [`recurring_listing`]'s
    /// cadence and the agreed price.
    fn seed_contract_terms() -> ContractTerms {
        ContractTerms {
            frequency: Frequency::Weekly,
            duration_periods: CONTRACT_PERIODS,
            commons_per_period_centi: CONTRACT_PRICE,
            performance_metrics: std::collections::BTreeMap::new(),
            notice_period_days: CONTRACT_NOTICE_DAYS,
            early_termination_penalty_centi: CONTRACT_PENALTY,
        }
    }

    /// Seeds a weekly contract between `provider` and an enrolled `buyer`, so the
    /// buyer's -20.00 floor covers all four 5.00 periods and the charge sweep's
    /// floor check passes until a test spends that headroom elsewhere.
    fn seed_contract(core: &Core, provider: &Keypair, buyer: &Keypair) -> ContractId {
        enroll(core, buyer);
        let (listing, inquiry_id) = seed_agreed_inquiry(core, provider, buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            buyer_addr,
            provider_addr,
            seed_contract_terms(),
            NOW,
        )
        .unwrap();
        let contract_id = contract.contract_id;
        let mut log = AppendLog::new(&core.db);
        append_service_contract(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(contract, buyer),
            &core.station_keypair().public_key(),
            NOW,
        )
        .unwrap();
        contract_id
    }

    /// Seeds a one-off goods inquiry the *station wallet* opened — the buyer the
    /// `marketplace_settle_inquiry` path settles as. `agreed` closes it at that
    /// price (provider-granted); `None` leaves it open. Returns the listing and id.
    fn seed_station_inquiry(
        core: &Core,
        provider: &Keypair,
        agreed: Option<i64>,
    ) -> (Listing, rrn_marketplace::inquiry::InquiryId) {
        seed_station_inquiry_until(core, provider, agreed, Some(NOW + 10_000))
    }

    fn seed_station_inquiry_until(
        core: &Core,
        provider: &Keypair,
        agreed: Option<i64>,
        expires_at: Option<i64>,
    ) -> (Listing, rrn_marketplace::inquiry::InquiryId) {
        let station = core.station_keypair();
        let station_pk = station.public_key();
        // Negotiable so the grant can settle on a price above the listed one,
        // which lets the test prove the payment carries the *agreed* price.
        let listing = Listing::new(
            Address::from_public_key(provider.public_key()),
            "blue_ridge_collective".into(),
            Surface::Goods,
            "food".into(),
            "Seed potatoes".into(),
            "Picked this week.".into(),
            Pricing {
                amount_centi: 250,
                model: PricingModel::Negotiable,
                negotiable: true,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: Some(12),
                next_slot: None,
            },
            Requirements {
                min_reputation: 0.0,
                community_member_only: false,
                federation_only: false,
            },
            1,
            false,
            NOW - 100,
            expires_at,
        )
        .unwrap();

        let mut log = AppendLog::new(&core.db);
        append_listing_created(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(listing.clone(), provider),
            NOW,
        )
        .unwrap();

        // The buyer's opening offer is the price the grant settles on — the
        // provider may only agree at the buyer's standing offer.
        let opened = InquiryOpened::new(
            listing.id,
            core.wallet.address,
            "I'll take it.".into(),
            agreed,
            NOW,
        )
        .unwrap();
        let inquiry_id = opened.inquiry_id;
        append_inquiry_opened(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(opened, &station),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap();
        if let Some(final_price_centi) = agreed {
            append_inquiry_closed(
                &mut log,
                rrn_crypto::signed::SignedPayload::sign(
                    InquiryClosed {
                        inquiry_id,
                        outcome: InquiryOutcome::Agreed { final_price_centi },
                        closed_at: NOW,
                    },
                    provider,
                ),
                &station_pk,
                NOW,
            )
            .unwrap();
        }
        (listing, inquiry_id)
    }

    fn settle_req(inquiry_id: &rrn_marketplace::inquiry::InquiryId) -> rpc::Request {
        rpc::Request {
            id: "1".into(),
            method: "marketplace_settle_inquiry".into(),
            params: serde_json::json!({ "inquiry_id": hex(&inquiry_id.to_bytes()) }),
        }
    }

    #[test]
    fn settling_an_agreed_inquiry_pays_the_provider_at_the_agreed_price() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry(&core, &provider, Some(400));
        let provider_addr = Address::from_public_key(provider.public_key());

        let v = core.handle_call(&settle_req(&inquiry_id)).unwrap();
        assert_eq!(v["state"], "Proposed");
        let tx_id = v["tx_id"].as_str().unwrap().to_string();

        // The proposal stands on the log: from the station, to the provider, at the
        // granted price, and linked to the listing so settlement can attest the sale.
        let snapshot = rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey(),
        )
        .unwrap();
        let state = snapshot.get(&parse_tx_id(&tx_id).unwrap()).unwrap();
        let proposal = proposal_of(state).unwrap();
        assert_eq!(proposal.sender, core.wallet.address);
        assert_eq!(proposal.receiver, provider_addr);
        assert_eq!(proposal.amount_centi, 400);
        assert_eq!(sale_claim(state).map(|c| c.listing_id), Some(listing.id));
        assert!(proposal
            .memo
            .as_deref()
            .unwrap()
            .starts_with("Seed potatoes · #"));
    }

    #[test]
    fn settling_the_same_agreement_twice_returns_the_one_payment() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (_listing, inquiry_id) = seed_station_inquiry(&core, &provider, Some(400));

        let first = core.handle_call(&settle_req(&inquiry_id)).unwrap();
        let second = core.handle_call(&settle_req(&inquiry_id)).unwrap();
        assert_eq!(first["tx_id"], second["tx_id"]);

        // Only one proposal was ever appended — the second call found the first.
        let count = rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey(),
        )
        .unwrap()
        .iter()
        .count();
        assert_eq!(count, 1);
    }

    #[test]
    fn an_inquiry_that_is_not_agreed_cannot_be_settled() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (_listing, inquiry_id) = seed_station_inquiry(&core, &provider, None);

        let err = core.handle_call(&settle_req(&inquiry_id)).unwrap_err();
        assert!(err.message().contains("not agreed"), "{}", err.message());
    }

    #[test]
    fn only_the_inquirys_buyer_may_settle_it() {
        let mut core = test_core();
        // Here the buyer is a third party, not the station wallet.
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let (_listing, inquiry_id) = seed_agreed_inquiry(&core, &provider, &buyer);

        let err = core.handle_call(&settle_req(&inquiry_id)).unwrap_err();
        assert!(err.message().contains("buyer"), "{}", err.message());
    }

    // --- which settled payments consume stock -----------------------------

    /// Proposes `amount` from `payer` to `payee` naming `listing`, and has the
    /// payee confirm it, both at the core's clock. Returns the transaction.
    fn pay_naming_listing(
        core: &Core,
        payer: &Keypair,
        payee: &Keypair,
        amount: i64,
        listing: &Listing,
    ) -> TransactionId {
        let now = core.clock.now();
        let nonce = rrn_ledger::state::LedgerSnapshot::derive(
            &AppendLog::new(&core.db),
            &core.station_pubkey(),
        )
        .unwrap()
        .next_nonce(&payer.public_key().to_bytes());
        let proposal = TransactionProposal::new(
            Address::from_public_key(payer.public_key()),
            Address::from_public_key(payee.public_key()),
            amount,
            None,
            nonce,
            now,
            now + PROPOSAL_TTL_SECS,
        )
        .with_listing(ListingRef(listing.id.to_bytes()));
        let tx_id = proposal.id;
        Engine::new(&core.db, core.station_keypair())
            .submit_proposal(SignedProposal::sign(proposal, payer), now)
            .unwrap();
        confirm_as(core, payee, tx_id);
        tx_id
    }

    /// The receiver `kp` confirms `tx_id` at the core's clock.
    fn confirm_as(core: &Core, kp: &Keypair, tx_id: TransactionId) {
        let now = core.clock.now();
        let confirmation = TransactionConfirmation {
            proposal_id: tx_id,
            confirmer: Address::from_public_key(kp.public_key()),
            confirmed_at: now,
        };
        Engine::new(&core.db, core.station_keypair())
            .submit_confirmation(SignedConfirmation::sign(confirmation, kp), now)
            .unwrap();
    }

    /// Runs the settlement sweep once every confirmed payment is due: a 10 s
    /// window, then 11 s on, so the seeded listing (on offer until
    /// `NOW + 10_000`) is still active when the sweep attests.
    fn sweep_after_window(core: &mut Core) -> usize {
        core.settlement = SettlementConfig::uniform(10);
        core.clock.advance(11);
        core.do_sweep()
    }

    /// The listing's remaining stock, read from the log; panics unless it is
    /// still on offer.
    fn stock_left(core: &Core, listing: &Listing) -> u32 {
        match rrn_marketplace::lifecycle::compute_state(
            &AppendLog::new(&core.db),
            &listing.id,
            &core.station_pubkey(),
            core.clock.now(),
        )
        .unwrap()
        {
            Some(ListingState::Active(l)) => l.availability.capacity.unwrap(),
            other => panic!("listing is not on offer: {other:?}"),
        }
    }

    /// How many sale attestations the log holds for `listing`.
    fn attestations(core: &Core, listing: &Listing) -> usize {
        rrn_marketplace::lifecycle::listing_records(
            &AppendLog::new(&core.db),
            &listing.id,
            &core.station_pubkey(),
        )
        .unwrap()
        .consumed
        .len()
    }

    fn is_settled(core: &Core, tx_id: &TransactionId) -> bool {
        matches!(
            rrn_ledger::state::LedgerSnapshot::derive(
                &AppendLog::new(&core.db),
                &core.station_pubkey()
            )
            .unwrap()
            .get(tx_id),
            Some(TransactionState::Settled { .. })
        )
    }

    /// The station wallet pays `provider` the agreed price of `inquiry_id`
    /// through `marketplace_settle_inquiry`, and the provider confirms.
    fn settle_and_confirm(
        core: &mut Core,
        provider: &Keypair,
        inquiry_id: &rrn_marketplace::inquiry::InquiryId,
    ) -> TransactionId {
        let v = core.handle_call(&settle_req(inquiry_id)).unwrap();
        let tx_id = parse_tx_id(v["tx_id"].as_str().unwrap()).unwrap();
        confirm_as(core, provider, tx_id);
        tx_id
    }

    #[test]
    fn a_payment_naming_someone_elses_listing_consumes_no_stock() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, _) = seed_station_inquiry(&core, &provider, None);
        // Two keys of one member: the first pays the second, naming a
        // competitor's listing each time.
        let (a1, a2) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &a1);
        enroll(&core, &a2);
        let txs: Vec<_> = (0..5)
            .map(|_| pay_naming_listing(&core, &a1, &a2, 1, &listing))
            .collect();

        assert_eq!(sweep_after_window(&mut core), 5);
        for tx in &txs {
            assert!(is_settled(&core, tx), "every payment still settles");
        }
        assert_eq!(attestations(&core, &listing), 0);
        assert_eq!(stock_left(&core, &listing), 12);
    }

    #[test]
    fn a_payment_to_the_provider_without_an_agreement_consumes_no_stock() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, _) = seed_station_inquiry(&core, &provider, None);
        let a = Keypair::generate();
        enroll(&core, &a);
        let tx = pay_naming_listing(&core, &a, &provider, 1, &listing);

        assert_eq!(sweep_after_window(&mut core), 1);
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 0);
        assert_eq!(stock_left(&core, &listing), 12);
    }

    #[test]
    fn an_agreed_purchase_consumes_exactly_one_unit() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry(&core, &provider, Some(400));
        settle_and_confirm(&mut core, &provider, &inquiry_id);
        assert_eq!(sweep_after_window(&mut core), 1);
        assert_eq!(stock_left(&core, &listing), 11);

        // A second payment at the agreed price, made directly rather than through
        // the idempotent settle call, finds the one agreement already used.
        let station = core.station_keypair();
        let again = pay_naming_listing(&core, &station, &provider, 400, &listing);
        assert_eq!(sweep_after_window(&mut core), 1);
        assert!(is_settled(&core, &again));
        assert_eq!(attestations(&core, &listing), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn two_agreed_purchases_settling_in_one_sweep_consume_two_units() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, first) = seed_station_inquiry(&core, &provider, Some(400));
        // A second agreement on the same listing, opened by hand with its own
        // message so it is a distinct inquiry rather than the same content address.
        let station = core.station_keypair();
        let opened = InquiryOpened::new(
            listing.id,
            core.wallet.address,
            "And another, please.".into(),
            Some(400),
            NOW,
        )
        .unwrap();
        let second = opened.inquiry_id;
        let mut log = AppendLog::new(&core.db);
        append_inquiry_opened(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(opened, &station),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap();
        append_inquiry_closed(
            &mut log,
            rrn_crypto::signed::SignedPayload::sign(
                InquiryClosed {
                    inquiry_id: second,
                    outcome: InquiryOutcome::Agreed {
                        final_price_centi: 400,
                    },
                    closed_at: NOW,
                },
                &provider,
            ),
            &station.public_key(),
            NOW,
        )
        .unwrap();

        settle_and_confirm(&mut core, &provider, &first);
        settle_and_confirm(&mut core, &provider, &second);
        assert_eq!(sweep_after_window(&mut core), 2);
        assert_eq!(attestations(&core, &listing), 2);
        assert_eq!(stock_left(&core, &listing), 10);
    }

    #[test]
    fn two_payments_against_one_agreement_in_one_sweep_consume_one_unit() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry(&core, &provider, Some(400));
        settle_and_confirm(&mut core, &provider, &inquiry_id);
        let station = core.station_keypair();
        pay_naming_listing(&core, &station, &provider, 400, &listing);

        assert_eq!(sweep_after_window(&mut core), 2);
        assert_eq!(attestations(&core, &listing), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn a_payment_at_other_than_the_agreed_price_consumes_no_stock() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, _) = seed_station_inquiry(&core, &provider, Some(400));
        let station = core.station_keypair();
        let tx = pay_naming_listing(&core, &station, &provider, 399, &listing);

        assert_eq!(sweep_after_window(&mut core), 1);
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 0);
        assert_eq!(stock_left(&core, &listing), 12);
    }

    fn dispute_as_station(core: &mut Core, tx_id: TransactionId) {
        let raised = call(
            core,
            "dispute_raise",
            serde_json::json!({ "tx_id": tx_id.0.to_string(), "reason": "never delivered" }),
        );
        assert_eq!(raised["state"], "Disputed");
    }

    fn lapse_over_rpc(core: &mut Core) -> String {
        core.clock
            .advance(rrn_dispute::DEFAULT_DISPUTE_WINDOW_SECONDS + 1);
        resolve_over_rpc(core)
    }

    fn seat_founder_jury(core: &mut Core) -> Vec<Keypair> {
        let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        call(
            core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": founders
                    .iter()
                    .map(|k| hex(&k.secret_key().to_bytes()))
                    .collect::<Vec<_>>(),
            }),
        );
        founders
    }

    fn rule_as(core: &Core, juror: &Keypair, tx_id: TransactionId, uphold: bool) {
        let now = core.clock.now();
        let verdict = JurorVerdict {
            proposal_id: tx_id,
            juror: Address::from_public_key(juror.public_key()),
            uphold,
            cast_at: now,
        };
        append_verdict(
            &core.db,
            &core.dispute_founders().unwrap(),
            &core.dispute_params(),
            &core.dispute_anchor(),
            SignedVerdict::sign(verdict, juror),
            now,
            &core.station_pubkey(),
        )
        .unwrap();
    }

    fn jury_rules_on_a_purchase(core: &mut Core, uphold: bool) -> (Listing, TransactionId) {
        let jurors = seat_founder_jury(core);
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry_until(core, &provider, Some(400), None);
        let tx = settle_and_confirm(core, &provider, &inquiry_id);
        dispute_as_station(core, tx);
        // The provider has not answered, so the jury waits for them first.
        core.clock.advance(rrn_dispute::DEFAULT_ANSWER_SECONDS);
        rule_as(core, &jurors[0], tx, uphold);
        rule_as(core, &jurors[1], tx, uphold);
        core.clock
            .advance(rrn_dispute::DEFAULT_APPEAL_WINDOW_SECONDS + 1);
        (listing, tx)
    }

    fn resolve_over_rpc(core: &mut Core) -> String {
        let resolved = call(core, "dispute_resolve", serde_json::json!({}));
        resolved["resolved"][0]["resolution"]
            .as_str()
            .unwrap()
            .to_string()
    }

    #[test]
    fn a_purchase_settled_by_a_lapsed_dispute_consumes_one_unit() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry_until(&core, &provider, Some(400), None);
        let tx = settle_and_confirm(&mut core, &provider, &inquiry_id);
        dispute_as_station(&mut core, tx);

        assert_eq!(lapse_over_rpc(&mut core), "lapsed");
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn a_purchase_settled_by_the_resolution_timer_consumes_one_unit() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry_until(&core, &provider, Some(400), None);
        let tx = settle_and_confirm(&mut core, &provider, &inquiry_id);
        dispute_as_station(&mut core, tx);

        core.clock
            .advance(rrn_dispute::DEFAULT_DISPUTE_WINDOW_SECONDS + 1);
        assert_eq!(core.do_resolve_disputes(), 1);
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn a_purchase_settled_by_a_lapsed_escalation_consumes_one_unit() {
        let mut core = established_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry_until(&core, &provider, Some(400), None);
        let tx = settle_and_confirm(&mut core, &provider, &inquiry_id);
        dispute_as_station(&mut core, tx);
        establish_voters(&core);
        call(
            &mut core,
            "dispute_escalate",
            serde_json::json!({ "tx_id": tx.0.to_string(), "reason": "cannot_seat" }),
        );

        core.clock
            .advance(rrn_dispute::DEFAULT_ESCALATION_WINDOW_SECONDS + 1);
        assert_eq!(resolve_over_rpc(&mut core), "escalation_lapsed");
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn a_sweep_attested_sale_and_a_dispute_settled_one_against_one_agreement_take_one_unit() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry_until(&core, &provider, Some(400), None);
        let first = settle_and_confirm(&mut core, &provider, &inquiry_id);
        let station = core.station_keypair();
        let second = pay_naming_listing(&core, &station, &provider, 400, &listing);
        dispute_as_station(&mut core, second);
        assert_eq!(sweep_after_window(&mut core), 1);
        assert!(is_settled(&core, &first));
        assert_eq!(attestations(&core, &listing), 1);

        assert_eq!(lapse_over_rpc(&mut core), "lapsed");
        assert!(is_settled(&core, &second));
        assert_eq!(attestations(&core, &listing), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn a_purchase_settled_by_a_rejected_dispute_consumes_one_unit() {
        let mut core = test_core();
        let (listing, tx) = jury_rules_on_a_purchase(&mut core, false);
        assert_eq!(resolve_over_rpc(&mut core), "rejected");
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn an_upheld_dispute_consumes_no_stock() {
        let mut core = test_core();
        let (listing, tx) = jury_rules_on_a_purchase(&mut core, true);
        assert_eq!(resolve_over_rpc(&mut core), "upheld");
        assert!(matches!(
            rrn_ledger::state::LedgerSnapshot::derive(
                &AppendLog::new(&core.db),
                &core.station_pubkey()
            )
            .unwrap()
            .get(&tx),
            Some(TransactionState::Cancelled { .. })
        ));
        assert_eq!(attestations(&core, &listing), 0);
        assert_eq!(stock_left(&core, &listing), 12);
    }

    #[test]
    fn a_disputed_payment_that_is_not_an_agreed_purchase_consumes_no_stock() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, _) = seed_station_inquiry_until(&core, &provider, Some(400), None);
        let (a1, a2) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &a1);
        enroll(&core, &a2);
        let tx = pay_naming_listing(&core, &a1, &a2, 1, &listing);
        let now = core.clock.now();
        let dispute = DisputeRecord {
            proposal_id: tx,
            raiser: Address::from_public_key(a1.public_key()),
            reason: "never delivered".into(),
            evidence_hash: None,
            opened_at: now,
        };
        Engine::new(&core.db, core.station_keypair())
            .raise_dispute(SignedDispute::sign(dispute, &a1), &core.settlement, now)
            .unwrap();

        assert_eq!(lapse_over_rpc(&mut core), "lapsed");
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 0);
        assert_eq!(stock_left(&core, &listing), 12);
    }

    #[test]
    fn a_disputed_sale_settling_after_the_listing_expired_consumes_nothing() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let (listing, inquiry_id) = seed_station_inquiry(&core, &provider, Some(400));
        let tx = settle_and_confirm(&mut core, &provider, &inquiry_id);
        dispute_as_station(&mut core, tx);

        assert_eq!(lapse_over_rpc(&mut core), "lapsed");
        assert!(matches!(
            rrn_marketplace::lifecycle::compute_state(
                &AppendLog::new(&core.db),
                &listing.id,
                &core.station_pubkey(),
                core.clock.now(),
            )
            .unwrap(),
            Some(ListingState::Expired { .. })
        ));
        assert!(is_settled(&core, &tx));
        assert_eq!(attestations(&core, &listing), 0);
    }

    /// A spend of `amount` from `kp` at `nonce`, through the engine directly at
    /// the core's clock — the debt-floor door every carrier reaches.
    fn floor_checked_spend(
        core: &Core,
        kp: &Keypair,
        amount: i64,
        nonce: u64,
    ) -> rrn_ledger::Result<()> {
        let now = core.clock.now();
        let proposal = TransactionProposal::new(
            Address::from_public_key(kp.public_key()),
            Address::from_public_key(Keypair::generate().public_key()),
            amount,
            None,
            nonce,
            now,
            now + 3_600,
        );
        Engine::new(&core.db, core.station_keypair())
            .with_credit_config(core.credit)
            .submit_proposal(SignedProposal::sign(proposal, kp), now)
    }

    #[test]
    fn the_floor_counts_contract_charges_against_the_buyer() {
        // Three weekly charges (periods 0, 1, 2) put the buyer at -1500. The
        // debt floor reads the same log-derived balance the member sees, so
        // only 500 of headroom remains: a 400 spend admits (-1900) and a second
        // one is refused at -2300.
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        seed_contract(&core, &provider, &buyer);
        core.clock.set(NOW + 2 * WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 3);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -1_500
        );

        floor_checked_spend(&core, &buyer, 400, 0).unwrap();
        let err = floor_checked_spend(&core, &buyer, 400, 1).unwrap_err();
        assert!(
            matches!(
                err,
                rrn_ledger::Error::DebtFloorExceeded {
                    projected_centi: -2_300,
                    ..
                }
            ),
            "{err:?}"
        );
    }

    #[test]
    fn the_floor_credits_contract_income_to_the_provider() {
        // The provider's +1500 of subscription income is headroom like any
        // settled credit: five pending 450 spends project to -750, inside the
        // -2000 floor.
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        seed_contract(&core, &provider, &buyer);
        enroll(&core, &provider);
        core.clock.set(NOW + 2 * WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 3);

        for nonce in 0..5 {
            floor_checked_spend(&core, &provider, 450, nonce).unwrap();
        }
    }

    /// Past the expiry of a spend `floor_checked_spend` made at `at`, when it no
    /// longer binds its sender.
    fn after_spend_expiry(at: i64) -> i64 {
        at + 3_600 + CLOCK_SKEW_TOLERANCE_SECS + 1
    }

    #[test]
    fn a_charge_that_would_cross_the_floor_is_deferred_then_retried() {
        // A pending 16.00 spend leaves the buyer 4.00 of headroom: period 0's
        // 5.00 would cross the -20.00 floor, so the sweep appends nothing and the
        // contract reads in arrears. Once the spend expires the headroom returns
        // and the next sweep charges the period it deferred.
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let contract_id = seed_contract(&core, &provider, &buyer);
        let cid = hex(&contract_id.to_bytes());
        let buyer_addr = Address::from_public_key(buyer.public_key());
        floor_checked_spend(&core, &buyer, 1_600, 0).unwrap();

        let before = core.tail_seq();
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(core.tail_seq(), before, "a deferred charge appends nothing");
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["periods_charged"], 0);
        assert_eq!(detail["in_arrears"], true);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            0
        );

        core.clock.set(after_spend_expiry(NOW));
        assert_eq!(core.do_charge_contracts(), 1);
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["periods_charged"], 1);
        assert_eq!(detail["in_arrears"], false);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -CONTRACT_PRICE
        );
    }

    #[test]
    fn one_sweep_checks_a_debtor_against_every_charge_it_appends() {
        // Two contracts from one buyer, both due at once, with 9.00 of headroom:
        // the first period (5.00) fits, the second (another 5.00) would not once
        // the first is counted, though each alone would. The sweep carries its
        // own charges beside the snapshot it derived once.
        let mut core = test_core();
        let buyer = Keypair::generate();
        let first = seed_contract(&core, &Keypair::generate(), &buyer);
        let second = seed_contract(&core, &Keypair::generate(), &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        floor_checked_spend(&core, &buyer, 1_100, 0).unwrap();

        assert_eq!(core.do_charge_contracts(), 1);
        let arrears: Vec<bool> = [first, second]
            .iter()
            .map(|id| {
                core.run_contract_detail(&hex(&id.to_bytes()), buyer_addr)
                    .unwrap()["in_arrears"]
                    .as_bool()
                    .unwrap()
            })
            .collect();
        assert_eq!(arrears.iter().filter(|&&a| a).count(), 1, "{arrears:?}");
    }

    #[test]
    fn a_contract_is_refused_when_the_first_period_does_not_fit() {
        // The channel door: a buyer with 4.00 of headroom cannot sign a 5.00
        // weekly contract, and an unenrolled buyer (floor zero, nothing held)
        // cannot sign one at all.
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &buyer);
        let (listing, inquiry_id) = seed_agreed_inquiry(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        floor_checked_spend(&core, &buyer, 1_600, 0).unwrap();
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            buyer_addr,
            listing.provider,
            seed_contract_terms(),
            NOW,
        )
        .unwrap();
        let env = envelope(
            &buyer,
            "submit_contract",
            serde_json::json!({ "signed_contract": record_hex(contract.clone(), &buyer) }),
        );
        let before = core.tail_seq();
        let (code, message) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert!(message.contains("debt floor exceeded"), "{message}");
        assert!(message.contains("-2100"), "{message}");
        assert_eq!(core.tail_seq(), before, "nothing is appended");

        // Once the spend expires the same signed contract fits and is admitted.
        core.clock.set(after_spend_expiry(NOW));
        let result = core.route_channel_method(&env).unwrap();
        assert_eq!(result["state"], "active");

        let stranger = Keypair::generate();
        let (listing, inquiry_id) = seed_agreed_inquiry(&core, &Keypair::generate(), &stranger);
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            Address::from_public_key(stranger.public_key()),
            listing.provider,
            seed_contract_terms(),
            core.clock.now(),
        )
        .unwrap();
        let env = envelope(
            &stranger,
            "submit_contract",
            serde_json::json!({ "signed_contract": record_hex(contract, &stranger) }),
        );
        let (code, message) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert!(message.contains("not enrolled"), "{message}");

        // The operator door: the station wallet is the buyer, and a pending spend
        // leaves it the same 4.00 of headroom.
        let station = core.station_keypair();
        enroll(&core, &station);
        let (_, inquiry_id) = seed_agreed_inquiry(&core, &Keypair::generate(), &station);
        floor_checked_spend(&core, &station, 1_600, 0).unwrap();
        let err = core
            .handle_call(&rpc::Request {
                id: "1".into(),
                method: "marketplace_contract".into(),
                params: serde_json::json!({ "inquiry_id": hex(&inquiry_id.to_bytes()) }),
            })
            .unwrap_err();
        assert_eq!(err.code(), rpc::INVALID_PARAMS);
        assert!(
            err.message().contains("debt floor exceeded"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn a_contract_naming_another_buyer_never_reaches_the_floor_check() {
        // A paired member signs a contract naming someone else as buyer, at a
        // price above that buyer's headroom. The refusal must not be the floor's,
        // whose message would state the named buyer's committed position.
        let mut core = test_core();
        let (provider, victim, mallory) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        enroll(&core, &victim);
        let (listing, inquiry_id) = seed_agreed_inquiry(&core, &provider, &victim);
        floor_checked_spend(&core, &victim, 1_600, 0).unwrap();
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            Address::from_public_key(victim.public_key()),
            listing.provider,
            seed_contract_terms(),
            NOW,
        )
        .unwrap();
        let env = envelope(
            &mallory,
            "submit_contract",
            serde_json::json!({ "signed_contract": record_hex(contract, &mallory) }),
        );
        let (code, message) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert!(message.contains("buyer is not its signer"), "{message}");
        assert!(!message.contains("debt floor"), "{message}");
    }

    #[test]
    fn a_provider_terminated_penalty_is_floor_checked_against_the_provider() {
        // The provider ends a daily contract early; the 3.00 penalty is theirs to
        // pay. With a pending spend leaving them 1.00 of headroom the penalty is
        // deferred, then charged once the spend expires.
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &provider);
        let contract_id = seed_daily_contract(&core, &provider, &buyer, 10, 1, CONTRACT_PENALTY);
        let provider_addr = Address::from_public_key(provider.public_key());
        let buyer_addr = Address::from_public_key(buyer.public_key());

        // Period 0 is charged, then the contract is terminated 100s after
        // admission: notice closes at NOW + DAY + 100, so period 1 also bills and
        // the penalty falls due after it. Charging period 0 first keeps the
        // contract out of arrears, which would waive the provider's penalty.
        assert_eq!(core.do_charge_contracts(), 1);
        core.clock.set(NOW + 100);
        append_contract_termination(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                ContractTermination {
                    contract_id,
                    terminated_by: TerminatedBy::Provider,
                    requested_at: NOW + 100,
                },
                &provider,
            ),
            &core.station_pubkey(),
            NOW + 100,
        )
        .unwrap();
        core.clock.set(NOW + DAY);
        assert_eq!(core.do_charge_contracts(), 1);
        // +10.00 of income, so a 29.00 spend projects to -19.00.
        floor_checked_spend(&core, &provider, 2_900, 0).unwrap();

        core.clock.set(NOW + DAY + 100);
        assert_eq!(
            core.do_charge_contracts(),
            0,
            "the penalty would reach -22.00"
        );
        assert_eq!(
            balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
            2 * CONTRACT_PRICE
        );

        core.clock.set(after_spend_expiry(NOW + DAY));
        assert_eq!(core.do_charge_contracts(), 1);
        assert_eq!(core.do_charge_contracts(), 0, "levied once");
        assert_eq!(
            balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
            2 * CONTRACT_PRICE - CONTRACT_PENALTY
        );
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -2 * CONTRACT_PRICE + CONTRACT_PENALTY
        );
    }

    /// Whether the buyer has paid every due period when the termination lands.
    #[derive(Clone, Copy, PartialEq)]
    enum BuyerAtTermination {
        UpToDate,
        /// A pending spend holds period 1 at the buyer's floor until it expires.
        InArrears,
    }

    struct EndedContract {
        core: Core,
        detail: serde_json::Value,
        buyer: Address,
        provider: Address,
    }

    impl EndedContract {
        fn balance(&self, who: &Address) -> i64 {
            balance_of(&self.core.db, who, &self.core.station_pubkey()).unwrap()
        }
    }

    /// A weekly contract, terminated by `by` 100s after period 1 falls due and
    /// run past the notice window (`NOW + 2 weeks + 100`): periods 0..=2 bill
    /// and the termination is early.
    fn end_a_contract_a_week_in(by: TerminatedBy, buyer_was: BuyerAtTermination) -> EndedContract {
        let behind = buyer_was == BuyerAtTermination::InArrears;
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &provider);
        let contract_id = seed_contract(&core, &provider, &buyer);
        let cid = hex(&contract_id.to_bytes());
        let buyer_addr = Address::from_public_key(buyer.public_key());
        assert_eq!(core.do_charge_contracts(), 1, "period 0");

        core.clock.set(NOW + WEEK_SECS);
        if behind {
            // 5.00 charged and an 11.00 spend pending leave 4.00 of headroom.
            floor_checked_spend(&core, &buyer, 1_100, 0).unwrap();
        }
        assert_eq!(core.do_charge_contracts(), usize::from(!behind));

        let terminated_at = NOW + WEEK_SECS + 100;
        core.clock.set(terminated_at);
        append_contract_termination(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                ContractTermination {
                    contract_id,
                    terminated_by: by,
                    requested_at: terminated_at,
                },
                if by == TerminatedBy::Buyer {
                    &buyer
                } else {
                    &provider
                },
            ),
            &core.station_pubkey(),
            terminated_at,
        )
        .unwrap();
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["in_arrears"], behind);
        let waived_at_termination = detail["penalty_waived"].clone();

        core.clock.set(after_spend_expiry(NOW + WEEK_SECS));
        assert_eq!(
            core.do_charge_contracts(),
            usize::from(behind),
            "the catch-up charges period 1"
        );
        core.clock.set(NOW + 2 * WEEK_SECS + 101);
        let waived = by == TerminatedBy::Provider && behind;
        assert_eq!(
            core.do_charge_contracts(),
            if waived { 1 } else { 2 },
            "period 2, and the penalty unless waived"
        );
        core.clock.set(NOW + 10 * WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 0, "nothing is levied later");

        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["state"], "ended");
        assert_eq!(detail["ended_early"], true);
        assert_eq!(detail["periods_charged"], 3);
        assert_eq!(
            detail["penalty_waived"], waived_at_termination,
            "the waiver is fixed when the termination is admitted"
        );
        EndedContract {
            core,
            detail,
            buyer: buyer_addr,
            provider: Address::from_public_key(provider.public_key()),
        }
    }

    #[test]
    fn a_provider_ending_an_in_arrears_contract_pays_no_penalty() {
        let ended = end_a_contract_a_week_in(TerminatedBy::Provider, BuyerAtTermination::InArrears);
        assert_eq!(ended.detail["penalty_waived"], true);
        assert_eq!(ended.balance(&ended.provider), 3 * CONTRACT_PRICE);
        assert_eq!(ended.balance(&ended.buyer), -3 * CONTRACT_PRICE);
    }

    #[test]
    fn a_provider_ending_an_up_to_date_contract_still_pays() {
        let ended = end_a_contract_a_week_in(TerminatedBy::Provider, BuyerAtTermination::UpToDate);
        assert_eq!(ended.detail["penalty_waived"], false);
        assert_eq!(
            ended.balance(&ended.provider),
            3 * CONTRACT_PRICE - CONTRACT_PENALTY
        );
        assert_eq!(
            ended.balance(&ended.buyer),
            -3 * CONTRACT_PRICE + CONTRACT_PENALTY
        );
    }

    #[test]
    fn a_buyer_ending_an_in_arrears_contract_still_pays() {
        let ended = end_a_contract_a_week_in(TerminatedBy::Buyer, BuyerAtTermination::InArrears);
        assert_eq!(ended.detail["penalty_waived"], false);
        assert_eq!(
            ended.balance(&ended.provider),
            3 * CONTRACT_PRICE + CONTRACT_PENALTY
        );
        assert_eq!(
            ended.balance(&ended.buyer),
            -3 * CONTRACT_PRICE - CONTRACT_PENALTY
        );
    }

    /// The two places a termination is admitted: the operator socket, where the
    /// station's own wallet is the party, and the mobile channel.
    #[derive(Clone, Copy, Debug)]
    enum Door {
        Operator,
        Mobile,
    }

    impl Door {
        const ALL: [Door; 2] = [Door::Operator, Door::Mobile];

        fn party(self, core: &Core) -> Keypair {
            match self {
                Door::Operator => core.station_keypair(),
                Door::Mobile => Keypair::generate(),
            }
        }

        fn terminate(
            self,
            core: &mut Core,
            contract_id: ContractId,
            party: &Keypair,
            by: TerminatedBy,
        ) -> Result<(), Refusal> {
            let cid = hex(&contract_id.to_bytes());
            match self {
                Door::Operator => {
                    assert_eq!(
                        party.public_key(),
                        core.station_keypair().public_key(),
                        "the operator socket terminates as the station wallet, on its own side"
                    );
                    core.handle_call(&rpc::Request {
                        id: "1".into(),
                        method: "marketplace_contract_terminate".into(),
                        params: serde_json::json!({ "contract_id": cid }),
                    })
                    .map(drop)
                }
                Door::Mobile => {
                    let termination = ContractTermination {
                        contract_id,
                        terminated_by: by,
                        requested_at: core.clock.now(),
                    };
                    let env = envelope(
                        party,
                        "submit_contract_termination",
                        serde_json::json!({ "signed_termination": record_hex(termination, party) }),
                    );
                    core.route_channel_method(&env).map(drop)
                }
            }
        }
    }

    struct DoorContract {
        core: Core,
        door: Door,
        contract_id: ContractId,
        provider: Keypair,
        buyer: Keypair,
    }

    impl DoorContract {
        fn on(core: Core, door: Door, by: TerminatedBy) -> Self {
            let (provider, buyer) = match by {
                TerminatedBy::Provider => (door.party(&core), Keypair::generate()),
                TerminatedBy::Buyer => (Keypair::generate(), door.party(&core)),
            };
            enroll(&core, &provider);
            let contract_id = seed_contract(&core, &provider, &buyer);
            Self {
                core,
                door,
                contract_id,
                provider,
                buyer,
            }
        }

        fn period_1_just_due(core: Core, door: Door, by: TerminatedBy) -> Self {
            let mut contract = Self::on(core, door, by);
            assert_eq!(contract.core.do_charge_contracts(), 1, "period 0");
            contract.core.clock.set(NOW + WEEK_SECS + 1);
            contract
        }

        fn terminate(&mut self, by: TerminatedBy) -> Result<(), Refusal> {
            let party = match by {
                TerminatedBy::Provider => &self.provider,
                TerminatedBy::Buyer => &self.buyer,
            };
            self.door
                .terminate(&mut self.core, self.contract_id, party, by)
        }

        fn detail(&self) -> serde_json::Value {
            self.core
                .run_contract_detail(
                    &hex(&self.contract_id.to_bytes()),
                    Address::from_public_key(self.buyer.public_key()),
                )
                .unwrap()
        }

        fn termination_seq(&self) -> Option<u64> {
            rrn_marketplace::contract::contract_records(
                &AppendLog::new(&self.core.db),
                &self.contract_id,
                &self.core.station_pubkey(),
            )
            .unwrap()
            .unwrap()
            .termination_seq
        }

        fn charge_seqs(&self) -> BTreeMap<u32, u64> {
            let log = AppendLog::new(&self.core.db);
            charged_of(
                &charged_periods_by_contract(&log, &self.core.station_pubkey()),
                &self.contract_id,
            )
            .first_charge_seq_by_period
        }

        fn provider_balance(&self) -> i64 {
            let provider = Address::from_public_key(self.provider.public_key());
            balance_of(&self.core.db, &provider, &self.core.station_pubkey()).unwrap()
        }
    }

    #[test]
    fn a_provider_cannot_time_a_termination_before_the_sweep() {
        for door in Door::ALL {
            let mut c = DoorContract::period_1_just_due(test_core(), door, TerminatedBy::Provider);
            c.terminate(TerminatedBy::Provider).unwrap();

            let termination_seq = c.termination_seq().unwrap();
            let period_1_seq = c.charge_seqs().get(&1).copied();
            assert!(
                period_1_seq.is_some_and(|seq| seq < termination_seq),
                "{door:?}: period 1 charged at {period_1_seq:?}, termination at {termination_seq}"
            );
            assert_eq!(c.detail()["penalty_waived"], false, "{door:?}");

            c.core.clock.set(NOW + 2 * WEEK_SECS + 101);
            assert_eq!(
                c.core.do_charge_contracts(),
                2,
                "{door:?}: period 2 and the penalty"
            );
            c.core.clock.set(NOW + 10 * WEEK_SECS);
            assert_eq!(c.core.do_charge_contracts(), 0, "{door:?}: levied once");
            assert_eq!(
                c.provider_balance(),
                3 * CONTRACT_PRICE - CONTRACT_PENALTY,
                "{door:?}"
            );
        }
    }

    #[test]
    fn a_backward_clock_step_does_not_waive_a_solvent_buyers_penalty() {
        for door in Door::ALL {
            let mut c = DoorContract::on(test_core(), door, TerminatedBy::Provider);
            assert_eq!(c.core.do_charge_contracts(), 1, "{door:?}: period 0");
            c.core.clock.set(NOW + WEEK_SECS + 10);
            enroll(&c.core, &Keypair::generate());
            c.core.clock.set(NOW + WEEK_SECS - 10);
            c.terminate(TerminatedBy::Provider).unwrap();

            let termination_seq = c.termination_seq().unwrap();
            let period_1_seq = c.charge_seqs().get(&1).copied();
            assert!(
                period_1_seq.is_some_and(|seq| seq < termination_seq),
                "{door:?}: period 1 charged at {period_1_seq:?}, termination at {termination_seq}"
            );
            let detail = c.detail();
            assert_eq!(detail["in_arrears"], false, "{door:?}");
            assert_eq!(detail["penalty_waived"], false, "{door:?}");
        }
    }

    #[test]
    fn a_provider_ending_at_the_door_while_the_buyer_is_at_the_floor_pays_no_penalty() {
        for door in Door::ALL {
            let mut c = DoorContract::on(test_core(), door, TerminatedBy::Provider);
            c.core.clock.set(NOW + WEEK_SECS + 1);
            let room_for_one_period = CONTRACT_PRICE * 3 / 2;
            let spend = -c.core.credit.debt_floor_centi - room_for_one_period;
            floor_checked_spend(&c.core, &c.buyer, spend, 0).unwrap();
            c.terminate(TerminatedBy::Provider).unwrap();

            let detail = c.detail();
            assert_eq!(detail["periods_charged"], 1, "{door:?}");
            assert_eq!(detail["in_arrears"], true, "{door:?}");
            assert_eq!(detail["penalty_waived"], true, "{door:?}");

            c.core.clock.set(after_spend_expiry(NOW + WEEK_SECS + 1));
            assert_eq!(c.core.do_charge_contracts(), 1, "{door:?}: period 1");
            c.core.clock.set(NOW + 2 * WEEK_SECS + 101);
            assert_eq!(c.core.do_charge_contracts(), 1, "{door:?}: period 2 only");
            c.core.clock.set(NOW + 10 * WEEK_SECS);
            assert_eq!(c.core.do_charge_contracts(), 0, "{door:?}");
            assert_eq!(c.provider_balance(), 3 * CONTRACT_PRICE, "{door:?}");
        }
    }

    #[test]
    fn the_termination_door_clears_a_backlog_over_the_sweep_cap() {
        for door in Door::ALL {
            let mut core = test_core();
            core.credit.debt_floor_centi = DEEP_FLOOR;
            let (provider, buyer) = (door.party(&core), Keypair::generate());
            enroll(&core, &provider);
            let notice_days = 7;
            let contract_id =
                seed_daily_contract(&core, &provider, &buyer, 60, notice_days, CONTRACT_PENALTY);
            let cid = hex(&contract_id.to_bytes());
            let buyer_addr = Address::from_public_key(buyer.public_key());

            let backlog = MAX_CHARGES_PER_CONTRACT_PER_SWEEP + 7;
            core.clock.set(NOW + i64::from(backlog - 1) * DAY + 1);
            door.terminate(&mut core, contract_id, &provider, TerminatedBy::Provider)
                .unwrap();
            let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
            assert_eq!(detail["periods_charged"], backlog, "{door:?}");
            assert_eq!(detail["penalty_waived"], false, "{door:?}");

            core.clock.set(NOW + 60 * DAY);
            assert_eq!(
                core.do_charge_contracts(),
                notice_days as usize + 1,
                "{door:?}: the notice window's periods, then the penalty"
            );
            assert_eq!(core.do_charge_contracts(), 0, "{door:?}");
            let provider_addr = Address::from_public_key(provider.public_key());
            assert_eq!(
                balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
                i64::from(backlog + notice_days) * CONTRACT_PRICE - CONTRACT_PENALTY,
                "{door:?}"
            );
        }
    }

    #[test]
    fn a_refused_termination_charges_nothing() {
        let mut c =
            DoorContract::period_1_just_due(test_core(), Door::Mobile, TerminatedBy::Provider);
        let before = c.core.tail_seq();
        let stranger = Keypair::generate();
        let err = Door::Mobile
            .terminate(
                &mut c.core,
                c.contract_id,
                &stranger,
                TerminatedBy::Provider,
            )
            .unwrap_err();
        assert_eq!(c.core.tail_seq(), before, "{err:?}");

        for door in Door::ALL {
            let mut c = DoorContract::period_1_just_due(test_core(), door, TerminatedBy::Provider);
            append_contract_termination(
                &mut AppendLog::new(&c.core.db),
                rrn_crypto::signed::SignedPayload::sign(
                    ContractTermination {
                        contract_id: c.contract_id,
                        terminated_by: TerminatedBy::Buyer,
                        requested_at: NOW + WEEK_SECS + 1,
                    },
                    &c.buyer,
                ),
                &c.core.station_pubkey(),
                NOW + WEEK_SECS + 1,
            )
            .unwrap();
            let before = c.core.tail_seq();
            let (_, message) = wire(c.terminate(TerminatedBy::Provider).unwrap_err());
            assert!(
                message.contains("already terminated"),
                "{door:?}: {message}"
            );
            assert_eq!(c.core.tail_seq(), before, "{door:?}");
        }
    }

    #[test]
    fn a_buyer_termination_does_not_charge_at_the_door() {
        for door in Door::ALL {
            let mut c = DoorContract::period_1_just_due(test_core(), door, TerminatedBy::Buyer);
            let before = c.core.tail_seq();
            c.terminate(TerminatedBy::Buyer).unwrap();
            assert_eq!(
                c.core.tail_seq(),
                before + 1,
                "{door:?}: the termination alone"
            );
            let detail = c.detail();
            assert_eq!(detail["periods_charged"], 1, "{door:?}");
            assert_eq!(detail["in_arrears"], true, "{door:?}");
        }
    }

    #[test]
    fn a_charge_the_log_refuses_blocks_a_provider_termination() {
        for door in Door::ALL {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("station.db");
            let db = Database::open(&path).unwrap();
            migrations::run(&db).unwrap();
            let mut c = DoorContract::period_1_just_due(core_on(db), door, TerminatedBy::Provider);
            let before = c.core.tail_seq();

            rusqlite::Connection::open(&path)
                .unwrap()
                .execute_batch(
                    "CREATE TRIGGER refuse_contract_charges BEFORE INSERT ON log_entries \
                     WHEN instr(NEW.payload, CAST('rrn.tx.contract_charge' AS BLOB)) > 0 \
                     BEGIN SELECT RAISE(ABORT, 'injected append failure'); END;",
                )
                .unwrap();

            let (code, message) = wire(c.terminate(TerminatedBy::Provider).unwrap_err());
            assert_eq!(code, rpc::INTERNAL_ERROR, "{door:?}: {message}");
            assert_eq!(c.core.tail_seq(), before, "{door:?}: no termination lands");
            assert_eq!(c.termination_seq(), None, "{door:?}");
        }
    }

    #[test]
    fn a_ledger_that_cannot_be_derived_blocks_a_provider_termination() {
        for door in Door::ALL {
            let mut c = DoorContract::period_1_just_due(test_core(), door, TerminatedBy::Provider);
            let ghost_request = rrn_ledger::escrow::HeadroomCertificate::new(
                Address::from_public_key(c.buyer.public_key()),
                500,
                rrn_ledger::escrow::RequestId(rrn_crypto::hash::Hash::of(b"ghost")),
                NOW,
                NOW + WEEK_SECS,
            );
            AppendLog::new(&c.core.db)
                .append(
                    rrn_crypto::signed::SignedPayload::sign(
                        ghost_request,
                        &c.core.station_keypair(),
                    ),
                    c.core.clock.now(),
                )
                .unwrap();
            let before = c.core.tail_seq();

            let (code, message) = wire(c.terminate(TerminatedBy::Provider).unwrap_err());
            assert_eq!(code, rpc::INTERNAL_ERROR, "{door:?}: {message}");
            assert!(
                message.contains("could not derive the ledger"),
                "{door:?}: {message}"
            );
            assert_eq!(c.core.tail_seq(), before, "{door:?}: no termination lands");
            assert_eq!(c.termination_seq(), None, "{door:?}");
        }
    }

    #[test]
    fn contract_view_reports_in_arrears() {
        // In arrears means a period is due and uncharged: true for a fresh
        // contract before the sweep, false once it bills, and true again for a
        // period the floor holds back — in the detail view and in both parties'
        // list rows.
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let contract_id = seed_contract(&core, &provider, &buyer);
        let cid = hex(&contract_id.to_bytes());
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());
        let arrears = |core: &Core| {
            let detail = core.run_contract_detail(&cid, buyer_addr).unwrap()["in_arrears"].clone();
            let buyer_row =
                core.run_my_contracts(buyer_addr).unwrap()["contracts"][0]["in_arrears"].clone();
            let provider_row =
                core.run_my_contracts(provider_addr).unwrap()["contracts"][0]["in_arrears"].clone();
            assert_eq!(detail, buyer_row);
            assert_eq!(detail, provider_row);
            detail.as_bool().unwrap()
        };

        assert!(arrears(&core), "period 0 is due at admission");
        assert_eq!(core.do_charge_contracts(), 1);
        assert!(!arrears(&core));

        // Period 1 falls due with 14.50 committed beside the 5.00 charged: it
        // would reach -24.50, so it waits.
        core.clock.set(NOW + WEEK_SECS);
        floor_checked_spend(&core, &buyer, 1_450, 0).unwrap();
        assert_eq!(core.do_charge_contracts(), 0);
        assert!(arrears(&core));
    }

    #[test]
    fn the_charge_sweep_bills_due_periods_once_and_catches_up() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        seed_contract(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());

        // At NOW only period 0 is due: one charge, buyer debited, provider paid.
        assert_eq!(core.do_charge_contracts(), 1);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -500
        );
        assert_eq!(
            balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
            500
        );

        // Re-running the sweep at the same instant charges nothing more — the
        // per-period idempotency key in the balance fold is the backstop.
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -500
        );

        // Jump past the final period: the sweep catches up every period still
        // owed in one pass (1, 2, 3), then stops — a completed contract owes
        // nothing further.
        core.clock.set(NOW + 3 * WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 3);
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -2000
        );
        assert_eq!(
            balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
            2000
        );
    }

    #[test]
    fn a_forged_contract_charge_does_not_suppress_genuine_billing() {
        // A forged (non-station) `ContractCharge` for a due period must not be read
        // as "already billed" — otherwise it would suppress the genuine charge the
        // station owes, leaving the buyer billed nothing. The charge-sweep reader
        // pins the signer to the community station key, so the forgery is ignored.
        let mut core = test_core();
        let (provider, buyer, mallory) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let contract_id = seed_contract(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());

        // A hostile peer injects a forged charge for period 0 of this contract.
        let forged = ContractCharge {
            contract_ref: ContractRef(contract_id.to_bytes()),
            buyer: buyer_addr,
            provider: provider_addr,
            amount_centi: 500,
            period_index: 0,
            charged_at: NOW,
        };
        AppendLog::new(&core.db)
            .append(
                rrn_crypto::signed::SignedPayload::sign(forged, &mallory),
                NOW,
            )
            .unwrap();

        // The forged charge moved no balance and did not consume period 0's slot:
        // the genuine sweep still bills it.
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            0,
            "the forged charge must not debit the buyer"
        );
        assert_eq!(core.do_charge_contracts(), 1, "period 0 is still due");
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -500
        );
        assert_eq!(
            balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
            500
        );
    }

    #[test]
    fn an_early_termination_bills_through_notice_then_the_penalty_once() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let contract_id = seed_contract(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());

        // Period 0 charges up front.
        assert_eq!(core.do_charge_contracts(), 1);

        // The buyer terminates at NOW; the notice window closes one week later.
        {
            let mut log = AppendLog::new(&core.db);
            append_contract_termination(
                &mut log,
                rrn_crypto::signed::SignedPayload::sign(
                    ContractTermination {
                        contract_id,
                        terminated_by: TerminatedBy::Buyer,
                        requested_at: NOW,
                    },
                    &buyer,
                ),
                &core.station_keypair().public_key(),
                NOW,
            )
            .unwrap();
        }

        // At the moment the notice window closes: period 1 falls due on that same
        // instant (charged through the window, inclusive), and the early-exit
        // penalty is levied once on the buyer who ended it. Periods 2 and 3 never
        // charge — they fall past the effective date.
        core.clock.set(NOW + WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 2); // period 1 + the penalty
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -(2 * CONTRACT_PRICE) - CONTRACT_PENALTY
        );
        assert_eq!(
            balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
            2 * CONTRACT_PRICE + CONTRACT_PENALTY
        );

        // The sweep is terminal now: no further period, and the penalty is never
        // charged twice.
        core.clock.set(NOW + 10 * WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -(2 * CONTRACT_PRICE) - CONTRACT_PENALTY
        );
    }

    // --- contract bounds, the charge schedule, and the sign rule ------

    /// A services listing at `amount_centi` with `recurring` terms, built
    /// *without* validating the cadence — `with_recurring` does not validate —
    /// so a test can hold a listing the front door would refuse.
    fn listing_with(
        provider: &Keypair,
        amount_centi: i64,
        negotiable: bool,
        recurring: RecurringTerms,
    ) -> Listing {
        let mut listing = recurring_listing(provider);
        listing.pricing = Pricing {
            amount_centi,
            model: if negotiable {
                PricingModel::Negotiable
            } else {
                PricingModel::Fixed
            },
            negotiable,
        };
        listing.with_recurring(recurring)
    }

    /// A contract assembled field by field without `validate`, its id recomputed
    /// by a decode of its own bytes — what a hand-crafted gossiped record is.
    fn unvalidated_contract(
        inquiry_id: rrn_marketplace::inquiry::InquiryId,
        listing: &Listing,
        buyer: Address,
        terms: ContractTerms,
        started_at: i64,
    ) -> ServiceContract {
        let raw = ServiceContract {
            contract_id: ContractId(Hash::from_bytes([0u8; 32])),
            inquiry_id,
            listing_id: listing.id,
            buyer,
            provider: listing.provider,
            terms,
            started_at,
        };
        rrn_crypto::serialize::from_canonical_bytes(&to_canonical_bytes(raw)).unwrap()
    }

    /// Appends a signed record to the core's log with no append-path guard, the
    /// way a replicated entry arrives.
    fn append_raw<T>(core: &Core, payload: T, signer: &Keypair, at: i64)
    where
        T: Clone + Into<dcbor::prelude::CBOR>,
    {
        AppendLog::new(&core.db)
            .append(rrn_crypto::signed::SignedPayload::sign(payload, signer), at)
            .unwrap();
    }

    /// The audit's hostile cadence: a one-second period for four billion periods.
    const HOSTILE: RecurringTerms = RecurringTerms {
        frequency: Frequency::Custom(1),
        duration_periods: 4_000_000_000,
        notice_period_days: 0,
        early_termination_penalty_centi: 0,
    };

    fn hostile_terms() -> ContractTerms {
        ContractTerms {
            frequency: HOSTILE.frequency,
            duration_periods: HOSTILE.duration_periods,
            commons_per_period_centi: 1,
            performance_metrics: std::collections::BTreeMap::new(),
            notice_period_days: 0,
            early_termination_penalty_centi: 0,
        }
    }

    #[test]
    fn contract_sweep_is_bounded_and_hostile_terms_are_refused() {
        use rrn_marketplace::listing::{
            ListingError, MAX_DURATION_PERIODS, MIN_CUSTOM_PERIOD_SECS,
        };
        let core = test_core();
        let me = Keypair::generate();
        let me_addr = Address::from_public_key(me.public_key());

        // Each hostile bound is refused by name; together they are refused too.
        let short = RecurringTerms {
            duration_periods: CONTRACT_PERIODS,
            ..HOSTILE
        };
        assert_eq!(
            listing_with(&me, 1, false, short).validate(),
            Err(ListingError::RecurringPeriodTooShort {
                secs: 1,
                min: MIN_CUSTOM_PERIOD_SECS,
            })
        );
        let long = RecurringTerms {
            frequency: Frequency::Daily,
            ..HOSTILE
        };
        assert_eq!(
            listing_with(&me, 1, false, long).validate(),
            Err(ListingError::RecurringDurationTooLong {
                periods: 4_000_000_000,
                max: MAX_DURATION_PERIODS,
            })
        );
        let hostile = listing_with(&me, 1, false, HOSTILE);
        assert!(hostile.validate().is_err());
        assert!(append_listing_created(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(hostile, &me),
            NOW,
        )
        .is_err());

        // A buyer cannot inquire against their own (valid) listing — refused by
        // name, ahead of the requirements gate, on the library path and over the
        // channel.
        let listing = recurring_listing(&me);
        append_listing_created(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(listing.clone(), &me),
            NOW,
        )
        .unwrap();
        let opened =
            InquiryOpened::new(listing.id, me_addr, "Sign me up.".into(), None, NOW).unwrap();
        let err = append_inquiry_opened(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(opened.clone(), &me),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            rrn_marketplace::Error::Inquiry(
                rrn_marketplace::inquiry::InquiryError::BuyerIsProvider
            )
        ));
        let mut core = core;
        let env = envelope(
            &me,
            "submit_inquiry",
            serde_json::json!({ "signed_inquiry": record_hex(opened, &me) }),
        );
        let (code, message) = wire(core.route_channel_method(&env).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert!(message.contains("your own listing"), "{message}");
    }

    #[test]
    fn an_already_admitted_hostile_contract_is_skipped_on_replay() {
        // The audit's chain, appended raw as if admitted before the bounds
        // existed: the hostile listing, a self-inquiry, its `Agreed` close, and a
        // contract claiming to start at the epoch. Replay skips every layer, so
        // the sweep appends nothing and cannot be wedged.
        let mut core = test_core();
        let me = Keypair::generate();
        let me_addr = Address::from_public_key(me.public_key());
        let listing = listing_with(&me, 1, false, HOSTILE);
        append_raw(&core, listing.clone(), &me, NOW);
        let opened = InquiryOpened::new(listing.id, me_addr, "x".into(), None, NOW).unwrap();
        let inquiry_id = opened.inquiry_id;
        append_raw(&core, opened, &me, NOW);
        append_raw(
            &core,
            InquiryClosed {
                inquiry_id,
                outcome: InquiryOutcome::Agreed {
                    final_price_centi: 1,
                },
                closed_at: NOW,
            },
            &me,
            NOW,
        );
        let contract = unvalidated_contract(inquiry_id, &listing, me_addr, hostile_terms(), 0);
        append_raw(&core, contract, &me, NOW);

        let station_pk = core.station_pubkey();
        assert!(rrn_marketplace::contract::all_contract_records(
            &AppendLog::new(&core.db),
            &station_pk,
        )
        .unwrap()
        .is_empty());
        let before = core.tail_seq();
        assert_eq!(core.do_charge_contracts(), 0);
        core.clock.set(NOW + 365 * 86_400);
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(core.tail_seq(), before);
    }

    const DAY: i64 = 86_400;

    /// Stands up a valid daily contract at `CONTRACT_PRICE`, admitted at `NOW`,
    /// with the given duration, notice, and penalty; returns its id.
    fn seed_daily_contract(
        core: &Core,
        provider: &Keypair,
        buyer: &Keypair,
        periods: u32,
        notice_days: u32,
        penalty_centi: i64,
    ) -> ContractId {
        enroll(core, buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let daily = RecurringTerms {
            frequency: Frequency::Daily,
            duration_periods: periods,
            notice_period_days: notice_days,
            early_termination_penalty_centi: penalty_centi,
        };
        let listing = listing_with(provider, CONTRACT_PRICE, false, daily);
        append_listing_created(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(listing.clone(), provider),
            NOW,
        )
        .unwrap();
        let opened =
            InquiryOpened::new(listing.id, buyer_addr, "Daily please.".into(), None, NOW).unwrap();
        let inquiry_id = opened.inquiry_id;
        let station_pk = core.station_pubkey();
        append_inquiry_opened(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(opened, buyer),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap();
        append_inquiry_closed(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                InquiryClosed {
                    inquiry_id,
                    outcome: InquiryOutcome::Agreed {
                        final_price_centi: CONTRACT_PRICE,
                    },
                    closed_at: NOW,
                },
                provider,
            ),
            &station_pk,
            NOW,
        )
        .unwrap();
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            buyer_addr,
            listing.provider,
            ContractTerms {
                frequency: Frequency::Daily,
                duration_periods: periods,
                commons_per_period_centi: CONTRACT_PRICE,
                performance_metrics: std::collections::BTreeMap::new(),
                notice_period_days: notice_days,
                early_termination_penalty_centi: penalty_centi,
            },
            NOW,
        )
        .unwrap();
        let contract_id = contract.contract_id;
        append_service_contract(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(contract, buyer),
            &station_pk,
            NOW,
        )
        .unwrap();
        contract_id
    }

    /// The buyer terminates `contract_id`, admitted at `NOW`.
    fn buyer_terminates_at_now(core: &Core, buyer: &Keypair, contract_id: ContractId) {
        append_contract_termination(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                ContractTermination {
                    contract_id,
                    terminated_by: TerminatedBy::Buyer,
                    requested_at: NOW,
                },
                buyer,
            ),
            &core.station_pubkey(),
            NOW,
        )
        .unwrap();
    }

    #[test]
    fn another_pairs_inquiry_or_contract_reads_as_unknown_to_a_stranger() {
        use rrn_marketplace::inquiry::{all_inquiry_records, InquiryId, InquiryMessage};

        let mut core = test_core();
        core.credit.debt_floor_centi = DEEP_FLOOR;
        let (provider, buyer, stranger) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        enroll(&core, &stranger);
        let contract_id = seed_daily_contract(&core, &provider, &buyer, 60, 0, 0);
        let station_pk = core.station_pubkey();
        let agreed = all_inquiry_records(&AppendLog::new(&core.db), &station_pk)
            .unwrap()
            .into_values()
            .next()
            .unwrap();
        let listing = agreed.listing;
        let opened = InquiryOpened::new(
            listing.id,
            addr_of(&buyer),
            "And Sundays?".into(),
            None,
            NOW,
        )
        .unwrap();
        let (closed, open) = (agreed.opened.inquiry_id, opened.inquiry_id);
        append_inquiry_opened(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(opened, &buyer),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap();

        let inquiry_doors = |core: &mut Core, inquiry_id: InquiryId| {
            let message = InquiryMessage {
                inquiry_id,
                sender: addr_of(&stranger),
                body: "me too".into(),
                counter_offer_centi: None,
                sent_at: NOW,
            };
            let close = InquiryClosed {
                inquiry_id,
                outcome: InquiryOutcome::DeclinedByBuyer,
                closed_at: NOW,
            };
            let contract = ServiceContract::new(
                inquiry_id,
                listing.id,
                addr_of(&stranger),
                listing.provider,
                ContractTerms {
                    frequency: Frequency::Daily,
                    duration_periods: 60,
                    commons_per_period_centi: CONTRACT_PRICE,
                    performance_metrics: std::collections::BTreeMap::new(),
                    notice_period_days: 0,
                    early_termination_penalty_centi: 0,
                },
                NOW,
            )
            .unwrap();
            let id = inquiry_id.to_string();
            [
                (
                    "submit_inquiry_message",
                    "signed_message",
                    record_hex(message, &stranger),
                ),
                (
                    "submit_inquiry_close",
                    "signed_close",
                    record_hex(close, &stranger),
                ),
                (
                    "submit_contract",
                    "signed_contract",
                    record_hex(contract, &stranger),
                ),
            ]
            .map(|(method, param, record)| {
                refusal_with_id_blanked(core, &stranger, method, param, record, &id)
            })
        };
        let unknown = inquiry_doors(&mut core, InquiryId(Hash::of(b"no such inquiry")));
        assert_eq!(inquiry_doors(&mut core, open), unknown);
        assert_eq!(inquiry_doors(&mut core, closed), unknown);

        let terminate = |core: &mut Core, contract_id: ContractId| {
            let termination = ContractTermination {
                contract_id,
                terminated_by: TerminatedBy::Buyer,
                requested_at: NOW,
            };
            refusal_with_id_blanked(
                core,
                &stranger,
                "submit_contract_termination",
                "signed_termination",
                record_hex(termination, &stranger),
                &contract_id.to_string(),
            )
        };
        let unknown = terminate(&mut core, ContractId(Hash::of(b"no such contract")));
        assert_eq!(terminate(&mut core, contract_id), unknown);
        buyer_terminates_at_now(&core, &buyer, contract_id);
        assert_eq!(terminate(&mut core, contract_id), unknown);
    }

    #[test]
    fn a_catch_up_sweep_appends_at_most_the_cap_per_contract() {
        let mut core = test_core();
        core.credit.debt_floor_centi = DEEP_FLOOR;
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let contract_id = seed_daily_contract(&core, &provider, &buyer, 60, 0, 0);
        let cid = hex(&contract_id.to_bytes());

        // Sixty days of downtime: every period is owed, but each sweep bills at
        // most the cap and the backlog lands over successive sweeps.
        core.clock.set(NOW + 60 * DAY);
        assert_eq!(MAX_CHARGES_PER_CONTRACT_PER_SWEEP, 24);
        assert_eq!(core.do_charge_contracts(), 24);
        assert_eq!(core.do_charge_contracts(), 24);
        assert_eq!(core.do_charge_contracts(), 12);
        assert_eq!(core.do_charge_contracts(), 0);
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["periods_charged"], 60);
        assert_eq!(detail["state"], "ended");
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -60 * CONTRACT_PRICE
        );
    }

    #[test]
    fn a_capped_backlog_levies_the_penalty_exactly_as_an_up_to_date_station_would() {
        // A termination taking effect inside the final period: every period is
        // still billable, so the contract completes and owes no penalty. A
        // station down for the whole run must reach the same ledger, even though
        // its first capped sweep sees only 24 periods charged.
        let mut core = test_core();
        core.credit.debt_floor_centi = DEEP_FLOOR;
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let contract_id = seed_daily_contract(&core, &provider, &buyer, 60, 59, CONTRACT_PENALTY);
        buyer_terminates_at_now(&core, &buyer, contract_id);
        core.clock.set(NOW + 60 * DAY);
        assert_eq!(core.do_charge_contracts(), 24);
        assert_eq!(core.do_charge_contracts(), 24);
        assert_eq!(core.do_charge_contracts(), 12);
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -60 * CONTRACT_PRICE,
            "no penalty on a contract that ran its full course"
        );
        let detail = core
            .run_contract_detail(&hex(&contract_id.to_bytes()), buyer_addr)
            .unwrap();
        assert_eq!(detail["ended_reason"], "completed");

        // A genuinely early termination under the same backlog: notice closes on
        // day 30, so periods 0..=30 bill (31 of them), then the penalty — once,
        // in the sweep that clears the backlog, never before.
        // A fresh core: the log keeps admission monotonic, so a contract seeded
        // after the first core's clock moved would be admitted at that later time.
        let mut core = test_core();
        core.credit.debt_floor_centi = DEEP_FLOOR;
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let contract_id = seed_daily_contract(&core, &provider, &buyer, 60, 30, CONTRACT_PENALTY);
        buyer_terminates_at_now(&core, &buyer, contract_id);
        core.clock.set(NOW + 60 * DAY);
        assert_eq!(
            core.do_charge_contracts(),
            24,
            "periods only, penalty waits"
        );
        assert_eq!(
            core.do_charge_contracts(),
            7 + 1,
            "the rest, then the penalty"
        );
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(
            balance_of(&core.db, &buyer_addr, &core.station_pubkey()).unwrap(),
            -31 * CONTRACT_PRICE - CONTRACT_PENALTY
        );
    }

    #[test]
    fn negative_offers_and_agreed_prices_are_refused_on_goods_and_services() {
        use rrn_marketplace::inquiry::{append_inquiry_message, InquiryError, InquiryMessage};
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let station_pk = core.station_pubkey();
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());
        let negative = |e: rrn_marketplace::Error| {
            matches!(
                e,
                rrn_marketplace::Error::Inquiry(InquiryError::NegativeAmountNotAllowed {
                    amount_centi: -2000,
                    ..
                })
            )
        };

        // The audit's negotiable recurring services listing at +5.00 a week.
        let listing = listing_with(
            &provider,
            CONTRACT_PRICE,
            true,
            RecurringTerms {
                frequency: Frequency::Weekly,
                duration_periods: CONTRACT_PERIODS,
                notice_period_days: CONTRACT_NOTICE_DAYS,
                early_termination_penalty_centi: CONTRACT_PENALTY,
            },
        );
        append_listing_created(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        // An opening offer of −20.00 is refused.
        let bad_open = InquiryOpened::new(
            listing.id,
            buyer_addr,
            "Sign me up.".into(),
            Some(-2000),
            NOW,
        )
        .unwrap();
        let err = append_inquiry_opened(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(bad_open.clone(), &buyer),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap_err();
        assert!(negative(err));

        // So is a −20.00 counter-offer in an otherwise good inquiry…
        let opened =
            InquiryOpened::new(listing.id, buyer_addr, "Sign me up.".into(), None, NOW).unwrap();
        let inquiry_id = opened.inquiry_id;
        append_inquiry_opened(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(opened, &buyer),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap();
        let err = append_inquiry_message(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                InquiryMessage {
                    inquiry_id,
                    sender: buyer_addr,
                    body: "How about this?".into(),
                    counter_offer_centi: Some(-2000),
                    sent_at: NOW,
                },
                &buyer,
            ),
            &station_pk,
            NOW,
        )
        .unwrap_err();
        assert!(negative(err));

        // …and an `Agreed` at −20.00.
        let err = append_inquiry_closed(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                InquiryClosed {
                    inquiry_id,
                    outcome: InquiryOutcome::Agreed {
                        final_price_centi: -2000,
                    },
                    closed_at: NOW,
                },
                &provider,
            ),
            &station_pk,
            NOW,
        )
        .unwrap_err();
        assert!(negative(err));

        // The audit's whole chain appended raw — the negative open, the agreed
        // close, and a contract at −20.00 a period: replay skips it, the sweep
        // charges nothing, and the provider's balance stays at zero.
        let bad_id = bad_open.inquiry_id;
        append_raw(&core, bad_open, &buyer, NOW);
        append_raw(
            &core,
            InquiryClosed {
                inquiry_id: bad_id,
                outcome: InquiryOutcome::Agreed {
                    final_price_centi: -2000,
                },
                closed_at: NOW,
            },
            &provider,
            NOW,
        );
        let mut terms = seed_contract_terms();
        terms.commons_per_period_centi = -2000;
        let contract = unvalidated_contract(bad_id, &listing, buyer_addr, terms, NOW);
        append_raw(&core, contract, &buyer, NOW);
        assert!(rrn_marketplace::contract::all_contract_records(
            &AppendLog::new(&core.db),
            &station_pk,
        )
        .unwrap()
        .is_empty());
        core.clock.set(NOW + 3 * WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 0);
        assert_eq!(
            balance_of(&core.db, &provider_addr, &core.station_pubkey()).unwrap(),
            0
        );
    }

    #[test]
    fn a_subsidy_commons_listing_still_negotiates_below_zero() {
        let core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let station_pk = core.station_pubkey();
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let mut listing = test_listing(&provider, "Water the commons garden", None);
        listing.surface = Surface::Commons;
        listing.pricing = Pricing {
            amount_centi: -500,
            model: PricingModel::Negotiable,
            negotiable: true,
        };
        let listing = Listing::new(
            listing.provider,
            listing.community,
            listing.surface,
            listing.category,
            listing.title,
            listing.description,
            listing.pricing,
            listing.availability,
            listing.requirements,
            listing.oracle_tier,
            listing.federation_visible,
            listing.created_at,
            listing.expires_at,
        )
        .unwrap();
        append_listing_created(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(listing.clone(), &provider),
            NOW,
        )
        .unwrap();

        let opened = InquiryOpened::new(
            listing.id,
            buyer_addr,
            "I can do most of it.".into(),
            Some(-300),
            NOW,
        )
        .unwrap();
        let inquiry_id = opened.inquiry_id;
        append_inquiry_opened(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(opened, &buyer),
            &listing,
            0.0,
            true,
            NOW,
        )
        .unwrap();
        append_inquiry_closed(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                InquiryClosed {
                    inquiry_id,
                    outcome: InquiryOutcome::Agreed {
                        final_price_centi: -300,
                    },
                    closed_at: NOW,
                },
                &provider,
            ),
            &station_pk,
            NOW,
        )
        .unwrap();
        let records = rrn_marketplace::inquiry::inquiry_records(
            &AppendLog::new(&core.db),
            &inquiry_id,
            &station_pk,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            records.closed.unwrap().outcome,
            InquiryOutcome::Agreed {
                final_price_centi: -300
            }
        );
    }

    #[test]
    fn contract_schedule_runs_from_admission_not_started_at() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &buyer);
        let (listing, inquiry_id) = seed_agreed_inquiry(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());

        // The buyer claims the contract began ten weeks ago; the station admits it
        // now. Only period 0 is due — the claim back-dates nothing.
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            buyer_addr,
            listing.provider,
            seed_contract_terms(),
            NOW - 10 * WEEK_SECS,
        )
        .unwrap();
        let cid = hex(&contract.contract_id.to_bytes());
        append_service_contract(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(contract, &buyer),
            &core.station_pubkey(),
            NOW,
        )
        .unwrap();

        assert_eq!(core.do_charge_contracts(), 1);
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["periods_charged"], 1);
        assert_eq!(detail["next_charge_due"], NOW + WEEK_SECS);
        // The view reports the admission anchor, consistent with the schedule.
        assert_eq!(detail["started_at"], NOW);
        let rows = core.run_my_contracts(buyer_addr).unwrap();
        assert_eq!(rows["contracts"][0]["started_at"], NOW);
    }

    #[test]
    fn termination_notice_runs_from_admission_not_requested_at() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let contract_id = seed_contract(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let cid = hex(&contract_id.to_bytes());
        assert_eq!(core.do_charge_contracts(), 1);

        // A termination claiming the epoch, admitted at NOW: the notice window
        // runs a week from NOW, not from 0.
        append_contract_termination(
            &mut AppendLog::new(&core.db),
            rrn_crypto::signed::SignedPayload::sign(
                ContractTermination {
                    contract_id,
                    terminated_by: TerminatedBy::Buyer,
                    requested_at: 0,
                },
                &buyer,
            ),
            &core.station_pubkey(),
            NOW,
        )
        .unwrap();
        let effective_at = NOW + i64::from(CONTRACT_NOTICE_DAYS) * 86_400;
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["state"], "terminating");
        assert_eq!(detail["terminating_effective_at"], effective_at);

        // Still terminating just before the window closes.
        core.clock.set(effective_at - 1);
        assert_eq!(core.do_charge_contracts(), 0);
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["state"], "terminating");

        // Period 1 falls due inside the window (on its last moment) and still
        // charges, alongside the early-exit penalty.
        core.clock.set(effective_at);
        assert_eq!(core.do_charge_contracts(), 2);
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["periods_charged"], 2);
        assert_eq!(detail["state"], "ended");
    }

    #[test]
    fn contract_reads_shape_detail_and_list_and_scope_to_a_party() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let contract_id = seed_contract(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let cid = hex(&contract_id.to_bytes());

        // Detail, before any charge: active, four periods to run, next due now.
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["contract_id"], cid);
        assert_eq!(detail["state"], "active");
        assert_eq!(detail["frequency"], "weekly");
        assert_eq!(detail["commons_per_period_centi"], CONTRACT_PRICE);
        assert_eq!(detail["periods_charged"], 0);
        assert_eq!(detail["periods_remaining"], CONTRACT_PERIODS);
        assert_eq!(detail["next_charge_due"], NOW);

        // The list shows the one contract, with the viewer's role on it.
        let rows = core.run_my_contracts(buyer_addr).unwrap();
        let rows = rows["contracts"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["role"], "buyer");
        assert_eq!(rows[0]["periods_charged"], 0);

        // After the sweep bills period 0, the read reflects the ledger's count —
        // one charged, three left, next due a week out.
        assert_eq!(core.do_charge_contracts(), 1);
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_eq!(detail["periods_charged"], 1);
        assert_eq!(detail["periods_remaining"], CONTRACT_PERIODS - 1);
        assert_eq!(detail["next_charge_due"], NOW + WEEK_SECS);

        // A contract is private to its two parties: a stranger sees neither the
        // detail nor a row for it.
        let stranger = Address::from_public_key(Keypair::generate().public_key());
        assert!(core.run_contract_detail(&cid, stranger).is_err());
        assert!(core.run_my_contracts(stranger).unwrap()["contracts"]
            .as_array()
            .unwrap()
            .is_empty());
    }

    /// Frames a signed record into the hex a channel `submit_*` param carries —
    /// the way a phone hands the station a whole `SignedPayload`.
    fn record_hex<T>(payload: T, signer: &Keypair) -> String
    where
        T: Clone + Into<dcbor::prelude::CBOR>,
    {
        let bytes = to_canonical_bytes(payload);
        let signature = signer.sign(&bytes);
        hex(&rpc_envelope::frame_signed_record(
            &bytes,
            &signer.public_key(),
            &signature,
        ))
    }

    #[test]
    fn a_paired_mobile_signs_reads_and_terminates_a_contract_over_the_channel() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &buyer);
        let (listing, inquiry_id) = seed_agreed_inquiry(&core, &provider, &buyer);
        let buyer_addr = Address::from_public_key(buyer.public_key());
        let provider_addr = Address::from_public_key(provider.public_key());

        // The buyer builds the mandate on-device from the agreed inquiry's terms
        // and signs it; content-addressing makes the id independent of who relays.
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            buyer_addr,
            provider_addr,
            seed_contract_terms(),
            NOW,
        )
        .unwrap();
        let contract_id = contract.contract_id;
        let cid = hex(&contract_id.to_bytes());

        // A record whose signer is not the authenticated mobile is refused before
        // it reaches the append: the station binds a submission to the pair.
        let forged = envelope(
            &provider,
            "submit_contract",
            serde_json::json!({ "signed_contract": record_hex(contract.clone(), &buyer) }),
        );
        let (code, message) = wire(core.route_channel_method(&forged).unwrap_err());
        assert_eq!(code, rpc::INVALID_PARAMS);
        assert!(message.contains("authenticated mobile"), "{message}");

        // The buyer submits their own signed contract: accepted, active.
        let env = envelope(
            &buyer,
            "submit_contract",
            serde_json::json!({ "signed_contract": record_hex(contract, &buyer) }),
        );
        let result = core.route_channel_method(&env).unwrap();
        assert_eq!(result["contract_id"], cid);
        assert_eq!(result["state"], "active");

        // Both parties read it over the channel, each with their own role.
        let rows = core
            .route_channel_method(&envelope(
                &provider,
                "marketplace_contracts",
                serde_json::json!({}),
            ))
            .unwrap();
        let rows = rows["contracts"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["role"], "provider");

        let detail = core
            .route_channel_method(&envelope(
                &buyer,
                "marketplace_contract_show",
                serde_json::json!({ "contract_id": cid }),
            ))
            .unwrap();
        assert_eq!(detail["state"], "active");
        assert_eq!(detail["frequency"], "weekly");

        // A stranger to the contract cannot read it over the channel.
        let stranger = Keypair::generate();
        assert!(core
            .route_channel_method(&envelope(
                &stranger,
                "marketplace_contract_show",
                serde_json::json!({ "contract_id": cid }),
            ))
            .is_err());

        // The provider ends it over the channel — either party may — and the read
        // no longer reports it active.
        let termination = ContractTermination {
            contract_id,
            terminated_by: TerminatedBy::Provider,
            requested_at: NOW,
        };
        let env = envelope(
            &provider,
            "submit_contract_termination",
            serde_json::json!({ "signed_termination": record_hex(termination, &provider) }),
        );
        assert_eq!(core.route_channel_method(&env).unwrap()["contract_id"], cid);
        let detail = core.run_contract_detail(&cid, buyer_addr).unwrap();
        assert_ne!(detail["state"], "active");
    }

    // --- an agreement stands --------------------------------------

    use rrn_marketplace::lifecycle::{ListingPatch, ListingUpdated};

    type InquiryId = rrn_marketplace::inquiry::InquiryId;

    /// Signs `record` as `who` and sends it through the member channel.
    fn submit<T>(
        core: &mut Core,
        who: &Keypair,
        method: &str,
        field: &str,
        record: T,
    ) -> Result<serde_json::Value, Refusal>
    where
        T: Clone + Into<dcbor::prelude::CBOR>,
    {
        let params = serde_json::json!({ field: record_hex(record, who) });
        core.route_channel_method(&envelope(who, method, params))
    }

    fn reprice(core: &mut Core, provider: &Keypair, listing: &Listing, amount_centi: i64) {
        let update = ListingUpdated {
            listing_id: listing.id,
            patch: ListingPatch {
                pricing: Some(Pricing {
                    amount_centi,
                    ..listing.pricing
                }),
                ..ListingPatch::empty()
            },
            signed_by: addr_of(provider),
        };
        submit(
            core,
            provider,
            "submit_listing_update",
            "signed_listing_update",
            update,
        )
        .unwrap();
    }

    fn publish_by_channel(core: &mut Core, provider: &Keypair, listing: &Listing) {
        submit(
            core,
            provider,
            "submit_listing",
            "signed_listing",
            listing.clone(),
        )
        .unwrap();
    }

    /// `buyer` asks for `listing` at its listed price.
    fn inquire(core: &mut Core, buyer: &Keypair, listing: &Listing) -> InquiryId {
        let opened = InquiryOpened::new(
            listing.id,
            addr_of(buyer),
            "I'll take it.".into(),
            None,
            core.clock.now(),
        )
        .unwrap();
        let inquiry_id = opened.inquiry_id;
        submit(core, buyer, "submit_inquiry", "signed_inquiry", opened).unwrap();
        inquiry_id
    }

    fn grant(
        core: &mut Core,
        provider: &Keypair,
        inquiry_id: InquiryId,
        final_price_centi: i64,
    ) -> Result<serde_json::Value, Refusal> {
        let outcome = InquiryOutcome::Agreed { final_price_centi };
        close_by_channel(core, provider, inquiry_id, outcome)
    }

    fn close_by_channel(
        core: &mut Core,
        who: &Keypair,
        inquiry_id: InquiryId,
        outcome: InquiryOutcome,
    ) -> Result<serde_json::Value, Refusal> {
        let close = InquiryClosed {
            inquiry_id,
            outcome,
            closed_at: core.clock.now(),
        };
        submit(core, who, "submit_inquiry_close", "signed_close", close)
    }

    fn slug(refusal: Refusal) -> &'static str {
        refusal.reason().expect("a coded refusal").slug()
    }

    fn sign_up(
        core: &mut Core,
        buyer: &Keypair,
        provider: Address,
        listing: &Listing,
        inquiry_id: InquiryId,
    ) -> ContractId {
        try_sign_up(core, buyer, provider, listing, inquiry_id).unwrap()
    }

    fn try_sign_up(
        core: &mut Core,
        buyer: &Keypair,
        provider: Address,
        listing: &Listing,
        inquiry_id: InquiryId,
    ) -> Result<ContractId, Refusal> {
        let contract = ServiceContract::new(
            inquiry_id,
            listing.id,
            addr_of(buyer),
            provider,
            ContractTerms {
                notice_period_days: listing.recurring.unwrap().notice_period_days,
                ..seed_contract_terms()
            },
            core.clock.now(),
        )
        .unwrap();
        let contract_id = contract.contract_id;
        submit(core, buyer, "submit_contract", "signed_contract", contract)?;
        Ok(contract_id)
    }

    fn end_by_channel(core: &mut Core, who: &Keypair, contract_id: ContractId, by: TerminatedBy) {
        let termination = ContractTermination {
            contract_id,
            terminated_by: by,
            requested_at: core.clock.now(),
        };
        submit(
            core,
            who,
            "submit_contract_termination",
            "signed_termination",
            termination,
        )
        .unwrap();
    }

    /// The ids in `viewer`'s own `"contracts"` or `"inquiries"` list.
    fn listed(core: &Core, viewer: Address, list: &str) -> Vec<String> {
        let (rows, id) = match list {
            "contracts" => (core.run_my_contracts(viewer).unwrap(), "contract_id"),
            _ => (core.run_my_inquiries(viewer).unwrap(), "inquiry_id"),
        };
        rows[list]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row[id].as_str().unwrap().to_string())
            .collect()
    }

    fn thread_of(core: &Core, viewer: Address, inquiry_id: InquiryId) -> serde_json::Value {
        core.run_inquiry_thread(&hex(&inquiry_id.to_bytes()), viewer)
            .unwrap()
    }

    /// A member's recurring service, taken up through the member channel.
    struct TakenUp {
        provider: Keypair,
        buyer: Keypair,
        listing: Listing,
        inquiry_id: InquiryId,
        contract_id: ContractId,
    }

    impl TakenUp {
        fn through_the_channel(
            core: &mut Core,
            provider: Keypair,
            buyer: Keypair,
            listing: Listing,
        ) -> Self {
            publish_by_channel(core, &provider, &listing);
            let inquiry_id = inquire(core, &buyer, &listing);
            grant(core, &provider, inquiry_id, CONTRACT_PRICE).unwrap();
            let contract_id = sign_up(core, &buyer, addr_of(&provider), &listing, inquiry_id);
            TakenUp {
                provider,
                buyer,
                listing,
                inquiry_id,
                contract_id,
            }
        }

        fn between_enrolled_members(core: &mut Core) -> Self {
            let (provider, buyer) = (Keypair::generate(), Keypair::generate());
            enroll(core, &provider);
            enroll(core, &buyer);
            let listing = recurring_listing(&provider);
            Self::through_the_channel(core, provider, buyer, listing)
        }

        fn assert_listed_for_both(&self, core: &Core) {
            for who in [&self.buyer, &self.provider] {
                let who = addr_of(who);
                assert_eq!(
                    listed(core, who, "contracts"),
                    [hex(&self.contract_id.to_bytes())]
                );
                assert_eq!(
                    listed(core, who, "inquiries"),
                    [hex(&self.inquiry_id.to_bytes())]
                );
                let thread = thread_of(core, who, self.inquiry_id);
                assert_eq!(thread["outcome"], "agreed");
                assert_eq!(thread["listed_amount_centi"], CONTRACT_PRICE);
            }
        }

        /// The provider's balance and the buyer's.
        fn balances(&self, core: &Core) -> (i64, i64) {
            let of = |who: &Keypair| {
                balance_of(&core.db, &addr_of(who), &core.station_pubkey()).unwrap()
            };
            (of(&self.provider), of(&self.buyer))
        }
    }

    #[test]
    fn a_price_edit_leaves_a_members_contract_listed_billed_and_terminable() {
        let mut core = test_core();
        let deal = TakenUp::between_enrolled_members(&mut core);
        assert_eq!(core.do_charge_contracts(), 1);

        reprice(&mut core, &deal.provider, &deal.listing, CONTRACT_PRICE + 1);

        deal.assert_listed_for_both(&core);
        core.clock.set(NOW + WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 1);
        assert_eq!(
            deal.balances(&core),
            (2 * CONTRACT_PRICE, -2 * CONTRACT_PRICE)
        );
        end_by_channel(
            &mut core,
            &deal.buyer,
            deal.contract_id,
            TerminatedBy::Buyer,
        );
    }

    /// Publishes through the operator's socket and reads the listing back.
    fn operator_lists(core: &mut Core, params: serde_json::Value) -> Listing {
        let created = call(core, "marketplace_create_listing", params);
        let listing_id = parse_listing_id(created["listing_id"].as_str().unwrap()).unwrap();
        rrn_marketplace::lifecycle::listing_records(
            &AppendLog::new(&core.db),
            &listing_id,
            &core.station_pubkey(),
        )
        .unwrap()
        .created
        .unwrap()
    }

    fn operator_reprices(core: &mut Core, listing: &Listing, amount_centi: i64) {
        let params = serde_json::json!({
            "listing_id": hex(&listing.id.to_bytes()),
            "amount_centi": amount_centi,
        });
        call(core, "marketplace_edit_listing", params);
    }

    #[test]
    fn a_price_edit_leaves_the_operators_contract_listed_billed_and_terminable() {
        let mut core = test_core();
        let buyer = Keypair::generate();
        enroll(&core, &buyer);
        let station = core.wallet.address;
        let listing = operator_lists(
            &mut core,
            serde_json::json!({
                "surface": "services",
                "category": "education",
                "title": "Weekly house clean",
                "amount_centi": CONTRACT_PRICE,
                "next_slot": NOW + WEEK_SECS,
                "every": "weekly",
                "periods": CONTRACT_PERIODS,
                "notice_days": CONTRACT_NOTICE_DAYS,
                "penalty_centi": CONTRACT_PENALTY,
            }),
        );
        let inquiry_id = inquire(&mut core, &buyer, &listing);
        let inquiry = hex(&inquiry_id.to_bytes());
        call(
            &mut core,
            "marketplace_inquiry_close",
            serde_json::json!({ "inquiry_id": inquiry, "outcome": "agreed" }),
        );
        let contract_id = sign_up(&mut core, &buyer, station, &listing, inquiry_id);
        let contract = hex(&contract_id.to_bytes());
        assert_eq!(core.do_charge_contracts(), 1);

        operator_reprices(&mut core, &listing, CONTRACT_PRICE + 1);

        let contracts = call(&mut core, "marketplace_contracts", serde_json::json!({}));
        assert_eq!(contracts["contracts"][0]["contract_id"], contract);
        let inquiries = call(&mut core, "marketplace_my_inquiries", serde_json::json!({}));
        assert_eq!(inquiries["inquiries"][0]["inquiry_id"], inquiry);
        let thread = call(
            &mut core,
            "marketplace_inquiry_thread",
            serde_json::json!({ "inquiry_id": inquiry }),
        );
        assert_eq!(thread["final_price_centi"], CONTRACT_PRICE);
        core.clock.set(NOW + WEEK_SECS);
        assert_eq!(core.do_charge_contracts(), 1);
        let ended = call(
            &mut core,
            "marketplace_contract_terminate",
            serde_json::json!({ "contract_id": contract }),
        );
        assert_eq!(ended["state"], "terminating");
    }

    #[test]
    fn the_operators_yes_without_a_price_takes_the_price_when_the_buyer_asked() {
        let mut core = test_core();
        let buyer = Keypair::generate();
        let listing = operator_lists(
            &mut core,
            serde_json::json!({
                "surface": "goods",
                "category": "food",
                "title": "Squash",
                "amount_centi": 500,
                "capacity": 12,
            }),
        );
        let inquiry_id = inquire(&mut core, &buyer, &listing);
        operator_reprices(&mut core, &listing, 900);

        call(
            &mut core,
            "marketplace_inquiry_close",
            serde_json::json!({ "inquiry_id": hex(&inquiry_id.to_bytes()), "outcome": "agreed" }),
        );

        let thread = thread_of(&core, addr_of(&buyer), inquiry_id);
        assert_eq!(thread["final_price_centi"], 500);
    }

    #[test]
    fn a_provider_who_ends_a_contract_and_then_edits_the_price_still_pays_the_penalty() {
        let mut core = test_core();
        let deal = TakenUp::between_enrolled_members(&mut core);
        assert_eq!(core.do_charge_contracts(), 1);
        core.clock.set(NOW + 100);
        end_by_channel(
            &mut core,
            &deal.provider,
            deal.contract_id,
            TerminatedBy::Provider,
        );

        reprice(&mut core, &deal.provider, &deal.listing, CONTRACT_PRICE + 1);

        core.clock.set(NOW + 10 * WEEK_SECS);
        core.do_charge_contracts();
        assert_eq!(
            deal.balances(&core),
            (
                2 * CONTRACT_PRICE - CONTRACT_PENALTY,
                -2 * CONTRACT_PRICE + CONTRACT_PENALTY
            )
        );
    }

    /// [`recurring_listing`] asking a buyer for a standing of at least 1.0.
    fn gated_listing(provider: &Keypair) -> Listing {
        let open = recurring_listing(provider);
        let mut requirements = open.requirements;
        requirements.min_reputation = 1.0;
        Listing::new(
            open.provider,
            open.community,
            open.surface,
            open.category,
            open.title,
            open.description,
            open.pricing,
            open.availability,
            requirements,
            open.oracle_tier,
            open.federation_visible,
            open.created_at,
            open.expires_at,
        )
        .unwrap()
        .with_recurring(open.recurring.unwrap())
    }

    /// A contract on a listing that asks for a standing, taken up by a buyer who
    /// has it, and the time it was taken up. The standing cache ages against the
    /// wall clock, so the core's clock is set to it.
    fn gated_deal(core: &mut Core) -> (TakenUp, i64) {
        let now = wall_clock(core);
        let station = core.station_keypair();
        let mut members = rrn_reputation::testutil::establish_members(&core.db, &station, 3, now);
        let (provider, buyer) = (members.remove(0), members.remove(0));
        core.do_refresh_reputation();
        let listing = gated_listing(&provider);
        (
            TakenUp::through_the_channel(core, provider, buyer, listing),
            now,
        )
    }

    /// Caches a standing for `who` a tenth of the one they have earned.
    fn lower_cached_standing(core: &Core, who: &Keypair) {
        let mut profile = rrn_reputation::snapshot::refresh_snapshot(
            &core.db,
            &addr_of(who),
            core.clock.now(),
            &core.station_pubkey(),
        )
        .unwrap();
        profile.trade_reliability *= 0.1;
        profile.attestation_accuracy *= 0.1;
        profile.governance_participation *= 0.1;
        rrn_storage::reputation_snapshot::put(
            &core.db,
            &who.public_key().to_bytes(),
            core.clock.now(),
            &to_canonical_bytes(profile),
        )
        .unwrap();
        assert!(core.capped_composite(&addr_of(who), core.clock.now()) < 1.0);
    }

    #[test]
    fn a_buyers_fall_in_standing_leaves_the_contract_its_charges_and_its_termination() {
        let mut core = test_core();
        let (deal, now) = gated_deal(&mut core);
        assert_eq!(core.do_charge_contracts(), 1);

        core.clock.advance(1);
        lower_cached_standing(&core, &deal.buyer);

        deal.assert_listed_for_both(&core);
        core.clock.set(now + WEEK_SECS);
        lower_cached_standing(&core, &deal.buyer);
        assert_eq!(core.do_charge_contracts(), 1);
        end_by_channel(
            &mut core,
            &deal.buyer,
            deal.contract_id,
            TerminatedBy::Buyer,
        );
    }

    #[test]
    fn a_replica_lists_what_the_writer_lists() {
        let mut core = test_core();
        let (deal, now) = gated_deal(&mut core);
        let copied: Vec<WireEntry> = AppendLog::new(&core.db)
            .iter_from(1)
            .map(|e| WireEntry::from_stored(&e.unwrap().payload))
            .collect();
        let mut replica = test_core().with_role(crate::config::StationRole::Replica);
        replica.clock.set(now);
        replica.do_append_entries(copied).unwrap();
        replica.do_refresh_reputation();

        deal.assert_listed_for_both(&core);
        deal.assert_listed_for_both(&replica);
    }

    #[test]
    fn a_price_raised_under_an_open_inquiry_cannot_be_granted() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let listing = recurring_listing(&provider);
        publish_by_channel(&mut core, &provider, &listing);
        let inquiry_id = inquire(&mut core, &buyer, &listing);

        reprice(&mut core, &provider, &listing, 4_900);

        assert!(grant(&mut core, &provider, inquiry_id, 4_900).is_err());
        grant(&mut core, &provider, inquiry_id, CONTRACT_PRICE).unwrap();
        let thread = thread_of(&core, addr_of(&buyer), inquiry_id);
        assert_eq!(thread["final_price_centi"], CONTRACT_PRICE);
        assert_eq!(thread["listed_amount_centi"], CONTRACT_PRICE);
    }

    #[test]
    fn the_expiry_sweep_signs_nothing_over_an_agreement() {
        let mut core = test_core();
        let deal = TakenUp::between_enrolled_members(&mut core);
        reprice(&mut core, &deal.provider, &deal.listing, CONTRACT_PRICE + 1);

        core.clock
            .set(NOW + rrn_marketplace::inquiry::INQUIRY_TTL_SECS + 1);

        assert_eq!(core.do_expire_inquiries(), 0);
        deal.assert_listed_for_both(&core);
    }

    #[test]
    fn a_price_edit_before_settlement_still_takes_the_unit_sold() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &buyer);
        let listing = Listing::new(
            addr_of(&provider),
            VOUCH_COMMUNITY.into(),
            Surface::Goods,
            "food".into(),
            "Seed potatoes".into(),
            "Picked this week.".into(),
            Pricing {
                amount_centi: 250,
                model: PricingModel::Fixed,
                negotiable: false,
            },
            Availability {
                status: AvailabilityStatus::Available,
                capacity: Some(12),
                next_slot: None,
            },
            Requirements {
                min_reputation: 0.0,
                community_member_only: false,
                federation_only: false,
            },
            1,
            false,
            NOW,
            None,
        )
        .unwrap();
        publish_by_channel(&mut core, &provider, &listing);
        let inquiry_id = inquire(&mut core, &buyer, &listing);
        grant(&mut core, &provider, inquiry_id, 250).unwrap();
        pay_naming_listing(&core, &buyer, &provider, 250, &listing);

        reprice(&mut core, &provider, &listing, 300);

        assert_eq!(sweep_after_window(&mut core), 1);
        assert_eq!(stock_left(&core, &listing), 11);
    }

    #[test]
    fn a_sellers_yes_can_be_signed_up_to_for_seven_days_and_no_longer() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &buyer);
        let seller = addr_of(&provider);
        let listing = recurring_listing(&provider);
        publish_by_channel(&mut core, &provider, &listing);
        let prompt = inquire(&mut core, &buyer, &listing);
        grant(&mut core, &provider, prompt, CONTRACT_PRICE).unwrap();
        core.clock.advance(1);
        let slow = inquire(&mut core, &buyer, &listing);
        grant(&mut core, &provider, slow, CONTRACT_PRICE).unwrap();
        for who in [seller, addr_of(&buyer)] {
            assert_eq!(thread_of(&core, who, prompt)["sign_up_by"], NOW + WEEK_SECS);
        }

        core.clock.set(NOW + WEEK_SECS);
        sign_up(&mut core, &buyer, seller, &listing, prompt);
        core.clock.set(NOW + 1 + WEEK_SECS + 1);
        let refused = try_sign_up(&mut core, &buyer, seller, &listing, slow).unwrap_err();

        assert_eq!(slug(refused), "marketplace.contract.agreement_lapsed");
        let again = inquire(&mut core, &buyer, &listing);
        grant(&mut core, &provider, again, CONTRACT_PRICE).unwrap();
        sign_up(&mut core, &buyer, seller, &listing, again);
    }

    /// Both parties' threads after a yes was taken back at `at`.
    fn assert_taken_back(core: &Core, parties: [Address; 2], inquiry_id: InquiryId, at: i64) {
        for who in parties {
            let thread = thread_of(core, who, inquiry_id);
            assert_eq!(thread["outcome"], "declined_by_seller");
            assert_eq!(thread["yes_taken_back_at"], at);
            assert!(thread["sign_up_by"].is_null(), "{thread}");
            assert!(thread["final_price_centi"].is_null(), "{thread}");
        }
    }

    #[test]
    fn a_seller_takes_back_a_yes_the_buyer_has_not_signed_up_to() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &buyer);
        let listing = recurring_listing(&provider);
        publish_by_channel(&mut core, &provider, &listing);
        let inquiry_id = inquire(&mut core, &buyer, &listing);
        grant(&mut core, &provider, inquiry_id, CONTRACT_PRICE).unwrap();
        let declined = InquiryOutcome::DeclinedBySeller;
        let by_buyer = close_by_channel(&mut core, &buyer, inquiry_id, declined);
        assert_eq!(
            slug(by_buyer.unwrap_err()),
            "marketplace.inquiry.already_closed"
        );

        core.clock.advance(60);
        // Whatever date the seller writes, the thread says when the station
        // admitted it.
        let backdated = InquiryClosed {
            inquiry_id,
            outcome: declined,
            closed_at: NOW - 40 * WEEK_SECS,
        };
        submit(
            &mut core,
            &provider,
            "submit_inquiry_close",
            "signed_close",
            backdated,
        )
        .unwrap();

        let parties = [addr_of(&provider), addr_of(&buyer)];
        assert_taken_back(&core, parties, inquiry_id, NOW + 60);
        assert!(try_sign_up(&mut core, &buyer, parties[0], &listing, inquiry_id).is_err());
        assert!(listed(&core, parties[1], "contracts").is_empty());
    }

    #[test]
    fn a_yes_the_buyer_has_signed_up_to_cannot_be_taken_back() {
        let mut core = test_core();
        let deal = TakenUp::between_enrolled_members(&mut core);

        let declined = InquiryOutcome::DeclinedBySeller;
        let refused = close_by_channel(&mut core, &deal.provider, deal.inquiry_id, declined);

        assert_eq!(
            slug(refused.unwrap_err()),
            "marketplace.inquiry.already_signed_up"
        );
        deal.assert_listed_for_both(&core);
        let thread = thread_of(&core, addr_of(&deal.buyer), deal.inquiry_id);
        assert!(thread["sign_up_by"].is_null(), "{thread}");
        assert_eq!(core.do_charge_contracts(), 1);
    }

    #[test]
    fn a_one_off_yes_has_no_deadline_and_is_not_taken_back() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        let listing = channel_listing(&provider, "Eggs");
        publish_by_channel(&mut core, &provider, &listing);
        let inquiry_id = inquire(&mut core, &buyer, &listing);
        grant(
            &mut core,
            &provider,
            inquiry_id,
            listing.pricing.amount_centi,
        )
        .unwrap();

        let declined = InquiryOutcome::DeclinedBySeller;
        let refused = close_by_channel(&mut core, &provider, inquiry_id, declined);

        assert_eq!(
            slug(refused.unwrap_err()),
            "marketplace.inquiry.already_closed"
        );
        core.clock.advance(5 * WEEK_SECS);
        let thread = thread_of(&core, addr_of(&buyer), inquiry_id);
        assert_eq!(thread["outcome"], "agreed");
        assert!(thread["sign_up_by"].is_null(), "{thread}");
    }

    #[test]
    fn the_operator_takes_back_a_yes_from_the_console() {
        let mut core = test_core();
        let buyer = Keypair::generate();
        enroll(&core, &buyer);
        let station = core.wallet.address;
        let listing = operator_lists(
            &mut core,
            serde_json::json!({
                "surface": "services",
                "category": "education",
                "title": "Weekly house clean",
                "amount_centi": CONTRACT_PRICE,
                "next_slot": NOW + WEEK_SECS,
                "every": "weekly",
                "periods": CONTRACT_PERIODS,
                "notice_days": CONTRACT_NOTICE_DAYS,
                "penalty_centi": CONTRACT_PENALTY,
            }),
        );
        let inquiry_id = inquire(&mut core, &buyer, &listing);
        let inquiry = hex(&inquiry_id.to_bytes());
        let close = |core: &mut Core, outcome: &str| {
            let params = serde_json::json!({ "inquiry_id": inquiry, "outcome": outcome });
            call(core, "marketplace_inquiry_close", params);
        };
        close(&mut core, "agreed");
        assert_eq!(
            thread_of(&core, station, inquiry_id)["sign_up_by"],
            NOW + WEEK_SECS
        );

        close(&mut core, "declined");

        assert_taken_back(&core, [station, addr_of(&buyer)], inquiry_id, NOW);
        assert!(try_sign_up(&mut core, &buyer, station, &listing, inquiry_id).is_err());
    }

    #[test]
    fn a_late_buyer_short_of_credit_is_told_the_yes_lapsed() {
        let mut core = test_core();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &buyer);
        let listing = recurring_listing(&provider);
        publish_by_channel(&mut core, &provider, &listing);
        let inquiry_id = inquire(&mut core, &buyer, &listing);
        grant(&mut core, &provider, inquiry_id, CONTRACT_PRICE).unwrap();
        core.clock.set(NOW + WEEK_SECS + 1);
        floor_checked_spend(&core, &buyer, 1_600, 0).unwrap();

        let refused = try_sign_up(&mut core, &buyer, addr_of(&provider), &listing, inquiry_id);

        assert_eq!(
            slug(refused.unwrap_err()),
            "marketplace.contract.agreement_lapsed"
        );
    }

    #[test]
    fn a_recurring_service_is_not_paid_as_a_one_off() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let listing = recurring_listing(&provider);
        publish_by_channel(&mut core, &provider, &listing);
        let opened = call(
            &mut core,
            "marketplace_inquire",
            serde_json::json!({ "listing_id": hex(&listing.id.to_bytes()) }),
        );
        let inquiry = opened["inquiry_id"].as_str().unwrap().to_string();
        let inquiry_id = parse_inquiry_id(&inquiry).unwrap();
        grant(&mut core, &provider, inquiry_id, CONTRACT_PRICE).unwrap();

        let refused = call_err(
            &mut core,
            "marketplace_settle_inquiry",
            serde_json::json!({ "inquiry_id": inquiry }),
        );

        assert!(
            refused.message.contains("recurring service"),
            "{}",
            refused.message
        );
    }

    // --- leaving a removed member's contract ----------------------

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Side {
        Buyer,
        Provider,
    }

    const SIDES: [Side; 2] = [Side::Buyer, Side::Provider];

    impl Side {
        fn other(self) -> Side {
            match self {
                Side::Buyer => Side::Provider,
                Side::Provider => Side::Buyer,
            }
        }

        fn key(self, deal: &TakenUp) -> &Keypair {
            match self {
                Side::Buyer => &deal.buyer,
                Side::Provider => &deal.provider,
            }
        }

        fn claim(self) -> TerminatedBy {
            match self {
                Side::Buyer => TerminatedBy::Buyer,
                Side::Provider => TerminatedBy::Provider,
            }
        }
    }

    #[derive(Clone, Copy, Debug)]
    enum PutOut {
        Retired,
        RevokedAsFake,
        /// Two spends past one certificate's cap.
        Equivocated,
    }

    const WAYS_OUT: [PutOut; 3] = [PutOut::Retired, PutOut::RevokedAsFake, PutOut::Equivocated];

    impl PutOut {
        fn apply(self, core: &mut Core, who: &Keypair) {
            let address = serde_json::json!({ "address": addr_of(who).to_string() });
            match self {
                PutOut::Retired => drop(call(core, "enroll_retire", address)),
                PutOut::RevokedAsFake => drop(call(core, "enroll_revoke_fake", address)),
                PutOut::Equivocated => {
                    let payee = Keypair::generate();
                    enroll(core, &payee);
                    let now = core.clock.now();
                    let cert = issue_cert_for(core, who, 100, now);
                    for (position, amount) in [(0, 60), (1, 70)] {
                        let spend = cert_backed_proposal(
                            who,
                            &payee,
                            amount,
                            cert,
                            position,
                            now,
                            now + 1_000_000,
                        );
                        let entry = outbox_entry(who, position, zero(), &spend, now);
                        submit_bundle(core, &[entry], now);
                    }
                }
            }
        }

        fn said_as(self) -> &'static str {
            match self {
                PutOut::Retired | PutOut::RevokedAsFake => "membership_ended",
                PutOut::Equivocated => "equivocation",
            }
        }
    }

    fn contract_detail(core: &Core, who: &Keypair, contract_id: ContractId) -> serde_json::Value {
        core.run_contract_detail(&hex(&contract_id.to_bytes()), addr_of(who))
            .unwrap()
    }

    /// A contract with its first period charged, a hundred seconds on.
    fn running_deal(core: &mut Core) -> TakenUp {
        let deal = TakenUp::between_enrolled_members(core);
        assert_eq!(core.do_charge_contracts(), 1);
        core.clock.set(NOW + 100);
        deal
    }

    fn leave(core: &mut Core, deal: &TakenUp, side: Side) {
        end_by_channel(core, side.key(deal), deal.contract_id, side.claim());
    }

    /// Runs the sweep well past every notice period.
    fn charge_out(core: &mut Core) {
        core.clock.set(NOW + 10 * WEEK_SECS);
        core.do_charge_contracts();
    }

    /// The contract ended when `leaver` asked, and charged nothing but its
    /// first period.
    fn assert_left_at_once(core: &Core, deal: &TakenUp, leaver: Side) {
        for side in SIDES {
            let detail = contract_detail(core, side.key(deal), deal.contract_id);
            assert_eq!(detail["state"], "ended", "{leaver:?}: {detail}");
            assert_eq!(detail["penalty_waived"], true, "{leaver:?}: {detail}");
            assert!(detail["may_leave_at_once"].is_null(), "{detail}");
        }
        assert_eq!(deal.balances(core), (CONTRACT_PRICE, -CONTRACT_PRICE));
    }

    #[test]
    fn the_other_side_may_leave_a_put_out_members_contract_at_once_with_no_fee() {
        for way in WAYS_OUT {
            for put_out in SIDES {
                let mut core = test_core();
                let deal = running_deal(&mut core);
                way.apply(&mut core, put_out.key(&deal));
                let stayer = put_out.other();
                let shown = contract_detail(&core, stayer.key(&deal), deal.contract_id);
                assert_eq!(shown["may_leave_at_once"], way.said_as(), "{way:?}");
                let to_put_out = contract_detail(&core, put_out.key(&deal), deal.contract_id);
                assert!(to_put_out["may_leave_at_once"].is_null(), "{to_put_out}");
                assert_eq!(to_put_out["state"], "active", "nothing ends by itself");

                leave(&mut core, &deal, stayer);

                charge_out(&mut core);
                assert_left_at_once(&core, &deal, stayer);
            }
        }
    }

    #[test]
    fn a_put_out_member_leaves_only_with_notice_and_the_fee() {
        let mut core = test_core();
        let deal = running_deal(&mut core);
        PutOut::Retired.apply(&mut core, &deal.provider);

        leave(&mut core, &deal, Side::Provider);

        let detail = contract_detail(&core, &deal.buyer, deal.contract_id);
        assert_eq!(detail["state"], "terminating");
        charge_out(&mut core);
        assert_eq!(
            deal.balances(&core),
            (
                2 * CONTRACT_PRICE - CONTRACT_PENALTY,
                -2 * CONTRACT_PRICE + CONTRACT_PENALTY
            )
        );
    }

    #[test]
    fn a_party_already_under_notice_may_still_leave_a_put_out_member_at_once() {
        let mut core = test_core();
        let deal = running_deal(&mut core);
        leave(&mut core, &deal, Side::Buyer);
        core.clock.advance(100);
        PutOut::RevokedAsFake.apply(&mut core, &deal.provider);
        let shown = contract_detail(&core, &deal.buyer, deal.contract_id);
        assert_eq!(shown["may_leave_at_once"], "membership_ended", "{shown}");

        leave(&mut core, &deal, Side::Buyer);

        charge_out(&mut core);
        assert_left_at_once(&core, &deal, Side::Buyer);
    }

    #[test]
    fn a_put_out_members_own_notice_still_costs_them_the_fee() {
        let mut core = test_core();
        let deal = running_deal(&mut core);
        leave(&mut core, &deal, Side::Provider);
        core.clock.advance(100);
        PutOut::Retired.apply(&mut core, &deal.provider);

        leave(&mut core, &deal, Side::Buyer);

        charge_out(&mut core);
        let detail = contract_detail(&core, &deal.buyer, deal.contract_id);
        assert_eq!(detail["state"], "ended");
        assert_eq!(detail["penalty_waived"], false);
        assert_eq!(
            deal.balances(&core),
            (
                CONTRACT_PRICE - CONTRACT_PENALTY,
                -CONTRACT_PRICE + CONTRACT_PENALTY
            )
        );
    }

    #[test]
    fn leaving_at_once_puts_no_fee_on_a_notice_that_owed_none() {
        // The fourth and last period falls due three weeks in, and a notice
        // still running then owes nothing. Each is given with three periods due.
        let two_weeks_in = NOW + 2 * WEEK_SECS;
        for (notice_days, given_at) in [
            (14, two_weeks_in + 100), // outlasts the contract
            (7, two_weeks_in + 100),  // ends inside the final period
            (7, two_weeks_in),        // ends as the last period falls due
        ] {
            for giver in SIDES {
                let mut core = test_core();
                let (provider, buyer) = (Keypair::generate(), Keypair::generate());
                enroll(&core, &provider);
                enroll(&core, &buyer);
                let listing = recurring_listing(&provider);
                let mut terms = listing.recurring.unwrap();
                terms.notice_period_days = notice_days;
                let listing = listing.with_recurring(terms);
                let deal = TakenUp::through_the_channel(&mut core, provider, buyer, listing);
                core.clock.set(given_at);
                while core.do_charge_contracts() > 0 {}
                leave(&mut core, &deal, giver);
                core.clock.advance(100);
                PutOut::Retired.apply(&mut core, giver.key(&deal));

                leave(&mut core, &deal, giver.other());

                charge_out(&mut core);
                let case = format!("{notice_days} days from {given_at}, {giver:?}");
                let detail = contract_detail(&core, giver.key(&deal), deal.contract_id);
                assert_eq!(detail["penalty_waived"], true, "{case}: {detail}");
                assert_eq!(
                    deal.balances(&core),
                    (3 * CONTRACT_PRICE, -3 * CONTRACT_PRICE),
                    "{case}"
                );
            }
        }
    }

    #[test]
    fn a_termination_is_judged_by_what_the_log_held_when_it_was_admitted() {
        let mut core = test_core();
        // Left after the ending, then the member is enrolled again.
        let left = running_deal(&mut core);
        PutOut::Retired.apply(&mut core, &left.provider);
        leave(&mut core, &left, Side::Buyer);
        enroll(&core, &left.provider);
        charge_out(&mut core);
        assert_left_at_once(&core, &left, Side::Buyer);

        // Gave notice before the ending, which changes nothing by itself.
        let mut core = test_core();
        let noticed = running_deal(&mut core);
        leave(&mut core, &noticed, Side::Buyer);
        PutOut::Retired.apply(&mut core, &noticed.provider);
        let detail = contract_detail(&core, &noticed.buyer, noticed.contract_id);
        assert_eq!(detail["state"], "terminating");
        charge_out(&mut core);
        assert_eq!(
            noticed.balances(&core),
            (
                2 * CONTRACT_PRICE + CONTRACT_PENALTY,
                -2 * CONTRACT_PRICE - CONTRACT_PENALTY
            )
        );
    }

    /// The station records a jury's overturn of every case on the log.
    fn overturn_every_case(core: &Core) {
        let now = core.clock.now();
        for case in equivocations(core) {
            let ruling = rrn_ledger::escrow::EquivocationVerdictRecord {
                equivocation_id: case.payload.equivocation_id,
                decision: rrn_ledger::escrow::VerdictDecision::Overturn,
                decided_at: now,
            };
            let signed = SignedPayload::sign(ruling, &core.station_keypair());
            AppendLog::new(&core.db).append(signed, now).unwrap();
        }
    }

    #[test]
    fn an_overturn_opens_no_exit_and_one_after_the_leaving_undoes_none() {
        let mut core = test_core();
        let cleared = running_deal(&mut core);
        PutOut::Equivocated.apply(&mut core, &cleared.provider);
        overturn_every_case(&core);
        let shown = contract_detail(&core, &cleared.buyer, cleared.contract_id);
        assert!(shown["may_leave_at_once"].is_null(), "{shown}");
        leave(&mut core, &cleared, Side::Buyer);
        let detail = contract_detail(&core, &cleared.buyer, cleared.contract_id);
        assert_eq!(detail["state"], "terminating");

        let mut core = test_core();
        let left = running_deal(&mut core);
        PutOut::Equivocated.apply(&mut core, &left.provider);
        leave(&mut core, &left, Side::Buyer);
        overturn_every_case(&core);
        charge_out(&mut core);
        assert_left_at_once(&core, &left, Side::Buyer);
    }

    #[test]
    fn unpairing_a_member_lets_nobody_leave_without_the_fee() {
        let (mut core, dir) = core_on_disk();
        core.paired = PairedMobiles::load(dir.path()).unwrap();
        let (provider, buyer) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &provider);
        enroll(&core, &buyer);
        pair(&mut core, &provider);
        let listing = recurring_listing(&provider);
        core.clock.set(NOW);
        let deal = TakenUp::through_the_channel(&mut core, provider, buyer, listing);
        assert_eq!(core.do_charge_contracts(), 1);
        core.clock.set(NOW + 100);

        let removed = call(
            &mut core,
            "unpair",
            serde_json::json!({ "address": addr_of(&deal.provider).to_string() }),
        );
        assert_eq!(removed["removed"], true);

        let shown = contract_detail(&core, &deal.buyer, deal.contract_id);
        assert!(shown["may_leave_at_once"].is_null(), "{shown}");
        leave(&mut core, &deal, Side::Buyer);
        let detail = contract_detail(&core, &deal.buyer, deal.contract_id);
        assert_eq!(detail["state"], "terminating");
    }

    // --- governance wiring ----------------------------------------

    const TEN_MONTHS: i64 = 10 * 30 * 86_400;

    fn gaddr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    /// A core whose clock sits at a realistic time, so seeded reputation scores as
    /// it would in production.
    fn established_core() -> Core {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        Core::new(
            db,
            WalletContents::create_new(),
            SettlementConfig::default(),
            rrn_ledger::credit::CreditConfig::default(),
            Clock::manual(TEN_MONTHS),
            PairedMobiles::default(),
            SearchIndex::in_memory(),
        )
    }

    #[test]
    fn governance_charter_is_unpublished_before_init() {
        let mut core = test_core();
        let v = call(&mut core, "governance_charter", serde_json::json!({}));
        assert_eq!(v["published"], false);
    }

    #[test]
    fn governance_charter_init_solo_publishes_and_reads_back() {
        let mut core = test_core();
        let r = call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons" }),
        );
        assert_eq!(r["version"], 1);
        assert_eq!(r["charter_hash"].as_str().unwrap().len(), 64);

        let c = call(&mut core, "governance_charter", serde_json::json!({}));
        assert_eq!(c["published"], true);
        assert_eq!(c["version"], 1);
        assert_eq!(c["community_id"], "commons");
        assert_eq!(c["statute_quorum_pct"], 30);
        assert_eq!(c["cosign_threshold"], 3);
        // The station wallet is the sole founder of a solo bootstrap.
        assert_eq!(c["founders"].as_array().unwrap().len(), 1);
        assert_eq!(c["founders"][0], core.wallet.address.to_string());
    }

    #[test]
    fn charter_sign_refuses_what_it_cannot_show() {
        use rrn_governance::charter::{AmendmentRules, Charter, GovernanceStructure};
        let mut core = test_core();
        let genesis = Charter {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec!["mutual aid".into()],
            rights_floor: vec![],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            created_at: 0,
            founders: vec![core.wallet.address],
            previous_hash: None,
        };
        let refusal = |core: &mut Core, body: Vec<u8>, expected: Option<String>| {
            call_err(
                core,
                "governance_charter_sign",
                serde_json::json!({
                    "charter_body_hex": hex(&body),
                    "expected_charter_hash": expected,
                }),
            )
            .message
        };

        let mut smuggled = match dcbor::CBOR::from(genesis.clone()).into_case() {
            dcbor::CBORCase::Map(map) => map,
            _ => unreachable!("a charter encodes as a map"),
        };
        smuggled.insert("kind", "rrn.ledger.settlement");
        let msg = refusal(
            &mut core,
            to_canonical_bytes(dcbor::CBOR::from(smuggled)),
            None,
        );
        assert!(msg.contains("not the canonical encoding"), "{msg}");

        let mut amendment = genesis.clone();
        amendment.version = 2;
        amendment.previous_hash = Some(genesis.hash());
        let msg = refusal(&mut core, to_canonical_bytes(amendment), None);
        assert!(msg.contains("only a genesis Charter"), "{msg}");

        let mut elsewhere = genesis.clone();
        elsewhere.founders = vec![Address::from_public_key(Keypair::generate().public_key())];
        let msg = refusal(&mut core, to_canonical_bytes(elsewhere), None);
        assert!(msg.contains("not a declared founder"), "{msg}");

        let msg = refusal(
            &mut core,
            to_canonical_bytes(genesis.clone()),
            Some("00".repeat(32)),
        );
        assert!(msg.contains("not the expected"), "{msg}");

        let mut out_of_range = genesis.clone();
        out_of_range.governance_structure.statute_quorum_pct = 0;
        let msg = refusal(&mut core, to_canonical_bytes(out_of_range), None);
        assert!(msg.contains("statute_quorum_pct"), "{msg}");

        let body = to_canonical_bytes(genesis.clone());
        let r = call(
            &mut core,
            "governance_charter_sign",
            serde_json::json!({
                "charter_body_hex": hex(&body),
                "expected_charter_hash": genesis.hash().to_hex(),
            }),
        );
        assert_eq!(r["charter_hash"], genesis.hash().to_hex());
        assert_eq!(r["charter"]["version"], 1);
        assert_eq!(r["charter"]["community_id"], "commons");
        assert_eq!(r["charter"]["founders"][0], core.wallet.address.to_string());
        let signature = parse_signature_hex(r["signature_hex"].as_str().unwrap()).unwrap();
        core.station_keypair()
            .public_key()
            .verify(&body, &signature)
            .expect("the signature covers the shown body");
    }

    #[test]
    fn governance_charter_init_accepts_a_multi_founder_set() {
        let mut core = test_core();
        let founders: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let secrets: Vec<String> = founders
            .iter()
            .map(|k| hex(&k.secret_key().to_bytes()))
            .collect();
        let r = call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
        );
        assert_eq!(r["version"], 1);
        let c = call(&mut core, "governance_charter", serde_json::json!({}));
        assert_eq!(c["founders"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn governance_charter_ceremony_collects_remote_signatures_and_publishes() {
        let mut core = test_core();
        // Founders = the station coordinator + 3 external (phone-held) founders,
        // so the threshold is ceil(4 × 0.75) = 3.
        let externals: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        let mut founders: Vec<String> = vec![core.wallet.address.to_string()];
        founders.extend(
            externals
                .iter()
                .map(|k| Address::from_public_key(k.public_key()).to_string()),
        );

        let begun = call(
            &mut core,
            "governance_charter_begin",
            serde_json::json!({ "community_id": "pilot", "founders": founders }),
        );
        assert_eq!(begun["exists"], true);
        // The coordinator's own signature only — 1 of 4, short of the bar.
        assert_eq!(begun["published"], false);
        assert_eq!(begun["threshold"], 3);
        assert_eq!(begun["signed_founders"].as_array().unwrap().len(), 1);
        // Not yet the community's genesis charter.
        assert_eq!(
            call(&mut core, "governance_charter", serde_json::json!({}))["published"],
            false
        );

        // The body each founder signs, shared to them by the coordinator.
        let body = unhex(begun["body_hex"].as_str().unwrap()).unwrap();

        // Two external founders sign remotely and submit; the third stays absent.
        for f in &externals[..2] {
            let sig = f.sign(&body);
            call(
                &mut core,
                "governance_add_charter_signature",
                serde_json::json!({
                    "signer_pubkey_hex": hex(&f.public_key().to_bytes()),
                    "signature_hex": hex(&sig.to_bytes()),
                }),
            );
        }

        // 3 of 4 have now signed → the charter publishes automatically.
        let pending = call(
            &mut core,
            "governance_pending_charter",
            serde_json::json!({}),
        );
        assert_eq!(pending["published"], true);
        assert_eq!(pending["signed_founders"].as_array().unwrap().len(), 3);
        let c = call(&mut core, "governance_charter", serde_json::json!({}));
        assert_eq!(c["published"], true);
        assert_eq!(c["founders"].as_array().unwrap().len(), 4);
    }

    #[test]
    fn governance_charter_begin_refuses_a_second_ceremony() {
        let mut core = test_core();
        let founders = vec![core.wallet.address.to_string()];
        call(
            &mut core,
            "governance_charter_begin",
            serde_json::json!({ "community_id": "pilot", "founders": founders.clone() }),
        );
        let err = call_err(
            &mut core,
            "governance_charter_begin",
            serde_json::json!({ "community_id": "pilot", "founders": founders }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn governance_init_charter_pins_version_1_and_refuses_a_second() {
        // A higher-version founder charter is not constructible through the RPC:
        // `init_charter` hard-codes version 1 and refuses a second charter. The
        // `store_charter` §3b emergency freeze is therefore defence in depth for a
        // future write path, not a live RPC-reachable hole (ADR-0023 §3b).
        let mut core = test_core();
        let r = call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons" }),
        );
        assert_eq!(r["version"], 1);
        let err = call_err(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn governance_propose_without_a_charter_is_refused() {
        let mut core = test_core();
        let err = call_err(
            &mut core,
            "governance_propose",
            serde_json::json!({ "title": "t", "body": "b" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn governance_channel_lifecycle_publishes_and_counts_votes() {
        let mut core = established_core();
        let members = rrn_reputation::testutil::establish_members(
            &core.db,
            &core.station_keypair(),
            4,
            TEN_MONTHS,
        );

        // The station publishes the genesis charter (sole founder).
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons" }),
        );
        // A Charter is published (the station derives the proposal's window from
        // it on admission; the author no longer signs the window).
        assert!(
            effective_charter(&core.db, core.wallet.address.public_key())
                .unwrap()
                .is_some()
        );

        // member[0] authors a statute over the mobile channel.
        let proposal = Proposal::new(
            gaddr(&members[0]),
            "Quiet hours".into(),
            "No power tools after 9pm.".into(),
            ProposalKind::Statute,
            TEN_MONTHS,
        )
        .unwrap();
        let pid = proposal.proposal_id.to_string();
        let env = envelope(
            &members[0],
            "governance_submit_proposal",
            serde_json::json!({ "signed_proposal": record_hex(proposal.clone(), &members[0]) }),
        );
        assert_eq!(core.route_channel_method(&env).unwrap()["proposal_id"], pid);

        // Three others co-sign, carrying it over the threshold.
        for m in &members[1..4] {
            let cosign = ProposalCosign {
                proposal_id: proposal.proposal_id,
                cosigner: gaddr(m),
                cosigned_at: TEN_MONTHS,
            };
            let env = envelope(
                m,
                "governance_submit_cosign",
                serde_json::json!({ "signed_cosign": record_hex(cosign, m) }),
            );
            core.route_channel_method(&env).unwrap();
        }

        // All four vote yes.
        for m in &members {
            let vote = Vote {
                proposal_id: proposal.proposal_id,
                voter: gaddr(m),
                choice: VoteChoice::Yes,
                cast_at: TEN_MONTHS,
            };
            let env = envelope(
                m,
                "governance_submit_vote",
                serde_json::json!({ "signed_vote": record_hex(vote, m) }),
            );
            core.route_channel_method(&env).unwrap();
        }

        // The detail read shows it published, in voting, with four yes ballots.
        let detail = call(
            &mut core,
            "governance_proposal",
            serde_json::json!({ "proposal_id": pid }),
        );
        assert_eq!(detail["phase"], "voting");
        assert_eq!(detail["published"], true);
        assert_eq!(detail["cosigner_count"], 3);
        assert_eq!(detail["tally"]["yes"], 4);
        assert_eq!(detail["tally"]["eligible_voters"], 4);
        assert_eq!(detail["tally"]["quorum_met"], true);
        assert_eq!(detail["tally"]["approval_met"], true);
        assert_eq!(detail["body"], "No power tools after 9pm.");
    }

    #[test]
    fn a_charter_amendment_detail_shows_the_replacement_and_its_changes() {
        let mut core = established_core();
        let members = rrn_reputation::testutil::establish_members(
            &core.db,
            &core.station_keypair(),
            4,
            TEN_MONTHS,
        );
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons" }),
        );
        let v1 = effective_charter(&core.db, core.wallet.address.public_key())
            .unwrap()
            .unwrap();
        let mut v2 = v1.clone();
        v2.version = 2;
        v2.previous_hash = Some(v1.hash());
        v2.governance_structure.statute_approval_pct = 60;
        v2.governance_structure.deliberation_window_days = 10;

        let submit = |core: &mut Core, kind: ProposalKind, title: &str| {
            let proposal = Proposal::new(
                gaddr(&members[0]),
                title.into(),
                "Details.".into(),
                kind,
                TEN_MONTHS,
            )
            .unwrap();
            let env = envelope(
                &members[0],
                "governance_submit_proposal",
                serde_json::json!({ "signed_proposal": record_hex(proposal.clone(), &members[0]) }),
            );
            core.route_channel_method(&env).unwrap();
            proposal.proposal_id.to_string()
        };
        let amendment = submit(
            &mut core,
            ProposalKind::CharterAmendment {
                new_charter: v2.clone(),
            },
            "Raise the statute bar",
        );
        let statute = submit(&mut core, ProposalKind::Statute, "Quiet hours");

        let detail = call(
            &mut core,
            "governance_proposal",
            serde_json::json!({ "proposal_id": amendment }),
        );
        assert_eq!(detail["kind"], "charter_amendment");
        assert_eq!(detail["new_charter"]["version"], 2);
        assert_eq!(detail["new_charter"]["statute_approval_pct"], 60);
        assert_eq!(detail["new_charter_hash"], v2.hash().to_string());
        assert_eq!(detail["new_charter"]["charter_hash"], v2.hash().to_string());
        assert_eq!(detail["amends_charter_hash"], v1.hash().to_string());
        assert_eq!(detail["governing_charter_hash"], v1.hash().to_string());
        assert_eq!(detail["amendment_chains"], true);
        assert_eq!(
            detail["charter_changes"],
            serde_json::json!([
                { "field": "version", "from": 1, "to": 2 },
                { "field": "statute_approval_pct", "from": 50, "to": 60 },
                { "field": "deliberation_window_days", "from": 7, "to": 10 },
                { "field": "previous_hash", "from": null, "to": v1.hash().to_string() },
            ])
        );

        let listed = call(&mut core, "governance_proposals", serde_json::json!({}));
        let rows = listed["proposals"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row["governing_charter_hash"], v1.hash().to_string());
        }
        let statute_row = rows.iter().find(|r| r["proposal_id"] == statute).unwrap();
        let keys: std::collections::BTreeSet<&str> = statute_row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "proposal_id",
                "author",
                "title",
                "kind",
                "created_at",
                "voting_ends_at",
                "implementation_at",
                "phase",
                "published",
                "cosigner_count",
                "tally",
                "enacted",
                "governing_charter_hash",
            ]
            .into_iter()
            .collect(),
            "a statute row gains only the governing charter hash"
        );
        let statute_detail = call(
            &mut core,
            "governance_proposal",
            serde_json::json!({ "proposal_id": statute }),
        );
        for absent in [
            "new_charter",
            "new_charter_hash",
            "amends_charter_hash",
            "amendment_chains",
            "charter_changes",
        ] {
            assert!(
                statute_detail.get(absent).is_none(),
                "{absent} on a statute"
            );
        }
    }

    // --- station-originated DTN push (ADR-0013, ADR-0020) -----------------

    /// A single-record proposal chain from `alice` to `bob`, for push tests.
    fn one_record_bundle(alice: &Keypair, bob: &Keypair) -> Vec<SignedOutboxEntry> {
        let proposal = member_proposal(alice, bob, 300, 0, 900, 900 + 1_000_000);
        vec![outbox_entry(alice, 0, zero(), &proposal, 900)]
    }

    /// `entries` bundled at 1000 and sealed to `station`.
    fn sealed_to(station: &PublicKey, entries: &[SignedOutboxEntry]) -> Vec<u8> {
        let envs = entries.iter().map(EntryEnvelope::from_signed).collect();
        let delivery = SealedDelivery::seal(&Bundle::new(envs, 1000), station).unwrap();
        delivery.as_bytes().to_vec()
    }

    /// A delivery for a station elsewhere, which a push cannot look inside.
    fn pushed_delivery() -> Vec<u8> {
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        sealed_to(
            &Keypair::generate().public_key(),
            &one_record_bundle(&alice, &bob),
        )
    }

    /// A push goes over a carrier, which takes no plain form (ADR-0047).
    #[test]
    fn dtn_push_takes_only_a_sealed_delivery() {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut core = test_core().with_dtn_outbound(tx);
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let plain = encode_bundle(&one_record_bundle(&alice, &bob), 1000);
        for (delivery_hex, said) in [
            ("zzzz".to_string(), "not hex"),
            ("00010203".to_string(), "not a sealed delivery"),
            (plain, "this is not sealed"),
        ] {
            let params =
                serde_json::json!({ "delivery_hex": delivery_hex, "endpoint_hex": "deadbeef" });
            let err = call_err(&mut core, "dtn_push", params);
            assert_eq!(err.code, rpc::INVALID_PARAMS);
            assert!(err.message.contains(said), "{}", err.message);
        }
    }

    #[test]
    fn dtn_push_refuses_when_no_transport_configured() {
        let mut core = test_core(); // no dtn_outbound set
        let delivery_hex = hex(&pushed_delivery());
        let err = call_err(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex, "endpoint_hex": "deadbeef" }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert!(err.message.contains("no DTN transport configured"));
    }

    #[test]
    fn dtn_push_requires_exactly_one_peer_identifier() {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut core = test_core().with_dtn_outbound(tx);
        let delivery_hex = hex(&pushed_delivery());
        // Neither.
        let err = call_err(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex.clone() }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        // Both.
        let err = call_err(
            &mut core,
            "dtn_push",
            serde_json::json!({
                "delivery_hex": delivery_hex,
                "endpoint_hex": "deadbeef",
                "rrn_address": "rrn1xyz"
            }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn dtn_push_queues_and_signals_and_status_reflects_it() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        let mut core = test_core().with_dtn_outbound(tx);
        let delivery = pushed_delivery();
        let expect_id = hex(&Hash::of(&delivery).to_bytes());
        let delivery_hex = hex(&delivery);

        let result = call(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex, "endpoint_hex": "deadbeef" }),
        );
        assert_eq!(result["queued"], true);
        assert_eq!(result["state"], "pending");
        assert_eq!(result["signalled"], true);
        assert_eq!(result["push_id_hex"], expect_id);

        // The loop was woken (a payload-free wake signal).
        assert!(
            matches!(rx.try_recv(), Ok(DtnOutbound::Wake)),
            "the outbound loop must be woken"
        );

        // `dtn_pushes` (rrn dtn status) shows it pending.
        let status = call(&mut core, "dtn_pushes", serde_json::json!({}));
        let pushes = status["pushes"].as_array().unwrap();
        assert_eq!(pushes.len(), 1);
        assert_eq!(pushes[0]["state"], "pending");
        assert_eq!(pushes[0]["peer"], "deadbeef");

        // A re-push of the identical delivery to the SAME peer is idempotent
        // (still one row) and returns the existing row's state.
        let again = call(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex.clone(), "endpoint_hex": "deadbeef" }),
        );
        assert_eq!(again["state"], "pending");
        let status = call(&mut core, "dtn_pushes", serde_json::json!({}));
        assert_eq!(status["pushes"].as_array().unwrap().len(), 1);

        // The same delivery to a DIFFERENT peer collides on its push row and is
        // refused (a push is keyed by its bytes), not silently kept on the
        // first peer.
        let conflict = call_err(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex, "endpoint_hex": "beefdead" }),
        );
        assert_eq!(conflict.code, rpc::INVALID_PARAMS);
        assert!(conflict.message.contains("different peer"));
    }

    #[test]
    fn dtn_push_normalizes_uppercase_endpoint_hex() {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut core = test_core().with_dtn_outbound(tx);
        let delivery_hex = hex(&pushed_delivery());
        let _ = call(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex, "endpoint_hex": "DEADBEEF" }),
        );
        // Stored lowercase, so a lowercase carrier-reported source correlates.
        let status = call(&mut core, "dtn_pushes", serde_json::json!({}));
        assert_eq!(status["pushes"][0]["peer"], "deadbeef");
    }

    #[test]
    fn dtn_bind_appends_a_binding_the_directory_resolves() {
        let mut core = test_core();
        let station = core.wallet.address;
        let result = call(
            &mut core,
            "dtn_bind",
            serde_json::json!({ "destination_hex": "a1".repeat(16) }),
        );
        // The returned envelope decodes and validates as a self-signed binding.
        let binding_hex = result["binding_hex"].as_str().unwrap();
        let signed = binding::decode_signed(&unhex(binding_hex).unwrap()).unwrap();
        binding::validate(&signed).unwrap();
        assert_eq!(signed.payload.address, station);
        assert_eq!(signed.payload.destination, "a1".repeat(16));

        // The directory resolves the station's own address to it.
        let dir = binding_directory(&AppendLog::new(&core.db));
        assert_eq!(
            dir.get(&station).map(String::as_str),
            Some("a1".repeat(16).as_str())
        );
        // And `resolve_binding` (the cached path) agrees.
        assert_eq!(
            core.resolve_binding(&station).as_deref(),
            Some("a1".repeat(16).as_str())
        );
    }

    #[test]
    fn dtn_push_by_address_resolves_binding_or_misses_typed() {
        let (tx, _rx) = tokio::sync::mpsc::channel(8);
        let mut core = test_core().with_dtn_outbound(tx);
        let station = core.wallet.address.to_string();
        let delivery_hex = hex(&pushed_delivery());

        // Unbound address → typed miss.
        let unknown = Address::from_public_key(Keypair::generate().public_key()).to_string();
        let err = call_err(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex.clone(), "rrn_address": unknown }),
        );
        assert_eq!(err.code, rpc::INVALID_PARAMS);
        assert!(err.message.contains("no known transport binding"));

        // Bind the station's own address, then push to it by address: resolves.
        let _ = call(
            &mut core,
            "dtn_bind",
            serde_json::json!({ "destination_hex": "ca".repeat(16) }),
        );
        let result = call(
            &mut core,
            "dtn_push",
            serde_json::json!({ "delivery_hex": delivery_hex, "rrn_address": station }),
        );
        assert_eq!(result["queued"], true);
        // The push row pins the expected station and points at the resolved dest.
        let status = call(&mut core, "dtn_pushes", serde_json::json!({}));
        assert_eq!(status["pushes"][0]["peer"], "ca".repeat(16));
    }

    /// Seeds the log with two self-signed bindings for one address where the
    /// **later-issued** one is *admitted first* (an earlier log seq), plus one
    /// signed by the wrong key. The wrong-key one is refused; the directory keeps
    /// the higher-`issued_at` destination even though it was admitted first —
    /// proof it keys on `issued_at`, not admission/log order — and the cache
    /// re-derives after a later append.
    #[test]
    fn binding_directory_prefers_highest_issued_at_and_refuses_wrong_key() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let alice_addr = Address::from_public_key(alice.public_key());
        let mallory = Keypair::generate();
        enroll(&core, &alice);
        // Mallory is an enrolled member too, so the forged binding below reaches
        // the self-signed check (an unenrolled forger is refused earlier).
        enroll(&core, &mallory);

        let newdest = "bb".repeat(16);
        let olddest = "cc".repeat(16);
        let evildest = "ee".repeat(16);
        let newestdest = "dd".repeat(16);

        // alice's chain (same-author entries must be carried in position order):
        // pos0 = newer (issued 200, "newdest"), admitted first; pos1 = older
        // (issued 100, "olddest"), admitted later. "Newest admitted wins" would
        // pick olddest; "highest issued_at wins" must pick newdest.
        let newer = SignedPayload::sign(
            TransportBinding::new(alice_addr, newdest.clone(), 200),
            &alice,
        );
        let e0 = outbox_entry(&alice, 0, zero(), &newer, 200);
        let older = SignedPayload::sign(
            TransportBinding::new(alice_addr, olddest.clone(), 100),
            &alice,
        );
        let e1 = outbox_entry(&alice, 1, e0.payload.entry_hash(), &older, 100);
        // Wrong key: alice's address, but signed by mallory (mallory's own chain).
        let forged = SignedPayload::sign(
            TransportBinding::new(alice_addr, evildest.clone(), 999),
            &mallory,
        );
        let e_bad = outbox_entry(&mallory, 0, zero(), &forged, 999);

        // Carry order: pos0 (newer), pos1 (older), forged — position order.
        let entries = [e0.clone(), e1.clone(), e_bad.clone()];
        let receipt = submit_bundle(&mut core, &entries, 1000);
        // The two alice bindings admitted; the wrong-key one refused Rejected.
        assert!(matches!(
            receipt.payload().outcomes[0].disposition,
            Disposition::Admitted { .. }
        ));
        assert!(matches!(
            receipt.payload().outcomes[1].disposition,
            Disposition::Admitted { .. }
        ));
        assert!(matches!(
            receipt.payload().outcomes[2].disposition,
            Disposition::Refused {
                reason: RefusalReason::Rejected
            }
        ));

        // Directory: highest issued_at wins (newdest), evildest never entered.
        let dir = binding_directory(&AppendLog::new(&core.db));
        assert_eq!(
            dir.get(&alice_addr).map(String::as_str),
            Some(newdest.as_str())
        );
        assert_eq!(
            dir.len(),
            1,
            "the wrong-key binding is not in the directory"
        );

        // An unbound address is a miss.
        let other = Address::from_public_key(Keypair::generate().public_key());
        assert!(core.resolve_binding(&other).is_none());

        // A later binding (issued 300) supersedes it; the cache re-derives on the
        // tail advance.
        assert_eq!(
            core.resolve_binding(&alice_addr).as_deref(),
            Some(newdest.as_str())
        );
        let newest = SignedPayload::sign(
            TransportBinding::new(alice_addr, newestdest.clone(), 300),
            &alice,
        );
        let e2 = outbox_entry(&alice, 2, e1.payload.entry_hash(), &newest, 300);
        submit_bundle(&mut core, &[e2], 1100);
        assert_eq!(
            core.resolve_binding(&alice_addr).as_deref(),
            Some(newestdest.as_str()),
            "cache re-derived after the append"
        );
    }

    /// An answer that names a tracked push and comes from its peer marks it
    /// answered. It is sealed to the member, so the relay checks nothing else.
    #[test]
    fn dtn_receipt_correlation_and_negatives() {
        // Receiver B takes a delivery and answers it.
        let recv = test_core();
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        let entries = one_record_bundle(&alice, &bob);
        let here = recv.station_pubkey();
        let answer_to = |delivery: Vec<u8>| {
            let (stored, _) = recv.ingest_delivery(delivery, Payer::Nobody, 1000).unwrap();
            recv.sealed_answers(&stored).unwrap().remove(0)
        };
        let delivery = sealed_to(&here, &entries);
        let push_id = Hash::of(&delivery).to_bytes();
        let answer = answer_to(delivery.clone());

        let tracking = |peer: &str| {
            let sender = test_core();
            PushStore::new(&sender.db)
                .insert(&push_id, peer, None, &delivery, 0, 500)
                .unwrap();
            sender
        };
        let answered = |core: &Core| {
            PushStore::new(&core.db)
                .get(&push_id)
                .unwrap()
                .unwrap()
                .delivered_at
                .is_some()
        };

        let sender = tracking("b");
        assert!(sender.do_dtn_receipt(&answer, &Endpoint::new("b")));
        assert!(answered(&sender));
        // Sent again after a lost ack: a no-op.
        assert!(!sender.do_dtn_receipt(&answer, &Endpoint::new("b")));

        // From a peer we did not push to.
        let sender = tracking("b");
        assert!(!sender.do_dtn_receipt(&answer, &Endpoint::new("someone-else")));
        assert!(!answered(&sender));

        // The answer to another delivery of the same records.
        let other = answer_to(sealed_to(&here, &entries));
        assert!(!sender.do_dtn_receipt(&other, &Endpoint::new("b")));

        // Not a sealed answer at all: the plain receipt, and junk.
        let plain = receipt::encode_signed(&submit_bundle(&mut test_core(), &entries, 1000));
        assert!(!sender.do_dtn_receipt(&plain, &Endpoint::new("b")));
        assert!(!sender.do_dtn_receipt(b"junk", &Endpoint::new("b")));
        assert!(!answered(&sender));
    }

    #[test]
    fn dtn_pending_pushes_hands_out_due_and_abandons_expired() {
        let core = test_core(); // clock = 1000
        let store_insert = |id: &[u8; 32], queued_at: i64| {
            PushStore::new(&core.db)
                .insert(id, "peer", None, b"bundle", 0, queued_at)
                .unwrap();
        };
        let fresh = [1u8; 32];
        let old = [2u8; 32];
        store_insert(&fresh, 1000);
        store_insert(&old, 0); // queued long ago

        // TTL 500: `old` (age 1000) is past it → abandoned and not returned; `fresh`
        // is returned (a loop-start pull, resend_gap None).
        let due = core.do_dtn_pending_pushes(500, None);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].push_id, fresh);
        let old_row = PushStore::new(&core.db).get(&old).unwrap().unwrap();
        assert!(old_row.abandoned_at.is_some(), "expired push abandoned");
        let fresh_row = PushStore::new(&core.db).get(&fresh).unwrap().unwrap();
        assert_eq!(fresh_row.attempts, 1, "handed out once");
        assert_eq!(fresh_row.last_sent_at, Some(1000));

        // A re-scan with a gap larger than the time since last_sent returns nothing.
        assert!(core.do_dtn_pending_pushes(500, Some(3600)).is_empty());
    }

    #[test]
    fn dtn_push_abandoned_is_surfaced_by_status_not_dropped() {
        let core = test_core(); // clock = 1000
        let id = [7u8; 32];
        PushStore::new(&core.db)
            .insert(&id, "peer", None, b"bundle", 0, 0)
            .unwrap();
        // Age 1000 > TTL 100 → abandoned.
        assert!(core.do_dtn_pending_pushes(100, None).is_empty());
        let mut core = core;
        let status = call(&mut core, "dtn_pushes", serde_json::json!({}));
        assert_eq!(status["pushes"][0]["state"], "abandoned");
    }
    // --- Enrollment (ADR-0038 Part A) ----------------------------------------

    fn addr_of(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    /// How many enrollment records (effective or not) are on the log.
    fn enrollment_records(core: &Core) -> usize {
        AppendLog::new(&core.db)
            .iter_from(1)
            .filter(|e| {
                dtn_record_kind(&e.as_ref().unwrap().payload.bytes).as_deref()
                    == Some(ENROLLMENT_KIND)
            })
            .count()
    }

    fn snapshot_of(core: &Core) -> LedgerSnapshot {
        LedgerSnapshot::derive(&AppendLog::new(&core.db), &core.station_pubkey()).unwrap()
    }

    /// A test core whose paired list persists to a scratch directory, so the
    /// operator's `pair_confirm` can save it.
    fn pairing_core(dir: &tempfile::TempDir) -> Core {
        let mut core = test_core();
        core.paired = PairedMobiles::load(dir.path()).unwrap();
        core
    }

    /// Runs the pairing handshake for `member` and the operator's confirmation.
    fn pair(core: &mut Core, member: &Keypair) {
        let code = request_pairing(core, member);
        call(
            core,
            "pair_confirm",
            serde_json::json!({ "address": addr_of(member).to_string(), "code": code }),
        );
    }

    fn request_pairing(core: &mut Core, member: &Keypair) -> String {
        use rrn_identity::pairing as layout;
        let now = core.clock.now();
        let mpk = member.public_key().to_bytes();
        let nonce = [7u8; 32];
        let commitment = layout::commitment(&mpk, &nonce);
        let start = layout::start_signed_bytes(&mpk, &commitment, now);
        let offer = core
            .do_pair_start(PairStart {
                v: pairing::PAIRING_VERSION,
                mobile_address: addr_of(member).to_string(),
                commitment: hex(&commitment),
                requested_at: now,
                signature: hex(&member.sign(&start).to_bytes()),
            })
            .unwrap();
        let spk = core.station_pubkey();
        let station_nonce = offer
            .verify(&spk, &member.public_key(), &commitment)
            .unwrap();
        let finish =
            layout::finish_signed_bytes(&spk.to_bytes(), &mpk, &commitment, &station_nonce, &nonce);
        core.do_pair_finish(PairFinish {
            v: pairing::PAIRING_VERSION,
            mobile_address: addr_of(member).to_string(),
            station_address: Address::from_public_key(spk).to_string(),
            mobile_nonce: hex(&nonce),
            signature: hex(&member.sign(&finish).to_bytes()),
        })
        .unwrap();
        layout::code(&spk.to_bytes(), &mpk, &nonce, &station_nonce)
    }

    /// The audited reproduction: three brand-new keys each pay 4.99 to one
    /// receiver over the delay-tolerant door. Each throwaway proposal is refused
    /// `not-enrolled`, so each confirmation has nothing to confirm, nothing
    /// settles, and no credit is minted.
    #[test]
    fn dtn_door_refuses_debits_from_never_enrolled_keys() {
        let mut core = test_core();
        let station_pk = core.station_pubkey();
        let receiver = Keypair::generate();
        let recv_addr = Address::from_public_key(receiver.public_key());
        let mut recv_prev = zero();
        let mut throwaways = Vec::new();
        for recv_pos in 0..3u64 {
            // A brand-new key nobody paired, vouched for, or has ever seen.
            let k = Keypair::generate();
            let p = member_proposal(&k, &receiver, 499, 0, 900, 900 + 1_000_000);
            let pe = outbox_entry(&k, 0, zero(), &p, 900);
            let c = member_confirmation(&receiver, &p, 950);
            let ce = outbox_entry(&receiver, recv_pos, recv_prev, &c, 950);
            recv_prev = ce.payload.entry_hash();
            let r = submit_bundle(&mut core, &[pe, ce], 1000);
            assert!(matches!(
                r.payload().outcomes[0].disposition,
                Disposition::Refused {
                    reason: RefusalReason::NotEnrolled
                }
            ));
            assert!(matches!(
                r.payload().outcomes[1].disposition,
                Disposition::Refused {
                    reason: RefusalReason::NotProposed
                }
            ));
            throwaways.push(Address::from_public_key(k.public_key()));
        }
        core.clock.set(1_000 + 3 * 86_400);
        let settled = core.do_sweep();
        assert_eq!(settled, 0);
        let rb = balance_of(&core.db, &recv_addr, &station_pk).unwrap();
        assert_eq!(rb, 0, "no credit minted for the receiver");
        for a in &throwaways {
            assert_eq!(balance_of(&core.db, a, &station_pk).unwrap(), 0);
        }
    }

    #[test]
    fn an_operator_enrolled_dtn_member_keeps_the_floor() {
        let mut core = test_core();
        let station_pk = core.station_pubkey();
        let (sender, receiver) = (Keypair::generate(), Keypair::generate());
        let enrolled = call(
            &mut core,
            "enroll",
            serde_json::json!({ "address": addr_of(&sender).to_string() }),
        );
        assert_eq!(enrolled["appended"], true);
        assert_eq!(enrolled["basis"], "operator");

        let p = member_proposal(&sender, &receiver, 499, 0, 900, 900 + 1_000_000);
        let c = member_confirmation(&receiver, &p, 950);
        let entries = [
            outbox_entry(&sender, 0, zero(), &p, 900),
            outbox_entry(&receiver, 0, zero(), &c, 950),
        ];
        let r = submit_bundle(&mut core, &entries, 1000);
        for o in &r.payload().outcomes {
            assert!(matches!(o.disposition, Disposition::Admitted { .. }));
        }
        core.clock.set(1_000 + 3 * 86_400);
        assert_eq!(core.do_sweep(), 1);
        assert_eq!(
            balance_of(&core.db, &addr_of(&sender), &station_pk).unwrap(),
            -499
        );
    }

    #[test]
    fn an_unenrolled_key_cannot_land_a_binding() {
        let mut core = test_core();
        let member = Keypair::generate();
        let a = addr_of(&member);
        let transport =
            SignedPayload::sign(TransportBinding::new(a, "ab".repeat(16), 100), &member);
        let sms = SignedPayload::sign(
            rrn_protocol::binding::SmsBinding::new(a, "+15551234567", 100),
            &member,
        );
        let e0 = outbox_entry(&member, 0, zero(), &transport, 100);
        let e1 = outbox_entry(&member, 1, e0.payload.entry_hash(), &sms, 100);

        let r = submit_bundle(&mut core, &[e0.clone(), e1.clone()], 1000);
        for o in &r.payload().outcomes {
            assert!(matches!(
                o.disposition,
                Disposition::Refused {
                    reason: RefusalReason::NotEnrolled
                }
            ));
        }

        // Once enrolled, the same bindings land (each presented on its own, so
        // the earlier receipt is not simply replayed).
        enroll(&core, &member);
        for e in [e0, e1] {
            let r = submit_bundle(&mut core, &[e], 1000);
            assert!(matches!(
                r.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ));
        }
    }

    #[test]
    fn an_enrollment_record_is_not_routable() {
        let mut core = test_core();
        let member = Keypair::generate();
        // Even one correctly signed by the station key cannot be carried in.
        let record = rrn_ledger::enrollment::sign_enrollment(
            &core.station_keypair(),
            addr_of(&member),
            EnrollmentAction::Enroll,
            EnrollmentBasis::Operator,
            100,
        )
        .unwrap();
        let entry = outbox_entry(&member, 0, zero(), &record, 100);
        let r = submit_bundle(&mut core, &[entry], 1000);
        assert!(matches!(
            r.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::UnroutableKind
            }
        ));
        assert_eq!(enrollment_records(&core), 0);
        assert!(!snapshot_of(&core).is_enrolled(&addr_of(&member)));
    }

    #[test]
    fn pair_confirm_enrolls_once() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = pairing_core(&dir);
        let member = Keypair::generate();
        pair(&mut core, &member);
        assert_eq!(enrollment_records(&core), 1);
        assert_eq!(
            snapshot_of(&core).enrollment_basis(&addr_of(&member)),
            Some(EnrollmentBasis::Pairing)
        );
        // Re-pairing (a new device handshake for the same identity) appends none.
        call(
            &mut core,
            "unpair",
            serde_json::json!({ "address": addr_of(&member).to_string() }),
        );
        pair(&mut core, &member);
        assert_eq!(enrollment_records(&core), 1);
        // Unpairing never revoked it.
        assert!(snapshot_of(&core).is_enrolled(&addr_of(&member)));

        // A replica pairs a phone to browse, and appends nothing.
        let replica_dir = tempfile::tempdir().unwrap();
        let mut replica = pairing_core(&replica_dir).with_role(crate::config::StationRole::Replica);
        pair(&mut replica, &Keypair::generate());
        assert_eq!(enrollment_records(&replica), 0);
    }

    /// An address has an all-capitals spelling too.
    #[test]
    fn a_phone_pairs_and_unpairs_under_an_address_typed_in_capitals() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = pairing_core(&dir);
        let member = Keypair::generate();
        let code = request_pairing(&mut core, &member);
        let address = addr_of(&member).to_string();
        let capitals = address.to_uppercase();

        let paired = call(
            &mut core,
            "pair_confirm",
            serde_json::json!({ "address": capitals, "code": code }),
        );
        assert_eq!(paired["address"], address);

        let unpaired = call(
            &mut core,
            "unpair",
            serde_json::json!({ "address": capitals }),
        );
        assert_eq!(unpaired["removed"], true);
        assert!(!core.paired.contains(&address));

        let e = call_err(
            &mut core,
            "unpair",
            serde_json::json!({ "address": "rrn1nonsense" }),
        );
        assert_eq!(e.code, rpc::INVALID_PARAMS);
    }

    #[test]
    fn charter_publication_enrolls_founders() {
        // Solo console path: two key-held founders, published in one append. Their
        // `founder` enrollments land right behind the charter, in the same batch.
        let mut core = test_core();
        let (f1, f2) = (Keypair::generate(), Keypair::generate());
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": [
                    hex(&f1.secret_key().to_bytes()),
                    hex(&f2.secret_key().to_bytes()),
                ],
            }),
        );
        let snap = snapshot_of(&core);
        for f in [&f1, &f2] {
            assert_eq!(
                snap.enrollment_basis(&addr_of(f)),
                Some(EnrollmentBasis::Founder)
            );
        }
        assert_eq!(core.tail_seq(), 3, "the charter and two enrollments");

        // Solo with the station as sole founder: the station is never a root, so
        // nothing is appended beyond the charter.
        let mut solo = test_core();
        call(
            &mut solo,
            "governance_init_charter",
            serde_json::json!({ "community_id": "solo" }),
        );
        assert_eq!(enrollment_records(&solo), 0);

        // Ceremony path: one founder pairs first (enrolled `pairing`), then the
        // ceremony publishes at the threshold-clearing co-signature. The
        // pre-paired founder is upgraded, not re-enrolled; every external founder
        // is a root; nothing is enrolled while the charter is still pending.
        let dir = tempfile::tempdir().unwrap();
        let mut core = pairing_core(&dir);
        let externals: Vec<Keypair> = (0..3).map(|_| Keypair::generate()).collect();
        pair(&mut core, &externals[0]);
        let paired_seq = snapshot_of(&core).enrollment_events(&addr_of(&externals[0]))[0].seq;
        let mut founders = vec![core.wallet.address.to_string()];
        founders.extend(externals.iter().map(|k| addr_of(k).to_string()));
        let begun = call(
            &mut core,
            "governance_charter_begin",
            serde_json::json!({ "community_id": "pilot", "founders": founders }),
        );
        assert_eq!(begun["published"], false);
        assert_eq!(enrollment_records(&core), 1);
        let body = unhex(begun["body_hex"].as_str().unwrap()).unwrap();
        for f in &externals[..2] {
            call(
                &mut core,
                "governance_add_charter_signature",
                serde_json::json!({
                    "signer_pubkey_hex": hex(&f.public_key().to_bytes()),
                    "signature_hex": hex(&f.sign(&body).to_bytes()),
                }),
            );
        }
        let snap = snapshot_of(&core);
        for f in &externals {
            assert_eq!(
                snap.enrollment_basis(&addr_of(f)),
                Some(EnrollmentBasis::Founder)
            );
        }
        // The upgrade keeps the original enrollment position.
        let pos: Vec<_> = snap
            .enrolled()
            .filter(|(a, _, _)| **a == addr_of(&externals[0]))
            .map(|(_, _, seq)| seq)
            .collect();
        assert_eq!(pos, vec![paired_seq]);
        assert!(snap.enrollment_basis(&core.wallet.address).is_none());
        assert_eq!(enrollment_records(&core), 4, "one pairing + three founders");
    }

    #[test]
    fn writer_startup_backfills_founders_and_paired() {
        let mut core = test_core();
        let (f1, f2) = (Keypair::generate(), Keypair::generate());
        let (paired_only, revoked) = (Keypair::generate(), Keypair::generate());
        // A log written before enrollment: a published charter (station + two
        // founders), no enrollment records.
        let charter = create_charter(
            CharterParams {
                version: 1,
                community_id: "old".into(),
                founding_principles: vec![],
                rights_floor: vec![],
                governance_structure: rrn_governance::charter::GovernanceStructure::default(),
                amendment_rules: rrn_governance::charter::AmendmentRules::default(),
                founders: vec![core.wallet.address, addr_of(&f1), addr_of(&f2)],
                created_at: 900,
                previous_hash: None,
            },
            &[core.station_keypair(), f1.clone(), f2.clone()],
        )
        .unwrap();
        rrn_governance::charter::store_charter(
            &mut AppendLog::new(&core.db),
            &core.db,
            &core.station_keypair(),
            charter,
            900,
        )
        .unwrap();
        // f2 was revoked by the operator: never a root again. A second member was
        // enrolled and revoked, and is still paired: not re-enrolled.
        for (kp, action) in [
            (&f2, EnrollmentAction::Enroll),
            (&f2, EnrollmentAction::Revoke),
            (&revoked, EnrollmentAction::Enroll),
            (&revoked, EnrollmentAction::Revoke),
        ] {
            let basis = if action == EnrollmentAction::Revoke {
                EnrollmentBasis::Operator
            } else {
                EnrollmentBasis::Pairing
            };
            append_enrollment(
                &mut AppendLog::new(&core.db),
                &core.station_keypair(),
                addr_of(kp),
                action,
                basis,
                950,
            )
            .unwrap();
        }
        for kp in [&paired_only, &revoked, &f1] {
            core.paired.add(addr_of(kp).to_string(), 950);
        }
        let before = enrollment_records(&core);

        assert_eq!(core.backfill_enrollments(1_000).unwrap(), 2);
        let snap = snapshot_of(&core);
        assert_eq!(
            snap.enrollment_basis(&addr_of(&f1)),
            Some(EnrollmentBasis::Founder)
        );
        assert_eq!(
            snap.enrollment_basis(&addr_of(&paired_only)),
            Some(EnrollmentBasis::Pairing)
        );
        assert!(!snap.is_enrolled(&addr_of(&f2)));
        assert!(!snap.is_enrolled(&addr_of(&revoked)));
        assert!(snap.enrollment_basis(&core.wallet.address).is_none());
        assert_eq!(enrollment_records(&core), before + 2);
        // Idempotent.
        assert_eq!(core.backfill_enrollments(1_001).unwrap(), 0);

        // A replica appends nothing, whatever it holds.
        let mut replica = test_core().with_role(crate::config::StationRole::Replica);
        replica.paired.add(addr_of(&paired_only).to_string(), 950);
        assert_eq!(replica.backfill_enrollments(1_000).unwrap(), 0);
        assert_eq!(enrollment_records(&replica), 0);
    }

    #[test]
    fn enroll_and_revoke_rpcs() {
        let mut core = test_core();
        let member = Keypair::generate();
        let receiver = Keypair::generate();
        let station_addr = core.wallet.address.to_string();

        // Revoking the station or a non-member is refused.
        for address in [station_addr.clone(), addr_of(&member).to_string()] {
            let e = call_err(
                &mut core,
                "enroll_revoke_fake",
                serde_json::json!({ "address": address }),
            );
            assert_eq!(e.code, rpc::INVALID_PARAMS);
        }
        let e = call_err(
            &mut core,
            "enroll",
            serde_json::json!({ "address": station_addr }),
        );
        assert_eq!(e.code, rpc::INVALID_PARAMS);

        // Enroll (idempotent), list, revoke.
        let first = call(
            &mut core,
            "enroll",
            serde_json::json!({ "address": addr_of(&member).to_string() }),
        );
        assert_eq!(first["appended"], true);
        let again = call(
            &mut core,
            "enroll",
            serde_json::json!({ "address": addr_of(&member).to_string() }),
        );
        assert_eq!(again["appended"], false);
        assert_eq!(again["basis"], "operator");
        let listed = call(&mut core, "list_enrolled", serde_json::json!({}));
        let members = listed["members"].as_array().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["address"], addr_of(&member).to_string());
        assert_eq!(members[0]["basis"], "operator");
        assert_eq!(members[0]["seq"], 1);

        call(
            &mut core,
            "enroll_revoke_fake",
            serde_json::json!({ "address": addr_of(&member).to_string() }),
        );
        let listed = call(&mut core, "list_enrolled", serde_json::json!({}));
        assert!(listed["members"].as_array().unwrap().is_empty());

        // After the revocation the member is held at zero.
        let p = member_proposal(&member, &receiver, 1, 0, 900, 900 + 1_000_000);
        let r = submit_bundle(
            &mut core,
            &[outbox_entry(&member, 0, zero(), &p, 900)],
            1000,
        );
        assert!(matches!(
            r.payload().outcomes[0].disposition,
            Disposition::Refused {
                reason: RefusalReason::NotEnrolled
            }
        ));

        // A replica refuses the writes and serves the read.
        let mut replica = test_core().with_role(crate::config::StationRole::Replica);
        let e = call_err(
            &mut replica,
            "enroll",
            serde_json::json!({ "address": addr_of(&member).to_string() }),
        );
        assert_eq!(e.code, rpc::READ_REPLICA);
        let e = call_err(
            &mut replica,
            "enroll_revoke_fake",
            serde_json::json!({ "address": addr_of(&member).to_string() }),
        );
        assert_eq!(e.code, rpc::READ_REPLICA);
        let listed = call(&mut replica, "list_enrolled", serde_json::json!({}));
        assert!(listed["members"].as_array().unwrap().is_empty());
    }

    // --- Ending an enrollment (ADR-0049) --------------------------------------

    fn founded_core() -> (Core, Vec<Keypair>, i64) {
        let now = 60 * rrn_reputation::testutil::WEEK;
        let mut core = test_core();
        core.clock = Clock::manual(now);
        let station = core.station_keypair();
        let founders = rrn_reputation::testutil::establish_members(&core.db, &station, 3, now);
        (core, founders, now)
    }

    #[test]
    fn retiring_a_lost_key_takes_nobody_elses_place() {
        let (mut core, founders, now) = founded_core();
        let station = core.station_keypair();
        let newcomer = Keypair::generate();
        rrn_reputation::testutil::establish_newcomer(
            &core.db,
            &station,
            &newcomer,
            &founders[0],
            now,
        );

        call(
            &mut core,
            "enroll_retire",
            serde_json::json!({ "address": addr_of(&founders[0]).to_string() }),
        );

        let ctx = ScoringContext::unbounded(&core.db, &core.station_pubkey()).unwrap();
        assert!(!ctx.is_enrolled(&addr_of(&founders[0])));
        assert!(!ctx.is_anchored(&addr_of(&founders[0]), now));
        let established: std::collections::HashSet<Address> =
            ctx.established_members(now).into_iter().collect();
        let expected = [&founders[1], &founders[2], &newcomer].map(addr_of);
        assert_eq!(established, expected.into_iter().collect());
    }

    fn address_of(kp: &Keypair) -> serde_json::Value {
        serde_json::json!({ "address": addr_of(kp).to_string() })
    }

    fn preview(core: &mut Core, who: &Keypair, ending: &str) -> serde_json::Value {
        call(
            core,
            "enroll_preview",
            serde_json::json!({ "address": addr_of(who).to_string(), "ending": ending }),
        )
    }

    fn log_len(core: &Core) -> usize {
        AppendLog::new(&core.db).iter_from(1).count()
    }

    fn standing_of(core: &Core, members: &[Keypair]) -> (BTreeSet<String>, BTreeSet<String>) {
        let now = core.clock.now();
        let ctx = ScoringContext::unbounded(&core.db, &core.station_pubkey()).unwrap();
        let addresses = || members.iter().map(addr_of);
        (
            ctx.established_members(now)
                .iter()
                .map(Address::to_string)
                .collect(),
            addresses()
                .filter(|a| ctx.is_anchored(a, now))
                .map(|a| a.to_string())
                .collect(),
        )
    }

    fn strings(value: &serde_json::Value) -> BTreeSet<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]

        #[test]
        fn the_preview_of_an_ending_is_what_the_ending_does(
            given in proptest::collection::vec((0usize..8, 0usize..8), 2..16),
            endings in proptest::collection::vec((0usize..8, proptest::bool::ANY), 1..4),
        ) {
            use rrn_reputation::testutil::{earn_standing, enroll, vouch};
            let (mut core, mut members, now) = founded_core();
            let station = core.station_keypair();
            let partner = Keypair::generate();
            for _ in 0..3 {
                let has_standing = Keypair::generate();
                earn_standing(&core.db, &station, &has_standing, &Keypair::generate(), now);
                members.push(has_standing);
            }
            for _ in 0..2 {
                let newcomer = Keypair::generate();
                enroll(&core.db, &station, &addr_of(&newcomer), EnrollmentBasis::Pairing, now);
                members.push(newcomer);
            }
            enroll(&core.db, &station, &addr_of(&partner), EnrollmentBasis::Pairing, now);
            for &(voucher, subject) in &given {
                if voucher != subject {
                    vouch(&core.db, &members[voucher], &addr_of(&members[subject]), now);
                }
            }

            for (gone, fake) in endings {
                let (ending, method) = if fake {
                    ("revoke_fake", "enroll_revoke_fake")
                } else {
                    ("retire", "enroll_retire")
                };
                if !snapshot_of(&core).is_enrolled(&addr_of(&members[gone])) {
                    continue;
                }
                let (established, anchored) = standing_of(&core, &members);
                let enrolled = snapshot_of(&core);
                let charged: BTreeSet<String> = given
                    .iter()
                    .filter(|&&(voucher, subject)| fake && subject == gone && voucher != subject)
                    .map(|&(voucher, _)| addr_of(&members[voucher]))
                    .filter(|voucher| enrolled.is_enrolled(voucher))
                    .map(|voucher| voucher.to_string())
                    .collect();
                let recorded = log_len(&core);
                let said = preview(&mut core, &members[gone], ending);
                proptest::prop_assert_eq!(log_len(&core), recorded);

                call(&mut core, method, address_of(&members[gone]));
                let (left, held) = standing_of(&core, &members);
                let me = addr_of(&members[gone]).to_string();
                let lost = |before: &BTreeSet<String>, after: &BTreeSet<String>| {
                    let mut lost: BTreeSet<String> = before.difference(after).cloned().collect();
                    lost.remove(&me);
                    lost
                };
                let unseated = lost(&established, &left);
                let unanchored: BTreeSet<String> = lost(&anchored, &held)
                    .difference(&established)
                    .cloned()
                    .collect();
                proptest::prop_assert_eq!(strings(&said["charged"]), charged);
                proptest::prop_assert_eq!(strings(&said["unseated"]), unseated);
                proptest::prop_assert_eq!(strings(&said["unanchored"]), unanchored);
                proptest::prop_assert_eq!(&said["established_now"], established.len());
                proptest::prop_assert_eq!(&said["established_after"], left.len());
                proptest::prop_assert_eq!(&said["founders_govern_after"], left.len() < 3);
            }
        }
    }

    #[test]
    fn an_ended_key_keeps_its_vote_on_open_proposals_and_takes_no_new_one() {
        let (mut core, founders, now) = founded_core();
        let station = core.station_keypair();
        let mut members = founders;
        let gone = Keypair::generate();
        rrn_reputation::testutil::establish_newcomer(&core.db, &station, &gone, &members[0], now);
        members.push(gone);
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons" }),
        );

        let open = |core: &mut Core, title: &str, cosigners: &[Keypair]| {
            let proposal = Proposal::new(
                gaddr(&members[0]),
                title.into(),
                "No power tools after 9pm.".into(),
                ProposalKind::Statute,
                now,
            )
            .unwrap();
            let env = envelope(
                &members[0],
                "governance_submit_proposal",
                serde_json::json!({
                    "signed_proposal": record_hex(proposal.clone(), &members[0])
                }),
            );
            core.route_channel_method(&env).unwrap();
            for m in cosigners {
                let cosign = ProposalCosign {
                    proposal_id: proposal.proposal_id,
                    cosigner: gaddr(m),
                    cosigned_at: now,
                };
                let env = envelope(
                    m,
                    "governance_submit_cosign",
                    serde_json::json!({ "signed_cosign": record_hex(cosign, m) }),
                );
                core.route_channel_method(&env).unwrap();
            }
            proposal.proposal_id
        };
        let vote = |core: &mut Core, proposal_id| {
            let vote = Vote {
                proposal_id,
                voter: gaddr(&members[3]),
                choice: VoteChoice::Yes,
                cast_at: now,
            };
            let env = envelope(
                &members[3],
                "governance_submit_vote",
                serde_json::json!({ "signed_vote": record_hex(vote, &members[3]) }),
            );
            core.route_channel_method(&env).map(|_| ())
        };

        let before = open(&mut core, "Quiet hours", &members[1..4]);
        let said = preview(&mut core, &members[3], "retire");
        assert_eq!(said["open_proposals"][0]["title"], "Quiet hours");
        assert_eq!(said["open_proposals"][0]["voted"], false);

        call(&mut core, "enroll_retire", address_of(&members[3]));
        vote(&mut core, before).expect("the open proposal keeps its electorate");
        let said = preview(&mut core, &members[3], "revoke_fake");
        assert_eq!(said["open_proposals"][0]["voted"], true);

        let after = open(&mut core, "Bin day", &members[1..3]);
        assert!(vote(&mut core, after).is_err());
        let said = preview(&mut core, &members[3], "revoke_fake");
        assert_eq!(said["open_proposals"].as_array().unwrap().len(), 1);
    }

    /// ADR-0023 §3c pins an emergency's electorate at its activation, so a key
    /// ended afterwards keeps a vote on emergency proposals opened later still.
    #[test]
    fn the_preview_says_an_emergency_leaves_the_key_its_vote() {
        let (mut core, members, now) = founded_core();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons" }),
        );
        assert_eq!(
            preview(&mut core, &members[2], "retire")["emergency_vote"],
            false
        );

        let decl = EmergencyDeclaration {
            community_id: "commons".into(),
            author: addr_of(&members[0]),
            reason: "storm".into(),
            scope: "flood".into(),
            duration_secs: 72 * 3600,
            stated_renewal_index: 0,
            previous_declaration_hash: None,
            created_at: now,
        };
        let cosign = EmergencyCosign {
            declaration_hash: decl.hash(),
            signer: addr_of(&members[1]),
        };
        for entry in [
            outbox_entry(
                &members[0],
                0,
                zero(),
                &SignedPayload::sign(decl, &members[0]),
                now,
            ),
            outbox_entry(
                &members[1],
                0,
                zero(),
                &SignedPayload::sign(cosign, &members[1]),
                now,
            ),
        ] {
            let receipt = submit_bundle(&mut core, std::slice::from_ref(&entry), now);
            assert!(matches!(
                receipt.payload().outcomes[0].disposition,
                Disposition::Admitted { .. }
            ));
        }

        assert_eq!(
            preview(&mut core, &members[2], "retire")["emergency_vote"],
            true
        );
        call(&mut core, "enroll_retire", address_of(&members[2]));
        assert_eq!(
            preview(&mut core, &members[2], "revoke_fake")["emergency_vote"],
            true
        );
    }

    /// The preview answers with the address the station stores, whatever
    /// spelling the operator typed, and says whether a phone is paired under it.
    #[test]
    fn the_preview_finds_a_paired_phone_however_the_address_is_typed() {
        let (mut core, members, now) = founded_core();
        let address = addr_of(&members[0]).to_string();
        let shouted = serde_json::json!({
            "address": address.to_uppercase(),
            "ending": "retire",
        });
        assert_eq!(
            call(&mut core, "enroll_preview", shouted.clone())["paired"],
            false
        );
        core.paired.add(address.clone(), now);
        let said = call(&mut core, "enroll_preview", shouted);
        assert_eq!(said["paired"], true);
        assert_eq!(said["address"], address);
    }

    /// A phone resends a vouch whose reply it lost. An ending since then changes
    /// the effect, not what the vouch can cost.
    #[test]
    fn a_resent_vouch_still_says_what_it_can_cost() {
        use rrn_reputation::testutil::enroll;
        let (mut core, founders, now) = founded_core();
        let station = core.station_keypair();
        let newcomer = Keypair::generate();
        let subject = addr_of(&newcomer);
        enroll(&core.db, &station, &subject, EnrollmentBasis::Pairing, now);
        let signed = create_vouch_at(&founders[0], &subject, VOUCH_COMMUNITY, "", now);
        let env = envelope(
            &founders[0],
            "submit_vouch",
            serde_json::json!({ "signed_vouch": record_hex(signed.payload, &founders[0]) }),
        );
        core.route_channel_method(&env).unwrap();
        call(&mut core, "enroll_retire", address_of(&newcomer));
        let reply = core.route_channel_method(&env).unwrap();
        assert_eq!(reply["effect"], "not_enrolled");
        assert_eq!(reply["fake_cost_centi"], 50);
    }

    #[test]
    fn a_vouch_with_the_station_on_either_side_costs_nothing() {
        use rrn_reputation::testutil::enroll;
        let (mut core, founders, now) = founded_core();
        let station = core.station_keypair();
        let newcomer = addr_of(&Keypair::generate());
        enroll(&core.db, &station, &newcomer, EnrollmentBasis::Pairing, now);
        let given = call(
            &mut core,
            "vouch",
            serde_json::json!({ "subject": newcomer.to_string(), "statement": "" }),
        );
        let signed = create_vouch_at(&founders[0], &addr_of(&station), VOUCH_COMMUNITY, "", now);
        let env = envelope(
            &founders[0],
            "submit_vouch",
            serde_json::json!({ "signed_vouch": record_hex(signed.payload, &founders[0]) }),
        );
        let received = core.route_channel_method(&env).unwrap();
        for reply in [given, received] {
            assert_eq!(reply["effect"], "never");
            assert_eq!(reply["fake_cost_centi"], 0, "{reply}");
        }
    }

    #[test]
    fn only_the_giver_of_a_vouch_is_told_what_it_does() {
        use rrn_reputation::testutil::{enroll, vouch};
        let (mut core, founders, now) = founded_core();
        let station = core.station_keypair();
        let (giver, newcomer) = (Keypair::generate(), Keypair::generate());
        for who in [&giver, &newcomer] {
            enroll(
                &core.db,
                &station,
                &addr_of(who),
                EnrollmentBasis::Pairing,
                now,
            );
        }
        vouch(&core.db, &founders[0], &addr_of(&giver), now);

        let mut submit = |by: &Keypair, subject: &Keypair| {
            let signed = create_vouch_at(by, &addr_of(subject), VOUCH_COMMUNITY, "", now);
            let env = envelope(
                by,
                "submit_vouch",
                serde_json::json!({ "signed_vouch": record_hex(signed.payload, by) }),
            );
            let reply = core.route_channel_method(&env).unwrap();
            let cost = reply["fake_cost_centi"].as_u64().unwrap();
            (reply["effect"].as_str().unwrap().to_string(), cost)
        };
        assert_eq!(submit(&giver, &newcomer), ("waiting".into(), 50));
        assert_eq!(submit(&founders[0], &newcomer), ("counts".into(), 50));
        let stranger = Keypair::generate();
        assert_eq!(submit(&giver, &stranger), ("not_enrolled".into(), 0));

        let mut list = |who: &Keypair| {
            let env = envelope(who, "list_vouches", serde_json::json!({}));
            core.route_channel_method(&env).unwrap()
        };
        let mine = list(&giver);
        let given: BTreeSet<&str> = mine["given"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["effect"].as_str().unwrap())
            .collect();
        assert_eq!(given, BTreeSet::from(["not_enrolled", "waiting"]));
        assert!(mine["received"][0].get("effect").is_none(), "{mine}");
        let theirs = list(&newcomer);
        let received = theirs["received"].as_array().unwrap();
        assert_eq!(received.len(), 2);
        assert!(received.iter().all(|row| row.get("effect").is_none()));

        assert_eq!(preview(&mut core, &giver, "retire")["waiting_vouches"], 1);

        // A replica derives nobody as enrolled, so it says nothing about effects.
        core = core.with_role(crate::config::StationRole::Replica);
        let env = envelope(&giver, "list_vouches", serde_json::json!({}));
        let copied = core.route_channel_method(&env).unwrap();
        assert!(copied["given"][0].get("effect").is_none(), "{copied}");
    }

    /// Whether `who` is enrolled in a copy of the log that holds a repeated
    /// entry once, as a replica's and a history verifier's do.
    fn enrolled_in_a_replayed_copy(core: &Core, who: &Keypair) -> bool {
        let copy = Database::open_in_memory().unwrap();
        migrations::run(&copy).unwrap();
        let mut log = AppendLog::new(&copy);
        for entry in AppendLog::new(&core.db).iter_from(1) {
            let entry = entry.unwrap();
            log.append_raw(entry.payload, entry.created_at).unwrap();
        }
        LedgerSnapshot::derive(&log, &core.station_pubkey())
            .unwrap()
            .is_enrolled(&addr_of(who))
    }

    #[test]
    fn a_replayed_log_agrees_after_a_key_is_ended_and_enrolled_again_in_one_second() {
        let mut core = test_core();
        let member = Keypair::generate();
        let address = address_of(&member);
        let again = serde_json::json!({
            "address": addr_of(&member).to_string(),
            "enroll_again": true,
        });
        call(&mut core, "enroll", address.clone());
        for ending in ["enroll_retire", "enroll_retire"] {
            call(&mut core, ending, address.clone());
            assert!(!enrolled_in_a_replayed_copy(&core, &member));
            call(&mut core, "enroll", again.clone());
            assert!(snapshot_of(&core).is_enrolled(&addr_of(&member)));
            assert!(enrolled_in_a_replayed_copy(&core, &member));
        }
    }

    #[test]
    fn an_ended_key_is_enrolled_again_only_when_the_operator_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let mut core = pairing_core(&dir);
        let member = Keypair::generate();
        let address = addr_of(&member).to_string();
        pair(&mut core, &member);
        // Each ending's `recorded_at` is the first second the key has not used,
        // the clock standing still.
        for (ending, how, at) in [
            ("enroll_retire", "retired", 1_001),
            ("enroll_revoke_fake", "revoked_fake", 1_003),
        ] {
            call(&mut core, ending, address_of(&member));
            call(&mut core, "unpair", address_of(&member));
            let said = call(&mut core, "enroll_ended", address_of(&member));
            assert_eq!(said["ended"]["how"], how);
            assert_eq!(said["ended"]["at"], at);

            let code = request_pairing(&mut core, &member);
            let waiting = call(&mut core, "pair_list_pending", serde_json::json!({}));
            assert_eq!(waiting["pending"][0]["ended"]["how"], how);
            let e = call_err(&mut core, "enroll", address_of(&member));
            assert_eq!(e.code, rpc::INVALID_PARAMS);
            let confirm = serde_json::json!({ "address": address, "code": code });
            let e = call_err(&mut core, "pair_confirm", confirm.clone());
            assert_eq!(e.code, rpc::INVALID_PARAMS);
            assert!(!core.paired.contains(&address));
            assert!(!snapshot_of(&core).is_enrolled(&addr_of(&member)));

            let mut agreed = confirm;
            agreed["enroll_again"] = true.into();
            call(&mut core, "pair_confirm", agreed);
            assert!(core.paired.contains(&address));
            assert!(snapshot_of(&core).is_enrolled(&addr_of(&member)));
            let said = call(&mut core, "enroll_ended", address_of(&member));
            assert!(said["ended"].is_null());
        }
    }

    /// A record written while the clock was ahead does not carry the key's
    /// later records into that future: standing is judged at `recorded_at`.
    #[test]
    fn a_clock_that_was_once_ahead_does_not_date_later_records() {
        let mut core = test_core();
        let member = Keypair::generate();
        call(&mut core, "enroll", address_of(&member));
        core.clock = Clock::manual(1_000_000);
        call(&mut core, "enroll_retire", address_of(&member));
        core.clock = Clock::manual(2_000);
        let again = serde_json::json!({
            "address": addr_of(&member).to_string(),
            "enroll_again": true,
        });
        call(&mut core, "enroll", again);
        let snapshot = snapshot_of(&core);
        let recorded = snapshot.enrollment_events(&addr_of(&member));
        assert_eq!(recorded.last().unwrap().recorded_at, 2_000);
    }

    #[test]
    fn retire_rpc_ends_credit_and_leaves_revocation_open() {
        let (mut core, founders, now) = founded_core();
        let member = Keypair::generate();
        let station = core.station_keypair();
        rrn_reputation::testutil::establish_newcomer(
            &core.db,
            &station,
            &member,
            &founders[0],
            now,
        );

        for ending in ["retire", "revoke_fake", "revoke"] {
            let stranger = Keypair::generate();
            let e = call_err(
                &mut core,
                "enroll_preview",
                serde_json::json!({ "address": addr_of(&stranger).to_string(), "ending": ending }),
            );
            assert_eq!(e.code, rpc::INVALID_PARAMS);
        }

        let listed = call(&mut core, "list_enrolled", serde_json::json!({}));
        let row = |listed: &serde_json::Value| {
            listed["members"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["address"] == addr_of(&member).to_string())
                .cloned()
        };
        let mine = row(&listed).unwrap();
        assert_eq!(mine["established"], true);
        assert_eq!(mine["anchored_by"], addr_of(&founders[0]).to_string());

        call(&mut core, "enroll_retire", address_of(&member));
        assert!(!snapshot_of(&core).is_enrolled(&addr_of(&member)));
        assert!(row(&call(&mut core, "list_enrolled", serde_json::json!({}))).is_none());
        let e = call_err(&mut core, "enroll_retire", address_of(&member));
        assert_eq!(e.code, rpc::INVALID_PARAMS);
        call(&mut core, "enroll_revoke_fake", address_of(&member));
        let e = call_err(&mut core, "enroll_revoke_fake", address_of(&member));
        assert_eq!(e.code, rpc::INVALID_PARAMS);

        let mut replica = test_core().with_role(crate::config::StationRole::Replica);
        for method in ["enroll_retire", "enroll_preview"] {
            let e = call_err(&mut replica, method, address_of(&member));
            assert_eq!(e.code, rpc::READ_REPLICA);
        }
    }

    use rrn_governance::charter::Charter;
    use rrn_governance::proposal::{
        MAX_BODY_BYTES, MAX_CHARTER_CLAUSES, MAX_CHARTER_CLAUSE_BYTES, MAX_TITLE_BYTES,
    };
    use rrn_governance::window::ProposalWindow;

    fn binding_entry(
        member: &Keypair,
        position: u64,
        prev: Hash,
        destination: &str,
    ) -> SignedOutboxEntry {
        let binding = TransportBinding::new(kaddr(member), destination, NOW);
        let signed = SignedPayload::sign(binding, member);
        outbox_entry(member, position, prev, &signed, NOW)
    }

    fn disposition_of(core: &mut Core, entry: &SignedOutboxEntry) -> Disposition {
        submit_bundle(core, std::slice::from_ref(entry), NOW)
            .payload()
            .outcomes[0]
            .disposition
    }

    const REJECTED: Disposition = Disposition::Refused {
        reason: RefusalReason::Rejected,
    };

    /// A record of the presenter's own that waits for the write allowance.
    const WAITS: Disposition = Disposition::Refused {
        reason: RefusalReason::WriteLimit,
    };

    fn channel_vouch(voucher: &Keypair, community: &str, statement: &str) -> RequestEnvelope {
        let subject = kaddr(&Keypair::generate());
        let vouch = create_vouch_at(voucher, &subject, community, statement, NOW);
        let frame = rpc_envelope::frame_signed_record(
            &to_canonical_bytes(vouch.payload.clone()),
            &vouch.signer,
            &vouch.signature,
        );
        envelope(
            voucher,
            "submit_vouch",
            serde_json::json!({ "signed_vouch": hex(&frame) }),
        )
    }

    fn channel_refusal(core: &mut Core, env: &RequestEnvelope) -> Option<String> {
        dispatch(core, env).0.error.map(|e| e.message)
    }

    #[test]
    fn an_oversize_bundle_entry_is_not_stored_and_later_entries_still_land() {
        let mut core = test_core();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        let author = alice.public_key().to_bytes();
        let huge = binding_entry(&alice, 0, zero(), &"a".repeat(200_000));

        assert_eq!(disposition_of(&mut core, &huge), REJECTED);
        assert!(DtnStore::new(&core.db)
            .highest_seen(&author)
            .unwrap()
            .is_none());

        let first = member_proposal(&alice, &bob, 100, 0, NOW, NOW + 1_000_000);
        let first = outbox_entry(&alice, 1, huge.payload.entry_hash(), &first, NOW);
        let second = member_proposal(&alice, &bob, 100, 1, NOW, NOW + 1_000_000);
        let second = outbox_entry(&alice, 2, first.payload.entry_hash(), &second, NOW);
        for entry in [&first, &second] {
            assert!(matches!(
                disposition_of(&mut core, entry),
                Disposition::Admitted { .. }
            ));
        }
    }

    #[test]
    fn a_transport_binding_names_a_reticulum_destination() {
        let mut core = test_core();
        let alice = Keypair::generate();
        enroll(&core, &alice);
        let good = "0123456789abcdef".repeat(2);

        let bad = [
            "newdest".to_string(),
            good[..31].to_string(),
            format!("{good}0"),
            good.to_ascii_uppercase(),
        ];
        for (position, bad) in (0..).zip(&bad) {
            let entry = binding_entry(&alice, position, zero(), bad);
            assert_eq!(disposition_of(&mut core, &entry), REJECTED, "{bad}");
        }
        let entry = binding_entry(&alice, 4, zero(), &good);
        assert!(matches!(
            disposition_of(&mut core, &entry),
            Disposition::Admitted { .. }
        ));
    }

    #[test]
    fn dtn_bind_takes_only_a_reticulum_destination() {
        let mut core = test_core();
        let refused = call_err(
            &mut core,
            "dtn_bind",
            serde_json::json!({ "destination_hex": "a1b2c3d4" }),
        );
        assert!(refused.message.contains("32 hex"), "{}", refused.message);
        assert_eq!(core.tail_seq(), 0);
        call(
            &mut core,
            "dtn_bind",
            serde_json::json!({ "destination_hex": "0123456789ABCDEF".repeat(2) }),
        );
    }

    #[test]
    fn a_vouch_statement_and_community_are_bounded() {
        let mut core = test_core();
        let voucher = Keypair::generate();

        let over = "a".repeat(1025);
        let env = channel_vouch(&voucher, VOUCH_COMMUNITY, &over);
        let why = channel_refusal(&mut core, &env).expect("refused");
        assert!(why.contains("1025") && why.contains("1024"), "{why}");

        let env = channel_vouch(&voucher, "somewhere-else", "I know them");
        let why = channel_refusal(&mut core, &env).expect("refused");
        assert!(why.contains("community"), "{why}");

        let refused = call_err(
            &mut core,
            "vouch",
            serde_json::json!({
                "subject": kaddr(&Keypair::generate()).to_string(),
                "statement": over,
            }),
        );
        assert!(refused.message.contains("1024"), "{}", refused.message);
        assert_eq!(core.tail_seq(), 0);

        let env = channel_vouch(&voucher, VOUCH_COMMUNITY, &"\u{e9}".repeat(512));
        assert_eq!(channel_refusal(&mut core, &env), None);
    }

    #[test]
    fn an_oversize_record_over_the_channel_is_refused_as_too_large() {
        let mut core = test_core();
        let env = channel_vouch(&Keypair::generate(), VOUCH_COMMUNITY, &"a".repeat(200_000));
        let why = channel_refusal(&mut core, &env).expect("refused");
        assert!(why.contains("the limit is 131072"), "{why}");
        assert_eq!(core.tail_seq(), 0);
    }

    fn sole_founder_core(founder: &Keypair) -> Core {
        let mut core = test_core();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": [hex(&founder.secret_key().to_bytes())],
            }),
        );
        core
    }

    fn amendment_of(core: &mut Core, change: impl FnOnce(&mut Charter)) -> ProposalKind {
        let station_pk = core.station_pubkey();
        let current = effective_charter(&core.db, &station_pk).unwrap().unwrap();
        let mut new_charter = current.clone();
        new_charter.version += 1;
        new_charter.previous_hash = Some(current.hash());
        change(&mut new_charter);
        ProposalKind::CharterAmendment { new_charter }
    }

    #[test]
    fn governance_records_are_bounded_at_admission() {
        let founder = Keypair::generate();
        let mut core = sole_founder_core(&founder);
        let mut position = 0;
        let mut admitted = |core: &mut Core, kind: ProposalKind| {
            let proposal = Proposal::new(
                kaddr(&founder),
                "t".repeat(MAX_TITLE_BYTES),
                "b".repeat(MAX_BODY_BYTES),
                kind,
                NOW,
            )
            .unwrap();
            let signed = SignedPayload::sign(proposal, &founder);
            let entry = outbox_entry(&founder, position, zero(), &signed, NOW);
            position += 1;
            matches!(disposition_of(core, &entry), Disposition::Admitted { .. })
        };
        let rule = |scope: usize| ProposalKind::AdministrativeRule {
            scope: "a".repeat(scope),
        };

        assert!(!admitted(&mut core, rule(201)));
        let many = amendment_of(&mut core, |c| {
            c.founding_principles = vec!["p".into(); 33];
        });
        assert!(!admitted(&mut core, many));
        let long = amendment_of(&mut core, |c| c.rights_floor = vec!["r".repeat(1025)]);
        assert!(!admitted(&mut core, long));

        assert!(admitted(&mut core, rule(200)));
        let largest = amendment_of(&mut core, |c| {
            c.founding_principles = vec!["p".repeat(1024); 32];
            c.rights_floor = vec!["r".repeat(1024); 32];
        });
        assert!(admitted(&mut core, largest));

        for (position, reason, scope, ok) in [
            (10, 1025, 1, false),
            (11, 1, 201, false),
            (12, 1024, 200, true),
        ] {
            let declaration = EmergencyDeclaration {
                community_id: "commons".into(),
                author: kaddr(&founder),
                reason: "a".repeat(reason),
                scope: "s".repeat(scope),
                duration_secs: 86_400,
                stated_renewal_index: 0,
                previous_declaration_hash: None,
                created_at: NOW,
            };
            let signed = SignedPayload::sign(declaration, &founder);
            let entry = outbox_entry(&founder, position, zero(), &signed, NOW);
            let admitted = matches!(
                disposition_of(&mut core, &entry),
                Disposition::Admitted { .. }
            );
            assert_eq!(admitted, ok, "reason {reason}, scope {scope}");
        }
    }

    #[test]
    fn an_amendment_may_keep_charter_text_from_before_the_limits() {
        let founder = Keypair::generate();
        let mut core = test_core();
        let principles = vec!["p".to_string(); MAX_CHARTER_CLAUSES + 1];
        let right = "r".repeat(MAX_CHARTER_CLAUSE_BYTES + 1);
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founding_principles": principles,
                "rights_floor": [right],
                "founder_secrets_hex": [hex(&founder.secret_key().to_bytes())],
            }),
        );
        let mut position = 0;
        let mut admitted = |core: &mut Core, change: fn(&mut Charter)| {
            let kind = amendment_of(core, change);
            let proposal =
                Proposal::new(kaddr(&founder), "Title".into(), "Body".into(), kind, NOW).unwrap();
            let signed = SignedPayload::sign(proposal, &founder);
            let entry = outbox_entry(&founder, position, zero(), &signed, NOW);
            position += 1;
            matches!(disposition_of(core, &entry), Disposition::Admitted { .. })
        };

        assert!(admitted(&mut core, |c| {
            c.governance_structure.statute_quorum_pct = 40;
        }));
        assert!(!admitted(&mut core, |c| {
            c.founding_principles.push("one more".into());
        }));
        assert!(!admitted(&mut core, |c| {
            c.rights_floor = vec!["n".repeat(MAX_CHARTER_CLAUSE_BYTES + 1)];
        }));
    }

    #[test]
    fn padding_in_a_carried_entry_is_not_kept() {
        let (mut core, dir) = core_on_disk();
        let member = Keypair::generate();
        let entry = binding_entry(&member, 0, zero(), &"a".repeat(32));
        let mut envelope = EntryEnvelope::from_signed(&entry);
        // An unknown key in the body does not break the entry's signature.
        let body = checked_from_data(&envelope.body).unwrap().into_case();
        let dcbor::CBORCase::Map(mut body) = body else {
            panic!("an entry body is a map");
        };
        body.insert("pad", dcbor::CBOR::to_byte_string(vec![0u8; 1_000_000]));
        envelope.body = dcbor::CBOR::from(body).to_cbor_data();

        let bundle = hex(&Bundle::new(vec![envelope], NOW).encode());
        call(
            &mut core,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": bundle }),
        );

        let kept: i64 = rusqlite::Connection::open(dir.path().join("station.db"))
            .unwrap()
            .query_row(
                "SELECT length(envelope) FROM seen_outbox_entries",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert!(kept < 1_000, "{kept} bytes kept");
    }

    #[test]
    fn a_log_holding_oversize_records_reads_as_before() {
        let founder = Keypair::generate();
        let mut core = sole_founder_core(&founder);
        let station = core.station_keypair();
        let subject = kaddr(&Keypair::generate());
        let statement = "a".repeat(200_000);
        let vouch = create_vouch_at(&founder, &subject, VOUCH_COMMUNITY, &statement, NOW);
        let binding = SignedPayload::sign(
            TransportBinding::new(kaddr(&founder), "z".repeat(200_000), NOW),
            &founder,
        );
        let rule = Proposal::new(
            kaddr(&founder),
            "Title".into(),
            "Body".into(),
            ProposalKind::AdministrativeRule {
                scope: "a".repeat(200_000),
            },
            NOW,
        )
        .unwrap();
        let window = ProposalWindow {
            proposal_id: rule.proposal_id,
            admitted_at: NOW,
            voting_ends_at: NOW + 7 * 86_400,
            implementation_at: NOW + 14 * 86_400,
            charter_hash: effective_charter(&core.db, &station.public_key())
                .unwrap()
                .unwrap()
                .hash(),
        };
        {
            let mut log = AppendLog::new(&core.db);
            log.append(vouch.clone(), NOW).unwrap();
            log.append(binding.clone(), NOW).unwrap();
            log.append(SignedPayload::sign(rule.clone(), &founder), NOW)
                .unwrap();
            log.append(SignedPayload::sign(window, &station), NOW)
                .unwrap();
        }

        let reader = envelope(&founder, "vouch_counts", serde_json::json!({}));
        let reply = dispatch(&mut core, &reader).0.result.unwrap();
        assert!(reply.contains("\"given\":1"), "{reply}");
        assert_eq!(
            core.resolve_binding(&kaddr(&founder)),
            Some("z".repeat(200_000))
        );

        let ballot = Vote {
            proposal_id: rule.proposal_id,
            voter: kaddr(&founder),
            choice: VoteChoice::Yes,
            cast_at: NOW,
        };
        let entry = outbox_entry(
            &founder,
            0,
            zero(),
            &SignedPayload::sign(ballot, &founder),
            NOW,
        );
        assert!(matches!(
            disposition_of(&mut core, &entry),
            Disposition::Admitted { .. }
        ));
        let listed = call(&mut core, "governance_proposals", serde_json::json!({}));
        assert_eq!(listed["proposals"][0]["tally"]["yes"], 1);

        let carried = outbox_entry(&founder, 1, entry.payload.entry_hash(), &binding, NOW);
        assert!(matches!(
            disposition_of(&mut core, &carried),
            Disposition::Known { .. }
        ));
    }

    fn errors_logged<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
        logged_at(tracing::Level::ERROR, f)
    }

    fn logged_at<T>(level: tracing::Level, f: impl FnOnce() -> T) -> (T, Vec<String>) {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink::default();
        let writer = sink.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(level)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let value = tracing::subscriber::with_default(subscriber, f);
        let text = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
        (value, text.lines().map(str::to_string).collect())
    }

    fn core_on_disk() -> (Core, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("station.db")).unwrap();
        migrations::run(&db).unwrap();
        (core_on(db), dir)
    }

    fn break_database(dir: &tempfile::TempDir, sql: &str) {
        rusqlite::Connection::open(dir.path().join("station.db"))
            .unwrap()
            .execute_batch(sql)
            .unwrap();
    }

    const DISK_FULL: &str = "CREATE TRIGGER disk_full BEFORE INSERT ON log_entries \
                             BEGIN SELECT RAISE(ABORT, 'disk is full'); END;";

    fn reply_binding(env: &RequestEnvelope) -> ReplyBinding {
        ReplyBinding {
            v: env.v,
            nonce: env.nonce,
            recipient: env.signer,
            request_hash: [0; 32],
        }
    }

    fn dispatch(core: &mut Core, env: &RequestEnvelope) -> (ResponseEnvelope, Vec<String>) {
        errors_logged(|| core.dispatch_channel_call(env, &reply_binding(env)))
    }

    fn channel_listing(provider: &Keypair, title: &str) -> Listing {
        let template = test_listing(provider, title, Some(NOW + 1_000));
        Listing::new(
            template.provider,
            VOUCH_COMMUNITY.into(),
            template.surface,
            template.category,
            template.title,
            template.description,
            template.pricing,
            template.availability,
            template.requirements,
            template.oracle_tier,
            template.federation_visible,
            template.created_at,
            template.expires_at,
        )
        .unwrap()
    }

    #[test]
    fn a_station_failure_is_logged_once_with_its_cause() {
        let (mut core, dir) = core_on_disk();
        break_database(&dir, "DROP TABLE receipt_deliveries;");
        let env = envelope(
            &Keypair::generate(),
            "receipts_fetch",
            serde_json::json!({}),
        );

        let (reply, logged) = dispatch(&mut core, &env);

        assert_eq!(reply.error.unwrap().code, rpc::INTERNAL_ERROR);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("receipts_fetch"), "{logged:?}");
        assert!(logged[0].contains("no such table"), "{logged:?}");
    }

    #[test]
    fn a_failed_write_is_logged_though_the_phone_is_told_its_request_was_bad() {
        let (mut core, dir) = core_on_disk();
        break_database(&dir, DISK_FULL);
        let member = Keypair::generate();
        let listing = channel_listing(&member, "Eggs from the north field");
        let env = envelope(
            &member,
            "submit_listing",
            serde_json::json!({ "signed_listing": record_hex(listing, &member) }),
        );

        let (reply, logged) = dispatch(&mut core, &env);

        assert_eq!(reply.error.unwrap().code, rpc::INVALID_PARAMS);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("disk is full"), "{logged:?}");
        assert!(!logged[0].contains("north field"), "{logged:?}");
    }

    #[test]
    fn an_unreadable_log_under_a_governance_write_is_logged() {
        let (mut core, dir) = core_on_disk();
        break_database(&dir, "DROP TABLE log_entries;");
        let member = Keypair::generate();
        let vote = Vote {
            proposal_id: ProposalId(zero()),
            voter: Address::from_public_key(member.public_key()),
            choice: VoteChoice::Yes,
            cast_at: NOW,
        };
        let env = envelope(
            &member,
            "governance_submit_vote",
            serde_json::json!({ "signed_vote": record_hex(vote, &member) }),
        );

        let (reply, logged) = dispatch(&mut core, &env);

        assert_eq!(reply.error.unwrap().code, rpc::INVALID_PARAMS);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("no such table"), "{logged:?}");
    }

    #[test]
    fn what_a_member_searched_for_stays_out_of_the_log() {
        let mut core = test_core();
        let member = Keypair::generate();
        let listing = channel_listing(&member, "Eggs");
        let publish = envelope(
            &member,
            "submit_listing",
            serde_json::json!({ "signed_listing": record_hex(listing, &member) }),
        );
        core.route_channel_method(&publish).unwrap();

        for (text, refused) in [
            ("insulin:ration".to_string(), None),
            ("insulin ".repeat(1_000), Some(rpc::INVALID_PARAMS)),
        ] {
            let params = serde_json::json!({ "text": text });
            let env = envelope(&member, "marketplace_search", params);

            let (reply, logged) = dispatch(&mut core, &env);

            let error = reply.error;
            assert_eq!(error.as_ref().map(|e| e.code), refused);
            assert!(!error.is_some_and(|e| e.message.contains("insulin")));
            assert!(logged.is_empty(), "{logged:?}");
        }
    }

    #[test]
    fn a_callers_mistake_is_not_logged_as_a_station_failure() {
        let mut core = test_core();
        let member = Keypair::generate();
        for (method, params) in [
            ("nope", serde_json::json!({})),
            ("submit_listing", serde_json::json!({})),
            (
                "marketplace_listing",
                serde_json::json!({ "listing_id": "zz" }),
            ),
            (
                "submit_listing",
                serde_json::json!({
                    "signed_listing":
                        record_hex(test_listing(&member, "Elsewhere", None), &member)
                }),
            ),
        ] {
            let (reply, logged) = dispatch(&mut core, &envelope(&member, method, params));
            assert!(reply.error.is_some(), "{method}");
            assert!(logged.is_empty(), "{method}: {logged:?}");
        }
    }

    #[test]
    fn a_carried_record_the_station_could_not_write_is_logged() {
        let (mut core, dir) = core_on_disk();
        let founder = Keypair::generate();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": [hex(&founder.secret_key().to_bytes())],
            }),
        );
        break_database(&dir, DISK_FULL);
        let proposal = Proposal::new(
            Address::from_public_key(founder.public_key()),
            "Quiet hours".into(),
            "No power tools after 9pm.".into(),
            ProposalKind::Statute,
            900,
        )
        .unwrap();
        let signed = SignedPayload::sign(proposal, &founder);
        let entry = outbox_entry(&founder, 0, zero(), &signed, 900);
        let env = envelope(
            &founder,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": encode_bundle(&[entry], NOW) }),
        );

        let (reply, logged) = dispatch(&mut core, &env);

        assert!(reply.error.is_none(), "{:?}", reply.error);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("disk is full"), "{logged:?}");
        assert!(!logged[0].contains("Quiet hours"), "{logged:?}");
    }

    /// A `/subscribe` body from `member`, sealed to the core's station.
    fn sealed_subscribe(core: &Core, member: &Keypair) -> Vec<u8> {
        let station = core.station_keypair().public_key();
        crate::channel_client::ChannelClient::new("", station)
            .seal_request(member, "subscribe", "{}", 1, core.clock.now())
            .unwrap()
            .0
    }

    fn wake_twice_then_heartbeat(core: &Core, parked: SubscribeOutcome) {
        let SubscribeOutcome::Waiting {
            member,
            last_seen,
            binding,
            reported,
            ..
        } = parked
        else {
            panic!("the subscribe should have parked");
        };
        for force in [false, false, true] {
            core.do_collect_events(member, last_seen, &binding, reported, force)
                .unwrap();
        }
    }

    #[test]
    fn events_the_station_could_not_read_are_logged_when_the_request_arrives() {
        let (mut core, dir) = core_on_disk();
        core.paired = PairedMobiles::load(dir.path()).unwrap();
        let member = Keypair::generate();
        pair(&mut core, &member);
        break_database(&dir, "DROP TABLE log_entries;");
        let request = sealed_subscribe(&core, &member);

        // The phone may hang up while parked, so arrival has to record it.
        let (outcome, logged) = errors_logged(|| core.do_subscribe(request).unwrap());

        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("no such table"), "{logged:?}");

        let (_, later) = errors_logged(|| wake_twice_then_heartbeat(&core, outcome));
        assert!(later.is_empty(), "{later:?}");
    }

    #[test]
    fn a_read_that_breaks_under_a_parked_subscribe_is_logged_by_its_heartbeat() {
        let (mut core, dir) = core_on_disk();
        core.paired = PairedMobiles::load(dir.path()).unwrap();
        let member = Keypair::generate();
        pair(&mut core, &member);
        let request = sealed_subscribe(&core, &member);
        let outcome = core.do_subscribe(request).unwrap();
        break_database(&dir, "DROP TABLE log_entries;");

        let (_, logged) = errors_logged(|| wake_twice_then_heartbeat(&core, outcome));

        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("no such table"), "{logged:?}");
    }

    #[test]
    fn a_bad_signature_on_a_governance_record_is_not_a_station_failure() {
        let mut core = test_core();
        let founder = Keypair::generate();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": [hex(&founder.secret_key().to_bytes())],
            }),
        );
        let proposal = Proposal::new(
            Address::from_public_key(founder.public_key()),
            "Quiet hours".into(),
            "No power tools after 9pm.".into(),
            ProposalKind::Statute,
            900,
        )
        .unwrap();
        let forged = hex(&rpc_envelope::frame_signed_record(
            &to_canonical_bytes(proposal),
            &founder.public_key(),
            &founder.sign(b"something else"),
        ));
        let env = envelope(
            &founder,
            "governance_submit_proposal",
            serde_json::json!({ "signed_proposal": forged }),
        );

        let (reply, logged) = dispatch(&mut core, &env);

        let error = reply.error.unwrap();
        assert_eq!((error.code, error.reason), (rpc::INVALID_PARAMS, None));
        assert!(logged.is_empty(), "{logged:?}");
    }

    #[test]
    fn a_listing_or_inquiry_the_station_already_holds_is_refused_with_its_code() {
        let mut core = test_core();
        let provider = Keypair::generate();
        let buyer = Keypair::generate();
        let listing = channel_listing(&provider, "Eggs");
        let opened = InquiryOpened::new(
            listing.id,
            Address::from_public_key(buyer.public_key()),
            "Two dozen, please.".into(),
            None,
            NOW,
        )
        .unwrap();
        let publish = envelope(
            &provider,
            "submit_listing",
            serde_json::json!({ "signed_listing": record_hex(listing, &provider) }),
        );
        let open = envelope(
            &buyer,
            "submit_inquiry",
            serde_json::json!({ "signed_inquiry": record_hex(opened, &buyer) }),
        );

        for (env, slug) in [
            (publish, "marketplace.lifecycle.already_created"),
            (open, "marketplace.inquiry.already_opened"),
        ] {
            core.route_channel_method(&env).unwrap();

            let refusal = core.route_channel_method(&env).unwrap_err();

            assert_eq!(refusal.reason().map(|r| r.slug()), Some(slug));
        }
    }

    #[test]
    fn a_refusal_the_station_words_itself_carries_its_code() {
        let mut core = established_core();
        let now = core.clock.now();
        rrn_reputation::testutil::establish_members(&core.db, &core.station_keypair(), 3, now);
        let refused_as = |core: &mut Core, env: &RequestEnvelope| {
            let refusal = core.route_channel_method(env).unwrap_err();
            refusal.reason().map(|r| r.slug())
        };

        let sender = Keypair::generate();
        let receiver = Keypair::generate();
        enroll(&core, &sender);
        enroll(&core, &receiver);
        let proposal = member_proposal(&sender, &receiver, 1000, 0, now, now + 3600);
        let id = proposal.payload.id;
        let env = envelope(
            &sender,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": record_hex(proposal.payload, &sender) }),
        );
        core.route_channel_method(&env).unwrap();
        let confirmation = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr_of(&receiver),
            confirmed_at: now,
        };
        let env = envelope(
            &receiver,
            "submit_confirmation",
            serde_json::json!({ "signed_confirmation": record_hex(confirmation, &receiver) }),
        );
        assert_eq!(
            refused_as(&mut core, &env),
            Some("station.confirmation_needs_standing")
        );

        let listing = channel_listing(&sender, "Eggs");
        let opened = InquiryOpened::new(
            listing.id,
            addr_of(&receiver),
            "Still there?".into(),
            None,
            now,
        )
        .unwrap();
        let env = envelope(
            &receiver,
            "submit_inquiry",
            serde_json::json!({ "signed_inquiry": record_hex(opened, &receiver) }),
        );
        assert_eq!(
            refused_as(&mut core, &env),
            Some("station.listing_not_on_offer")
        );

        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({
                "community_id": "commons",
                "founder_secrets_hex": [hex(&sender.secret_key().to_bytes())],
            }),
        );
        let env = envelope(
            &sender,
            "governance_submit_charter_signature",
            serde_json::json!({ "charter_signature": hex(&sender.sign(b"late").to_bytes()) }),
        );
        assert_eq!(
            refused_as(&mut core, &env),
            Some("station.charter_already_published")
        );
    }

    #[test]
    fn a_standing_the_station_could_not_read_is_logged() {
        let (mut core, dir) = core_on_disk();
        let provider = Keypair::generate();
        let listing = channel_listing(&provider, "Eggs");
        let publish = envelope(
            &provider,
            "submit_listing",
            serde_json::json!({ "signed_listing": record_hex(listing.clone(), &provider) }),
        );
        core.route_channel_method(&publish).unwrap();
        break_database(&dir, "DROP TABLE reputation_snapshots;");
        let buyer = Keypair::generate();
        let opened = InquiryOpened::new(
            listing.id,
            Address::from_public_key(buyer.public_key()),
            "Sign me up.".into(),
            None,
            NOW,
        )
        .unwrap();
        let env = envelope(
            &buyer,
            "submit_inquiry",
            serde_json::json!({ "signed_inquiry": record_hex(opened, &buyer) }),
        );

        let (_, logged) = dispatch(&mut core, &env);

        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("no such table"), "{logged:?}");

        // Search ranks on the same cache.
        let env = envelope(&buyer, "marketplace_search", serde_json::json!({}));
        let (reply, logged) = dispatch(&mut core, &env);

        assert!(reply.error.is_none(), "{:?}", reply.error);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("no such table"), "{logged:?}");
    }

    #[test]
    fn a_listing_the_station_could_not_index_is_logged() {
        let (mut core, dir) = core_on_disk();
        break_database(&dir, "DROP TABLE listings_index;");
        let provider = Keypair::generate();
        let listing = channel_listing(&provider, "Eggs from the north field");
        let env = envelope(
            &provider,
            "submit_listing",
            serde_json::json!({ "signed_listing": record_hex(listing, &provider) }),
        );

        let (reply, logged) = dispatch(&mut core, &env);

        assert!(reply.error.is_none(), "{:?}", reply.error);
        assert_eq!(logged.len(), 1, "{logged:?}");
        assert!(logged[0].contains("no such table"), "{logged:?}");
        assert!(!logged[0].contains("north field"), "{logged:?}");
    }

    fn my_cases(core: &mut Core, who: &Keypair) -> serde_json::Value {
        ask(core, who, "my_cases", serde_json::json!({})).unwrap()
    }

    fn the_card(core: &mut Core, who: &Keypair) -> serde_json::Value {
        let reply = my_cases(core, who);
        let cards = reply["cards"].as_array().unwrap();
        assert_eq!(cards.len(), 1, "{reply}");
        cards[0].clone()
    }

    fn assert_no_card(core: &mut Core, who: &Keypair) {
        assert_eq!(
            my_cases(core, who),
            serde_json::json!({ "cards": [], "more": 0 })
        );
    }

    fn asks(core: &mut Core, who: &Keypair) -> (String, String, Option<String>, Option<i64>, i64) {
        let card = the_card(core, who);
        let text = |name: &str| card[name].as_str().map(str::to_string);
        (
            text("role").unwrap(),
            text("stage").unwrap(),
            text("your_move"),
            card["move_by"].as_i64(),
            card["ends_at"].as_i64().unwrap(),
        )
    }

    fn says(
        role: &str,
        stage: &str,
        your_move: Option<(&str, i64)>,
        ends_at: i64,
    ) -> (String, String, Option<String>, Option<i64>, i64) {
        (
            role.to_string(),
            stage.to_string(),
            your_move.map(|(name, _)| name.to_string()),
            your_move.map(|(_, by)| by),
            ends_at,
        )
    }

    #[test]
    fn a_member_learns_which_cases_need_them_and_by_when() {
        let mut core = test_core();
        let case = contested(&mut core);
        let juror = &case.jurors[0];
        let ends = NOW + 14 * DAY;
        let rule = Some(("rule", NOW + 3 * DAY));

        assert_eq!(asks(&mut core, juror), says("juror", "jury", rule, ends));
        assert_eq!(
            the_card(&mut core, juror),
            serde_json::json!({
                "case_id": case.tx.0.to_string(),
                "kind": "payment",
                "role": "juror",
                "stage": "jury",
                "your_move": "rule",
                "move_by": NOW + 3 * DAY,
                "ends_at": ends,
                "outcome": null,
            }),
            "no amount, name, text or count"
        );
        assert_eq!(
            asks(&mut core, &case.payer),
            says("payer", "jury", None, ends)
        );
        assert_eq!(
            asks(&mut core, &case.seller),
            says("payee", "jury", None, ends),
            "the seller has answered"
        );
        for who in [&case.uncalled[0], &case.outsider] {
            assert_no_card(&mut core, who);
        }

        core.clock.advance(3 * DAY + 1);
        assert_eq!(
            asks(&mut core, juror),
            says("juror", "jury", Some(("rule", ends)), ends),
            "late, and still able to rule"
        );
        assert_eq!(
            asks(&mut core, &case.uncalled[0]).2.as_deref(),
            Some("rule"),
            "one more is called for each juror who is late"
        );

        rule_over_channel(&mut core, juror, case.tx, true);
        assert_eq!(asks(&mut core, juror), says("juror", "jury", None, ends));

        rule_over_channel(&mut core, &case.jurors[1], case.tx, true);
        let appeal_by = NOW + 3 * DAY + 1 + 2 * DAY;
        assert_eq!(
            asks(&mut core, &case.seller),
            says("payee", "ruled", Some(("appeal", appeal_by)), appeal_by),
            "only the side the jury found against is asked to appeal"
        );
        assert_eq!(
            asks(&mut core, &case.payer),
            says("payer", "ruled", None, appeal_by)
        );
        assert_eq!(
            asks(&mut core, &case.jurors[2]),
            says("juror", "ruled", None, appeal_by),
            "a ruling that can change nothing is not asked for"
        );
        let detail = read_dispute(&mut core, &case.seller, case.tx).unwrap();
        assert_eq!(detail["appeal_closes_at"], appeal_by);
    }

    #[test]
    fn the_other_side_of_a_new_dispute_is_asked_to_answer() {
        let mut core = test_core();
        let founders = five_founders(&mut core);
        let (payer, seller) = (Keypair::generate(), Keypair::generate());
        let tx = disputed_payment(&mut core, &payer, &seller, 0);
        let (ends, answer_by) = (NOW + 14 * DAY, NOW + 2 * DAY);

        assert_eq!(
            asks(&mut core, &seller),
            says("payee", "answering", Some(("answer", answer_by)), ends)
        );
        assert_eq!(
            asks(&mut core, &payer),
            says("payer", "answering", None, ends)
        );
        for founder in &founders {
            assert_no_card(&mut core, founder);
        }

        core.clock.advance(2 * DAY + 1);
        assert_eq!(
            asks(&mut core, &seller),
            says("payee", "jury", Some(("answer", ends)), ends),
            "the jury reads an answer for as long as it sits"
        );

        let answer = serde_json::json!({ "signed_response": signed_response_hex(&seller, tx) });
        ask(&mut core, &seller, "submit_dispute_response", answer).unwrap();
        assert_eq!(asks(&mut core, &seller), says("payee", "jury", None, ends));
    }

    #[test]
    fn a_voter_is_asked_to_vote_until_they_have() {
        let mut core = test_core();
        let case = contested(&mut core);
        let voter = &case.uncalled[0];
        rule_over_channel(&mut core, &case.jurors[0], case.tx, false);
        rule_over_channel(&mut core, &case.jurors[1], case.tx, false);
        assert_no_card(&mut core, voter);
        let appeal = serde_json::json!({
            "signed_escalation": signed_appeal_hex(&case.payer, case.tx)
        });
        ask(&mut core, &case.payer, "submit_escalation", appeal).unwrap();
        let closes = NOW + 5 * DAY;
        let vote = Some(("vote", closes));

        assert_eq!(
            asks(&mut core, voter),
            says("voter", "community", vote, closes)
        );
        assert_eq!(
            asks(&mut core, &case.jurors[0]),
            says("voter", "community", vote, closes),
            "a juror may vote too"
        );
        assert_eq!(
            asks(&mut core, &case.payer),
            says("payer", "community", None, closes)
        );
        let your_ballot = |core: &mut Core, who: &Keypair| {
            read_dispute(core, who, case.tx).unwrap()["escalation"]["your_ballot"].clone()
        };
        assert_eq!(your_ballot(&mut core, voter), serde_json::Value::Null);

        let ballot = serde_json::json!({
            "signed_ballot": signed_escalation_ballot_hex(voter, case.tx)
        });
        ask(&mut core, voter, "submit_escalation_ballot", ballot).unwrap();
        assert_eq!(
            asks(&mut core, voter),
            says("voter", "community", None, closes)
        );
        assert_eq!(your_ballot(&mut core, voter), "uphold");
        assert_eq!(
            your_ballot(&mut core, &case.uncalled[1]),
            serde_json::Value::Null
        );

        core.clock.advance(5 * DAY + 1);
        assert_no_card(&mut core, voter);
        assert_eq!(asks(&mut core, &case.jurors[1]).2, None);
    }

    #[test]
    fn the_parties_read_a_closed_case_and_nobody_else_does() {
        let mut core = test_core();
        let case = contested(&mut core);
        rule_over_channel(&mut core, &case.jurors[0], case.tx, true);
        rule_over_channel(&mut core, &case.jurors[1], case.tx, true);
        core.clock.advance(2 * DAY + 1);
        assert_eq!(core.do_resolve_disputes(), 1);
        let closed_at = core.clock.now();

        for (party, role) in [(&case.payer, "payer"), (&case.seller, "payee")] {
            let card = the_card(&mut core, party);
            assert_eq!(card["role"], role);
            assert_eq!(card["stage"], "closed");
            assert_eq!(card["outcome"], "cancelled");
            assert_eq!(card["your_move"], serde_json::Value::Null);
            assert_eq!(card["ends_at"], closed_at);

            let detail = read_dispute(&mut core, party, case.tx).unwrap();
            assert_eq!(detail["resolution"], "upheld");
            assert_eq!(detail["closed_at"], closed_at);
            assert_eq!(detail["sender"], addr_of(&case.payer).to_string());
            assert_eq!(detail["statements"].as_array().unwrap().len(), 2);
            assert_eq!(detail["tally"]["uphold"], 2);
            assert_eq!(detail["tally"]["votes_hidden"], false);
            assert_eq!(detail["panel"], serde_json::json!([]));
            for juror in &case.jurors {
                assert!(!detail.to_string().contains(&addr_of(juror).to_string()));
            }
        }
        for who in [&case.jurors[0], &case.jurors[2], &case.uncalled[0]] {
            assert_no_card(&mut core, who);
            assert_no_dispute(&mut core, who, case.tx);
        }

        core.clock.advance(14 * DAY);
        assert_no_card(&mut core, &case.payer);
        read_dispute(&mut core, &case.payer, case.tx).expect("the case stays theirs to read");
    }

    #[test]
    fn a_case_nobody_decided_closes_without_a_count() {
        let mut core = test_core();
        let case = contested(&mut core);
        rule_over_channel(&mut core, &case.jurors[0], case.tx, true);
        core.clock.advance(14 * DAY + 1);
        assert_eq!(core.do_resolve_disputes(), 1);
        let detail = read_dispute(&mut core, &case.payer, case.tx).unwrap();
        assert_eq!(detail["resolution"], "lapsed");
        assert_eq!(
            detail["tally"]["votes_hidden"], true,
            "the jury never ruled"
        );
        assert_eq!(detail["tally"]["uphold"], 0);
        assert_eq!(the_card(&mut core, &case.payer)["outcome"], "stood");
    }

    #[test]
    fn a_ruling_that_outlived_an_appeal_closes_the_case() {
        let mut core = test_core();
        let case = contested(&mut core);
        rule_over_channel(&mut core, &case.jurors[0], case.tx, false);
        rule_over_channel(&mut core, &case.jurors[1], case.tx, false);
        let appeal = serde_json::json!({
            "signed_escalation": signed_appeal_hex(&case.payer, case.tx)
        });
        ask(&mut core, &case.payer, "submit_escalation", appeal).unwrap();
        core.clock.advance(5 * DAY + 1);
        assert_eq!(core.do_resolve_disputes(), 1);
        let detail = read_dispute(&mut core, &case.seller, case.tx).unwrap();
        assert_eq!(detail["resolution"], "escalation_rejected");
        assert_eq!(detail["escalation"]["reject"], 0);
        assert_eq!(the_card(&mut core, &case.seller)["outcome"], "stood");
    }

    #[test]
    fn fifty_members_read_their_cases_with_one_pass_over_the_log() {
        let mut core = test_core();
        let case = contested(&mut core);
        let mut members: Vec<Keypair> = (0..45).map(|_| Keypair::generate()).collect();
        members.extend(case.jurors.iter().cloned());
        members.extend([case.payer.clone(), case.seller.clone()]);
        assert_eq!(members.len(), 50);

        let read_all = |core: &mut Core| {
            members
                .iter()
                .map(|who| my_cases(core, who)["cards"].as_array().unwrap().len())
                .sum::<usize>()
        };
        assert_eq!(read_all(&mut core), 5);
        assert_eq!(Docket::fold_count(&core.db), 1);

        rule_over_channel(&mut core, &case.jurors[0], case.tx, true);
        assert_eq!(read_all(&mut core), 5);
        core.clock.advance(3 * DAY + 1);
        assert_eq!(read_all(&mut core), 5);
        assert_eq!(
            Docket::fold_count(&core.db),
            2,
            "one more for the new entry, none for the time that passed"
        );
    }

    fn disputed_payment(
        core: &mut Core,
        payer: &Keypair,
        seller: &Keypair,
        nonce: u64,
    ) -> TransactionId {
        enroll(core, payer);
        enroll(core, seller);
        let now = core.clock.now();
        let proposal = member_proposal(payer, seller, 10, nonce, now, now + 86_400);
        let tx = proposal.payload.id;
        AppendLog::new(&core.db)
            .append(proposal.clone(), now)
            .unwrap();
        let mut engine = Engine::new(&core.db, core.station_keypair());
        engine
            .submit_confirmation(member_confirmation(seller, &proposal, now), now)
            .unwrap();
        let dispute = DisputeRecord {
            proposal_id: tx,
            raiser: addr_of(payer),
            reason: "never delivered".into(),
            evidence_hash: None,
            opened_at: now,
        };
        engine
            .raise_dispute(SignedDispute::sign(dispute, payer), &core.settlement, now)
            .unwrap();
        tx
    }

    #[test]
    fn the_community_is_asked_only_when_a_vote_could_cancel() {
        let mut core = test_core();
        let t = 20 * rrn_reputation::testutil::WEEK;
        core.clock.set(t);
        let founder = Keypair::generate();
        let secrets = vec![hex(&founder.secret_key().to_bytes())];
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
        );
        let (payer, seller) = (Keypair::generate(), Keypair::generate());
        disputed_payment(&mut core, &payer, &seller, 0);
        core.clock.advance(2 * DAY);
        assert_eq!(asks(&mut core, &payer).2, None);
        assert_eq!(
            asks(&mut core, &founder).2,
            None,
            "one ruling can decide nothing"
        );

        let station = core.station_keypair();
        rrn_reputation::testutil::establish_members(&core.db, &station, 2, core.clock.now());
        assert_eq!(
            asks(&mut core, &payer),
            says(
                "payer",
                "jury",
                Some(("ask_community", t + 14 * DAY)),
                t + 14 * DAY
            )
        );
        assert_eq!(asks(&mut core, &seller).2.as_deref(), Some("answer"));
    }

    /// The two founders left as reserves can rule, but only one member is left
    /// to vote, and one vote overturns nothing.
    #[test]
    fn no_appeal_is_asked_for_when_too_few_could_vote_on_it() {
        let mut core = test_core();
        let t = 20 * rrn_reputation::testutil::WEEK;
        core.clock.set(t);
        let founders: Vec<Keypair> = (0..2).map(|_| Keypair::generate()).collect();
        let secrets: Vec<String> = founders
            .iter()
            .map(|k| hex(&k.secret_key().to_bytes()))
            .collect();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
        );
        let station = core.station_keypair();
        let members = rrn_reputation::testutil::establish_members(&core.db, &station, 3, t);
        let tx = disputed_payment(&mut core, &members[0], &members[1], 50);
        core.clock.advance(2 * DAY);
        for founder in &founders {
            rule_over_channel(&mut core, founder, tx, true);
        }

        let seller = the_card(&mut core, &members[1]);
        assert_eq!(seller["stage"], "ruled");
        assert_eq!(seller["your_move"], serde_json::Value::Null);
    }

    /// Standing ages with no new log entry. Once too few members are
    /// established the founders may vote again, inside the appeal window. A
    /// dispute escalates only once, so the appeal is not asked for before then.
    #[test]
    fn an_appeal_is_asked_for_once_enough_can_vote_on_it() {
        let mut core = test_core();
        let t = 20 * rrn_reputation::testutil::WEEK;
        core.clock.set(t);
        let founders: Vec<Keypair> = (0..2).map(|_| Keypair::generate()).collect();
        let secrets: Vec<String> = founders
            .iter()
            .map(|k| hex(&k.secret_key().to_bytes()))
            .collect();
        call(
            &mut core,
            "governance_init_charter",
            serde_json::json!({ "community_id": "commons", "founder_secrets_hex": secrets }),
        );
        let station = core.station_keypair();
        let members = rrn_reputation::testutil::establish_members(&core.db, &station, 3, t);
        let reserves: Vec<Address> = founders.iter().map(addr_of).collect();
        let station_key = core.station_pubkey();
        let mut lapses_at = t;
        while !rrn_reputation::staking::grace_electorate_asof(
            &core.db,
            &reserves,
            lapses_at,
            u64::MAX,
            &station_key,
        )
        .unwrap()
        .contains(&reserves[0])
        {
            lapses_at += 3600;
        }

        // The jury is called two days after the dispute, an hour before then.
        core.clock.set(lapses_at - 3600 - 2 * DAY);
        let tx = disputed_payment(&mut core, &members[0], &members[1], 50);
        core.clock.advance(2 * DAY);
        for founder in &founders {
            rule_over_channel(&mut core, founder, tx, false);
        }

        assert_eq!(asks(&mut core, &members[0]).2, None, "one could vote");
        core.clock.set(lapses_at);
        assert_eq!(asks(&mut core, &members[0]).2.as_deref(), Some("appeal"));
    }

    #[test]
    fn a_member_reads_past_the_fiftieth_card() {
        let mut core = test_core();
        five_founders(&mut core);
        let (payer, seller) = (Keypair::generate(), Keypair::generate());
        let disputes: std::collections::BTreeSet<String> = (0..53)
            .map(|nonce| {
                disputed_payment(&mut core, &payer, &seller, nonce)
                    .0
                    .to_string()
            })
            .collect();
        let page = |core: &mut Core, params: serde_json::Value| {
            let reply = ask(core, &payer, "my_cases", params).unwrap();
            let ids: Vec<String> = reply["cards"]
                .as_array()
                .unwrap()
                .iter()
                .map(|card| card["case_id"].as_str().unwrap().to_string())
                .collect();
            (ids, reply["more"].as_u64().unwrap())
        };

        let (first, more) = page(&mut core, serde_json::json!({}));
        assert_eq!((first.len(), more), (50, 3));
        let (rest, more) = page(&mut core, serde_json::json!({ "skip": 50 }));
        assert_eq!((rest.len(), more), (3, 0));
        let read: std::collections::BTreeSet<String> = first.into_iter().chain(rest).collect();
        assert_eq!(read, disputes);
        assert_eq!(
            page(&mut core, serde_json::json!({ "skip": u32::MAX })),
            (Vec::new(), 0)
        );
        let refusal = ask(
            &mut core,
            &payer,
            "my_cases",
            serde_json::json!({ "skip": -1 }),
        )
        .expect_err("a count");
        assert_eq!(refusal.code(), rpc::INVALID_PARAMS);
    }

    #[test]
    fn a_jury_is_drawn_once_however_often_it_is_read() {
        let mut core = test_core();
        let case = contested(&mut core);
        let (payer, seller) = (Keypair::generate(), Keypair::generate());
        for nonce in 0..2 {
            disputed_payment(&mut core, &payer, &seller, nonce);
        }
        for _ in 0..2 {
            my_cases(&mut core, &case.payer);
            call(&mut core, "dispute_resolve", serde_json::json!({}));
            call(&mut core, "disputes", serde_json::json!({}));
            read_dispute(&mut core, &case.payer, case.tx).unwrap();
        }
        rule_over_channel(&mut core, &case.jurors[0], case.tx, true);
        assert_eq!(rrn_dispute::kept::derived_count(&core.db), 3);
    }

    #[test]
    fn an_equivocation_card_goes_to_the_accused_and_the_called_jurors() {
        let mut core = test_core();
        let case = overspend_before_five_founders(&mut core);
        let juror = &case.jurors[0];
        let listed = call(
            &mut core,
            "equivocation_case",
            serde_json::json!({ "case_id": case.case_id }),
        );
        let opened = listed["round_opened_at"].as_i64().unwrap();
        let closes = listed["round_closes_at"].as_i64().unwrap();

        assert_eq!(
            the_card(&mut core, juror),
            serde_json::json!({
                "case_id": case.case_id,
                "kind": "equivocation",
                "role": "juror",
                "stage": "jury",
                "your_move": "rule",
                "move_by": opened + 3 * DAY,
                "ends_at": closes,
                "outcome": null,
            })
        );
        assert_eq!(
            asks(&mut core, &case.alice),
            says("accused", "jury", None, closes)
        );
        for who in [&case.bob, &case.uncalled[0], &Keypair::generate()] {
            assert_no_card(&mut core, who);
        }

        for juror in &case.jurors[..2] {
            let ballot = overturn_ballot_hex(juror, &case.case_id, 0);
            let params = serde_json::json!({ "signed_ballot": ballot });
            ask(&mut core, juror, "submit_equivocation_ballot", params).unwrap();
            if juror.public_key() == case.jurors[0].public_key() {
                assert_eq!(asks(&mut core, juror), says("juror", "jury", None, closes));
                let one = serde_json::json!({ "case_id": case.case_id });
                let mine = ask(&mut core, juror, "equivocation_case", one).unwrap();
                assert_eq!(mine["panel"][0]["verdict"], "overturn");
            }
        }
        let decided_at = core.clock.now();
        let accused = the_card(&mut core, &case.alice);
        assert_eq!(accused["stage"], "closed");
        assert_eq!(accused["outcome"], "overturned");
        assert_eq!(accused["ends_at"], decided_at);
        for juror in &case.jurors {
            assert_no_card(&mut core, juror);
        }
        core.clock.advance(14 * DAY);
        assert_no_card(&mut core, &case.alice);
    }

    #[test]
    fn a_replica_sends_no_card_list() {
        let mut core = test_core();
        let case = contested(&mut core);
        let mut core = core.with_role(crate::config::StationRole::Replica);
        let refusal = ask(
            &mut core,
            &case.jurors[0],
            "my_cases",
            serde_json::json!({}),
        )
        .expect_err("a replica cannot tell who has a part");
        assert_eq!(refusal.code(), rpc::READ_REPLICA);
    }

    #[test]
    fn the_station_folds_each_log_entry_once() {
        let mut core = test_core();
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);

        for nonce in 0..3 {
            let now = core.clock.now();
            let p = member_proposal(&alice, &bob, 100, nonce, now, now + 1_000_000);
            let c = member_confirmation(&bob, &p, now);
            submit_bundle(
                &mut core,
                &[outbox_entry(&alice, nonce, zero(), &p, now)],
                now,
            );
            submit_bundle(
                &mut core,
                &[outbox_entry(&bob, nonce, zero(), &c, now)],
                now,
            );
            core.clock.advance(core.settlement.window_for(1) as i64);
            assert_eq!(core.do_sweep(), 1);
            let address = kaddr(&bob).to_string();
            call(
                &mut core,
                "balance",
                serde_json::json!({ "address": address }),
            );
            call(
                &mut core,
                "next_nonce",
                serde_json::json!({ "address": address }),
            );
            core.event_page(&kaddr(&bob), 0);
        }

        assert_eq!(
            core.tail_seq(),
            11,
            "two enrollments and three settled payments"
        );
        let folded = core
            .db
            .with_cache(|cache: &mut rrn_ledger::cache::LedgerCache| cache.entries_folded());
        assert_eq!(folded, Some(core.tail_seq()));
    }

    // --- write allowance (ADR-0054) -------------------------------

    use crate::limits::{DEFAULT_WRITE_BURST_BYTES, DEFAULT_WRITE_BYTES_PER_DAY};

    fn limited_core(bytes: u64) -> Core {
        test_core().with_write_limits(WriteLimits {
            burst_bytes: bytes,
            bytes_per_day: bytes,
        })
    }

    fn vouch_of(member: &Keypair, n: usize) -> RequestEnvelope {
        let statement = format!("{n} {}", "x".repeat(1_000));
        channel_vouch(member, VOUCH_COMMUNITY, &statement)
    }

    fn channel_code(core: &mut Core, env: &RequestEnvelope) -> Option<i32> {
        core.route_channel_method(env).err().map(|e| e.code())
    }

    fn use_up_allowance(core: &mut Core, member: &Keypair) {
        let code = (0..1_000)
            .find_map(|n| channel_code(core, &vouch_of(member, n)))
            .expect("the allowance ran out");
        assert_eq!(code, rpc::OVER_ALLOWANCE);
    }

    fn may_write(core: &mut Core, member: &Keypair) -> bool {
        channel_code(core, &vouch_of(member, usize::MAX)) != Some(rpc::OVER_ALLOWANCE)
    }

    /// A paired phone stuck in a loop must not be able to fill the store.
    #[test]
    fn a_member_writing_in_a_loop_is_stopped() {
        let mut core = limited_core(64 * 1024);
        let alice = Keypair::generate();

        use_up_allowance(&mut core, &alice);

        let error = dispatch(&mut core, &vouch_of(&alice, 2_000))
            .0
            .error
            .unwrap();
        assert_eq!(
            error.reason.as_deref(),
            Some("station.write_allowance_exhausted")
        );
        let wait = error.params.unwrap()["retry_after_secs"].as_i64().unwrap();
        assert!((1..86_400).contains(&wait), "{wait}");
        assert!(core.tail_seq() < 64, "{} records", core.tail_seq());
        core.clock.advance(wait);
        assert!(may_write(&mut core, &alice));
    }

    #[test]
    fn the_operator_is_told_which_member_ran_out_once() {
        let mut core = limited_core(8 * 1024);
        let alice = Keypair::generate();

        // With one subscriber alive, `tracing` lets whichever thread reaches a
        // line first decide for all, and another test's has none. A second,
        // silent one makes it ask them all.
        let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());

        let (_, logged) = logged_at(tracing::Level::WARN, || {
            use_up_allowance(&mut core, &alice);
            assert!(!may_write(&mut core, &alice));
        });

        let told: Vec<_> = logged.iter().filter(|l| l.contains("allowance")).collect();
        assert_eq!(told.len(), 1, "{logged:?}");
        assert!(told[0].contains(&kaddr(&alice).to_string()), "{told:?}");
    }

    #[test]
    fn out_of_allowance_a_payment_can_still_be_confirmed_disputed_and_answered() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let proposal = member_proposal(&alice, &bob, 300, 0, NOW, NOW + 100_000);
        let tx = proposal.payload.id;
        ask(
            &mut core,
            &alice,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": framed(&proposal) }),
        )
        .unwrap();
        use_up_allowance(&mut core, &alice);
        use_up_allowance(&mut core, &bob);

        let confirmation = member_confirmation(&bob, &proposal, NOW);
        ask(
            &mut core,
            &bob,
            "submit_confirmation",
            serde_json::json!({ "signed_confirmation": framed(&confirmation) }),
        )
        .unwrap();
        let dispute = DisputeRecord {
            proposal_id: tx,
            raiser: addr_of(&alice),
            reason: "never delivered".into(),
            evidence_hash: None,
            opened_at: NOW,
        };
        ask(
            &mut core,
            &alice,
            "submit_dispute",
            serde_json::json!({
                "signed_dispute": framed(&SignedDispute::sign(dispute, &alice))
            }),
        )
        .unwrap();
        ask(
            &mut core,
            &bob,
            "submit_dispute_response",
            serde_json::json!({ "signed_response": signed_response_hex(&bob, tx) }),
        )
        .unwrap();

        let next = member_proposal(&alice, &bob, 300, 1, NOW, NOW + 100_000);
        let refused = ask(
            &mut core,
            &alice,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": framed(&next) }),
        )
        .unwrap_err();
        assert_eq!(refused.code(), rpc::OVER_ALLOWANCE);
    }

    /// Sent with nothing in them, so a method that is not refused for the
    /// allowance fails on its parameters instead.
    #[test]
    fn out_of_allowance_only_records_with_a_deadline_are_examined() {
        let mut core = limited_core(8 * 1024);
        let alice = Keypair::generate();
        use_up_allowance(&mut core, &alice);
        let waits = [
            "submit_proposal",
            "cert_request",
            "submit_vouch",
            "submit_listing",
            "submit_listing_update",
            "submit_listing_close",
            "submit_inquiry",
            "submit_inquiry_message",
            "governance_submit_proposal",
        ];
        let taken = [
            "submit_confirmation",
            "submit_dispute",
            "submit_dispute_response",
            "submit_verdict",
            "submit_escalation",
            "submit_escalation_ballot",
            "submit_equivocation_ballot",
            "submit_equivocation_reseat",
            "submit_inquiry_close",
            "submit_contract",
            "submit_contract_termination",
            "governance_submit_cosign",
            "governance_submit_vote",
            "governance_submit_charter_signature",
        ];
        for (methods, refused_for_allowance) in [(&waits[..], true), (&taken[..], false)] {
            for method in methods {
                let env = envelope(&alice, method, serde_json::json!({}));
                let code = channel_code(&mut core, &env).unwrap();
                assert_eq!(
                    code == rpc::OVER_ALLOWANCE,
                    refused_for_allowance,
                    "{method}"
                );
            }
        }
    }

    #[test]
    fn out_of_allowance_a_certificate_backed_payment_is_taken() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        let cert = issue_cert_for(&core, &alice, 500, NOW);
        use_up_allowance(&mut core, &alice);

        let spend = TransactionProposal::new(
            addr_of(&alice),
            addr_of(&bob),
            100,
            None,
            1,
            NOW,
            NOW + 86_400,
        )
        .with_certificate(cert);
        ask(
            &mut core,
            &alice,
            "submit_proposal",
            serde_json::json!({ "signed_proposal": record_hex(spend, &alice) }),
        )
        .unwrap();
    }

    /// A member's own bundle on the channel, and the reply's words for what
    /// waited.
    fn submit_own(
        core: &mut Core,
        member: &Keypair,
        entries: &[SignedOutboxEntry],
    ) -> (Vec<Disposition>, serde_json::Value) {
        let reply = ask(
            core,
            member,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": encode_bundle(entries, NOW) }),
        )
        .unwrap();
        (
            outcomes_of(&reply["receipt_hex"]),
            reply["write_allowance"].clone(),
        )
    }

    fn outcomes_of(receipt_hex: &serde_json::Value) -> Vec<Disposition> {
        let bytes = unhex(receipt_hex.as_str().unwrap()).unwrap();
        receipt::decode_signed(&bytes)
            .unwrap()
            .payload()
            .outcomes
            .iter()
            .map(|o| o.disposition)
            .collect()
    }

    #[test]
    fn a_record_that_waits_is_named_only_to_its_signer() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let hers = member_proposal(&alice, &bob, 100, 0, NOW, NOW + 100_000);
        let his = member_proposal(&bob, &alice, 100, 0, NOW, NOW + 100_000);
        use_up_allowance(&mut core, &bob);

        let entries = [
            outbox_entry(&bob, 0, zero(), &his, NOW),
            outbox_entry(&bob, 1, zero(), &hers, NOW),
        ];
        let (outcomes, waiting) = submit_own(&mut core, &bob, &entries);

        assert_eq!(outcomes, [WAITS, REJECTED]);
        assert_eq!(waiting["records"].as_array().unwrap().len(), 2);
        assert_eq!(RefusalReason::WriteLimit.code(), waiting["reason"].as_str());
        assert!(!RefusalReason::WriteLimit.is_final());
    }

    /// Bob's chain: a payment to Alice, then his confirmation of hers.
    fn a_payment_and_a_confirmation(
        core: &mut Core,
        alice: &Keypair,
        bob: &Keypair,
    ) -> (Vec<SignedOutboxEntry>, TransactionId) {
        let hers = member_proposal(alice, bob, 300, 0, NOW, NOW + 100_000);
        Engine::new(&core.db, core.station_keypair())
            .submit_proposal(hers.clone(), NOW)
            .unwrap();
        let his = member_proposal(bob, alice, 100, 0, NOW, NOW + 100_000);
        let first = outbox_entry(bob, 0, zero(), &his, NOW);
        let second = outbox_entry(
            bob,
            1,
            first.payload.entry_hash(),
            &member_confirmation(bob, &hers, NOW),
            NOW,
        );
        (vec![first, second], his.payload.id)
    }

    #[test]
    fn out_of_allowance_a_bundle_lands_its_confirmation_and_keeps_its_payment_for_later() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let (entries, his) = a_payment_and_a_confirmation(&mut core, &alice, &bob);
        use_up_allowance(&mut core, &bob);

        let (outcomes, waiting) = submit_own(&mut core, &bob, &entries);

        assert_eq!(outcomes[0], WAITS);
        assert!(matches!(outcomes[1], Disposition::Admitted { .. }));
        assert_eq!(waiting["reason"], "station.write_allowance_exhausted");
        assert_eq!(
            waiting["records"],
            serde_json::json!([hex(&entries[0].payload.record_hash().to_bytes())])
        );
        let fetched = ask(&mut core, &bob, "receipts_fetch", serde_json::json!({})).unwrap();
        assert_eq!(
            fetched["receipts_hex"],
            serde_json::json!([]),
            "no later fetch calls the payment refused"
        );

        core.clock
            .advance(waiting["params"]["retry_after_secs"].as_i64().unwrap());
        let (outcomes, waiting) = submit_own(&mut core, &bob, &entries);

        assert!(matches!(outcomes[0], Disposition::Admitted { .. }));
        assert!(matches!(outcomes[1], Disposition::Known { .. }));
        assert!(waiting.is_null(), "{waiting}");
        assert!(core.engine().get_state(&his).unwrap().is_some());
    }

    #[test]
    fn the_operator_socket_is_not_limited() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let (entries, _) = a_payment_and_a_confirmation(&mut core, &alice, &bob);
        use_up_allowance(&mut core, &bob);

        let receipt = submit_bundle(&mut core, &entries, NOW);

        for outcome in &receipt.payload().outcomes {
            assert!(
                matches!(outcome.disposition, Disposition::Admitted { .. }),
                "{outcome:?}"
            );
        }
    }

    fn carry(core: &mut Core, author: &Keypair, delivery: &[u8]) -> Vec<Disposition> {
        let (reply, mut answers) = tokio::sync::oneshot::channel();
        let _ = core.dispatch(Command::IngestDelivery {
            bytes: delivery.to_vec(),
            reply,
        });
        let answers = answers.try_recv().unwrap();
        let answer = SealedAnswer::parse(answers[0].clone()).unwrap();
        let opened = answer
            .open(author.secret_key(), &core.station_pubkey())
            .unwrap();
        opened
            .receipt
            .payload()
            .outcomes
            .iter()
            .map(|o| o.disposition)
            .collect()
    }

    #[test]
    fn a_carried_delivery_costs_its_author_once_however_often_it_is_brought() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let (entries, _) = a_payment_and_a_confirmation(&mut core, &alice, &bob);
        let delivery = sealed_to(&core.station_pubkey(), &entries);

        for _ in 0..200 {
            carry(&mut core, &bob, &delivery);
        }

        assert!(may_write(&mut core, &bob));
    }

    /// `member`'s entry at `position`: a confirmation of payment `n` from a key
    /// that never sent one.
    fn confirmation_of_nothing(
        member: &Keypair,
        position: u64,
        prev: Hash,
        n: u64,
    ) -> SignedOutboxEntry {
        let never_submitted =
            member_proposal(&Keypair::generate(), member, 100, n, NOW, NOW + 100_000);
        let confirmation = member_confirmation(member, &never_submitted, NOW);
        outbox_entry(member, position, prev, &confirmation, NOW)
    }

    /// A second entry at a position is judged like any other (ADR-0052), so it
    /// is charged like any other.
    #[test]
    fn entries_at_a_used_position_are_charged_as_they_are_presented() {
        let mut core = limited_core(8 * 1024);
        let alice = Keypair::generate();

        for n in 0..20 {
            let entry = confirmation_of_nothing(&alice, 0, zero(), n);
            submit_own(&mut core, &alice, &[entry]);
        }

        assert!(!may_write(&mut core, &alice));
    }

    #[test]
    fn out_of_allowance_a_payment_at_a_used_position_waits_and_is_taken_later() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let first = confirmation_of_nothing(&alice, 0, zero(), 0);
        submit_own(&mut core, &alice, &[first]);
        use_up_allowance(&mut core, &alice);
        let payment = member_proposal(&alice, &bob, 100, 0, NOW, NOW + 100_000);
        let second = [outbox_entry(&alice, 0, zero(), &payment, NOW)];

        let (outcomes, waiting) = submit_own(&mut core, &alice, &second);

        assert_eq!(outcomes, [WAITS]);
        core.clock
            .advance(waiting["params"]["retry_after_secs"].as_i64().unwrap());
        let (outcomes, _) = submit_own(&mut core, &alice, &second);
        assert!(matches!(outcomes[0], Disposition::Admitted { .. }));
    }

    /// Any number of entries can be signed at one position, so a refused one
    /// that leaves nothing gets no delivery row, even beside one that does.
    #[test]
    fn carried_entries_refused_at_a_used_position_leave_no_rows() {
        let (mut core, dir) = limited_core_on_disk(64 * 1024);
        let alice = Keypair::generate();
        enroll(&core, &alice);
        let first = confirmation_of_nothing(&alice, 0, zero(), 0);
        let opening = sealed_to(&core.station_pubkey(), std::slice::from_ref(&first));
        carry(&mut core, &alice, &opening);
        let mut entries: Vec<SignedOutboxEntry> = (1..20)
            .map(|n| confirmation_of_nothing(&alice, 0, zero(), n))
            .collect();
        let next = first.payload.entry_hash();
        entries.push(confirmation_of_nothing(&alice, 1, next, 20));
        let delivery = sealed_to(&core.station_pubkey(), &entries);

        let outcomes = carry(&mut core, &alice, &delivery);

        assert_eq!(outcomes.len(), 20);
        assert_eq!(kept_rows(&dir, "receipt_deliveries"), 2);
    }

    #[test]
    fn out_of_allowance_a_carried_delivery_lands_only_what_cannot_wait() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let (entries, his) = a_payment_and_a_confirmation(&mut core, &alice, &bob);
        let delivery = sealed_to(&core.station_pubkey(), &entries);
        use_up_allowance(&mut core, &bob);

        let outcomes = carry(&mut core, &bob, &delivery);

        assert_eq!(outcomes[0], WAITS);
        assert!(matches!(outcomes[1], Disposition::Admitted { .. }));

        core.clock.advance(86_400);
        let outcomes = carry(&mut core, &bob, &delivery);

        assert!(matches!(outcomes[0], Disposition::Admitted { .. }));
        assert!(core.engine().get_state(&his).unwrap().is_some());
    }

    #[test]
    fn keys_that_are_not_members_share_one_allowance_over_a_carrier() {
        let mut core = limited_core(8 * 1024);
        let stranger_delivery = |core: &mut Core| {
            let (stranger, other) = (Keypair::generate(), Keypair::generate());
            let delivery = sealed_to(
                &core.station_pubkey(),
                &one_record_bundle(&stranger, &other),
            );
            carry(core, &stranger, &delivery)[0]
        };

        let outcomes: Vec<_> = (0..20).map(|_| stranger_delivery(&mut core)).collect();

        assert_eq!(
            outcomes[0],
            Disposition::Refused {
                reason: RefusalReason::NotEnrolled
            }
        );
        assert_eq!(outcomes[19], WAITS);
    }

    #[test]
    fn refused_entries_use_up_the_allowance() {
        let mut core = limited_core(8 * 1024);
        let alice = Keypair::generate();
        let bob = Keypair::generate();
        enroll(&core, &alice);
        let mut prev = zero();
        let junk: Vec<SignedOutboxEntry> = (0..20)
            .map(|n| {
                let proposal = member_proposal(&bob, &alice, 100, n, NOW, NOW + 100_000);
                let entry = outbox_entry(
                    &alice,
                    n,
                    prev,
                    &member_confirmation(&alice, &proposal, NOW),
                    NOW,
                );
                prev = entry.payload.entry_hash();
                entry
            })
            .collect();

        submit_own(&mut core, &alice, &junk);

        assert!(!may_write(&mut core, &alice));
    }

    /// A phone looping on a record that cannot wait, and that the station
    /// refuses, must not push its owner's wait further and further out.
    #[test]
    fn out_of_allowance_what_is_refused_is_not_kept_or_charged() {
        let (core, dir) = core_on_disk();
        let mut core = core.with_write_limits(WriteLimits {
            burst_bytes: 8 * 1024,
            bytes_per_day: 8 * 1024,
        });
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        let mut prev = zero();
        let junk: Vec<SignedOutboxEntry> = (0..20)
            .map(|n| {
                let proposal = member_proposal(&bob, &alice, 100, n, NOW, NOW + 100_000);
                let confirmation = member_confirmation(&alice, &proposal, NOW);
                let entry = outbox_entry(&alice, n, prev, &confirmation, NOW);
                prev = entry.payload.entry_hash();
                entry
            })
            .collect();
        use_up_allowance(&mut core, &alice);
        let used_before = used(&core, &alice);
        let store = rusqlite::Connection::open(dir.path().join("station.db")).unwrap();
        let receipts = || {
            store
                .query_row("SELECT COUNT(*) FROM issued_receipts", [], |r| {
                    r.get::<_, i64>(0)
                })
                .unwrap()
        };
        let receipts_before = receipts();

        for entry in &junk {
            let proposal = member_proposal(&bob, &alice, 100, 0, NOW, NOW + 100_000);
            let confirmation = member_confirmation(&alice, &proposal, NOW);
            let _ = core.route_channel_method(&envelope(
                &alice,
                "submit_confirmation",
                serde_json::json!({ "signed_confirmation": framed(&confirmation) }),
            ));
            let bundle = encode_bundle(std::slice::from_ref(entry), NOW);
            core.route_channel_method(&envelope(
                &alice,
                "bundle_submit",
                serde_json::json!({ "bundle_hex": bundle }),
            ))
            .unwrap();
        }

        assert_eq!(used(&core, &alice), used_before);
        assert_eq!(receipts(), receipts_before);
        assert!(DtnStore::new(&core.db)
            .highest_seen(&alice.public_key().to_bytes())
            .unwrap()
            .is_none());
    }

    /// The store behind a core on disk, for counting what it keeps.
    fn kept_rows(dir: &tempfile::TempDir, table: &str) -> i64 {
        rusqlite::Connection::open(dir.path().join("station.db"))
            .unwrap()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    fn limited_core_on_disk(bytes: u64) -> (Core, tempfile::TempDir) {
        let (core, dir) = core_on_disk();
        let core = core.with_write_limits(WriteLimits {
            burst_bytes: bytes,
            bytes_per_day: bytes,
        });
        (core, dir)
    }

    /// `member`'s chain of `count` confirmations of payments nobody made.
    fn empty_confirmations(member: &Keypair, count: u64) -> Vec<SignedOutboxEntry> {
        let other = Keypair::generate();
        let mut prev = zero();
        (0..count)
            .map(|n| {
                let never_submitted = member_proposal(&other, member, 100, n, NOW, NOW + 100_000);
                let confirmation = member_confirmation(member, &never_submitted, NOW);
                let entry = outbox_entry(member, n, prev, &confirmation, NOW);
                prev = entry.payload.entry_hash();
                entry
            })
            .collect()
    }

    /// The outcomes in each receipt still owed to `author`.
    fn fetched_outcomes(core: &mut Core, author: &Keypair) -> Vec<Vec<Disposition>> {
        let reply = ask(core, author, "receipts_fetch", serde_json::json!({})).unwrap();
        reply["receipts_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(outcomes_of)
            .collect()
    }

    /// Alice's payment over the debt floor, good for ten seconds, and a
    /// confirmation of nothing after it.
    fn a_payment_over_the_floor(core: &Core, alice: &Keypair) -> Vec<SignedOutboxEntry> {
        let bob = Keypair::generate();
        enroll(core, alice);
        let payment = member_proposal(alice, &bob, 3_000, 0, NOW, NOW + 10);
        let first = outbox_entry(alice, 0, zero(), &payment, NOW);
        let never_submitted = member_proposal(&bob, alice, 100, 0, NOW, NOW + 100_000);
        let second = outbox_entry(
            alice,
            1,
            first.payload.entry_hash(),
            &member_confirmation(alice, &never_submitted, NOW),
            NOW,
        );
        vec![first, second]
    }

    #[test]
    fn a_carried_record_brought_alone_once_settled_is_fetched_as_settled() {
        let mut core = test_core();
        let alice = Keypair::generate();
        let entries = a_payment_over_the_floor(&core, &alice);
        let both = sealed_to(&core.station_pubkey(), &entries);
        carry(&mut core, &alice, &both);
        core.clock.advance(1_000);

        let alone = sealed_to(&core.station_pubkey(), &entries[..1]);
        carry(&mut core, &alice, &alone);

        let expired = Disposition::Refused {
            reason: RefusalReason::Expired,
        };
        let fetched = fetched_outcomes(&mut core, &alice);
        assert!(fetched.contains(&vec![expired]), "{fetched:?}");
    }

    #[test]
    fn a_delivery_brought_again_out_of_allowance_keeps_the_answer_it_had() {
        let mut core = limited_core(8 * 1024);
        let alice = Keypair::generate();
        let entries = a_payment_over_the_floor(&core, &alice);
        let delivery = sealed_to(&core.station_pubkey(), &entries[..1]);
        carry(&mut core, &alice, &delivery);
        use_up_allowance(&mut core, &alice);

        carry(&mut core, &alice, &delivery);

        assert_eq!(
            fetched_outcomes(&mut core, &alice),
            [vec![Disposition::Refused {
                reason: RefusalReason::DebtFloor
            }]]
        );
    }

    /// A receipt can be a hundred times the size of the record that earns it,
    /// and records that cannot wait keep coming after the allowance is gone.
    #[test]
    fn out_of_allowance_no_receipt_is_stored() {
        let (mut core, dir) = limited_core_on_disk(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let (entries, _) = a_payment_and_a_confirmation(&mut core, &alice, &bob);
        use_up_allowance(&mut core, &bob);
        let receipts = kept_rows(&dir, "issued_receipts");

        let delivery = sealed_to(&core.station_pubkey(), &entries[1..]);
        let carried = carry(&mut core, &bob, &delivery);
        let (presented, _) = submit_own(&mut core, &bob, &entries[1..]);

        assert!(matches!(carried[0], Disposition::Admitted { .. }));
        assert!(matches!(presented[0], Disposition::Known { .. }));
        assert_eq!(kept_rows(&dir, "issued_receipts"), receipts);
    }

    #[test]
    fn a_carried_receipt_kept_for_settling_an_answer_is_charged() {
        let mut core = limited_core(64 * 1024);
        let alice = Keypair::generate();
        let entries = a_payment_over_the_floor(&core, &alice);
        let both = sealed_to(&core.station_pubkey(), &entries);
        carry(&mut core, &alice, &both);
        core.clock.advance(1_000);
        let before = used(&core, &alice);

        let alone = sealed_to(&core.station_pubkey(), &entries[..1]);
        carry(&mut core, &alice, &alone);

        assert!(used(&core, &alice) > before);
    }

    #[test]
    fn a_record_that_settles_out_of_allowance_overwrites_no_other_answer() {
        let mut core = limited_core(8 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        // Bob's delivery: a payment over the debt floor, and his confirmation
        // of a payment of Alice's the station does not have yet.
        let over_debt_floor = member_proposal(&bob, &alice, 3_000, 0, NOW, NOW + 100_000);
        let first = outbox_entry(&bob, 0, zero(), &over_debt_floor, NOW);
        let hers = member_proposal(&alice, &bob, 300, 0, NOW, NOW + 100_000);
        let confirmation = member_confirmation(&bob, &hers, NOW);
        let second = outbox_entry(&bob, 1, first.payload.entry_hash(), &confirmation, NOW);
        let delivery = sealed_to(&core.station_pubkey(), &[first, second]);
        carry(&mut core, &bob, &delivery);
        // Both reach the station another way, and Bob runs out.
        let mut engine = Engine::new(&core.db, core.station_keypair());
        engine.submit_proposal(hers, NOW).unwrap();
        engine.submit_confirmation(confirmation, NOW).unwrap();
        use_up_allowance(&mut core, &bob);

        carry(&mut core, &bob, &delivery);

        let refused = |reason| Disposition::Refused { reason };
        assert_eq!(
            fetched_outcomes(&mut core, &bob),
            [vec![
                refused(RefusalReason::DebtFloor),
                refused(RefusalReason::NotProposed)
            ]]
        );
    }

    /// No fetch can hand such a receipt out, and each changed byte would add
    /// another.
    #[test]
    fn a_receipt_for_entries_that_none_verify_is_not_kept() {
        let (mut core, dir) = limited_core_on_disk(8 * 1024);
        let alice = Keypair::generate();
        let mut forged = empty_confirmations(&alice, 1);
        forged[0].signature = alice.sign(b"something else");
        use_up_allowance(&mut core, &alice);

        submit_own(&mut core, &alice, &forged);
        let delivery = sealed_to(&core.station_pubkey(), &forged);
        let _ = core.dispatch(Command::IngestDelivery {
            bytes: delivery,
            reply: tokio::sync::oneshot::channel().0,
        });

        assert_eq!(kept_rows(&dir, "issued_receipts"), 0);
    }

    /// Whoever holds an author's entries can seal them again in another order
    /// or in part, which adds nothing to what the station has.
    #[test]
    fn a_carried_delivery_that_adds_nothing_costs_nothing_and_keeps_nothing() {
        let (mut core, dir) = limited_core_on_disk(64 * 1024);
        let (alice, bob) = (Keypair::generate(), Keypair::generate());
        enroll(&core, &alice);
        enroll(&core, &bob);
        let (entries, _) = a_payment_and_a_confirmation(&mut core, &alice, &bob);
        let both = sealed_to(&core.station_pubkey(), &entries);
        carry(&mut core, &bob, &both);
        let (used_once, receipts_once) = (used(&core, &bob), kept_rows(&dir, "issued_receipts"));

        let part = sealed_to(&core.station_pubkey(), &entries[..1]);
        carry(&mut core, &bob, &part);

        assert_eq!(used(&core, &bob), used_once);
        assert_eq!(kept_rows(&dir, "issued_receipts"), receipts_once);
    }

    // --- the defaults against a heavy day --------------------------

    fn used(core: &Core, member: &Keypair) -> u64 {
        core.allowance
            .borrow_mut()
            .used(Account::Member(kaddr(member)), core.clock.now())
    }

    fn market_payment(from: &Keypair, to: &Keypair, number: u64) -> SignedProposal {
        let memo = format!(
            "{number}: {}",
            "two jars of honey and a crate of squash ".repeat(3)
        );
        let p = TransactionProposal::new(
            addr_of(from),
            addr_of(to),
            1,
            Some(memo),
            number,
            NOW,
            NOW + 1_000_000,
        );
        SignedProposal::sign(p, from)
    }

    fn delivery_from<T: Clone + Into<dcbor::CBOR>>(
        core: &Core,
        member: &Keypair,
        start: &mut (u64, Hash),
        records: &[SignedPayload<T>],
    ) -> Vec<u8> {
        let entries: Vec<_> = records
            .iter()
            .map(|record| {
                let entry = outbox_entry(member, start.0, start.1, record, NOW);
                *start = (start.0 + 1, entry.payload.entry_hash());
                entry
            })
            .collect();
        sealed_to(&core.station_pubkey(), &entries)
    }

    /// One seller takes 200 payments in a day, confirms each on the phone, pays
    /// 30 suppliers and vouches for ten newcomers.
    #[test]
    fn a_sellers_market_day_stays_far_inside_the_allowance() {
        let mut core = test_core();
        let seller = Keypair::generate();
        enroll(&core, &seller);
        let buyers: Vec<Keypair> = (0..200).map(|_| Keypair::generate()).collect();
        for buyer in &buyers {
            enroll(&core, buyer);
            let payment = market_payment(buyer, &seller, 0);
            ask(
                &mut core,
                buyer,
                "submit_proposal",
                serde_json::json!({ "signed_proposal": framed(&payment) }),
            )
            .unwrap();
            let confirmation = member_confirmation(&seller, &payment, NOW);
            ask(
                &mut core,
                &seller,
                "submit_confirmation",
                serde_json::json!({ "signed_confirmation": framed(&confirmation) }),
            )
            .unwrap();
        }
        for (number, buyer) in (0..30).zip(&buyers) {
            let payment = market_payment(&seller, buyer, number);
            ask(
                &mut core,
                &seller,
                "submit_proposal",
                serde_json::json!({ "signed_proposal": framed(&payment) }),
            )
            .unwrap();
        }
        for n in 0..10 {
            let statement = "I have bought from their stall all year. ".repeat(5);
            ask_vouch(&mut core, &seller, &format!("{n} {statement}"));
        }

        let used = used(&core, &seller);

        eprintln!("seller's market day: {used} bytes");
        assert!(used * 4 < DEFAULT_WRITE_BYTES_PER_DAY, "{used}");
    }

    fn ask_vouch(core: &mut Core, member: &Keypair, statement: &str) {
        core.route_channel_method(&channel_vouch(member, VOUCH_COMMUNITY, statement))
            .unwrap();
    }

    /// Twenty members were cut off for 72 hours. Each signed fifteen payments
    /// and fifteen confirmations, and one courier brings all their deliveries.
    #[test]
    fn a_courier_after_an_outage_costs_each_author_little_and_the_courier_nothing() {
        let mut core = test_core();
        let members: Vec<Keypair> = (0..20).map(|_| Keypair::generate()).collect();
        for member in &members {
            enroll(&core, member);
        }
        let payments: Vec<Vec<SignedProposal>> = (0..20)
            .map(|i| {
                (0..15)
                    .map(|n| market_payment(&members[i], &members[(i + 1) % 20], n))
                    .collect()
            })
            .collect();
        let mut chains = vec![(0, zero()); 20];
        for (i, member) in members.iter().enumerate() {
            let delivery = delivery_from(&core, member, &mut chains[i], &payments[i]);
            carry(&mut core, member, &delivery);
        }
        for (i, member) in members.iter().enumerate() {
            let confirmations: Vec<_> = payments[(i + 19) % 20]
                .iter()
                .map(|p| member_confirmation(member, p, NOW))
                .collect();
            let delivery = delivery_from(&core, member, &mut chains[i], &confirmations);
            let outcomes = carry(&mut core, member, &delivery);
            assert!(outcomes
                .iter()
                .all(|o| matches!(o, Disposition::Admitted { .. })));
        }

        let each = members.iter().map(|m| used(&core, m)).max().unwrap();
        let all: u64 = members.iter().map(|m| used(&core, m)).sum();

        eprintln!("72 h outage: {each} bytes for one author, {all} for all twenty");
        assert!(each * 20 < DEFAULT_WRITE_BYTES_PER_DAY, "{each}");
        assert!(all < DEFAULT_WRITE_BURST_BYTES / 2, "{all}");
    }
}
