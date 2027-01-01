//! Delay-tolerant bundle sync over any [`FrameTransport`] (ADR-0013).
//!
//! This is the engine that moves DTN bundles and delivery receipts station↔station
//! and device↔station over a constrained carrier — the Reticulum sidecar in
//! production ([`crate::reticulum`]), a fault-injecting mock in tests. It is
//! **generic over the carrier**: it holds any `FrameTransport` and drives it,
//! which is exactly the seam the 72-hour outage harness needs (construct it
//! with a mock carrier and drive simulated time).
//!
//! What it composes:
//! - **[`airtime::PacedSender`]** — outbound frames leave inside the LoRa airtime
//!   budget, in strict priority (money first). Link chatter — retransmit
//!   requests, acks, and receipts sent in reply to an inbound bundle — rides the
//!   pacer's control lane, so a peer that makes us talk cannot take more than
//!   [`CONTROL_SHARE_PERCENT`](rrn_protocol::airtime::CONTROL_SHARE_PERCENT)
//!   of the airtime from paced sends.
//! - **[`framing`]** — a payload too big for one frame is chunked; the receiver
//!   reassembles order-independently.
//! - **a tiny reliability layer** — because a chunked payload over a lossy carrier
//!   loses chunks, the receiver asks for the ones still missing
//!   ([`ControlFrame::RequestMissing`]) and acknowledges a completed payload
//!   ([`ControlFrame::Ack`]); the sender keeps a payload's chunks until acked (or
//!   a TTL elapses) so it can answer.
//!
//! The engine is deliberately **clock-injected and pull-driven**: nothing here
//! reads a clock or spawns a task. [`tick`](DtnSyncer::tick) is called with `now`;
//! it pumps the pacer onto the wire, drains arrivals, and hands the caller the
//! payloads that completed. Ingest (turning a received bundle into a signed
//! receipt) is the caller's job — kept out of the engine so it stays testable
//! without a ledger, and so the daemon can run ingest on its single-writer core
//! thread (ADR-0020).

use std::collections::{HashMap, HashSet};

use rrn_protocol::airtime::{
    AirtimeBudget, ControlClass, Enqueued, PacedSender, Priority, QueueCaps,
};
use rrn_protocol::framing::{self, Reassembler, ReassemblerConfig};
use rrn_protocol::transport::{Endpoint, FrameTransport, TransportError};

/// What a reassembled payload is. A one-byte tag prefixes every payload before
/// chunking, so the receiver can route a completed payload without decoding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    /// A carriage [`Bundle`](rrn_protocol::bundle::Bundle) of signed records to
    /// ingest. Tag byte `0x01`.
    Bundle,
    /// A [`SealedAnswer`](rrn_protocol::delivery::SealedAnswer) to a bundle, which
    /// the sending station cannot open or check. Tag byte `0x02`.
    Receipt,
}

impl PayloadKind {
    fn tag(self) -> u8 {
        match self {
            PayloadKind::Bundle => 0x01,
            PayloadKind::Receipt => 0x02,
        }
    }
    fn from_tag(b: u8) -> Option<Self> {
        match b {
            0x01 => Some(PayloadKind::Bundle),
            0x02 => Some(PayloadKind::Receipt),
            _ => None,
        }
    }
}

/// The engine's control-frame magic — distinct from [`framing::MAGIC`] (`RRNF`),
/// so a receiver tells a data chunk from a control frame by its first four bytes.
pub const CONTROL_MAGIC: [u8; 4] = *b"RRNC";
/// Control-frame format version.
pub const CONTROL_VERSION: u8 = 1;

const CTRL_REQUEST_MISSING: u8 = 0x01;
const CTRL_ACK: u8 = 0x02;

/// A tiny reliability control frame (versioned; documented in
/// `docs/dtn-bundles.md`). Header: `RRNC`(4) · version(1) · type(1) · payload_id(32).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFrame {
    /// "I am still missing these chunk indexes of this payload — resend them."
    RequestMissing {
        /// The payload whose chunks are wanted.
        payload_id: [u8; 32],
        /// The chunk indexes still absent, ascending.
        missing: Vec<u16>,
    },
    /// "I have the whole payload — you may drop it." Lets the sender free its
    /// retransmit cache promptly rather than waiting out the TTL.
    Ack {
        /// The completed payload.
        payload_id: [u8; 32],
    },
}

/// Which control frame is queued for a payload: at most one of each per peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum ControlKey {
    RequestMissing([u8; 32]),
    Ack([u8; 32]),
}

impl ControlFrame {
    fn class(&self) -> ControlClass {
        match self {
            ControlFrame::RequestMissing { .. } => ControlClass::Transfer,
            ControlFrame::Ack { .. } => ControlClass::Ack,
        }
    }

    fn key(&self) -> ControlKey {
        match self {
            ControlFrame::RequestMissing { payload_id, .. } => {
                ControlKey::RequestMissing(*payload_id)
            }
            ControlFrame::Ack { payload_id } => ControlKey::Ack(*payload_id),
        }
    }

    /// Encodes the control frame to wire bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&CONTROL_MAGIC);
        out.push(CONTROL_VERSION);
        match self {
            ControlFrame::RequestMissing {
                payload_id,
                missing,
            } => {
                out.push(CTRL_REQUEST_MISSING);
                out.extend_from_slice(payload_id);
                out.extend_from_slice(&(missing.len() as u16).to_be_bytes());
                for idx in missing {
                    out.extend_from_slice(&idx.to_be_bytes());
                }
            }
            ControlFrame::Ack { payload_id } => {
                out.push(CTRL_ACK);
                out.extend_from_slice(payload_id);
            }
        }
        out
    }

    /// Parses a control frame, or `None` if `bytes` is not a well-formed one (not
    /// the control magic, wrong version, truncated, unknown type).
    pub fn decode(bytes: &[u8]) -> Option<ControlFrame> {
        if bytes.len() < 6 || bytes[0..4] != CONTROL_MAGIC || bytes[4] != CONTROL_VERSION {
            return None;
        }
        let ty = bytes[5];
        let rest = &bytes[6..];
        if rest.len() < 32 {
            return None;
        }
        let mut payload_id = [0u8; 32];
        payload_id.copy_from_slice(&rest[..32]);
        match ty {
            CTRL_ACK => Some(ControlFrame::Ack { payload_id }),
            CTRL_REQUEST_MISSING => {
                let tail = &rest[32..];
                if tail.len() < 2 {
                    return None;
                }
                let count = u16::from_be_bytes([tail[0], tail[1]]) as usize;
                let idx_bytes = &tail[2..];
                if idx_bytes.len() < count * 2 {
                    return None;
                }
                let missing = (0..count)
                    .map(|i| u16::from_be_bytes([idx_bytes[i * 2], idx_bytes[i * 2 + 1]]))
                    .collect();
                Some(ControlFrame::RequestMissing {
                    payload_id,
                    missing,
                })
            }
            _ => None,
        }
    }
}

/// A payload that finished reassembling this tick, for the caller to act on: a
/// [`PayloadKind::Bundle`] to ingest (and reply to with its answers) or a
/// [`PayloadKind::Receipt`] answering one of our own sends.
#[derive(Clone, Debug)]
pub struct Completed {
    /// The peer the payload arrived from.
    pub source: Endpoint,
    /// What it is.
    pub kind: PayloadKind,
    /// The reassembled payload bytes (the tag byte stripped).
    pub bytes: Vec<u8>,
}

/// The most `RequestMissing` frames sent for one inbound payload without progress
/// (a newly arrived chunk resets the count).
pub const MAX_REQUESTS_PER_PAYLOAD: u32 = 8;
/// The ceiling on the doubling retry interval for requests and pokes.
pub const MAX_REQUEST_BACKOFF_SECS: i64 = 1_800;
/// How long a partial received over the live carrier is kept: 6 h is about
/// 40 KB at SF8 held to a 1 % duty cycle, more than any radio-sized bundle.
/// Courier and paper reassembly keep [`ReassemblerConfig::default`]'s 7 days.
pub const LIVE_PARTIAL_TTL_SECS: i64 = 21_600;
/// The most partials tracked at once over the live carrier.
pub const LIVE_MAX_INFLIGHT: usize = 32;
/// The most outbound payloads cached for retransmit across all peers.
pub const MAX_OUTBOUND_CACHED: usize = 256;
/// The most outbound payloads cached for retransmit to one peer.
pub const MAX_OUTBOUND_PER_PEER: usize = 16;
/// How long a reply sent with [`DtnSyncer::send_reply`] stays cached after the
/// peer was last heard from about it. The live carrier also forgets a completed
/// payload after this long.
pub const REPLY_CACHE_TTL_SECS: i64 = 3_600;
/// The most times a cached reply's first chunk is re-sent unprompted.
pub const MAX_REPLY_POKES: u32 = 8;

fn backoff_secs(base: i64, doublings: u32) -> i64 {
    2i64.checked_pow(doublings)
        .map_or(i64::MAX, |m| base.saturating_mul(m))
        .min(MAX_REQUEST_BACKOFF_SECS)
}

/// Tuning for a [`DtnSyncer`].
#[derive(Clone, Copy, Debug)]
pub struct SyncConfig {
    /// The least base wait (seconds) before the receiver asks for a payload's
    /// still-missing chunks, counted from the last new one, and before the sender
    /// pokes an un-acked payload. [`DtnSyncer::new`] raises it to the time the
    /// pace takes to send two full frames. Each unanswered retry doubles it, and
    /// no wait goes past [`MAX_REQUEST_BACKOFF_SECS`].
    pub resend_interval_secs: i64,
    /// How long (seconds) the sender keeps a paced payload's chunks for
    /// retransmit before giving up, if never acked. Replies use
    /// [`REPLY_CACHE_TTL_SECS`].
    pub cache_ttl_secs: i64,
    /// Reassembler bounds (memory caps, per-payload TTL).
    pub reassembler: ReassemblerConfig,
    /// Airtime queue depth caps.
    pub queue_caps: QueueCaps,
    /// The most inbound in-flight payloads to track at once — a bound so a peer
    /// spraying one chunk each of many distinct payloads cannot grow the
    /// receiver-side map (and its request-missing traffic) without limit.
    pub max_inbound_tracked: usize,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            resend_interval_secs: 30,
            cache_ttl_secs: 24 * 60 * 60,
            reassembler: ReassemblerConfig {
                ttl_secs: LIVE_PARTIAL_TTL_SECS,
                max_inflight_payloads: LIVE_MAX_INFLIGHT,
                completed_ttl_secs: Some(REPLY_CACHE_TTL_SECS),
                ..ReassemblerConfig::default()
            },
            queue_caps: QueueCaps::default(),
            max_inbound_tracked: LIVE_MAX_INFLIGHT,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Paced(Priority),
    Control,
}

/// A cached outbound payload's chunks, kept for retransmit until acked or TTL.
struct CachedSend {
    chunks: Vec<Vec<u8>>,
    lane: Lane,
    /// When the peer was last heard from about this payload (its first send, or a
    /// request-missing) — the anchor for the retransmit TTL, so a payload to a peer
    /// that has gone silent is *eventually* abandoned. Our own pokes do **not**
    /// refresh it (or the cache would live forever — a real bug).
    last_activity_at: i64,
    last_sent_or_considered_at: i64,
    pokes: u32,
}

struct InboundState {
    source: Endpoint,
    last_progress_or_request_at: i64,
    requests_since_progress: u32,
    carrier_drops_given_back: u32,
    missing_seen: usize,
}

impl InboundState {
    /// Only a shrinking `missing` counts: a duplicate chunk does not re-arm a
    /// payload that has spent its cap.
    fn restart_wait_on_progress(&mut self, missing_now: usize, now: i64) {
        if missing_now < self.missing_seen {
            self.requests_since_progress = 0;
            self.carrier_drops_given_back = 0;
            self.last_progress_or_request_at = now;
        }
        self.missing_seen = missing_now;
    }

    /// Returns a request that never went on air to the count. A request the
    /// carrier dropped is returned at most [`MAX_REQUESTS_PER_PAYLOAD`] times
    /// between progress: each drop also costs the adapter a path request outside
    /// the airtime budget, so it must not let the partial ask until it expires.
    fn give_back_request(&mut self, carrier_dropped: bool) {
        if carrier_dropped {
            if self.carrier_drops_given_back >= MAX_REQUESTS_PER_PAYLOAD {
                return;
            }
            self.carrier_drops_given_back += 1;
        }
        self.requests_since_progress = self.requests_since_progress.saturating_sub(1);
    }
}

/// The delay-tolerant sync engine over one carrier (module docs).
pub struct DtnSyncer<T: FrameTransport> {
    transport: T,
    sender: PacedSender,
    reassembler: Reassembler,
    config: SyncConfig,
    max_frame_bytes: usize,
    /// Send-side retransmit cache, keyed by `(peer, payload_id)`.
    outbound: HashMap<(Endpoint, [u8; 32]), CachedSend>,
    /// Chunks currently queued-but-not-yet-sent, keyed by `(peer, payload_id,
    /// chunk_index)`. A retransmit request only enqueues a chunk absent from this
    /// set, so a receiver re-requesting faster than a slow carrier can drain
    /// cannot pile duplicate resends into the pacer (an unbounded-queue bug).
    pending: HashSet<(Endpoint, [u8; 32], u16)>,
    /// Control frames currently queued-not-sent — so at most one request and
    /// one ack per peer and payload sits in the pacer at a time, and a flood of
    /// duplicate chunks cannot fill the control queue with re-acks.
    pending_control: HashSet<(Endpoint, ControlKey)>,
    /// Receiver-side tracking, keyed by `payload_id`.
    inbound: HashMap<[u8; 32], InboundState>,
}

impl<T: FrameTransport> DtnSyncer<T> {
    /// Builds a syncer over `transport`, pacing to `budget`. The pacer's clock is
    /// seeded at `now`.
    pub fn new(transport: T, budget: AirtimeBudget, mut config: SyncConfig, now: i64) -> Self {
        let max_frame_bytes = transport.profile().max_frame_bytes;
        let two_frames_secs =
            (2.0 * max_frame_bytes as f64 / budget.sustained_bytes_per_sec).ceil() as i64;
        config.resend_interval_secs = config.resend_interval_secs.max(two_frames_secs);
        DtnSyncer {
            sender: PacedSender::with_caps(budget, config.queue_caps, now),
            reassembler: Reassembler::new(config.reassembler),
            transport,
            config,
            max_frame_bytes,
            outbound: HashMap::new(),
            pending: HashSet::new(),
            pending_control: HashSet::new(),
            inbound: HashMap::new(),
        }
    }

    fn enqueue_frame(&mut self, lane: Lane, to: &Endpoint, frame: Vec<u8>) -> bool {
        let outcome = match lane {
            Lane::Paced(priority) => self.sender.enqueue(priority, to.clone(), frame).ok(),
            Lane::Control => self
                .sender
                .enqueue_control(ControlClass::Transfer, to.clone(), frame)
                .ok(),
        };
        self.forget_evicted(outcome)
    }

    fn forget_evicted(&mut self, outcome: Option<Enqueued>) -> bool {
        match outcome {
            Some(Enqueued::AcceptedDroppedOldest { to, bytes }) => {
                self.forget_unsent(&to, &bytes, false);
                true
            }
            Some(Enqueued::Accepted) => true,
            None => false,
        }
    }

    fn forget_in_flight(&mut self, to: &Endpoint, frame: &[u8]) {
        if let Some((pid, idx)) = framing::frame_ids(frame) {
            self.pending.remove(&(to.clone(), pid, idx));
        } else if let Some(ctrl) = ControlFrame::decode(frame) {
            self.pending_control.remove(&(to.clone(), ctrl.key()));
        }
    }

    /// A frame left the pacer without going on air (the control queue dropped
    /// it, or the adapter reported it dropped). A request that never went out
    /// gives back its count, so it does not spend the payload's cap.
    fn forget_unsent(&mut self, to: &Endpoint, frame: &[u8], carrier_dropped: bool) {
        self.forget_in_flight(to, frame);
        if let Some(ControlFrame::RequestMissing { payload_id, .. }) = ControlFrame::decode(frame) {
            if let Some(state) = self
                .inbound
                .get_mut(&payload_id)
                .filter(|state| &state.source == to)
            {
                state.give_back_request(carrier_dropped);
            }
        }
    }

    /// Queues `ctrl` for `to` unless the same request or ack is already queued.
    fn enqueue_control_frame(&mut self, to: &Endpoint, ctrl: ControlFrame) {
        let key = (to.clone(), ctrl.key());
        if self.pending_control.contains(&key) {
            return;
        }
        let outcome = self
            .sender
            .enqueue_control(ctrl.class(), to.clone(), ctrl.encode())
            .ok();
        if self.forget_evicted(outcome) {
            self.pending_control.insert(key);
        }
    }

    /// Best-effort enqueue of one data chunk, deduped against the in-flight set.
    /// Returns whether it was newly queued (`false` if already in flight or the
    /// pacer refused it under backpressure — either way the caller's cache + poke
    /// will retry it, so backpressure is not an error here).
    fn enqueue_chunk(&mut self, lane: Lane, to: &Endpoint, chunk: Vec<u8>) -> bool {
        let key = framing::frame_ids(&chunk).map(|(pid, idx)| (to.clone(), pid, idx));
        if let Some(ref k) = key {
            if self.pending.contains(k) {
                return false; // already in flight; don't double-queue
            }
        }
        if !self.enqueue_frame(lane, to, chunk) {
            return false;
        }
        if let Some(k) = key {
            self.pending.insert(k);
        }
        true
    }

    /// Queues a payload for `to`, chunked and paced at `priority`, and **caches it
    /// for retransmit** until the peer acks (or the TTL elapses).
    ///
    /// Returns whether the payload could be framed (`false` only for one too large
    /// to chunk for this carrier — a caller error). Backpressure is *not* a caller
    /// concern here: the cache is inserted **before** enqueuing, so any chunk the
    /// airtime queue refuses right now is simply delivered later by the poke /
    /// request-missing machinery — the payload is durably tracked either way, and
    /// no chunk is ever orphaned without a cache entry.
    pub fn send(
        &mut self,
        to: &Endpoint,
        kind: PayloadKind,
        payload: &[u8],
        priority: Priority,
        now: i64,
    ) -> bool {
        self.send_on(Lane::Paced(priority), to, kind, payload, now)
    }

    /// [`send`](Self::send) for a payload sent in reply to one the peer
    /// delivered: it rides the control lane and is cached for at most
    /// [`REPLY_CACHE_TTL_SECS`] and [`MAX_REPLY_POKES`] pokes. A lost reply costs
    /// the peer latency, never correctness — it re-obtains it by re-presenting
    /// what it sent.
    pub fn send_reply(
        &mut self,
        to: &Endpoint,
        kind: PayloadKind,
        payload: &[u8],
        now: i64,
    ) -> bool {
        self.send_on(Lane::Control, to, kind, payload, now)
    }

    fn send_on(
        &mut self,
        lane: Lane,
        to: &Endpoint,
        kind: PayloadKind,
        payload: &[u8],
        now: i64,
    ) -> bool {
        // Tag the payload so the receiver can route it, then chunk.
        let mut tagged = Vec::with_capacity(payload.len() + 1);
        tagged.push(kind.tag());
        tagged.extend_from_slice(payload);
        let chunks = match framing::chunk(&tagged, self.max_frame_bytes) {
            Ok(c) => c,
            Err(_) => return false, // too large to frame for this carrier
        };
        let payload_id = framing::payload_id(&tagged);

        // Cache first, so a chunk the pacer refuses right now is still tracked and
        // retransmitted (never orphaned). Then best-effort enqueue every chunk.
        let key = (to.clone(), payload_id);
        if !self.outbound.contains_key(&key) {
            self.make_room_for(to);
        }
        self.outbound.insert(
            key,
            CachedSend {
                chunks: chunks.clone(),
                lane,
                last_activity_at: now,
                last_sent_or_considered_at: now,
                pokes: 0,
            },
        );
        for chunk in chunks {
            let _ = self.enqueue_chunk(lane, to, chunk);
        }
        true
    }

    fn make_room_for(&mut self, to: &Endpoint) {
        while self.outbound.keys().filter(|(peer, _)| peer == to).count() >= MAX_OUTBOUND_PER_PEER {
            self.evict_one(Some(to));
        }
        while self.outbound.len() >= MAX_OUTBOUND_CACHED {
            self.evict_one(None);
        }
    }

    fn evict_one(&mut self, peer: Option<&Endpoint>) {
        let victim = self
            .outbound
            .iter()
            .filter(|((ep, _), _)| peer.is_none_or(|p| p == ep))
            .min_by_key(|(_, c)| (c.lane != Lane::Control, c.last_activity_at))
            .map(|(k, _)| k.clone());
        // The victim's `pending` keys stay: its chunks are still in the pacer,
        // and the pump or the pacer's own drop-oldest clears each one. Clearing
        // them here would let the next re-send queue the same chunks again.
        if let Some(key) = victim {
            self.outbound.remove(&key);
        }
    }

    /// Advances the engine at `now`: pumps paced frames onto the wire, drains and
    /// dispatches arrivals (answering control frames itself), and returns the
    /// payloads that completed this tick for the caller to ingest/record.
    ///
    /// The caller replies to a [`PayloadKind::Bundle`] by ingesting it and calling
    /// [`send_reply`](Self::send_reply) with the resulting receipt.
    pub fn tick(&mut self, now: i64) -> Result<Vec<Completed>, TransportError> {
        // 1. Drain the pacer, then push each cleared frame onto the carrier and
        // clear it from the in-flight set (collect first so `self` is not borrowed
        // by the pump closure and mutably below). A send error is a connectivity
        // event, not fatal — the receiver's request-missing pulls it again later.
        let mut outgoing: Vec<(Endpoint, Vec<u8>)> = Vec::new();
        self.sender
            .pump(now, |to, frame| outgoing.push((to, frame)));
        for (to, frame) in outgoing {
            self.forget_in_flight(&to, &frame);
            if let Some(cached) = framing::frame_payload_id(&frame)
                .and_then(|pid| self.outbound.get_mut(&(to.clone(), pid)))
            {
                cached.last_sent_or_considered_at = now;
            }
            let _ = self.transport.send(&to, frame);
        }
        for (to, frame) in self.transport.poll_dropped()? {
            let control = ControlFrame::decode(&frame).is_some()
                || framing::frame_payload_id(&frame).is_some_and(|pid| {
                    self.outbound
                        .get(&(to.clone(), pid))
                        .is_some_and(|c| c.lane == Lane::Control)
                });
            self.sender.refund(frame.len(), control);
            self.forget_unsent(&to, &frame, true);
        }

        // 2. Drain arrivals and dispatch.
        let mut completed = Vec::new();
        for (from, frame) in self.transport.poll_recv()? {
            if let Some(ctrl) = ControlFrame::decode(&frame) {
                self.handle_control(&from, ctrl, now);
                continue;
            }
            // Otherwise a data chunk: feed the reassembler.
            match self.reassembler.accept_from(from.0.as_bytes(), &frame, now) {
                Ok(Some(tagged)) => {
                    if let Some(done) = self.finish_inbound(&from, &frame, tagged) {
                        completed.push(done);
                    }
                }
                Ok(None) => {
                    // `accept` returns None for BOTH "still incomplete" and
                    // "already completed" (a duplicate chunk of a payload we
                    // finished before). Tell them apart by `missing`: Some →
                    // partial, track its source so we can request the rest; None →
                    // already complete, so **re-ack** (our first ack may have been
                    // lost — without this the sender pokes forever and the receiver
                    // never re-acks).
                    if let Some(pid) = framing::frame_payload_id(&frame) {
                        match self.reassembler.missing(&pid) {
                            Some(_) => {
                                // Bound the receiver-side map: ignore a new partial
                                // once we are already tracking a carrier's worth.
                                if self.inbound.len() < self.config.max_inbound_tracked
                                    || self.inbound.contains_key(&pid)
                                {
                                    self.inbound.entry(pid).or_insert(InboundState {
                                        source: from.clone(),
                                        last_progress_or_request_at: now,
                                        requests_since_progress: 0,
                                        carrier_drops_given_back: 0,
                                        missing_seen: usize::MAX,
                                    });
                                }
                            }
                            None => self.enqueue_ack(&from, pid),
                        }
                    }
                }
                // A malformed/duplicate/over-cap frame is ignored (the carrier's
                // fault; the reassembler already refused it safely).
                Err(_) => {}
            }
        }

        self.request_missing(now);

        // 4. Poke, sender side: re-send the first chunk of any un-acked payload
        // that has gone quiet. This is what rescues a payload whose *only* (or
        // first) chunk was lost — the receiver never saw it, so it cannot request
        // it; the poke makes the receiver aware, after which it drives the rest.
        self.poke_unacked(now);

        self.prune_outbound(now);

        Ok(completed)
    }

    /// The transport this syncer drives (for status/inspection).
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Consumes the syncer and returns its transport (to shut it down cleanly).
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Frames still queued in the pacer across all classes.
    pub fn queued(&self) -> usize {
        self.sender.queued()
    }

    /// In-flight inbound payloads not yet reassembled.
    pub fn inbound_inflight(&self) -> usize {
        self.inbound.len()
    }

    /// Outbound payloads still cached for retransmit (un-acked).
    pub fn outbound_cached(&self) -> usize {
        self.outbound.len()
    }

    fn handle_control(&mut self, from: &Endpoint, ctrl: ControlFrame, now: i64) {
        match ctrl {
            ControlFrame::Ack { payload_id } => {
                self.outbound.remove(&(from.clone(), payload_id));
                // Also drop any still-pending chunks of the acked payload.
                self.pending
                    .retain(|(ep, pid, _)| !(ep == from && *pid == payload_id));
            }
            ControlFrame::RequestMissing {
                payload_id,
                missing,
            } => {
                // Clone the requested chunks out first (immutable borrow), then
                // enqueue them deduped (mutable borrow). A request is proof the
                // peer is alive, so it refreshes the TTL anchor.
                let resend: Option<(Lane, Vec<Vec<u8>>)> =
                    self.outbound.get_mut(&(from.clone(), payload_id)).map(|c| {
                        c.last_activity_at = now;
                        c.pokes = 0;
                        (
                            c.lane,
                            missing
                                .iter()
                                .filter_map(|&i| c.chunks.get(i as usize).cloned())
                                .collect(),
                        )
                    });
                if let Some((lane, chunks)) = resend {
                    for chunk in chunks {
                        // Deduped: a chunk still queued from a prior request is not
                        // re-added, so a fast re-requester cannot flood the pacer.
                        let _ = self.enqueue_chunk(lane, from, chunk);
                    }
                }
            }
        }
    }

    fn enqueue_ack(&mut self, to: &Endpoint, payload_id: [u8; 32]) {
        self.enqueue_control_frame(to, ControlFrame::Ack { payload_id });
    }

    /// A payload finished reassembling: strip its kind tag, ack the sender, and
    /// return it for the caller. `frame` is any one of its chunks (for the id).
    fn finish_inbound(
        &mut self,
        from: &Endpoint,
        frame: &[u8],
        tagged: Vec<u8>,
    ) -> Option<Completed> {
        if let Some(pid) = framing::frame_payload_id(frame) {
            self.inbound.remove(&pid);
            self.enqueue_ack(from, pid);
        }
        let (tag, body) = tagged.split_first()?;
        let kind = PayloadKind::from_tag(*tag)?;
        Some(Completed {
            source: from.clone(),
            kind,
            bytes: body.to_vec(),
        })
    }

    /// The most chunk indexes that fit one request-missing frame on this carrier —
    /// header is `RRNC`(4)+ver(1)+type(1)+id(32)+count(2) = 40 bytes, then 2 per
    /// index. A request never exceeds the frame budget (or it would be refused and
    /// the payload would stall); the rest are covered by the next interval.
    fn max_missing_per_request(&self) -> usize {
        self.max_frame_bytes.saturating_sub(40) / 2
    }

    fn request_missing(&mut self, now: i64) {
        // Prune first, so an expired partial is untracked below, never requested.
        self.reassembler.prune(now);
        let cap = self.max_missing_per_request().max(1);
        let interval = self.config.resend_interval_secs;
        // Collect the requests first (immutable borrow of the reassembler), then
        // enqueue (mutable borrow of the sender). Also drop inbound entries whose
        // payload the reassembler no longer tracks (completed or evicted).
        let mut requests: Vec<(Endpoint, [u8; 32], Vec<u16>)> = Vec::new();
        let mut done: Vec<[u8; 32]> = Vec::new();
        for (pid, state) in self.inbound.iter_mut() {
            let mut missing = match self.reassembler.missing(pid) {
                Some(missing) if !missing.is_empty() => missing,
                _ => {
                    done.push(*pid);
                    continue;
                }
            };
            state.restart_wait_on_progress(missing.len(), now);
            let due = now.saturating_sub(state.last_progress_or_request_at)
                >= backoff_secs(interval, state.requests_since_progress);
            if state.requests_since_progress >= MAX_REQUESTS_PER_PAYLOAD
                || !due
                || self
                    .pending_control
                    .contains(&(state.source.clone(), ControlKey::RequestMissing(*pid)))
            {
                continue;
            }
            state.last_progress_or_request_at = now;
            state.requests_since_progress += 1;
            missing.truncate(cap);
            requests.push((state.source.clone(), *pid, missing));
        }
        for pid in done {
            self.inbound.remove(&pid);
        }
        for (to, payload_id, missing) in requests {
            self.enqueue_control_frame(
                &to,
                ControlFrame::RequestMissing {
                    payload_id,
                    missing,
                },
            );
        }
    }

    fn poke_due(&self, c: &CachedSend, now: i64) -> bool {
        now.saturating_sub(c.last_sent_or_considered_at)
            >= backoff_secs(self.config.resend_interval_secs, c.pokes)
    }

    fn poke_unacked(&mut self, now: i64) {
        let due: Vec<(Endpoint, [u8; 32])> = self
            .outbound
            .iter()
            .filter(|(_, c)| !(c.lane == Lane::Control && c.pokes >= MAX_REPLY_POKES))
            .filter(|(_, c)| self.poke_due(c, now))
            .map(|(k, _)| k.clone())
            .collect();
        for (to, pid) in due {
            // Skip if any chunk of this payload is still queued to send.
            let queued = self.pending.iter().any(|(ep, p, _)| ep == &to && *p == pid);
            let poke = self
                .outbound
                .get(&(to.clone(), pid))
                .and_then(|c| c.chunks.first().cloned().map(|ch| (c.lane, ch)));
            let mut poked = false;
            if !queued {
                if let Some((lane, chunk)) = poke {
                    poked = self.enqueue_chunk(lane, &to, chunk);
                }
            }
            if let Some(c) = self.outbound.get_mut(&(to, pid)) {
                c.last_sent_or_considered_at = now;
                if poked {
                    c.pokes = c.pokes.saturating_add(1);
                }
            }
        }
    }

    /// Drops cached payloads whose peer has gone silent past the TTL (measured from
    /// the last peer activity, never from our own pokes) — so a payload to a peer
    /// that will never ack is eventually abandoned, and the cache stays bounded.
    fn prune_outbound(&mut self, now: i64) {
        let stale: Vec<(Endpoint, [u8; 32])> = self
            .outbound
            .iter()
            .filter(|(_, c)| {
                let quiet = now.saturating_sub(c.last_activity_at);
                match c.lane {
                    Lane::Paced(_) => quiet > self.config.cache_ttl_secs,
                    Lane::Control => {
                        quiet > REPLY_CACHE_TTL_SECS
                            || (c.pokes >= MAX_REPLY_POKES && self.poke_due(c, now))
                    }
                }
            })
            .map(|(k, _)| k.clone())
            .collect();
        for key in stale {
            self.outbound.remove(&key);
            self.pending
                .retain(|(ep, pid, _)| !(ep == &key.0 && *pid == key.1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dcbor::CBOR;
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::signed::SignedPayload;
    use rrn_identity::address::Address;
    use rrn_protocol::bundle::{Bundle, EntryEnvelope};
    use rrn_protocol::outbox::OutboxEntry;
    use rrn_protocol::transport::mock::{
        FaultConfig, FaultTransport, LoopbackNet, LoopbackTransport,
    };
    use rrn_protocol::transport::TransportProfile;
    use std::sync::Mutex;

    use crate::config::LoraSection;

    #[derive(Clone)]
    struct Rec {
        n: u64,
    }
    impl From<Rec> for CBOR {
        fn from(r: Rec) -> Self {
            let mut m = dcbor::Map::new();
            m.insert("kind", "rrn.test.record");
            m.insert("n", r.n);
            m.into()
        }
    }

    /// A real signed bundle of `len` chained entries, tagged distinct by `salt`.
    fn bundle(len: u64, salt: u64) -> Bundle {
        let device = Keypair::generate();
        let author = Address::from_public_key(device.public_key());
        let mut prev = rrn_crypto::hash::Hash::from_bytes([0u8; 32]);
        let mut envs = Vec::new();
        for pos in 0..len {
            let rec = SignedPayload::sign(
                Rec {
                    n: pos + salt * 1000,
                },
                &device,
            );
            let entry = OutboxEntry::wrapping(author, pos, prev, &rec, 1_700_000_000 + pos as i64);
            prev = entry.entry_hash();
            envs.push(EntryEnvelope::from_signed(&SignedPayload::sign(
                entry, &device,
            )));
        }
        Bundle::new(envs, 1_700_000_000 + salt as i64)
    }

    /// Two syncers on one lossy net, and the endpoints addressing each other.
    fn pair(
        max_frame_bytes: usize,
        budget: AirtimeBudget,
        drop_prob: f64,
        now: i64,
    ) -> (
        DtnSyncer<FaultTransport<rrn_protocol::transport::mock::LoopbackTransport>>,
        DtnSyncer<FaultTransport<rrn_protocol::transport::mock::LoopbackTransport>>,
        Endpoint,
        Endpoint,
    ) {
        let net = LoopbackNet::new(max_frame_bytes);
        let fault = FaultConfig {
            drop_prob,
            dup_prob: 0.0,
            corrupt_prob: 0.0,
            reorder_window: 0,
            seed: 0xD7A1_7357,
        };
        let cfg = SyncConfig {
            resend_interval_secs: 20,
            ..SyncConfig::default()
        };
        let a = DtnSyncer::new(
            FaultTransport::new(net.endpoint("a"), fault),
            budget,
            cfg,
            now,
        );
        let b = DtnSyncer::new(
            FaultTransport::new(net.endpoint("b"), fault),
            budget,
            cfg,
            now,
        );
        (a, b, Endpoint::new("a"), Endpoint::new("b"))
    }

    #[test]
    fn signed_bundles_survive_a_lossy_constrained_channel_economic_first() {
        // ~120-byte frames, 2 B/s sustained (the design's punishing LoRa figure),
        // 10% loss. Small bundles so the run converges in simulated minutes.
        let budget = AirtimeBudget {
            sustained_bytes_per_sec: 2.0,
            burst_bytes: 300,
        };
        let (mut a, mut b, _ep_a, ep_b) = pair(120, budget, 0.10, 0);

        let econ = bundle(2, 1);
        let bulk = bundle(2, 2);
        let econ_bytes = econ.encode();
        let bulk_bytes = bulk.encode();

        // A sends both; the economic one is paced ahead of the bulk one regardless
        // of the order enqueued (bulk first, to prove priority beats arrival).
        assert!(a.send(&ep_b, PayloadKind::Bundle, &bulk_bytes, Priority::Bulk, 0));
        assert!(a.send(
            &ep_b,
            PayloadKind::Bundle,
            &econ_bytes,
            Priority::Economic,
            0
        ));

        let mut b_completed_order: Vec<Vec<u8>> = Vec::new();
        let mut a_receipts: Vec<Vec<u8>> = Vec::new();

        // Drive simulated time, one tick per second.
        for now in 1..=8000 {
            // A pumps/receives; any receipts it gets are recorded.
            for c in a.tick(now).unwrap() {
                if c.kind == PayloadKind::Receipt {
                    a_receipts.push(c.bytes);
                }
            }
            // B pumps/receives; a completed bundle is "ingested" into a tiny
            // receipt (blake3 of the bundle bytes) and sent back economic-priority.
            for c in b.tick(now).unwrap() {
                if c.kind == PayloadKind::Bundle {
                    b_completed_order.push(c.bytes.clone());
                    let receipt = rrn_crypto::hash::Hash::of(&c.bytes).to_bytes().to_vec();
                    b.send(
                        &c.source,
                        PayloadKind::Receipt,
                        &receipt,
                        Priority::Economic,
                        now,
                    );
                }
            }
            if b_completed_order.len() == 2 && a_receipts.len() == 2 {
                break;
            }
        }

        // Both bundles arrived, byte-identical, and re-decode as the same bundles.
        assert_eq!(
            b_completed_order.len(),
            2,
            "both bundles must complete in time"
        );
        assert!(b_completed_order.contains(&econ_bytes));
        assert!(b_completed_order.contains(&bulk_bytes));
        for got in &b_completed_order {
            Bundle::decode(got).expect("received bytes decode as a Bundle");
        }
        // Economic before bulk, despite bulk being enqueued first.
        assert_eq!(
            b_completed_order[0], econ_bytes,
            "the economic bundle must complete before the bulk one"
        );
        // Both receipts made the return trip.
        assert_eq!(a_receipts.len(), 2, "both delivery receipts must return");
        assert!(a_receipts.contains(&rrn_crypto::hash::Hash::of(&econ_bytes).to_bytes().to_vec()));
        assert!(a_receipts.contains(&rrn_crypto::hash::Hash::of(&bulk_bytes).to_bytes().to_vec()));
    }

    #[test]
    fn converges_and_releases_caches_under_heavy_loss() {
        // 50% loss stresses every reliability path: retransmit, the sender poke
        // (lost first chunk), and re-ack (lost ack). Both sides must complete AND
        // free their caches (a lost ack must not wedge the sender forever).
        let budget = AirtimeBudget {
            sustained_bytes_per_sec: 5.0,
            burst_bytes: 400,
        };
        let (mut a, mut b, _ep_a, ep_b) = pair(120, budget, 0.50, 0);
        let payload = bundle(2, 7).encode();
        assert!(a.send(&ep_b, PayloadKind::Bundle, &payload, Priority::Economic, 0));

        let mut got = None;
        let mut a_acked = false;
        for now in 1..=20000 {
            if got.is_none() && now % LoraSection::default().push_rescan_secs == 0 {
                assert!(a.send(
                    &ep_b,
                    PayloadKind::Bundle,
                    &payload,
                    Priority::Economic,
                    now
                ));
            }
            for c in a.tick(now).unwrap() {
                let _ = c;
            }
            for c in b.tick(now).unwrap() {
                if c.kind == PayloadKind::Bundle {
                    got = Some(c.bytes.clone());
                }
            }
            // Success = delivered, and A's cache released by B's ack (even across
            // lost acks, which the re-ack path recovers).
            if got.is_some() && a.outbound_cached() == 0 {
                a_acked = true;
                break;
            }
        }
        assert_eq!(
            got.as_deref(),
            Some(payload.as_slice()),
            "delivered under 50% loss"
        );
        assert!(
            a_acked,
            "sender cache released after ack (re-ack recovers a lost ack)"
        );
        assert_eq!(
            b.inbound_inflight(),
            0,
            "receiver stops tracking a completed payload"
        );
    }

    #[test]
    fn a_cache_to_a_gone_peer_is_abandoned_after_ttl() {
        // A sends to a peer that never responds; the cache must not poke forever —
        // it is pruned once the TTL elapses since the last (nonexistent) activity.
        let budget = AirtimeBudget {
            sustained_bytes_per_sec: 100.0,
            burst_bytes: 500,
        };
        let net = LoopbackNet::new(200);
        let cfg = SyncConfig {
            resend_interval_secs: 5,
            cache_ttl_secs: 100,
            ..SyncConfig::default()
        };
        let mut a = DtnSyncer::new(
            FaultTransport::new(net.endpoint("a"), FaultConfig::none(1)),
            budget,
            cfg,
            0,
        );
        assert!(a.send(
            &Endpoint::new("gone"),
            PayloadKind::Bundle,
            b"hello",
            Priority::Bulk,
            0
        ));
        assert_eq!(a.outbound_cached(), 1);
        // Tick well past the TTL; no peer ever acks or requests.
        for now in 1..=200 {
            a.tick(now).unwrap();
        }
        assert_eq!(
            a.outbound_cached(),
            0,
            "cache to a gone peer is abandoned after TTL"
        );
    }

    struct QueuedTransport {
        air: LoopbackTransport,
        queue: Mutex<std::collections::VecDeque<(Endpoint, Vec<u8>)>>,
        chunks_taken: Mutex<usize>,
        requests_taken: Mutex<usize>,
    }

    impl QueuedTransport {
        fn put_one_on_air(&self) {
            if let Some((to, frame)) = self.queue.lock().unwrap().pop_front() {
                self.air.send(&to, frame).unwrap();
            }
        }
    }

    impl FrameTransport for QueuedTransport {
        fn profile(&self) -> TransportProfile {
            self.air.profile()
        }
        fn send(&self, to: &Endpoint, frame: Vec<u8>) -> Result<(), TransportError> {
            if framing::frame_ids(&frame).is_some() {
                *self.chunks_taken.lock().unwrap() += 1;
            }
            if matches!(
                ControlFrame::decode(&frame),
                Some(ControlFrame::RequestMissing { .. })
            ) {
                *self.requests_taken.lock().unwrap() += 1;
            }
            self.queue.lock().unwrap().push_back((to.clone(), frame));
            Ok(())
        }
        fn poll_recv(&self) -> Result<Vec<(Endpoint, Vec<u8>)>, TransportError> {
            self.air.poll_recv()
        }
    }

    #[test]
    fn chunks_still_queued_in_the_carrier_are_not_sent_again() {
        let net = LoopbackNet::new(480);
        let budget = AirtimeBudget {
            sustained_bytes_per_sec: 1_000.0,
            burst_bytes: 500,
        };
        let station = |name: &str| {
            let carrier = QueuedTransport {
                air: net.endpoint(name),
                queue: Mutex::default(),
                chunks_taken: Mutex::default(),
                requests_taken: Mutex::default(),
            };
            DtnSyncer::new(carrier, budget, SyncConfig::default(), 0)
        };
        let (mut a, mut b) = (station("a"), station("b"));
        let payload = vec![7u8; 2_000];
        assert!(a.send(
            &Endpoint::new("b"),
            PayloadKind::Bundle,
            &payload,
            Priority::Economic,
            0
        ));
        let chunks = framing::chunk(&[&[0x01][..], &payload].concat(), 480)
            .unwrap()
            .len();

        let mut got = None;
        for now in 1..=120 {
            a.tick(now).unwrap();
            got = b.tick(now).unwrap().pop().or(got);
            if now % 4 == 0 {
                a.transport().put_one_on_air();
                b.transport().put_one_on_air();
            }
        }

        assert_eq!(got.map(|c| c.bytes), Some(payload));
        assert_eq!(a.outbound_cached(), 0, "acked");
        assert_eq!(*a.transport().chunks_taken.lock().unwrap(), chunks);
    }

    #[test]
    fn a_slow_radio_is_not_asked_for_chunks_it_has_had_no_time_to_send() {
        let net = LoopbackNet::new(480);
        // The default pace at SF12: a full frame every 84 s.
        let budget = AirtimeBudget {
            sustained_bytes_per_sec: 5.7,
            burst_bytes: 500,
        };
        let station = |name: &str| {
            let carrier = QueuedTransport {
                air: net.endpoint(name),
                queue: Mutex::default(),
                chunks_taken: Mutex::default(),
                requests_taken: Mutex::default(),
            };
            DtnSyncer::new(carrier, budget, SyncConfig::default(), 0)
        };
        let (mut a, mut b) = (station("a"), station("b"));
        assert!(a.send(
            &Endpoint::new("b"),
            PayloadKind::Bundle,
            &[7u8; 2_000],
            Priority::Economic,
            0
        ));

        let mut got = false;
        for now in 1..=600 {
            a.tick(now).unwrap();
            got |= !b.tick(now).unwrap().is_empty();
            a.transport().put_one_on_air();
            b.transport().put_one_on_air();
        }

        assert!(got);
        assert_eq!(*b.transport().requests_taken.lock().unwrap(), 0);
        assert_eq!(*a.transport().chunks_taken.lock().unwrap(), 5);
    }

    #[test]
    fn a_payload_is_not_poked_until_its_last_chunk_has_been_quiet() {
        let net = LoopbackNet::new(480);
        let budget = AirtimeBudget {
            sustained_bytes_per_sec: 20.0,
            burst_bytes: 500,
        };
        let mut a = DtnSyncer::new(net.endpoint("a"), budget, SyncConfig::default(), 0);
        let gone = net.endpoint("gone");
        assert!(a.send(
            &Endpoint::new("gone"),
            PayloadKind::Bundle,
            &[7u8; 2_000],
            Priority::Economic,
            0
        ));

        let mut arrived = Vec::new();
        for now in 1..=300 {
            a.tick(now).unwrap();
            for (_, frame) in gone.poll_recv().unwrap() {
                arrived.push((now, framing::frame_ids(&frame).unwrap().1));
            }
        }

        let [(last, _), (poke, _)] = arrived[4..6] else {
            panic!("no poke: {arrived:?}");
        };
        assert!(
            poke - last >= 48,
            "two full frames at this pace take 48 s: {arrived:?}"
        );
    }

    #[test]
    fn control_frame_roundtrips() {
        let req = ControlFrame::RequestMissing {
            payload_id: [7u8; 32],
            missing: vec![0, 3, 9, 65535],
        };
        assert_eq!(ControlFrame::decode(&req.encode()), Some(req));
        let ack = ControlFrame::Ack {
            payload_id: [9u8; 32],
        };
        assert_eq!(ControlFrame::decode(&ack.encode()), Some(ack));
        // Not a control frame: the framing magic, and junk.
        assert_eq!(ControlFrame::decode(b"RRNF...."), None);
        assert_eq!(ControlFrame::decode(b"x"), None);
    }

    #[test]
    fn payload_kind_tags() {
        for k in [PayloadKind::Bundle, PayloadKind::Receipt] {
            assert_eq!(PayloadKind::from_tag(k.tag()), Some(k));
        }
        assert_eq!(PayloadKind::from_tag(0xFF), None);
    }

    fn scarce_lora() -> LoraSection {
        LoraSection {
            raw_bytes_per_sec: Some(250.0),
            duty_cycle_percent: Some(1.0),
            ..LoraSection::default()
        }
    }

    fn lora_station(cfg: SyncConfig) -> (DtnSyncer<LoopbackTransport>, LoopbackNet) {
        let lora = scarce_lora();
        let net = LoopbackNet::new(lora.frame_bytes);
        let station = DtnSyncer::new(net.endpoint("station"), lora.budget(), cfg, 0);
        (station, net)
    }

    fn chunks_of_20kb(n: u8) -> Vec<Vec<u8>> {
        framing::chunk(&[n; 20_000], scarce_lora().frame_bytes).unwrap()
    }

    fn requests_received(at: &LoopbackTransport) -> usize {
        at.poll_recv()
            .unwrap()
            .into_iter()
            .filter(|(_, f)| {
                matches!(
                    ControlFrame::decode(f),
                    Some(ControlFrame::RequestMissing { .. })
                )
            })
            .count()
    }

    #[test]
    fn forged_partials_do_not_starve_a_governance_send() {
        let (mut station, net) = lora_station(SyncConfig::default());
        let mut peer = DtnSyncer::new(
            net.endpoint("peer"),
            scarce_lora().budget(),
            SyncConfig::default(),
            0,
        );
        let evil = net.endpoint("evil");
        for n in 0..32 {
            evil.send(&Endpoint::new("station"), chunks_of_20kb(n).swap_remove(0))
                .unwrap();
        }
        let ballot = vec![0x6b; 1_000];
        assert!(station.send(
            &Endpoint::new("peer"),
            PayloadKind::Bundle,
            &ballot,
            Priority::Governance,
            0
        ));

        let mut completed_at = None;
        for now in 1..=3_600 {
            station.tick(now).unwrap();
            for c in peer.tick(now).unwrap() {
                if c.bytes == ballot {
                    completed_at.get_or_insert(now);
                }
            }
        }
        let at = completed_at.expect("the governance bundle never reached the peer");
        assert!(at <= 1_200, "the governance bundle completed only at {at}s");
    }

    #[test]
    fn a_stalled_partial_is_requested_at_most_the_cap() {
        let (mut station, net) = lora_station(SyncConfig {
            reassembler: ReassemblerConfig::default(),
            ..SyncConfig::default()
        });
        let evil = net.endpoint("evil");
        let to_station = Endpoint::new("station");
        let chunks = chunks_of_20kb(7);
        evil.send(&to_station, chunks[0].clone()).unwrap();

        let day = 24 * 60 * 60;
        let mut requests = 0;
        let mut last_request_at = 0;
        for now in 1..=day {
            if now == day / 2 {
                evil.send(&to_station, chunks[0].clone()).unwrap();
            }
            station.tick(now).unwrap();
            let arrived = requests_received(&evil);
            if arrived > 0 {
                requests += arrived;
                last_request_at = now;
            }
        }
        assert_eq!(
            requests, MAX_REQUESTS_PER_PAYLOAD as usize,
            "a day without progress, a duplicate chunk included, earns only the cap"
        );
        assert!(
            last_request_at > 3_600,
            "the requests back off; the last went out at {last_request_at}s"
        );

        evil.send(&to_station, chunks[1].clone()).unwrap();
        let mut after_progress = 0;
        for now in day + 1..=day + 600 {
            station.tick(now).unwrap();
            after_progress += requests_received(&evil);
        }
        assert!(after_progress > 0, "a new chunk re-arms the requests");
    }

    #[test]
    fn live_partials_expire_after_the_live_ttl() {
        let (mut station, net) = lora_station(SyncConfig::default());
        let evil = net.endpoint("evil");
        evil.send(&Endpoint::new("station"), chunks_of_20kb(3).swap_remove(0))
            .unwrap();
        station.tick(0).unwrap();
        station.tick(LIVE_PARTIAL_TTL_SECS - 1).unwrap();
        assert_eq!(station.inbound_inflight(), 1);

        station.tick(LIVE_PARTIAL_TTL_SECS + 1).unwrap();
        assert_eq!(station.inbound_inflight(), 0);
        let _ = evil.poll_recv().unwrap();
        for now in LIVE_PARTIAL_TTL_SECS + 2..=LIVE_PARTIAL_TTL_SECS + 3_600 {
            station.tick(now).unwrap();
        }
        assert_eq!(
            requests_received(&evil),
            0,
            "an expired partial is never asked for"
        );
    }

    #[test]
    fn reply_cache_is_capped_per_peer_and_short_lived() {
        let net = LoopbackNet::new(480);
        let budget = AirtimeBudget {
            sustained_bytes_per_sec: 100_000.0,
            burst_bytes: 500,
        };
        let cfg = SyncConfig {
            resend_interval_secs: 5,
            ..SyncConfig::default()
        };
        let mut station = DtnSyncer::new(net.endpoint("station"), budget, cfg, 0);
        let push = Endpoint::new("pushee");
        assert!(station.send(&push, PayloadKind::Bundle, b"push", Priority::Economic, 0));

        let lonely = Endpoint::new("lonely");
        for n in 0..40u32 {
            assert!(station.send_reply(&lonely, PayloadKind::Receipt, &n.to_be_bytes(), 0));
        }
        assert_eq!(station.outbound_cached(), 1 + MAX_OUTBOUND_PER_PEER);

        let peers: Vec<Endpoint> = (0..300).map(|n| Endpoint::new(format!("p{n}"))).collect();
        for (n, to) in peers.iter().enumerate() {
            assert!(station.send_reply(to, PayloadKind::Receipt, &(n as u32).to_be_bytes(), 0));
        }
        assert_eq!(station.outbound_cached(), MAX_OUTBOUND_CACHED);

        let inboxes: Vec<(Endpoint, LoopbackTransport)> = peers
            .iter()
            .chain([&lonely])
            .map(|ep| (ep.clone(), net.endpoint(ep.0.clone())))
            .collect();
        let mut sends: HashMap<(Endpoint, [u8; 32]), usize> = HashMap::new();
        for now in 1..=REPLY_CACHE_TTL_SECS + 1 {
            station.tick(now).unwrap();
            for (ep, inbox) in &inboxes {
                for (_, frame) in inbox.poll_recv().unwrap() {
                    let pid = framing::frame_payload_id(&frame).unwrap();
                    *sends.entry((ep.clone(), pid)).or_default() += 1;
                }
            }
        }
        let most = sends.values().copied().max().unwrap();
        assert!(
            most <= 1 + MAX_REPLY_POKES as usize,
            "a reply was sent {most} times"
        );
        assert!(most >= MAX_REPLY_POKES as usize, "replies are poked");
        assert_eq!(
            station.outbound_cached(),
            1,
            "every reply is gone; the paced push keeps its 24 h cache"
        );

        let mut station =
            DtnSyncer::new(net.endpoint("station2"), budget, SyncConfig::default(), 0);
        assert!(station.send_reply(&lonely, PayloadKind::Receipt, b"late", 0));
        station.tick(REPLY_CACHE_TTL_SECS).unwrap();
        assert_eq!(station.outbound_cached(), 1);
        station.tick(REPLY_CACHE_TTL_SECS + 1).unwrap();
        assert_eq!(station.outbound_cached(), 0);
    }

    fn requests_to_an_honest_partial(
        cfg: SyncConfig,
        mut flood: impl FnMut(i64, &mut DtnSyncer<LoopbackTransport>, &LoopbackTransport),
    ) -> (usize, usize) {
        let (mut station, net) = lora_station(cfg);
        let evil = net.endpoint("evil");
        let honest = net.endpoint("honest");
        let to_station = Endpoint::new("station");
        let chunks = framing::chunk(&[5; 1_200], scarce_lora().frame_bytes).unwrap();
        assert!(chunks.len() >= 3);
        honest.send(&to_station, chunks[0].clone()).unwrap();
        let mut during = 0;
        for now in 1..=7_200 {
            flood(now, &mut station, &evil);
            station.tick(now).unwrap();
            during += requests_received(&honest);
        }
        let mut after = 0;
        for now in 7_201..=14_400 {
            station.tick(now).unwrap();
            after += requests_received(&honest);
        }
        (during, after)
    }

    fn one_chunk_payload(n: i64) -> Vec<u8> {
        framing::chunk(&n.to_be_bytes(), scarce_lora().frame_bytes)
            .unwrap()
            .swap_remove(0)
    }

    fn honest_ack_and_receipt_under(
        flood: impl Fn(i64) -> Option<Vec<u8>>,
    ) -> (Option<i64>, Option<i64>) {
        let (mut station, net) = lora_station(SyncConfig::default());
        let lora = scarce_lora();
        let mut honest = DtnSyncer::new(
            net.endpoint("honest"),
            lora.budget(),
            SyncConfig::default(),
            0,
        );
        let evil = net.endpoint("evil");
        let to_station = Endpoint::new("station");
        let bundle = vec![0x42; 1_200];
        let receipt = vec![0x52; 200];
        assert!(honest.send(
            &to_station,
            PayloadKind::Bundle,
            &bundle,
            Priority::Governance,
            0
        ));
        let (mut acked, mut got) = (None, None);
        for now in 1..=12 * 3_600 {
            if let Some(frame) = flood(now) {
                evil.send(&to_station, frame).unwrap();
            }
            let _ = evil.poll_recv();
            if got.is_none() && now % 3_600 == 0 {
                honest.send(
                    &to_station,
                    PayloadKind::Bundle,
                    &bundle,
                    Priority::Governance,
                    now,
                );
            }
            for c in station.tick(now).unwrap() {
                let reply = if c.bytes == bundle {
                    receipt.clone()
                } else {
                    [c.bytes.as_slice(), &[0x99; 136]].concat()
                };
                station.send_reply(&c.source, PayloadKind::Receipt, &reply, now);
            }
            if honest.tick(now).unwrap().iter().any(|c| c.bytes == receipt) {
                got.get_or_insert(now);
            }
            if honest.outbound_cached() == 0 {
                acked.get_or_insert(now);
            }
            if got.is_some() && acked.is_some() {
                break;
            }
        }
        (acked, got)
    }

    fn honest_bundle_completion_under_forged_partials(period: Option<i64>) -> Option<i64> {
        let (mut station, net) = lora_station(SyncConfig::default());
        let mut honest = DtnSyncer::new(
            net.endpoint("honest"),
            scarce_lora().budget(),
            SyncConfig::default(),
            0,
        );
        let evil = net.endpoint("evil");
        let to_station = Endpoint::new("station");
        let bundle = vec![0x42; 1_200];
        assert!(honest.send(
            &to_station,
            PayloadKind::Bundle,
            &bundle,
            Priority::Governance,
            0
        ));
        for now in 1..=3_600 {
            if period.is_some_and(|p| now % p == 0) {
                let three_chunks = now.to_be_bytes().repeat(150);
                let forged = framing::chunk(&three_chunks, scarce_lora().frame_bytes)
                    .unwrap()
                    .swap_remove(0);
                evil.send(&to_station, forged).unwrap();
            }
            let _ = evil.poll_recv();
            if station.tick(now).unwrap().iter().any(|c| c.bytes == bundle) {
                return Some(now);
            }
            honest.tick(now).unwrap();
        }
        None
    }

    #[test]
    fn one_source_forging_partials_does_not_evict_another_sources_partial() {
        let quiet = honest_bundle_completion_under_forged_partials(None).expect("quiet link");
        for period in [1, 5, 6, 10] {
            let at = honest_bundle_completion_under_forged_partials(Some(period));
            let at = at.unwrap_or_else(|| {
                panic!("one forged partial every {period} s kept the bundle from completing")
            });
            assert!(
                at <= quiet + 120,
                "one forged partial every {period} s delayed the bundle from {quiet} s to {at} s"
            );
        }
    }

    fn one_chunk_bundle(n: i64) -> Vec<u8> {
        let mut tagged = vec![PayloadKind::Bundle.tag()];
        tagged.extend_from_slice(&n.to_be_bytes().repeat(8));
        framing::chunk(&tagged, scarce_lora().frame_bytes)
            .unwrap()
            .swap_remove(0)
    }

    fn receipt_after_station_outage(outage_ends: i64) -> Option<i64> {
        let just_before_the_station_completes_the_bundle = 370;
        struct Gate {
            inner: LoopbackTransport,
            down: std::sync::atomic::AtomicBool,
        }
        impl FrameTransport for Gate {
            fn profile(&self) -> TransportProfile {
                self.inner.profile()
            }
            fn send(&self, to: &Endpoint, frame: Vec<u8>) -> Result<(), TransportError> {
                if self.down.load(std::sync::atomic::Ordering::Relaxed) {
                    return Ok(());
                }
                self.inner.send(to, frame)
            }
            fn poll_recv(&self) -> Result<Vec<(Endpoint, Vec<u8>)>, TransportError> {
                self.inner.poll_recv()
            }
        }
        let lora = scarce_lora();
        let net = LoopbackNet::new(lora.frame_bytes);
        let gate = Gate {
            inner: net.endpoint("station"),
            down: std::sync::atomic::AtomicBool::new(false),
        };
        let mut station = DtnSyncer::new(gate, lora.budget(), SyncConfig::default(), 0);
        let mut honest = DtnSyncer::new(
            net.endpoint("honest"),
            lora.budget(),
            SyncConfig::default(),
            0,
        );
        let to_station = Endpoint::new("station");
        let bundle = vec![0x42; 1_200];
        let receipt = vec![0x52; 200];
        assert!(honest.send(
            &to_station,
            PayloadKind::Bundle,
            &bundle,
            Priority::Governance,
            0
        ));
        for now in 1..=24 * 3_600 {
            station.transport().down.store(
                (just_before_the_station_completes_the_bundle..outage_ends).contains(&now),
                std::sync::atomic::Ordering::Relaxed,
            );
            if now % 3_600 == 0 {
                honest.send(
                    &to_station,
                    PayloadKind::Bundle,
                    &bundle,
                    Priority::Governance,
                    now,
                );
            }
            for c in station.tick(now).unwrap() {
                station.send_reply(&c.source, PayloadKind::Receipt, &receipt, now);
            }
            if honest.tick(now).unwrap().iter().any(|c| c.bytes == receipt) {
                return Some(now);
            }
        }
        None
    }

    #[test]
    fn a_receipt_lost_to_an_outage_is_re_obtained_by_re_sending() {
        for outage_ends in [3_670, 7_570, 6 * 3_600] {
            let got = receipt_after_station_outage(outage_ends);
            assert!(
                got.is_some_and(|at| at <= outage_ends + REPLY_CACHE_TTL_SECS + 600),
                "outage until {outage_ends}s: receipt at {got:?}"
            );
        }
    }

    #[test]
    fn a_completed_payload_flood_does_not_starve_a_reply_receipt() {
        let (_, quiet) = honest_ack_and_receipt_under(|_| None);
        let quiet = quiet.expect("unflooded receipt");
        let lora = scarce_lora();
        let one_frame_secs =
            (lora.frame_bytes as f64 / lora.budget().sustained_bytes_per_sec).ceil();
        for flood_every in [1, 5] {
            let (_, flooded) = honest_ack_and_receipt_under(|now| {
                (now % flood_every == 0).then(|| one_chunk_payload(1_000_000 + now))
            });
            assert!(
                flooded.is_some_and(|at| at <= quiet + one_frame_secs as i64),
                "one forged payload every {flood_every}s: receipt at {flooded:?}, unflooded {quiet}s"
            );
        }
    }

    #[test]
    fn a_reply_earning_flood_from_one_peer_does_not_starve_an_honest_peer() {
        let (quiet_ack, quiet) = honest_ack_and_receipt_under(|_| None);
        let (quiet_ack, quiet) = (quiet_ack.unwrap(), quiet.unwrap());
        let lora = scarce_lora();
        let one_frame_secs =
            (lora.frame_bytes as f64 / lora.budget().sustained_bytes_per_sec).ceil() as i64;
        for flood_every in [1, 5] {
            let (acked, got) = honest_ack_and_receipt_under(|now| {
                (now % flood_every == 0).then(|| one_chunk_bundle(now))
            });
            assert!(
                acked.is_some_and(|at| at <= quiet_ack + one_frame_secs)
                    && got.is_some_and(|at| at <= quiet + 2 * one_frame_secs),
                "one reply-earning bundle every {flood_every}s: ack at {acked:?} \
                 (unflooded {quiet_ack}s), receipt at {got:?} (unflooded {quiet}s)"
            );
        }
    }

    #[test]
    fn a_duplicate_chunk_flood_does_not_crowd_out_requests() {
        let (quiet, _) = requests_to_an_honest_partial(SyncConfig::default(), |_, _, _| {});
        let (flooded, _) = requests_to_an_honest_partial(SyncConfig::default(), |_, _, evil| {
            evil.send(&Endpoint::new("station"), one_chunk_payload(0))
                .unwrap();
        });
        assert_eq!(
            flooded, quiet,
            "re-acks of one completed payload queue once, not once per duplicate"
        );
    }

    #[test]
    fn a_completed_payload_flood_does_not_cost_a_partial_its_requests() {
        let (quiet, _) = requests_to_an_honest_partial(SyncConfig::default(), |_, _, _| {});
        let (flooded, _) = requests_to_an_honest_partial(SyncConfig::default(), |now, _, evil| {
            evil.send(&Endpoint::new("station"), one_chunk_payload(now))
                .unwrap();
        });
        assert_eq!(
            flooded, quiet,
            "acks queue behind requests, never in place of them"
        );
    }

    #[test]
    fn requests_dropped_unsent_do_not_count_toward_the_cap() {
        let cfg = SyncConfig {
            queue_caps: QueueCaps {
                control: 4,
                ..QueueCaps::default()
            },
            ..SyncConfig::default()
        };
        let (_, after) = requests_to_an_honest_partial(cfg, |now, station, _| {
            let reply = now.to_be_bytes().repeat(250);
            let sybil = Endpoint::new(format!("evil{now}"));
            station.send_reply(&sybil, PayloadKind::Receipt, &reply, now);
        });
        assert!(
            after > 0,
            "requests the control queue dropped unsent still spent the payload's cap"
        );
    }

    #[test]
    fn re_sending_more_pushes_than_the_peer_cap_does_not_grow_the_queue() {
        let (mut station, _net) = lora_station(SyncConfig::default());
        let silent = Endpoint::new("silent");
        let pushes: Vec<Vec<u8>> = (0..MAX_OUTBOUND_PER_PEER as u8 + 4)
            .map(|n| vec![n; 1_200])
            .collect();
        let mut queued_after_rescan = Vec::new();
        for now in 0..=4 * 3_600 {
            if now % 3_600 == 0 {
                for p in &pushes {
                    assert!(station.send(&silent, PayloadKind::Bundle, p, Priority::Economic, now));
                }
                queued_after_rescan.push(station.queued());
            }
            station.tick(now).unwrap();
        }
        let first = queued_after_rescan[0];
        assert!(
            queued_after_rescan.iter().all(|&q| q <= first),
            "frames queued after each hourly re-send: {queued_after_rescan:?}"
        );
    }

    #[test]
    fn re_ack_floods_do_not_starve_a_governance_send() {
        let (mut station, net) = lora_station(SyncConfig::default());
        let mut peer = DtnSyncer::new(
            net.endpoint("peer"),
            scarce_lora().budget(),
            SyncConfig::default(),
            0,
        );
        let evil = net.endpoint("evil");
        let done = framing::chunk(&[9; 10], scarce_lora().frame_bytes)
            .unwrap()
            .swap_remove(0);
        let ballot = vec![0x6b; 1_000];
        assert!(station.send(
            &Endpoint::new("peer"),
            PayloadKind::Bundle,
            &ballot,
            Priority::Governance,
            0
        ));
        let mut completed_at = None;
        for now in 1..=3_600 {
            for _ in 0..4 {
                evil.send(&Endpoint::new("station"), done.clone()).unwrap();
            }
            station.tick(now).unwrap();
            for c in peer.tick(now).unwrap() {
                if c.bytes == ballot {
                    completed_at.get_or_insert(now);
                }
            }
        }
        let at = completed_at.expect("the governance bundle never reached the peer");
        assert!(at <= 1_200, "the governance bundle completed only at {at}s");
    }

    struct DropsGhost {
        inner: LoopbackTransport,
        dropped: Mutex<Vec<(Endpoint, Vec<u8>)>>,
        requests_dropped: Mutex<usize>,
    }

    impl FrameTransport for DropsGhost {
        fn profile(&self) -> TransportProfile {
            self.inner.profile()
        }
        fn send(&self, to: &Endpoint, frame: Vec<u8>) -> Result<(), TransportError> {
            if to.0 == "ghost" {
                if let Some(ControlFrame::RequestMissing { .. }) = ControlFrame::decode(&frame) {
                    *self.requests_dropped.lock().unwrap() += 1;
                }
                self.dropped.lock().unwrap().push((to.clone(), frame));
                return Ok(());
            }
            self.inner.send(to, frame)
        }
        fn poll_recv(&self) -> Result<Vec<(Endpoint, Vec<u8>)>, TransportError> {
            self.inner.poll_recv()
        }
        fn poll_dropped(&self) -> Result<Vec<(Endpoint, Vec<u8>)>, TransportError> {
            Ok(std::mem::take(&mut *self.dropped.lock().unwrap()))
        }
    }

    #[test]
    fn an_adapter_drop_notice_refunds_the_budget() {
        fn first_arrival_at_peer(ghost_traffic: bool) -> i64 {
            let lora = scarce_lora();
            let net = LoopbackNet::new(lora.frame_bytes);
            let transport = DropsGhost {
                inner: net.endpoint("station"),
                dropped: Mutex::new(Vec::new()),
                requests_dropped: Mutex::new(0),
            };
            let mut station = DtnSyncer::new(transport, lora.budget(), SyncConfig::default(), 0);
            let ghost = Endpoint::new("ghost");
            if ghost_traffic {
                assert!(station.send(
                    &ghost,
                    PayloadKind::Bundle,
                    &[1; 200],
                    Priority::Economic,
                    0
                ));
                assert!(station.send_reply(&ghost, PayloadKind::Receipt, &[2; 100], 0));
            }
            station.tick(1).unwrap();
            assert!(station.send(
                &Endpoint::new("peer"),
                PayloadKind::Bundle,
                &[3; 400],
                Priority::Economic,
                1
            ));
            let peer = net.endpoint("peer");
            for now in 2..=3_600 {
                station.tick(now).unwrap();
                if !peer.poll_recv().unwrap().is_empty() {
                    return now;
                }
            }
            panic!("nothing reached the peer");
        }
        let unhindered = first_arrival_at_peer(false);
        let after_drops = first_arrival_at_peer(true);
        assert!(
            after_drops <= unhindered,
            "dropped ghost frames delayed the peer from {unhindered}s to {after_drops}s"
        );
    }

    #[test]
    fn requests_the_carrier_keeps_dropping_stop_at_the_give_back_cap() {
        let lora = scarce_lora();
        let net = LoopbackNet::new(lora.frame_bytes);
        let transport = DropsGhost {
            inner: net.endpoint("station"),
            dropped: Mutex::new(Vec::new()),
            requests_dropped: Mutex::new(0),
        };
        let mut station = DtnSyncer::new(transport, lora.budget(), SyncConfig::default(), 0);
        let ghost = net.endpoint("ghost");
        ghost
            .send(&Endpoint::new("station"), chunks_of_20kb(9)[0].clone())
            .unwrap();
        for now in 1..=LIVE_PARTIAL_TTL_SECS {
            station.tick(now).unwrap();
        }
        let requests = *station.transport().requests_dropped.lock().unwrap();
        let cap = 2 * MAX_REQUESTS_PER_PAYLOAD as usize;
        assert!(
            requests > MAX_REQUESTS_PER_PAYLOAD as usize && requests <= cap,
            "{requests} requests went to a source whose every request was dropped (expected {}..={cap})",
            MAX_REQUESTS_PER_PAYLOAD + 1
        );
    }
}
