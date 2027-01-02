//! Authenticated request-channel acceptance: a real station, the real
//! HTTP `/rpc` endpoint, real sealing and signing.
//!
//! Drives a paired mobile's happy path — seal + sign a request, POST it, open
//! and verify the sealed reply — then the rejections a station must get right:
//! an unpaired signer, a replayed nonce, a stale timestamp, and a request
//! addressed to a different station key. The mobile side here uses the same Rust
//! `sealed` / `rpc_envelope` code the FFI exposes; true cross-implementation
//! agreement is proven by the on-device run.

use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::AsyncBufReadExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UnixStream};

use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_identity::address::Address;
use rrn_identity::attestation::Attestation;
use rrn_identity::sealed::{self, TRANSPORT_CONTEXT};
use rrn_identity::vouch::{VouchBody, VouchKind};
use rrn_ledger::transaction::{
    SignedConfirmation, SignedProposal, TransactionConfirmation, TransactionProposal,
};
use rrn_marketplace::listing::{
    Availability, AvailabilityStatus, Listing, Pricing, PricingModel, Requirements, SignedListing,
    Surface,
};
use rrn_station::channel_client::{ChannelClient, ChannelClientError, SentRequest};
use rrn_station::core::hex;
use rrn_station::rpc::INVALID_PARAMS;
use rrn_station::rpc_envelope::{
    frame_signed_record, frame_signed_request, request_hash, request_payload_bytes,
    RequestEnvelope, ResponseEnvelope, ENVELOPE_V2,
};
use rrn_station::station::{Station, StationParams};
use rrn_station::Clock;

use rrn_crypto::serialize::to_canonical_bytes;

const PASSPHRASE: &str = "rpc-channel-test";

fn write_config(dir: &Path) {
    let text = "[peers]\nlist = []\n\n[network]\nlisten = \"127.0.0.1:0\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\nsubscribe_hold_secs = 2\n\n\
         [timers]\nsweep_interval_secs = 60\ngossip_interval_secs = 60\n";
    std::fs::write(dir.join("config.toml"), text).unwrap();
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn http_post_on(port: u16, path: &str, content_type: &str, body: &[u8]) -> (u16, Vec<u8>) {
    let addr = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {len}\r\nConnection: close\r\n\r\n",
        len = body.len(),
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("response in time")
        .unwrap();

    // Split the head from the body on the first CRLFCRLF, keeping the body bytes
    // exactly (the sealed reply is binary).
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("headers/body split");
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = raw[split + 4..].to_vec();
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .expect("status code");
    (status, body)
}

/// Sends one line-delimited JSON RPC over the operator Unix socket.
async fn socket_rpc(socket: &Path, method: &str, params: serde_json::Value) -> serde_json::Value {
    let line = serde_json::json!({ "id": "t", "method": method, "params": params }).to_string();
    let stream = UnixStream::connect(socket).await.unwrap();
    let (read_half, mut write_half) = stream.into_split();
    write_half.write_all(line.as_bytes()).await.unwrap();
    write_half.write_all(b"\n").await.unwrap();
    write_half.flush().await.unwrap();
    let mut reader = BufReader::new(read_half);
    let mut buf = String::new();
    tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut buf))
        .await
        .expect("response in time")
        .unwrap();
    serde_json::from_str(buf.trim_end()).unwrap()
}

/// Pairs `mobile` with the station through the promoted [`ChannelClient`] — the
/// same client the CLI wallet uses (ADR-0028) — then confirms it over the
/// operator socket with the code the client computed. Exercising the module
/// here proves it produces bytes the station's real pairing routes accept and
/// that its pin/signature checks pass against a real station offer.
async fn pair_mobile_on(port: u16, socket: &Path, station_pk: &PublicKey, mobile: &Keypair) {
    let client = ChannelClient::new(format!("127.0.0.1:{port}"), *station_pk);
    let outcome = client
        .pair(mobile, now_secs())
        .await
        .expect("pair accepted and verified against the pin");
    assert_eq!(
        outcome.station_address,
        Address::from_public_key(*station_pk).to_string()
    );
    let addr = Address::from_public_key(mobile.public_key()).to_string();
    let confirmed = socket_rpc(
        socket,
        "pair_confirm",
        serde_json::json!({ "address": addr, "code": outcome.code }),
    )
    .await;
    assert_eq!(confirmed["result"]["address"], addr);
}

/// A sealed request as POSTed, and what its reply must answer. Derefs to the
/// sealed bytes so it can be POSTed directly.
struct SealedReq {
    bytes: Vec<u8>,
    sent: SentRequest,
}

impl std::ops::Deref for SealedReq {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

/// Builds a sealed, signed version-2 request the way the mobile does.
fn sealed_request(
    mobile: &Keypair,
    station_pk: &PublicKey,
    recipient: &PublicKey,
    method: &str,
    params: &str,
    nonce: u64,
    timestamp: i64,
) -> SealedReq {
    let envelope = RequestEnvelope {
        v: ENVELOPE_V2,
        method: method.into(),
        params: params.into(),
        signer: mobile.public_key(),
        recipient: *recipient,
        nonce,
        timestamp,
    };
    seal_envelope(mobile, station_pk, &envelope)
}

fn seal_envelope(
    mobile: &Keypair,
    station_pk: &PublicKey,
    envelope: &RequestEnvelope,
) -> SealedReq {
    let payload = request_payload_bytes(envelope);
    let signature = mobile.sign(&payload);
    let frame = frame_signed_request(&payload, &signature);
    SealedReq {
        bytes: sealed::seal(station_pk, &frame, TRANSPORT_CONTEXT)
            .unwrap()
            .to_bytes(),
        sent: SentRequest {
            nonce: envelope.nonce,
            request_hash: request_hash(&payload),
        },
    }
}

/// Opens and verifies a sealed reply as the answer to `sent`, through the
/// client's own check (station signature under the reply tag, version, nonce,
/// recipient, request hash), returning the decoded response envelope.
fn open_reply(
    mobile: &Keypair,
    station_pk: &PublicKey,
    sealed_reply: &[u8],
    sent: &SentRequest,
) -> ResponseEnvelope {
    ChannelClient::new("", *station_pk)
        .verify_reply(mobile, sealed_reply, sent)
        .expect("the reply answers this request")
}

/// Builds the `submit_proposal` params: a sender-signed proposal, framed as a
/// signed record and hex-encoded — exactly what the mobile produces.
fn proposal_params(
    sender: &Keypair,
    receiver: &Address,
    amount: i64,
    nonce: u64,
    now: i64,
) -> String {
    let proposal = TransactionProposal::new(
        Address::from_public_key(sender.public_key()),
        *receiver,
        amount,
        Some("groceries".into()),
        nonce,
        now,
        now + 3600,
    );
    let signed = SignedProposal::sign(proposal.clone(), sender);
    let frame = frame_signed_record(
        &to_canonical_bytes(proposal),
        &sender.public_key(),
        &signed.signature,
    );
    format!("{{\"signed_proposal\":\"{}\"}}", hex(&frame))
}

/// Builds the `submit_confirmation` params: a receiver-signed confirmation of
/// `tx_id_hex`, framed and hex-encoded.
fn confirmation_params(receiver: &Keypair, tx_id_hex: &str, now: i64) -> String {
    use rrn_crypto::hash::Hash;
    use rrn_ledger::transaction::TransactionId;
    let id_bytes: [u8; 32] = rrn_station::core::unhex(tx_id_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let confirmation = TransactionConfirmation {
        proposal_id: TransactionId(Hash::from_bytes(id_bytes)),
        confirmer: Address::from_public_key(receiver.public_key()),
        confirmed_at: now,
    };
    let signed = SignedConfirmation::sign(confirmation.clone(), receiver);
    let frame = frame_signed_record(
        &to_canonical_bytes(confirmation),
        &receiver.public_key(),
        &signed.signature,
    );
    format!("{{\"signed_confirmation\":\"{}\"}}", hex(&frame))
}

/// Builds the `submit_vouch` params: a voucher-signed vouch attestation for
/// `subject`, framed as a signed record and hex-encoded — what the mobile makes.
fn vouch_params(voucher: &Keypair, subject: &Address, now: i64) -> String {
    let attestation = Attestation {
        kind: VouchKind,
        body: VouchBody {
            community: "rrn-phase0".to_string(),
            statement: "I know this person personally".to_string(),
            reputation_stake_centi: 50,
        },
        subject: *subject,
        issued_at: now,
        expires_at: None,
    };
    let signed = attestation.clone().sign(voucher);
    let frame = frame_signed_record(
        &to_canonical_bytes(attestation),
        &voucher.public_key(),
        &signed.signature,
    );
    format!("{{\"signed_vouch\":\"{}\"}}", hex(&frame))
}

/// The `events` array from a subscribe reply.
fn events_of(reply: &ResponseEnvelope) -> Vec<serde_json::Value> {
    let v: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    v["events"].as_array().cloned().unwrap_or_default()
}

/// The `last_seen_event_id` cursor from a subscribe reply.
fn cursor_of(reply: &ResponseEnvelope) -> u64 {
    let v: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    v["last_seen_event_id"].as_u64().unwrap()
}

/// Whether any event in a subscribe reply has the given `kind`.
fn has_kind(reply: &ResponseEnvelope, kind: &str) -> bool {
    events_of(reply).iter().any(|e| e["kind"] == kind)
}

async fn open_station(dir: &Path) -> Station {
    Station::open(StationParams {
        data_dir: dir.to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_channel_happy_path_and_rejections() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let socket = station.socket_path().to_path_buf();
    let station_pk = *station
        .address()
        .to_string()
        .parse::<Address>()
        .unwrap()
        .public_key();

    let port = mobile_port(&station);
    let mobile = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &mobile).await;
    let mobile_addr = Address::from_public_key(mobile.public_key()).to_string();

    // --- happy path: balance of my own address (nonce 1), through the promoted
    //     ChannelClient — proving its request bytes are what the station accepts
    //     and its reply open/verify matches the raw path used below. ---
    let client = ChannelClient::new(format!("127.0.0.1:{port}"), station_pk);
    let result = client
        .call(
            &mobile,
            "balance",
            &serde_json::json!({ "address": mobile_addr }),
            1,
            now_secs(),
        )
        .await
        .expect("authenticated balance accepted");
    assert_eq!(result["balance_centi"], 0);

    // --- whoami (nonce 2) returns the station's address ---
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "whoami",
        "null",
        2,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    let result: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert_eq!(result["address"], station.address().to_string());

    // --- replay of nonce 2 is rejected ---
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "whoami",
        "null",
        2,
        now_secs(),
    );
    let (status, _) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 401, "replayed nonce rejected");

    // --- a stale timestamp is rejected (fresh nonce, so only the clock fails) ---
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "whoami",
        "null",
        3,
        now_secs() - 3600,
    );
    let (status, _) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 401, "stale timestamp rejected");

    // --- a request addressed to a different station key is rejected (400) ---
    let other = Keypair::generate().public_key();
    let req = sealed_request(
        &mobile,
        &station_pk,
        &other,
        "whoami",
        "null",
        4,
        now_secs(),
    );
    let (status, _) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 400, "wrong recipient rejected");

    // --- an unpaired mobile cannot authenticate ---
    let stranger = Keypair::generate();
    let req = sealed_request(
        &stranger,
        &station_pk,
        &station_pk,
        "whoami",
        "null",
        1,
        now_secs(),
    );
    let (status, _) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 401, "unpaired signer rejected");

    // --- an operator-only method is not reachable over the channel (sealed
    //     error, not a transport rejection) ---
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "list_mobiles",
        "null",
        5,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "authenticated, but the method is gated");
    // A method-error reply is bound to its request like a result is.
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert_eq!(reply.v, ENVELOPE_V2);
    assert!(reply.result.is_none());
    assert_eq!(reply.error.unwrap().code, -32601, "method not found");

    // --- write path: the mobile submits its own signed proposal ---
    // A receiver mobile, also paired so it can later confirm over the channel.
    let receiver = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &receiver).await;
    let receiver_addr = Address::from_public_key(receiver.public_key());
    let now = now_secs();

    // Query-first: the sender asks for its authoritative next ledger nonce before
    // signing. A member that has never proposed gets 0.
    let params = format!("{{\"address\":\"{mobile_addr}\"}}");
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "next_nonce",
        &params,
        6,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    let ledger_nonce = serde_json::from_str::<serde_json::Value>(reply.result.as_deref().unwrap())
        .unwrap()["nonce"]
        .as_u64()
        .unwrap();
    assert_eq!(ledger_nonce, 0, "first proposal is nonce 0");

    // The sender proposes 500 to the receiver with that ledger nonce. Its
    // *transport* nonce continues at 7 — the two are independent.
    let params = proposal_params(&mobile, &receiver_addr, 500, ledger_nonce, now);
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "submit_proposal",
        &params,
        7,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "proposal submitted");
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(reply.error.is_none(), "propose error: {:?}", reply.error);
    let proposed: serde_json::Value =
        serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert_eq!(proposed["state"], "Proposed");
    let tx_id = proposed["tx_id"].as_str().unwrap().to_string();

    // The sender sees it in their transaction view: out, negative, pending.
    let params = format!("{{\"address\":\"{mobile_addr}\"}}");
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "transactions",
        &params,
        8,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    let view: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    let row = &view["transactions"][0];
    assert_eq!(row["id"], tx_id);
    assert_eq!(row["direction"], "out");
    assert_eq!(row["amount_centi"], -500);
    assert_eq!(row["state"], "pending");
    assert_eq!(row["counterparty_address"], receiver_addr.to_string());

    // The receiver confirms it (their own signed confirmation, transport nonce 1).
    let params = confirmation_params(&receiver, &tx_id, now);
    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "submit_confirmation",
        &params,
        1,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "confirmation submitted");
    let reply = open_reply(&receiver, &station_pk, &body, &req.sent);
    assert!(reply.error.is_none(), "confirm error: {:?}", reply.error);

    // The receiver's view now shows it: in, positive, confirmed.
    let params = format!("{{\"address\":\"{}\"}}", receiver_addr);
    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "transactions",
        &params,
        2,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&receiver, &station_pk, &body, &req.sent);
    let view: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    let row = &view["transactions"][0];
    assert_eq!(row["direction"], "in");
    assert_eq!(row["amount_centi"], 500);
    assert_eq!(row["state"], "confirmed");

    // A mobile cannot submit a proposal signed by someone else (submitter binding).
    let stranger = Keypair::generate();
    let params = proposal_params(&stranger, &receiver_addr, 100, 0, now);
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "submit_proposal",
        &params,
        9,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "authenticated");
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(
        reply.error.is_some(),
        "a relayed foreign proposal is refused"
    );

    // --- push events over /subscribe -------------------------------
    // The log now holds a proposal (seq 1) and its confirmation (seq 2).

    // (a) The sender subscribes from the start: it is told its proposal was
    //     confirmed — but never notified of its own proposal.
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "subscribe",
        "{\"last_seen_event_id\":0}",
        10,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/subscribe", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "subscribe with pending events returns at once");
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(
        has_kind(&reply, "confirmation_received"),
        "sender told of confirm"
    );
    assert!(
        !has_kind(&reply, "proposal_received"),
        "sender not told of own proposal"
    );
    let sender_cursor = cursor_of(&reply);

    // (b) The receiver subscribes from the start: it is told a proposal arrived.
    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "subscribe",
        "{\"last_seen_event_id\":0}",
        3,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/subscribe", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&receiver, &station_pk, &body, &req.sent);
    assert!(
        has_kind(&reply, "proposal_received"),
        "receiver told of proposal"
    );

    // (c) Long-poll wakes on a fresh append: the sender parks at the current
    //     tail, the receiver then proposes *to* it, and the parked call returns.
    let parked_req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "subscribe",
        &format!("{{\"last_seen_event_id\":{sender_cursor}}}"),
        11,
        now_secs(),
    );
    let parked_sent = parked_req.sent;
    let parked = tokio::spawn(async move {
        http_post_on(port, "/subscribe", "application/octet-stream", &parked_req).await
    });
    // Give the subscribe time to authenticate and park before the append.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let now = now_secs();
    let params = format!("{{\"address\":\"{}\"}}", receiver_addr);
    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "next_nonce",
        &params,
        4,
        now,
    );
    let (_, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    let reply = open_reply(&receiver, &station_pk, &body, &req.sent);
    let r_nonce = serde_json::from_str::<serde_json::Value>(reply.result.as_deref().unwrap())
        .unwrap()["nonce"]
        .as_u64()
        .unwrap();
    let mobile_pubaddr = Address::from_public_key(mobile.public_key());
    let params = proposal_params(&receiver, &mobile_pubaddr, 250, r_nonce, now);
    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "submit_proposal",
        &params,
        5,
        now,
    );
    let (status, _) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "wake proposal submitted");

    let (status, body) = tokio::time::timeout(Duration::from_secs(10), parked)
        .await
        .expect("parked subscribe returns")
        .unwrap();
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &parked_sent);
    assert!(
        has_kind(&reply, "proposal_received"),
        "parked subscribe woke on the new proposal"
    );
    let sender_cursor2 = cursor_of(&reply);

    // (d) With nothing new appended, the long-poll returns an empty heartbeat
    //     after the (short, test-configured) hold, advancing the cursor.
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "subscribe",
        &format!("{{\"last_seen_event_id\":{sender_cursor2}}}"),
        12,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/subscribe", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(events_of(&reply).is_empty(), "heartbeat carries no events");
    assert!(
        cursor_of(&reply) >= sender_cursor2,
        "heartbeat advances the cursor"
    );

    // --- a paired mobile submits a vouch it signed -----------------
    let params = vouch_params(&mobile, &receiver_addr, now);
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "submit_vouch",
        &params,
        20,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "vouch submitted");
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(reply.error.is_none(), "vouch error: {:?}", reply.error);
    let vouched: serde_json::Value =
        serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    let vouch_id = vouched["vouch_id"].as_str().expect("vouch_id string");
    assert_eq!(vouch_id.len(), 64, "vouch_id is a 32-byte hex hash");

    // A mobile cannot submit a vouch signed by someone else (submitter binding).
    let stranger = Keypair::generate();
    let params = vouch_params(&stranger, &receiver_addr, now);
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "submit_vouch",
        &params,
        21,
        now,
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200, "authenticated");
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(reply.error.is_some(), "a relayed foreign vouch is refused");

    // --- the vouch reaches its subject over /subscribe -------------
    // The subject (the receiver) subscribes from the start and finds a
    // vouch_received event carrying the vouch row — same content address the
    // submit returned, the voucher's address, and no transaction payload.
    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "subscribe",
        "{\"last_seen_event_id\":0}",
        6,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/subscribe", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&receiver, &station_pk, &body, &req.sent);
    assert!(has_kind(&reply, "vouch_received"), "subject told of vouch");
    let vouch_event = events_of(&reply)
        .into_iter()
        .find(|e| e["kind"] == "vouch_received")
        .unwrap();
    assert_eq!(vouch_event["vouch"]["vouch_id"], vouch_id);
    assert_eq!(vouch_event["vouch"]["voucher_address"], mobile_addr);
    assert!(vouch_event["vouch"].get("stake_centi").is_none());
    assert!(
        vouch_event.get("transaction").is_none(),
        "a vouch event carries no transaction row"
    );

    // The voucher is never notified of their own vouch.
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "subscribe",
        &format!("{{\"last_seen_event_id\":{sender_cursor2}}}"),
        22,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/subscribe", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(
        !has_kind(&reply, "vouch_received"),
        "voucher not told of own vouch"
    );

    // --- vouch_counts are member-relative and truthful -------------
    // One vouch was appended (mobile → receiver). The voucher sees given=1,
    // received=0; the subject sees given=0, received=1. Each reads its OWN
    // counts (the member is the authenticated signer, not a param).
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "vouch_counts",
        "{}",
        23,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(
        reply.error.is_none(),
        "vouch_counts error: {:?}",
        reply.error
    );
    let counts: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert_eq!(counts["given"], 1, "voucher gave one vouch");
    assert_eq!(counts["received"], 0, "voucher received none");

    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "vouch_counts",
        "{}",
        7,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&receiver, &station_pk, &body, &req.sent);
    assert!(
        reply.error.is_none(),
        "vouch_counts error: {:?}",
        reply.error
    );
    let counts: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert_eq!(counts["given"], 0, "subject gave none");
    assert_eq!(counts["received"], 1, "subject received one vouch");

    // --- list_vouches returns the browser rows, split by direction --
    // The voucher lists one given row (naming both parties, same content
    // address the submit returned) and no received rows.
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "list_vouches",
        "{}",
        24,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(
        reply.error.is_none(),
        "list_vouches error: {:?}",
        reply.error
    );
    let lists: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert_eq!(
        lists["given"].as_array().unwrap().len(),
        1,
        "voucher gave one"
    );
    assert!(
        lists["received"].as_array().unwrap().is_empty(),
        "voucher received none"
    );
    let row = &lists["given"][0];
    assert_eq!(row["vouch_id"], vouch_id, "same content address as submit");
    assert_eq!(row["voucher_address"], mobile_addr);
    assert_eq!(row["subject_address"], receiver_addr.to_string());
    assert!(row.get("stake_centi").is_none());

    // The subject lists the same vouch under `received`, nothing under `given`.
    let req = sealed_request(
        &receiver,
        &station_pk,
        &station_pk,
        "list_vouches",
        "{}",
        8,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&receiver, &station_pk, &body, &req.sent);
    assert!(
        reply.error.is_none(),
        "list_vouches error: {:?}",
        reply.error
    );
    let lists: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert!(
        lists["given"].as_array().unwrap().is_empty(),
        "subject gave none"
    );
    assert_eq!(
        lists["received"].as_array().unwrap().len(),
        1,
        "subject received one"
    );
    assert_eq!(lists["received"][0]["vouch_id"], vouch_id);

    // --- reputation is readable over the same sealed channel ---------
    // The member's own standing: the full five-dimension breakdown, keyed to the
    // authenticated signer rather than a param, so a mobile cannot ask for
    // anyone else's dimensions.
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "reputation",
        "{}",
        25,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(reply.error.is_none(), "reputation error: {:?}", reply.error);
    let standing: serde_json::Value =
        serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert_eq!(
        standing["address"], mobile_addr,
        "own profile, not another's"
    );
    assert_eq!(
        standing["dimensions"].as_array().unwrap().len(),
        5,
        "all five ADR-0009 dimensions, dormant ones included"
    );
    // The Phase-1 ceiling travels with the answer, so the phone never has to
    // hard-code a number that a later milestone would silently invalidate.
    assert_eq!(standing["scale_max"], 5.0);
    let ceiling = standing["max_composite_now"].as_f64().unwrap();
    assert!(
        (ceiling - 2.75).abs() < 1e-5,
        "the two live dimensions maxed, got {ceiling}"
    );
    assert_eq!(
        standing["anchored"], false,
        "nobody has vouched for this mobile"
    );
    assert!(standing["anchoring_voucher_address"].is_null());

    // A band for *another* address — what a marketplace listing card shows.
    // Readable for anyone, and never carries the dimension breakdown.
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "reputation_band",
        &format!("{{\"address\":\"{receiver_addr}\"}}"),
        26,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(
        reply.error.is_none(),
        "reputation_band error: {:?}",
        reply.error
    );
    let band: serde_json::Value = serde_json::from_str(reply.result.as_deref().unwrap()).unwrap();
    assert_eq!(band["address"], receiver_addr.to_string());
    assert!(
        ["New", "Member", "Trusted", "Senior"].contains(&band["band"].as_str().unwrap()),
        "a band name, got {:?}",
        band["band"]
    );
    assert!(
        band.get("dimensions").is_none(),
        "a band read discloses no dimension breakdown"
    );

    // A malformed address is a params error, not a panic or a fabricated band.
    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "reputation_band",
        "{\"address\":\"not-an-address\"}",
        27,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&mobile, &station_pk, &body, &req.sent);
    assert!(reply.error.is_some(), "malformed address rejected");

    station.shutdown().await;
}

fn mobile_port(station: &Station) -> u16 {
    station.mobile_addr().port()
}

/// The station's public key, read back from its address.
fn station_key(station: &Station) -> PublicKey {
    *station
        .address()
        .to_string()
        .parse::<Address>()
        .unwrap()
        .public_key()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_below_the_mark_after_re_pairing_is_a_replay() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let port = mobile_port(&station);
    let socket = station.socket_path().to_path_buf();
    let station_pk = station_key(&station);
    let mobile = Keypair::generate();
    let addr = Address::from_public_key(mobile.public_key()).to_string();

    let whoami = |nonce: u64| {
        sealed_request(
            &mobile,
            &station_pk,
            &station_pk,
            "whoami",
            "null",
            nonce,
            now_secs(),
        )
    };

    pair_mobile_on(port, &socket, &station_pk, &mobile).await;
    let (status, _) = http_post_on(port, "/rpc", "application/octet-stream", &whoami(5)).await;
    assert_eq!(status, 200);

    // The operator unpairs the device, and it pairs again (the full handshake,
    // confirmed by code).
    let unpaired = socket_rpc(&socket, "unpair", serde_json::json!({ "address": addr })).await;
    assert!(unpaired.get("error").is_none(), "{unpaired}");
    let (status, _) = http_post_on(port, "/rpc", "application/octet-stream", &whoami(6)).await;
    assert_eq!(status, 401, "unpaired in between");
    pair_mobile_on(port, &socket, &station_pk, &mobile).await;

    // A nonce below the mark set under the earlier pairing is still a replay.
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &whoami(3)).await;
    assert_eq!(status, 401);
    assert_eq!(String::from_utf8_lossy(&body), "stale or replayed nonce");
    // Above the mark, the re-paired device is served.
    let req = whoami(7);
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    open_reply(&mobile, &station_pk, &body, &req.sent);

    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_version_1_request_is_refused_and_uses_up_no_nonce() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let port = mobile_port(&station);
    let socket = station.socket_path().to_path_buf();
    let station_pk = station_key(&station);
    let mobile = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &mobile).await;

    for (path, method, params) in [
        ("/rpc", "whoami", "null"),
        ("/subscribe", "subscribe", "{\"last_seen_event_id\":0}"),
    ] {
        let envelope = RequestEnvelope {
            v: 1,
            method: method.into(),
            params: params.into(),
            signer: mobile.public_key(),
            recipient: station_pk,
            nonce: 1,
            timestamp: now_secs(),
        };
        let old = seal_envelope(&mobile, &station_pk, &envelope);
        let (status, body) = http_post_on(port, path, "application/octet-stream", &old).await;
        assert_eq!(
            (status, String::from_utf8_lossy(&body).as_ref()),
            (400, "unsupported envelope version"),
            "{path}"
        );
    }

    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "whoami",
        "null",
        1,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    open_reply(&mobile, &station_pk, &body, &req.sent);

    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_device_refused_for_another_reason_is_not_told_to_pair() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let port = mobile_port(&station);
    let socket = station.socket_path().to_path_buf();
    let station_pk = station_key(&station);
    let mobile = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &mobile).await;
    let client = ChannelClient::new(format!("127.0.0.1:{port}"), station_pk);
    let whoami = serde_json::json!(null);

    for (nonce, skew) in [(1, 3600), (2, -3600)] {
        let err = client
            .call(&mobile, "whoami", &whoami, nonce, now_secs() + skew)
            .await
            .expect_err("a timestamp outside the skew window is refused");
        let message = err.to_string();
        assert!(
            message.contains("clock") && message.contains("300 seconds"),
            "clock {skew:+}s off: {message}"
        );
    }

    let wrong_pin = ChannelClient::new(
        format!("127.0.0.1:{port}"),
        Keypair::generate().public_key(),
    );
    let message = wrong_pin
        .call(&mobile, "whoami", &whoami, 3, now_secs())
        .await
        .expect_err("a request sealed to another key is refused")
        .to_string();
    assert!(!message.contains("paired"), "{message}");

    client
        .call(&mobile, "whoami", &whoami, 4, now_secs() + 240)
        .await
        .expect("a clock inside the skew window is served");

    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subscribe_replies_carry_the_binding() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let port = mobile_port(&station);
    let socket = station.socket_path().to_path_buf();
    let station_pk = station_key(&station);
    let voucher = Keypair::generate();
    let subject = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &voucher).await;
    pair_mobile_on(port, &socket, &station_pk, &subject).await;
    let subject_addr = Address::from_public_key(subject.public_key());
    let client = ChannelClient::new("", station_pk);

    // Give the subject an event to be told about: a vouch for it.
    let req = sealed_request(
        &voucher,
        &station_pk,
        &station_pk,
        "submit_vouch",
        &vouch_params(&voucher, &subject_addr, now_secs()),
        1,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&voucher, &station_pk, &body, &req.sent);
    assert!(reply.error.is_none(), "{reply:?}");

    // (a) An immediate reply: events were already pending.
    let ready_req = sealed_request(
        &subject,
        &station_pk,
        &station_pk,
        "subscribe",
        "{\"last_seen_event_id\":0}",
        1,
        now_secs(),
    );
    let (status, ready) =
        http_post_on(port, "/subscribe", "application/octet-stream", &ready_req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&subject, &station_pk, &ready, &ready_req.sent);
    assert!(!events_of(&reply).is_empty(), "the vouch is pending");
    let cursor = cursor_of(&reply);

    // (b) A heartbeat: nothing new, so the long-poll answers empty after the hold.
    let beat_req = sealed_request(
        &subject,
        &station_pk,
        &station_pk,
        "subscribe",
        &format!("{{\"last_seen_event_id\":{cursor}}}"),
        2,
        now_secs(),
    );
    let (status, beat) =
        http_post_on(port, "/subscribe", "application/octet-stream", &beat_req).await;
    assert_eq!(status, 200);
    let reply = open_reply(&subject, &station_pk, &beat, &beat_req.sent);
    assert!(events_of(&reply).is_empty(), "a heartbeat");

    // Each verifies only for its own request: the heartbeat does not answer the
    // first subscribe even if its nonce were matched, nor the first the second.
    let beat_as_ready = SentRequest {
        nonce: beat_req.sent.nonce,
        request_hash: ready_req.sent.request_hash,
    };
    assert!(matches!(
        client.verify_reply(&subject, &beat, &beat_as_ready),
        Err(ChannelClientError::RequestMismatch)
    ));
    let ready_as_beat = SentRequest {
        nonce: ready_req.sent.nonce,
        request_hash: beat_req.sent.request_hash,
    };
    assert!(matches!(
        client.verify_reply(&subject, &ready, &ready_as_beat),
        Err(ChannelClientError::RequestMismatch)
    ));
    // And neither is an answer to anything the voucher asked, even re-sealed.
    assert!(client.verify_reply(&voucher, &ready, &req.sent).is_err());

    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn search_text_means_the_same_over_the_socket_and_the_channel() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let port = mobile_port(&station);
    let socket = station.socket_path().to_path_buf();
    let station_pk = station_key(&station);
    let mobile = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &mobile).await;
    let client = ChannelClient::new(format!("127.0.0.1:{port}"), station_pk);

    let listed = socket_rpc(
        &socket,
        "marketplace_create_listing",
        serde_json::json!({
            "surface": "goods",
            "category": "food",
            "title": "Farmer's bread",
            "amount_centi": 100,
        }),
    )
    .await;
    assert!(listed.get("error").is_none(), "{listed}");

    let typed = serde_json::json!({ "text": "farmer's (bread" });
    let over_socket = socket_rpc(&socket, "marketplace_search", typed.clone()).await;
    let over_channel = client
        .call(&mobile, "marketplace_search", &typed, 1, now_secs())
        .await
        .unwrap();
    assert_eq!(over_socket["result"], over_channel);
    assert_eq!(over_channel["listings"][0]["title"], "Farmer's bread");

    for (nonce, text) in [(2, "bread\n\u{301}"), (3, "bread\t\u{308}")] {
        let typed = serde_json::json!({ "text": text });
        let over_socket = socket_rpc(&socket, "marketplace_search", typed.clone()).await;
        let over_channel = client
            .call(&mobile, "marketplace_search", &typed, nonce, now_secs())
            .await
            .unwrap();
        assert_eq!(over_socket["result"], over_channel);
        assert_eq!(over_channel["listings"][0]["title"], "Farmer's bread");
    }

    let too_long = serde_json::json!({ "text": "bread ".repeat(1_000) });
    let over_socket = socket_rpc(&socket, "marketplace_search", too_long.clone()).await;
    assert_eq!(
        over_socket["error"]["code"], INVALID_PARAMS,
        "{over_socket}"
    );
    let over_channel = client
        .call(&mobile, "marketplace_search", &too_long, 4, now_secs())
        .await;
    assert!(
        matches!(
            over_channel,
            Err(ChannelClientError::Method {
                code: INVALID_PARAMS,
                ..
            })
        ),
        "{over_channel:?}"
    );

    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ending_preview_prints_what_leaves_the_market_and_who_is_waiting() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let socket = station.socket_path().to_path_buf();
    let station_pk = *station
        .address()
        .to_string()
        .parse::<Address>()
        .unwrap()
        .public_key();
    let port = mobile_port(&station);
    let (seller, payer) = (Keypair::generate(), Keypair::generate());
    for member in [&seller, &payer] {
        pair_mobile_on(port, &socket, &station_pk, member).await;
    }
    let seller_addr = Address::from_public_key(seller.public_key());
    let payer_addr = Address::from_public_key(payer.public_key()).to_string();
    let client = ChannelClient::new(format!("127.0.0.1:{port}"), station_pk);
    let send = |member: &Keypair, method: &'static str, params: String, nonce| {
        let params: serde_json::Value = serde_json::from_str(&params).unwrap();
        let (client, member) = (&client, member.clone());
        async move {
            client
                .call(&member, method, &params, nonce, now_secs())
                .await
                .expect(method)
        }
    };
    let listing = Listing::new(
        seller_addr,
        "rrn-phase0".into(),
        Surface::Goods,
        "food".into(),
        "Mum's \"best\" eggs\u{1b}[31m".into(),
        "From the yard.".into(),
        Pricing {
            amount_centi: 100,
            model: PricingModel::Fixed,
            negotiable: false,
        },
        Availability {
            status: AvailabilityStatus::Available,
            capacity: Some(3),
            next_slot: None,
        },
        Requirements {
            min_reputation: 0.0,
            community_member_only: false,
            federation_only: false,
        },
        1,
        false,
        now_secs(),
        None,
    )
    .unwrap();
    let signed = SignedListing::sign(listing.clone(), &seller);
    let frame = frame_signed_record(
        &to_canonical_bytes(listing),
        &seller.public_key(),
        &signed.signature,
    );
    let params = format!("{{\"signed_listing\":\"{}\"}}", hex(&frame));
    send(&seller, "submit_listing", params, 1).await;
    let pay = proposal_params(&payer, &seller_addr, 300, 0, now_secs());
    send(&payer, "submit_proposal", pay, 1).await;

    let data_dir = dir.path().to_path_buf();
    let address = seller_addr.to_string();
    let said = tokio::task::spawn_blocking(move || {
        let mut command = crate::data_dir_lock::station(&data_dir, &["enroll", &address]);
        command.arg("--retire-key").output().unwrap().stderr
    })
    .await
    .unwrap();
    let said = String::from_utf8(said).unwrap();
    let listed = concat!(
        "Taken off the market, until the key is enrolled again:\n",
        r#"  Mum's "best" eggs\u{1b}[31m"#,
    );
    assert!(said.contains(listed), "{said}");
    assert!(said.contains(&format!("  {payer_addr}\n")), "{said}");
    assert!(said.contains("stop that yes, so tell them:"), "{said}");
    assert!(!said.contains("regular service"), "{said}");
    assert!(said.contains("nothing was changed"), "{said}");
}

async fn post_for_header(
    port: u16,
    path: &str,
    body: &[u8],
    name: &str,
) -> (u16, Option<String>, String) {
    let addr = format!("127.0.0.1:{port}");
    let mut stream = TcpStream::connect(&addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n",
        len = body.len(),
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("response in time")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").expect("headers/body split");
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let header = head.lines().find_map(|line| {
        let (key, value) = line.split_once(": ")?;
        key.eq_ignore_ascii_case(name).then(|| value.to_string())
    });
    (status, header, body.to_string())
}

const SEALED_HEADER: &str = "x-rrn-sealed-reply";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paired_member_out_of_time_is_told_the_stations_time_and_nobody_else_is() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let socket = station.socket_path().to_path_buf();
    let station_pk = *station
        .address()
        .to_string()
        .parse::<Address>()
        .unwrap()
        .public_key();
    let port = mobile_port(&station);
    let mobile = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &mobile).await;
    let an_hour_slow = now_secs() - 3_600;
    let near_now = |value: &serde_json::Value| {
        value
            .as_i64()
            .is_some_and(|at| (now_secs() - at).abs() < 30)
    };
    let from_hex = |text: &str| rrn_station::core::unhex(text).unwrap();

    for (path, method, nonce) in [("/rpc", "balance", 5), ("/subscribe", "subscribe", 6)] {
        let req = sealed_request(
            &mobile,
            &station_pk,
            &station_pk,
            method,
            "{}",
            nonce,
            an_hour_slow,
        );
        let (status, sealed, body) = post_for_header(port, path, &req, SEALED_HEADER).await;
        assert_eq!(status, 401);
        assert_eq!(body, "timestamp outside allowed clock skew");
        let sealed = sealed.unwrap_or_else(|| panic!("{path}: no sealed reply"));
        let reply = open_reply(&mobile, &station_pk, &from_hex(&sealed), &req.sent);
        let reply = serde_json::to_value(reply).unwrap();
        assert_eq!(reply["error"]["reason"], "station.clock_skew");
        assert!(
            near_now(&reply["error"]["params"]["station_time"]),
            "{reply}"
        );
        assert!(near_now(&reply["station_time"]), "{reply}");
    }

    let req = sealed_request(
        &mobile,
        &station_pk,
        &station_pk,
        "whoami",
        "null",
        7,
        now_secs(),
    );
    let (status, body) = http_post_on(port, "/rpc", "application/octet-stream", &req).await;
    assert_eq!(status, 200);
    let reply = serde_json::to_value(open_reply(&mobile, &station_pk, &body, &req.sent)).unwrap();
    assert!(near_now(&reply["station_time"]), "{reply}");

    let stranger = Keypair::generate();
    let other = Keypair::generate().public_key();
    for req in [
        sealed_request(
            &stranger,
            &station_pk,
            &station_pk,
            "whoami",
            "null",
            1,
            an_hour_slow,
        ),
        sealed_request(
            &mobile,
            &station_pk,
            &other,
            "whoami",
            "null",
            8,
            an_hour_slow,
        ),
    ] {
        let (status, sealed, _) = post_for_header(port, "/rpc", &req, SEALED_HEADER).await;
        assert!(status >= 400);
        assert_eq!(sealed, None);
    }
    station.shutdown().await;
}

/// Forwards one request to the station on `port`, and answers with the sealed
/// reply moved out of its header into a `200`.
async fn move_the_sealed_reply_into_the_body(listener: TcpListener, port: u16) {
    let (mut client, _) = listener.accept().await.unwrap();
    let mut request = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = client.read(&mut chunk).await.unwrap();
        request.extend_from_slice(&chunk[..n]);
        if let Some(at) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
    };
    let head = String::from_utf8_lossy(&request[..head_end]).to_ascii_lowercase();
    let length: usize = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    while request.len() < head_end + length {
        let n = client.read(&mut chunk).await.unwrap();
        request.extend_from_slice(&chunk[..n]);
    }
    let body = &request[head_end..];
    let (_, sealed, _) = post_for_header(port, "/rpc", body, SEALED_HEADER).await;
    let sealed = rrn_station::core::unhex(&sealed.unwrap()).unwrap();
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        sealed.len()
    );
    client.write_all(head.as_bytes()).await.unwrap();
    client.write_all(&sealed).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_for_the_time_is_one_wherever_it_arrives() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = open_station(dir.path()).await;
    let socket = station.socket_path().to_path_buf();
    let station_pk = *station
        .address()
        .to_string()
        .parse::<Address>()
        .unwrap()
        .public_key();
    let port = mobile_port(&station);
    let mobile = Keypair::generate();
    pair_mobile_on(port, &socket, &station_pk, &mobile).await;

    // The station signed this reply, but anyone on the path chooses where the
    // client reads it.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap().to_string();
    let forwarding = tokio::spawn(move_the_sealed_reply_into_the_body(listener, port));
    let client = ChannelClient::new(proxy, station_pk);
    let refused = client
        .call(
            &mobile,
            "whoami",
            &serde_json::Value::Null,
            5,
            now_secs() - 3_600,
        )
        .await;
    forwarding.await.unwrap();

    assert!(
        matches!(
            refused,
            Err(ChannelClientError::ClockSkew {
                station_time: Some(_)
            })
        ),
        "{refused:?}"
    );
    assert_eq!(client.station_time(), None);
    station.shutdown().await;
}
