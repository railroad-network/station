use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpStream, UnixStream};

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_dispute::verdict::JurorVerdict;
use rrn_governance::proposal::ProposalId;
use rrn_governance::vote::{Vote, VoteChoice};
use rrn_identity::address::Address;
use rrn_identity::sealed::{self, SealedBox, TRANSPORT_CONTEXT};
use rrn_ledger::transaction::{
    SignedProposal, TransactionConfirmation, TransactionId, TransactionProposal,
};
use rrn_station::channel_client::ChannelClient;
use rrn_station::core::hex;
use rrn_station::rpc_envelope::frame_signed_record;
use rrn_station::station::{Station, StationParams, DB_FILE};
use rrn_station::Clock;

const PASSPHRASE: &str = "refusals-test";
const LENGTH_PREFIX: usize = 4;
const SIGNATURE: usize = 64;
const MOBILE_PORT: u16 = 7560;
const PEER_PORT: u16 = 7561;
const REPLICA_MOBILE_PORT: u16 = 7562;
const REPLICA_PEER_PORT: u16 = 7563;
const REASON_MOBILE_PORT: u16 = 7564;
const REASON_PEER_PORT: u16 = 7565;

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

async fn open_station(dir: &Path, role: &str, mobile_port: u16, peer_port: u16) -> Station {
    Station::init(dir, PASSPHRASE).unwrap();
    let config = format!(
        "[peers]\nlist = []\n\n\
         [network]\nlisten = \"127.0.0.1:{peer_port}\"\nrole = \"{role}\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:{mobile_port}\"\n\n\
         [timers]\nsweep_interval_secs = 60\ngossip_interval_secs = 60\n"
    );
    std::fs::write(dir.join("config.toml"), config).unwrap();
    Station::open(StationParams {
        data_dir: dir.to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::system(),
    })
    .await
    .unwrap()
}

fn station_key(station: &Station) -> PublicKey {
    *station.address().parse::<Address>().unwrap().public_key()
}

async fn line_round_trip<S>(stream: S, line: &[u8]) -> String
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    let (read_half, mut write_half) = tokio::io::split(stream);
    write_half.write_all(line).await.unwrap();
    write_half.write_all(b"\n").await.unwrap();
    write_half.flush().await.unwrap();
    let mut buf = String::new();
    tokio::time::timeout(
        Duration::from_secs(5),
        BufReader::new(read_half).read_line(&mut buf),
    )
    .await
    .expect("response in time")
    .unwrap();
    buf.trim_end().to_string()
}

async fn socket_line(socket: &Path, line: &[u8]) -> String {
    line_round_trip(UnixStream::connect(socket).await.unwrap(), line).await
}

async fn socket_call(socket: &Path, method: &str, params: serde_json::Value) -> String {
    let line = serde_json::json!({ "id": "t", "method": method, "params": params }).to_string();
    socket_line(socket, line.as_bytes()).await
}

struct Member {
    key: Keypair,
    station: PublicKey,
    port: u16,
    nonce: u64,
}

impl Member {
    async fn pair(socket: &Path, station: PublicKey, port: u16) -> Self {
        let key = Keypair::generate();
        let client = ChannelClient::new(format!("127.0.0.1:{port}"), station);
        let outcome = client.pair(&key, now_secs()).await.unwrap();
        let address = Address::from_public_key(key.public_key()).to_string();
        let confirmed = socket_call(
            socket,
            "pair_confirm",
            serde_json::json!({ "address": address, "code": outcome.code }),
        )
        .await;
        assert!(confirmed.contains("\"result\""), "{confirmed}");
        Member {
            key,
            station,
            port,
            nonce: 0,
        }
    }

    async fn refusal(&mut self, method: &str, params: &str) -> String {
        self.nonce += 1;
        let client = ChannelClient::new(format!("127.0.0.1:{}", self.port), self.station);
        let (request, sent) = client
            .seal_request(&self.key, method, params, self.nonce, now_secs())
            .unwrap();
        let body = post_rpc(self.port, &request).await;
        let sealed_reply = SealedBox::from_bytes(&body).unwrap();
        let frame = sealed::open(&sealed_reply, self.key.secret_key(), TRANSPORT_CONTEXT).unwrap();
        let json = std::str::from_utf8(&frame[LENGTH_PREFIX..frame.len() - SIGNATURE]).unwrap();
        let head = format!(
            "{{\"v\":2,\"nonce\":{},\"recipient\":\"{}\",\"request_hash\":\"{}\",\"error\":",
            sent.nonce,
            hex(&self.key.public_key().to_bytes()),
            hex(&sent.request_hash),
        );
        json.strip_prefix(&head)
            .and_then(|rest| rest.strip_suffix('}'))
            .unwrap_or_else(|| panic!("`{method}` was not refused as expected: {json}"))
            .to_string()
    }
}

async fn post_rpc(port: u16, body: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let head = format!(
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n",
        body.len(),
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut raw))
        .await
        .expect("response in time")
        .unwrap();
    assert!(raw.starts_with(b"HTTP/1.1 200"), "the channel answered");
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    raw.split_off(split + 4)
}

fn proposal_params(sender: &Keypair, receiver: &Address, amount_centi: i64) -> String {
    let now = now_secs();
    let proposal = TransactionProposal::new(
        Address::from_public_key(sender.public_key()),
        *receiver,
        amount_centi,
        None,
        0,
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

fn signed_params<T>(field: &str, payload: T, author: &Keypair) -> String
where
    T: Clone + Into<dcbor::CBOR>,
{
    let signed = SignedPayload::sign(payload.clone(), author);
    let frame = frame_signed_record(
        &to_canonical_bytes(payload),
        &author.public_key(),
        &signed.signature,
    );
    format!("{{\"{field}\":\"{}\"}}", hex(&frame))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_keep_their_bytes_on_every_door() {
    let dir = tempfile::tempdir().unwrap();
    let station = open_station(dir.path(), "writer", MOBILE_PORT, PEER_PORT).await;
    let socket = station.socket_path().to_path_buf();
    let mut member = Member::pair(&socket, station_key(&station), MOBILE_PORT).await;
    let stranger = Address::from_public_key(Keypair::generate().public_key());
    let zeros = "00".repeat(32);
    let me = Address::from_public_key(member.key.public_key());
    let nothing = Hash::from_bytes([0; 32]);
    let confirmation = TransactionConfirmation {
        proposal_id: TransactionId(nothing),
        confirmer: me,
        confirmed_at: now_secs(),
    };
    let verdict = JurorVerdict {
        proposal_id: TransactionId(nothing),
        juror: me,
        uphold: true,
        cast_at: now_secs(),
    };
    let vote = Vote {
        proposal_id: ProposalId(nothing),
        voter: me,
        choice: VoteChoice::Yes,
        cast_at: now_secs(),
    };

    assert_eq!(
        socket_line(&socket, b"not json").await,
        r#"{"id":"","error":{"code":-32600,"message":"malformed request: expected ident at line 1 column 2"}}"#,
    );
    assert_eq!(
        socket_line(&socket, b"\xff").await,
        r#"{"id":"","error":{"code":-32600,"message":"malformed request: not UTF-8"}}"#,
    );
    assert_eq!(
        socket_call(&socket, "frobnicate", serde_json::json!({})).await,
        r#"{"id":"t","error":{"code":-32601,"message":"unknown method: frobnicate"}}"#,
    );
    assert_eq!(
        socket_call(&socket, "balance", serde_json::json!({ "address": 7 })).await,
        r#"{"id":"t","error":{"code":-32602,"message":"invalid params: invalid type: integer `7`, expected a string"}}"#,
    );
    assert_eq!(
        socket_call(
            &socket,
            "bundle_submit",
            serde_json::json!({ "bundle_hex": "zz" })
        )
        .await,
        r#"{"id":"t","error":{"code":-32602,"message":"bundle_hex is not hex"}}"#,
    );
    assert_eq!(
        socket_call(
            &socket,
            "confirm",
            serde_json::json!({ "tx_id": zeros.clone() })
        )
        .await,
        r#"{"id":"t","error":{"code":-32602,"message":"transaction not found"}}"#,
    );

    for (method, params, expected) in [
        (
            "frobnicate",
            "{}".to_string(),
            r#"{"code":-32601,"message":"method not available to mobiles: frobnicate"}"#,
        ),
        (
            "balance",
            "nope".to_string(),
            r#"{"code":-32602,"message":"params not valid JSON: expected ident at line 1 column 2"}"#,
        ),
        (
            "balance",
            r#"{"address":7}"#.to_string(),
            r#"{"code":-32602,"message":"invalid params: invalid type: integer `7`, expected a string"}"#,
        ),
        (
            "submit_proposal",
            "{}".to_string(),
            r#"{"code":-32602,"message":"missing string field: signed_proposal"}"#,
        ),
        (
            "submit_vote_typo",
            "{}".to_string(),
            r#"{"code":-32601,"message":"method not available to mobiles: submit_vote_typo"}"#,
        ),
        (
            "governance_submit_vote",
            r#"{"signed_vote":"00"}"#.to_string(),
            r#"{"code":-32602,"message":"malformed signed vote"}"#,
        ),
        (
            "submit_proposal",
            proposal_params(&Keypair::generate(), &stranger, 100),
            r#"{"code":-32602,"message":"proposal sender is not the authenticated mobile"}"#,
        ),
        (
            "submit_proposal",
            proposal_params(&member.key, &stranger, 1_000_000),
            r#"{"code":-32602,"message":"oracle tier 3 is not supported in Phase 1 (max 2); transaction too large","reason":"ledger.tier_not_supported","params":{"max":2,"tier":3}}"#,
        ),
        (
            "submit_confirmation",
            signed_params("signed_confirmation", confirmation, &member.key),
            r#"{"code":-32602,"message":"transaction not found"}"#,
        ),
        (
            "submit_verdict",
            signed_params("signed_verdict", verdict, &member.key),
            r#"{"code":-32602,"message":"transaction is not in the Disputed state","reason":"dispute.not_disputed"}"#,
        ),
        (
            "governance_submit_vote",
            signed_params("signed_vote", vote, &member.key),
            r#"{"code":-32602,"message":"no proposal 0000000000000000000000000000000000000000000000000000000000000000 on this log"}"#,
        ),
        (
            "marketplace_listing",
            r#"{"listing_id":"zz"}"#.to_string(),
            r#"{"code":-32602,"message":"listing_id is not hex"}"#,
        ),
        (
            "inquiry_thread",
            r#"{"inquiry_id":"00"}"#.to_string(),
            r#"{"code":-32602,"message":"inquiry_id is not 32 bytes"}"#,
        ),
        (
            "signed_record",
            format!(r#"{{"id":"{zeros}"}}"#),
            r#"{"code":-32602,"message":"no servable record with that id"}"#,
        ),
        (
            "bundle_submit",
            r#"{"bundle_hex":"00"}"#.to_string(),
            r#"{"code":-32602,"message":"malformed bundle: canonical CBOR: bundle is not a CBOR map"}"#,
        ),
    ] {
        assert_eq!(member.refusal(method, &params).await, expected, "{method}");
    }

    rusqlite::Connection::open(dir.path().join(DB_FILE))
        .unwrap()
        .execute_batch("DROP TABLE receipt_deliveries;")
        .unwrap();
    assert_eq!(
        socket_call(
            &socket,
            "receipts_fetch",
            serde_json::json!({ "authors": [] })
        )
        .await,
        r#"{"id":"t","error":{"code":-32603,"message":"sqlite: no such table: receipt_deliveries","reason":"station.internal"}}"#,
    );
    assert_eq!(
        member.refusal("receipts_fetch", "{}").await,
        r#"{"code":-32603,"message":"sqlite: no such table: receipt_deliveries","reason":"station.internal"}"#,
    );

    let peer = TcpStream::connect(("127.0.0.1", PEER_PORT)).await.unwrap();
    assert_eq!(
        line_round_trip(peer, br#"{"id":"p","method":"balance"}"#).await,
        r#"{"id":"p","error":{"code":-32601,"message":"unknown peer method: balance"}}"#,
    );

    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replica_refuses_writes_with_the_same_bytes_on_both_doors() {
    let dir = tempfile::tempdir().unwrap();
    let station = open_station(
        dir.path(),
        "replica",
        REPLICA_MOBILE_PORT,
        REPLICA_PEER_PORT,
    )
    .await;
    let socket = station.socket_path().to_path_buf();
    let mut member = Member::pair(&socket, station_key(&station), REPLICA_MOBILE_PORT).await;

    let refusal = |method: &str| {
        format!(
            "{{\"code\":-32010,\"message\":\"this station is a read-replica and does not admit \
             records (ADR-0020 §7); `{method}` is a write — submit it to the community's writer \
             instead\",\"reason\":\"station.read_only\"}}"
        )
    };
    assert_eq!(
        socket_call(&socket, "propose", serde_json::json!({})).await,
        format!("{{\"id\":\"t\",\"error\":{}}}", refusal("propose")),
    );
    assert_eq!(
        member.refusal("submit_proposal", "{}").await,
        refusal("submit_proposal"),
    );

    station.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_a_member_can_act_on_carries_its_reason_on_both_doors() {
    let dir = tempfile::tempdir().unwrap();
    let station = open_station(dir.path(), "writer", REASON_MOBILE_PORT, REASON_PEER_PORT).await;
    let socket = station.socket_path().to_path_buf();
    let mut member = Member::pair(&socket, station_key(&station), REASON_MOBILE_PORT).await;
    let stranger = Address::from_public_key(Keypair::generate().public_key());

    let debt_floor =
        "{\"code\":-32602,\"message\":\"debt floor exceeded: this debit would take the \
         projected balance to -4000 centicommons, below the floor of -2000\",\
         \"reason\":\"ledger.debt_floor_exceeded\",\
         \"params\":{\"floor_centi\":-2000,\"projected_centi\":-4000}}";
    assert_eq!(
        member
            .refusal(
                "submit_proposal",
                &proposal_params(&member.key, &stranger, 4_000)
            )
            .await,
        debt_floor,
    );
    assert_eq!(
        socket_call(
            &socket,
            "propose",
            serde_json::json!({ "receiver": stranger.to_string(), "amount_centi": 4_000 }),
        )
        .await,
        format!("{{\"id\":\"t\",\"error\":{debt_floor}}}"),
    );

    let me = Address::from_public_key(member.key.public_key()).to_string();
    let revoked = socket_call(
        &socket,
        "enroll_revoke",
        serde_json::json!({ "address": me }),
    )
    .await;
    assert!(revoked.contains("\"result\""), "{revoked}");
    assert_eq!(
        member
            .refusal("submit_proposal", &proposal_params(&member.key, &stranger, 100))
            .await,
        "{\"code\":-32602,\"message\":\"not enrolled in this community: you can spend only what you \
         hold (this would leave -100 centicommons)\",\"reason\":\"ledger.not_enrolled\",\
         \"params\":{\"projected_centi\":-100}}",
    );

    station.shutdown().await;
}
