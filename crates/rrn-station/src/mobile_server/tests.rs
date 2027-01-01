//! Every limit at the mobile surface, through the real router over TCP, with
//! the honest caller checked beside the one being limited.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_identity::vouch::create_vouch_at;
use rrn_identity::wallet::WalletContents;
use rrn_ledger::settlement::SettlementConfig;
use rrn_ledger::transaction::TransactionProposal;
use rrn_marketplace::search::SearchIndex;
use rrn_protocol::bundle::{Bundle, EntryEnvelope};
use rrn_protocol::outbox::{OutboxEntry, SignedOutboxEntry};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use super::{app, EdgeLimits, PAST_END_HOLD};
use crate::channel_client::{ChannelClient, ChannelClientError, SentRequest};
use crate::core::{hex, Core, CoreHandle};
use crate::events::{MAX_EVENTS_PER_REPLY, MAX_EVENT_PAGE_BYTES};
use crate::paired::PairedMobiles;
use crate::pairing::{LISTED_PENDING_PAIRS, MAX_PENDING_PAIRS};
use crate::rpc;
use crate::rpc_envelope::ResponseEnvelope;
use crate::Clock;

/// Late enough to put weeks of history behind it.
const NOW: i64 = 40 * 7 * 86_400;
/// Longer than any test waits: a request held this long is still parked.
const LONG_HOLD: Duration = Duration::from_secs(60);
/// The longest a test waits for an answer the station owes at once.
const PROMPT: Duration = Duration::from_secs(20);

struct Phone {
    key: Keypair,
    nonce: u64,
}

impl Phone {
    fn new() -> Self {
        Self {
            key: Keypair::generate(),
            nonce: 0,
        }
    }

    fn address(&self) -> Address {
        Address::from_public_key(self.key.public_key())
    }
}

/// A station's database, on disk so a test can read and damage it from a
/// second connection.
struct Disk {
    dir: tempfile::TempDir,
    db: Database,
    station: Keypair,
    wallet: WalletContents,
}

impl Disk {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("station.db")).unwrap();
        migrations::run(&db).unwrap();
        let wallet = WalletContents::create_new();
        let station = Keypair::from_secret(wallet.secret_key.clone());
        Self {
            dir,
            db,
            station,
            wallet,
        }
    }

    async fn serve(
        self,
        phones: &[&Phone],
        hold: Duration,
        limits: EdgeLimits,
        prepare: impl FnOnce(&mut Core),
    ) -> Rig {
        let mut paired = PairedMobiles::load(self.dir.path()).unwrap();
        for phone in phones {
            paired.add(phone.address().to_string(), NOW);
        }
        let station_pk = self.station.public_key();
        let mut core = Core::new(
            self.db,
            self.wallet,
            SettlementConfig::default(),
            rrn_ledger::credit::CreditConfig::default(),
            Clock::manual(NOW),
            paired,
            SearchIndex::in_memory(),
        );
        prepare(&mut core);
        let core = core.spawn();
        let router = app(core.clone(), hold, limits);
        let addr = listen("127.0.0.1:0", router.clone()).await;
        // Answered only once the core has finished starting.
        core.log_tail().await;
        Rig {
            dir: self.dir,
            core,
            addr,
            router,
            station_pk,
        }
    }
}

struct Rig {
    dir: tempfile::TempDir,
    core: CoreHandle,
    /// Reached from `127.0.0.1`.
    addr: SocketAddr,
    router: axum::Router,
    station_pk: PublicKey,
}

async fn listen(at: &str, router: axum::Router) -> SocketAddr {
    let listener = TcpListener::bind(at).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    addr
}

struct InFlight {
    stream: TcpStream,
    sent: SentRequest,
}

impl Rig {
    /// The same station reached from `::1`, a second source.
    async fn other(&self) -> SocketAddr {
        listen("[::1]:0", self.router.clone()).await
    }

    fn client(&self) -> ChannelClient {
        ChannelClient::new("", self.station_pk)
    }

    fn sql(&self) -> rusqlite::Connection {
        let connection = rusqlite::Connection::open(self.dir.path().join("station.db")).unwrap();
        connection.busy_timeout(PROMPT).unwrap();
        connection
    }

    fn count(&self, table: &str) -> i64 {
        self.sql()
            .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
    }

    async fn operator(&self, method: &str, params: serde_json::Value) -> serde_json::Value {
        self.core
            .call(rpc::Request {
                id: "t".into(),
                method: method.into(),
                params,
            })
            .await
            .unwrap_or_else(|e| panic!("{method}: {}", e.message))
    }

    async fn send(
        &self,
        path: &str,
        phone: &mut Phone,
        method: &str,
        params: serde_json::Value,
    ) -> InFlight {
        phone.nonce += 1;
        let (body, sent) = self
            .client()
            .seal_request(&phone.key, method, &params.to_string(), phone.nonce, NOW)
            .unwrap();
        InFlight {
            stream: post(self.addr, path, &body).await,
            sent,
        }
    }

    async fn subscribe(&self, phone: &mut Phone, cursor: u64) -> InFlight {
        let params = serde_json::json!({ "last_seen_event_id": cursor });
        self.send("/subscribe", phone, "subscribe", params).await
    }

    /// The sealed reply to `request`, opened, or the refusing status.
    async fn reply(&self, phone: &Phone, mut request: InFlight) -> Result<ResponseEnvelope, u16> {
        let (status, body) = answer(&mut request.stream, PROMPT)
            .await
            .expect("an answer in time");
        if status != 200 {
            return Err(status);
        }
        Ok(self
            .client()
            .verify_reply(&phone.key, &body, &request.sent)
            .unwrap())
    }

    async fn rpc(
        &self,
        phone: &mut Phone,
        method: &str,
        params: serde_json::Value,
    ) -> serde_json::Value {
        let request = self.send("/rpc", phone, method, params).await;
        let reply = self.reply(phone, request).await.expect("answered");
        assert!(reply.error.is_none(), "{method}: {:?}", reply.error);
        serde_json::from_str(&reply.result.unwrap()).unwrap()
    }

    /// One page of updates: the cursor to use next, the events, and how long
    /// the reply's result was.
    async fn page(&self, phone: &mut Phone, cursor: u64) -> (u64, Vec<serde_json::Value>, usize) {
        let request = self.subscribe(phone, cursor).await;
        updates(self.reply(phone, request).await.expect("answered"))
    }
}

fn updates(reply: ResponseEnvelope) -> (u64, Vec<serde_json::Value>, usize) {
    let result = reply.result.expect("a subscribe result");
    let value: serde_json::Value = serde_json::from_str(&result).unwrap();
    (
        value["last_seen_event_id"].as_u64().unwrap(),
        value["events"].as_array().unwrap().clone(),
        result.len(),
    )
}

/// Declares `declared` body bytes and writes only `sent`.
async fn start_upload(addr: SocketAddr, path: &str, declared: usize, sent: &[u8]) -> TcpStream {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n\
         Content-Length: {declared}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    // A refused upload may be closed while it is still being written.
    let _ = stream.write_all(sent).await;
    stream
}

async fn post(addr: SocketAddr, path: &str, body: &[u8]) -> TcpStream {
    start_upload(addr, path, body.len(), body).await
}

/// The status and body of the answer on `stream`, or `None` if it has not come
/// within `wait`.
async fn answer(stream: &mut TcpStream, wait: Duration) -> Option<(u16, Vec<u8>)> {
    let mut raw = Vec::new();
    match tokio::time::timeout(wait, stream.read_to_end(&mut raw)).await {
        Err(_) => return None,
        // A reset after the answer arrived still leaves the answer.
        Ok(read) => {
            if raw.is_empty() {
                panic!("closed without an answer: {read:?}");
            }
        }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let status = String::from_utf8_lossy(&raw[..split])
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status code");
    Some((status, raw[split + 4..].to_vec()))
}

/// Whether the station is still holding `request` open.
async fn waiting(request: &mut InFlight) -> bool {
    answer(&mut request.stream, Duration::from_millis(500))
        .await
        .is_none()
}

async fn pause() {
    tokio::time::sleep(Duration::from_millis(200)).await;
}

fn limits() -> EdgeLimits {
    EdgeLimits::default()
}

/// Bypasses admission.
fn append_payment(db: &Database, receiver: Address, memo: Option<String>) {
    let sender = Keypair::generate();
    let proposal = TransactionProposal::new(
        Address::from_public_key(sender.public_key()),
        receiver,
        1,
        memo,
        0,
        NOW,
        NOW + 86_400,
    );
    AppendLog::new(db)
        .append(SignedPayload::sign(proposal, &sender), NOW)
        .unwrap();
}

/// Appends a vouch for `subject` with a `statement_bytes` statement, bypassing
/// admission, which caps it.
fn append_long_vouch(db: &Database, subject: Address, statement_bytes: usize) {
    let vouch = create_vouch_at(
        &Keypair::generate(),
        &subject,
        "rrn-phase0",
        &"x".repeat(statement_bytes),
        0,
        NOW,
    );
    AppendLog::new(db).append(vouch, NOW).unwrap();
}

// --- uploads ----------------------------------------------------------------

#[tokio::test]
async fn an_unfinished_upload_is_dropped_and_honest_requests_are_answered() {
    let mut honest = Phone::new();
    let short = EdgeLimits {
        read_timeout: Duration::from_secs(5),
        ..limits()
    };
    let rig = Disk::new()
        .serve(&[&honest], LONG_HOLD, short, |_| {})
        .await;

    let mut stalled = Vec::new();
    for _ in 0..40 {
        for path in ["/rpc", "/subscribe", "/pair/start", "/pair/finish"] {
            stalled.push(start_upload(rig.addr, path, 1_000, b"x").await);
        }
    }
    pause().await;

    rig.rpc(&mut honest, "balance", serde_json::json!({})).await;
    // Slow, but inside the limit.
    let (body, sent) = rig
        .client()
        .seal_request(&honest.key, "balance", "{}", 100, NOW)
        .unwrap();
    let mut slow = start_upload(rig.addr, "/rpc", body.len(), &body[..10]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    slow.write_all(&body[10..]).await.unwrap();
    rig.reply(&honest, InFlight { stream: slow, sent })
        .await
        .expect("a slow upload inside the limit is answered");

    for mut stream in stalled {
        let (status, _) = answer(&mut stream, PROMPT)
            .await
            .expect("an unfinished upload is not held for ever");
        assert_eq!(status, 408);
    }
}

/// Half of a large upload to `/rpc`, never finished.
async fn stall_large(addr: SocketAddr) -> TcpStream {
    let half = vec![0; 256 * 1024];
    start_upload(addr, "/rpc", 2 * half.len(), &half).await
}

fn large_params() -> serde_json::Value {
    serde_json::json!({ "pad": "x".repeat(200_000) })
}

#[tokio::test]
async fn one_source_cannot_hold_every_large_place() {
    let mut honest = Phone::new();
    let rig = Disk::new()
        .serve(&[&honest], LONG_HOLD, limits(), |_| {})
        .await;
    let other = rig.other().await;
    let mut stalled = Vec::new();
    for _ in 0..12 {
        stalled.push(stall_large(other).await);
    }
    pause().await;

    let large = rig
        .send("/rpc", &mut honest, "balance", large_params())
        .await;
    let answered = tokio::time::timeout(Duration::from_secs(5), rig.reply(&honest, large)).await;
    assert!(answered.expect("answered at once").is_ok());
    // All but the one holding the source's place were turned away.
    let mut turned_away = 0;
    for stream in &mut stalled {
        if let Some((status, _)) = answer(stream, Duration::from_millis(50)).await {
            assert_eq!(status, 503);
            turned_away += 1;
        }
    }
    assert_eq!(turned_away, 11);
}

#[tokio::test]
async fn a_large_body_waits_for_a_large_place_and_a_small_one_does_not() {
    let mut honest = Phone::new();
    let one = EdgeLimits {
        large_wait: PROMPT,
        large_places: 1,
        ..limits()
    };
    let rig = Disk::new().serve(&[&honest], LONG_HOLD, one, |_| {}).await;
    let stalled = stall_large(rig.other().await).await;
    pause().await;

    rig.rpc(&mut honest, "balance", serde_json::json!({})).await;

    let mut large = rig
        .send("/rpc", &mut honest, "balance", large_params())
        .await;
    assert!(waiting(&mut large).await, "the one large place is held");
    drop(stalled);
    let reply = rig.reply(&honest, large).await.expect("answered in turn");
    assert!(reply.error.is_none(), "{:?}", reply.error);
}

#[tokio::test]
async fn a_large_body_is_refused_when_no_place_comes_free_in_time() {
    let mut honest = Phone::new();
    let one = EdgeLimits {
        large_wait: Duration::from_millis(500),
        large_places: 1,
        ..limits()
    };
    let rig = Disk::new().serve(&[&honest], LONG_HOLD, one, |_| {}).await;
    let _stalled = stall_large(rig.other().await).await;
    pause().await;

    let large = rig
        .send("/rpc", &mut honest, "balance", large_params())
        .await;
    assert_eq!(rig.reply(&honest, large).await.unwrap_err(), 503);
}

#[tokio::test]
async fn the_command_line_client_reads_a_refusal_of_a_large_body() {
    let member = Keypair::generate();
    let rig = Disk::new().serve(&[], LONG_HOLD, limits(), |_| {}).await;
    let _stalled = stall_large(rig.addr).await;
    pause().await;

    // The station closes with the body unread, which the client meets as a
    // failed write or a reset read according to how much fitted in the socket
    // buffers. That varies from call to call, so try several sizes often.
    let client = ChannelClient::new(rig.addr.to_string(), rig.station_pk);
    for size in [300_000, 400_000, 500_000, 2_000_000] {
        let params = serde_json::json!({ "pad": "x".repeat(size) });
        for attempt in 0..10 {
            let refused = client.call(&member, "balance", &params, 1, NOW).await;
            assert!(
                matches!(refused, Err(ChannelClientError::Http { status: 503, .. })),
                "{size} bytes, attempt {attempt}: {refused:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_small_body_takes_an_ordinary_place_and_waits_without_refusal() {
    let mut honest = Phone::new();
    let none = EdgeLimits {
        small_places: 0,
        ..limits()
    };
    let rig = Disk::new().serve(&[&honest], LONG_HOLD, none, |_| {}).await;

    let mut small = rig
        .send("/rpc", &mut honest, "balance", serde_json::json!({}))
        .await;
    assert!(waiting(&mut small).await);
    rig.rpc(&mut honest, "balance", large_params()).await;
}

#[tokio::test]
async fn only_the_call_route_takes_a_large_body() {
    let mut honest = Phone::new();
    let rig = Disk::new()
        .serve(&[&honest], LONG_HOLD, limits(), |_| {})
        .await;
    let oversize = vec![b'x'; 64 * 1024 + 1];
    for path in ["/subscribe", "/pair/start", "/pair/finish"] {
        let mut stream = post(rig.addr, path, &oversize).await;
        let (status, _) = answer(&mut stream, PROMPT).await.unwrap();
        assert_eq!(status, 413, "{path}");
    }
    let padded = serde_json::json!({ "pad": "x".repeat(1_000_000) });
    rig.rpc(&mut honest, "balance", padded).await;
}

// --- waiting update requests ------------------------------------------------

#[tokio::test]
async fn a_fifth_waiting_request_replaces_that_members_oldest() {
    let (mut greedy, mut honest) = (Phone::new(), Phone::new());
    let rig = Disk::new()
        .serve(&[&greedy, &honest], LONG_HOLD, limits(), |_| {})
        .await;

    let mut other = rig.subscribe(&mut honest, 0).await;
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(rig.subscribe(&mut greedy, 0).await);
        pause().await;
    }

    let oldest = held.remove(0);
    assert_eq!(rig.reply(&greedy, oldest).await.unwrap_err(), 429);
    assert!(waiting(&mut other).await, "another member's is untouched");
    // The four left are live: an update reaches each of them.
    rig.operator(
        "propose",
        serde_json::json!({ "receiver": greedy.address().to_string(), "amount_centi": 1 }),
    )
    .await;
    for request in held {
        let reply = rig.reply(&greedy, request).await.expect("still waiting");
        assert_eq!(updates(reply).1.len(), 1);
    }
}

#[tokio::test]
async fn the_total_of_waiting_requests_is_bounded_and_a_closed_one_frees_its_place() {
    let (mut first, mut second) = (Phone::new(), Phone::new());
    let two = EdgeLimits {
        parked_total: 2,
        ..limits()
    };
    let rig = Disk::new()
        .serve(&[&first, &second], LONG_HOLD, two, |_| {})
        .await;

    let mut kept = rig.subscribe(&mut first, 0).await;
    let dropped = rig.subscribe(&mut first, 0).await;
    pause().await;
    let refused = rig.subscribe(&mut second, 0).await;
    assert_eq!(rig.reply(&second, refused).await.unwrap_err(), 429);

    drop(dropped);
    pause().await;
    let mut admitted = rig.subscribe(&mut second, 0).await;
    assert!(waiting(&mut admitted).await, "a place was free");
    assert!(waiting(&mut kept).await);
}

#[tokio::test]
async fn an_unpaired_phone_that_was_waiting_gets_no_answer() {
    let (mut gone, mut honest) = (Phone::new(), Phone::new());
    let rig = Disk::new()
        .serve(&[&gone, &honest], LONG_HOLD, limits(), |_| {})
        .await;

    // Woken by an update, with a paired member waiting beside them.
    let woken = rig.subscribe(&mut gone, 0).await;
    let mut idle = rig.subscribe(&mut honest, 0).await;
    pause().await;
    rig.operator(
        "unpair",
        serde_json::json!({ "address": gone.address().to_string() }),
    )
    .await;
    rig.operator(
        "propose",
        serde_json::json!({ "receiver": gone.address().to_string(), "amount_centi": 1 }),
    )
    .await;
    assert_eq!(rig.reply(&gone, woken).await.unwrap_err(), 401);
    assert!(waiting(&mut idle).await, "still paired");

    // Woken only by the heartbeat.
    let mut heartbeat = Phone::new();
    let rig = Disk::new()
        .serve(&[&heartbeat], Duration::from_secs(6), limits(), |_| {})
        .await;
    let held = rig.subscribe(&mut heartbeat, 0).await;
    pause().await;
    rig.operator(
        "unpair",
        serde_json::json!({ "address": heartbeat.address().to_string() }),
    )
    .await;
    assert_eq!(rig.reply(&heartbeat, held).await.unwrap_err(), 401);
}

// --- missed updates ---------------------------------------------------------

#[tokio::test]
async fn missed_updates_arrive_in_pages_oldest_first() {
    let mut away = Phone::new();
    let disk = Disk::new();
    let total = 2 * MAX_EVENTS_PER_REPLY + 50;
    for _ in 0..total {
        append_payment(&disk.db, away.address(), None);
    }
    let rig = disk.serve(&[&away], LONG_HOLD, limits(), |_| {}).await;

    let mut cursor = 0;
    let mut seen = Vec::new();
    for expected in [MAX_EVENTS_PER_REPLY, MAX_EVENTS_PER_REPLY, 50] {
        let (next, events, _) = rig.page(&mut away, cursor).await;
        assert_eq!(events.len(), expected);
        // A full page moves the cursor no further than the last event in it.
        if expected == MAX_EVENTS_PER_REPLY {
            assert_eq!(events.last().unwrap()["id"].as_u64(), Some(next));
        }
        seen.extend(events.iter().map(|e| e["id"].as_u64().unwrap()));
        cursor = next;
    }
    assert_eq!(seen, (1..=total as u64).collect::<Vec<_>>());
}

#[tokio::test]
async fn a_page_of_updates_stays_under_the_size_limit() {
    let mut away = Phone::new();
    let disk = Disk::new();
    for _ in 0..30 {
        append_long_vouch(&disk.db, away.address(), 100_000);
    }
    // One event larger than a page still travels, alone.
    append_long_vouch(&disk.db, away.address(), MAX_EVENT_PAGE_BYTES + 1);
    let rig = disk.serve(&[&away], LONG_HOLD, limits(), |_| {}).await;

    let mut cursor = 0;
    let mut seen = 0;
    let mut pages = 0;
    while seen < 31 {
        let (next, events, bytes) = rig.page(&mut away, cursor).await;
        assert!(!events.is_empty());
        assert!(
            events.len() == 1 || bytes <= MAX_EVENT_PAGE_BYTES + 1024,
            "{} events in {bytes} bytes",
            events.len()
        );
        seen += events.len();
        cursor = next;
        pages += 1;
    }
    // The log ends with the enrollment the station wrote at start.
    assert_eq!((seen, cursor), (31, 32));
    assert!(pages >= 4, "{pages}");
}

#[tokio::test]
async fn a_failed_update_read_does_not_move_the_cursor() {
    let mut away = Phone::new();
    let disk = Disk::new();
    for _ in 0..3 {
        append_payment(&disk.db, away.address(), None);
    }
    let rig = disk
        .serve(&[&away], Duration::from_secs(1), limits(), |_| {})
        .await;
    let sql = rig.sql();
    // The first entry no longer decodes, so the ledger cannot be derived,
    // while the tail still reads.
    let payload: Vec<u8> = sql
        .query_row("SELECT payload FROM log_entries WHERE seq = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    sql.execute("UPDATE log_entries SET payload = x'00' WHERE seq = 1", [])
        .unwrap();

    let (cursor, events, _) = rig.page(&mut away, 1).await;
    assert_eq!((cursor, events.len()), (1, 0));

    sql.execute(
        "UPDATE log_entries SET payload = ?1 WHERE seq = 1",
        [payload],
    )
    .unwrap();
    let (cursor, events, _) = rig.page(&mut away, cursor).await;
    // Entry 4 is the enrollment the station wrote at start.
    assert_eq!((cursor, events.len()), (4, 2));
}

/// A station restored from an older backup: its log ends before the place the
/// phone saved.
async fn restored_behind(phone: &Phone, hold: Duration) -> Rig {
    let disk = Disk::new();
    for _ in 0..3 {
        append_payment(&disk.db, phone.address(), None);
    }
    disk.serve(&[phone], hold, limits(), |_| {}).await
}

async fn pay(rig: &Rig, phone: &Phone) {
    rig.operator(
        "propose",
        serde_json::json!({ "receiver": phone.address().to_string(), "amount_centi": 1 }),
    )
    .await;
}

#[tokio::test]
async fn a_cursor_past_the_end_of_the_log_comes_back_to_it() {
    let mut phone = Phone::new();
    let rig = restored_behind(&phone, Duration::from_secs(1)).await;

    let asked = Instant::now();
    let (cursor, _, _) = rig.page(&mut phone, 500).await;
    assert_eq!(cursor, 4);
    assert!(asked.elapsed() < PAST_END_HOLD);

    pay(&rig, &phone).await;
    let (cursor, events, _) = rig.page(&mut phone, cursor).await;
    assert_eq!((cursor, events.len()), (5, 1));
}

#[tokio::test]
async fn a_phone_ahead_of_the_log_is_sent_what_arrives_while_it_waits() {
    let mut phone = Phone::new();
    let rig = restored_behind(&phone, LONG_HOLD).await;

    let held = rig.subscribe(&mut phone, 500).await;
    pause().await;
    pay(&rig, &phone).await;

    let (cursor, events, _) = updates(rig.reply(&phone, held).await.expect("answered"));
    assert_eq!((cursor, events.len()), (5, 1));
}

#[tokio::test]
async fn a_phone_ahead_of_the_log_is_answered_within_a_background_wait() {
    let mut phone = Phone::new();
    let rig = restored_behind(&phone, LONG_HOLD).await;

    let end = 4;
    let mut caught_up = rig.subscribe(&mut phone, end).await;
    pause().await;
    let asked = Instant::now();
    let (cursor, events, _) = rig.page(&mut phone, 500).await;
    let took = asked.elapsed();

    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!((cursor, events.len()), (end, 0));
    assert!(waiting(&mut caught_up).await, "held as before");
}

#[tokio::test]
async fn an_unreadable_log_does_not_move_or_hurry_a_cursor_past_its_end() {
    let hold = Duration::from_secs(4);
    for (unreadable, seq) in [("tail", 4), ("ledger only", 1)] {
        let mut phone = Phone::new();
        let rig = restored_behind(&phone, hold).await;
        rig.sql()
            .execute(
                "UPDATE log_entries SET payload = x'00' WHERE seq = ?1",
                [seq],
            )
            .unwrap();

        let asked = Instant::now();
        let (cursor, events, _) = rig.page(&mut phone, 500).await;
        assert!(asked.elapsed() >= hold, "{unreadable}: held as before");
        assert_eq!((cursor, events.len()), (500, 0), "{unreadable}");
    }
}

// --- pairing ----------------------------------------------------------------

/// The status and body of one `/pair/start`.
async fn pair_start(addr: SocketAddr, key: &Keypair) -> (u16, Vec<u8>) {
    use rrn_identity::pairing as layout;
    let public = key.public_key().to_bytes();
    let commitment = layout::commitment(&public, &[7; 32]);
    let signature = key.sign(&layout::start_signed_bytes(&public, &commitment, NOW));
    let body = serde_json::json!({
        "v": 2,
        "mobile_address": Address::from_public_key(key.public_key()).to_string(),
        "commitment": hex(&commitment),
        "requested_at": NOW,
        "signature": hex(&signature.to_bytes()),
    });
    let mut stream = post(addr, "/pair/start", body.to_string().as_bytes()).await;
    answer(&mut stream, PROMPT).await.unwrap()
}

#[tokio::test]
async fn a_flood_does_not_stop_a_new_phone_pairing() {
    let flood = MAX_PENDING_PAIRS - 1;
    let rig = Disk::new()
        .serve(&[], LONG_HOLD, limits(), |core| {
            core.fill_pending_pairs(flood, NOW - 1)
        })
        .await;

    let honest = Keypair::generate();
    assert_eq!(pair_start(rig.addr, &honest).await.0, 200);
    // Full now: a stranger is refused, a phone already in the table is not.
    let (status, body) = pair_start(rig.addr, &Keypair::generate()).await;
    assert_eq!(status, 503);
    assert_eq!(body, b"pairing is busy; try again in a few minutes");
    assert_eq!(pair_start(rig.addr, &honest).await.0, 200);

    let listed = rig
        .operator("pair_list_pending", serde_json::json!({}))
        .await;
    assert_eq!(
        listed["pending"].as_array().unwrap().len(),
        LISTED_PENDING_PAIRS
    );
    assert_eq!(listed["total"], flood);
}

#[tokio::test]
async fn one_source_cannot_fill_the_pairing_table() {
    let rig = Disk::new().serve(&[], LONG_HOLD, limits(), |_| {}).await;
    let other = rig.other().await;
    let share = limits().pair_starts_per_source;
    for _ in 0..share {
        assert_eq!(pair_start(other, &Keypair::generate()).await.0, 200);
    }
    let (status, body) = pair_start(other, &Keypair::generate()).await;
    assert_eq!(status, 503);
    assert_eq!(body, b"pairing is busy; try again in a few minutes");
    assert_eq!(pair_start(rig.addr, &Keypair::generate()).await.0, 200);
}

#[tokio::test]
async fn the_operator_sees_the_newest_pairing_requests() {
    let rig = Disk::new()
        .serve(&[], LONG_HOLD, limits(), |core| {
            core.fill_pending_pairs(200, NOW - 100);
            core.fill_pending_pairs(LISTED_PENDING_PAIRS, NOW - 1);
        })
        .await;
    let listed = rig
        .operator("pair_list_pending", serde_json::json!({}))
        .await;
    assert_eq!(listed["total"], 200 + LISTED_PENDING_PAIRS);
    let ages: Vec<i64> = listed["pending"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["age_secs"].as_i64().unwrap())
        .collect();
    assert_eq!(ages, vec![1; LISTED_PENDING_PAIRS]);
}

// --- standing ---------------------------------------------------------------

#[tokio::test]
async fn standing_is_ready_when_the_station_starts() {
    let mut viewer = Phone::new();
    let disk = Disk::new();
    let members = rrn_reputation::testutil::establish_members(&disk.db, &disk.station, 3, NOW);
    let member = Address::from_public_key(members[0].public_key());
    let rig = disk.serve(&[&viewer], LONG_HOLD, limits(), |_| {}).await;

    assert!(rig.count("reputation_snapshots") >= 3);
    let band = rig
        .rpc(
            &mut viewer,
            "reputation_band",
            serde_json::json!({ "address": member.to_string() }),
        )
        .await;
    assert_ne!(band["band"], "New", "{band}");
    assert_eq!(band["computed_at"], NOW);
}

#[tokio::test]
async fn asking_about_a_stranger_scores_nothing_and_stores_nothing() {
    let mut viewer = Phone::new();
    let rig = Disk::new()
        .serve(&[&viewer], LONG_HOLD, limits(), |_| {})
        .await;
    let stored = rig.count("reputation_snapshots");
    for _ in 0..5 {
        let stranger = Address::from_public_key(Keypair::generate().public_key());
        let band = rig
            .rpc(
                &mut viewer,
                "reputation_band",
                serde_json::json!({ "address": stranger.to_string() }),
            )
            .await;
        assert_eq!(
            (&band["band"], &band["computed_at"]),
            (&"New".into(), &0.into())
        );
    }
    assert_eq!(rig.count("reputation_snapshots"), stored);
}

// --- stored receipts --------------------------------------------------------

fn outbox_entry(author: &Keypair, position: u64) -> SignedOutboxEntry {
    let record = TransactionProposal::new(
        Address::from_public_key(author.public_key()),
        Address::from_public_key(Keypair::generate().public_key()),
        1,
        None,
        position,
        NOW,
        NOW + 86_400,
    );
    let entry = OutboxEntry::wrapping(
        Address::from_public_key(author.public_key()),
        position,
        rrn_crypto::hash::Hash::from_bytes([0; 32]),
        &SignedPayload::sign(record, author),
        NOW,
    );
    SignedPayload::sign(entry, author)
}

fn bundle(entries: &[&SignedOutboxEntry]) -> serde_json::Value {
    let envelopes = entries
        .iter()
        .map(|e| EntryEnvelope::from_signed(e))
        .collect();
    serde_json::json!({ "bundle_hex": hex(&Bundle::new(envelopes, NOW).encode()) })
}

#[tokio::test]
async fn a_receipt_nothing_points_to_is_removed() {
    let mut courier = Phone::new();
    let rig = Disk::new()
        .serve(&[&courier], LONG_HOLD, limits(), |_| {})
        .await;
    let first = outbox_entry(&courier.key, 0);
    let second = outbox_entry(&courier.key, 1);

    let both = bundle(&[&first, &second]);
    let receipt = rig.rpc(&mut courier, "bundle_submit", both.clone()).await;
    rig.rpc(&mut courier, "bundle_submit", bundle(&[&first]))
        .await;
    assert_eq!(rig.count("issued_receipts"), 2);

    rig.core.prune_receipts().await;

    assert_eq!(rig.count("issued_receipts"), 1);
    assert_eq!(rig.count("receipt_deliveries"), 2);
    // The receipt the deliveries point at still answers its presentation.
    let again = rig.rpc(&mut courier, "bundle_submit", both).await;
    assert_eq!(again["receipt_hex"], receipt["receipt_hex"]);
}
