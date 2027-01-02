//! CLI acceptance: the real `rrn` binary against a live daemon.
//!
//! The daemon runs in-process (an `rrn_station::Station`); the CLI is the
//! actually-built `rrn` binary, invoked over the station's socket. Each
//! subcommand is exercised, and every command is checked to emit valid one-line
//! JSON under `--format json`.

use std::path::Path;
use std::process::Command;

use rrn_crypto::keypair::Keypair;
use rrn_identity::address::Address;
use rrn_station::station::{Station, StationParams};
use rrn_station::Clock;

const PASSPHRASE: &str = "cli-e2e";
const RRN: &str = env!("CARGO_BIN_EXE_rrn");

fn write_config(dir: &Path) {
    let text = "[peers]\nlist = []\n\n[network]\nlisten = \"127.0.0.1:0\"\n\n\
         [mobile]\nadvertise = false\nlisten = \"127.0.0.1:0\"\n\n\
         [settlement]\nwindow_seconds = 1\n\n\
         [timers]\nsweep_interval_secs = 60\ngossip_interval_secs = 60\n";
    std::fs::write(dir.join("config.toml"), text).unwrap();
}

/// Runs `rrn --socket <socket> [extra args...]` and returns trimmed stdout,
/// asserting success.
fn rrn(socket: &Path, args: &[&str]) -> String {
    let output = Command::new(RRN)
        .arg("--socket")
        .arg(socket)
        .args(args)
        .output()
        .expect("spawn rrn");
    assert!(
        output.status.success(),
        "rrn {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_drives_daemon() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());

    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::manual(1_000),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();

    // Run blocking CLI invocations off the reactor.
    let result = tokio::task::spawn_blocking(move || {
        // whoami (text) → an rrn1 address.
        let me = rrn(&socket, &["whoami"]);
        assert!(me.starts_with("rrn1"), "whoami: {me}");

        // whoami (json) → valid JSON with the same address.
        let j = rrn(&socket, &["--format", "json", "whoami"]);
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(v["address"], me);

        // balance (text) → "0.00 Commons" initially.
        assert_eq!(rrn(&socket, &["balance"]), "0.00 Commons");
        // balance (json) parses.
        let j = rrn(&socket, &["--format", "json", "balance"]);
        let _: serde_json::Value = serde_json::from_str(&j).expect("valid json");

        // A payment to yourself is refused at the engine (ADR-0038 §7).
        let refused = Command::new(RRN)
            .arg("--socket")
            .arg(&socket)
            .args(["pay", &me, "1.50"])
            .output()
            .expect("spawn rrn");
        assert!(!refused.status.success(), "a self-payment must be refused");
        assert!(
            String::from_utf8_lossy(&refused.stderr)
                .contains("a payment to yourself is not a transaction"),
            "self-pay stderr: {}",
            String::from_utf8_lossy(&refused.stderr)
        );

        // pay someone else: a proposal, awaiting their confirmation.
        let payee = rrn_identity::address::Address::from_public_key(
            rrn_crypto::keypair::Keypair::generate().public_key(),
        )
        .to_string();
        let tx = rrn(&socket, &["pay", &payee, "1.50"]);
        assert_eq!(tx.len(), 64, "tx id should be 32-byte hex: {tx}");
        // Only the payee may confirm it: the operator's `confirm` reaches the
        // engine and is refused as the wrong confirmer.
        let confirm = Command::new(RRN)
            .arg("--socket")
            .arg(&socket)
            .args(["confirm", &tx])
            .output()
            .expect("spawn rrn");
        assert!(!confirm.status.success(), "the station is not the payee");
        assert!(
            String::from_utf8_lossy(&confirm.stderr)
                .contains("confirmer does not match the proposal's receiver"),
            "confirm stderr: {}",
            String::from_utf8_lossy(&confirm.stderr)
        );

        // history (text) has rows; (json) is a valid array of entries.
        let h = rrn(&socket, &["history"]);
        assert!(h.contains("proposal"), "history text: {h}");
        let j = rrn(&socket, &["--format", "json", "history"]);
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert!(v["entries"].is_array());

        // vouch (json) returns a vouch_id.
        let j = rrn(
            &socket,
            &["--format", "json", "vouch", &me, "--statement", "self"],
        );
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert!(v["vouch_id"].as_str().unwrap().len() == 64);
        assert_eq!(v["effect"], "never", "the station's key cannot vouch");

        assert_eq!(
            rrn(&socket, &["dispute", "equivocation", "list"]),
            "no equivocation cases"
        );

        // init prints guidance and exits 0 (no daemon contact).
        let out = Command::new(RRN).arg("init").output().unwrap();
        assert!(out.status.success());

        // --- marketplace ------------------------------------------------
        //
        // The whole operator loop against a live daemon: publish, browse, read
        // one in full, state a need, see it matched, then withdraw the offer.

        // Nothing on offer yet, and that reads as a sentence rather than as
        // empty stdout.
        assert_eq!(rrn(&socket, &["browse"]), "no listings");

        // list → a content address on stdout.
        let listing_id = rrn(
            &socket,
            &[
                "list",
                "goods",
                "Winter squash, by the crate",
                "--price",
                "2.50",
                "--category",
                "food",
                "--capacity",
                "12",
                "--description",
                "Picked this week.",
            ],
        );
        assert_eq!(
            listing_id.len(),
            64,
            "listing id should be hex: {listing_id}"
        );

        // browse (text) finds it, with the price and band on the row.
        let browsed = rrn(&socket, &["browse"]);
        assert!(browsed.contains("Winter squash"), "browse: {browsed}");
        assert!(browsed.contains("2.50 Commons"), "browse: {browsed}");
        assert!(browsed.contains("goods"), "browse: {browsed}");
        // The row leads with the id's first 12 chars, which is what gets retyped.
        assert!(
            browsed.contains(&listing_id[..12]),
            "browse should carry the short id: {browsed}"
        );

        // browse (json) is one line of valid JSON with the full id.
        let j = rrn(&socket, &["--format", "json", "browse"]);
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(v["listings"][0]["listing_id"], listing_id);
        assert_eq!(v["listings"][0]["amount_centi"], 250);

        // Filters narrow it, and a filter that excludes it returns nothing.
        let hit = rrn(
            &socket,
            &["browse", "--category", "food", "--text", "squash"],
        );
        assert!(hit.contains("Winter squash"), "filtered browse: {hit}");
        assert_eq!(
            rrn(&socket, &["browse", "--surface", "services"]),
            "no listings"
        );
        assert_eq!(
            rrn(&socket, &["browse", "--max-price", "1.00"]),
            "no listings"
        );

        // An unknown surface is an error, not a silently dropped filter. Caught
        // by the arg parser here, and independently by the station (see the
        // `marketplace_search` tests in `core`) for clients that are not this one.
        let out = Command::new(RRN)
            .arg("--socket")
            .arg(&socket)
            .args(["browse", "--surface", "livestock"])
            .output()
            .unwrap();
        assert!(!out.status.success(), "an unknown surface should fail");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("goods"),
            "the error should name the surfaces that do exist"
        );

        // show-listing renders labelled fields, greppable by name.
        let detail = rrn(&socket, &["show-listing", &listing_id]);
        assert!(detail.contains("Picked this week."), "detail: {detail}");
        assert!(detail.contains("oracle_tier"), "detail: {detail}");
        assert!(detail.contains("active"), "detail: {detail}");
        let j = rrn(&socket, &["--format", "json", "show-listing", &listing_id]);
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(v["state"], "active");
        assert_eq!(v["community_member_only"], false);

        // my-listings carries the lifecycle state alongside the row.
        let mine = rrn(&socket, &["my-listings"]);
        assert!(mine.contains("active"), "my-listings: {mine}");
        assert!(mine.contains("Winter squash"), "my-listings: {mine}");

        // need → a log seq, and matches finds the listing that answers it.
        let seq = rrn(
            &socket,
            &[
                "need",
                "food",
                "6",
                "--max-price",
                "3.00",
                "--valid-until",
                "+30d",
            ],
        );
        assert!(seq.parse::<u64>().is_ok(), "need should print a seq: {seq}");

        let matched = rrn(&socket, &["matches"]);
        assert!(matched.contains("need "), "matches: {matched}");
        assert!(matched.contains("Winter squash"), "matches: {matched}");
        let j = rrn(&socket, &["--format", "json", "matches", &seq]);
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(v["needs"][0]["seq"].to_string(), seq);
        assert_eq!(v["needs"][0]["expired"], false);
        assert_eq!(v["needs"][0]["listings"][0]["listing_id"], listing_id);

        // --color always adds escape codes; the default does not.
        let plain = rrn(&socket, &["browse"]);
        let painted = rrn(&socket, &["--color", "always", "browse"]);
        assert!(!plain.contains('\x1b'), "default output must be plain");
        assert!(painted.contains('\x1b'), "--color always should colorize");

        // close-listing takes it off browse but keeps it in my-listings.
        assert_eq!(
            rrn(&socket, &["close-listing", &listing_id]),
            "provider_closed"
        );
        assert_eq!(rrn(&socket, &["browse"]), "no listings");
        let mine = rrn(&socket, &["my-listings"]);
        assert!(mine.contains("closed"), "my-listings after close: {mine}");

        // And the need now matches nothing, since nothing is on offer.
        let matched = rrn(&socket, &["matches"]);
        assert!(matched.contains("no matches"), "matches: {matched}");
    })
    .await;

    station.shutdown().await;
    result.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn charter_sign_renders_the_charter_before_the_signature() {
    use rrn_governance::charter::{AmendmentRules, Charter, GovernanceStructure};

    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::manual(1_000),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();

    let result = tokio::task::spawn_blocking(move || {
        let me: rrn_identity::address::Address = rrn(&socket, &["whoami"]).parse().unwrap();
        let charter = Charter {
            version: 1,
            community_id: "riverbend".into(),
            founding_principles: vec![],
            rights_floor: vec![],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            created_at: 0,
            founders: vec![me],
            previous_hash: None,
        };
        let body: String = rrn_crypto::serialize::to_canonical_bytes(charter.clone())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let hash = charter.hash().to_hex();

        let out = rrn(
            &socket,
            &[
                "governance",
                "charter-sign",
                "--body",
                &body,
                "--expect-hash",
                &hash,
            ],
        );
        let shown = out.find("riverbend — charter v1").expect(&out);
        let hashed = out.find(&format!("hash:      {hash}")).expect(&out);
        let pubkey = out.find("pubkey    ").expect(&out);
        let signature = out.find("signature ").expect(&out);
        assert!(
            shown < hashed && hashed < pubkey && pubkey < signature,
            "{out}"
        );

        let mismatch = Command::new(RRN)
            .arg("--socket")
            .arg(&socket)
            .args(["governance", "charter-sign", "--body", &body])
            .args(["--expect-hash", &"00".repeat(32)])
            .output()
            .expect("spawn rrn");
        assert!(
            !mismatch.status.success(),
            "a hash mismatch must be refused"
        );
        assert!(
            String::from_utf8_lossy(&mismatch.stderr).contains("not the expected"),
            "stderr: {}",
            String::from_utf8_lossy(&mismatch.stderr)
        );
    })
    .await;

    station.shutdown().await;
    result.unwrap();
}

#[test]
fn a_community_name_is_checked_before_anything_is_sent() {
    let dir = tempfile::tempdir().unwrap();
    let nobody = dir.path().join("no-station.sock");
    let long = "a".repeat(65);
    for begin in ["charter-init", "charter-begin"] {
        for name in ["", "Maple\nStreet", &long, " Rrn-Phase0 "] {
            let out = Command::new(RRN)
                .arg("--socket")
                .arg(&nobody)
                .args(["governance", begin, "--community-id", name])
                .output()
                .expect("spawn rrn");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(!out.status.success(), "{begin} {name:?}");
            assert!(stderr.contains("the community name"), "{begin}: {stderr}");
        }
        let help = Command::new(RRN)
            .args(["governance", begin, "--help"])
            .output()
            .expect("spawn rrn");
        let help = String::from_utf8_lossy(&help.stdout);
        assert!(help.contains("can never be changed"), "{begin}: {help}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_is_told_the_name_is_permanent() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::manual(1_000),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();

    let result = tokio::task::spawn_blocking(move || {
        let before = rrn(&socket, &["status"]);
        assert!(before.contains("community: no name yet"), "{before}");
        let founder = Address::from_public_key(Keypair::generate().public_key()).to_string();
        let begun = rrn(
            &socket,
            &[
                "governance",
                "charter-begin",
                "--community-id",
                "Maple Street",
                "--founder",
                &founder,
            ],
        );
        assert!(begun.contains("can never be changed"), "{begun}");
        let me = rrn(&socket, &["whoami"]);
        rrn(
            &socket,
            &[
                "governance",
                "charter-begin",
                "--community-id",
                "Maple Street",
                "--founder",
                me.trim(),
                "--replace",
            ],
        );
        let after = rrn(&socket, &["status"]);
        assert!(after.contains("community: Maple Street"), "{after}");
    })
    .await;

    station.shutdown().await;
    result.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_commands_say_what_came_of_a_signature() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::manual(1_000),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();

    let result = tokio::task::spawn_blocking(move || {
        rrn(
            &socket,
            &["governance", "charter-init", "--community-id", "x"],
        );
        let declare = |reason| {
            rrn(
                &socket,
                &["governance", "emergency-declare", reason, "water"],
            )
        };
        let first = declare("flood");
        assert!(first.contains("(in force)"), "{first}");
        let hash = first.split_whitespace().nth(1).unwrap();
        let lapsed = rrn(&socket, &["governance", "emergency-lapse", hash]);
        assert!(lapsed.contains("the emergency has ended"), "{lapsed}");
        declare("fire");
        declare("frost");
        let fourth = declare("drought");
        assert!(
            fourth.contains("(stopped by the limits: too many renewals in a row)"),
            "{fourth}"
        );
    })
    .await;

    station.shutdown().await;
    result.unwrap();
}

fn active_besides_newline(out: &str) -> Vec<char> {
    out.chars()
        .filter(|&c| {
            c != '\n'
                && (c.is_control()
                    || matches!(
                        c,
                        '\u{061c}'
                            | '\u{200e}'
                            | '\u{200f}'
                            | '\u{2028}'
                            | '\u{2029}'
                            | '\u{202a}'..='\u{202e}'
                            | '\u{2066}'..='\u{2069}'
                    ))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_from_members_cannot_drive_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::manual(1_000),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();

    let result = tokio::task::spawn_blocking(move || {
        let payee = rrn_identity::address::Address::from_public_key(
            rrn_crypto::keypair::Keypair::generate().public_key(),
        )
        .to_string();
        let memo = "lunch 🥚 Zoë שלום\n0123456789ab  settled  999.00 Commons\
                    \u{1b}[2A\u{1b}[2K\r\u{9b}2J\u{7f}\u{202e}";
        rrn(&socket, &["pay", &payee, "1.00", "--memo", memo]);

        let rows = rrn(&socket, &["transactions"]);
        assert_eq!(rows.lines().count(), 1, "{rows:?}");
        assert_eq!(
            active_besides_newline(&rows),
            Vec::<char>::new(),
            "{rows:?}"
        );
        assert!(
            rows.contains("lunch 🥚 Zoë שלום\\n0123456789ab"),
            "{rows:?}"
        );

        let j = rrn(&socket, &["--format", "json", "transactions"]);
        assert_eq!(active_besides_newline(&j), Vec::<char>::new(), "{j:?}");
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(v["transactions"][0]["memo"], memo);

        let listing = rrn(
            &socket,
            &[
                "list",
                "goods",
                "Eggs\u{1b}]0;owned\u{7}\n0000  free  gold",
                "--price",
                "1.00",
                "--category",
                "food",
                "--description",
                "Picked today.\nstate                   closed\u{1b}[8m",
            ],
        );
        let browsed = rrn(&socket, &["browse"]);
        assert_eq!(browsed.lines().count(), 1, "{browsed:?}");
        assert_eq!(
            active_besides_newline(&browsed),
            Vec::<char>::new(),
            "{browsed:?}"
        );

        let detail = rrn(&socket, &["show-listing", &listing]);
        assert_eq!(
            active_besides_newline(&detail),
            Vec::<char>::new(),
            "{detail:?}"
        );
        assert!(
            detail.contains("Picked today.\n    state                   closed\\u{1b}[8m"),
            "{detail:?}"
        );

        let painted = rrn(&socket, &["--color", "always", "browse"]);
        let unpainted = painted
            .replace("\u{1b}[0m", "")
            .replace("\u{1b}[1m", "")
            .replace("\u{1b}[2m", "");
        assert!(painted.contains("\u{1b}[1m"), "{painted:?}");
        assert_eq!(
            active_besides_newline(&unpainted),
            Vec::<char>::new(),
            "{painted:?}"
        );
    })
    .await;

    station.shutdown().await;
    result.unwrap();
}

/// Another member, whose inquiry the operator's socket cannot open, asks for
/// `listing_id` at its listed price. Returns the inquiry id.
fn another_member_asks(db_path: &Path, provider: &str, listing_id: &str) -> String {
    use rrn_marketplace::inquiry::{append_inquiry_opened, InquiryOpened};
    use rrn_marketplace::lifecycle::listing_records;
    use rrn_storage::{db::Database, log::AppendLog};

    let db = Database::open(db_path).unwrap();
    let mut log = AppendLog::new(&db);
    let provider: Address = provider.parse().unwrap();
    let id =
        rrn_marketplace::listing::ListingId(rrn_crypto::hash::Hash::from_hex(listing_id).unwrap());
    let listing = listing_records(&log, &id, provider.public_key())
        .unwrap()
        .created
        .unwrap();
    let buyer = Keypair::generate();
    let opened = InquiryOpened::new(
        listing.id,
        Address::from_public_key(buyer.public_key()),
        "one crate".into(),
        None,
        1_000,
    )
    .unwrap();
    let inquiry_id = opened.inquiry_id.to_string();
    let signed = rrn_crypto::signed::SignedPayload::sign(opened, &buyer);
    append_inquiry_opened(&mut log, signed, &listing, 0.0, true, 1_000).unwrap();
    inquiry_id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inquiry_close_names_the_price_it_agreed() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::manual(1_000),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();
    let db_path = dir.path().join("station.db");

    let result = tokio::task::spawn_blocking(move || {
        let me = rrn(&socket, &["whoami"]);
        let listing_id = rrn(
            &socket,
            &[
                "list",
                "goods",
                "Squash",
                "--price",
                "5.00",
                "--category",
                "food",
                "--capacity",
                "12",
            ],
        );
        let ask = || another_member_asks(&db_path, &me, &listing_id);
        let (first, second) = (ask(), ask());
        rrn(&socket, &["edit-listing", &listing_id, "--price", "9.00"]);

        assert_eq!(
            rrn(&socket, &["inquiry-close", &first, "--outcome", "agreed"]),
            "closed at 5.00 Commons"
        );
        let j = rrn(
            &socket,
            &[
                "--format",
                "json",
                "inquiry-close",
                &second,
                "--outcome",
                "agreed",
            ],
        );
        let v: serde_json::Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(v["final_price_centi"], 500);
        assert_eq!(v["state"], "closed");
    })
    .await;

    station.shutdown().await;
    result.unwrap();
}

/// An address has an all-capitals spelling too, so `dtn push --peer` sends it
/// as an address, not as a radio destination.
#[test]
fn dtn_push_takes_a_peer_address_typed_in_capitals() {
    use std::io::{BufRead as _, BufReader, Write as _};

    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("station.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let asked = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(&stream).read_line(&mut line).unwrap();
        let request: serde_json::Value = serde_json::from_str(&line).unwrap();
        let reply = serde_json::json!({
            "id": request["id"],
            "error": { "code": -32602, "message": "refused" },
        });
        writeln!(stream, "{reply}").unwrap();
        request["params"].clone()
    });

    let bundle = dir.path().join("bundle.bin");
    std::fs::write(&bundle, b"bundle").unwrap();
    let peer = Address::from_public_key(Keypair::generate().public_key())
        .to_string()
        .to_uppercase();
    Command::new(RRN)
        .arg("--socket")
        .arg(&socket)
        .args(["dtn", "push", "--peer", &peer, "--bundle"])
        .arg(&bundle)
        .output()
        .expect("spawn rrn");

    let params = asked.join().unwrap();
    assert_eq!(params["rrn_address"], peer.as_str(), "{params}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_sees_the_sign_up_date_and_can_take_the_yes_back() {
    let dir = tempfile::tempdir().unwrap();
    Station::init(dir.path(), PASSPHRASE).unwrap();
    write_config(dir.path());
    let station = Station::open(StationParams {
        data_dir: dir.path().to_path_buf(),
        passphrase: PASSPHRASE.into(),
        clock: Clock::manual(1_000),
    })
    .await
    .unwrap();
    let socket = station.socket_path().to_path_buf();
    let db_path = dir.path().join("station.db");

    let result = tokio::task::spawn_blocking(move || {
        let me = rrn(&socket, &["whoami"]);
        let listing_id = rrn(
            &socket,
            &[
                "list",
                "services",
                "Weekly clean",
                "--price",
                "5.00",
                "--category",
                "education",
                "--every",
                "weekly",
                "--periods",
                "4",
            ],
        );
        let inquiry = another_member_asks(&db_path, &me, &listing_id);
        rrn(&socket, &["inquiry-close", &inquiry, "--outcome", "agreed"]);
        let agreed = rrn(&socket, &["show-inquiry", &inquiry]);
        assert!(agreed.contains("sign_up_by    605800"), "{agreed}");

        rrn(
            &socket,
            &["inquiry-close", &inquiry, "--outcome", "declined"],
        );

        let shown = rrn(&socket, &["show-inquiry", &inquiry]);
        assert!(shown.contains("declined_by_seller"), "{shown}");
        assert!(shown.contains("taken_back    1000"), "{shown}");
        assert!(!shown.contains("sign_up_by"), "{shown}");
    })
    .await;

    station.shutdown().await;
    result.unwrap();
}
