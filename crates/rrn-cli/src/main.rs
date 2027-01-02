//! `rrn` — the Railroad Network command-line client.
//!
//! Most subcommands are the **operator console**: each maps to exactly one daemon
//! RPC method — parse args, build the request, send it over the station's Unix
//! socket, format the reply. Two families are different: `paper` is the
//! verify-only courier tool (it holds no key and opens no database), and `wallet`
//! is the self-custody **member device** (ADR-0028) — the one role that holds a
//! key and its own outbox database, talking to the station over the sealed
//! channel and paper/DTN rather than the operator socket.
//!
//! Output is deliberately terse and machine-friendly — greppable in `text` mode,
//! one-line-JSON in `json` mode (pipe to `jq` if you want it pretty). Results go
//! to stdout, errors to stderr, and any failure exits non-zero.

#![forbid(unsafe_code)]

mod display;
mod open_payments;
mod paper;
mod proof;
mod refused;
mod wallet;
mod wallet_guard;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{anyhow, Context, Result};
use clap::builder::PossibleValuesParser;
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;

use rrn_crypto::hash::Hash;
use rrn_governance::charter::check_community_name;
use rrn_protocol::delivery::SealedAnswer;
use rrn_station::dispute_view::{DisputeDetail, DisputeSummary};
use rrn_station::governance_view::{
    CharterEffect, CharterView, ProposalDetail, ProposalSummary, StatuteSummary,
};
use rrn_station::history::fmt_commons;
use rrn_station::marketplace_view::CATEGORIES;
use rrn_station::rpc::{
    AnnounceNeedResult, BackupExportResult, BalanceResult, CertListResult, CertRequestResult,
    CloseListingResult, ConfirmResult, ContractStateResult, CreateListingResult,
    DisputeEscalateResult, DisputeEscalationVoteResult, DisputeRaiseResult, DisputeResolveResult,
    DisputeRuleResult, DtnAnswersResult, DtnBindResult, DtnPushResult, DtnPushesResult,
    EditListingResult, EmergencyLimit, EmergencyOutcome, GovCharterResult, GovCosignResult,
    GovEmergencyActionResult, GovProposeResult, HistoryResult, InquireResult, InquiryStateResult,
    LastBackup, ProposeResult, RecoverImportResult, StatusResult, TransactionRow,
    TransactionsResult, VouchResult, WhoamiResult,
};
use rrn_station::rpc_client::UnixClient;

const RRN_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), " (", env!("RRN_BUILT_FROM"), ")");

/// Output format for command results.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum Format {
    /// Terse, human/grep-friendly lines.
    Text,
    /// One-line JSON for piping.
    Json,
}

/// The marketplace surfaces, as `clap` accepted values.
///
/// The station refuses an unknown surface rather than ignoring the filter, so
/// naming them here only moves that refusal earlier — a typo fails before the
/// round trip and prints the three options. Unlike [`CATEGORIES`] this list is not
/// shared from the marketplace crate: `Surface` is an enum of exactly three
/// variants, and a fourth would be a code change here either way.
const SURFACES: [&str; 3] = ["goods", "services", "commons"];

/// Whether to colorize text output.
///
/// Off by default, and deliberately not an `auto` that sniffs the terminal: this
/// output is meant to be piped, and a mode that changes what the bytes are
/// depending on where they are going makes `rrn browse | grep` behave one way in
/// a shell and another in a script.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum ColorMode {
    /// No escape codes, ever.
    Never,
    /// Colorize, whatever stdout is attached to.
    Always,
}

/// The Railroad Network CLI.
#[derive(Parser)]
#[command(name = "rrn", version = RRN_VERSION, about)]
struct Cli {
    /// Path to the station's Unix socket.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,

    /// Output format.
    #[arg(long, global = true, value_enum, default_value_t = Format::Text)]
    format: Format,

    /// Colorize text output. Off unless asked for.
    #[arg(long, global = true, value_enum, default_value_t = ColorMode::Never)]
    color: ColorMode,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Explain how to bootstrap a station (init runs in the daemon, not here).
    Init,
    /// Print this station's own address.
    Whoami,
    /// Show the station's connectivity / offline posture: per-peer reachability,
    /// the mobile listener state, and pending DTN queue depths.
    Status,
    /// Show a balance (defaults to your own).
    Balance {
        /// The `rrn1…` address to query; omitted means your own.
        address: Option<String>,
    },
    /// Propose a payment to another identity.
    Pay {
        /// The receiver's `rrn1…` address.
        receiver: String,
        /// Amount in Commons, e.g. `3`, `3.5`, or `3.50`.
        amount: String,
        /// Optional memo recorded in the signed proposal.
        #[arg(long)]
        memo: Option<String>,
    },
    /// Confirm a proposed payment addressed to you.
    Confirm {
        /// The hex transaction id.
        tx_id: String,
    },
    /// Print recent log history.
    History {
        /// Maximum number of (most-recent-first) entries.
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Show settled and pending transactions, naming the listing each
    /// marketplace payment settled.
    Transactions {
        /// The `rrn1…` address to view; omitted means your own.
        address: Option<String>,
        /// Maximum number of (most-recent-first) rows.
        #[arg(long)]
        limit: Option<u64>,
    },
    /// Vouch for another identity with the station's own key.
    ///
    /// The station's vouch never counts and costs nothing. Members vouch from
    /// their phone or with `rrn wallet vouch`, and lose standing if the
    /// operator ends a key they vouched for as a fake (ADR-0051).
    Vouch {
        /// The `rrn1…` address being vouched for.
        subject: String,
        /// A free-text statement.
        #[arg(long)]
        statement: Option<String>,
    },
    /// Export a social-recovery package sealed to a set of holders.
    Backup {
        /// Holder `rrn1…` addresses (two or more).
        #[arg(required = true)]
        holders: Vec<String>,
        /// `K` — how many shards are required to reconstruct.
        #[arg(long)]
        threshold: u8,
        /// Where to write the recovery package.
        #[arg(long)]
        output: PathBuf,
    },
    /// Reconstruct an identity from a recovery package and decrypted shards.
    Recover {
        /// Path to a `.rrnrecovery` package.
        #[arg(long)]
        package: PathBuf,
        /// Comma-separated decrypted raw-shard files.
        #[arg(long, value_delimiter = ',')]
        shards: Vec<PathBuf>,
    },
    /// Publish a listing offering something to the marketplace.
    List {
        /// The surface to publish on.
        #[arg(value_parser = PossibleValuesParser::new(SURFACES))]
        surface: String,
        /// Short name for the offer.
        title: String,
        /// Price in Commons, e.g. `3`, `3.5`, or `3.50`. Only a `commons`
        /// listing may be negative (a subsidy), written as `-3.50`. With
        /// `--every` and without `--negotiable`: 0.01 to 49.99.
        ///
        // `allow_hyphen_values` so a subsidy can be written `--price -3.50` and
        // not only `--price=-3.50`. Without it clap reads the leading `-` as the
        // start of another flag, which makes the one case the negative sign
        // exists for the one case that needs escaping.
        #[arg(long, allow_hyphen_values = true)]
        price: String,
        /// Category from the controlled vocabulary.
        #[arg(long, value_parser = PossibleValuesParser::new(CATEGORIES))]
        category: String,
        /// Invite offers on the price.
        #[arg(long)]
        negotiable: bool,
        /// Longer prose describing the offer.
        #[arg(long)]
        description: Option<String>,
        /// Units available (`goods` only).
        #[arg(long)]
        capacity: Option<u32>,
        /// Next open slot, as a date or unix seconds (`services` only).
        #[arg(long)]
        next_slot: Option<String>,
        /// Minimum reputation an inquirer must hold, in points e.g. `1.50`.
        #[arg(long)]
        min_reputation: Option<String>,
        /// Deal only with members of your own community.
        #[arg(long)]
        community_only: bool,
        /// Oracle tier to claim; defaults to the price-based suggestion.
        #[arg(long)]
        oracle_tier: Option<u8>,
        /// Take the listing off offer after this date (or unix seconds).
        #[arg(long)]
        expires: Option<String>,
        /// Make this a recurring service: how often a period falls due
        /// (`services` only).
        #[arg(long, value_parser = PossibleValuesParser::new(["daily", "weekly", "monthly"]))]
        every: Option<String>,
        /// How many periods a recurring commitment runs for (required with
        /// `--every`; 1 to 366).
        #[arg(long)]
        periods: Option<u32>,
        /// Days of notice to end a recurring contract early (at most 366).
        #[arg(long)]
        notice: Option<u32>,
        /// Early-termination penalty in Commons, charged to whoever ends a
        /// recurring contract before its natural end (at most 49.99).
        #[arg(long)]
        penalty: Option<String>,
    },
    /// Browse what is on offer.
    Browse {
        /// Words to look for in titles, descriptions, and categories.
        #[arg(long)]
        text: Option<String>,
        /// Only this surface.
        #[arg(long, value_parser = PossibleValuesParser::new(SURFACES))]
        surface: Option<String>,
        /// Only this category.
        #[arg(long, value_parser = PossibleValuesParser::new(CATEGORIES))]
        category: Option<String>,
        /// Only listings at or below this price, in Commons. May be negative, to
        /// look only at Commons-surface subsidies.
        #[arg(long, allow_hyphen_values = true)]
        max_price: Option<String>,
        /// Only providers at or above this reputation, in points.
        #[arg(long)]
        min_reputation: Option<String>,
        /// Page size.
        #[arg(long)]
        limit: Option<usize>,
        /// Ranked hits to skip.
        #[arg(long)]
        offset: Option<usize>,
    },
    /// Show one listing in full.
    ShowListing {
        /// The hex listing id.
        listing_id: String,
    },
    /// Show the listings you have published, in any state.
    MyListings,
    /// Edit one of your own listings. Only price, description, availability, and
    /// expiry can change; surface, category, title, and requirements are fixed at
    /// publication. Each field left off is kept as it was.
    EditListing {
        /// The hex listing id.
        listing_id: String,
        /// New price in Commons, e.g. `3`, `3.5`, or `-3.50` (Commons subsidy).
        #[arg(long, allow_hyphen_values = true)]
        price: Option<String>,
        /// Invite offers (`--negotiable true`) or fix the price
        /// (`--negotiable false`). Omitted leaves the pricing model.
        #[arg(long)]
        negotiable: Option<bool>,
        /// New description.
        #[arg(long)]
        description: Option<String>,
        /// Units left now (`goods` only). Sales from here on come off it.
        #[arg(long)]
        capacity: Option<u32>,
        /// New next open slot, as a date or unix seconds (`services` only).
        #[arg(long)]
        next_slot: Option<String>,
        /// New expiry, as a date or unix seconds.
        #[arg(long)]
        expires: Option<String>,
        /// Remove the expiry so the listing stands until closed. Wins over
        /// `--expires` if both are given.
        #[arg(long)]
        clear_expiry: bool,
    },
    /// Take one of your own listings off offer.
    CloseListing {
        /// The hex listing id.
        listing_id: String,
    },
    /// Announce something you are looking for.
    Need {
        /// Category from the controlled vocabulary.
        #[arg(value_parser = PossibleValuesParser::new(CATEGORIES))]
        category: String,
        /// How many units you want.
        quantity: u32,
        /// The most you will pay, in Commons. May be negative, to seek only
        /// Commons-surface work that pays.
        #[arg(long, allow_hyphen_values = true)]
        max_price: Option<String>,
        /// Valid through this date (`YYYY-MM-DD`), a `+<N>d` offset, or unix
        /// seconds.
        #[arg(long)]
        valid_until: String,
    },
    /// Show the listings answering your needs.
    Matches {
        /// The log seq of one need (from `rrn need`); omitted means all of them.
        seq: Option<u64>,
    },
    /// Open an inquiry against a listing.
    Inquire {
        /// The hex listing id.
        listing_id: String,
        /// Your opening offer, in Commons; omitted accepts the listed price.
        #[arg(long, allow_hyphen_values = true)]
        offer: Option<String>,
        /// An opening message.
        #[arg(long)]
        message: Option<String>,
    },
    /// Show one inquiry thread in full.
    ShowInquiry {
        /// The hex inquiry id.
        inquiry_id: String,
    },
    /// Show the inquiries you are a party to.
    Inquiries,
    /// Reply in an inquiry, optionally with a counter-offer.
    InquiryReply {
        /// The hex inquiry id.
        inquiry_id: String,
        /// A counter-offer, in Commons.
        #[arg(long, allow_hyphen_values = true)]
        offer: Option<String>,
        /// The message body.
        #[arg(long)]
        message: Option<String>,
    },
    /// Close an inquiry: agree on a price, or decline. On your own recurring
    /// service, `declined` after your yes takes it back until the buyer signs up.
    InquiryClose {
        /// The hex inquiry id.
        inquiry_id: String,
        /// How it ends.
        #[arg(long, value_parser = PossibleValuesParser::new(["agreed", "declined"]))]
        outcome: String,
        /// The agreed price, in Commons (for `--outcome agreed`); omitted takes
        /// the listed price when the buyer asked.
        #[arg(long, allow_hyphen_values = true)]
        price: Option<String>,
    },
    /// Pay for a one-off inquiry the provider has agreed. Signs a listing-linked
    /// payment at the agreed price, which the provider then confirms with
    /// `rrn confirm`.
    /// Only the inquiry's buyer may settle it; a second run returns the existing
    /// payment rather than paying twice.
    SettleInquiry {
        /// The hex id of the agreed inquiry.
        inquiry_id: String,
    },
    /// Sign up to a recurring service, from an inquiry the provider has agreed,
    /// within seven days of their yes.
    Contract {
        /// The hex id of the agreed inquiry.
        inquiry_id: String,
        /// A free-form note to record on the contract, as `key=value`;
        /// repeatable. No logic reads these; they are not part of the terms.
        #[arg(long = "metric", value_parser = parse_kv)]
        metrics: Vec<(String, String)>,
    },
    /// Show the service contracts you are a party to.
    Contracts,
    /// Show one service contract in full.
    ShowContract {
        /// The hex contract id.
        contract_id: String,
    },
    /// End one of your service contracts early.
    TerminateContract {
        /// The hex contract id.
        contract_id: String,
    },
    /// Community governance: the Charter, proposals, voting, and statutes (ADR-0012).
    Governance {
        #[command(subcommand)]
        cmd: GovernanceCmd,
    },
    /// Disputes: contest a confirmed payment, respond, rule as a juror, resolve
    /// (ADR-0014).
    ///
    /// The operator sees every case whole, including how each juror has voted.
    /// Members see only the disputes they have a part in, and no other juror's
    /// vote (ADR-0044).
    Dispute {
        #[command(subcommand)]
        cmd: DisputeCmd,
    },
    /// Offline spending certificates: reserve debt-floor headroom before a
    /// partition, and list your outstanding certificates (ADR-0021).
    Cert {
        #[command(subcommand)]
        cmd: CertCmd,
    },
    /// Paper fallback: export payloads to printable QR sheets and ingest scanned
    /// QR text (ADR-0020 §3 / ADR-0021 §4). The CLI consumes scanned QR
    /// *text* — one payload string per line, from any scanner app — it does not
    /// read camera images. A member exporting their *own* signed records prints
    /// them with `rrn wallet export` (ADR-0028); these tools are the courier's.
    Paper {
        #[command(subcommand)]
        cmd: paper::PaperCmd,
    },
    /// Delay-tolerant networking: originate an outbound delivery push to a peer over
    /// the Reticulum transport, inspect tracked pushes, and publish this station's
    /// own reachability binding (ADR-0013, ADR-0020).
    Dtn {
        #[command(subcommand)]
        cmd: DtnCmd,
    },
    /// The self-custody member wallet (ADR-0028): hold your own key on a computer
    /// with no phone, sign payments offline into a durable outbox, carry them on
    /// paper or a sealed file, and pair/sync over the sealed channel when online.
    Wallet {
        /// The wallet home directory (else `$RRN_WALLET_HOME`, else
        /// `$HOME/.railroad/wallet`).
        #[arg(long)]
        home: Option<PathBuf>,
        #[command(subcommand)]
        cmd: wallet::WalletCmd,
    },
}

/// The `rrn dtn …` subcommands.
#[derive(Subcommand)]
enum DtnCmd {
    /// Push a sealed delivery file to a peer over the DTN transport. Returns a queued
    /// acknowledgement — the peer's answer comes later, sealed to the member
    /// (watch `rrn dtn status`, then `rrn dtn answers`).
    Push {
        /// The peer: an `rrn1…` address (resolved via the binding directory) or a
        /// bare Reticulum destination hex.
        #[arg(long)]
        peer: String,
        /// Path to a sealed delivery file, as `rrn wallet export bundle` writes
        /// one.
        #[arg(long)]
        bundle: PathBuf,
    },
    /// List tracked outbound pushes: peer, state, and attempts. An
    /// answer is sealed to the member, so this says only that one came back.
    Status,
    /// Write the answers that came back for pushes, for their members to apply
    /// with `rrn wallet receipts apply`.
    Answers {
        /// Where to write `answers.txt` and the QR sheet.
        #[arg(long)]
        out: PathBuf,
    },
    /// Publish this station's own transport binding at a Reticulum destination hex,
    /// and print the signed binding envelope to carry to peers.
    Bind {
        /// The Reticulum destination hex this station is reachable at.
        #[arg(long)]
        destination: String,
    },
}

/// The `rrn cert …` subcommands.
#[derive(Subcommand)]
enum CertCmd {
    /// Reserve a headroom certificate for your own wallet, ahead of going
    /// offline. Its cap is held against your debt-floor headroom until it
    /// expires or you return it.
    Request {
        /// Cap to reserve, in Commons, e.g. `10` or `2.50`.
        cap: String,
    },
    /// List certificates still reserving headroom, returned or not (defaults
    /// to your own).
    List {
        /// The `rrn1…` address to query; omitted means your own.
        address: Option<String>,
    },
}

/// The `rrn dispute …` subcommands.
#[derive(Subcommand)]
enum DisputeCmd {
    /// List the disputes currently frozen, with their live jury tally.
    List,
    /// Show one dispute in full: grievance, responses, and the jury with each
    /// juror's vote.
    Show {
        /// The hex id of the disputed transaction.
        tx_id: String,
    },
    /// Contest a confirmed transaction, freezing its settlement (station-signed).
    Raise {
        /// The hex id of the confirmed transaction to contest.
        tx_id: String,
        /// A bounded statement of the grievance.
        reason: String,
        /// Optional hex content hash of out-of-band evidence.
        #[arg(long)]
        evidence: Option<String>,
    },
    /// File the station wallet's side of a live dispute (station-signed).
    Respond {
        /// The hex id of the disputed transaction.
        tx_id: String,
        /// A bounded statement of your side.
        statement: String,
        /// Optional hex content hash of out-of-band evidence.
        #[arg(long)]
        evidence: Option<String>,
    },
    /// Cast the station wallet's juror verdict (the wallet must have been called).
    Rule {
        /// The hex id of the disputed transaction.
        tx_id: String,
        /// `uphold` (void the transfer) or `reject` (let it settle).
        ruling: String,
    },
    /// Enact terminal outcomes and lapse expired disputes. With no `tx_id`,
    /// sweeps them all; with one, resolves just that dispute.
    Resolve {
        /// The hex id of a single disputed transaction to resolve.
        tx_id: Option<String>,
    },
    /// Escalate to the electorate because the jury cannot seat a panel
    /// (station-signed; the wallet must be a party).
    ///
    /// The payment is cancelled only if the votes to uphold meet the count that
    /// overturns a ruling. Not opened while fewer than two can vote; ask again
    /// later, before the dispute's window closes (ADR-0045).
    Escalate {
        /// The hex id of the disputed transaction.
        tx_id: String,
    },
    /// Appeal a jury ruling to the electorate (station-signed; the wallet must be
    /// the side the ruling went against).
    ///
    /// Refused while fewer than two members can vote on it (ADR-0045).
    ///
    /// Open for two days after the ruling, which is held meanwhile. The ruling
    /// stands unless the votes against it outnumber those for it, number at least
    /// three (two where fewer than five can vote) and are at least 30% of those
    /// who can vote (ADR-0045).
    Appeal {
        /// The hex id of the disputed transaction.
        tx_id: String,
    },
    /// Cast the station wallet's ballot in an open escalation (must be an eligible,
    /// non-party established member).
    Vote {
        /// The hex id of the escalated transaction.
        tx_id: String,
        /// `uphold` (void the transfer) or `reject` (let it settle).
        ruling: String,
    },
    /// Equivocation cases: list them, show one, rule as a seated juror, or
    /// re-seat a lapsed one (ADR-0025).
    ///
    /// The operator sees every juror's ballot. A member sees only their own.
    Equivocation {
        #[command(subcommand)]
        cmd: EquivocationCmd,
    },
}

#[derive(Subcommand)]
enum EquivocationCmd {
    /// List every equivocation case, terminal ones included.
    List,
    /// Show one case: its evidence records, current round, and jury.
    Show {
        /// The hex id of any equivocation record attached to the case.
        case_id: String,
    },
    /// Cast the station wallet's ballot in the case's current round (the wallet
    /// must have been called).
    Rule {
        /// The hex id of any equivocation record attached to the case.
        case_id: String,
        /// `confirm` (the penalty stands) or `overturn` (lift it).
        #[arg(value_parser = PossibleValuesParser::new(["confirm", "overturn"]))]
        decision: String,
    },
    /// Re-seat a lapsed case in its next round, signed by the station wallet
    /// (must be an established member other than the subject).
    Reseat {
        /// The hex id of any equivocation record attached to the case.
        case_id: String,
    },
}

/// The `rrn governance …` subcommands.
#[derive(Subcommand)]
enum GovernanceCmd {
    /// Publish the community's genesis Charter. With no `--founder-key`, the
    /// station wallet is the sole founder (the one-command solo bootstrap);
    /// pass a founder key file per founder for a multi-founder genesis.
    CharterInit {
        /// The community's name, as members see it, at most 64 bytes. Once the
        /// charter is adopted it can never be changed.
        #[arg(long)]
        community_id: String,
        /// A founding principle; repeatable.
        #[arg(long = "principle")]
        principles: Vec<String>,
        /// A guaranteed right; repeatable.
        #[arg(long = "right")]
        rights: Vec<String>,
        /// A file holding a founder's hex-encoded 32-byte secret key; repeatable.
        /// Omit entirely to sign with the station wallet as the sole founder.
        #[arg(long = "founder-key")]
        founder_keys: Vec<PathBuf>,
    },
    /// Open a distributed founding ceremony: declare the founders **by address**
    /// so a founder who holds their key on a phone can sign later, on-device,
    /// without ever handing over the secret. The Charter publishes automatically
    /// once `ceil(founders × 0.75)` have signed.
    ///
    /// Until it does, `--replace` drops it and begins again, for a mistake or a
    /// founder who declines. Every signature is over one charter, so each
    /// founder signs the new one. A published charter is changed only by
    /// amendment.
    CharterBegin {
        /// The community's name, as members see it, at most 64 bytes. Once the
        /// charter is adopted it can never be changed.
        #[arg(long)]
        community_id: String,
        /// A founding principle; repeatable.
        #[arg(long = "principle")]
        principles: Vec<String>,
        /// A guaranteed right; repeatable.
        #[arg(long = "right")]
        rights: Vec<String>,
        /// A founder's bech32 `rrn1…` address; repeatable. Include the station's
        /// own address to have it co-sign at once.
        #[arg(long = "founder")]
        founders: Vec<String>,
        /// Drop the pending charter and begin again with this one.
        #[arg(long)]
        replace: bool,
    },
    /// Show the founding ceremony's progress: who has signed, the threshold, and
    /// the Charter body (`body_hex`) a station founder signs with `charter-sign`.
    CharterStatus,
    /// Sign a shared Charter body with this station's wallet, printing the
    /// charter and its hash, then the `(pubkey, signature)` a station founder
    /// hands back to the coordinator. Only a genesis charter that names this
    /// station as a founder is signed.
    CharterSign {
        /// The Charter body's canonical bytes, hex (the coordinator's `body_hex`).
        #[arg(long = "body")]
        body_hex: String,
        /// Sign only if the charter hashes to this (hex), as the coordinator
        /// announced it.
        #[arg(long = "expect-hash")]
        expect_hash: Option<String>,
    },
    /// Add a founder's collected signature to the pending Charter (a station
    /// founder's `charter-sign` output), publishing it if the threshold is met.
    CharterAddSignature {
        /// The founder's public key, hex-encoded.
        #[arg(long = "pubkey")]
        pubkey_hex: String,
        /// Their signature over the Charter body, hex-encoded.
        #[arg(long = "signature")]
        signature_hex: String,
    },
    /// Show the community's current (effective) Charter.
    Charter,
    /// List proposals with their phase and vote so far.
    List,
    /// Show one proposal in full.
    Show {
        /// The hex proposal id.
        proposal_id: String,
    },
    /// Author a proposal (signed by the station wallet).
    Propose {
        /// The short title.
        title: String,
        /// The full body, markdown allowed.
        body: String,
        /// Kind: `statute` (default), `administrative_rule`, or `emergency`.
        #[arg(long, default_value = "statute")]
        kind: String,
        /// The scope, required for `administrative_rule`.
        #[arg(long)]
        scope: Option<String>,
        /// Unix seconds an `emergency` measure expires. Such a measure is taken
        /// only while an emergency is in force, and must outlast its own vote.
        #[arg(long)]
        expires_at: Option<i64>,
    },
    /// Endorse a proposal, carrying it toward the co-sign threshold.
    Cosign {
        /// The hex proposal id.
        proposal_id: String,
    },
    /// Cast a ballot on a published proposal.
    Vote {
        /// The hex proposal id.
        proposal_id: String,
        /// `yes`, `no`, or `abstain`.
        choice: String,
    },
    /// List the statutes in force.
    Statutes,
    /// Declare an emergency (ADR-0023): compresses the emergency-proposal window
    /// once a supermajority of the electorate co-signs. Signed by the station
    /// wallet, whose signature counts toward the threshold.
    EmergencyDeclare {
        /// The crisis, human-readable (testimony/display only).
        reason: String,
        /// The declared emergency domain (testimony/display only).
        scope: String,
        /// Requested lifetime in seconds (clamped to [24h, 7d]; default 72h).
        #[arg(long)]
        duration_secs: Option<i64>,
        /// The hex hash of the declaration this renews, if any (advisory).
        #[arg(long)]
        previous: Option<String>,
    },
    /// Co-sign an emergency declaration (or a lapse), toward its supermajority.
    EmergencyCosign {
        /// The hex declaration hash (for a lapse, the lapse's own hash).
        declaration_hash: String,
    },
    /// Raise a lapse to end an active emergency early; it takes effect once its own
    /// co-signatures reach the supermajority. Prints the lapse hash to co-sign.
    EmergencyLapse {
        /// The hex hash of the declaration whose emergency to end.
        declaration_hash: String,
    },
    /// Show the emergencies in force, what waits for signatures, and the full
    /// derived timeline.
    EmergencyStatus,
    /// The post-emergency report: every activation, its co-signers, and the
    /// measures put forward under it with how each came out (ADR-0023 §6).
    EmergencyReport,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(run(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {}", display::keep_own_styles(&format!("{e:#}")));
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<()> {
    // `init` needs no daemon connection.
    if let Command::Init = cli.command {
        return cmd_init();
    }

    let socket = cli.socket.clone().unwrap_or_else(default_socket);
    let client = UnixClient::new(&socket);
    let fmt = cli.format;
    let color = cli.color;

    match cli.command {
        Command::Init => unreachable!("handled above"),
        Command::Whoami => {
            let v = client.call("whoami", json!({})).await?;
            emit(fmt, &v, |v| {
                let r: WhoamiResult = parse(v)?;
                Ok(r.address)
            })
        }
        Command::Status => {
            let v = client.call("status", json!({})).await?;
            emit(fmt, &v, |v| {
                let r: StatusResult = parse(v)?;
                let c = &r.connectivity;
                let mut out: String = r
                    .warnings
                    .iter()
                    .map(|warning| format!("WARNING: {warning}\n"))
                    .collect();
                if r.last_backup.as_ref().is_some_and(backup_is_late) {
                    out.push_str("WARNING: the nightly backup is overdue or wrongly dated, see the last line.\n");
                }
                out.push_str(&format!("{}\n", r.address));
                out.push_str(&version_lines(r.version.as_deref()));
                let name = r.community_name.as_deref();
                out.push_str(&format!(
                    "community: {}\n",
                    name.unwrap_or("no name yet (no charter adopted)")
                ));
                // The role governs whether this station admits records or is a
                // read-only copy of the writer's chain (ADR-0020 §7).
                out.push_str(&format!("role: {}\n", c.role));
                if c.peers.is_empty() {
                    out.push_str("peers: none configured\n");
                } else {
                    out.push_str("peers:\n");
                    for p in &c.peers {
                        let state = if p.reachable {
                            "reachable"
                        } else {
                            "unreachable"
                        };
                        match p.last_success_at {
                            Some(t) => out.push_str(&format!(
                                "  {} — {} (last ok @ {})\n",
                                p.address, state, t
                            )),
                            // Reached and never copied from: a newer writer.
                            None => out.push_str(&format!(
                                "  {} — {} ({})\n",
                                p.address,
                                state,
                                if p.reachable {
                                    "nothing copied yet"
                                } else {
                                    "never reached"
                                }
                            )),
                        }
                    }
                }
                let mobile = if c.mobile_listener_bound {
                    format!("bound on {}", c.mobile_listen)
                } else {
                    "not bound".to_string()
                };
                out.push_str(&format!(
                    "mobile: {}{}\n",
                    mobile,
                    if c.mobile_advertising {
                        ", advertising"
                    } else {
                        ""
                    }
                ));
                out.push_str(&format!(
                    "pending: {} outbox, {} receipts\n",
                    c.pending_outbox, c.pending_receipts
                ));
                let sc = &c.sidecar;
                let detail = sc
                    .version
                    .as_deref()
                    .or(sc.reason.as_deref())
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default();
                out.push_str(&format!("reticulum sidecar: {}{}", sc.state, detail));
                if c.adapter.state != "disabled" {
                    let detail = c
                        .adapter
                        .reason
                        .as_deref()
                        .map(|d| format!(" ({d})"))
                        .unwrap_or_default();
                    out.push_str(&format!("\nradio adapter: {}{}", c.adapter.state, detail));
                }
                out.push_str(&format!(
                    "\nlast nightly backup: {}",
                    describe_backup(r.last_backup.as_ref())
                ));
                Ok(out)
            })
        }
        Command::Balance { address } => {
            let params = match address {
                Some(a) => json!({ "address": a }),
                None => json!({}),
            };
            let v = client.call("balance", params).await?;
            emit(fmt, &v, |v| {
                let r: BalanceResult = parse(v)?;
                Ok(fmt_commons(r.balance_centi))
            })
        }
        Command::Pay {
            receiver,
            amount,
            memo,
        } => {
            let amount_centi = parse_amount(&amount)?;
            let mut params = json!({ "receiver": receiver, "amount_centi": amount_centi });
            if let Some(memo) = memo {
                params["memo"] = json!(memo);
            }
            let v = client.call("propose", params).await?;
            emit(fmt, &v, |v| {
                let r: ProposeResult = parse(v)?;
                Ok(r.tx_id)
            })
        }
        Command::Confirm { tx_id } => {
            let v = client.call("confirm", json!({ "tx_id": tx_id })).await?;
            emit(fmt, &v, |v| {
                let r: ConfirmResult = parse(v)?;
                Ok(r.state)
            })
        }
        Command::History { limit } => {
            let mut params = json!({});
            if let Some(limit) = limit {
                params["limit"] = json!(limit);
            }
            let v = client.call("history", params).await?;
            emit(fmt, &v, |v| {
                let r: HistoryResult = parse(v)?;
                let mut out = String::new();
                for e in &r.entries {
                    out.push_str(&format!("{:>4}  {:<12}  {}\n", e.seq, e.kind, e.summary));
                }
                Ok(out.trim_end().to_string())
            })
        }
        Command::Transactions { address, limit } => {
            // `transactions` is expressed relative to a member; default to this
            // station's own address, as `balance` does.
            // "By you" is said only of the station's own payments.
            let yours = address.is_none();
            let address = match address {
                Some(a) => a,
                None => {
                    let v = client.call("whoami", json!({})).await?;
                    parse::<WhoamiResult>(&v)?.address
                }
            };
            let mut params = json!({ "address": address });
            if let Some(limit) = limit {
                params["limit"] = json!(limit);
            }
            let v = client.call("transactions", params).await?;
            emit(fmt, &v, |v| {
                let r: TransactionsResult = parse(v)?;
                Ok(render_transactions(
                    &r.transactions,
                    unix_now(),
                    yours,
                    color,
                ))
            })
        }
        Command::Vouch { subject, statement } => {
            let params = json!({
                "subject": subject,
                "statement": statement.unwrap_or_default(),
            });
            let v = client.call("vouch", params).await?;
            say_what_a_vouch_does(fmt, &v);
            emit(fmt, &v, |v| {
                let r: VouchResult = parse(v)?;
                Ok(r.vouch_id)
            })
        }
        Command::Backup {
            holders,
            threshold,
            output,
        } => {
            let params = json!({
                "holders": holders,
                "threshold": threshold,
                "output": output.to_string_lossy(),
            });
            let v = client.call("backup_export", params).await?;
            emit(fmt, &v, |v| {
                let r: BackupExportResult = parse(v)?;
                Ok(r.recovery_path)
            })
        }
        Command::List {
            surface,
            title,
            price,
            category,
            negotiable,
            description,
            capacity,
            next_slot,
            min_reputation,
            community_only,
            oracle_tier,
            expires,
            every,
            periods,
            notice,
            penalty,
        } => {
            let mut params = json!({
                "surface": surface,
                "category": category,
                "title": title,
                "amount_centi": parse_signed_amount(&price)?,
                "negotiable": negotiable,
                "community_member_only": community_only,
            });
            if let Some(d) = description {
                params["description"] = json!(d);
            }
            if let Some(c) = capacity {
                params["capacity"] = json!(c);
            }
            if let Some(s) = next_slot {
                params["next_slot"] = json!(parse_when(&s)?);
            }
            if let Some(r) = min_reputation {
                params["min_reputation"] = json!(parse_points(&r)?);
            }
            if let Some(t) = oracle_tier {
                params["oracle_tier"] = json!(t);
            }
            if let Some(e) = expires {
                params["expires_at"] = json!(parse_when(&e)?);
            }
            if let Some(e) = every {
                params["every"] = json!(e);
            }
            if let Some(p) = periods {
                params["periods"] = json!(p);
            }
            if let Some(n) = notice {
                params["notice_days"] = json!(n);
            }
            if let Some(p) = penalty {
                params["penalty_centi"] = json!(parse_signed_amount(&p)?);
            }
            let v = client.call("marketplace_create_listing", params).await?;
            emit(fmt, &v, |v| {
                let r: CreateListingResult = parse(v)?;
                Ok(r.listing_id)
            })
        }
        Command::Browse {
            text,
            surface,
            category,
            max_price,
            min_reputation,
            limit,
            offset,
        } => {
            let mut params = json!({});
            if let Some(t) = text {
                params["text"] = json!(t);
            }
            if let Some(s) = surface {
                params["surface"] = json!(s);
            }
            if let Some(c) = category {
                params["category"] = json!(c);
            }
            if let Some(p) = max_price {
                params["max_price_centi"] = json!(parse_signed_amount(&p)?);
            }
            if let Some(r) = min_reputation {
                params["min_provider_reputation"] = json!(parse_points(&r)?);
            }
            if let Some(l) = limit {
                params["limit"] = json!(l);
            }
            if let Some(o) = offset {
                params["offset"] = json!(o);
            }
            let v = client.call("marketplace_search", params).await?;
            emit(fmt, &v, |v| Ok(render_cards(&v["listings"], color)))
        }
        Command::ShowListing { listing_id } => {
            let v = client
                .call("marketplace_listing", json!({ "listing_id": listing_id }))
                .await?;
            emit(fmt, &v, |v| Ok(render_detail(v, color)))
        }
        Command::MyListings => {
            let v = client.call("marketplace_my_listings", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_my_listings(&v["listings"], color)))
        }
        Command::EditListing {
            listing_id,
            price,
            negotiable,
            description,
            capacity,
            next_slot,
            expires,
            clear_expiry,
        } => {
            let mut params = json!({ "listing_id": listing_id });
            if let Some(p) = price {
                params["amount_centi"] = json!(parse_signed_amount(&p)?);
            }
            if let Some(n) = negotiable {
                params["negotiable"] = json!(n);
            }
            if let Some(d) = description {
                params["description"] = json!(d);
            }
            if let Some(c) = capacity {
                params["capacity"] = json!(c);
            }
            if let Some(s) = next_slot {
                params["next_slot"] = json!(parse_when(&s)?);
            }
            if let Some(e) = expires {
                params["expires_at"] = json!(parse_when(&e)?);
            }
            if clear_expiry {
                params["clear_expiry"] = json!(true);
            }
            let v = client.call("marketplace_edit_listing", params).await?;
            emit(fmt, &v, |v| {
                let r: EditListingResult = parse(v)?;
                Ok(r.listing_id)
            })
        }
        Command::CloseListing { listing_id } => {
            let v = client
                .call(
                    "marketplace_close_listing",
                    json!({ "listing_id": listing_id }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: CloseListingResult = parse(v)?;
                Ok(r.reason)
            })
        }
        Command::Need {
            category,
            quantity,
            max_price,
            valid_until,
        } => {
            let mut params = json!({
                "category": category,
                "quantity_needed": quantity,
                "valid_until": parse_when(&valid_until)?,
            });
            if let Some(p) = max_price {
                params["max_price_centi"] = json!(parse_signed_amount(&p)?);
            }
            let v = client.call("marketplace_announce_need", params).await?;
            emit(fmt, &v, |v| {
                let r: AnnounceNeedResult = parse(v)?;
                Ok(r.seq.to_string())
            })
        }
        Command::Matches { seq } => {
            let params = match seq {
                Some(seq) => json!({ "seq": seq }),
                None => json!({}),
            };
            let v = client.call("marketplace_matches", params).await?;
            emit(fmt, &v, |v| Ok(render_matches(&v["needs"], color)))
        }
        Command::Inquire {
            listing_id,
            offer,
            message,
        } => {
            let mut params = json!({ "listing_id": listing_id });
            if let Some(m) = message {
                params["message"] = json!(m);
            }
            if let Some(o) = offer {
                params["offer_centi"] = json!(parse_signed_amount(&o)?);
            }
            let v = client.call("marketplace_inquire", params).await?;
            emit(fmt, &v, |v| {
                let r: InquireResult = parse(v)?;
                Ok(r.inquiry_id)
            })
        }
        Command::ShowInquiry { inquiry_id } => {
            let v = client
                .call(
                    "marketplace_inquiry_thread",
                    json!({ "inquiry_id": inquiry_id }),
                )
                .await?;
            emit(fmt, &v, |v| Ok(render_thread(v, color)))
        }
        Command::Inquiries => {
            let v = client.call("marketplace_my_inquiries", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_inquiries(&v["inquiries"], color)))
        }
        Command::InquiryReply {
            inquiry_id,
            offer,
            message,
        } => {
            let mut params = json!({ "inquiry_id": inquiry_id });
            if let Some(m) = message {
                params["message"] = json!(m);
            }
            if let Some(o) = offer {
                params["counter_offer_centi"] = json!(parse_signed_amount(&o)?);
            }
            let v = client.call("marketplace_inquiry_message", params).await?;
            emit(fmt, &v, |v| {
                let r: InquireResult = parse(v)?;
                Ok(r.inquiry_id)
            })
        }
        Command::InquiryClose {
            inquiry_id,
            outcome,
            price,
        } => {
            let mut params = json!({ "inquiry_id": inquiry_id, "outcome": outcome });
            if let Some(p) = price {
                params["final_price_centi"] = json!(parse_signed_amount(&p)?);
            }
            let mut v = client.call("marketplace_inquiry_close", params).await?;
            if outcome == "agreed" {
                let thread = client
                    .call(
                        "marketplace_inquiry_thread",
                        json!({ "inquiry_id": inquiry_id }),
                    )
                    .await
                    .context("the inquiry is agreed, but its price could not be read back")?;
                v["final_price_centi"] = thread["final_price_centi"].clone();
            }
            emit(fmt, &v, |v| {
                let r: InquiryStateResult = parse(v)?;
                Ok(match i(v, "final_price_centi") {
                    Some(price) => format!("{} at {}", r.state, fmt_commons(price)),
                    None => r.state,
                })
            })
        }
        Command::SettleInquiry { inquiry_id } => {
            let v = client
                .call(
                    "marketplace_settle_inquiry",
                    json!({ "inquiry_id": inquiry_id }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: ProposeResult = parse(v)?;
                Ok(r.tx_id)
            })
        }
        Command::Contract {
            inquiry_id,
            metrics,
        } => {
            let metrics: std::collections::BTreeMap<String, String> = metrics.into_iter().collect();
            let params = json!({ "inquiry_id": inquiry_id, "metrics": metrics });
            let v = client.call("marketplace_contract", params).await?;
            emit(fmt, &v, |v| {
                let r: ContractStateResult = parse(v)?;
                Ok(r.contract_id)
            })
        }
        Command::Contracts => {
            let v = client.call("marketplace_contracts", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_contracts(&v["contracts"], color)))
        }
        Command::ShowContract { contract_id } => {
            let v = client
                .call(
                    "marketplace_contract_show",
                    json!({ "contract_id": contract_id }),
                )
                .await?;
            emit(fmt, &v, |v| Ok(render_contract(v, color)))
        }
        Command::TerminateContract { contract_id } => {
            let v = client
                .call(
                    "marketplace_contract_terminate",
                    json!({ "contract_id": contract_id }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: ContractStateResult = parse(v)?;
                Ok(r.state)
            })
        }
        Command::Recover { package, shards } => {
            let shard_paths: Vec<String> = shards
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            let params = json!({
                "recovery_path": package.to_string_lossy(),
                "shards": shard_paths,
            });
            let v = client.call("recover_import", params).await?;
            emit(fmt, &v, |v| {
                let r: RecoverImportResult = parse(v)?;
                Ok(r.restored_address)
            })
        }
        Command::Governance { cmd } => cmd_governance(&client, fmt, color, cmd).await,
        Command::Dispute { cmd } => cmd_dispute(&client, fmt, color, cmd).await,
        Command::Cert { cmd } => cmd_cert(&client, fmt, cmd).await,
        Command::Paper { cmd } => paper::cmd_paper(&client, fmt, cmd).await,
        Command::Dtn { cmd } => cmd_dtn(&client, fmt, cmd).await,
        Command::Wallet { home, cmd } => wallet::cmd_wallet(fmt, color, home, cmd).await,
    }
}

/// The `rrn dtn …` command family (ADR-0013, ADR-0020).
async fn cmd_dtn(client: &UnixClient, fmt: Format, cmd: DtnCmd) -> Result<()> {
    match cmd {
        DtnCmd::Push { peer, bundle } => {
            let bytes = std::fs::read(&bundle)
                .with_context(|| format!("read delivery file {}", bundle.display()))?;
            let delivery_hex = hex_encode(&bytes);
            // An `rrn1…` peer resolves through the binding directory; anything else
            // is a bare Reticulum destination hex.
            let params = if peer.to_ascii_lowercase().starts_with("rrn1") {
                json!({ "delivery_hex": delivery_hex, "rrn_address": peer })
            } else {
                json!({ "delivery_hex": delivery_hex, "endpoint_hex": peer })
            };
            let v = client.call("dtn_push", params).await?;
            emit(fmt, &v, |v| {
                let r: DtnPushResult = parse(v)?;
                let verb = if r.queued {
                    "queued push"
                } else {
                    "push already"
                };
                let note = if !r.queued {
                    format!("({})", r.state)
                } else if r.signalled {
                    "sent to the outbound loop".to_string()
                } else {
                    "durable; will be re-scanned".to_string()
                };
                Ok(format!("{} {}  {}", verb, r.push_id_hex, note))
            })
        }
        DtnCmd::Status => {
            let v = client.call("dtn_pushes", json!({})).await?;
            emit(fmt, &v, |v| {
                let r: DtnPushesResult = parse(v)?;
                if r.pushes.is_empty() {
                    return Ok("no tracked DTN pushes".to_string());
                }
                let mut lines = Vec::with_capacity(r.pushes.len());
                for p in &r.pushes {
                    let state = match p.state.as_str() {
                        "answered" => "answered, not checked",
                        other => other,
                    };
                    let sheet = rrn_station::core::unhex(&p.push_id_hex)
                        .and_then(|id| <[u8; 32]>::try_from(id).ok())
                        .map(|id| rrn_protocol::paper::hash_id8(&Hash::from_bytes(id)))
                        .unwrap_or_default();
                    lines.push(format!(
                        "{}  sheet {sheet}  {}  {} attempt{}  → {}",
                        &p.push_id_hex[..p.push_id_hex.len().min(12)],
                        state,
                        p.attempts,
                        if p.attempts == 1 { "" } else { "s" },
                        p.peer
                    ));
                }
                Ok(lines.join("\n"))
            })
        }
        DtnCmd::Answers { out } => {
            let v = client.call("dtn_answers", json!({})).await?;
            let r: DtnAnswersResult = parse(&v)?;
            let (lines, answers) = answer_sheets(&r.answers_hex)?;
            if !lines.is_empty() {
                paper::write_lines_and_render(&out, "answers", &lines)?;
            }
            let written = answers.iter().filter(|a| a.written).count();
            let raw = json!({
                "answers": written,
                "sheets": answers
                    .iter()
                    .map(|a| json!({ "sheet": a.sheet, "written": a.written }))
                    .collect::<Vec<_>>(),
            });
            emit(fmt, &raw, |_| {
                if answers.is_empty() {
                    return Ok("no answers have come back".to_string());
                }
                let mut text = format!("wrote {written} answer(s) to {}", out.display());
                for answer in &answers {
                    text.push_str(&format!("\n  sheet {}", answer.sheet));
                    if !answer.written {
                        text.push_str("  too large for paper, left out");
                    }
                }
                Ok(text)
            })
        }
        DtnCmd::Bind { destination } => {
            let v = client
                .call("dtn_bind", json!({ "destination_hex": destination }))
                .await?;
            emit(fmt, &v, |v| {
                let r: DtnBindResult = parse(v)?;
                Ok(format!(
                    "binding published; carry to peers:\n{}",
                    r.binding_hex
                ))
            })
        }
    }
}

/// Lowercase hex of a byte slice (the RPC byte-param convention).
fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// The `rrn cert …` command family (ADR-0021).
async fn cmd_cert(client: &UnixClient, fmt: Format, cmd: CertCmd) -> Result<()> {
    match cmd {
        CertCmd::Request { cap } => {
            let cap_centi = parse_amount(&cap)?;
            let v = client
                .call("cert_request", json!({ "cap_centi": cap_centi }))
                .await?;
            emit(fmt, &v, |v| {
                let r: CertRequestResult = parse(v)?;
                Ok(format!(
                    "{}  cap {}  expires {}",
                    r.cert_id,
                    fmt_commons(r.cap_centi),
                    r.expires_at
                ))
            })
        }
        CertCmd::List { address } => {
            let mut params = json!({});
            if let Some(a) = address {
                params["address"] = json!(a);
            }
            let v = client.call("cert_list", params).await?;
            emit(fmt, &v, |v| {
                let r: CertListResult = parse(v)?;
                if r.certificates.is_empty() {
                    return Ok("(no certificates reserving headroom)".to_string());
                }
                let mut out = String::new();
                for c in &r.certificates {
                    out.push_str(&format!(
                        "{}  {}  remaining {} of {}  expires {}\n",
                        c.cert_id,
                        c.state,
                        fmt_commons(c.remaining_centi),
                        fmt_commons(c.cap_centi),
                        c.expires_at
                    ));
                }
                Ok(out.trim_end().to_string())
            })
        }
    }
}

/// Dispatches `rrn governance …` to the daemon's `governance_*` methods.
async fn cmd_governance(
    client: &UnixClient,
    fmt: Format,
    color: ColorMode,
    cmd: GovernanceCmd,
) -> Result<()> {
    match cmd {
        GovernanceCmd::CharterInit {
            community_id,
            principles,
            rights,
            founder_keys,
        } => {
            check_community_name(&community_id)?;
            let mut founder_secrets_hex = Vec::with_capacity(founder_keys.len());
            for path in &founder_keys {
                let raw = std::fs::read_to_string(path)
                    .with_context(|| format!("read founder key {}", path.display()))?;
                founder_secrets_hex.push(raw.trim().to_string());
            }
            let params = json!({
                "community_id": community_id,
                "founding_principles": principles,
                "rights_floor": rights,
                "founder_secrets_hex": founder_secrets_hex,
            });
            let v = client.call("governance_init_charter", params).await?;
            emit(fmt, &v, |v| {
                let r: GovCharterResult = parse(v)?;
                Ok(format!(
                    "charter v{} {}\n{NAME_IS_PERMANENT}",
                    r.version, r.charter_hash
                ))
            })
        }
        GovernanceCmd::CharterBegin {
            community_id,
            principles,
            rights,
            founders,
            replace,
        } => {
            check_community_name(&community_id)?;
            let params = json!({
                "community_id": community_id,
                "founding_principles": principles,
                "rights_floor": rights,
                "founders": founders,
                "replace": replace,
            });
            let v = client.call("governance_charter_begin", params).await?;
            emit(fmt, &v, |v| {
                Ok(format!(
                    "{}{}",
                    render_dropped_charter(v),
                    render_pending_charter(v)
                ))
            })
        }
        GovernanceCmd::CharterStatus => {
            let v = client.call("governance_pending_charter", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_pending_charter(v)))
        }
        GovernanceCmd::CharterSign {
            body_hex,
            expect_hash,
        } => {
            let v = client
                .call(
                    "governance_charter_sign",
                    json!({ "charter_body_hex": body_hex, "expected_charter_hash": expect_hash }),
                )
                .await?;
            emit(fmt, &v, |v| {
                Ok(format!(
                    "{}\n\npubkey    {}\nsignature {}",
                    render_charter(&v["charter"]),
                    v["signer_pubkey_hex"].as_str().unwrap_or(""),
                    v["signature_hex"].as_str().unwrap_or(""),
                ))
            })
        }
        GovernanceCmd::CharterAddSignature {
            pubkey_hex,
            signature_hex,
        } => {
            let v = client
                .call(
                    "governance_add_charter_signature",
                    json!({ "signer_pubkey_hex": pubkey_hex, "signature_hex": signature_hex }),
                )
                .await?;
            emit(fmt, &v, |v| Ok(render_pending_charter(v)))
        }
        GovernanceCmd::Charter => {
            let v = client.call("governance_charter", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_charter(v)))
        }
        GovernanceCmd::List => {
            let v = client.call("governance_proposals", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_proposals(&v["proposals"], color)))
        }
        GovernanceCmd::Show { proposal_id } => {
            let v = client
                .call("governance_proposal", json!({ "proposal_id": proposal_id }))
                .await?;
            emit(fmt, &v, |v| Ok(render_proposal_detail(v)))
        }
        GovernanceCmd::Propose {
            title,
            body,
            kind,
            scope,
            expires_at,
        } => {
            let mut params = json!({ "title": title, "body": body, "kind": kind });
            if let Some(scope) = scope {
                params["scope"] = json!(scope);
            }
            if let Some(expires_at) = expires_at {
                params["expires_at"] = json!(expires_at);
            }
            let v = client.call("governance_propose", params).await?;
            emit(fmt, &v, |v| {
                let r: GovProposeResult = parse(v)?;
                Ok(r.proposal_id)
            })
        }
        GovernanceCmd::Cosign { proposal_id } => {
            let v = client
                .call("governance_cosign", json!({ "proposal_id": proposal_id }))
                .await?;
            emit(fmt, &v, |v| {
                let r: GovCosignResult = parse(v)?;
                Ok(format!("{} co-signers", r.cosigner_count))
            })
        }
        GovernanceCmd::Vote {
            proposal_id,
            choice,
        } => {
            let v = client
                .call(
                    "governance_vote",
                    json!({ "proposal_id": proposal_id, "choice": choice }),
                )
                .await?;
            emit(fmt, &v, |_| Ok("voted".to_string()))
        }
        GovernanceCmd::Statutes => {
            let v = client.call("governance_statutes", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_statutes(&v["statutes"])))
        }
        GovernanceCmd::EmergencyDeclare {
            reason,
            scope,
            duration_secs,
            previous,
        } => {
            let mut params = json!({ "reason": reason, "scope": scope });
            if let Some(d) = duration_secs {
                params["duration_secs"] = json!(d);
            }
            if let Some(p) = previous {
                params["previous_declaration_hash"] = json!(p);
            }
            let v = client.call("governance_emergency_declare", params).await?;
            emit(fmt, &v, |v| {
                let r: GovEmergencyActionResult = parse(v)?;
                Ok(format!(
                    "declaration {} ({})",
                    r.declaration_hash,
                    emergency_outcome(&r)
                ))
            })
        }
        GovernanceCmd::EmergencyCosign { declaration_hash } => {
            let v = client
                .call(
                    "governance_emergency_cosign",
                    json!({ "declaration_hash": declaration_hash }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: GovEmergencyActionResult = parse(v)?;
                Ok(format!(
                    "co-signed {} ({})",
                    r.declaration_hash,
                    emergency_outcome(&r)
                ))
            })
        }
        GovernanceCmd::EmergencyLapse { declaration_hash } => {
            let v = client
                .call(
                    "governance_emergency_lapse",
                    json!({ "declaration_hash": declaration_hash }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: GovEmergencyActionResult = parse(v)?;
                Ok(emergency_lapse_said(&r))
            })
        }
        GovernanceCmd::EmergencyStatus => {
            let v = client
                .call("governance_emergency_status", json!({}))
                .await?;
            emit(fmt, &v, |v| Ok(render_emergency_status(v)))
        }
        GovernanceCmd::EmergencyReport => {
            let v = client
                .call("governance_emergency_report", json!({}))
                .await?;
            emit(fmt, &v, |v| Ok(render_emergency_report(v)))
        }
    }
}

fn emergency_lapse_said(r: &GovEmergencyActionResult) -> String {
    // A lapse is taken only while its emergency is in force, so one no longer
    // in force has just ended, also where an older station names no outcome.
    if r.outcome == Some(EmergencyOutcome::Ended) || !r.active {
        return format!(
            "lapse {} raised: the emergency has ended",
            r.declaration_hash
        );
    }
    format!(
        "lapse {} raised — co-sign it to end the emergency ({})",
        r.declaration_hash,
        emergency_outcome(r)
    )
}

fn emergency_outcome(r: &GovEmergencyActionResult) -> String {
    let Some(outcome) = r.outcome else {
        return if r.active {
            "in force".to_string()
        } else {
            "the station is older than this command: restart it, then see emergency-status"
                .to_string()
        };
    };
    match (outcome, r.limit) {
        (EmergencyOutcome::Waiting, _) => {
            format!("waiting: {} of {} signed", r.signed, r.needed)
        }
        (EmergencyOutcome::InForce, _) => "in force".to_string(),
        (EmergencyOutcome::Ended, _) => "ended".to_string(),
        (EmergencyOutcome::Stopped, Some(EmergencyLimit::Renewals)) => {
            "stopped by the limits: too many renewals in a row".to_string()
        }
        (EmergencyOutcome::Stopped, Some(EmergencyLimit::TotalLength)) => {
            "stopped by the limits: over 14 days of emergencies declared in a row".to_string()
        }
        (EmergencyOutcome::Stopped, None) => "stopped by the limits".to_string(),
    }
}

/// Renders the emergency status: every emergency in force, what waits for
/// signatures, and the timeline.
fn render_emergency_status(v: &serde_json::Value) -> String {
    let mut out = String::new();
    let in_force = v["in_force"].as_array().cloned().unwrap_or_default();
    if in_force.is_empty() {
        out.push_str("no active emergency\n");
    }
    for a in in_force {
        out.push_str(&format!(
            "ACTIVE emergency: {} — {}\n  scope: {}  expires_at: {}  renewals: {}\n",
            a["declaration_hash"].as_str().unwrap_or(""),
            a["reason"].as_str().unwrap_or(""),
            a["scope"].as_str().unwrap_or(""),
            a["scheduled_expiry"].as_i64().unwrap_or(0),
            a["renewal_count"].as_u64().unwrap_or(0),
        ));
    }
    for (list, what, id) in [
        ("waiting_declarations", "declaration", "declaration_hash"),
        ("waiting_endings", "request to end", "lapse_hash"),
    ] {
        for w in v[list].as_array().into_iter().flatten() {
            out.push_str(&format!(
                "waiting {what}: {}\n  from {}  signed {} of {}  signs_until: {}\n",
                w[id].as_str().unwrap_or(""),
                w["author"].as_str().unwrap_or(""),
                w["signed"].as_u64().unwrap_or(0),
                w["needed"].as_u64().unwrap_or(0),
                w["signs_until"].as_i64().unwrap_or(0),
            ));
        }
    }
    for s in v["stopped_declarations"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "stopped by the limits: {}\n  from {}  stopped_at: {}\n",
            s["declaration_hash"].as_str().unwrap_or(""),
            s["author"].as_str().unwrap_or(""),
            s["stopped_at"].as_i64().unwrap_or(0),
        ));
    }
    let history = v["history"].as_array().cloned().unwrap_or_default();
    if !history.is_empty() {
        out.push_str(&format!("history ({}):\n", history.len()));
        for e in history {
            out.push_str(&format!(
                "  {} — {} [{}]\n",
                e["declaration_hash"].as_str().unwrap_or(""),
                e["reason"].as_str().unwrap_or(""),
                if e["lapsed"].as_bool().unwrap_or(false) {
                    "lapsed"
                } else if e["active"].as_bool().unwrap_or(false) {
                    "active"
                } else {
                    "expired"
                },
            ));
        }
    }
    out
}

/// Renders the post-emergency report: each activation, its co-signers, and measures.
fn render_emergency_report(v: &serde_json::Value) -> String {
    let activations = v["activations"].as_array().cloned().unwrap_or_default();
    let inert = v["inert_declarations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if activations.is_empty() && inert.is_empty() {
        return "no emergencies on record".to_string();
    }
    let mut out = String::new();
    for a in activations {
        let e = &a["emergency"];
        out.push_str(&format!(
            "emergency {} — {} (scope: {})\n  activated {} expires {} renewals {}\n",
            e["declaration_hash"].as_str().unwrap_or(""),
            e["reason"].as_str().unwrap_or(""),
            e["scope"].as_str().unwrap_or(""),
            e["activation_instant"].as_i64().unwrap_or(0),
            e["scheduled_expiry"].as_i64().unwrap_or(0),
            e["renewal_count"].as_u64().unwrap_or(0),
        ));
        let cosigners = a["cosigners"].as_array().cloned().unwrap_or_default();
        out.push_str(&format!("  co-signers: {}\n", cosigners.len()));
        let measures = a["measures"].as_array().cloned().unwrap_or_default();
        if measures.is_empty() {
            out.push_str("  measures: none\n");
        } else {
            for m in measures {
                let result = match m["result"].as_str().unwrap_or("") {
                    "passed" => "passed",
                    "failed" => "did not pass",
                    "open" => "still open",
                    "not_published" => "never opened for a vote: too few co-signers",
                    _ => "result not reported",
                };
                out.push_str(&format!(
                    "  measure {} — {} [{result}] (expires {})\n",
                    m["proposal_id"].as_str().unwrap_or(""),
                    m["title"].as_str().unwrap_or(""),
                    m["expires_at"].as_i64().unwrap_or(0),
                ));
            }
        }
    }
    for d in inert {
        out.push_str(&format!(
            "inert declaration {} — {} (scope: {}) [{}]\n  co-signers: {}\n",
            d["declaration_hash"].as_str().unwrap_or(""),
            d["reason"].as_str().unwrap_or(""),
            d["scope"].as_str().unwrap_or(""),
            d["disposition"].as_str().unwrap_or(""),
            d["cosigners"].as_array().map(|c| c.len()).unwrap_or(0),
        ));
    }
    out
}

/// Dispatches `rrn dispute …` to the daemon's `dispute*` methods.
async fn cmd_dispute(
    client: &UnixClient,
    fmt: Format,
    color: ColorMode,
    cmd: DisputeCmd,
) -> Result<()> {
    match cmd {
        DisputeCmd::List => {
            let v = client.call("disputes", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_disputes(&v["disputes"], color)))
        }
        DisputeCmd::Show { tx_id } => {
            let v = client.call("dispute", json!({ "tx_id": tx_id })).await?;
            emit(fmt, &v, |v| Ok(render_dispute_detail(v)))
        }
        DisputeCmd::Raise {
            tx_id,
            reason,
            evidence,
        } => {
            let mut params = json!({ "tx_id": tx_id, "reason": reason });
            if let Some(evidence) = evidence {
                params["evidence_hash"] = json!(evidence);
            }
            let v = client.call("dispute_raise", params).await?;
            emit(fmt, &v, |v| {
                let r: DisputeRaiseResult = parse(v)?;
                Ok(format!("{} {}", r.state, r.tx_id))
            })
        }
        DisputeCmd::Respond {
            tx_id,
            statement,
            evidence,
        } => {
            let mut params = json!({ "tx_id": tx_id, "statement": statement });
            if let Some(evidence) = evidence {
                params["evidence_hash"] = json!(evidence);
            }
            let v = client.call("dispute_respond", params).await?;
            emit(fmt, &v, |_| Ok("response recorded".to_string()))
        }
        DisputeCmd::Rule { tx_id, ruling } => {
            let uphold = match ruling.as_str() {
                "uphold" => true,
                "reject" => false,
                other => anyhow::bail!("ruling must be `uphold` or `reject`, got {other:?}"),
            };
            let v = client
                .call("dispute_rule", json!({ "tx_id": tx_id, "uphold": uphold }))
                .await?;
            emit(fmt, &v, |v| {
                let r: DisputeRuleResult = parse(v)?;
                Ok(format!(
                    "verdict recorded: {}",
                    if r.uphold { "uphold" } else { "reject" }
                ))
            })
        }
        DisputeCmd::Resolve { tx_id } => {
            let params = match tx_id {
                Some(tx_id) => json!({ "tx_id": tx_id }),
                None => json!({}),
            };
            let v = client.call("dispute_resolve", params).await?;
            emit(fmt, &v, |v| {
                let r: DisputeResolveResult = parse(v)?;
                if r.resolved.is_empty() {
                    return Ok("no disputes to resolve".to_string());
                }
                Ok(r.resolved
                    .iter()
                    .map(|row| {
                        let short: String = row.tx_id.chars().take(12).collect();
                        format!("{}  {}", short, row.resolution)
                    })
                    .collect::<Vec<_>>()
                    .join("\n"))
            })
        }
        DisputeCmd::Escalate { tx_id } => {
            let v = client
                .call(
                    "dispute_escalate",
                    json!({ "tx_id": tx_id, "reason": "cannot_seat" }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: DisputeEscalateResult = parse(v)?;
                Ok(format!("escalation opened ({})", r.reason))
            })
        }
        DisputeCmd::Appeal { tx_id } => {
            let v = client
                .call(
                    "dispute_escalate",
                    json!({ "tx_id": tx_id, "reason": "appeal" }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: DisputeEscalateResult = parse(v)?;
                Ok(format!("escalation opened ({})", r.reason))
            })
        }
        DisputeCmd::Vote { tx_id, ruling } => {
            let uphold = match ruling.as_str() {
                "uphold" => true,
                "reject" => false,
                other => anyhow::bail!("ruling must be `uphold` or `reject`, got {other:?}"),
            };
            let v = client
                .call(
                    "dispute_escalation_vote",
                    json!({ "tx_id": tx_id, "uphold": uphold }),
                )
                .await?;
            emit(fmt, &v, |v| {
                let r: DisputeEscalationVoteResult = parse(v)?;
                Ok(format!(
                    "escalation ballot recorded: {}",
                    if r.uphold { "uphold" } else { "reject" }
                ))
            })
        }
        DisputeCmd::Equivocation { cmd } => cmd_equivocation(client, fmt, cmd).await,
    }
}

async fn cmd_equivocation(client: &UnixClient, fmt: Format, cmd: EquivocationCmd) -> Result<()> {
    match cmd {
        EquivocationCmd::List => {
            let v = client.call("equivocation_cases", json!({})).await?;
            emit(fmt, &v, |v| Ok(render_equivocation_cases(&v["cases"])))
        }
        EquivocationCmd::Show { case_id } => {
            let v = client
                .call("equivocation_case", json!({ "case_id": case_id }))
                .await?;
            emit(fmt, &v, |v| Ok(render_equivocation_case(v)))
        }
        EquivocationCmd::Rule { case_id, decision } => {
            let v = client
                .call(
                    "equivocation_rule",
                    json!({ "case_id": case_id, "decision": decision }),
                )
                .await?;
            emit(fmt, &v, |v| {
                Ok(format!(
                    "ballot recorded: {} in round {}",
                    s(v, "decision"),
                    v["round"]
                ))
            })
        }
        EquivocationCmd::Reseat { case_id } => {
            let v = client
                .call("equivocation_reseat", json!({ "case_id": case_id }))
                .await?;
            emit(fmt, &v, |v| {
                Ok(format!("case re-seated in round {}", v["round"]))
            })
        }
    }
}

fn cmd_init() -> Result<()> {
    eprintln!(
        "`rrn init` does not run here: initialization creates the wallet the\n\
         daemon opens, so run it against the daemon's data dir directly:\n\n\
         \tstation init --data-dir <dir>\n\n\
         then start the daemon with `station run --data-dir <dir>`.\n\n\
         If you are a member with a computer and no phone, you want the\n\
         self-custody wallet instead: `rrn wallet init --station rrn1…`."
    );
    Ok(())
}

fn say_what_a_vouch_does(fmt: Format, reply: &serde_json::Value) {
    if matches!(fmt, Format::Json) {
        return;
    }
    let why = match reply.get("effect").and_then(|e| e.as_str()) {
        Some("waiting") => {
            "This vouch does not count yet. It starts by itself once your standing reaches\n\
             2.0 and, unless you are a founder, once you are vouched for; if that is true\n\
             already, with your next settled trade or vouch. Nobody has to do anything again."
        }
        Some("not_enrolled") => {
            "This vouch never counts: one of you was not enrolled when it was given. Once\n\
             the operator has enrolled them, vouch again."
        }
        Some("never") => {
            "This vouch never counts. The station's own key cannot vouch, nobody vouches\n\
             for themselves, and a revocation voids the vouches before it."
        }
        _ => "",
    };
    if !why.is_empty() {
        eprintln!("{why}");
    }
    let cost = reply.get("fake_cost_centi").and_then(|c| c.as_u64());
    if let Some(cost) = cost.filter(|&cost| cost > 0) {
        eprintln!(
            "If the operator ends this key as a fake, you lose what this vouch earned you and\n\
             {:.2} of attestation accuracy besides.",
            cost as f64 / 100.0
        );
    }
}

fn version_lines(daemon: Option<&str>) -> String {
    match daemon {
        Some(daemon) if daemon == RRN_VERSION => format!("station version: {daemon}\n"),
        Some(daemon) => format!(
            "station version: {daemon}\n\
             rrn version differs: {RRN_VERSION} (restart the station if you have just updated it)\n"
        ),
        None => format!(
            "station version: not reported, so the running station is older than \
             this rrn ({RRN_VERSION})\n"
        ),
    }
}

/// Prints either the raw JSON result (json mode) or the text rendering.
fn emit(
    fmt: Format,
    raw: &serde_json::Value,
    text: impl FnOnce(&serde_json::Value) -> Result<String>,
) -> Result<()> {
    match fmt {
        Format::Json => {
            let encoded = serde_json::to_string(raw).context("encode result")?;
            println!("{}", display::json(&encoded));
            Ok(())
        }
        Format::Text => {
            println!(
                "{}",
                display::keep_own_styles(&text(&display::safe_copy(raw))?)
            );
            Ok(())
        }
    }
}

fn parse<T: serde::de::DeserializeOwned>(v: &serde_json::Value) -> Result<T> {
    serde_json::from_value(v.clone()).context("decode daemon result")
}

// --- marketplace text rendering ---------------------------------------------
//
// One row per listing, columns aligned, no headers and no box drawing: the point
// is that `rrn browse | grep food | cut -f1` works. The listing id comes first on
// every row because it is the argument every other marketplace command takes.
//
// These read the daemon's JSON directly rather than deserializing into a struct.
// The view types on the station side carry `&'static str` tags and are
// `Serialize`-only, so there is no type to decode back into — see the note in
// `rrn_station::rpc`.

/// ANSI dim, for the identifiers and secondary columns.
const DIM: &str = "\x1b[2m";
/// ANSI bold, for a listing's title.
const BOLD: &str = "\x1b[1m";
/// ANSI reset.
const RESET: &str = "\x1b[0m";

/// Wraps `text` in an escape code, or returns it untouched when color is off.
fn paint(color: ColorMode, code: &str, text: &str) -> String {
    match color {
        ColorMode::Never => text.to_string(),
        ColorMode::Always => format!("{code}{text}{RESET}"),
    }
}

/// A JSON string field, or `""` when absent.
fn s(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string()
}

/// A JSON integer field, or `None` when absent or null.
fn i(v: &serde_json::Value, key: &str) -> Option<i64> {
    v.get(key).and_then(|x| x.as_i64())
}

// --- governance text rendering ----------------------------------------------

fn render_dropped_charter(begun: &serde_json::Value) -> String {
    let dropped = &begun["dropped"];
    if dropped.is_null() {
        return String::new();
    }
    let names = |list: &serde_json::Value, who: &serde_json::Value| {
        list.as_array().is_some_and(|l| l.contains(who))
    };
    let signed = dropped["signed_founders"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut out = format!(
        "dropped the pending charter for {} ({})\n",
        dropped["community_id"].as_str().unwrap_or("—"),
        dropped["charter_hash"].as_str().unwrap_or("—"),
    );
    if signed.is_empty() {
        out.push_str("  nobody had signed it\n");
    } else {
        out.push_str("  signed by, and no signature carries over:\n");
        for who in &signed {
            let next = if names(&begun["signed_founders"], who) {
                "has signed the new one"
            } else if names(&begun["founders"], who) {
                "ask them to sign the new one"
            } else {
                "not a founder of the new one"
            };
            out.push_str(&format!("    {}  {next}\n", who.as_str().unwrap_or("")));
        }
    }
    out.push('\n');
    out
}

const NAME_IS_PERMANENT: &str =
    "the community name can never be changed once the charter is adopted";

fn render_pending_charter(v: &serde_json::Value) -> String {
    if v.get("exists").and_then(|e| e.as_bool()) != Some(true) {
        return "no founding ceremony in progress (run governance charter-begin)".to_string();
    }
    let published = v["published"].as_bool().unwrap_or(false);
    let signed: std::collections::HashSet<&str> = v["signed_founders"]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str()).collect())
        .unwrap_or_default();
    let founders = v["founders"].as_array().cloned().unwrap_or_default();
    let threshold = v["threshold"].as_u64().unwrap_or(0);
    let community = v["community_id"].as_str().unwrap_or("—");

    let status = if published {
        "PUBLISHED".to_string()
    } else {
        format!(
            "pending — {} of {} founders signed (need {})",
            signed.len(),
            founders.len(),
            threshold,
        )
    };
    let hash = v["charter_hash"].as_str().unwrap_or("—");
    let mut out = format!(
        "{community} — founding charter\n  hash:     {hash}\n  status:   {status}\n  founders:"
    );
    for f in &founders {
        let a = f.as_str().unwrap_or("");
        let mark = if signed.contains(a) { "✓" } else { "·" };
        out.push_str(&format!("\n    {mark} {a}"));
    }
    if !published {
        out.push_str(&format!("\n  {NAME_IS_PERMANENT}"));
        if let Some(body) = v["body_hex"].as_str() {
            out.push_str(&format!(
                "\n  body_hex: {body}\n  (a station founder signs this with `rrn governance charter-sign --body <hex>`)"
            ));
        }
    }
    out
}

fn render_charter(v: &serde_json::Value) -> String {
    let c: CharterView = match serde_json::from_value(v.clone()) {
        Ok(c) => c,
        Err(_) => return "—".to_string(),
    };
    if !c.published {
        return "no charter published yet (the community is bootstrapping)".to_string();
    }
    let mut out = format!(
        "{} — charter v{}\n  hash:      {}\n  statute:   {}% quorum / {}% approval, {}d window, {}d delay\n  amendment: {}% quorum / {}% approval, {}d window\n  emergency: {}% approval\n  cosign:    {} established co-signers to publish",
        c.community_id,
        c.version,
        c.charter_hash.as_deref().unwrap_or("—"),
        c.statute_quorum_pct,
        c.statute_approval_pct,
        c.deliberation_window_days,
        c.implementation_delay_days,
        c.charter_quorum_pct,
        c.charter_approval_pct,
        c.charter_deliberation_window_days,
        c.emergency_threshold_pct,
        c.cosign_threshold,
    );
    if !c.founders.is_empty() {
        out.push_str(&format!("\n  founders:  {}", c.founders.join(", ")));
    }
    out
}

/// One proposal per line: id, kind, phase, running tally, title.
fn render_proposals(proposals: &serde_json::Value, color: ColorMode) -> String {
    let rows: Vec<ProposalSummary> = serde_json::from_value(proposals.clone()).unwrap_or_default();
    if rows.is_empty() {
        return "no proposals".to_string();
    }
    rows.iter()
        .map(|p| proposal_line(p, color))
        .collect::<Vec<_>>()
        .join("\n")
}

fn proposal_line(p: &ProposalSummary, color: ColorMode) -> String {
    let short: String = p.proposal_id.chars().take(12).collect();
    let t = &p.tally;
    let status = t.outcome.as_deref().unwrap_or(&p.phase);
    let enacted = if p.enacted { "  (enacted)" } else { "" };
    format!(
        "{}  {:<18}  {:<12}  {} y/{} n/{} a  {}{}",
        paint(color, DIM, &short),
        p.kind,
        status,
        t.yes,
        t.no,
        t.abstain,
        paint(color, BOLD, &p.title),
        enacted,
    )
}

/// One proposal in full: header, windows, tally, co-signers, body.
fn render_proposal_detail(v: &serde_json::Value) -> String {
    let d: ProposalDetail = match serde_json::from_value(v.clone()) {
        Ok(d) => d,
        Err(_) => return "—".to_string(),
    };
    let p = &d.summary;
    let t = &p.tally;
    let mut out = format!(
        "{}\n  id:         {}\n  author:     {}\n  kind:       {}{}\n  phase:      {}{}\n  window:     created {} → closes {}\n  effect:     {}\n  co-signers: {}\n  tally:      {} yes / {} no / {} abstain  (eligible {}, quorum {}, approval {})",
        p.title,
        p.proposal_id,
        p.author,
        p.kind,
        p.scope
            .as_deref()
            .map(|s| format!(" ({s})"))
            .unwrap_or_default(),
        p.phase,
        if p.enacted { " — enacted" } else { "" },
        p.created_at,
        p.voting_ends_at,
        p.implementation_at,
        p.cosigner_count,
        t.yes,
        t.no,
        t.abstain,
        t.eligible_voters,
        yesno(t.quorum_met),
        yesno(t.approval_met),
    );
    if let Some(outcome) = &t.outcome {
        out.push_str(&format!("\n  outcome:   {outcome}"));
    }
    if !d.cosigners.is_empty() {
        out.push_str(&format!("\n  endorsed by: {}", d.cosigners.join(", ")));
    }
    out.push_str(&format!(
        "\n  governed by: {}",
        p.governing_charter_hash.as_deref().unwrap_or("—")
    ));
    if let (Some(new), Some(amends)) = (&d.new_charter, &d.amends_charter_hash) {
        let from_version = d
            .charter_changes
            .iter()
            .find(|c| c.field == "version")
            .map_or_else(|| new.version.to_string(), |c| plain_json(&c.from));
        out.push_str(&format!(
            "\n  amends:     {amends} → {} (v{from_version} → v{})\n  chains:     {}",
            new.charter_hash.as_deref().unwrap_or("—"),
            new.version,
            if d.amendment_chains == Some(true) {
                "yes"
            } else {
                "no"
            },
        ));
        for c in &d.charter_changes {
            out.push_str(&format!(
                "\n    {}: {} → {}{}",
                c.field,
                plain_json(&c.from),
                plain_json(&c.to),
                effect_note(c.effect)
            ));
        }
        if d.charter_changes_unshown {
            out.push_str("\n    the two charters also differ in something not listed here");
        }
    }
    out.push_str(&format!("\n\n{}", d.body));
    out
}

fn effect_note(effect: Option<CharterEffect>) -> String {
    match effect {
        None => String::new(),
        Some(CharterEffect::InForce { from, to }) => format!("  (in force: {from} → {to})"),
        Some(CharterEffect::NoEffect { in_force }) => {
            format!("  (no effect: stays {in_force})")
        }
        Some(CharterEffect::FixedAtFounding) => {
            "  (no effect: the founding charter's value stands)".to_string()
        }
        Some(CharterEffect::Reordered) => "  (only the order changed)".to_string(),
    }
}

fn plain_json(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Null => "—".to_string(),
        other => other.to_string(),
    }
}

/// The statutes in force.
fn render_statutes(statutes: &serde_json::Value) -> String {
    let rows: Vec<StatuteSummary> = serde_json::from_value(statutes.clone()).unwrap_or_default();
    if rows.is_empty() {
        return "no statutes in force".to_string();
    }
    rows.iter()
        .map(|s| {
            let short: String = s.proposal_id.chars().take(12).collect();
            format!(
                "{}  {:<18}  enacted {}  {}",
                short, s.kind, s.implemented_at, s.title
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

// --- dispute text rendering -------------------------------------------------

/// One dispute per line: id, resolution status, jury tally, grievance.
fn render_disputes(disputes: &serde_json::Value, color: ColorMode) -> String {
    let rows: Vec<DisputeSummary> = serde_json::from_value(disputes.clone()).unwrap_or_default();
    if rows.is_empty() {
        return "no open disputes".to_string();
    }
    rows.iter()
        .map(|d| dispute_line(d, color))
        .collect::<Vec<_>>()
        .join("\n")
}

fn dispute_line(d: &DisputeSummary, color: ColorMode) -> String {
    let short: String = d.tx_id.chars().take(12).collect();
    let t = &d.tally;
    format!(
        "{}  {:<9}  {} up/{} rej/{} wait (of {})  {}",
        paint(color, DIM, &short),
        d.resolution,
        t.uphold,
        t.reject,
        t.awaiting,
        t.panel_size,
        paint(color, BOLD, &d.reason),
    )
}

/// One dispute in full: header, window, parties, jury, responses.
fn render_dispute_detail(v: &serde_json::Value) -> String {
    let d: DisputeDetail = match serde_json::from_value(v.clone()) {
        Ok(d) => d,
        Err(_) => return "—".to_string(),
    };
    let s = &d.summary;
    let t = &s.tally;
    let mut out = format!(
        "dispute on {}\n  status:   {}\n  raiser:   {}\n  sender:   {}\n  receiver: {}\n  window:   opened {} → jury until {}\n  reason:   {}\n  jury:     {} uphold / {} reject / {} awaiting  (panel {}, pool {})",
        s.tx_id,
        s.resolution,
        s.raiser,
        s.sender,
        s.receiver,
        s.opened_at,
        s.window_ends_at,
        s.reason,
        t.uphold,
        t.reject,
        t.awaiting,
        t.panel_size,
        d.eligible_pool_size,
    );
    if let Some(hash) = &s.evidence_hash {
        out.push_str(&format!("\n  evidence: {hash}"));
    }
    if d.panel.is_empty() {
        out.push_str(if d.eligible_pool_size == 0 {
            "\n  juror:    (nobody is eligible to judge this)"
        } else {
            "\n  juror:    (nobody called yet)"
        });
    } else {
        for seat in &d.panel {
            let short: String = seat.juror.chars().take(16).collect();
            out.push_str(&format!(
                "\n  juror:    {}…  {}  (called {})",
                short, seat.verdict, seat.seated_at
            ));
        }
    }
    for r in &d.responses {
        let short: String = r.responder.chars().take(16).collect();
        out.push_str(&format!("\n  response: {}…  {}", short, r.statement));
    }
    if let Some(e) = &d.escalation {
        out.push_str(&format!(
            "\n  escalation: {} by {}…  {} uphold / {} reject (of {})  least against {} / majority to uphold {}  closes {}",
            e.reason,
            e.initiator.chars().take(16).collect::<String>(),
            e.uphold,
            e.reject,
            e.eligible,
            if e.quorum_met { "met" } else { "unmet" },
            if e.approval_met { "yes" } else { "no" },
            e.closes_at,
        ));
    }
    out
}

fn render_equivocation_cases(cases: &serde_json::Value) -> String {
    let rows = cases.as_array().map(Vec::as_slice).unwrap_or_default();
    if rows.is_empty() {
        return "no equivocation cases".to_string();
    }
    rows.iter()
        .map(|c| {
            format!(
                "{}  {}  {}  round {}  {}",
                s(c, "case_id").chars().take(12).collect::<String>(),
                s(c, "subject"),
                s(c, "basis"),
                c["round"],
                s(c, "resolution"),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_equivocation_case(c: &serde_json::Value) -> String {
    let mut out = format!(
        "equivocation case {}\n  subject:    {}\n  basis:      {}",
        s(c, "case_id"),
        s(c, "subject"),
        s(c, "basis"),
    );
    if let Some(cert_id) = c.get("cert_id").and_then(|x| x.as_str()) {
        out.push_str(&format!("\n  cert:       {cert_id}"));
    }
    for id in c["attached"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default()
    {
        out.push_str(&format!("\n  record:     {}", id.as_str().unwrap_or("")));
    }
    out.push_str(&format!(
        "\n  status:     {}\n  round:      {} (opened {} → closes {})\n  pool:       {}",
        s(c, "resolution"),
        c["round"],
        c["round_opened_at"],
        c["round_closes_at"],
        c["eligible_pool_size"],
    ));
    if let Some(next) = c.get("next_reseat_round").and_then(|x| x.as_u64()) {
        out.push_str(&format!("\n  re-seat:    round {next}"));
    }
    let seats = c["panel"].as_array().map(Vec::as_slice).unwrap_or_default();
    if seats.is_empty() {
        out.push_str(if c["votes_hidden"] == true {
            "\n  juror:      (you are not one; jurors are not shown to members)"
        } else {
            "\n  juror:      (nobody is eligible to judge this)"
        });
    }
    for seat in seats {
        out.push_str(&format!(
            "\n  juror:      {}  {}  (called {})",
            s(seat, "juror"),
            s(seat, "verdict"),
            seat["seated_at"],
        ));
    }
    out
}

fn yesno(b: bool) -> &'static str {
    if b {
        "met"
    } else {
        "unmet"
    }
}

/// One browse row: id, price, surface, category, band, title.
fn card_line(card: &serde_json::Value, color: ColorMode) -> String {
    let id = s(card, "listing_id");
    // The first 12 hex chars are what a person retypes; the full id is in
    // `--format json` for anything that needs to be exact.
    let short = id.chars().take(12).collect::<String>();
    // Wide enough that `fmt_commons` right-aligns rather than pushing the row:
    // "-3.00 Commons" is 13 characters, and a subsidy is the widest common case.
    // Anything larger overflows the column and shifts its own row only.
    format!(
        "{}  {:>14}  {:<9}  {:<14}  {:<9}  {}",
        paint(color, DIM, &short),
        fmt_commons(i(card, "amount_centi").unwrap_or(0)),
        s(card, "surface"),
        s(card, "category"),
        s(card, "provider_band"),
        paint(color, BOLD, &s(card, "title")),
    )
}

/// Renders a `listings` array as browse rows, or a single explanatory line when
/// nothing matched — an empty stdout reads as a failure.
fn render_cards(listings: &serde_json::Value, color: ColorMode) -> String {
    let Some(rows) = listings.as_array() else {
        return "no listings".to_string();
    };
    if rows.is_empty() {
        return "no listings".to_string();
    }
    rows.iter()
        .map(|card| card_line(card, color))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Renders `my-listings` rows, which are browse rows plus the lifecycle state.
fn render_my_listings(listings: &serde_json::Value, color: ColorMode) -> String {
    let Some(rows) = listings.as_array() else {
        return "no listings".to_string();
    };
    if rows.is_empty() {
        return "no listings".to_string();
    }
    rows.iter()
        .map(|row| {
            format!(
                "{:<8}  {}",
                s(row, "state"),
                card_line(row, color).trim_end()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Renders `transactions` rows: id, state, the amount signed relative to the
/// viewer, the counterparty, and — for a marketplace payment — the listing it
/// settled (falling back to the memo). One greppable line each.
fn render_transactions(rows: &[TransactionRow], now: i64, yours: bool, color: ColorMode) -> String {
    if rows.is_empty() {
        return "no transactions".to_string();
    }
    rows.iter()
        .map(|r| {
            let short = r.id.chars().take(12).collect::<String>();
            let party = r.counterparty_address.chars().take(12).collect::<String>();
            // What the payment was for: the resolved listing title on a
            // marketplace payment, else the memo, else nothing.
            let for_ = r
                .listing_title
                .clone()
                .or_else(|| r.memo.clone())
                .unwrap_or_default();
            let ending = wallet::ended(r, now);
            let state = match ending {
                Some(how) => how.state(),
                None => &r.state,
            };
            let by = match ending.and_then(|how| how.by_me(r)).filter(|_| yours) {
                Some(true) => "  (by you)",
                Some(false) => "  (by them)",
                None => "",
            };
            format!(
                "{}  {:<9} {:>14}  {}  {}{by}",
                paint(color, DIM, &short),
                state,
                fmt_commons(r.amount_centi),
                paint(color, DIM, &party),
                paint(color, BOLD, &for_),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Renders one listing in full as `key: value` lines — greppable by field name,
/// which is what a detail view is actually used for from a shell.
fn render_detail(v: &serde_json::Value, color: ColorMode) -> String {
    let mut out = Vec::new();
    out.push(format!(
        "{:<24}{}",
        "title",
        paint(color, BOLD, &s(v, "title"))
    ));
    out.push(format!("{:<24}{}", "listing_id", s(v, "listing_id")));
    out.push(format!("{:<24}{}", "state", s(v, "state")));
    if let Some(reason) = v.get("close_reason").and_then(|x| x.as_str()) {
        out.push(format!("{:<24}{}", "close_reason", reason));
    }
    out.push(format!("{:<24}{}", "surface", s(v, "surface")));
    out.push(format!("{:<24}{}", "category", s(v, "category")));
    out.push(format!(
        "{:<24}{} ({})",
        "price",
        fmt_commons(i(v, "amount_centi").unwrap_or(0)),
        s(v, "pricing_model")
    ));
    out.push(format!(
        "{:<24}{}",
        "negotiable",
        v.get("negotiable")
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
    ));
    let availability = &v["availability"];
    out.push(format!(
        "{:<24}{}",
        "availability",
        s(availability, "status")
    ));
    if let Some(c) = i(availability, "capacity") {
        out.push(format!("{:<24}{}", "capacity", c));
    }
    if let Some(t) = i(availability, "next_slot") {
        out.push(format!("{:<24}{}", "next_slot", t));
    }
    out.push(format!("{:<24}{}", "provider", s(v, "provider")));
    out.push(format!(
        "{:<24}{} ({:.2})",
        "provider_band",
        s(v, "provider_band"),
        v.get("provider_composite")
            .and_then(|x| x.as_f64())
            .unwrap_or(0.0)
    ));
    out.push(format!(
        "{:<24}{}",
        "provider_vouches",
        i(v, "provider_vouches_received").unwrap_or(0)
    ));
    out.push(format!(
        "{:<24}{}",
        "oracle_tier",
        i(v, "oracle_tier").unwrap_or(0)
    ));
    out.push(format!(
        "{:<24}{:.2}",
        "min_reputation",
        v.get("min_reputation")
            .and_then(|x| x.as_f64())
            .unwrap_or(0.0)
    ));
    out.push(format!(
        "{:<24}{}",
        "community_member_only",
        v.get("community_member_only")
            .and_then(|x| x.as_bool())
            .unwrap_or(false)
    ));
    out.push(format!(
        "{:<24}{}",
        "created_at",
        i(v, "created_at").unwrap_or(0)
    ));
    if let Some(t) = i(v, "expires_at") {
        out.push(format!("{:<24}{}", "expires_at", t));
    }
    let description = s(v, "description");
    if !description.is_empty() {
        out.push(format!("{:<24}{}", "description", description));
    }
    out.join("\n")
}

/// Renders `matches` as one need header followed by its indented matches, so a
/// call with no argument (every need at once) stays readable.
fn render_matches(needs: &serde_json::Value, color: ColorMode) -> String {
    let Some(rows) = needs.as_array() else {
        return "no needs announced".to_string();
    };
    if rows.is_empty() {
        return "no needs announced".to_string();
    }
    let mut out = Vec::new();
    for need in rows {
        let ceiling = match i(need, "max_price_centi") {
            Some(c) => format!(" under {}", fmt_commons(c)),
            None => String::new(),
        };
        let expired = need
            .get("expired")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        out.push(format!(
            "need {} {} x{}{}{}",
            i(need, "seq").unwrap_or(0),
            s(need, "category"),
            i(need, "quantity_needed").unwrap_or(0),
            ceiling,
            if expired { "  (expired)" } else { "" },
        ));
        let listings = need["listings"]
            .as_array()
            .map(|a| a.as_slice())
            .unwrap_or(&[]);
        if listings.is_empty() {
            out.push("    no matches".to_string());
        } else {
            for card in listings {
                out.push(format!("    {}", card_line(card, color)));
            }
        }
    }
    out.join("\n")
}

/// Renders `inquiries` rows: state, the caller's role, the price on the table,
/// the counterparty, and the listing title — one greppable line each.
fn render_inquiries(inquiries: &serde_json::Value, color: ColorMode) -> String {
    let Some(rows) = inquiries.as_array() else {
        return "no inquiries".to_string();
    };
    if rows.is_empty() {
        return "no inquiries".to_string();
    }
    rows.iter()
        .map(|row| {
            let offer = i(row, "latest_offer_centi")
                .map(fmt_commons)
                .unwrap_or_else(|| "—".to_string());
            format!(
                "{}  {:<8} {:<9} {:>12}  {}  {}",
                s(row, "inquiry_id"),
                s(row, "state"),
                s(row, "role"),
                offer,
                s(row, "counterparty"),
                paint(color, BOLD, &s(row, "listing_title")),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Renders one inquiry thread: a header of who and where it stands, then the
/// messages in order, each tagged with the side that sent it and any offer.
fn render_thread(v: &serde_json::Value, color: ColorMode) -> String {
    let buyer = s(v, "buyer");
    let mut out = vec![
        format!("{:<14}{}", "inquiry_id", s(v, "inquiry_id")),
        format!(
            "{:<14}{}",
            "listing",
            paint(color, BOLD, &s(v, "listing_title"))
        ),
        format!(
            "{:<14}{} ({})",
            "listed_price",
            fmt_commons(i(v, "listed_amount_centi").unwrap_or(0)),
            if v.get("negotiable")
                .and_then(|x| x.as_bool())
                .unwrap_or(false)
            {
                "negotiable"
            } else {
                "fixed price"
            }
        ),
        format!("{:<14}{}", "buyer", buyer),
        format!("{:<14}{}", "provider", s(v, "provider")),
        format!("{:<14}{}", "state", s(v, "state")),
    ];
    if let Some(outcome) = v.get("outcome").and_then(|x| x.as_str()) {
        out.push(format!("{:<14}{}", "outcome", outcome));
    }
    if let Some(p) = i(v, "final_price_centi") {
        out.push(format!("{:<14}{}", "final_price", fmt_commons(p)));
    }
    if let Some(t) = i(v, "sign_up_by") {
        out.push(format!("{:<14}{}", "sign_up_by", t));
    }
    if let Some(t) = i(v, "yes_taken_back_at") {
        out.push(format!("{:<14}{}", "taken_back", t));
    }
    out.push(String::new());

    // The opening is the buyer's, by definition.
    out.push(format!(
        "[buyer]    {}",
        message_line(&s(v, "initial_message"), i(v, "initial_offer_centi"))
    ));
    if let Some(msgs) = v.get("messages").and_then(|x| x.as_array()) {
        for m in msgs {
            let who = if s(m, "sender") == buyer {
                "buyer"
            } else {
                "provider"
            };
            out.push(format!(
                "[{:<8}] {}",
                who,
                message_line(&s(m, "body"), i(m, "counter_offer_centi"))
            ));
        }
    }
    out.join("\n")
}

/// A message body prefixed with its offer, when it carried one.
fn message_line(body: &str, offer_centi: Option<i64>) -> String {
    match offer_centi {
        Some(o) => {
            let offer = format!("(offer {})", fmt_commons(o));
            if body.trim().is_empty() {
                offer
            } else {
                format!("{offer} {body}")
            }
        }
        None => body.to_string(),
    }
}

/// Renders `contracts` rows: state, the caller's role, the per-period price, how
/// many periods have been charged, the counterparty, and the listing title. A
/// contract with a due period not yet charged is marked `in-arrears`.
fn render_contracts(contracts: &serde_json::Value, color: ColorMode) -> String {
    let Some(rows) = contracts.as_array() else {
        return "no contracts".to_string();
    };
    if rows.is_empty() {
        return "no contracts".to_string();
    }
    rows.iter()
        .map(|row| {
            let charged = i(row, "periods_charged").unwrap_or(0);
            let total = charged + i(row, "periods_remaining").unwrap_or(0);
            let arrears = if in_arrears(row) { " (in-arrears)" } else { "" };
            format!(
                "{}  {:<11} {:<9} {:>10}/period  {}/{} charged{}  {}  {}",
                s(row, "contract_id"),
                s(row, "state"),
                s(row, "role"),
                fmt_commons(i(row, "commons_per_period_centi").unwrap_or(0)),
                charged,
                total,
                arrears,
                s(row, "counterparty"),
                paint(color, BOLD, &s(row, "listing_title")),
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Renders one contract in full: the terms, where it stands, and any free-form
/// notes the buyer recorded. Timestamps are raw unix seconds, as elsewhere.
fn render_contract(v: &serde_json::Value, color: ColorMode) -> String {
    let mut out = vec![
        format!(
            "{:<24}{}",
            "listing",
            paint(color, BOLD, &s(v, "listing_title"))
        ),
        format!("{:<24}{}", "contract_id", s(v, "contract_id")),
        format!("{:<24}{}", "inquiry_id", s(v, "inquiry_id")),
        format!("{:<24}{}", "state", s(v, "state")),
        format!("{:<24}{}", "buyer", s(v, "buyer")),
        format!("{:<24}{}", "provider", s(v, "provider")),
        format!(
            "{:<24}{} (every {}s)",
            "cadence",
            s(v, "frequency"),
            i(v, "period_secs").unwrap_or(0)
        ),
        format!(
            "{:<24}{}/period",
            "price",
            fmt_commons(i(v, "commons_per_period_centi").unwrap_or(0))
        ),
        format!(
            "{:<24}{} charged, {} left of {}",
            "periods",
            i(v, "periods_charged").unwrap_or(0),
            i(v, "periods_remaining").unwrap_or(0),
            i(v, "duration_periods").unwrap_or(0)
        ),
        format!(
            "{:<24}{} days",
            "notice",
            i(v, "notice_period_days").unwrap_or(0)
        ),
        format!(
            "{:<24}{}",
            "penalty",
            fmt_commons(i(v, "early_termination_penalty_centi").unwrap_or(0))
        ),
        format!("{:<24}{}", "started_at", i(v, "started_at").unwrap_or(0)),
    ];
    if let Some(t) = i(v, "next_charge_due") {
        out.push(format!("{:<24}{}", "next_charge_due", t));
    }
    if in_arrears(v) {
        out.push(format!(
            "{:<24}a due period is not yet charged (awaiting the sweep, or held at the debt floor)",
            "in_arrears"
        ));
    }
    if let Some(t) = i(v, "terminating_effective_at") {
        out.push(format!("{:<24}{}", "terminating_at", t));
    }
    if let Some(why) = v.get("may_leave_at_once").and_then(|x| x.as_str()) {
        out.push(format!(
            "{:<24}{why}: terminate-contract ends it now with no fee",
            "may_leave_at_once"
        ));
    }
    if let Some(r) = v.get("ended_reason").and_then(|x| x.as_str()) {
        out.push(format!("{:<24}{}", "ended_reason", r));
    }
    if let Some(b) = v.get("terminated_by").and_then(|x| x.as_str()) {
        out.push(format!("{:<24}{}", "terminated_by", b));
    }
    if let Some(e) = v.get("ended_early").and_then(|x| x.as_bool()) {
        out.push(format!("{:<24}{}", "ended_early", e));
    }
    if let Some(t) = i(v, "ended_at") {
        out.push(format!("{:<24}{}", "ended_at", t));
    }
    if let Some(metrics) = v.get("performance_metrics").and_then(|x| x.as_object()) {
        if !metrics.is_empty() {
            out.push(String::new());
            out.push("metrics".to_string());
            for (k, val) in metrics {
                out.push(format!("  {:<22}{}", k, val.as_str().unwrap_or("")));
            }
        }
    }
    out.join("\n")
}

/// Whether a contract view reports a due period not yet charged.
fn in_arrears(v: &serde_json::Value) -> bool {
    v.get("in_arrears")
        .and_then(|x| x.as_bool())
        .unwrap_or(false)
}

/// Parses a `key=value` metric pair for `rrn contract --metric`. The key may not
/// be empty; the value may (a bare `note=` records an empty note).
fn parse_kv(s: &str) -> std::result::Result<(String, String), String> {
    match s.split_once('=') {
        Some((k, v)) if !k.is_empty() => Ok((k.to_string(), v.to_string())),
        _ => Err(format!("expected key=value, got {s:?}")),
    }
}

/// Parses a point value (a reputation composite, e.g. `1.5`) from the same
/// two-decimal grammar amounts use, so `1.5` and `1.50` both mean 1.5 points.
fn parse_points(s: &str) -> Result<f32> {
    Ok(parse_signed_amount(s)? as f32 / 100.0)
}

/// Parses a moment: `YYYY-MM-DD`, a `+<N>d` offset from now, or raw unix seconds.
///
/// A bare date means the **end** of that day in UTC, because that is what a
/// person means by "valid until the 30th" — a listing or need that stopped
/// mattering at midnight as the day began would surprise everyone.
fn parse_when(s: &str) -> Result<i64> {
    let s = s.trim();
    if let Some(days) = s.strip_prefix('+').and_then(|d| d.strip_suffix('d')) {
        let days: i64 = days
            .parse()
            .with_context(|| format!("invalid day offset {s:?}"))?;
        let now = unix_now();
        return days
            .checked_mul(86_400)
            .and_then(|offset| now.checked_add(offset))
            .ok_or_else(|| anyhow!("day offset {s:?} is out of range"));
    }
    if let Some((y, rest)) = s.split_once('-') {
        let (m, d) = rest
            .split_once('-')
            .ok_or_else(|| anyhow!("invalid date {s:?}: expected YYYY-MM-DD"))?;
        let year: i64 = y
            .parse()
            .with_context(|| format!("invalid year in {s:?}"))?;
        let month: i64 = m
            .parse()
            .with_context(|| format!("invalid month in {s:?}"))?;
        let day: i64 = d.parse().with_context(|| format!("invalid day in {s:?}"))?;
        if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return Err(anyhow!("invalid date {s:?}"));
        }
        if year > 9999 {
            return Err(anyhow!("year in {s:?} is out of range"));
        }
        // End of that day: the last second it is still that date in UTC.
        return Ok(days_from_civil(year, month, day) * 86_400 + 86_399);
    }
    s.parse::<i64>()
        .with_context(|| format!("invalid date or unix seconds {s:?}"))
}

/// Days since the Unix epoch for a civil (proleptic Gregorian) date.
///
/// Howard Hinnant's `days_from_civil`, which is exact for every date the network
/// will see and needs no date library — the workspace has none, and one date
/// conversion is not the reason to add one.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parses a Commons amount (`<int>` or `<int>.<1-2 digits>`) into centicommons.
///
/// Accepts `3`, `3.5`, `3.50`, `0.01`. Rejects empty input, more than two
/// fractional digits (`3.001`), trailing junk (`3.5x`), and negatives.
fn parse_amount(s: &str) -> Result<i64> {
    let s = s.trim();
    if s.is_empty() {
        return Err(anyhow!("empty amount"));
    }
    let (whole, frac) = match s.split_once('.') {
        // A decimal point with no digits after it (`3.`) is malformed.
        Some((_, "")) => return Err(anyhow!("invalid amount {s:?}: digits required after '.'")),
        Some((w, f)) => (w, f),
        None => (s, ""),
    };
    if whole.is_empty() || !whole.chars().all(|c| c.is_ascii_digit()) {
        return Err(anyhow!("invalid amount {s:?}: whole part must be digits"));
    }
    if frac.len() > 2 || !frac.chars().all(|c| c.is_ascii_digit()) {
        return Err(anyhow!(
            "invalid amount {s:?}: at most two digits after the decimal point"
        ));
    }
    let commons: i64 = whole.parse().context("amount too large")?;
    // Pad the fractional part to exactly two digits: "5" → 50, "" → 0.
    let centi: i64 = match frac.len() {
        0 => 0,
        1 => frac.parse::<i64>().unwrap() * 10,
        _ => frac.parse::<i64>().unwrap(),
    };
    commons
        .checked_mul(100)
        .and_then(|c| c.checked_add(centi))
        .ok_or_else(|| anyhow!("amount too large"))
}

/// Parses a Commons amount that may be negative, for the marketplace.
///
/// A leading `-` is accepted here and refused by [`parse_amount`] because the two
/// answer different questions: a payment's direction is which way it is
/// addressed, never a negative number, while a `commons`-surface listing at a
/// negative price is a subsidy — the community paying a member to take a
/// responsibility on. The station still refuses a negative price on the other two
/// surfaces (ADR-0010); this only declines to make that judgment in the client.
fn parse_signed_amount(s: &str) -> Result<i64> {
    match s.trim().strip_prefix('-') {
        Some(rest) => Ok(-parse_amount(rest)?),
        None => parse_amount(s),
    }
}

const BACKUP_INTERVAL_SECS: i64 = 24 * 60 * 60;
const BACKUP_GRACE_SECS: i64 = 12 * 60 * 60;
const BACKUP_OVERDUE_SECS: i64 = BACKUP_INTERVAL_SECS + BACKUP_GRACE_SECS;
/// How far ahead of the station's clock a record may be before it is not believed.
const CLOCK_SLACK_SECS: i64 = 5 * 60;

/// A record from the future counts: it would never grow old enough.
fn backup_is_late(backup: &LastBackup) -> bool {
    backup.age_secs < -CLOCK_SLACK_SECS || backup.age_secs > BACKUP_OVERDUE_SECS
}

fn describe_backup(last: Option<&LastBackup>) -> String {
    let Some(backup) = last else {
        return "none recorded".to_string();
    };
    let hours = backup.age_secs / 3600;
    let age = if backup.age_secs < -CLOCK_SLACK_SECS {
        "dated in the future (check the clock)".to_string()
    } else if hours < 48 {
        format!("{hours} h ago")
    } else {
        format!("{} days ago", hours / 24)
    };
    let place = match &backup.copied_to {
        Some(to) => format!("copied to {to}"),
        None => "on this machine only".to_string(),
    };
    let late = if backup_is_late(backup) {
        " — OVERDUE"
    } else {
        ""
    };
    format!("{age}, {place}{late}")
}

fn default_socket() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".railroad").join("station").join("station.sock")
}

/// The sheet a push's answer names, and whether it was written out.
struct AnswerSheet {
    sheet: String,
    written: bool,
}

/// The QR lines for the answers that came back, and the sheet each names. A peer
/// can send one too large for paper, which is left out so that it does not keep
/// back the rest.
fn answer_sheets(answers_hex: &[String]) -> Result<(Vec<String>, Vec<AnswerSheet>)> {
    let mut lines = Vec::new();
    let mut answers = Vec::new();
    for answer in answers_hex {
        let bytes = rrn_station::core::unhex(answer).context("answer is not hex")?;
        let sheet = SealedAnswer::parse(bytes.clone())
            .ok()
            .and_then(|a| a.delivery_id())
            .map_or_else(|| "-".to_string(), |id| rrn_protocol::paper::hash_id8(&id));
        let chunks =
            rrn_protocol::paper::encode_chunks(rrn_protocol::paper::PaperKind::Receipt, &bytes);
        answers.push(AnswerSheet {
            sheet,
            written: chunks.is_ok(),
        });
        lines.extend(chunks.unwrap_or_default());
    }
    Ok((lines, answers))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reply_from_an_older_station_is_still_read() {
        let reply = |active: bool| -> GovEmergencyActionResult {
            serde_json::from_value(json!({ "declaration_hash": "ab", "active": active })).unwrap()
        };
        assert_eq!(emergency_outcome(&reply(true)), "in force");
        // An older station also answers `false` for every co-signed request to
        // end, whether or not the emergency still runs.
        assert_eq!(
            emergency_outcome(&reply(false)),
            "the station is older than this command: restart it, then see emergency-status"
        );
        assert_eq!(
            emergency_lapse_said(&reply(false)),
            "lapse ab raised: the emergency has ended"
        );
        assert_eq!(
            emergency_lapse_said(&reply(true)),
            "lapse ab raised — co-sign it to end the emergency (in force)"
        );
    }

    #[test]
    fn the_status_line_says_how_old_the_backup_is_and_where_it_went() {
        let backup = |age_secs, copied_to: Option<&str>| LastBackup {
            at: 0,
            age_secs,
            copied_to: copied_to.map(str::to_string),
        };
        assert_eq!(describe_backup(None), "none recorded");
        assert_eq!(
            describe_backup(Some(&backup(7_200, Some("pi@shed:backups")))),
            "2 h ago, copied to pi@shed:backups"
        );
        assert_eq!(
            describe_backup(Some(&backup(BACKUP_OVERDUE_SECS, None))),
            "36 h ago, on this machine only"
        );
        assert_eq!(
            describe_backup(Some(&backup(3 * 86_400, Some("/mnt/stick")))),
            "3 days ago, copied to /mnt/stick — OVERDUE"
        );
        assert_eq!(
            describe_backup(Some(&backup(-86_400, None))),
            "dated in the future (check the clock), on this machine only — OVERDUE"
        );
    }

    #[test]
    fn an_answer_too_large_for_paper_does_not_keep_back_the_rest() {
        // The form byte, then a delivery id and a box of the same byte.
        let answers = [50_000, 403].map(|len| "02".repeat(len));
        let (lines, named) = answer_sheets(&answers).unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(
            named.iter().map(|a| a.written).collect::<Vec<_>>(),
            [false, true]
        );
    }

    #[test]
    fn status_says_when_the_daemon_is_another_build() {
        assert_eq!(
            version_lines(Some(RRN_VERSION)),
            format!("station version: {RRN_VERSION}\n")
        );
        let other = version_lines(Some("0.0.9 (0123456789ab)"));
        assert!(other.contains("station version: 0.0.9 (0123456789ab)\n"));
        assert!(other.contains("differs"), "{other}");
        assert!(version_lines(None).contains("not reported"));
    }

    #[test]
    fn an_equivocation_case_renders_as_a_row_and_in_full() {
        let case = serde_json::json!({
            "case_id": "ab".repeat(32),
            "subject": "rrn1subject",
            "basis": "cert_return",
            "cert_id": "cd".repeat(32),
            "attached": ["ab".repeat(32)],
            "round": 0,
            "round_opened_at": 1000,
            "round_closes_at": 1_210_600,
            "panel": [{ "juror": "rrn1juror", "seated_at": 1000, "verdict": "overturn" }],
            "eligible_pool_size": 3,
            "resolution": "lapsed",
            "next_reseat_round": 1,
        });
        assert_eq!(
            render_equivocation_cases(&serde_json::json!([case])),
            format!(
                "{}  rrn1subject  cert_return  round 0  lapsed",
                "ab".repeat(6)
            )
        );
        assert_eq!(
            render_equivocation_cases(&serde_json::json!([])),
            "no equivocation cases"
        );
        let shown = render_equivocation_case(&case);
        assert!(
            shown.contains(&format!("\n  cert:       {}", "cd".repeat(32))),
            "{shown}"
        );
        assert!(shown.contains("\n  re-seat:    round 1"), "{shown}");
        assert!(
            shown.ends_with("\n  juror:      rrn1juror  overturn  (called 1000)"),
            "{shown}"
        );
    }

    #[test]
    fn render_proposal_detail_lists_charter_changes() {
        let (v1, v2) = ("a1".repeat(32), "b2".repeat(32));
        let tally = serde_json::json!({
            "yes": 4, "no": 0, "abstain": 0, "eligible_voters": 4,
            "quorum_met": true, "approval_met": true,
        });
        let amendment = serde_json::json!({
            "proposal_id": "c3".repeat(32),
            "author": "rrn1author",
            "title": "Raise the statute bar",
            "kind": "charter_amendment",
            "created_at": 100,
            "voting_ends_at": 200,
            "implementation_at": 300,
            "phase": "voting",
            "published": true,
            "cosigner_count": 3,
            "tally": tally,
            "enacted": false,
            "governing_charter_hash": v1,
            "new_charter_hash": v2,
            "body": "Details.",
            "cosigners": [],
            "new_charter": {
                "published": true, "version": 2, "charter_hash": v2,
                "community_id": "commons", "founding_principles": [], "rights_floor": [],
                "founders": ["rrn1founder"], "statute_quorum_pct": 30,
                "statute_approval_pct": 60, "deliberation_window_days": 10,
                "implementation_delay_days": 7, "emergency_threshold_pct": 67,
                "charter_quorum_pct": 50, "charter_approval_pct": 75,
                "charter_deliberation_window_days": 30, "cosign_threshold": 3,
            },
            "amends_charter_hash": v1,
            "amendment_chains": true,
            "charter_changes": [
                { "field": "version", "from": 1, "to": 2 },
                { "field": "statute_approval_pct", "from": 50, "to": 60 },
                { "field": "deliberation_window_days", "from": 7, "to": 10 },
                { "field": "previous_hash", "from": null, "to": v1 },
            ],
        });
        let out = render_proposal_detail(&amendment);
        let expected = format!(
            "  governed by: {v1}\n  amends:     {v1} → {v2} (v1 → v2)\n  chains:     yes\n    version: 1 → 2\n    statute_approval_pct: 50 → 60\n    deliberation_window_days: 7 → 10\n    previous_hash: — → {v1}\n\nDetails."
        );
        assert!(out.ends_with(&expected), "{out}");

        let mut limited = amendment.clone();
        limited["charter_changes"] = serde_json::json!([
            { "field": "founding_principles", "from": ["a", "b"], "to": ["b", "a"],
              "effect": { "kind": "reordered" } },
            { "field": "emergency_threshold_pct", "from": 80, "to": 1,
              "effect": { "kind": "in_force", "from": 80, "to": 67 } },
            { "field": "emergency_quorum_pct", "from": 50, "to": 1,
              "effect": { "kind": "no_effect", "in_force": 50 } },
            { "field": "max_consecutive_renewals", "from": 2, "to": 0,
              "effect": { "kind": "fixed_at_founding" } },
        ]);
        limited["charter_changes_unshown"] = serde_json::json!(true);
        let out = render_proposal_detail(&limited);
        for line in [
            r#"founding_principles: ["a","b"] → ["b","a"]  (only the order changed)"#,
            "emergency_threshold_pct: 80 → 1  (in force: 80 → 67)",
            "emergency_quorum_pct: 50 → 1  (no effect: stays 50)",
            "max_consecutive_renewals: 2 → 0  (no effect: the founding charter's value stands)",
            "the two charters also differ in something not listed here",
        ] {
            assert!(out.contains(&format!("\n    {line}\n")), "{line}: {out}");
        }

        let mut broken = amendment.clone();
        broken["amendment_chains"] = serde_json::json!(false);
        assert!(render_proposal_detail(&broken).contains("\n  chains:     no\n"));

        let mut statute = amendment;
        for key in [
            "new_charter",
            "new_charter_hash",
            "amends_charter_hash",
            "amendment_chains",
            "charter_changes",
        ] {
            statute.as_object_mut().unwrap().remove(key);
        }
        statute["kind"] = serde_json::json!("statute");
        let out = render_proposal_detail(&statute);
        assert!(
            out.ends_with(&format!("  governed by: {v1}\n\nDetails.")),
            "{out}"
        );
        assert!(!out.contains("amends:"));
    }

    #[test]
    fn parses_valid_amounts() {
        assert_eq!(parse_amount("3").unwrap(), 300);
        assert_eq!(parse_amount("3.5").unwrap(), 350);
        assert_eq!(parse_amount("3.50").unwrap(), 350);
        assert_eq!(parse_amount("0.01").unwrap(), 1);
        assert_eq!(parse_amount("0").unwrap(), 0);
        assert_eq!(parse_amount("12.00").unwrap(), 1200);
    }

    #[test]
    fn rejects_invalid_amounts() {
        for bad in ["3.5x", "3.001", "", ".", "-3", "3.", "abc", "3.5.5"] {
            assert!(parse_amount(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn signed_amounts_allow_the_commons_subsidy_case() {
        assert_eq!(parse_signed_amount("2.50").unwrap(), 250);
        assert_eq!(parse_signed_amount("-2.50").unwrap(), -250);
        assert_eq!(parse_signed_amount("-0.01").unwrap(), -1);
        // The grammar is otherwise the same, so the same junk is refused.
        for bad in ["-3.001", "-", "-abc", "--3"] {
            assert!(
                parse_signed_amount(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn points_come_from_the_same_two_decimal_grammar() {
        assert_eq!(parse_points("1.5").unwrap(), 1.5);
        assert_eq!(parse_points("1.50").unwrap(), 1.5);
        assert_eq!(parse_points("0").unwrap(), 0.0);
        assert_eq!(parse_points("3.50").unwrap(), 3.5);
    }

    #[test]
    fn a_replaced_charter_says_who_still_has_to_sign() {
        let said = render_dropped_charter(&serde_json::json!({
            "founders": ["rrn1station", "rrn1bea"],
            "signed_founders": ["rrn1station"],
            "dropped": {
                "community_id": "maple-stret",
                "charter_hash": "abc",
                "signed_founders": ["rrn1station", "rrn1bea", "rrn1gone"],
            },
        }));
        let line = |who: &str| said.lines().find(|l| l.contains(who)).unwrap();
        assert!(
            line("rrn1station").ends_with("has signed the new one"),
            "{said}"
        );
        assert!(
            line("rrn1bea").ends_with("ask them to sign the new one"),
            "{said}"
        );
        assert!(
            line("rrn1gone").ends_with("not a founder of the new one"),
            "{said}"
        );
    }

    #[test]
    fn civil_dates_convert_to_the_right_epoch_day() {
        // Anchors: the epoch itself, a leap day, and a century non-leap year.
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
    }

    #[test]
    fn a_bare_date_means_the_end_of_that_day() {
        // 2026-07-29 23:59:59 UTC. A need "valid until the 29th" that expired as
        // the 29th began would surprise everyone.
        let end_of_day = parse_when("2026-07-29").unwrap();
        assert_eq!(end_of_day % 86_400, 86_399);
        assert_eq!(end_of_day, days_from_civil(2026, 7, 29) * 86_400 + 86_399);
    }

    #[test]
    fn a_moment_can_also_be_an_offset_or_raw_seconds() {
        // Raw unix seconds pass through untouched.
        assert_eq!(parse_when("1800000000").unwrap(), 1_800_000_000);

        // `+Nd` is relative to now, so assert the span rather than the value.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let in_30_days = parse_when("+30d").unwrap();
        assert!((in_30_days - (now + 30 * 86_400)).abs() <= 2);
    }

    #[test]
    fn rejects_moments_that_are_not_dates() {
        for bad in [
            "2026-13-01",
            "2026-07-32",
            "2026-07",
            "not-a-date",
            "+xd",
            "",
        ] {
            assert!(parse_when(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    #[test]
    fn refuses_a_moment_past_the_end_of_time() {
        for absurd in [
            "+9223372036854775807d",
            "+200000000000000d",
            "9223372036854775807-01-01",
            "+-9223372036854775807d",
            "300000000000000-01-01",
        ] {
            let refused = parse_when(absurd).expect_err(absurd).to_string();
            assert!(refused.contains("out of range"), "{absurd:?}: {refused}");
        }
    }

    #[test]
    fn browse_rows_are_plain_unless_color_is_asked_for() {
        let card = serde_json::json!({
            "listing_id": "abcdef0123456789",
            "amount_centi": 250,
            "surface": "goods",
            "category": "food",
            "provider_band": "New",
            "title": "Winter squash",
        });
        let plain = card_line(&card, ColorMode::Never);
        assert!(plain.contains("Winter squash"));
        assert!(plain.contains("2.50 Commons"));
        // The short id is what a person retypes; the full one is in JSON mode.
        assert!(plain.contains("abcdef012345"));
        assert!(!plain.contains('\x1b'), "default output must be plain");
        assert!(card_line(&card, ColorMode::Always).contains('\x1b'));
    }

    #[test]
    fn an_empty_result_says_so_rather_than_printing_nothing() {
        // Empty stdout reads as a failure; these commands succeed with nothing
        // to show, which is a different thing and has to look different.
        assert_eq!(
            render_cards(&serde_json::json!([]), ColorMode::Never),
            "no listings"
        );
        assert_eq!(
            render_my_listings(&serde_json::json!([]), ColorMode::Never),
            "no listings"
        );
        assert_eq!(
            render_matches(&serde_json::json!([]), ColorMode::Never),
            "no needs announced"
        );
        assert_eq!(
            render_transactions(&[], 0, true, ColorMode::Never),
            "no transactions"
        );
    }

    #[test]
    fn a_transaction_row_leads_with_its_listing_then_falls_back_to_memo() {
        let base = TransactionRow {
            id: "abcdef0123456789".into(),
            counterparty_address: "rrn1counterparty000".into(),
            direction: "out".into(),
            amount_centi: -400,
            memo: Some("Fresh eggs · #a63d8d06".into()),
            listing_id: Some("3c3738c4".into()),
            listing_title: Some("Fresh eggs".into()),
            cert_id: None,
            state: "settled".into(),
            oracle_tier: 1,
            timestamp: 1_000,
            expires_at: None,
            confirmed_at: None,
            settle_by: None,
            settlement_window_secs: None,
            settled_at: Some(1_010),
            cancel_reason: None,
            cancelled_at: None,
            nonce: 0,
        };
        // The resolved listing title wins over the memo.
        let with_title =
            render_transactions(std::slice::from_ref(&base), 0, true, ColorMode::Never);
        assert!(with_title.contains("Fresh eggs"), "{with_title}");
        assert!(with_title.contains("-4.00 Commons"), "{with_title}");
        assert!(with_title.contains("abcdef012345"), "{with_title}");

        // A direct pay with no listing shows the memo instead.
        let direct = TransactionRow {
            listing_id: None,
            listing_title: None,
            memo: Some("lunch".into()),
            ..base
        };
        let out = render_transactions(&[direct], 0, true, ColorMode::Never);
        assert!(out.contains("lunch"), "{out}");
    }

    #[test]
    fn a_need_with_no_matches_says_that_under_its_own_header() {
        let needs = serde_json::json!([{
            "seq": 7,
            "category": "food",
            "quantity_needed": 6,
            "max_price_centi": 300,
            "valid_until": 1_800_000_000i64,
            "expired": true,
            "listings": [],
        }]);
        let out = render_matches(&needs, ColorMode::Never);
        assert!(out.contains("need 7 food x6"), "{out}");
        assert!(out.contains("under 3.00 Commons"), "{out}");
        assert!(out.contains("(expired)"), "{out}");
        assert!(out.contains("no matches"), "{out}");
    }

    #[test]
    fn the_emergency_report_says_how_each_measure_came_out() {
        let measure = |title: &str, result: &str| json!({ "proposal_id": "p", "title": title, "expires_at": 0, "result": result });
        let report = json!({ "activations": [{
            "emergency": {},
            "cosigners": [],
            "measures": [
                measure("Hall", "passed"),
                measure("Road", "failed"),
                measure("Pump", "not_published"),
                measure("Well", "open"),
            ],
        }] });
        let out = render_emergency_report(&report);
        for line in [
            "Hall [passed]",
            "Road [did not pass]",
            "Pump [never opened for a vote: too few co-signers]",
            "Well [still open]",
        ] {
            assert!(out.contains(line), "{out}");
        }
    }

    #[test]
    fn the_emergency_status_lists_what_the_limits_stopped() {
        let status = json!({ "stopped_declarations": [{
            "declaration_hash": "abc", "author": "rrn1author", "stopped_at": 7,
        }] });
        let out = render_emergency_status(&status);
        assert!(
            out.contains("stopped by the limits: abc\n  from rrn1author  stopped_at: 7"),
            "{out}"
        );
    }
}
