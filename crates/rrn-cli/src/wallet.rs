//! `rrn wallet` — the self-custody CLI member wallet (ADR-0028).
//!
//! The member device that is a *laptop, not a phone*: it holds its own Ed25519
//! key (in an `EncryptedWallet` `member.rrnwallet`, exactly the mobile format),
//! signs payments/confirmations/votes/disputes offline into a durable,
//! hash-chained outbox (`rrn-storage`'s `OutboxStore` over its own `wallet.db`),
//! carries them to the station on paper or a DTN bundle, and — online — pairs
//! and syncs over the ADR-0008 sealed channel like a phone
//! ([`rrn_station::channel_client`]).
//!
//! This is the one CLI role that holds a key and opens a database; the operator
//! console (the rest of `rrn`) holds neither, and the `paper` module stays a
//! verify-only courier tool. The arrow between the two is one-directional: this
//! module *calls* `paper`'s render helpers; `paper` never calls this one.
//!
//! # Trust anchor: the station pin
//!
//! `init --station rrn1…` pins the station's identity. Every station-signed
//! artifact the wallet accepts — receipts, certificates, the pairing response —
//! is checked against that pin, not merely self-verified: a receipt must be
//! signed by the pin *and* name it, mirroring the mobile FFI's `receipt_parse`.
//!
//! # One chain
//!
//! The outbox is a single hash chain. A restored or recovered wallet, and a
//! home whose instance binding no longer matches (copied, moved, or restored
//! onto a new inode), refuses every signing verb until one `sync` re-anchors
//! it on the station's highest-*seen* position (ADR-0028 §7); the nonce cursor
//! advances when an ordinary proposal or a certificate request is signed and is
//! reset from the station only when no ordinary proposal is pending. A
//! certificate-backed spend takes no number from it, and a refused payment
//! returns it to the refused number (ADR-0041).
//! There is no manual position/hash override. Another copy of the key signing
//! beside this one is noticed by `sync` and is no offence (ADR-0052).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use clap::{Subcommand, ValueEnum};
use dcbor::prelude::*;
use serde_json::json;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_crypto::signed::SignedPayload;
use rrn_dispute::equivocation::{
    EquivocationBallot, EquivocationReseat, SignedEquivocationBallot, SignedEquivocationReseat,
};
use rrn_governance::proposal::ProposalId;
use rrn_governance::vote::{Vote, VoteChoice};
use rrn_identity::address::Address;
use rrn_identity::recovery::ceremony::RecoverySession;
use rrn_identity::vouch::{create_vouch, MAX_VOUCH_STATEMENT_BYTES};
use rrn_identity::wallet::{EncryptedWallet, WalletContents};
use rrn_ledger::dispute::{DisputeRecord, DisputeResponse, MAX_DISPUTE_REASON_BYTES};
use rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
use rrn_ledger::escrow::{
    self, CertId, CertificateRequest, CertificateReturn, EquivocationId, SignedCertificateRequest,
    SignedHeadroomCertificate,
};
use rrn_ledger::offline_spend::{verify_offline_spend, OfflineSpendVerdict};
use rrn_ledger::transaction::{
    SignedConfirmation, SignedProposal, TransactionConfirmation, TransactionId,
    TransactionProposal, MAX_MEMO_BYTES,
};
use rrn_protocol::bundle::{Bundle, EntryEnvelope, MAX_BUNDLE_ENTRIES};
use rrn_protocol::delivery::{
    DeliveryError, OpenedAnswer, SealedAnswer, SealedDelivery, MAX_DELIVERY_BYTES,
};
use rrn_protocol::outbox::OutboxEntry;
use rrn_protocol::paper::{
    self, classify, PaperKind, PaperPayloadKind, PaperReassembler, SpendVoucher,
};
use rrn_protocol::receipt::{self, Disposition, RefusalReason, SignedReceipt};
use rrn_station::channel_client::{ChannelClient, ChannelClientError};
use rrn_station::dispute_view::{EquivocationCaseView, EquivocationResolutionView};
use rrn_station::history::fmt_commons;
use rrn_station::limits::MAX_MEMBER_RECORD_BYTES;
use rrn_station::rpc::WhoamiResult;
use rrn_station::rpc::{EquivocationDecision, EquivocationReseatResult, EquivocationRuleResult};
use rrn_station::station::{CONFIG_FILE, DB_FILE, SOCKET_FILE, WALLET_FILE};
use rrn_storage::db::Database;
use rrn_storage::migrations;
use rrn_storage::outbox::{AckOutcome, NewOutboxEntry, OutboxRow, OutboxStore, ANCHOR_KIND};
use rrn_storage::wallet_meta::WalletMeta;
use zeroize::Zeroizing;

use crate::display;
use crate::open_payments::{self, Open};
use crate::proof::{self, Proof};
use crate::refused::{
    self, may_still_land, Attempt, Delivery, Held, Kind, Listed, Numbering, Outcome, Refused,
    Signed, StationWord,
};
use crate::wallet_guard::{
    overlaps, planned_canonical, ChainHead, Guard, GuardDir, KeyLock, Recorded,
};
use crate::{ColorMode, Format};

mod close;
mod disputes;
mod other_copy;

pub(crate) use close::ended;
use close::{close_of_key, said_no_key, OnStation, Reply};
use disputes::WalletDisputeCmd;

mod sheets;
mod station;

/// The wallet's on-disk metadata schema version.
const SCHEMA: &str = "1";
/// Default proposal validity, matching the station's `PROPOSAL_TTL_SECS`.
const PROPOSAL_TTL_SECS: i64 = 24 * 3600;
/// The wallet file name — deliberately *not* the station's `wallet.rrnwallet`.
const MEMBER_WALLET_FILE: &str = "member.rrnwallet";
/// The shortest passphrase `init` and `recover` accept for a new wallet file.
const MIN_NEW_PASSPHRASE_CHARS: usize = 8;

// --- meta keys (documented in `wallet_meta.rs`) -----------------------------
const K_ROLE: &str = "role";
const K_SCHEMA: &str = "schema";
const K_ADDRESS: &str = "address";
const K_STATION_ADDRESS: &str = "station_address";
const K_STATION_URL: &str = "station_url";
const K_PAIRED: &str = "paired";
const K_TRANSPORT_NONCE: &str = "transport_nonce";
const K_NONCE_CURSOR: &str = "nonce_cursor";
const K_REFUSED: &str = "refused_payments";
const K_OPEN_PAYMENTS: &str = "open_payments";
const K_STATION_TIME: &str = "station_time_seen";
const K_CHAIN_STATE: &str = "chain_state";
const K_LAST_SYNC_AT: &str = "last_sync_at";
const K_INSTANCE_BINDING: &str = "instance_binding";
const K_UNKNOWN_REASON: &str = "unknown_reason";
/// The station's next payment number for this key, as the last `sync` heard it.
const K_STATION_NEXT: &str = "station_next";

/// Why a chain is `unknown`: what made the wallet stop trusting its local head.
/// Cleared when a `sync` takes the chain out of `unknown`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum UnknownReason {
    /// `init --restore` from a backed-up wallet file.
    Restored,
    /// Rebuilt from the recovery circle.
    Recovered,
    /// The home's instance binding no longer matches its `wallet.db`.
    MovedOrRestored,
    /// The station refused the transport nonce as already seen.
    StaleTransportNonce,
    /// The station holds outbox entries above, or other than, the local head.
    BehindStation,
    /// A home written before the instance binding existed, already in use.
    Upgraded,
    /// The home's outbox head is not the one this machine's guard recorded
    /// for the key.
    GuardMismatch,
    /// `station` pointed a wallet that could sign at another station. The
    /// home's chain and certificate histories are as good as before; only the
    /// new station's view of the chain is missing.
    StationChanged,
}

impl UnknownReason {
    /// Whether this reason means the home may be older than what it signed, so
    /// that finding the station ahead of it is to be expected.
    fn is_older_home(reason: &str) -> bool {
        [
            Self::Restored,
            Self::Recovered,
            Self::MovedOrRestored,
            Self::Upgraded,
            Self::GuardMismatch,
        ]
        .iter()
        .any(|r| r.as_str() == reason)
    }

    fn as_str(self) -> &'static str {
        match self {
            UnknownReason::Restored => "restored",
            UnknownReason::Recovered => "recovered",
            UnknownReason::MovedOrRestored => "moved-or-restored",
            UnknownReason::StaleTransportNonce => "stale-transport-nonce",
            UnknownReason::BehindStation => "behind-station",
            UnknownReason::Upgraded => "upgraded",
            UnknownReason::GuardMismatch => "guard-mismatch",
            UnknownReason::StationChanged => "station-changed",
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum CertState {
    Known,
    Unknown,
    /// Its return is signed. A further spend could pass the declaration and
    /// be recorded as equivocation (ADR-0040 §3).
    Returned,
}

/// A chain state the wallet may sign from.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Signable {
    Fresh,
    /// Chained onto what the station has seen.
    Anchored,
}

impl Signable {
    fn as_str(self) -> &'static str {
        match self {
            Signable::Fresh => "fresh",
            Signable::Anchored => "anchored",
        }
    }
}

/// The DTN carrier a signed record is bound for — it only sets the default
/// expiry, wide enough for a slow carrier to deliver in time.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum Carrier {
    /// Online submit or a same-day courier: the normal 24h proposal TTL.
    Fast,
    /// Paper / LoRa / SMS: a two-week window so the record survives delivery.
    Slow,
}

/// The output form of `wallet export`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum ExportFormat {
    /// Printable QR sheets (`rrnp:` chunks + PNG + PDF), for `rrn paper ingest`.
    Qr,
    /// A single `delivery-<id>.sealed` file, for `rrn dtn push --bundle`.
    Bundle,
}

/// A ballot choice on the command line.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum VoteChoiceArg {
    Yes,
    No,
    Abstain,
}

impl From<VoteChoiceArg> for VoteChoice {
    fn from(c: VoteChoiceArg) -> Self {
        match c {
            VoteChoiceArg::Yes => VoteChoice::Yes,
            VoteChoiceArg::No => VoteChoice::No,
            VoteChoiceArg::Abstain => VoteChoice::Abstain,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
pub enum DecisionArg {
    /// The evidence stands, and so does the penalty.
    Confirm,
    /// The evidence is invalid, and the penalty is lifted.
    Overturn,
}

impl From<DecisionArg> for EquivocationDecision {
    fn from(d: DecisionArg) -> Self {
        match d {
            DecisionArg::Confirm => EquivocationDecision::Confirm,
            DecisionArg::Overturn => EquivocationDecision::Overturn,
        }
    }
}

/// The `rrn wallet …` command family.
#[derive(Subcommand)]
pub enum WalletCmd {
    /// Create a new member wallet (or restore a backed-up one) pinned to a station.
    Init {
        /// The station's `rrn1…` address to pin (learned from the operator, in
        /// person — the pin is the security boundary).
        #[arg(long)]
        station: String,
        /// Restore from a backed-up `member.rrnwallet`, or from a file holding
        /// the text the phone app shows when it exports a wallet, instead of a
        /// fresh key. The restored wallet refuses signing until one `sync`
        /// re-anchors it.
        #[arg(long)]
        restore: Option<PathBuf>,
    },
    /// Rebuild a lost key from your recovery circle, into a fresh wallet home.
    ///
    /// Runs the reconstruction ceremony on *this* device: prints a request QR and
    /// a fingerprint for your holders to confirm, gathers their responses, and
    /// rebuilds your key locally — nothing touches the station (ADR-0006). The
    /// recovered wallet is treated as restored: it refuses signing until one
    /// `sync` re-anchors it (ADR-0028).
    ///
    /// Recovery rebuilds the same key. If the old wallet was stolen and someone
    /// else can open it, do not recover it: ask your operator to retire that
    /// key, and start a new wallet with `init`.
    Recover {
        /// The station's `rrn1…` address to pin (as for `init`).
        #[arg(long)]
        station: String,
        /// The `rrn1…` address being recovered. Prompted for if omitted (read it
        /// off your old credential card or a friend's contact list).
        #[arg(long)]
        address: Option<String>,
        /// Overwrite an existing wallet home.
        #[arg(long)]
        force: bool,
    },
    /// Pair with the station over the sealed channel; prints the confirmation
    /// code the operator types to confirm.
    Pair {
        /// The station's mobile listener, `host:port`.
        #[arg(long)]
        url: String,
    },
    /// Re-anchor and sync: nonce, outbox head, balance, and delivery receipts.
    ///
    /// It warns when it finds that another copy of your key has signed, and
    /// lists the payments still queued here. It may then ask you to run it
    /// again before this wallet signs. It does not always find another copy,
    /// and a wallet that only uses paper is not warned.
    Sync {
        /// Skip fetching and applying delivery receipts.
        #[arg(long)]
        no_receipts: bool,
        /// Start this key's outbox chain when the writer has no outbox record
        /// for it: a key that has only signed on a phone (which signs online,
        /// without an outbox), never signed, or signed only records this home
        /// abandoned before delivery. Only for a wallet in `unknown` with
        /// nothing left to deliver, and only against the writer. The chain
        /// continues above any position this home already used.
        #[arg(long)]
        start_new_chain: bool,
    },
    /// Show local wallet state — never unlocks the key.
    Status,
    /// Show the station this wallet belongs to, or change it.
    ///
    /// Change it when the address given to `init` was wrong, or your community
    /// moved to a new station. It asks before changing anything. The outbox is
    /// kept and what waits in it goes to the new station. The pairing is
    /// forgotten: run `pair` and then `sync` before signing. `export` works at
    /// once.
    Station {
        /// The new station's `rrn1…` address (learned from the operator, in
        /// person). Without it, the current one is shown.
        address: Option<String>,
    },
    /// Sign a payment: chained into the outbox, pending until submitted/carried.
    ///
    /// While a payment the station refused can still be admitted, what you can
    /// sign to that receiver depends on what was refused. After an ordinary
    /// payment: only another without `--cert`, at the refused one's number, so
    /// that at most one of the two is admitted. After a `--cert` spend:
    /// nothing. After your confirmation of their payment request: only another
    /// confirmation of that request. `rrn wallet sync` asks the station whether
    /// the refused one still can be; a `--cert` spend has to be delivered again
    /// first, with `rrn wallet submit` or by courier.
    ///
    /// A payment you already made to the same receiver, with no confirmation
    /// this wallet knows of, is named in a warning on standard error. The new
    /// one is signed all the same. Run `rrn wallet sync` first to include what
    /// another copy of your key delivered; a payment signed on a copy that has
    /// not reached the station cannot be seen.
    Pay {
        /// The receiver's `rrn1…` address.
        receiver: String,
        /// Amount in Commons, e.g. `3`, `3.5`, or `3.50`.
        amount: String,
        /// Optional memo recorded in the signed proposal.
        #[arg(long)]
        memo: Option<String>,
        /// Spend against a held headroom certificate (id hex or prefix). If the
        /// receiver says no, that part of the certificate stays used.
        #[arg(long)]
        cert: Option<String>,
        /// Override the proposal's validity window, in seconds.
        #[arg(long)]
        expires_in: Option<i64>,
        /// The carrier this spend is bound for (sets the default expiry).
        #[arg(long, value_enum, default_value_t = Carrier::Fast)]
        carrier: Carrier,
        /// Also write `rrnspend:` voucher lines for offline verification. Handing
        /// the voucher over is paying: the receiver can deliver the payment, and
        /// your time to dispute it starts then, even while you are offline. The
        /// voucher is not encrypted: whoever reads it sees this payment, with its
        /// amount and memo. Needs `--cert`; for a payment without one, see
        /// `note`.
        #[arg(long, requires = "cert")]
        voucher_out: Option<PathBuf>,
    },
    /// Write the payment note of a pending ordinary payment, for its receiver to
    /// confirm without the station.
    ///
    /// The note holds that payment and no other. No certificate backs it: the
    /// receiver is paid only if the payment also reaches the station (`submit`,
    /// or `export` and a courier) and you have the credit. It stays signed
    /// whether or not they take the note. The note is not encrypted: whoever
    /// reads it sees this payment, with its amount and memo, and can deliver it.
    /// Local only: no passphrase, no station.
    Note {
        /// The hex transaction id `pay` printed.
        tx_id: String,
        /// The file to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Write again the voucher of a pending certificate payment, as `pay
    /// --voucher-out` does. Local only: no passphrase, no station.
    Voucher {
        /// The hex transaction id `pay` printed.
        tx_id: String,
        /// The file to write.
        #[arg(long)]
        out: PathBuf,
    },
    /// Confirm a proposed payment addressed to you.
    ///
    /// The wallet signs only a proposal it has checked: fetched from the station
    /// by id (online), or read from a carried voucher or payment note
    /// (`--from`). It shows who pays whom first; a payment *request* — you pay —
    /// needs `--accept-debit`. A payment note needs `--unbacked`.
    ///
    /// For a certificate-backed payment read with `--from`, the payer's signed
    /// proposal joins your outbox ahead of your confirmation, so it reaches the
    /// station even if the payer never delivers it. Confirming again carries
    /// again what you abandoned or the station refused.
    Confirm {
        /// The hex transaction id. Optional with `--from` when the file carries
        /// one payment; if given, it must match.
        #[arg(required_unless_present = "from")]
        tx_id: Option<String>,
        /// Read the proposal from a carried voucher (`rrnspend:` / `rrnp:` lines)
        /// or payment note (`rrnnote:` / `rrnp:` lines) instead of the station.
        #[arg(long)]
        from: Option<PathBuf>,
        /// Sign a payment read from a payment note. No certificate backs it: you
        /// are paid only if the payer delivers it and has the credit.
        #[arg(long, requires = "from")]
        unbacked: bool,
        /// Sign even though the proposal debits you (a payment request).
        #[arg(long)]
        accept_debit: bool,
    },
    /// Say no to a payment or a payment request made to you (ADR-0057).
    ///
    /// The wallet checks the proposal as `confirm` does, shows who pays whom,
    /// and asks before it signs. The other side is told that you said no and
    /// nothing is paid. It is final. The no is queued: send it with `submit`,
    /// or `export` and a courier.
    Decline {
        /// The hex transaction id. Optional with `--from` when the file carries
        /// one payment; if given, it must match.
        #[arg(required_unless_present = "from")]
        tx_id: Option<String>,
        /// Read the proposal from a carried voucher or payment note instead of
        /// the station.
        #[arg(long)]
        from: Option<PathBuf>,
    },
    /// Take back a request for money you made, before it is confirmed (ADR-0057).
    ///
    /// Online only: the request is read from the station. A payment cannot be
    /// taken back; its receiver can say no to it, or it expires.
    TakeBack {
        /// The hex transaction id of your request.
        tx_id: String,
    },
    /// Cast a governance ballot.
    Vote {
        /// The proposal id, hex.
        proposal_id: String,
        /// yes | no | abstain.
        #[arg(value_enum)]
        choice: VoteChoiceArg,
    },
    /// Disputes: contest a payment, give your side, rule as a juror, appeal and
    /// vote (ADR-0014).
    Dispute {
        #[command(subcommand)]
        cmd: WalletDisputeCmd,
    },
    /// Vouch for another member (online only — needs the station reachable).
    ///
    /// Vouch only for someone you know to be a real, separate person. If the
    /// operator ends the key as a fake, you lose standing for having vouched,
    /// and the reply says what this vouch could cost you (ADR-0051).
    Vouch {
        /// The `rrn1…` address to vouch for.
        address: String,
        /// The attestation statement.
        #[arg(long)]
        statement: String,
    },
    /// Headroom certificates (ADR-0021): request, import, list, return.
    Cert {
        #[command(subcommand)]
        cmd: WalletCertCmd,
    },
    /// Equivocation cases, online only (ADR-0025): list them, show one, rule
    /// as a seated juror, or re-seat a lapsed one.
    ///
    /// Of a case's jury you see only your own seat (ADR-0044).
    Equivocation {
        #[command(subcommand)]
        cmd: WalletEquivocationCmd,
    },
    /// Export pending outbox entries as QR sheets or a raw file, sealed to the
    /// station so that whoever carries them cannot read them (offline path).
    ///
    /// The encoding is a positional argument (`qr` or `bundle`): the global
    /// `--format json|text` already owns `--format`, so this cannot reuse it.
    Export {
        /// `qr` (printable sheets) or `bundle` (one raw file).
        #[arg(value_enum)]
        encoding: ExportFormat,
        /// The output directory.
        #[arg(long)]
        out: PathBuf,
        /// Cap the number of pending entries carried.
        #[arg(long)]
        max_entries: Option<usize>,
        /// Seal to this station instead of the one the wallet names. Only the
        /// holder of its key can open what is written.
        #[arg(long)]
        to: Option<String>,
    },
    /// Submit pending entries online: bundle → channel → apply receipts.
    Submit {
        /// Cap the number of pending entries submitted in one bundle.
        #[arg(long)]
        max_entries: Option<usize>,
    },
    /// Delivery receipts.
    Receipts {
        #[command(subcommand)]
        cmd: WalletReceiptsCmd,
    },
    /// Stop carrying a pending record that can never succeed.
    ///
    /// For example, a confirmation of a payment whose sender never delivers it,
    /// so it no longer holds up the outbox. Not a revocation: a copy already
    /// carried can still be admitted. A record the station never received leaves
    /// its chain position empty there for good, which `sync` reports. A proposal
    /// you signed cannot be abandoned until `sync` has found another copy of
    /// your key, and then only without `--cert`; until the station is done with
    /// it, you can sign its receiver only a payment that excludes it. Payments
    /// you queued after it can be refused for it; the command names them.
    /// A payer's
    /// proposal, which `confirm --from` put in your outbox, can always be
    /// abandoned. Local only: no passphrase, no station.
    Abandon {
        /// The record hash (hex), or a unique prefix of at least 8 hex
        /// characters, as `rrn wallet show` prints it.
        record_hash: String,
    },
    /// Show local outbox rows and their dispositions.
    Show {
        /// Only still-pending rows.
        #[arg(long)]
        pending: bool,
        /// Every row, acked and pending (the default shows pending + recent).
        #[arg(long)]
        all: bool,
    },
    /// Your transactions, read live from the station over the channel.
    Transactions,
    /// Back up this wallet home into a new, empty folder.
    ///
    /// The copy is marked restored: a wallet restored from it signs nothing
    /// until `rrn wallet sync` reaches the writer. To restore, copy the folder
    /// to the wallet home's path, or pass it with `--home`. No passphrase.
    Backup {
        /// The folder to write; it must be empty or not exist yet, and lie
        /// outside the wallet home.
        out: PathBuf,
    },
}

/// `rrn wallet cert …`.
#[derive(Subcommand)]
pub enum WalletCertCmd {
    /// Request a headroom certificate (online round-trip).
    Request {
        /// The cap, in Commons.
        cap: String,
    },
    /// Import a certificate from an `rrncert:` line or raw envelope file.
    Import {
        /// The file to read.
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// List certificates the wallet holds.
    List,
    /// Return an outstanding certificate early (chained record). The return
    /// declares what this wallet spent against it, or the whole cap when the
    /// spend history is unknown. A later spend past the declaration is recorded
    /// as equivocation, so this wallet refuses to spend against it again.
    Return {
        /// The certificate id, hex or prefix.
        id: String,
    },
}

#[derive(Subcommand)]
pub enum WalletEquivocationCmd {
    /// List every equivocation case, terminal ones included.
    List,
    /// Show one case: its current round and jury, and the records that prove it.
    ///
    /// The station shows the records only to the member accused, the members who
    /// were to be paid and the jurors of the current round. This wallet checks
    /// each before showing it.
    Show {
        /// The hex id of any equivocation record attached to the case.
        case_id: String,
    },
    /// Cast this wallet's ballot in the case's current round (it must have been
    /// called).
    ///
    /// The records that prove the case are opened, checked and shown on standard
    /// error first. Nothing is signed if one cannot be.
    Rule {
        /// The hex id of any equivocation record attached to the case.
        case_id: String,
        /// `confirm` (the penalty stands) or `overturn` (lift it).
        #[arg(value_enum)]
        decision: DecisionArg,
        /// Sign even if the proof cannot be opened or does not check out.
        #[arg(long)]
        without_proof: bool,
    },
    /// Re-seat a lapsed case in its next round (this wallet must be an
    /// established member other than the subject).
    Reseat {
        /// The hex id of any equivocation record attached to the case.
        case_id: String,
    },
}

/// `rrn wallet receipts …`.
#[derive(Subcommand)]
pub enum WalletReceiptsCmd {
    /// Apply the station's receipts, sealed to you, from scanned QR text or hex
    /// lines. Needs the passphrase, to open them.
    Apply {
        /// One or more files of receipt lines.
        #[arg(long = "in", required = true, num_args = 1..)]
        input: Vec<PathBuf>,
    },
}

/// Dispatch entry point for the whole `wallet` family.
pub async fn cmd_wallet(
    fmt: Format,
    color: ColorMode,
    home: Option<PathBuf>,
    cmd: WalletCmd,
) -> Result<()> {
    let new_home = matches!(cmd, WalletCmd::Init { .. } | WalletCmd::Recover { .. });
    run_wallet_cmd(fmt, color, home, cmd)
        .await
        .map_err(|e| plain_database_error(e, new_home))
}

/// A failure of the wallet's own database in words a member can act on, with the
/// database's words kept for whoever helps them.
fn plain_database_error(e: anyhow::Error, new_home: bool) -> anyhow::Error {
    fn from_database(e: &rrn_storage::Error) -> bool {
        match e {
            rrn_storage::Error::Sqlite(_) => true,
            // A value written with an outbox entry.
            rrn_storage::Error::BeforeCommit(io) => io
                .get_ref()
                .and_then(|inner| inner.downcast_ref())
                .is_some_and(from_database),
            _ => false,
        }
    }
    let database = e
        .chain()
        .any(|cause| cause.downcast_ref().is_some_and(from_database));
    if !database {
        return e;
    }
    if new_home {
        return anyhow!(
            "the new wallet home could not be written. Nothing was signed. Check that the disk is \
             not full, then run the command again with another, empty `--home`. If it fails \
             again, give your operator this: {e:#}"
        );
    }
    anyhow!(
        "the wallet could not use its own database, so the command stopped, perhaps part-way. \
         Keep this wallet home: what it has signed and not delivered is only there. Check that \
         the disk is not full. Before you repeat a command that signs, see what is already queued \
         with `rrn wallet show --pending`: a payment made again would be paid twice. If it fails \
         again, give your operator this: {e:#}"
    )
}

/// `sync` could not write the anchor. Nothing else has happened yet.
fn not_re_anchored(e: rrn_storage::Error) -> anyhow::Error {
    anyhow!(
        "`sync` could not move this wallet's outbox up to the position your station has seen, so \
         this wallet will not sign. Nothing was signed and nothing in the outbox changed. Keep \
         this wallet home: what it has signed and not delivered is only there. Update `rrn` and \
         run `rrn wallet sync` again. If it still fails, give your operator this: {e}"
    )
}

async fn run_wallet_cmd(
    fmt: Format,
    color: ColorMode,
    home: Option<PathBuf>,
    cmd: WalletCmd,
) -> Result<()> {
    let home = resolve_home(home);

    // `init` is the only verb allowed to run against an empty (or brand-new)
    // home; every other verb requires an already-initialized member wallet.
    if let WalletCmd::Init { station, restore } = &cmd {
        return cmd_init(fmt, &home, station, restore.as_deref());
    }
    // `recover` likewise runs against a fresh home and never opens an existing
    // wallet — it *creates* one from the recovery ceremony.
    if let WalletCmd::Recover {
        station,
        address,
        force,
    } = &cmd
    {
        return cmd_recover(fmt, &home, station, address.as_deref(), *force);
    }

    // Pre-unlock guard: refuse a station's data dir or a non-member wallet home
    // before any passphrase is read (ADR-0028 §3.1).
    guard_home(&home)?;
    let _lock = HomeLock::acquire(&home)?;
    let guard_dir = GuardDir::resolve(&home)?;
    let wallet = Wallet::open(home, &guard_dir)?;
    let _key_lock = KeyLock::acquire(&guard_dir, wallet.guard.member())?;
    wallet.check_instance()?;
    wallet.check_guard()?;

    match cmd {
        WalletCmd::Init { .. } => unreachable!("handled above"),
        WalletCmd::Recover { .. } => unreachable!("handled above"),
        WalletCmd::Pair { url } => wallet.cmd_pair(fmt, &url).await,
        WalletCmd::Sync {
            no_receipts,
            start_new_chain,
        } => wallet.cmd_sync(fmt, no_receipts, start_new_chain).await,
        WalletCmd::Status => wallet.cmd_status(fmt),
        WalletCmd::Station { address } => wallet.cmd_station(fmt, address.as_deref()),
        WalletCmd::Pay {
            receiver,
            amount,
            memo,
            cert,
            expires_in,
            carrier,
            voucher_out,
        } => wallet.cmd_pay(
            fmt,
            &receiver,
            &amount,
            memo,
            cert.as_deref(),
            expires_in,
            carrier,
            voucher_out.as_deref(),
        ),
        WalletCmd::Note { tx_id, out } => wallet.cmd_note(fmt, &tx_id, &out),
        WalletCmd::Voucher { tx_id, out } => wallet.cmd_voucher(fmt, &tx_id, &out),
        WalletCmd::Confirm {
            tx_id,
            from,
            unbacked,
            accept_debit,
        } => {
            wallet
                .cmd_confirm(
                    fmt,
                    tx_id.as_deref(),
                    from.as_deref(),
                    unbacked,
                    accept_debit,
                )
                .await
        }
        WalletCmd::Decline { tx_id, from } => {
            wallet
                .cmd_decline(fmt, tx_id.as_deref(), from.as_deref())
                .await
        }
        WalletCmd::TakeBack { tx_id } => wallet.cmd_take_back(fmt, &tx_id).await,
        WalletCmd::Vote {
            proposal_id,
            choice,
        } => wallet.cmd_vote(fmt, &proposal_id, choice.into()),
        WalletCmd::Dispute { cmd } => wallet.cmd_dispute(fmt, cmd).await,
        WalletCmd::Vouch { address, statement } => {
            wallet.cmd_vouch(fmt, &address, &statement).await
        }
        WalletCmd::Cert { cmd } => wallet.cmd_cert(fmt, cmd).await,
        WalletCmd::Equivocation { cmd } => wallet.cmd_equivocation(fmt, cmd).await,
        WalletCmd::Export {
            encoding,
            out,
            max_entries,
            to,
        } => wallet.cmd_export(fmt, &out, encoding, max_entries, to.as_deref()),
        WalletCmd::Submit { max_entries } => wallet.cmd_submit(fmt, max_entries).await,
        WalletCmd::Receipts { cmd } => match cmd {
            WalletReceiptsCmd::Apply { input } => wallet.cmd_receipts_apply(fmt, &input),
        },
        WalletCmd::Abandon { record_hash } => wallet.cmd_abandon(fmt, &record_hash),
        WalletCmd::Show { pending, all } => wallet.cmd_show(fmt, color, pending, all),
        WalletCmd::Transactions => wallet.cmd_transactions(fmt, color).await,
        WalletCmd::Backup { out } => wallet.cmd_backup(fmt, &out),
    }
}

// ---------------------------------------------------------------------------
// Home resolution, guard, and a single-writer lock
// ---------------------------------------------------------------------------

/// Resolves the wallet home: `--home` > `RRN_WALLET_HOME` > `$HOME/.railroad/wallet`.
fn resolve_home(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(dir) = explicit {
        return dir;
    }
    if let Some(dir) = std::env::var_os("RRN_WALLET_HOME") {
        return PathBuf::from(dir);
    }
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".railroad").join("wallet")
}

/// Refuses a home that is actually a station's data dir, or is not a member
/// wallet. Runs before any passphrase is read (ADR-0028 §3.1).
fn guard_home(home: &Path) -> Result<()> {
    for forbidden in [DB_FILE, CONFIG_FILE, WALLET_FILE, SOCKET_FILE] {
        if home.join(forbidden).exists() {
            bail!(
                "{} looks like a station data directory (found {forbidden}); \
                 the member wallet home must be its own directory",
                home.display()
            );
        }
    }
    // The wallet database must exist and be a member wallet.
    let db_path = home.join("wallet.db");
    if !db_path.exists() {
        bail!(
            "no member wallet at {} — run `rrn wallet init --station rrn1…` first",
            home.display()
        );
    }
    let db = Database::open(&db_path).context("open wallet.db")?;
    migrations::run(&db).context("apply wallet migrations")?;
    match WalletMeta::new(&db).get(K_ROLE)? {
        Some(role) if role == "member" => Ok(()),
        _ => bail!(
            "{} is not a member wallet (its role marker is missing or wrong)",
            home.display()
        ),
    }
}

/// A best-effort single-writer lock over `<home>/wallet.lock`, held for the
/// lifetime of one verb. Concurrent use is "belt and braces", not a security
/// boundary (ADR-0028 Consequences): a stale lock left by a killed process must
/// be removed by hand.
struct HomeLock {
    path: PathBuf,
}

impl HomeLock {
    fn acquire(home: &Path) -> Result<Self> {
        let path = home.join("wallet.lock");
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(_) => Ok(Self { path }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!(
                "another `rrn wallet` command is using {} (or a stale {} remains — \
                 remove it by hand if no wallet command is running)",
                home.display(),
                path.display()
            ),
            Err(e) => Err(e).context("create wallet lock"),
        }
    }
}

impl Drop for HomeLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------------------
// `init`
// ---------------------------------------------------------------------------

fn cmd_init(fmt: Format, home: &Path, station: &str, restore: Option<&Path>) -> Result<()> {
    // The pin must be a valid station address.
    let station_addr: Address = station
        .parse()
        .map_err(|_| anyhow!("invalid station address {station:?} (expected rrn1…)"))?;

    // Refuse a non-empty home (any of our files present, or a station's).
    for name in [
        MEMBER_WALLET_FILE,
        "wallet.db",
        DB_FILE,
        CONFIG_FILE,
        WALLET_FILE,
        SOCKET_FILE,
    ] {
        if home.join(name).exists() {
            bail!(
                "{} is not empty (found {name}); choose a fresh --home",
                home.display()
            );
        }
    }
    // Fresh key, or restore a backed-up wallet file.
    let (contents, passphrase, unknown) = match restore {
        None => {
            let passphrase = read_new_passphrase()?;
            let mut c = WalletContents::create_new();
            c.metadata.insert(K_ROLE.into(), "member".into());
            c.metadata.insert(K_SCHEMA.into(), SCHEMA.into());
            (c, passphrase, None)
        }
        Some(src) => {
            let passphrase = read_passphrase(true)?;
            let mut c = read_wallet_file_or_phone_export(src)?
                .decrypt(&passphrase)
                .map_err(|e| anyhow!("could not open the backup wallet: {e}"))?;
            adopt_restored_metadata(&mut c, &station_addr)?;
            let passphrase = if passphrase.chars().count() < MIN_NEW_PASSPHRASE_CHARS {
                if std::env::var_os("RRN_WALLET_PASSPHRASE").is_some() {
                    bail!(
                        "this backup's passphrase is shorter than {MIN_NEW_PASSPHRASE_CHARS} \
                         characters; restore it interactively to choose a new one"
                    );
                }
                eprintln!(
                    "this backup's passphrase is shorter than {MIN_NEW_PASSPHRASE_CHARS} \
                     characters; choose a new one for the restored wallet"
                );
                read_new_passphrase()?
            } else {
                passphrase
            };
            (c, passphrase, Some(UnknownReason::Restored))
        }
    };

    std::fs::create_dir_all(home).context("create wallet home")?;
    set_dir_private(home);
    let address = contents.address.to_string();
    let wallet_path = home.join(MEMBER_WALLET_FILE);
    contents
        .save_to_file(&wallet_path, &passphrase)
        .context("write member.rrnwallet")?;

    // The local metadata database, co-located with the outbox.
    let db = Database::open(&home.join("wallet.db")).context("create wallet.db")?;
    migrations::run(&db).context("apply wallet migrations")?;
    write_initial_meta(&db, &address, &station_addr, unknown)?;
    WalletMeta::new(&db).set(K_INSTANCE_BINDING, &instance_binding(home)?)?;

    let chain_state = if unknown.is_some() {
        "unknown"
    } else {
        "fresh"
    };
    if restore.is_some() {
        eprintln!(
            "Restored the wallet of {address}. An identity lives on one device at a time \
             (ADR-0028): stop using it on the other device before you sign here."
        );
    }
    crate::emit(
        fmt,
        &json!({ "address": address, "chain_state": chain_state }),
        |_| Ok(address.clone()),
    )
}

fn read_wallet_file_or_phone_export(path: &Path) -> Result<EncryptedWallet> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("could not open the backup wallet {}", path.display()))?;
    if let Ok(sealed) = from_canonical_bytes(&bytes) {
        return Ok(sealed);
    }
    let text: Vec<u8> = bytes
        .into_iter()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()
        .and_then(|decoded| from_canonical_bytes(&decoded).ok())
        .ok_or_else(|| {
            anyhow!(
                "{} is neither a wallet file nor the text of a phone export",
                path.display()
            )
        })
}

/// Checks a restored wallet file's sealed metadata and fills in what a phone
/// export lacks. A phone writes no `role` or `schema`, so an absent marker is
/// taken as a member wallet at the current schema; a present marker that says
/// otherwise is refused, as is the pinned station's own key.
fn adopt_restored_metadata(contents: &mut WalletContents, station: &Address) -> Result<()> {
    check_member_markers(contents)?;
    if &contents.address == station {
        bail!("this is the station's own key, not a member key");
    }
    contents
        .metadata
        .entry(K_ROLE.into())
        .or_insert_with(|| "member".into());
    contents
        .metadata
        .entry(K_SCHEMA.into())
        .or_insert_with(|| SCHEMA.into());
    Ok(())
}

/// Refuses a wallet file whose sealed markers name another role or schema. A
/// phone export carries no markers at all, and an absent marker is accepted:
/// restores fill them in, and homes restored before they did still unlock.
fn check_member_markers(contents: &WalletContents) -> Result<()> {
    if contents.metadata.get(K_ROLE).is_some_and(|r| r != "member") {
        bail!("this wallet file is not a member wallet");
    }
    if contents.metadata.get(K_SCHEMA).is_some_and(|v| v != SCHEMA) {
        bail!("this wallet file has an unsupported schema version");
    }
    Ok(())
}

/// Writes the initial local metadata for a freshly created (or recovered) member
/// wallet: an unpaired, un-synced chain pinned to `station_addr`, `unknown` with
/// the given reason, else `fresh`. Shared by `init` and `recover` so the two
/// cannot drift.
fn write_initial_meta(
    db: &Database,
    address: &str,
    station_addr: &Address,
    unknown: Option<UnknownReason>,
) -> Result<()> {
    let mut m = WalletMeta::new(db);
    m.set(K_ROLE, "member")?;
    m.set(K_SCHEMA, SCHEMA)?;
    m.set(K_ADDRESS, address)?;
    m.set(K_STATION_ADDRESS, &station_addr.to_string())?;
    m.set(K_PAIRED, "no")?;
    m.set(K_TRANSPORT_NONCE, "0")?;
    m.set(K_NONCE_CURSOR, "0")?;
    match unknown {
        Some(reason) => {
            m.set(K_CHAIN_STATE, "unknown")?;
            m.set(K_UNKNOWN_REASON, reason.as_str())?;
        }
        None => m.set(K_CHAIN_STATE, Signable::Fresh.as_str())?,
    }
    Ok(())
}

/// `rrn wallet recover` — rebuild a lost key from the member's recovery circle.
///
/// The reconstruction ceremony (ADR-0016) runs entirely on this device: an
/// ephemeral recovery keypair is minted here, the request QR and fingerprint are
/// shown here, holders' responses are opened here, and the key is interpolated
/// and immediately sealed under a new passphrase here. The station is never
/// involved and learns nothing (ADR-0006). A recovered wallet is a restored
/// wallet: chain state `unknown`, signing refused until one `sync` (ADR-0028 §7).
///
/// The new home is built whole in a sibling staging directory and synced
/// before it replaces anything. An existing home is renamed aside, never
/// deleted: a refused passphrase leaves it in place, and a failure or crash
/// during the swap leaves it at its `pre-recover` sibling.
fn cmd_recover(
    fmt: Format,
    home: &Path,
    station: &str,
    address: Option<&str>,
    force: bool,
) -> Result<()> {
    let station_addr: Address = station
        .parse()
        .map_err(|_| anyhow!("invalid station address {station:?} (expected rrn1…)"))?;

    // The identity being recovered: from --address, else prompted (read off the
    // old credential card). Validated as a well-formed rrn1… address.
    let target: Address = match address {
        Some(a) => a
            .parse()
            .map_err(|_| anyhow!("invalid address {a:?} (expected rrn1…)"))?,
        None => {
            // The address is not a secret — prompt it visibly (bech32m's checksum
            // catches a typo).
            use std::io::Write;
            eprint!("address to recover (rrn1…): ");
            std::io::stderr().flush().ok();
            let mut entered = String::new();
            std::io::stdin()
                .read_line(&mut entered)
                .context("read address")?;
            entered
                .trim()
                .parse()
                .map_err(|_| anyhow!("that is not a valid rrn1… address"))?
        }
    };

    // A station's data dir is never a valid wallet home — refuse it
    // unconditionally, exactly as `init` does; `--force` does not override this
    // (ADR-0028 §3.1).
    for name in [DB_FILE, CONFIG_FILE, WALLET_FILE, SOCKET_FILE] {
        if home.join(name).exists() {
            bail!(
                "{} looks like a station data directory (found {name}); the member wallet home \
                 must be its own directory",
                home.display()
            );
        }
    }
    // Refuse an existing member wallet unless --force (mirrors `init`, which never
    // overwrites; recover adds the escape hatch for a half-set-up device).
    if !force {
        for name in [MEMBER_WALLET_FILE, "wallet.db"] {
            if home.join(name).exists() {
                bail!(
                    "{} is not empty (found {name}); choose a fresh --home or pass --force",
                    home.display()
                );
            }
        }
    }
    let stamp = now();
    let staging = recover_staging_path(home, stamp)?;
    if let Ok(p) = std::env::var("RRN_WALLET_PASSPHRASE") {
        check_new_passphrase(&Zeroizing::new(p))?;
    }

    // Run the ceremony: publish the request, show the fingerprint, gather
    // responses from stdin. Nothing is written to disk until the key rebuilds.
    let mut session = RecoverySession::begin(target);
    let request_line = rrn_station::recovery::encode_request(&session.request());
    // All human guidance goes to stderr; stdout carries only the final result
    // (the JSON/text object), so `rrn --format json wallet recover` stays
    // machine-parseable.
    eprintln!("Recovering {target}");
    eprintln!(
        "This rebuilds the same key. If the old wallet was stolen and someone else may be able \
         to open it, stop here: ask your operator to retire that key, and make a new wallet."
    );
    eprintln!("\nHave each holder scan this request in their wallet's \"help recover\" flow:\n");
    eprintln!("{}", rrn_station::recovery::render_qr(&request_line));
    eprintln!("or paste this line to each holder:");
    eprintln!("{request_line}\n");
    eprintln!("Ceremony fingerprint: {}", session.fingerprint());
    eprintln!(
        "Read all four groups aloud. Every holder must see exactly this code before responding."
    );
    eprintln!(
        "A holder who got the request as a message reads the code back to you by voice; \
         never send the code with the request.\n"
    );
    eprintln!(
        "Paste each holder's response line below as it comes in. Press Enter on an empty line \
         when you have enough:"
    );

    {
        use std::io::BufRead;
        let stdin = std::io::stdin();
        for line in stdin.lock().lines() {
            let line = line.context("read response")?;
            let trimmed = line.trim();
            if trimmed.is_empty() {
                break;
            }
            if !trimmed.starts_with(rrn_station::recovery::RESPONSE_PREFIX) {
                eprintln!(
                    "  (ignored — not an {} line)",
                    rrn_station::recovery::RESPONSE_PREFIX
                );
                continue;
            }
            let bytes = match rrn_station::recovery::decode_response_line(trimmed) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("  (ignored — {e})");
                    continue;
                }
            };
            match session.add_response(&bytes) {
                Ok(n) => eprintln!("  collected {n} response(s)"),
                Err(e) => eprintln!("  (ignored — {e})"),
            }
        }
    }

    // Try to rebuild. With fewer good shares than the threshold this reports
    // NeedMoreResponses and writes nothing.
    let (mut contents, unused) = match session.reconstruct_with_unused(now()) {
        Ok(rebuilt) => rebuilt,
        Err(e) => bail!(
            "could not rebuild the key ({e}); gather responses from more holders and try again"
        ),
    };
    if contents.address != target {
        // Defensive: reconstruct already verifies this, but never write a wallet
        // whose address is not the one we set out to recover.
        bail!("reconstructed a different identity — aborting");
    }
    for position in unused {
        eprintln!(
            "Response {} was not used: it does not match the responses the key was rebuilt \
             from. Set up recovery again with your holders.",
            position + 1
        );
    }
    contents.metadata.insert(K_ROLE.into(), "member".into());
    contents.metadata.insert(K_SCHEMA.into(), SCHEMA.into());

    let passphrase = read_new_passphrase()?;
    let address = contents.address.to_string();

    let parent = parent_dir(home);
    std::fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    std::fs::create_dir(&staging)
        .with_context(|| format!("create staging home {}", staging.display()))?;
    set_dir_private(&staging);
    contents
        .save_to_file(&staging.join(MEMBER_WALLET_FILE), &passphrase)
        .context("write member.rrnwallet")?;
    {
        let db = Database::open(&staging.join("wallet.db")).context("create wallet.db")?;
        migrations::run(&db).context("apply wallet migrations")?;
        write_initial_meta(&db, &address, &station_addr, Some(UnknownReason::Recovered))?;
    }
    sync_dir_and_files(&staging)?;

    let kept = if home.exists() {
        if let Err(e) = refuse_locked_home(home) {
            std::fs::remove_dir_all(&staging).ok();
            return Err(e);
        }
        let was_empty = std::fs::read_dir(home)
            .with_context(|| format!("read {}", home.display()))?
            .next()
            .is_none();
        let kept = sibling_path(home, "pre-recover", stamp)?;
        std::fs::rename(home, &kept)
            .with_context(|| format!("move the existing home aside to {}", kept.display()))?;
        Some((kept, was_empty))
    } else {
        None
    };
    std::fs::rename(&staging, home).with_context(|| match &kept {
        Some((kept, _)) => format!(
            "move the recovered home into {}; your previous wallet home is now at {} and the \
             recovered one at {}",
            home.display(),
            kept.display(),
            staging.display()
        ),
        None => format!(
            "move the recovered home into {}; the recovered one is at {}",
            home.display(),
            staging.display()
        ),
    })?;
    sync_dir(parent)?;
    // The home is in place, so a database failure here must not report the
    // recovery as failed. The next `sync` records the binding too.
    let bound = || -> Result<()> {
        let db = Database::open(&home.join("wallet.db"))?;
        WalletMeta::new(&db).set(K_INSTANCE_BINDING, &instance_binding(home)?)?;
        Ok(())
    };
    if let Err(e) = bound() {
        eprintln!("note: this home's database file was not recorded ({e:#}); `sync` records it.");
    }

    match &kept {
        Some((kept, true)) => {
            eprintln!(
                "the empty directory that was at the home was moved to {}",
                kept.display()
            );
        }
        Some((kept, false)) => {
            eprintln!("your previous wallet home was kept at {}", kept.display());
        }
        None => {}
    }
    eprintln!("Recovered {address}. Run `rrn wallet sync` before signing.");
    crate::emit(
        fmt,
        &json!({ "address": address, "chain_state": "unknown" }),
        |_| Ok(address.clone()),
    )
}

// ---------------------------------------------------------------------------
// The opened wallet
// ---------------------------------------------------------------------------

/// What [`Wallet::queue_again`] found.
enum Queued {
    /// The entry is queued to be sent.
    Again,
    /// The station has the record.
    Arrived,
}

struct Wallet {
    home: PathBuf,
    db: Database,
    /// The guard of the member key this home's metadata names.
    guard: Guard,
}

impl Wallet {
    fn open(home: PathBuf, guard_dir: &GuardDir) -> Result<Self> {
        let db = Database::open(&home.join("wallet.db")).context("open wallet.db")?;
        migrations::run(&db).context("apply wallet migrations")?;
        let guard = Guard::new(guard_dir, stored_address(&db)?);
        Ok(Self { home, db, guard })
    }

    fn wallet_path(&self) -> PathBuf {
        self.home.join(MEMBER_WALLET_FILE)
    }

    fn meta(&self, key: &str) -> Result<Option<String>> {
        Ok(WalletMeta::new(&self.db).get(key)?)
    }

    fn set_meta(&self, key: &str, value: &str) -> Result<()> {
        WalletMeta::new(&self.db).set(key, value)?;
        Ok(())
    }

    fn meta_u64(&self, key: &str) -> Result<u64> {
        Ok(self
            .meta(key)?
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0))
    }

    /// The wallet's own address (plaintext meta — no unlock).
    fn address(&self) -> Result<Address> {
        stored_address(&self.db)
    }

    /// The wallet's own author key bytes (the outbox chain owner).
    fn author(&self) -> Result<[u8; 32]> {
        Ok(self.address()?.public_key().to_bytes())
    }

    /// The pinned station address (bech32).
    fn pin_address(&self) -> Result<Address> {
        let s = self
            .meta(K_STATION_ADDRESS)?
            .ok_or_else(|| anyhow!("wallet has no pinned station"))?;
        s.parse()
            .map_err(|_| anyhow!("stored station pin is not a valid rrn1… address"))
    }

    /// Unlocks the wallet key. Only signing verbs call this.
    fn unlock(&self) -> Result<Keypair> {
        let passphrase = read_passphrase(false)?;
        let contents = WalletContents::load_from_file(&self.wallet_path(), &passphrase)
            .map_err(|e| anyhow!("could not open the wallet: {e}"))?;
        // After unlock, confirm the sealed metadata agrees this is a member
        // wallet at the expected schema (ADR-0028 §3.1).
        check_member_markers(&contents)?;
        Ok(Keypair::from_secret(contents.secret_key.clone()))
    }

    /// The pinned-station channel client, if a URL has been set by `pair`.
    fn client(&self) -> Result<ChannelClient> {
        let url = self.meta(K_STATION_URL)?.ok_or_else(offline_error)?;
        Ok(ChannelClient::new(url, *self.pin_address()?.public_key()))
    }

    /// Persists the *next* transport nonce before it is used, so a crash never
    /// reuses one (ADR-0028 §3.1). Returns the nonce to send:
    /// `max(last + 1, now_millis)`. The time floor keeps a wallet that lost its
    /// counter (restored from an export, or a copied wallet directory) above
    /// the high-water mark the station kept for this member, with no extra
    /// round trip (ADR-0008, Clarification 2026-10-14, Part B).
    fn next_transport_nonce(&self, now_millis: u64) -> Result<u64> {
        let next = transport_nonce_after(self.meta_u64(K_TRANSPORT_NONCE)?, now_millis);
        self.set_meta(K_TRANSPORT_NONCE, &next.to_string())?;
        Ok(next)
    }

    fn chain_state(&self) -> Result<String> {
        Ok(self
            .meta(K_CHAIN_STATE)?
            .unwrap_or_else(|| "unknown".into()))
    }

    /// The chain state as shown to the member: `unknown` carries its reason.
    fn chain_label(&self) -> Result<String> {
        let state = self.chain_state()?;
        Ok(match self.meta(K_UNKNOWN_REASON)? {
            Some(reason) if state == "unknown" => format!("unknown ({reason})"),
            _ => state,
        })
    }

    /// Stops trusting the local chain head until a `sync` re-anchors it.
    fn mark_unknown(&self, reason: UnknownReason) -> Result<()> {
        self.set_meta(K_CHAIN_STATE, "unknown")?;
        self.set_meta(K_UNKNOWN_REASON, reason.as_str())
    }

    /// Whether this home is known to hold the latest of its chain: it can sign,
    /// or only a change of station stops it.
    fn head_is_trusted(&self) -> Result<bool> {
        Ok(match self.chain_state()?.as_str() {
            "fresh" | "anchored" => true,
            _ => {
                self.meta(K_UNKNOWN_REASON)?.as_deref()
                    == Some(UnknownReason::StationChanged.as_str())
            }
        })
    }

    /// Sets a signable chain state. Where the head was not trusted, it also marks
    /// every held certificate's spend history unknown: the history lives only in
    /// this home, and the copy that spent against it may not be this one.
    fn mark_signable(&self, state: Signable) -> Result<()> {
        if !self.head_is_trusted()? {
            for id in self.held_cert_ids()? {
                self.mark_cert_history_unknown(&id)?;
            }
        }
        self.set_meta(K_CHAIN_STATE, state.as_str())?;
        WalletMeta::new(&self.db).delete(K_UNKNOWN_REASON)?;
        Ok(())
    }

    /// Records that this home's `wallet.db` is the one the chain state
    /// describes.
    fn write_instance_binding(&self) -> Result<()> {
        self.set_meta(K_INSTANCE_BINDING, &instance_binding(&self.home)?)
    }

    /// Stops trusting a trusted head: the chain goes `unknown` and every held
    /// certificate's history with it. An untrusted chain keeps the reason it
    /// already has, so the first reason found is the one the member sees.
    /// Returns whether it demoted.
    fn demote(&self, reason: UnknownReason) -> Result<bool> {
        if !self.head_is_trusted()? {
            return Ok(false);
        }
        for id in self.held_cert_ids()? {
            self.mark_cert_history_unknown(&id)?;
        }
        self.mark_unknown(reason)?;
        Ok(true)
    }

    fn never_signed(&self) -> Result<bool> {
        Ok(self.chain_state()? == Signable::Fresh.as_str()
            && OutboxStore::new(&self.db)
                .all_rows(&self.author()?)?
                .is_empty())
    }

    fn local_head(&self) -> Result<Option<ChainHead>> {
        Ok(OutboxStore::new(&self.db)
            .head(&self.author()?)?
            .map(|h| ChainHead {
                position: h.position,
                entry_hash: h.entry_hash,
            }))
    }

    /// Demotes a home that was copied, moved or restored from a backup: its
    /// `wallet.db` is no longer the file its instance binding names, so its
    /// chain head may be older than what this key has signed elsewhere. A home
    /// written before the binding existed gets one silently while it has never
    /// signed, and is demoted otherwise.
    fn check_instance(&self) -> Result<()> {
        let current = instance_binding(&self.home)?;
        match self.meta(K_INSTANCE_BINDING)? {
            Some(bound) if bound == current => {}
            Some(_) => {
                if self.demote(UnknownReason::MovedOrRestored)? {
                    eprintln!(
                        "this wallet home was copied, moved or restored from a backup; run \
                         `rrn wallet sync` once before signing"
                    );
                }
            }
            None if self.never_signed()? => self.set_meta(K_INSTANCE_BINDING, &current)?,
            None => {
                self.demote(UnknownReason::Upgraded)?;
            }
        }
        Ok(())
    }

    /// Demotes a home whose outbox head is not the head this machine's guard
    /// last recorded for the key: it was restored or copied over, or another
    /// copy of the home has signed since. A never-signed home with no guard
    /// gets one silently.
    fn check_guard(&self) -> Result<()> {
        let local = self.local_head()?;
        let recorded = self.guard.read().context("read the wallet guard")?;
        let message = match recorded {
            Recorded::Head(head) if head == local => return Ok(()),
            Recorded::Missing if self.never_signed()? => {
                return self.guard.write(None).context("write the wallet guard");
            }
            Recorded::Missing => {
                "this machine has no record of this wallet's chain (restored, copied from \
                 another machine, or the guard was cleared); run `rrn wallet sync` once before \
                 signing"
            }
            Recorded::Unreadable | Recorded::Head(_) => {
                "this wallet home's chain head is not the one this machine last recorded for \
                 this key (restored over, rolled back, or another copy signed since); run `rrn \
                 wallet sync` once before signing"
            }
        };
        if self.demote(UnknownReason::GuardMismatch)? {
            eprintln!("{message}");
        }
        Ok(())
    }

    /// Records the local chain head as this machine's latest for the key.
    fn write_guard(&self) -> Result<()> {
        self.guard
            .write(self.local_head()?)
            .context("write the wallet guard")
    }

    /// Requires a signable chain (fresh or anchored); an `unknown` chain must
    /// `sync` first (ADR-0028 §7).
    fn require_signable(&self) -> Result<()> {
        match self.chain_state()?.as_str() {
            "fresh" | "anchored" => Ok(()),
            _ => bail!(
                "this wallet home has not re-anchored on the station (chain: {}); run \
                 `rrn wallet sync` once before signing",
                self.chain_label()?
            ),
        }
    }

    // --- chained signing --------------------------------------------------

    fn append_record<T: Clone + Into<CBOR>>(
        &self,
        keypair: &Keypair,
        signed_record: &SignedPayload<T>,
        now: i64,
        meta_committed_with_entry: &[(String, String)],
    ) -> Result<()> {
        // Both the chain owner and the entry's author come from the unlocked
        // keypair, never the plaintext meta `address` — a tampered meta row must
        // not be able to store rows under one key while they are signed by
        // another (finding: store/entry author must agree).
        let address = Address::from_public_key(keypair.public_key());
        if &address != self.guard.member() {
            bail!("the unlocked key is not the member key this wallet home names; nothing signed");
        }
        let author = address.public_key().to_bytes();
        let mut store = OutboxStore::new(&self.db);
        let before = self.local_head()?;
        let (position, prev_hash) = match before {
            Some(h) => (h.position + 1, Hash::from_bytes(h.entry_hash)),
            None => (0, Hash::from_bytes([0u8; 32])),
        };
        let entry = OutboxEntry::wrapping(address, position, prev_hash, signed_record, now);
        let signed_entry = SignedPayload::sign(entry, keypair);
        let kind = signed_entry
            .payload
            .record_kind()
            .ok_or_else(|| anyhow!("signed record has no kind discriminator"))?;
        if let Some(why) = size_refusal(&signed_entry.payload.record_bytes) {
            bail!("{why}; nothing was queued");
        }
        let envelope = to_canonical_bytes(EntryEnvelope::from_signed(&signed_entry));
        let entry_hash = signed_entry.payload.entry_hash().to_bytes();
        let next = ChainHead {
            position,
            entry_hash,
        };
        self.guard
            .advance_during(before, next, |hook| {
                store.append_with(
                    NewOutboxEntry {
                        author,
                        position,
                        entry_hash,
                        prev_hash: prev_hash.to_bytes(),
                        record_hash: signed_entry.payload.record_hash().to_bytes(),
                        record_kind: &kind,
                        envelope: &envelope,
                        authored_at: now,
                    },
                    || {
                        for (key, value) in meta_committed_with_entry {
                            WalletMeta::new(&self.db)
                                .set(key, value)
                                .map_err(std::io::Error::other)?;
                        }
                        hook()
                    },
                )
            })
            .map_err(|e| match e.downcast_ref() {
                Some(rrn_storage::Error::DuplicateRecord) => anyhow!(
                    "this exact record is already in your outbox: it was signed a moment ago. \
                     `rrn wallet show` lists it; run the command again to sign a new one"
                ),
                _ => e.context("append to outbox"),
            })
    }

    // --- commands ---------------------------------------------------------

    async fn cmd_pair(&self, fmt: Format, url: &str) -> Result<()> {
        let pin = self.pin_address()?;
        let keypair = self.unlock()?;
        let client = ChannelClient::new(url.to_string(), *pin.public_key());
        let at = now();
        let outcome = client.pair(&keypair, at).await.map_err(|e| match e {
            ChannelClientError::StationMismatch { .. } => anyhow!(
                "{}. If this wallet names the wrong station, or your community moved, see `rrn \
                 wallet station`.",
                display::one_line(&e.to_string())
            ),
            ChannelClientError::ClockSkew { .. } => {
                anyhow!("{e}. This computer says it is {}.", refused::utc(at))
            }
            other => map_channel_error(other),
        })?;
        // The pair succeeded and verified against the pin; record the URL and
        // that we are awaiting the operator's confirmation.
        self.set_meta(K_STATION_URL, url)?;
        self.set_meta(K_PAIRED, "pending")?;

        let code = outcome.code;
        let my_addr = Address::from_public_key(keypair.public_key()).to_string();
        let text = format!(
            "paired with {} (pending operator confirmation)\n\
             code: {code}\n\
             have the operator run: station pair-mobile {my_addr} --code {code}\n\
             (for a retired key that is only to pay out what it holds, add --money-only)",
            outcome.station_address
        );
        crate::emit(
            fmt,
            &json!({ "station_address": outcome.station_address, "code": code, "member_address": my_addr, "paired": "pending" }),
            |_| Ok(text),
        )
    }

    async fn cmd_sync(&self, fmt: Format, no_receipts: bool, start_new_chain: bool) -> Result<()> {
        let keypair = self.unlock()?;
        let client = self.client()?;
        let author = self.author()?;
        let address = self.address()?;

        // 1. Re-anchor / learn the station's view of our outbox chain.
        let head = self
            .call(&client, &keypair, "outbox_head", &json!({}))
            .await?;
        let station_position = head.get("position").and_then(|v| v.as_u64());
        let contiguous = head.get("contiguous_position").and_then(|v| v.as_u64());
        let entry_hash_hex = head.get("entry_hash").and_then(|v| v.as_str());
        let from_writer = head.get("station_role").and_then(|v| v.as_str()) == Some("writer");
        let money_only = head.get("money_only").and_then(|v| v.as_bool()) == Some(true);

        let station_hash: Option<[u8; 32]> = entry_hash_hex
            .and_then(rrn_station::core::unhex)
            .and_then(|b| <[u8; 32]>::try_from(b).ok());
        let guard_head = match self.guard.read().context("read the wallet guard")? {
            Recorded::Head(head) => head,
            Recorded::Unreadable if start_new_chain => bail!(
                "this machine's wallet guard {path} cannot be read, so the wallet cannot tell \
                 whether another copy of this key on this machine signed above this wallet \
                 home's chain; --start-new-chain could sign below it. Remove {path} only if you \
                 are sure no copy of this key on this machine signed, then run it again; nothing \
                 changed",
                path = self.guard.path().display()
            ),
            Recorded::Missing | Recorded::Unreadable => None,
        };
        let local = self.local_head()?;
        let guard_ahead = guard_head.filter(|g| local.is_none_or(|l| g.position > l.position));
        let witness = witness(local, station_position, guard_head);
        let (seen_position, seen_hash) = match witness {
            Witness::Guard(g) => (Some(g.position), Some(g.entry_hash)),
            Witness::Station | Witness::GuardConflict(_) => (station_position, station_hash),
        };
        if let (true, Some(g)) = (start_new_chain, guard_ahead) {
            bail!(
                "another copy of this key on this machine signed up to position {}, above this \
                 wallet home's chain; --start-new-chain would sign below it. Run `rrn wallet \
                 sync` without it to continue above that position; nothing changed",
                g.position
            );
        }
        // After a change of station the home's chain is trusted as it was, but
        // only the writer's answer makes it signable.
        let station_changed = self.chain_state()? == "unknown" && self.head_is_trusted()?;
        let was_unknown = self.chain_state()? == "unknown" && !station_changed;
        let older_home = was_unknown
            && self
                .meta(K_UNKNOWN_REASON)?
                .is_some_and(|reason| UnknownReason::is_older_home(&reason));
        let nothing_to_deliver = OutboxStore::new(&self.db)
            .pending(&author, Some(1))?
            .is_empty();
        if start_new_chain && was_unknown && seen_position.is_none() && !nothing_to_deliver {
            bail!(
                "this wallet home still has records to deliver; deliver them (`rrn wallet \
                 submit` to the writer, or export and carry them) or abandon the ones that can \
                 never arrive, then sync again; nothing changed"
            );
        }
        if start_new_chain
            && !(was_unknown && nothing_to_deliver && seen_position.is_none() && from_writer)
        {
            bail!(
                "--start-new-chain applies only when the writer has no outbox record for this \
                 key; nothing changed"
            );
        }
        let mut reanchored = false;
        // Applied once the next number is stored, so a `sync` cut off before
        // then leaves the wallet unable to sign.
        let mut becomes = None;
        // A message that means "do not sign yet": set when the station's view
        // and the local chain cannot be reconciled in this `sync`.
        let mut blocked: Option<String> = None;
        // Read before the cursor takes the station's number.
        let numbers_signed = self.numbers_signed()?;

        // An entry this home did not sign: another copy of the key did. The
        // member is told of each once, and it stops the wallet once, except
        // that a home known to be old is expected to be behind.
        let other = self.signed_elsewhere(match witness {
            Witness::GuardConflict(_) => guard_head,
            _ => seen_position
                .zip(seen_hash)
                .map(|(position, entry_hash)| ChainHead {
                    position,
                    entry_hash,
                }),
        })?;
        let behind = other
            .zip(local)
            .is_some_and(|(other, local)| other.position > local.position);
        let untold = match other {
            Some(other) => self.untold_of(other)?,
            None => false,
        };
        let stop = if behind {
            !was_unknown || (untold && !older_home)
        } else {
            untold
        };
        if stop {
            // Stop signing first: cut off between the two, the next `sync`
            // finds the same entry again.
            self.demote(UnknownReason::BehindStation)?;
            self.note_other_copy(other)?;
            blocked = Some(
                "Another copy of your key has signed, so this wallet will not sign yet. Run \
                 `rrn wallet sync` again to go on from here; certificates held here can then only \
                 be returned."
                    .into(),
            );
        } else if behind && untold && matches!(witness, Witness::Station) {
            // A guard alone is ahead after a crash too, so it says nothing here.
            if let Some(head) = other {
                self.suspect_other_copy(head)?;
            }
        }

        match (local, seen_position) {
            _ if stop => {}
            _ if (was_unknown || station_changed) && !from_writer => {
                blocked = Some(
                    "this answer came from a read replica (or a station too old to say which \
                     role it has), which may not have seen your latest records; reach the \
                     writer and run `rrn wallet sync` again before signing."
                        .into(),
                );
            }
            // A different record at a position this home used, which the member
            // has been told of: go on above this home's own head.
            (Some(_), _) if other.is_some() && !behind => becomes = Some(Signable::Anchored),
            // No local chain, and the station has history for this key: anchor
            // onto its highest-seen position so the next record chains forward
            // (a restore, or a fresh key a paper submit already reached the
            // writer with).
            (None, Some(pos)) => {
                // A home that cannot be anchored must not go on to sign from
                // where it is.
                if self.chain_state()? != "unknown" {
                    self.mark_unknown(UnknownReason::BehindStation)?;
                }
                let bytes =
                    seen_hash.ok_or_else(|| anyhow!("station returned a position with no hash"))?;
                OutboxStore::new(&self.db)
                    .anchor(&author, pos, &bytes, now())
                    .map_err(not_re_anchored)?;
                reanchored = true;
                becomes = Some(Signable::Anchored);
            }
            // No local chain and the station has no record of this key.
            (None, None) => {
                if start_new_chain || station_changed {
                    becomes = Some(Signable::Fresh);
                } else if was_unknown {
                    blocked = Some(
                        "the writer has no outbox record for this key. If this key has only \
                         signed on a phone (the phone signs online, without an outbox) or never \
                         signed, and nothing you signed elsewhere is still being carried to the \
                         station on paper, radio or SMS, run `rrn wallet sync --start-new-chain`."
                            .to_string()
                            + &self.previous_station_warning()?,
                    );
                }
                // A non-restored fresh key with no history stays `fresh` (position
                // 0 is legitimately ours to write) — leave the state unchanged.
            }
            // A local chain and the station has seen this author.
            (Some(h), Some(pos)) => {
                if pos > h.position {
                    let bytes = seen_hash
                        .ok_or_else(|| anyhow!("station returned a position with no hash"))?;
                    OutboxStore::new(&self.db)
                        .anchor_ahead(&author, pos, &bytes, now())
                        .map_err(not_re_anchored)?;
                    reanchored = true;
                }
                // Otherwise the station is level with our head, or behind it
                // with entries still to be delivered.
                becomes = Some(Signable::Anchored);
            }
            // A local chain the station has not seen at all.
            (Some(_), None) if station_changed => becomes = Some(Signable::Fresh),
            (Some(_), None) if !was_unknown => {}
            (Some(_), None) if start_new_chain => becomes = Some(Signable::Fresh),
            (Some(_), None) if !nothing_to_deliver => bail!(
                "this wallet home has an outbox chain the station has no record of; deliver its \
                 pending records first (`rrn wallet submit` to the writer, or export and carry \
                 them), then sync again.{}",
                self.previous_station_warning()?
            ),
            (Some(_), None) => {
                blocked = Some(
                    "the writer has no outbox record for this key, and this wallet home has \
                     nothing left to deliver (every record it signed was abandoned). \
                     If nothing signed with this key, on another device or by this home after \
                     its backup was taken, is still being carried to the station on paper, \
                     radio or SMS, run `rrn wallet sync --start-new-chain`; the chain continues \
                     above this home's last position."
                        .to_string()
                        + &self.previous_station_warning()?,
                );
            }
        }

        // 2. Receipts (fetch + apply) unless suppressed. Before the cursor, so
        // a refusal learned here does not leave it past the station's number.
        let mut applied = 0usize;
        if !no_receipts {
            applied = self.fetch_and_apply_receipts(&client, &keypair).await?;
        }

        // 3. Nonce cursor: reconcile with the station's next nonce for us.
        let nn = self
            .call(
                &client,
                &keypair,
                "next_nonce",
                &json!({ "address": address.to_string() }),
            )
            .await?;
        let station_next = nn.get("nonce").and_then(|v| v.as_u64()).unwrap_or(0);
        if from_writer {
            self.set_meta(K_STATION_NEXT, &station_next.to_string())?;
            // A number above all this home signed was used by another copy. A
            // home known to be old expects that.
            if station_next > numbers_signed {
                if older_home {
                    self.count_numbers_below(station_next)?;
                } else {
                    self.note_other_copy(None)?;
                }
            }
        }
        let mut numbering = self.numbering()?;
        numbering.synced(station_next, !self.pending_ordinary_numbers()?.is_empty());
        self.store_numbering(&numbering)?;
        let mut new_cursor = numbering.cursor;
        if let Some(state) = becomes {
            if !self.head_is_trusted()? {
                let warning = self.previous_station_warning()?;
                if !warning.is_empty() {
                    eprintln!("WARNING:{warning}");
                }
            }
            self.mark_signable(state)?;
        }

        // 4. What the station lists of this member's payments: those still
        // unconfirmed, for `pay` to mention, and the refused ones it can now
        // settle. Asked after the next number, as `StationWord` requires.
        let asked_at = now();
        let listed = self
            .call(
                &client,
                &keypair,
                "transactions",
                &json!({ "address": address.to_string() }),
            )
            .await
            .and_then(|v| {
                serde_json::from_value::<Vec<rrn_station::rpc::TransactionRow>>(
                    v["transactions"].clone(),
                )
                .context("decode transactions")
            });
        // A replica derives nobody's payments, so its empty list says nothing.
        match &listed {
            Ok(rows) if from_writer => {
                let open = open_payments::synced(rows, self.undelivered_payments()?);
                self.set_meta(K_OPEN_PAYMENTS, &serde_json::to_string(&open)?)?;
            }
            _ => {
                let _ = writeln!(
                    std::io::stderr(),
                    "note: your unconfirmed payments could not be read from the writer, so `pay` \
                     may not mention one another copy of this wallet made."
                );
            }
        }
        let station_rows = match &listed {
            Ok(rows) if from_writer => {
                self.settle_suspicion(rows)?;
                rows.clone()
            }
            _ => Vec::new(),
        };
        let ending_news = self.ending_news(&station_rows, now())?;
        if !numbering.refused.is_empty() {
            let rows = listed?;
            let settled = numbering.resolve(&StationWord {
                next: station_next,
                listed: &|tx_id| {
                    rows.iter().find(|row| row.id == tx_id).map(|row| Listed {
                        state: row.state.clone(),
                        confirmable_until: row.expires_at,
                    })
                },
                from_writer,
                asked_at,
            });
            // The station can go on refusing a dead confirmation for a reason
            // that can change, which would put it back on record.
            let mut store = OutboxStore::new(&self.db);
            for (r, outcome) in &settled {
                // No station refused an unanswered one, which this one may
                // never have been given.
                if *outcome == Outcome::Dead && r.reason != refused::UNANSWERED {
                    // One still queued held its number, which no station has
                    // used unless its next number says so.
                    let kept = store.abandon(&author, &r.signed.record_hash)?;
                    if let (true, Some(number)) = (kept, r.signed.number()) {
                        numbering.free(number);
                    }
                }
            }
            // A row given up above no longer holds the next number up.
            numbering.synced(station_next, !self.pending_ordinary_numbers()?.is_empty());
            new_cursor = numbering.cursor;
            self.store_numbering(&numbering)?;
            report_settled(&settled);
        }

        // 5. Balance.
        let bal = self
            .call(
                &client,
                &keypair,
                "balance",
                &json!({ "address": address.to_string() }),
            )
            .await?;
        let balance_centi = bal
            .get("balance_centi")
            .and_then(|v| v.as_i64())
            .unwrap_or(0);

        self.set_meta(K_PAIRED, "yes")?;
        self.set_meta(K_LAST_SYNC_AT, &now().to_string())?;
        if self.chain_state()? != "unknown" {
            self.write_instance_binding()?;
            self.write_guard()?;
        }

        // Hole-below-head warning (ADR-0028 §7), measured from the guard only
        // when the sync anchored on it.
        let hole_head = match witness {
            Witness::Guard(_) if !reanchored => station_position,
            _ => seen_position,
        };
        let hole = match (hole_head, contiguous) {
            (Some(seen), Some(cont)) if cont < seen => Some((cont + 1, seen)),
            (Some(seen), None) => Some((0, seen)),
            _ => None,
        };

        let mut text = format!(
            "synced with {}\n\
             chain: {}{}\n\
             nonce cursor: {new_cursor}\n\
             balance: {}\n\
             receipts applied: {applied}",
            self.pin_address()?,
            self.chain_label()?,
            if reanchored { " (re-anchored)" } else { "" },
            fmt_commons(balance_centi),
        );
        if let Some((from, to)) = hole {
            text.push_str(&format!(
                "\nWARNING: the station is missing part of your outbox chain below the head at \
                 position {to} (positions {from}..{to} are not all present — each missing one is a \
                 record still being carried to the station, one lost on the way, one that was \
                 abandoned, or one that went to a station this wallet named before); do not \
                 attempt to fill the gap. New records still admit."
            ));
        }
        text.push_str(&ending_news.text());
        let waiting_payments = match self.owes_other_copy_warning()? {
            true => Some(self.waiting_payments(&station_rows)?),
            false => None,
        };
        let other_copy = waiting_payments.as_deref().map(other_copy::warning);
        for warning in other_copy.iter().chain(&blocked) {
            text.push_str(&format!("\nWARNING: {warning}"));
        }
        // 6. The cases that ask something of this member. A replica derives
        // none.
        let read = match from_writer && !money_only {
            true => self.waiting_cases(&client, &keypair).await.ok(),
            false => None,
        };
        // `null`, not an empty list, where nobody could say.
        let waiting = read.map(|(cards, lines)| {
            text.push_str(&lines);
            cards
        });
        if waiting.is_none() {
            text.push_str(if money_only {
                "\nnote: your station paired this wallet for its money only: it can pay out what \
                 you hold, and nothing else."
            } else if from_writer {
                "\nnote: the cases that need you could not be read; ask with `rrn wallet dispute \
                 list`."
            } else {
                "\nnote: this answer did not come from your community's writer, which alone \
                 knows the cases that need you."
            });
        }

        crate::emit(
            fmt,
            &json!({
                "waiting": waiting,
                "money_only": money_only,
                "station_address": self.pin_address()?.to_string(),
                "chain_state": self.chain_state()?,
                "unknown_reason": self.meta(K_UNKNOWN_REASON)?,
                "reanchored": reanchored,
                "nonce_cursor": new_cursor,
                "balance_centi": balance_centi,
                "receipts_applied": applied,
                "refused_payments": refused_json(&self.numbering()?.refused),
                "hole": hole.map(|(f, t)| json!({ "from": f, "to": t })),
                "blocked": blocked,
                "other_copy": other_copy,
                "waiting_payments": waiting_payments.unwrap_or_default(),
                "ended": ending_news.json,
            }),
            |_| Ok(text),
        )?;
        self.told_of_endings(&ending_news)?;
        // Last, once it has been printed.
        if other_copy.is_some() {
            if from_writer {
                self.count_numbers_below(station_next)?;
            }
            self.told_of_other_copy()?;
        }
        Ok(())
    }

    /// Writes a copy of this home that is already a restored wallet (ADR-0028
    /// §7): the key file, and a consistent snapshot of `wallet.db` marked
    /// `unknown` (`restored`) with no instance binding. The lock is never
    /// copied, and the guard stays where it is.
    fn cmd_backup(&self, fmt: Format, out: &Path) -> Result<()> {
        let home = std::fs::canonicalize(&self.home).context("resolve the wallet home")?;
        let planned = planned_canonical(out)?;
        if overlaps(&planned, &home)? {
            bail!("the backup folder must be outside the wallet home");
        }
        if let Some(guard_dir) = self.guard.path().parent() {
            if overlaps(&planned, guard_dir)? {
                bail!(
                    "the backup folder must be outside the wallet guard dir {}, which backup \
                     tools are told to skip",
                    guard_dir.display()
                );
            }
        }
        let occupied = match std::fs::read_dir(out) {
            Ok(mut entries) => entries.next().is_some(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e).with_context(|| format!("read {}", out.display())),
        };
        if occupied {
            bail!(
                "{} is not empty; choose a new or empty folder",
                out.display()
            );
        }
        std::fs::create_dir_all(out).with_context(|| format!("create {}", out.display()))?;
        set_dir_private(out);

        let key_file = out.join(MEMBER_WALLET_FILE);
        std::fs::copy(self.wallet_path(), &key_file).context("copy member.rrnwallet")?;
        set_file_private(&key_file);
        let db_path = out.join("wallet.db");
        rrn_storage::db::snapshot_to(&self.home.join("wallet.db"), &db_path)
            .context("snapshot wallet.db")?;
        {
            let db = Database::open(&db_path).context("open the backup's wallet.db")?;
            let mut meta = WalletMeta::new(&db);
            meta.set(K_CHAIN_STATE, "unknown")?;
            meta.set(K_UNKNOWN_REASON, UnknownReason::Restored.as_str())?;
            meta.delete(K_INSTANCE_BINDING)?;
        }
        set_file_private(&db_path);
        sync_dir_and_files(out)?;

        crate::emit(
            fmt,
            &json!({
                "backup": out.display().to_string(),
                "chain_state": "unknown",
                "unknown_reason": UnknownReason::Restored.as_str(),
            }),
            |_| {
                Ok(format!(
                    "wallet backed up to {}; a wallet restored from it signs nothing until `rrn \
                     wallet sync` reaches the writer",
                    out.display()
                ))
            },
        )
    }

    fn cmd_status(&self, fmt: Format) -> Result<()> {
        let address = self.meta(K_ADDRESS)?.unwrap_or_default();
        let pin = self.meta(K_STATION_ADDRESS)?.unwrap_or_default();
        let url = self
            .meta(K_STATION_URL)?
            .unwrap_or_else(|| "(unset)".into());
        let paired = self.meta(K_PAIRED)?.unwrap_or_else(|| "no".into());
        let chain_state = self.chain_state()?;
        let chain_label = self.chain_label()?;
        let unknown_reason = self.meta(K_UNKNOWN_REASON)?;
        let cursor = self.meta_u64(K_NONCE_CURSOR)?;
        let last_sync = self.meta(K_LAST_SYNC_AT)?.unwrap_or_else(|| "never".into());
        let author = self.author()?;
        let store = OutboxStore::new(&self.db);
        let head_pos = store.head(&author)?.map(|h| h.position);
        let pending_rows = store.pending(&author, None)?;
        let pending = pending_rows.len();
        let refused_for_now = pending_rows
            .iter()
            .filter(|r| r.last_refusal_reason.is_some())
            .count();
        let certs = self.held_cert_ids()?.len();
        let refused = self.numbering()?.refused;

        let mut text = format!(
            "address: {address}\n\
             pinned station: {pin}\n\
             url: {url}\n\
             paired: {paired}\n\
             chain: {chain_label}\n\
             head position: {}\n\
             pending: {pending}\n\
             refused for now: {refused_for_now}\n\
             nonce cursor: {cursor}\n\
             certificates held: {certs}\n\
             last sync: {last_sync}",
            head_pos
                .map(|p| p.to_string())
                .unwrap_or_else(|| "(none)".into()),
        );
        for r in &refused {
            text.push('\n');
            text.push_str(&refused_line(r, now()));
        }
        let unanswered = self.unanswered_sheets()?;
        if !unanswered.is_empty() {
            text.push_str("\nsheets with no carried answer read:");
        }
        for sheet in &unanswered {
            text.push_str(&format!(
                "\n  {}  written {}  {} record(s)",
                sheet.sheet,
                refused::utc(sheet.written_at),
                sheet.records
            ));
        }
        crate::emit(
            fmt,
            &json!({
                "address": address,
                "pinned_station": pin,
                "url": url,
                "paired": paired,
                "chain_state": chain_state,
                "unknown_reason": unknown_reason,
                "head_position": head_pos,
                "pending": pending,
                "refused_for_now": refused_for_now,
                "nonce_cursor": cursor,
                "certificates_held": certs,
                "last_sync_at": last_sync,
                "refused_payments": refused_json(&refused),
                "unanswered_sheets": unanswered,
            }),
            |_| Ok(text),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn cmd_pay(
        &self,
        fmt: Format,
        receiver: &str,
        amount: &str,
        memo: Option<String>,
        cert: Option<&str>,
        expires_in: Option<i64>,
        carrier: Carrier,
        voucher_out: Option<&Path>,
    ) -> Result<()> {
        self.require_signable()?;
        // The voucher is written after the payment is queued, too late to fail.
        if let Some(path) = voucher_out {
            check_writable(path).context("cannot write the voucher, so nothing was signed")?;
        }
        let keypair = self.unlock()?;
        let sender = Address::from_public_key(keypair.public_key());
        let receiver_addr: Address = receiver
            .parse()
            .map_err(|_| anyhow!("invalid receiver address {receiver:?}"))?;
        // The station never admits it, and a refused spend stays pending.
        if receiver_addr == sender {
            bail!("you cannot pay yourself");
        }
        let amount_centi = crate::parse_amount(amount)?;
        let now = now();

        // Resolve a certificate first, since it constrains the expiry and cap.
        let cert_state = match cert {
            Some(prefix) => Some(self.load_held_cert(prefix)?),
            None => None,
        };
        // A cert-backed spend takes no number from the cursor (ADR-0041). Its
        // nonce only keeps its id unique within the certificate.
        let mut numbering = self.numbering()?;
        let pending_numbers = self.pending_ordinary_numbers()?;
        let next_number = numbering.next_number(&pending_numbers);
        let nonce = match &cert_state {
            Some(c) => self.cert_history(&c.payload.cert_id)?.len() as u64,
            None => next_number,
        };

        let expires_at = resolve_expiry(
            now,
            carrier,
            expires_in,
            cert_state.as_ref().map(|c| c.payload.expires_at),
        );

        let mut proposal = TransactionProposal::new(
            sender,
            receiver_addr,
            amount_centi,
            memo,
            nonce,
            now,
            expires_at,
        );

        if let Some(c) = &cert_state {
            let id = hex(&c.payload.cert_id.0.to_bytes());
            if !self.issued_by_pin(c)? {
                bail!(
                    "certificate {id} was issued by another station ({}), not the one this \
                     wallet names; nothing was signed",
                    Address::from_public_key(c.signer)
                );
            }
            match self.cert_state(&id)? {
                CertState::Known => {}
                CertState::Unknown => bail!(
                    "certificate {id}'s spend history is not known to this wallet (imported, \
                     restored or moved); spending against it could over-spend and be recorded \
                     as equivocation. Returning it (`rrn wallet cert return {id}`) declares the \
                     whole cap, so it frees no headroom: it stays reserved, and counts toward \
                     your certificate limit, until its expiry plus the delivery grace and the \
                     clock-skew tolerance. A new certificate needs free headroom and a free \
                     certificate slot."
                ),
                CertState::Returned => bail!(
                    "certificate {id} was returned; a spend past what the return declared is \
                     recorded as equivocation. Request a new certificate."
                ),
            }
            // Local guards mirroring the engine, so an obviously-doomed spend
            // fails here rather than at admission.
            if now > c.payload.expires_at {
                bail!(
                    "certificate {} has expired",
                    short_hex(&c.payload.cert_id.0.to_bytes())
                );
            }
            if c.payload.member != sender {
                bail!("certificate is for another member, not this wallet");
            }
            let spent = self.cert_history_spent(&c.payload.cert_id)?;
            if amount_centi > c.payload.cap_centi.saturating_sub(spent) {
                bail!(
                    "spend {} exceeds the certificate's remaining allowance {}",
                    fmt_commons(amount_centi),
                    fmt_commons(c.payload.cap_centi.saturating_sub(spent))
                );
            }
            if self.cert_history(&c.payload.cert_id)?.len() >= escrow::MAX_CERT_BACKED_SPENDS {
                bail!(
                    "certificate {id} has no spends left: the station admits at most {} \
                     spends against one certificate. Return it with `rrn wallet cert return {id}`.",
                    escrow::MAX_CERT_BACKED_SPENDS
                );
            }
            proposal = proposal.with_certificate(c.payload.cert_id);
        }

        let receiver_text = receiver_addr.to_string();
        let attempt = match &cert_state {
            Some(_) => Attempt::Certificate,
            None => Attempt::Ordinary { number: nonce },
        };
        if let Some(blocker) = numbering.blocker(&receiver_text, attempt) {
            let ordinary = Attempt::Ordinary {
                number: next_number,
            };
            let remedy =
                if cert_state.is_some() && numbering.blocker(&receiver_text, ordinary).is_none() {
                    "Pay without --cert to replace it, or run `rrn wallet sync`.".to_string()
                } else {
                    lifts_when(blocker)
                };
            bail!(blocked_message(blocker, &remedy, now));
        }
        // Signed again within the same second, a refused payment is the same
        // bytes, which the outbox holds once.
        let tx_id = hex(&proposal.id.0.to_bytes());
        if numbering.refused.iter().any(|r| r.signed.tx_id == tx_id) {
            bail!("not signed: this is the refused payment over again; run the command again");
        }

        if proposal.cert_id.is_some() {
            eprintln!(
                "If they say no, this part of the certificate stays used; ask for a new one \
                 when you are online."
            );
        }
        let signed = SignedProposal::sign(proposal.clone(), &keypair);
        let prop_env = signed_record_envelope(&signed);
        let open = self.open_payments(&numbering, now)?;
        let mut history_committed_with_spend = match &cert_state {
            Some(c) => vec![(
                Self::cert_history_key(&c.payload.cert_id),
                self.cert_history_with(&c.payload.cert_id, &prop_env)?,
            )],
            None => Vec::new(),
        };
        if cert_state.is_none() {
            history_committed_with_spend.push(self.numbers_signed_below(nonce.saturating_add(1))?);
        }
        if let Some(signing) = Open::signed_here(&proposal) {
            let mut listed = open.clone();
            listed.push(signing);
            history_committed_with_spend
                .push((K_OPEN_PAYMENTS.to_string(), serde_json::to_string(&listed)?));
        }
        self.append_record(&keypair, &signed, now, &history_committed_with_spend)?;
        // Only after a successful append does the cursor advance (ADR-0028 §3.4).
        if cert_state.is_none() {
            numbering.signed(nonce);
            self.store_numbering(&numbering)?;
        }

        if let (Some(c), Some(path)) = (&cert_state, voucher_out) {
            self.write_spend_voucher(path, &c.payload.cert_id, &prop_env)?;
        }

        // Last, once everything is kept, and never fatal: a payment reported as
        // failed because nothing read the warning would be paid again.
        if amount_centi > 0 {
            for line in open_payments::warnings(&open, &receiver_text) {
                let _ = writeln!(std::io::stderr(), "{line}");
            }
        }

        crate::emit(
            fmt,
            &json!({ "tx_id": tx_id, "state": "pending", "nonce": nonce }),
            |_| Ok(tx_id.clone()),
        )
    }

    /// The proposal `verb` answers, checked: from the station by id, or from a
    /// carried voucher or payment note. Also whether it came from a note, and
    /// the key if fetching it took one.
    async fn proposal_to_answer(
        &self,
        verb: &str,
        expected: Option<TransactionId>,
        from: Option<&Path>,
        own: &Address,
        now: i64,
    ) -> Result<(SignedProposal, bool, Option<Keypair>)> {
        if let Some(path) = from {
            let (proposal, from_note) =
                self.read_carried_proposal(path, expected.as_ref(), own, now, verb == "confirm")?;
            return Ok((proposal, from_note, None));
        }
        let id = expected.ok_or_else(|| {
            anyhow!("give a transaction id, or --from a carried voucher or payment note")
        })?;
        // No paired URL: the station's copy is out of reach, so point at the
        // carried path rather than ask for a passphrase first.
        let offline = format!(
            "the station is not reachable (no paired URL); {verb} from the payer's carried \
             voucher or payment note with `rrn wallet {verb} --from <file>`"
        );
        let (proposal, keypair) = self.fetch_proposal(&id, &offline).await?;
        Ok((proposal, false, Some(keypair)))
    }

    /// Reads transaction `id`'s signed proposal from the station and checks it.
    /// The request is signed by the member key, so this unlocks the wallet.
    async fn fetch_proposal(
        &self,
        id: &TransactionId,
        offline: &str,
    ) -> Result<(SignedProposal, Keypair)> {
        let client = self.client().map_err(|_| anyhow!("{offline}"))?;
        let keypair = self.unlock()?;
        let served = self
            .call(
                &client,
                &keypair,
                "signed_record",
                &json!({ "id": hex(&id.to_bytes()) }),
            )
            .await?;
        Ok((open_served_proposal(&served, id)?, keypair))
    }

    /// Confirms a proposal only after checking it: the bytes hash to the id,
    /// are a proposal signed by its sender, name this wallet as receiver, and,
    /// unless they name a certificate, are unexpired — and, for a payment
    /// request (a negative amount, which debits the confirmer, ADR-0018), only
    /// with `accept_debit`. A payment read from a payment note needs `unbacked`.
    /// Nothing is signed before every check passes.
    async fn cmd_confirm(
        &self,
        fmt: Format,
        tx_id: Option<&str>,
        from: Option<&Path>,
        unbacked: bool,
        accept_debit: bool,
    ) -> Result<()> {
        let now = now();
        let own = self.address()?;
        let expected = tx_id
            .map(|t| parse_hash(t).map(|h| TransactionId(Hash::from_bytes(h))))
            .transpose()?;
        let (proposal, from_note, online_key) = self
            .proposal_to_answer("confirm", expected, from, &own, now)
            .await?;
        let p = &proposal.payload;
        if p.receiver != own {
            bail!("this proposal is not addressed to you");
        }
        // A cert-backed spend (a positive amount naming a certificate) stays
        // confirmable until its certificate's admissibility boundary (ADR-0040
        // §6). That needs the station's delivery grace, which no wallet holds, so
        // the station judges it: a late confirmation is refused at no cost, a
        // wrongly refused one costs the receiver the payment.
        let cert_backed_spend = is_cert_backed_spend(p);
        if !cert_backed_spend && now > p.expires_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            bail!("this proposal has expired");
        }
        // Confirming a payment request pays its sender under their number, so
        // only confirming the same request again excludes a refused payment.
        let request_id = hex(&p.id.to_bytes());
        let listed = match &online_key {
            Some(keypair) => {
                self.stop_unless_waiting(keypair, &request_id, Reply::Yes)
                    .await?
            }
            None => OnStation::Silent,
        };
        let mut summary = confirm_summary(p);
        if let OnStation::Waiting {
            window_secs: Some(window),
        } = listed
        {
            summary.extend(contest_line(p.amount_centi, now, window));
        }
        let debits_confirmer = p.amount_centi < 0;
        if debits_confirmer && !accept_debit {
            bail!(
                "{summary}\nThis is a payment request — confirming it debits YOU. \
                 Re-run with --accept-debit to sign it."
            );
        }
        let unbacked_note = from_note && !debits_confirmer;
        if unbacked_note && !unbacked {
            bail!(
                "{summary}\n{UNBACKED_NOTE}\nThis is a payment note. Re-run with --unbacked to \
                 sign it."
            );
        }
        self.require_signable()?;
        let delivered_no = self.stop_if_answered(&request_id, Reply::No, listed)?;
        let yes_queued = matches!(self.queued_answers()?.get(&request_id), Some(Reply::Yes));
        // Where the station already has a yes, another changes nothing.
        let said_no = listed != OnStation::Confirmed
            && !yes_queued
            && (delivered_no || self.meta(&said_no_key(&request_id))?.is_some());
        let mut pays = Vec::new();
        if p.amount_centi < 0 {
            let sender = p.sender.to_string();
            let numbering = self.numbering()?;
            if let Some(blocker) =
                numbering.blocker(&sender, Attempt::Request { tx_id: &request_id })
            {
                bail!(blocked_message(blocker, &lifts_when(blocker), now));
            }
            // A receipt names only the confirmation, so what it pays is kept.
            let facts = RequestFacts {
                receiver: sender,
                amount_centi: p.amount_centi.saturating_abs(),
                expires_at: p.expires_at,
            };
            pays.push((request_key(&request_id), serde_json::to_string(&facts)?));
        }
        eprintln!("{summary}");
        if unbacked_note {
            eprintln!("{UNBACKED_NOTE}");
        }
        if said_no {
            let again = if listed.is_waiting() {
                " Your station lists it as waiting again, as it would after being restored from \
                 a backup taken before your no."
            } else {
                ""
            };
            close::ask(
                &format!("You said no to this before.{again} Say yes now?"),
                "say yes",
            )?;
        }
        let keypair = match online_key {
            Some(k) => k,
            None => self.unlock()?,
        };
        let id = p.id;
        let confirmation = TransactionConfirmation {
            proposal_id: id,
            confirmer: Address::from_public_key(keypair.public_key()),
            confirmed_at: now,
        };
        let signed = SignedConfirmation::sign(confirmation, &keypair);
        let tx_id = hex(&id.to_bytes());
        // The payer cannot keep back what the receiver delivers, and one ingest
        // admits both records only with the proposal first (ADR-0042).
        let carries = from.is_some() && cert_backed_spend;
        let reopened = carries && {
            let at = self.carry(&keypair, &proposal, now)?;
            self.reopen_confirmation(&tx_id, at)?
        };
        let mut arrived_already = false;
        if !reopened {
            let record_hash = Hash::of(&to_canonical_bytes(signed.payload.clone())).to_bytes();
            match self.queue_again(&record_hash, &pays, listed)? {
                Some(Queued::Arrived) => arrived_already = true,
                Some(Queued::Again) => {}
                None => self.append_record(&keypair, &signed, now, &pays)?,
            }
        }
        let direction = match p.amount_centi.signum() {
            -1 => "you-pay",
            1 => "you-receive",
            _ => "none",
        };
        let (state, said) = if arrived_already {
            (
                "admitted",
                format!("already confirmed {tx_id}: the station has it"),
            )
        } else {
            ("pending", format!("confirmed {tx_id} (pending)"))
        };
        crate::emit(
            fmt,
            &json!({
                "tx_id": tx_id,
                "state": state,
                "direction": direction,
                "proposal_amount_centi": p.amount_centi,
                "counterparty": p.sender.to_string(),
                "carried_proposal": carries,
            }),
            |_| Ok(said),
        )
    }

    /// Puts `signed`, which no station has answered, on record with the
    /// refused payments, so that paying its receiver by hand is stopped.
    fn guard_unanswered(&self, signed: Signed) -> Result<()> {
        let mut numbering = self.numbering()?;
        numbering.unanswered(signed);
        self.store_numbering(&numbering)
    }

    fn queue_again(
        &self,
        record_hash: &[u8; 32],
        meta: &[(String, String)],
        listed: OnStation,
    ) -> Result<Option<Queued>> {
        let author = self.author()?;
        let mut store = OutboxStore::new(&self.db);
        let rows = store.all_rows(&author)?;
        let Some(row) = rows.iter().find(|r| r.record_hash == *record_hash) else {
            return Ok(None);
        };
        if arrived(row) {
            if !listed.is_waiting() {
                return Ok(Some(Queued::Arrived));
            }
            eprintln!(
                "note: your station had this and lists it as waiting again, as it would after \
                 being restored from an older backup, so it is queued to be sent again."
            );
            store.supersede(&author, record_hash)?;
            return Ok(None);
        }
        // An entry a station refused as forked is not sent again, and none takes
        // a damaged one: the record goes in a new entry.
        let forked = row.refusal_reason.as_deref() == Some(RefusalReason::OutboxFork.as_slug())
            || self.is_forked_entry(row)?;
        if below_anchor(row, &rows) || forked || !entry_verifies(row) {
            store.supersede(&author, record_hash)?;
            return Ok(None);
        }
        for (key, value) in meta {
            self.set_meta(key, value)?;
        }
        store.reopen(&author, record_hash)?;
        Ok(Some(Queued::Again))
    }

    /// Makes `proposal`, as its payer signed it, a pending record of this
    /// outbox, unless its row says the station has it. Returns the row's
    /// position.
    fn carry(&self, keypair: &Keypair, proposal: &SignedProposal, now: i64) -> Result<u64> {
        let author = self.author()?;
        let record_hash = proposal.payload.id.to_bytes();
        self.unmark_forked_entry(&record_hash)?;
        let mut store = OutboxStore::new(&self.db);
        let rows = store.all_rows(&author)?;
        if let Some(row) = rows.iter().find(|r| r.record_hash == record_hash) {
            if arrived(row) || (!below_anchor(row, &rows) && entry_verifies(row)) {
                store.reopen(&author, &record_hash)?;
                return Ok(row.position);
            }
            store.supersede(&author, &record_hash)?;
        }
        self.append_record(keypair, proposal, now, &[])?;
        let head = self.local_head()?.context("the outbox has no head")?;
        Ok(head.position)
    }

    /// Carries again a confirmation of `tx_id` that was abandoned or refused, if
    /// one still follows its payment at `payment_position`. Gives up the others
    /// the station has not taken: those ahead of the payment or below a restore
    /// anchor.
    fn reopen_confirmation(&self, tx_id: &str, payment_position: u64) -> Result<bool> {
        let author = self.author()?;
        let mut store = OutboxStore::new(&self.db);
        let rows = store.all_rows(&author)?;
        let mut reopened = false;
        for row in &rows {
            if arrived(row) || confirmed_id(row).as_deref() != Some(tx_id) {
                continue;
            }
            let unusable = below_anchor(row, &rows) || !entry_verifies(row);
            if row.position < payment_position || unusable {
                store.supersede(&author, &row.record_hash)?;
            } else if !reopened {
                reopened = store.reopen(&author, &row.record_hash)?;
            }
        }
        Ok(reopened)
    }

    /// Reads the proposal to confirm from a carried file: a spend voucher, which
    /// must also pass the receiver's offline check against the pinned station and
    /// this wallet, or a payment note, which nothing backs. Returns whether it
    /// came from a note. A whole delivery is not read: it holds every pending
    /// payment of its author, and only their station can open it.
    fn read_carried_proposal(
        &self,
        path: &Path,
        expected: Option<&TransactionId>,
        own: &Address,
        now: i64,
        confirming: bool,
    ) -> Result<(SignedProposal, bool)> {
        let raw = read_carried_file(path)?;
        let mut whole_delivery = SealedDelivery::parse(raw.clone()).is_ok();
        // One entry per signed payment, with its certificate if any code has it.
        let mut found: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut reass = PaperReassembler::new();
        let text = String::from_utf8_lossy(&raw);
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let carried = match classify(line) {
                PaperPayloadKind::Multipart => match reass.accept(line) {
                    Ok(Some((PaperKind::SpendVoucher, bytes))) => Some(Carried::voucher(&bytes)?),
                    Ok(Some((PaperKind::PaymentNote, bytes))) => Some(Carried::note(bytes)),
                    Ok(Some((PaperKind::Bundle, _))) => {
                        whole_delivery = true;
                        None
                    }
                    _ => None,
                },
                PaperPayloadKind::SpendVoucher => {
                    let v = paper::decode_spend_voucher(line)
                        .map_err(|e| anyhow!("bad rrnspend: line: {e}"))?;
                    Some(Carried::from(v))
                }
                PaperPayloadKind::PaymentNote => Some(Carried::note(
                    paper::decode_payment_note(line)
                        .map_err(|e| anyhow!("bad rrnnote: line: {e}"))?,
                )),
                _ => None,
            };
            if let Some(carried) = carried {
                let cert = found.entry(carried.proposal).or_default();
                *cert = cert.take().or(carried.cert);
            }
        }
        if found.is_empty() && whole_delivery {
            bail!(
                "{} is a whole delivery, which holds every pending payment of its author and only \
                 their station can open. Ask the payer for the payment note (`rrn wallet note \
                 <tx_id> --out <file>`), or for the voucher of a certificate payment (`rrn wallet \
                 voucher`)",
                path.display()
            );
        }
        if found.is_empty() {
            bail!("no voucher or payment note found in {}", path.display());
        }
        self.open_carried(found, expected, own, now, confirming)
    }

    /// Picks the payment `expected` (or the only one) and opens its proposal. A
    /// voucher also has to pass the receiver's offline check (ADR-0021 §3)
    /// against the pinned station and this wallet's address.
    fn open_carried(
        &self,
        found: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        expected: Option<&TransactionId>,
        own: &Address,
        now: i64,
        confirming: bool,
    ) -> Result<(SignedProposal, bool)> {
        let mut opened = Vec::new();
        for (proposal, cert) in found {
            let (signer, sig, body) = decode_envelope(&proposal)
                .ok_or_else(|| anyhow!("the carried proposal is undecodable"))?;
            let id = TransactionId(Hash::of(&body));
            opened.push((cert, signer, sig, body, id));
        }
        let pick = match expected {
            Some(want) => opened.into_iter().find(|o| o.4 == *want).ok_or_else(|| {
                anyhow!(
                    "the file carries no payment {} — confirm the id the voucher or note carries",
                    hex(&want.to_bytes())
                )
            })?,
            None if opened.len() == 1 => opened.remove(0),
            None => bail!("the file carries several payments; give the transaction id"),
        };
        let (cert, signer, sig, body, id) = pick;
        let proposal = rrn_ledger::transaction::open_signed_proposal(&signer, &sig, &body, &id)
            .map_err(|err| anyhow!("the carried proposal does not check out: {err}"))?;
        let Some(cert) = cert else {
            if is_cert_backed_spend(&proposal.payload) {
                bail!(
                    "this payment spends a certificate, which a payment note does not carry. Ask \
                     the payer for its voucher (`rrn wallet voucher <tx_id> --out <file>`)"
                );
            }
            return Ok((proposal, true));
        };
        let cert = escrow::decode_certificate_envelope(&cert).ok_or_else(|| {
            anyhow!("refused (malformed-certificate): the voucher's certificate is undecodable")
        })?;
        let pin = self.pin_address()?;
        let expired =
            check_voucher(&cert, &proposal, own, pin.public_key(), now).map_err(|verdict| {
                anyhow!(
                    "refused ({}): this voucher does not pass the receiver's offline check",
                    verdict.slug()
                )
            })?;
        if expired && confirming {
            eprintln!(
                "warning: this voucher's certificate expired {}. The station takes a payment for \
                 a delivery grace after that, which this wallet cannot know, so it may refuse \
                 this one. You are not paid until a station receipt says so.",
                refused::utc(cert.payload.expires_at)
            );
        }
        if confirming {
            for line in crate::paper::certificate_limit_note(cert.payload.cap_centi) {
                eprintln!("{line}");
            }
        }
        Ok((proposal, false))
    }

    fn cmd_vote(&self, fmt: Format, proposal_id: &str, choice: VoteChoice) -> Result<()> {
        self.require_signable()?;
        let keypair = self.unlock()?;
        let now = now();
        let vote = Vote {
            proposal_id: ProposalId(Hash::from_bytes(parse_hash(proposal_id)?)),
            voter: Address::from_public_key(keypair.public_key()),
            choice,
            cast_at: now,
        };
        let signed = SignedPayload::sign(vote, &keypair);
        self.append_record(&keypair, &signed, now, &[])?;
        crate::emit(
            fmt,
            &json!({ "proposal_id": proposal_id, "state": "pending" }),
            |_| Ok(format!("voted on {proposal_id} (pending)")),
        )
    }

    async fn cmd_vouch(&self, fmt: Format, address: &str, statement: &str) -> Result<()> {
        // Vouches are online-only and never chained into the outbox (ADR-0028):
        // a vouch is not nonce-tracked, and making it DTN-routable is a
        // reputation/sybil change out of scope here.
        let subject: Address = address
            .parse()
            .map_err(|_| anyhow!("invalid address {address:?}"))?;
        if statement.len() > MAX_VOUCH_STATEMENT_BYTES {
            bail!(
                "vouch statement is {} bytes; the limit is {MAX_VOUCH_STATEMENT_BYTES}",
                statement.len()
            );
        }
        let keypair = self.unlock()?;
        const NEEDS_STATION: &str = "nothing was signed: vouching needs the station reachable, \
                                     to learn your community's name. Connect once and run this again";
        let client = self.client().context(NEEDS_STATION)?;
        let answer = self
            .call(&client, &keypair, "whoami", &json!({}))
            .await
            .context(NEEDS_STATION)?;
        let station: WhoamiResult =
            serde_json::from_value(answer).context("decode the station's answer")?;
        let signed = create_vouch(&keypair, &subject, &station.community, statement);
        let frame = channel_frame(&signed);
        let result = self
            .call(
                &client,
                &keypair,
                "submit_vouch",
                &json!({ "signed_vouch": hex(&frame) }),
            )
            .await?;
        let vouch_id = result
            .get("vouch_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        crate::say_what_a_vouch_does(fmt, &result);
        let field = |key: &str| result.get(key).cloned().unwrap_or_default();
        crate::emit(
            fmt,
            &json!({
                "vouch_id": vouch_id,
                "effect": field("effect"),
                "fake_cost_centi": field("fake_cost_centi"),
            }),
            |v| Ok(crate::s(v, "vouch_id")),
        )
    }

    async fn cmd_cert(&self, fmt: Format, cmd: WalletCertCmd) -> Result<()> {
        match cmd {
            WalletCertCmd::Request { cap } => self.cert_request(fmt, &cap).await,
            WalletCertCmd::Import { input } => self.cert_import(fmt, &input),
            WalletCertCmd::List => self.cert_list(fmt),
            WalletCertCmd::Return { id } => self.cert_return(fmt, &id),
        }
    }

    async fn cmd_equivocation(&self, fmt: Format, cmd: WalletEquivocationCmd) -> Result<()> {
        if self.meta(K_STATION_URL)?.is_none() {
            bail!(
                "equivocation cases are read and ruled on live, so the station must be \
                 reachable; run `rrn wallet pair --url host:port` first"
            );
        }
        let client = self.client()?;
        let keypair = self.unlock()?;
        match cmd {
            WalletEquivocationCmd::List => {
                let v = self
                    .call(&client, &keypair, "equivocation_cases", &json!({}))
                    .await?;
                crate::emit(fmt, &v, |v| {
                    Ok(crate::render_equivocation_cases(&v["cases"]))
                })
            }
            WalletEquivocationCmd::Show { case_id } => {
                let mut v = self
                    .call(
                        &client,
                        &keypair,
                        "equivocation_case",
                        &json!({ "case_id": case_id }),
                    )
                    .await?;
                let case = decode_case(v.clone())?;
                named_record(&case_id, &case)?;
                let proofs = self.case_proofs(&client, &keypair, &case).await?;
                v["proof"] = serde_json::to_value(&proofs)?;
                crate::emit(fmt, &v, |v| {
                    Ok(format!(
                        "{}\n{}",
                        crate::render_equivocation_case(v),
                        proof::render(&proofs)
                    ))
                })
            }
            WalletEquivocationCmd::Rule {
                case_id,
                decision,
                without_proof,
            } => {
                let (equivocation_id, case) =
                    self.equivocation_case(&client, &keypair, &case_id).await?;
                match case.resolution {
                    EquivocationResolutionView::Pending => {}
                    EquivocationResolutionView::Lapsed => bail!(
                        "case {} lapsed in round {} with no majority and takes no more \
                         ballots; open its next round with `rrn wallet equivocation reseat {}`, \
                         which any established member other than the accused can run",
                        case.case_id,
                        case.round,
                        case.case_id
                    ),
                    EquivocationResolutionView::Confirmed => {
                        bail!(
                            "case {} is decided (confirmed) and takes no more ballots",
                            case.case_id
                        )
                    }
                    EquivocationResolutionView::Overturned => bail!(
                        "case {} is decided (overturned) and takes no more ballots",
                        case.case_id
                    ),
                }
                let proofs = self.case_proofs(&client, &keypair, &case).await?;
                eprintln!("{}", proof::render(&proofs));
                if !without_proof && !proofs.iter().all(Proof::is_checked) {
                    bail!(
                        "not signed: you have not been shown a checked proof of this case; \
                         `--without-proof` signs a ballot anyway"
                    );
                }
                let decision = EquivocationDecision::from(decision);
                let ballot = EquivocationBallot {
                    equivocation_id,
                    juror: Address::from_public_key(keypair.public_key()),
                    round: case.round,
                    decision: decision.into(),
                    cast_at: now(),
                };
                let recorded = EquivocationRuleResult {
                    case_id: ballot.equivocation_id.0.to_string(),
                    round: ballot.round,
                    decision,
                };
                let text = format!(
                    "ballot recorded: {} in round {}",
                    ballot.decision.as_str(),
                    ballot.round
                );
                let signed = SignedEquivocationBallot::sign(ballot, &keypair);
                self.call(
                    &client,
                    &keypair,
                    "submit_equivocation_ballot",
                    &json!({ "signed_ballot": hex(&channel_frame(&signed)) }),
                )
                .await?;
                crate::emit(fmt, &serde_json::to_value(&recorded)?, |_| Ok(text))
            }
            WalletEquivocationCmd::Reseat { case_id } => {
                let (equivocation_id, case) =
                    self.equivocation_case(&client, &keypair, &case_id).await?;
                let reseat = EquivocationReseat {
                    equivocation_id,
                    requester: Address::from_public_key(keypair.public_key()),
                    round: case.round + 1,
                    requested_at: now(),
                };
                let recorded = EquivocationReseatResult {
                    case_id: reseat.equivocation_id.0.to_string(),
                    round: reseat.round,
                };
                let text = format!("case re-seated in round {}", reseat.round);
                let signed = SignedEquivocationReseat::sign(reseat, &keypair);
                self.call(
                    &client,
                    &keypair,
                    "submit_equivocation_reseat",
                    &json!({ "signed_reseat": hex(&channel_frame(&signed)) }),
                )
                .await?;
                crate::emit(fmt, &serde_json::to_value(&recorded)?, |_| Ok(text))
            }
        }
    }

    async fn equivocation_case(
        &self,
        client: &ChannelClient,
        keypair: &Keypair,
        case_id: &str,
    ) -> Result<(EquivocationId, EquivocationCaseView)> {
        let v = self
            .call(
                client,
                keypair,
                "equivocation_case",
                &json!({ "case_id": case_id }),
            )
            .await?;
        let case = decode_case(v)?;
        Ok((named_record(case_id, &case)?, case))
    }

    /// Each record that proves `case`, as far as this wallet can read and check
    /// it (ADR-0044).
    async fn case_proofs(
        &self,
        client: &ChannelClient,
        keypair: &Keypair,
        case: &EquivocationCaseView,
    ) -> Result<Vec<Proof>> {
        let station = *self.pin_address()?.public_key();
        let expected = proof::Expected {
            subject: &case.subject,
            basis: case.basis,
            cert_id: case.cert_id.as_deref(),
        };
        // A member is sent only their own seat, so one in the panel is theirs.
        let own = self.address()?.to_string();
        let has_part = case.subject == own || case.panel.iter().any(|s| s.juror == own);
        let mut records = vec![&case.case_id];
        records.extend(case.attached.iter().filter(|id| **id != case.case_id));
        let mut proofs = Vec::with_capacity(records.len());
        for record in records {
            let id = Hash::from_hex(record)
                .map_err(|_| anyhow!("station returned a malformed record id {record:?}"))?;
            let served = self
                .send(client, keypair, "signed_record", &json!({ "id": record }))
                .await?;
            proofs.push(match served {
                Ok(served) => proof::open(&served, &id, &station, &expected),
                // The one answer for a record that is not this member's to read.
                Err(ChannelClientError::Method { code, .. })
                    if code == rrn_station::rpc::INVALID_PARAMS =>
                {
                    let record_id = record.clone();
                    if has_part {
                        Proof::Withheld { record_id }
                    } else {
                        Proof::Private { record_id }
                    }
                }
                Err(ChannelClientError::Method { message, .. }) => Proof::Unfetched {
                    record_id: record.clone(),
                    station_said: message,
                },
                Err(e) => return Err(self.channel_error(e)),
            });
        }
        Ok(proofs)
    }

    async fn cert_request(&self, fmt: Format, cap: &str) -> Result<()> {
        // A certificate request consumes a nonce, so it is a signing verb: a
        // restored chain must re-anchor first (ADR-0028 §7).
        self.require_signable()?;
        let keypair = self.unlock()?;
        let cap_centi = crate::parse_amount(cap)?;
        let now = now();
        let nonce = self
            .numbering()?
            .next_number(&self.pending_ordinary_numbers()?);
        let request = CertificateRequest::new(
            Address::from_public_key(keypair.public_key()),
            cap_centi,
            nonce,
            now,
        );
        let signed: SignedCertificateRequest = SignedPayload::sign(request, &keypair);
        let frame = channel_frame(&signed);
        let client = self.client()?;
        // Before it is sent: the station may count it and the reply be lost.
        self.count_numbers_below(nonce.saturating_add(1))?;
        let result = self
            .call(
                &client,
                &keypair,
                "cert_request",
                &json!({ "signed_request": hex(&frame) }),
            )
            .await?;
        // A cert request is a live round-trip, never an outbox record; only the
        // cursor advances.
        let mut numbering = self.numbering()?;
        numbering.signed(nonce);
        let settled = numbering.request_admitted(nonce);
        self.store_numbering(&numbering)?;
        report_settled(&settled);

        let cert_hex = result
            .get("certificate_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("station reply had no certificate"))?;
        let (cert, bytes) = self.verify_cert(cert_hex)?;
        self.store_cert(&cert, &bytes, CertState::Known)?;
        let id = hex(&cert.payload.cert_id.0.to_bytes());
        crate::emit(
            fmt,
            &json!({ "cert_id": id, "cap_centi": cert.payload.cap_centi }),
            |_| {
                Ok(format!(
                    "certificate {id} for {} issued",
                    fmt_commons(cert.payload.cap_centi)
                ))
            },
        )
    }

    fn cert_import(&self, fmt: Format, input: &Path) -> Result<()> {
        let text =
            std::fs::read_to_string(input).with_context(|| format!("read {}", input.display()))?;
        // Accept an `rrncert:` line, or raw envelope bytes as hex, on any line.
        let mut cert_hex = None;
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if classify(line) == PaperPayloadKind::Certificate {
                let bytes = paper::decode_certificate(line)
                    .map_err(|e| anyhow!("bad rrncert: line: {e}"))?;
                cert_hex = Some(hex(&bytes));
                break;
            }
            if let Some(bytes) = rrn_station::core::unhex(line) {
                if escrow::decode_certificate_envelope(&bytes).is_some() {
                    cert_hex = Some(hex(&bytes));
                    break;
                }
            }
        }
        let cert_hex =
            cert_hex.ok_or_else(|| anyhow!("no certificate found in {}", input.display()))?;
        let (cert, bytes) = self.verify_cert(&cert_hex)?;
        let id = hex(&cert.payload.cert_id.0.to_bytes());
        self.store_cert(&cert, &bytes, CertState::Unknown)?;
        crate::emit(fmt, &json!({ "cert_id": id, "history": "unknown" }), |_| {
            Ok(format!(
                "imported certificate {id} (spend history unknown: return it, do not spend it)"
            ))
        })
    }

    fn cert_list(&self, fmt: Format) -> Result<()> {
        let mut rows = Vec::new();
        let mut lines = Vec::new();
        for id in self.held_cert_ids()? {
            if let Some(cert) = self.load_cert_by_id(&id)? {
                let state = self.cert_state(&id)?;
                let remaining = match state {
                    CertState::Known => {
                        let spent = self.cert_history_spent(&cert.payload.cert_id)?;
                        Some(cert.payload.cap_centi.saturating_sub(spent))
                    }
                    CertState::Unknown => None,
                    CertState::Returned => Some(0),
                };
                let here = self.issued_by_pin(&cert)?;
                let remaining = remaining.filter(|_| here);
                let remaining_text = match (state, remaining) {
                    (CertState::Returned, _) => "none (returned)".to_string(),
                    _ if !here => "none here (another station's)".to_string(),
                    (_, Some(r)) => fmt_commons(r),
                    (_, None) => "unknown".to_string(),
                };
                lines.push(format!(
                    "{}\tcap {}\tremaining {}\texpires {}",
                    id,
                    fmt_commons(cert.payload.cap_centi),
                    remaining_text,
                    cert.payload.expires_at
                ));
                rows.push(json!({
                    "cert_id": id,
                    "cap_centi": cert.payload.cap_centi,
                    "remaining_centi": remaining,
                    "station": Address::from_public_key(cert.signer).to_string(),
                    "state": if state == CertState::Returned { "returned" } else { "held" },
                    "history": match state {
                        CertState::Known => Some("known"),
                        CertState::Unknown => Some("unknown"),
                        CertState::Returned => None,
                    },
                    "expires_at": cert.payload.expires_at,
                }));
            }
        }
        crate::emit(fmt, &json!({ "certificates": rows }), |_| {
            Ok(lines.join("\n"))
        })
    }

    fn cert_return(&self, fmt: Format, id: &str) -> Result<()> {
        self.require_signable()?;
        let keypair = self.unlock()?;
        let cert = self.load_held_cert(id)?;
        let now = now();
        // The declaration bounds every later spend against the certificate
        // (ADR-0040 §1). A home that does not know what was spent declares the
        // cap: a stale total could convict the member for a spend another copy
        // signed.
        let id_hex = hex(&cert.payload.cert_id.0.to_bytes());
        let spent = match self.cert_state(&id_hex)? {
            CertState::Known => self.cert_history_spent(&cert.payload.cert_id)?,
            CertState::Unknown => cert.payload.cap_centi,
            CertState::Returned => bail!("certificate {id_hex} is already returned"),
        };
        let record = CertificateReturn {
            member: Address::from_public_key(keypair.public_key()),
            cert_id: cert.payload.cert_id,
            returned_at: now,
            spent_centi: Some(spent),
        };
        let signed = SignedPayload::sign(record, &keypair);
        let returned = (
            Self::cert_history_state_key(&id_hex),
            "returned".to_string(),
        );
        self.append_record(&keypair, &signed, now, &[returned])?;
        crate::emit(
            fmt,
            &json!({ "cert_id": id_hex, "state": "pending", "spent_centi": spent }),
            |_| {
                Ok(format!(
                    "certificate {id_hex} return signed, declaring {} spent (pending)",
                    fmt_commons(spent)
                ))
            },
        )
    }

    fn cmd_export(
        &self,
        fmt: Format,
        out: &Path,
        format: ExportFormat,
        max_entries: Option<usize>,
        to: Option<&str>,
    ) -> Result<()> {
        let pin = self.pin_address()?;
        let to = match to {
            Some(given) => given
                .parse::<Address>()
                .map_err(|_| anyhow!("--to is not a valid rrn1… address"))?,
            None => pin,
        };
        let bundle = self.pending_bundle(max_entries)?;
        let count = bundle.entries.len();
        if count == 0 {
            return Err(self.nothing_to_send("export")?);
        }
        let delivery = SealedDelivery::seal(&bundle, to.public_key())
            .map_err(|e| anyhow!("seal the delivery: {e}"))?;
        std::fs::create_dir_all(out).context("create export directory")?;
        if to != pin {
            eprintln!(
                "This is sealed to {to}, which is not the station this wallet names. If that \
                 address is wrong, nobody can open it. This wallet reads an answer only from a \
                 station it names."
            );
        } else if self.station_proof()?.is_none() {
            eprintln!(
                "Nothing has shown that {pin} is your station: no pairing, and no certificate or \
                 receipt it signed. This is sealed to it, so if the address is wrong nobody can \
                 open it. Check it with your operator; `rrn wallet station` changes it."
            );
        }
        // The id its pages print and its answer names, and nothing of whose it is.
        let sheet = paper::payload_id8(delivery.as_bytes());
        let name = format!("delivery-{sheet}");
        match format {
            ExportFormat::Bundle => {
                let path = out.join(format!("{name}.sealed"));
                std::fs::write(&path, delivery.as_bytes())
                    .with_context(|| format!("write {}", path.display()))?;
                self.remember_delivery(delivery.id(), Some(&bundle))?;
                crate::emit(
                    fmt,
                    &json!({
                        "entries": count,
                        "sheet": sheet,
                        "path": path.to_string_lossy(),
                    }),
                    |_| {
                        Ok(format!(
                            "exported {count} entr(y/ies) as sheet {sheet} to {}",
                            path.display()
                        ))
                    },
                )
            }
            ExportFormat::Qr => {
                let lines = paper::encode_chunks(PaperKind::Bundle, delivery.as_bytes())
                    .map_err(|e| anyhow!("chunk delivery: {e}"))?;
                crate::paper::write_delivery(out, &name, &lines)?;
                self.remember_delivery(delivery.id(), Some(&bundle))?;
                let path = out.join(format!("{name}.txt"));
                crate::emit(
                    fmt,
                    &json!({
                        "entries": count,
                        "sheet": sheet,
                        "chunks": lines.len(),
                        "path": path.to_string_lossy(),
                        "out": out.to_string_lossy(),
                    }),
                    |_| {
                        Ok(format!(
                            "exported {count} entr(y/ies) as sheet {sheet}, {} QR chunk(s), to {}",
                            lines.len(),
                            out.display()
                        ))
                    },
                )
            }
        }
    }

    async fn cmd_submit(&self, fmt: Format, max_entries: Option<usize>) -> Result<()> {
        let keypair = self.unlock()?;
        let bundle = self.pending_bundle(max_entries)?;
        let count = bundle.entries.len();
        if count == 0 {
            return Err(self.nothing_to_send("submit")?);
        }
        let sent = self.describe_sent(&bundle)?;
        let bundle_bytes = bundle.encode();
        let client = self.client()?;
        // The receipt of this submit may also come back sealed, by courier.
        self.remember_delivery(Hash::of(&bundle_bytes), None)?;
        // Call the raw client here (not the anyhow-mapping helper) so the typed
        // READ_REPLICA method error can be recognized and re-couriered.
        let params = json!({ "bundle_hex": hex(&bundle_bytes) });
        let result = self
            .send(&client, &keypair, "bundle_submit", &params)
            .await?;
        let result = match result {
            Ok(v) => v,
            Err(ChannelClientError::Method { code, .. })
                if code == rrn_station::rpc::READ_REPLICA =>
            {
                bail!(
                    "the paired station is a read replica and cannot admit records; \
                     export and courier to the writer, or pair with the writer"
                );
            }
            Err(e) => return Err(self.channel_error(e)),
        };
        let receipt_hex = result
            .get("receipt_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("station reply had no receipt"))?;
        let (waiting, send_again_at) = waiting_records(&result)?;
        let receipt_bytes = rrn_station::core::unhex(receipt_hex)
            .ok_or_else(|| anyhow!("station returned a non-hex receipt"))?;
        let (applied, outcomes) =
            self.apply_receipt_bytes(&receipt_bytes, Answers::OwnSubmit, &waiting)?;
        self.keep_waiting_pending(&waiting)?;
        let records = self.fates(sent, &outcomes, &waiting)?;
        let dropped = records.iter().filter(|r| r.dropped()).count();
        crate::emit(
            fmt,
            &json!({
                "submitted": count,
                "applied": applied,
                "waiting": waiting.len(),
                "send_again_at": send_again_at,
                "records": records.iter().map(Sent::json).collect::<Vec<_>>(),
            }),
            |_| {
                let mut text =
                    format!("submitted {count} entr(y/ies); {applied} receipt outcome(s) applied");
                for record in &records {
                    text.push_str(&format!("\n{}", record.line()));
                }
                if let Some(at) = send_again_at {
                    text.push_str(&format!(
                        "\n{} record(s) wait: you have sent your station as much as it takes from \
                         one member for now. Run `rrn wallet submit` again after {}. \
                         Confirmations, disputes and votes are still taken.",
                        waiting.len(),
                        from_minute(at)
                    ));
                }
                Ok(text)
            },
        )?;
        if dropped > 0 {
            bail!(
                "the station refused {dropped} record(s), and `rrn wallet submit` does not send \
                 them again"
            );
        }
        Ok(())
    }

    fn describe_sent(&self, bundle: &Bundle) -> Result<Vec<Sent>> {
        let hashes: BTreeSet<[u8; 32]> = bundle
            .entries
            .iter()
            .filter_map(|e| Some(e.to_signed().ok()?.payload.record_hash().to_bytes()))
            .collect();
        let rows = OutboxStore::new(&self.db).all_rows(&self.author()?)?;
        Ok(rows
            .iter()
            .filter(|r| r.acked_outcome.is_none() && hashes.contains(&r.record_hash))
            .map(|r| Sent {
                record_hash: r.record_hash,
                record_kind: r.record_kind.clone(),
                what: what_was_sent(r),
                carried: is_carried(r),
                fate: Fate::Unanswered,
                status_line: None,
            })
            .collect())
    }

    fn fates(
        &self,
        mut sent: Vec<Sent>,
        outcomes: &[receipt::Outcome],
        waiting: &BTreeSet<[u8; 32]>,
    ) -> Result<Vec<Sent>> {
        let pending: BTreeSet<[u8; 32]> = OutboxStore::new(&self.db)
            .pending(&self.author()?, None)?
            .iter()
            .map(|r| r.record_hash)
            .collect();
        let refused = self.numbering()?.refused;
        let now = now();
        for record in &mut sent {
            let outcome = outcomes
                .iter()
                .find(|o| o.record_hash.to_bytes() == record.record_hash);
            record.fate = match outcome.map(|o| o.disposition) {
                _ if waiting.contains(&record.record_hash) => Fate::Waiting,
                None => Fate::Unanswered,
                Some(Disposition::Admitted { .. }) => Fate::Taken,
                Some(Disposition::Known { .. }) => Fate::AlreadyHad,
                Some(Disposition::Refused {
                    reason: RefusalReason::WriteLimit,
                }) => Fate::Waiting,
                Some(Disposition::Refused { reason }) if pending.contains(&record.record_hash) => {
                    Fate::RefusedKept(reason)
                }
                Some(Disposition::Refused { reason }) => Fate::RefusedDropped(reason),
            };
            if record.dropped() {
                record.status_line = refused
                    .iter()
                    .find(|r| r.signed.record_hash == record.record_hash)
                    .map(|r| refused_line(r, now));
            }
        }
        Ok(sent)
    }

    /// Whatever their kind: the station noted nothing about them.
    fn keep_waiting_pending(&self, waiting: &BTreeSet<[u8; 32]>) -> Result<()> {
        let author = self.author()?;
        let mut store = OutboxStore::new(&self.db);
        for record_hash in waiting {
            store.note_transient_refusal(&author, record_hash, WRITE_LIMIT, now())?;
        }
        Ok(())
    }

    fn cmd_receipts_apply(&self, fmt: Format, files: &[PathBuf]) -> Result<()> {
        let answers = self.read_answers(files)?;
        let mut applied = 0usize;
        let mut for_another_member = 0usize;
        let mut refused = Vec::new();
        if !answers.is_empty() {
            let keypair = self.unlock()?;
            for answer in answers {
                let receipt = match self.open_answer(&answer, &keypair)? {
                    Opening::Mine(receipt) => receipt,
                    Opening::AnotherMembers => {
                        for_another_member += 1;
                        continue;
                    }
                    Opening::Refused(why) => {
                        refused.push(why);
                        continue;
                    }
                };
                self.note_unknown_delivery(&answer, &receipt.receipt)?;
                let (newly, _) = self.apply_receipt_bytes(
                    &receipt.receipt_bytes,
                    Answers::Unknown,
                    &BTreeSet::new(),
                )?;
                applied += newly;
                if let Some(delivery) = answer.delivery_id() {
                    self.sheet_answered(&delivery, &receipt.receipt)?;
                }
            }
        }
        if for_another_member > 0 {
            eprintln!(
                "{for_another_member} receipt(s) here are for another member. If a seller \
                 delivered a payment of yours, `rrn wallet transactions` shows whether the \
                 station has it; until then, do not pay it again."
            );
        }
        crate::emit(
            fmt,
            &json!({
                "applied": applied,
                "for_another_member": for_another_member,
                "refused": refused.len(),
            }),
            |_| Ok(format!("{applied} receipt outcome(s) applied")),
        )?;
        if !refused.is_empty() {
            let count = refused.len();
            refused.sort();
            refused.dedup();
            bail!(
                "{count} receipt(s) here were not applied: {}",
                refused.join("; ")
            );
        }
        Ok(())
    }

    /// Opens a carried answer, checking it against the station this wallet names
    /// and any it named before.
    fn open_answer(&self, answer: &SealedAnswer, key: &Keypair) -> Result<Opening> {
        let mut stations = vec![self.pin_address()?];
        for previous in self.previous_stations()? {
            stations.push(previous.parse().context("read a previous station")?);
        }
        for station in &stations {
            match answer.open(key.secret_key(), station.public_key()) {
                Ok(opened) => return Ok(Opening::Mine(opened)),
                Err(DeliveryError::NotForThisKey) => return Ok(Opening::AnotherMembers),
                Err(DeliveryError::NotFromStation) => {}
                Err(e) => return Ok(Opening::Refused(format!("malformed delivery receipt: {e}"))),
            }
        }
        Ok(Opening::Refused(
            "receipt is not signed by the pinned station. If you exported with `--to`, only a \
             wallet that names that station reads its answer"
                .into(),
        ))
    }

    /// Says so when a refusal of one of this wallet's records answers a delivery
    /// it did not make, which may have carried another copy's. It only says it:
    /// what the wallet does with the receipt is the same.
    fn note_unknown_delivery(&self, answer: &SealedAnswer, receipt: &SignedReceipt) -> Result<()> {
        let Some(delivery) = answer.delivery_id() else {
            return Ok(());
        };
        if self.made_delivery(&delivery)? {
            return Ok(());
        }
        let rows = OutboxStore::new(&self.db).all_rows(&self.author()?)?;
        let refuses_ours = receipt.payload().outcomes.iter().any(|o| {
            matches!(o.disposition, Disposition::Refused { .. })
                && rows
                    .iter()
                    .any(|r| r.record_hash == o.record_hash.to_bytes())
        });
        if refuses_ours {
            eprintln!(
                "This receipt answers a delivery this wallet has no record of writing (sheet {}), \
                 so a refusal in it may be about records another copy of your key sent.",
                paper::hash_id8(&delivery)
            );
        }
        Ok(())
    }

    /// Marks one pending outbox row abandoned (local only).
    fn cmd_abandon(&self, fmt: Format, wanted: &str) -> Result<()> {
        let wanted = wanted.trim().to_ascii_lowercase();
        if wanted.len() < 8 || !wanted.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("give the record hash, or a prefix of at least 8 hex characters");
        }
        let author = self.author()?;
        let mut store = OutboxStore::new(&self.db);
        let matches: Vec<OutboxRow> = store
            .all_rows(&author)?
            .into_iter()
            .filter(|r| hex(&r.record_hash).starts_with(&wanted))
            .collect();
        let row = match matches.as_slice() {
            [] => bail!("no outbox record matches {wanted}"),
            [one] => one,
            _ => bail!("{wanted} matches more than one record; give more of the hash"),
        };
        let short = short_hex(&row.record_hash);
        // A proposal this member signed. Once another copy has signed, which
        // may have made the same payment, an ordinary one can be dropped.
        let mut payment = None;
        if row.record_kind == rrn_ledger::transaction::PROPOSAL_KIND && !is_carried(row) {
            let found = self.other_copy()?.is_some();
            let Some(proposal) = proposal_of(row).filter(|_| found) else {
                if row.last_refusal_reason.as_deref() == Some(RefusalReason::Unrecognized.as_slug())
                {
                    bail!(
                        "a proposal cannot be abandoned. The station refused it for a reason \
                         this version does not know: update `rrn`, then run `rrn wallet submit`"
                    );
                }
                bail!("a proposal cannot be abandoned: it is in flight — wait for its receipt");
            };
            if proposal.cert_id.is_some() {
                bail!(
                    "{short} is a certificate payment, which cannot be abandoned: its receiver \
                     can still deliver it, and it spends your certificate"
                );
            }
            payment = Some(signed_facts(row, &proposal));
        }
        if row.acked_outcome.is_some() {
            bail!("{short} is not pending; there is nothing to abandon");
        }
        // The dropped copy may still arrive, so its receiver stays guarded.
        let mut unused_number = None;
        if let Some(payment) = payment.filter(|p| p.amount_centi > 0) {
            let station_next = self.meta_u64(K_STATION_NEXT)?;
            unused_number = payment.number().filter(|n| *n >= station_next);
            let mut numbering = self.numbering()?;
            numbering.abandoned(payment, station_next);
            self.store_numbering(&numbering)?;
        }
        if !store.abandon(&author, &row.record_hash)? {
            bail!("{short} is not pending; there is nothing to abandon");
        }
        if let Some(number) = unused_number {
            if let Some(note) = self.held_behind(&short, number)? {
                eprintln!("{note}");
            }
        }
        // No prune here: the row stays until the next receipt application, so
        // a receipt saying it was admitted after all can still replace the mark.
        // Never answered, so most likely never presented, or left waiting for
        // the write allowance: either way the station has not seen this
        // position and never will.
        let unseen = match row.last_refusal_reason.as_deref() {
            None => Some("has had no answer from the station, so it may never have reached it"),
            Some(WRITE_LIMIT) => Some("was waiting for room, so the station did not take it"),
            Some(_) => None,
        };
        if let Some(why) = unseen {
            eprintln!(
                "note: {short} {why}. If so, its position in your chain stays empty there for \
                 good, and `rrn wallet sync` will report a gap below your head; new records are \
                 still admitted."
            );
        }
        crate::emit(
            fmt,
            &json!({
                "abandoned": hex(&row.record_hash),
                "record_kind": row.record_kind,
                "last_refusal": row.last_refusal_reason,
            }),
            |_| {
                Ok(format!(
                    "abandoned {short}: this wallet stops carrying it. It is not a revocation — \
                     a copy already handed to a courier or the station can still be admitted, \
                     and `rrn wallet transactions` will show it."
                ))
            },
        )
    }

    fn cmd_show(&self, fmt: Format, _color: ColorMode, pending: bool, all: bool) -> Result<()> {
        let author = self.author()?;
        let store = OutboxStore::new(&self.db);
        // `--pending` narrows to unacked rows; `--all` (or no flag) shows every
        // row, so `--all` still forces the full view alongside `--pending`.
        let rows: Vec<OutboxRow> = if pending && !all {
            store.pending(&author, None)?
        } else {
            store.all_rows(&author)?
        };
        let refused = self.numbering()?.refused;
        let mut lines = Vec::new();
        let mut json_rows = Vec::new();
        for r in &rows {
            let disposition = match (&r.acked_outcome, &r.refusal_reason) {
                (None, _) => "pending".to_string(),
                (Some(AckOutcome::Admitted), _) => "admitted".to_string(),
                (Some(AckOutcome::Known), _) => "known".to_string(),
                (Some(AckOutcome::Refused), Some(why)) => format!("refused ({why})"),
                (Some(AckOutcome::Refused), None) => "refused".to_string(),
                (Some(AckOutcome::Abandoned), _) => "abandoned".to_string(),
            };
            let shown = match (&r.acked_outcome, &r.last_refusal_reason) {
                (None, Some(why)) if self.is_forked_entry(r)? => format!("not sent again ({why})"),
                (None, Some(why)) => format!(
                    "refused for now ({why}, last {})",
                    r.last_refused_at.unwrap_or_default()
                ),
                _ => disposition.clone(),
            };
            // The row keeps the disposition its receipt gave; a payment the
            // station turned out to hold is not shown as merely refused.
            let held = refused
                .iter()
                .find(|x| x.signed.record_hash == r.record_hash)
                .and_then(held_words);
            // What the refusal said is outdated once the station holds it.
            let words = match &r.acked_outcome {
                Some(AckOutcome::Refused) => r.refusal_reason.as_deref(),
                None => r.last_refusal_reason.as_deref(),
                _ => None,
            }
            .filter(|_| held.is_none())
            .and_then(RefusalReason::from_slug)
            .map(|reason| words_of(reason, close::closed_id(r).is_some(), is_carried(r)));
            let (disposition, shown) = match held {
                Some(held) => (held.clone(), held),
                None => (disposition, shown),
            };
            let carried = is_carried(r);
            lines.push(format!(
                "{}\t{}\t{}\t{}{}{}",
                r.position,
                r.record_kind,
                shown,
                short_hex(&r.record_hash),
                if carried { " (carried)" } else { "" },
                words.map(|w| format!("\t{w}")).unwrap_or_default()
            ));
            json_rows.push(json!({
                "position": r.position,
                "record_kind": r.record_kind,
                "disposition": disposition,
                "record_hash": hex(&r.record_hash),
                "carried": carried,
                "last_refusal_reason": r.last_refusal_reason,
                "last_refused_at": r.last_refused_at,
            }));
        }
        let now = now();
        lines.extend(refused.iter().map(|r| refused_line(r, now)));
        crate::emit(
            fmt,
            &json!({ "rows": json_rows, "refused_payments": refused_json(&refused) }),
            |_| Ok(lines.join("\n")),
        )
    }

    async fn cmd_transactions(&self, fmt: Format, color: ColorMode) -> Result<()> {
        let keypair = self.unlock()?;
        let client = self.client()?;
        let address = self.address()?;
        let v = self
            .call(
                &client,
                &keypair,
                "transactions",
                &json!({ "address": address.to_string() }),
            )
            .await?;
        crate::emit(fmt, &v, |v| {
            let rows: Vec<rrn_station::rpc::TransactionRow> =
                serde_json::from_value(v["transactions"].clone()).context("decode transactions")?;
            Ok(crate::render_transactions(&rows, now(), true, color)
                + &close::waiting_for_you(&rows, &self.queued_answers()?, now()))
        })
    }

    // --- channel + receipt helpers ---------------------------------------

    /// One authenticated channel call, persisting the transport nonce first.
    async fn call(
        &self,
        client: &ChannelClient,
        keypair: &Keypair,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        self.send(client, keypair, method, params)
            .await?
            .map_err(|e| self.channel_error(e))
    }

    async fn send(
        &self,
        client: &ChannelClient,
        keypair: &Keypair,
        method: &str,
        params: &serde_json::Value,
    ) -> Result<Result<serde_json::Value, ChannelClientError>> {
        let nonce = self.next_transport_nonce(now_millis())?;
        let answer = client.call(keypair, method, params, nonce, now()).await;
        if let Some(at) = client.station_time() {
            let seen = self.station_time_seen()?.map_or(at, |seen| seen.max(at));
            WalletMeta::new(&self.db).set(&self.station_time_key()?, &seen.to_string())?;
        }
        Ok(answer)
    }

    fn station_time_key(&self) -> Result<String> {
        Ok(format!("{K_STATION_TIME}:{}", self.pin_address()?))
    }

    fn station_time_seen(&self) -> Result<Option<i64>> {
        Ok(WalletMeta::new(&self.db)
            .get(&self.station_time_key()?)?
            .and_then(|at| at.parse().ok()))
    }

    /// Maps a channel-client error for the member. A stale transport nonce
    /// means the station has seen newer requests from this key than this home
    /// remembers, so this home may also be behind on its chain: it stops
    /// signing until a sync re-anchors it.
    fn channel_error(&self, e: ChannelClientError) -> anyhow::Error {
        match e {
            ChannelClientError::ClockSkew {
                station_time: Some(station),
            } => match self.station_time_seen() {
                Ok(seen) => anyhow!(clock_advice(now(), station, seen)),
                Err(e) => e,
            },
            ChannelClientError::StaleNonce => {
                // A home already known to be old keeps that reason.
                if let Err(e) = self.demote(UnknownReason::StaleTransportNonce) {
                    return e;
                }
                anyhow!(
                    "the station has already seen newer requests from this key than this wallet \
                     home remembers — this home is older than your latest one (restored or \
                     copied), or your clock is behind. Do not sign from it; fix the clock and \
                     run `rrn wallet sync`."
                )
            }
            other => map_channel_error(other),
        }
    }

    async fn fetch_and_apply_receipts(
        &self,
        client: &ChannelClient,
        keypair: &Keypair,
    ) -> Result<usize> {
        let v = self
            .call(client, keypair, "receipts_fetch", &json!({}))
            .await?;
        let mut applied = 0usize;
        if let Some(arr) = v.get("receipts_hex").and_then(|r| r.as_array()) {
            for item in arr {
                if let Some(h) = item.as_str() {
                    if let Some(bytes) = rrn_station::core::unhex(h) {
                        let (newly, _) =
                            self.apply_receipt_bytes(&bytes, Answers::Unknown, &BTreeSet::new())?;
                        applied += newly;
                    }
                }
            }
        }
        Ok(applied)
    }

    /// Verifies a station receipt against the pin and applies each outcome to the
    /// outbox. Mirrors the mobile FFI's `receipt_parse` pin check exactly.
    fn apply_receipt_bytes(
        &self,
        bytes: &[u8],
        answers: Answers,
        waiting: &BTreeSet<[u8; 32]>,
    ) -> Result<(usize, Vec<receipt::Outcome>)> {
        let pin = self.pin_address()?;
        let signed =
            receipt::decode_signed(bytes).map_err(|_| anyhow!("malformed delivery receipt"))?;
        if signed.signer() != pin.public_key()
            || signed.payload().station.public_key() != signed.signer()
            || signed.verify().is_err()
        {
            if self.read_previous_receipt(&signed)? {
                return Ok((0, Vec::new()));
            }
            bail!("receipt is not signed by the pinned station");
        }
        self.note_receipt_from_pin()?;
        let mut outcomes = signed.payload().outcomes.clone();
        outcomes.retain(|o| !waiting.contains(&o.record_hash.to_bytes()));
        let author = self.author()?;
        let mut store = OutboxStore::new(&self.db);
        // The channel reply names what waits and says until when. A carried
        // receipt has only the slug.
        let (waits, outcomes): (Vec<_>, Vec<_>) = outcomes.into_iter().partition(|o| {
            matches!(
                o.disposition,
                Disposition::Refused {
                    reason: RefusalReason::WriteLimit
                }
            )
        });
        for outcome in waits {
            let record_hash = outcome.record_hash.to_bytes();
            if store.note_transient_refusal(&author, &record_hash, WRITE_LIMIT, now())? {
                eprintln!(
                    "{}: waiting ({WRITE_LIMIT}): {WRITE_LIMIT_WORDS}. A receipt cannot say when.",
                    short_hex(&record_hash)
                );
            }
        }
        // Which rows are still pending *before* this receipt, so a re-applied
        // (idempotent) receipt reports zero newly-applied outcomes.
        // Also each row's record kind, for the transient-refusal retry rule.
        let rows = store.all_rows(&author)?;
        let pending_before: std::collections::HashSet<[u8; 32]> = rows
            .iter()
            .filter(|r| r.acked_outcome.is_none())
            .map(|r| r.record_hash)
            .collect();
        let abandoned_before: std::collections::HashSet<[u8; 32]> = rows
            .iter()
            .filter(|r| r.acked_outcome == Some(AckOutcome::Abandoned))
            .map(|r| r.record_hash)
            .collect();
        let oversize_pending: std::collections::HashMap<[u8; 32], String> = rows
            .iter()
            .filter(|r| r.acked_outcome.is_none())
            .filter_map(|r| {
                let env: EntryEnvelope =
                    rrn_crypto::serialize::from_canonical_bytes(&r.envelope).ok()?;
                let record = env.to_signed().ok()?.payload.record_bytes;
                Some((r.record_hash, size_refusal(&record)?))
            })
            .collect();
        let payments = self.payments(&rows)?;
        self.note_refused(&payments, &oversize_pending, &outcomes)?;
        let carried: std::collections::HashMap<[u8; 32], TransactionProposal> = rows
            .iter()
            .filter_map(|r| Some((r.record_hash, carried_proposal(r)?)))
            .collect();
        let carried_ids: BTreeSet<String> =
            carried.values().map(|p| hex(&p.id.to_bytes())).collect();
        let awaiting_carried: std::collections::HashSet<[u8; 32]> = rows
            .iter()
            .filter(|r| {
                carried.contains_key(&r.record_hash)
                    || confirmed_id(r).is_some_and(|id| carried_ids.contains(&id))
            })
            .map(|r| r.record_hash)
            .collect();
        // The station queues a copy of each receipt, so a refusal can be read
        // again after `confirm` carried the record again, or after the station
        // took it. Neither says anything new.
        let receipt_id = Hash::of(bytes);
        let mut old_news = std::collections::HashSet::new();
        let mut first_read = Vec::new();
        for outcome in &outcomes {
            let record_hash = outcome.record_hash.to_bytes();
            let Disposition::Refused { reason } = outcome.disposition else {
                continue;
            };
            if !carried.contains_key(&record_hash) {
                continue;
            }
            let Some(row) = rows.iter().find(|r| r.record_hash == record_hash) else {
                continue;
            };
            let key = refusal_read_key(&record_hash, &receipt_id);
            let position = row.position.to_string();
            // The station answers the same entries with the same receipt, and a
            // refusal that leaves the row pending still stands for its entry.
            let stale = self
                .meta(&key)?
                .is_some_and(|read_at| !may_still_land(reason) || read_at != position);
            if arrived(row) || stale {
                old_news.insert(record_hash);
            } else if reason.is_final() {
                first_read.push((key, position));
            }
        }
        self.note_carried_refused(&rows, &carried, &old_news, &outcomes)?;
        let confirms: std::collections::HashMap<[u8; 32], String> = rows
            .iter()
            .filter_map(|r| Some((r.record_hash, confirmed_id(r)?)))
            .collect();
        // Payments this receipt shows as dead, whether or not it was read before.
        let unpaid: BTreeSet<String> = outcomes
            .iter()
            .filter(|o| refused::delivery(&o.disposition) == Delivery::NotPaid)
            .filter_map(|o| carried.get(&o.record_hash.to_bytes()))
            .map(|p| hex(&p.id.to_bytes()))
            .collect();
        let closes: std::collections::HashMap<[u8; 32], String> = rows
            .iter()
            .filter_map(|r| Some((r.record_hash, close::closed_id(r)?)))
            .collect();
        let positions: std::collections::HashMap<[u8; 32], u64> =
            rows.iter().map(|r| (r.record_hash, r.position)).collect();
        let kind_of: std::collections::HashMap<[u8; 32], String> = rows
            .into_iter()
            .map(|r| (r.record_hash, r.record_kind))
            .collect();
        let mut applied = 0usize;
        let mut nonce_gap = false;
        for outcome in &outcomes {
            let (ack, seq, reason) = match &outcome.disposition {
                Disposition::Admitted { seq } => (AckOutcome::Admitted, Some(*seq), None),
                Disposition::Known { seq } => (AckOutcome::Known, Some(*seq), None),
                Disposition::Refused { reason } => (
                    AckOutcome::Refused,
                    None,
                    Some(reason.as_slug().to_string()),
                ),
            };
            if matches!(reason.as_deref(), Some(slug) if slug.contains("nonce")) {
                nonce_gap = true;
            }
            let record_hash = outcome.record_hash.to_bytes();
            if old_news.contains(&record_hash) {
                continue;
            }
            // Kept for good, so that a yes after it is never signed unasked.
            let took_a_no = matches!(ack, AckOutcome::Admitted | AckOutcome::Known);
            if took_a_no {
                let tx_id = match closes.get(&record_hash) {
                    Some(tx_id) => Some(tx_id.clone()),
                    None => self.meta(&close_of_key(&record_hash))?,
                };
                if let Some(tx_id) = tx_id {
                    self.set_meta(&said_no_key(&tx_id), "yes")?;
                }
            }
            let is_proposal = kind_of.get(&record_hash).map(String::as_str)
                == Some(rrn_ledger::transaction::PROPOSAL_KIND);
            let oversize = oversize_pending
                .get(&record_hash)
                .filter(|_| matches!(outcome.disposition, Disposition::Refused { .. }));
            // A refusal that can change (the confirmation's proposal has not
            // landed yet, the debt floor, standing…) leaves a nonce-free record
            // pending, so the next submit carries the same bytes again and the
            // station re-evaluates them (ADR-0020 Clarification, receipt
            // idempotency). An ordinary proposal is always acked: its nonce and
            // the cursor reset that follows a refusal depend on it.
            if let Disposition::Refused { reason } = &outcome.disposition {
                let payment = payments
                    .iter()
                    .find(|p| p.signed.record_hash == record_hash);
                let unnumbered = payment.is_some_and(|p| p.signed.number().is_none());
                let request =
                    payment.is_some_and(|p| matches!(p.signed.kind, Kind::Request { .. }));
                let forked = *reason == RefusalReason::OutboxFork;
                // A receipt names a record, not an entry. Any other one may be
                // about another entry that holds the same record.
                let dead_entry = forked && answers == Answers::OwnSubmit;
                // A station named since does not know the certificate. The record
                // is still good at the one that issued it.
                let elsewhere =
                    *reason == RefusalReason::CertUnknown && !self.previous_stations()?.is_empty();
                // A reason this version does not know settles nothing, not even
                // for an ordinary proposal: nothing says its number is free or
                // used, or that it paid nothing.
                let unknown = *reason == RefusalReason::Unrecognized;
                let stays = if unknown {
                    oversize.is_none()
                } else if elsewhere {
                    true
                } else if carried.contains_key(&record_hash) {
                    refused::delivery(&outcome.disposition) == Delivery::Retry
                } else if unnumbered {
                    may_still_land(*reason) && oversize.is_none() && !(dead_entry && request)
                } else {
                    // Copies that sign in the same second sign the same bytes,
                    // so this may refuse another copy's entry. Resending one
                    // the station did refuse adds no evidence. One it has not
                    // seen can still fork, which `sync` warns of first.
                    let may_be_anothers = forked && !dead_entry;
                    (!reason.is_final() || may_be_anothers)
                        && !is_proposal
                        && kind_of.contains_key(&record_hash)
                };
                if let Some(why) = oversize {
                    let short = short_hex(&record_hash);
                    // Only a record the wallet goes on holding can be abandoned.
                    let next = if stays && !is_proposal {
                        format!(" Run `rrn wallet abandon {short}`.")
                    } else {
                        String::new()
                    };
                    eprintln!("{short}: {why}, so the station will never admit it.{next}");
                }
                if stays {
                    // Remember why it is still pending (`show`, `status`). A row
                    // the member already abandoned is left alone, silently.
                    if store.note_transient_refusal(
                        &author,
                        &record_hash,
                        reason.as_slug(),
                        now(),
                    )? && oversize.is_none()
                    {
                        if carried.contains_key(&record_hash) {
                            let key = refused_since_key(&record_hash);
                            if self.meta(&key)?.is_none() {
                                self.set_meta(&key, &now().to_string())?;
                            }
                            if let Some(position) =
                                positions.get(&record_hash).filter(|_| dead_entry)
                            {
                                self.mark_forked_entry(&record_hash, *position)?;
                            }
                        }
                        let short = short_hex(&record_hash);
                        let next = if unknown {
                            let again = "Update `rrn`, then run `rrn wallet submit`.";
                            let why = "the station gave a reason this version of `rrn` does not \
                                       know. It stays pending";
                            match payment.map(|p| &p.signed.kind) {
                                Some(Kind::Ordinary { .. }) => format!(
                                    "{why}, so do not pay it again. Until it goes through, \
                                     payments signed after it without a certificate are \
                                     refused. {again}"
                                ),
                                Some(Kind::Certificate {}) => {
                                    format!("{why}, so do not pay it again. {again}")
                                }
                                Some(Kind::Request { .. }) => format!(
                                    "{why}, so do not pay the requester any other way. {again}"
                                ),
                                // Abandoning a confirmation of a payment this
                                // wallet delivers gives up money owed to it.
                                None if awaiting_carried.contains(&record_hash) => {
                                    format!("{why}. {again}")
                                }
                                None => format!(
                                    "{why}. {again} If it can never succeed, `rrn wallet abandon \
                                     {short}` stops carrying it."
                                ),
                            }
                        } else if elsewhere {
                            "this station did not issue its certificate, so it stays in your \
                             outbox for the one that did"
                                .to_string()
                        } else if unnumbered {
                            "it may still go through, so do not pay it again. It stays pending \
                             and is retried on the next submit"
                                .to_string()
                        } else if carried.contains_key(&record_hash) && dead_entry {
                            "another copy of your key signed at this position, so this entry is \
                             not sent again. The payment is kept: run `rrn wallet sync`, and if \
                             it re-anchors, confirm from the voucher again. If it does not, ask \
                             the payer to deliver the payment"
                                .to_string()
                        } else if carried.contains_key(&record_hash) && forked {
                            "another copy of your key signed at this position: run `rrn wallet \
                             sync`, and if it re-anchors, confirm from the voucher again"
                                .to_string()
                        } else if forked {
                            let again = match confirms.get(&record_hash) {
                                Some(tx_id) => format!("confirm {tx_id} again"),
                                None => "sign it again".to_string(),
                            };
                            format!(
                                "either another copy of your key signed at its position, which \
                                 the station records against you, or this answers that copy's \
                                 entry of the same record. It stays pending: run `rrn wallet \
                                 sync`. If that warns of another copy or lists this record, run \
                                 `rrn wallet abandon {short}` and {again}, from the other copy \
                                 if this one cannot sign; if it warns of nothing, `rrn wallet \
                                 submit` settles which. If you cannot reach the station, `rrn \
                                 wallet abandon {short}` stops carrying it."
                            )
                        } else if awaiting_carried.contains(&record_hash) {
                            "it stays pending and is retried on the next submit".to_string()
                        } else if closes.contains_key(&record_hash)
                            && *reason == RefusalReason::NotProposed
                        {
                            "the station has not received that payment yet. It stays pending and \
                             is retried on the next submit"
                                .to_string()
                        } else {
                            format!(
                                "{}. It stays pending and is retried on the next submit — run \
                                 `rrn wallet abandon {short}` if it can never succeed",
                                words_of(
                                    *reason,
                                    closes.contains_key(&record_hash),
                                    carried.contains_key(&record_hash)
                                )
                            )
                        };
                        eprintln!("{short}: refused for now ({}); {next}", reason.as_slug());
                    }
                    continue;
                }
            }
            // A `receipts_fetch` marks its whole page delivered on the station
            // *before* replying (ADR-0020 §3), so one bad outcome must not abort
            // the rest. A `ConflictingAck` here is a row already terminally acked
            // with a different-but-final outcome (e.g. an inline `known` from a
            // re-submit, then a queued `admitted` for the same record) — the row
            // is settled either way, so skip it rather than losing the page.
            match store.apply_ack(&author, &record_hash, ack, seq, reason.as_deref()) {
                Ok(matched) => {
                    if matched && pending_before.contains(&record_hash) {
                        applied += 1;
                        if let Disposition::Refused { reason } = outcome.disposition {
                            if !answers.caller_lists_refusals() {
                                let short = short_hex(&record_hash);
                                let carried = carried.contains_key(&record_hash);
                                let close = closes.get(&record_hash);
                                let words = words_of(reason, close.is_some(), carried);
                                let slug = reason.as_slug();
                                match close {
                                    Some(tx_id) => eprintln!(
                                        "{short}: your no or take-back of {tx_id} was not taken \
                                         ({slug}): {words}. `rrn wallet transactions` shows how \
                                         it stands."
                                    ),
                                    None => eprintln!("{short}: refused ({slug}): {words}"),
                                }
                            }
                        }
                        let forked = matches!(
                            outcome.disposition,
                            Disposition::Refused {
                                reason: RefusalReason::OutboxFork
                            }
                        );
                        let confirmed = confirms.get(&record_hash).filter(|_| forked);
                        if let Some(tx_id) = confirmed.filter(|id| !unpaid.contains(*id)) {
                            let request = payments.iter().any(|p| {
                                p.signed.record_hash == record_hash
                                    && matches!(p.signed.kind, Kind::Request { .. })
                            });
                            let again = if request {
                                format!(
                                    "run `rrn wallet confirm {tx_id} --accept-debit`. If the \
                                     station does not have the request, add `--from` and the file \
                                     you used. Do not pay the requester any other way."
                                )
                            } else {
                                format!(
                                    "run `rrn wallet confirm {tx_id}`. If the station does not \
                                     have the payment, confirm with `--from` and the file you \
                                     used (add `--unbacked` for a payment note). If that is refused again, ask the payer to deliver the \
                                     payment first."
                                )
                            };
                            eprintln!(
                                "{}: the station did not take this confirmation (outbox-fork): \
                                 another copy of your key signed at its position, and the station \
                                 records that against you. Stop signing from more than one copy. \
                                 Run `rrn wallet sync` and do what it says. Then look at `rrn \
                                 wallet transactions`: if it shows {tx_id} as anything but \
                                 pending, do not confirm it again. Otherwise, once this wallet can \
                                 sign, {again} If this wallet cannot sign, confirm from the other \
                                 copy.",
                                short_hex(&record_hash)
                            );
                        }
                    } else if matched
                        && abandoned_before.contains(&record_hash)
                        && matches!(ack, AckOutcome::Admitted | AckOutcome::Known)
                    {
                        // The truth replaced the member's abandon.
                        applied += 1;
                        eprintln!(
                            "{}: a record you abandoned was admitted after all",
                            short_hex(&record_hash)
                        );
                    }
                }
                Err(rrn_storage::Error::ConflictingAck) => {
                    eprintln!(
                        "warning: receipt outcome for {} conflicts with an already-recorded \
                         final outcome; skipping it",
                        short_hex(&record_hash)
                    );
                }
                Err(e) => return Err(e.into()),
            }
        }
        for (key, position) in first_read {
            self.set_meta(&key, &position)?;
        }
        // Reclaim the acked prefix, keeping the chain contiguous.
        store.prune_acked(&author)?;
        let mut numbering = self.numbering()?;
        numbering.forget_finished(
            &store
                .all_rows(&author)?
                .iter()
                .map(|r| r.record_hash)
                .collect(),
        );
        self.store_numbering(&numbering)?;
        let behind_a_kept_one = nonce_gap
            && OutboxStore::new(&self.db)
                .pending(&author, None)?
                .iter()
                // Only the member's own payment without a certificate holds a
                // number that others can be refused behind.
                .any(|r| {
                    proposal_of(r).is_some_and(|p| p.cert_id.is_none())
                        && r.last_refusal_reason.as_deref()
                            == Some(RefusalReason::Unrecognized.as_slug())
                });
        if behind_a_kept_one {
            eprintln!(
                "warning: a proposal was refused for a nonce gap, behind an earlier one that is \
                 still queued, refused for a reason this version does not know. Update `rrn` and \
                 run `rrn wallet submit` for that one; then run `rrn wallet sync` and pay them \
                 again, oldest first: one refused for the gap is not sent again. `pay` says if \
                 one must wait."
            );
        } else if nonce_gap {
            eprintln!(
                "warning: a proposal was refused for a nonce gap. Any proposals you signed \
                 after it without a certificate will be refused too — run `rrn wallet sync`, \
                 then pay them again, oldest first; `pay` says if one must wait."
            );
        }
        Ok((applied, signed.payload().outcomes.clone()))
    }

    /// Tells a receiver when the station refuses for good a payment they
    /// deliver, and drops their confirmation where it can never be paid
    /// (ADR-0042). Called before any row is acknowledged.
    fn note_carried_refused(
        &self,
        rows: &[OutboxRow],
        carried: &std::collections::HashMap<[u8; 32], TransactionProposal>,
        old_news: &std::collections::HashSet<[u8; 32]>,
        outcomes: &[receipt::Outcome],
    ) -> Result<()> {
        let author = self.author()?;
        let mut store = OutboxStore::new(&self.db);
        for outcome in outcomes {
            let Disposition::Refused { reason } = outcome.disposition else {
                continue;
            };
            let record_hash = outcome.record_hash.to_bytes();
            if old_news.contains(&record_hash) {
                continue;
            }
            let Some(payment) = carried.get(&record_hash) else {
                continue;
            };
            let not_paid = match refused::delivery(&outcome.disposition) {
                Delivery::NotPaid => true,
                Delivery::Inconclusive => false,
                Delivery::Arrived | Delivery::Retry => continue,
            };
            let tx_id = hex(&payment.id.to_bytes());
            let confirmations: Vec<&OutboxRow> = rows
                .iter()
                .filter(|r| r.acked_outcome.is_none())
                .filter(|r| confirmed_id(r).as_ref() == Some(&tx_id))
                .collect();
            let mut dropped = false;
            if not_paid {
                for row in &confirmations {
                    dropped |= store.abandon(&author, &row.record_hash)?;
                }
            }
            let news = dropped
                || rows
                    .iter()
                    .any(|r| r.record_hash == record_hash && r.acked_outcome.is_none());
            if !news {
                continue;
            }
            let mut said = format!(
                "{}: the station refused the {} that {} signed to you ({}).",
                short_hex(&record_hash),
                fmt_commons(payment.amount_centi),
                payment.sender,
                reason.as_slug()
            );
            if not_paid {
                said.push_str(
                    " You have not been paid, and this wallet no longer carries your \
                     confirmation.",
                );
                if reason != RefusalReason::CertExpired {
                    said.push_str(" The station records this against the payer.");
                }
                match self.meta(&refused_since_key(&record_hash))? {
                    Some(since) => {
                        let since = since.parse().context("read when a refusal began")?;
                        said.push_str(&format!(
                            " The station had been refusing it since {}; show the voucher to the \
                             operator.",
                            refused::utc(since)
                        ));
                    }
                    None if reason == RefusalReason::CertExpired => said.push_str(
                        " It reached the station after the certificate's delivery window closed.",
                    ),
                    None => {}
                }
            } else {
                if !confirmations.is_empty() {
                    said.push_str(" Your confirmation stays pending.");
                }
                said.push_str(" Show the voucher to the operator.");
            }
            eprintln!("{said}");
        }
        Ok(())
    }

    /// Reads the sealed answers in scanned QR text or hex lines, skipping any
    /// other line. A receipt that is not sealed is refused: no carrier takes one
    /// (ADR-0047).
    fn read_answers(&self, files: &[PathBuf]) -> Result<Vec<SealedAnswer>> {
        let mut out = Vec::new();
        let mut reass = PaperReassembler::new();
        for file in files {
            let text = std::fs::read_to_string(file)
                .with_context(|| format!("read {}", file.display()))?;
            for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
                let carried = match classify(line) {
                    PaperPayloadKind::Multipart => match reass.accept(line) {
                        Ok(Some((PaperKind::Receipt, bytes))) => Some(bytes),
                        _ => None,
                    },
                    _ => rrn_station::core::unhex(line),
                };
                let Some(bytes) = carried else {
                    continue;
                };
                match SealedAnswer::parse(bytes) {
                    Ok(answer) => out.push(answer),
                    Err(DeliveryError::NotSealed) => bail!(
                        "{} holds a receipt that is not sealed, from a station older than this \
                         wallet. Ask for the receipt again.",
                        file.display()
                    ),
                    Err(_) => {}
                }
            }
        }
        Ok(out)
    }

    // --- outbox / bundle helpers -----------------------------------------

    /// The numbers this wallet's pending ordinary proposals hold.
    fn pending_ordinary_numbers(&self) -> Result<BTreeSet<u64>> {
        let author = self.author()?;
        let store = OutboxStore::new(&self.db);
        Ok(store
            .pending(&author, None)?
            .iter()
            .filter_map(proposal_of)
            .filter(|p| p.cert_id.is_none())
            .map(|p| p.nonce)
            .collect())
    }

    /// The payments still to be confirmed, as far as this home knows, without
    /// those it was told the station refused. The refused-payment guard speaks
    /// for those.
    fn open_payments(&self, numbering: &Numbering, now: i64) -> Result<Vec<Open>> {
        let Some(json) = self.meta(K_OPEN_PAYMENTS)? else {
            return Ok(Vec::new());
        };
        // Advice only, so a list this version cannot read is an empty one until
        // the next `sync` rebuilds it.
        let mut open: Vec<Open> = serde_json::from_str(&json).unwrap_or_default();
        let author = self.author()?;
        let refused_rows: BTreeSet<String> = OutboxStore::new(&self.db)
            .all_rows(&author)?
            .iter()
            .filter(|row| row.acked_outcome == Some(AckOutcome::Refused))
            .filter_map(proposal_of)
            .map(|p| hex(&p.id.to_bytes()))
            .collect();
        open.retain(|o| {
            let on_record = numbering.refused.iter().find(|r| r.signed.tx_id == o.tx_id);
            // The station took it after all, though its row still says refused
            // and the guard no longer blocks.
            let held = on_record.is_some_and(|r| r.held.is_some());
            // The refused-payment guard speaks for an ordinary one. A
            // certificate-backed one it holds can still be admitted and
            // confirmed, so it stays.
            let guarded =
                on_record.is_some_and(|r| r.held.is_none() && r.signed.number().is_some());
            o.is_live(now)
                && (o.at_station || held || !(guarded || refused_rows.contains(&o.tx_id)))
        });
        Ok(open)
    }

    /// The payments this home signed that no station has answered.
    fn undelivered_payments(&self) -> Result<Vec<Open>> {
        let author = self.author()?;
        Ok(OutboxStore::new(&self.db)
            .pending(&author, None)?
            .iter()
            .filter_map(proposal_of)
            .filter_map(|p| Open::signed_here(&p))
            .collect())
    }

    fn numbering(&self) -> Result<Numbering> {
        Numbering::load(
            self.meta_u64(K_NONCE_CURSOR)?,
            self.meta(K_REFUSED)?.as_deref(),
        )
        .context("read the stored refused payments")
    }

    /// The refused payments first: stopped between the two writes, the wallet
    /// keeps the block.
    fn store_numbering(&self, numbering: &Numbering) -> Result<()> {
        self.set_meta(K_REFUSED, &serde_json::to_string(&numbering.refused)?)?;
        self.set_meta(K_NONCE_CURSOR, &numbering.cursor.to_string())
    }

    fn payments(&self, rows: &[OutboxRow]) -> Result<Vec<Payment>> {
        let mut payments = Vec::new();
        for row in rows {
            let signed = match confirmed_id(row) {
                Some(tx_id) => self.request_payment(row, tx_id)?,
                None => proposal_of(row).map(|p| signed_facts(row, &p)),
            };
            if let Some(signed) = signed {
                payments.push(Payment {
                    signed,
                    // An abandoned copy already carried can still be admitted.
                    unanswered: matches!(row.acked_outcome, None | Some(AckOutcome::Abandoned)),
                    // `sync` gave it up as past admission, or the member
                    // dropped it. Either way only an admission changes what is
                    // on record.
                    ended: row.record_kind == rrn_ledger::transaction::PROPOSAL_KIND
                        && row.acked_outcome == Some(AckOutcome::Abandoned),
                });
            }
        }
        Ok(payments)
    }

    fn request_payment(&self, row: &OutboxRow, tx_id: String) -> Result<Option<Signed>> {
        let Some(json) = self.meta(&request_key(&tx_id))? else {
            return Ok(None);
        };
        let facts: RequestFacts =
            serde_json::from_str(&json).context("read a confirmed payment request")?;
        Ok(Some(Signed {
            tx_id,
            record_hash: row.record_hash,
            receiver: facts.receiver,
            amount_centi: facts.amount_centi,
            kind: Kind::Request {
                expires_at: facts.expires_at,
            },
        }))
    }

    /// Records what a receipt says about this wallet's payments. Called before
    /// any row is acknowledged, so a wallet stopped partway still has the
    /// refusal and reads the receipt again.
    ///
    /// A payment over a size limit is never admitted, so it blocks nothing and
    /// only frees its number.
    fn note_refused(
        &self,
        payments: &[Payment],
        oversize: &std::collections::HashMap<[u8; 32], String>,
        outcomes: &[receipt::Outcome],
    ) -> Result<()> {
        let (never, pending): (Vec<Signed>, Vec<Signed>) = payments
            .iter()
            .filter(|p| p.unanswered)
            .map(|p| p.signed.clone())
            .partition(|s| oversize.contains_key(&s.record_hash));
        // Of a payment already ended, only news that the station has it counts.
        let ended: std::collections::HashSet<[u8; 32]> = payments
            .iter()
            .filter(|p| p.ended)
            .map(|p| p.signed.record_hash)
            .collect();
        let outcomes: Vec<([u8; 32], Disposition)> = outcomes
            .iter()
            .map(|o| (o.record_hash.to_bytes(), o.disposition))
            .filter(|(hash, disposition)| {
                !ended.contains(hash) || refused::delivery(disposition) == Delivery::Arrived
            })
            .collect();
        let mut numbering = self.numbering()?;
        let before = numbering.clone();
        let settled = numbering.receipt(&pending, &outcomes);
        for payment in never {
            let refused = outcomes.iter().any(|(hash, disposition)| {
                *hash == payment.record_hash && matches!(disposition, Disposition::Refused { .. })
            });
            if let (true, Some(number)) = (refused, payment.number()) {
                numbering.free(number);
            }
        }
        if numbering == before {
            return Ok(());
        }
        self.store_numbering(&numbering)?;
        report_settled(&settled);
        Ok(())
    }

    fn forked_entry_key(&self, record_hash: &[u8; 32]) -> Result<String> {
        Ok(format!(
            "forked_entry:{}:{}",
            self.pin_address()?,
            hex(record_hash)
        ))
    }

    fn mark_forked_entry(&self, record_hash: &[u8; 32], position: u64) -> Result<()> {
        let key = self.forked_entry_key(record_hash)?;
        self.set_meta(&key, &position.to_string())
    }

    fn unmark_forked_entry(&self, record_hash: &[u8; 32]) -> Result<()> {
        let key = self.forked_entry_key(record_hash)?;
        Ok(WalletMeta::new(&self.db).delete(&key)?)
    }

    fn is_forked_entry(&self, row: &OutboxRow) -> Result<bool> {
        let marked = self.meta(&self.forked_entry_key(&row.record_hash)?)?;
        Ok(marked.is_some_and(|position| position == row.position.to_string()))
    }

    fn nothing_to_send(&self, verb: &str) -> Result<anyhow::Error> {
        let author = self.author()?;
        let held = !OutboxStore::new(&self.db)
            .pending(&author, Some(1))?
            .is_empty();
        Ok(if held {
            anyhow!(
                "nothing to {verb}: what is still pending was refused `outbox-fork` and is not \
                 sent again; see `rrn wallet show --pending`"
            )
        } else {
            anyhow!("nothing pending to {verb}")
        })
    }

    /// Builds a bundle from the pending outbox entries still sent, capped at
    /// `max_entries` (and always the wire caps). Round-trips through
    /// `Bundle::decode` so an over-size export never diverges from an online
    /// submit.
    fn pending_bundle(&self, max_entries: Option<usize>) -> Result<Bundle> {
        let author = self.author()?;
        let cap = max_entries
            .unwrap_or(MAX_BUNDLE_ENTRIES)
            .min(MAX_BUNDLE_ENTRIES);
        let mut store = OutboxStore::new(&self.db);
        let own = self.address()?;
        let mut rows = Vec::new();
        for row in store.pending(&author, None)? {
            // A station refuses an entry it cannot verify each time it is sent,
            // and a carried copy or a confirmation would stay to be sent again.
            // Given up here, its record can be signed or carried afresh.
            let replaceable = row.record_kind == rrn_ledger::transaction::CONFIRMATION_KIND
                || row.record_kind == rrn_ledger::transaction::PROPOSAL_CLOSE_KIND
                || carries_a_payment_from_another(&row, &own);
            if replaceable && !entry_verifies(&row) {
                // A copy sent earlier may still arrive, so where the entry still
                // says which payment request it confirmed, that request stays
                // guarded against being paid by hand. A damaged id matches no
                // request on file.
                if let Some(tx_id) = named_by_confirmation(&row) {
                    if let Some(request) = self.request_payment(&row, tx_id)? {
                        self.guard_unanswered(request)?;
                    }
                }
                store.supersede(&author, &row.record_hash)?;
                eprintln!(
                    "{}: this wallet's entry for it is damaged, so no station would take it and \
                     it is not sent. {}",
                    short_hex(&row.record_hash),
                    after_a_damaged_entry(&row)
                );
                continue;
            }
            if !self.is_forked_entry(&row)? {
                rows.push(row);
            }
        }
        let rows = cut_to_cap(rows, cap, standing);
        let mut entries = Vec::with_capacity(rows.len());
        for r in &rows {
            let env: EntryEnvelope = rrn_crypto::serialize::from_canonical_bytes(&r.envelope)
                .map_err(|_| anyhow!("corrupt outbox envelope at position {}", r.position))?;
            entries.push(env);
        }
        let bundle = Bundle::new(entries, now());
        // Prove the station will structurally accept it (same bound both paths).
        Bundle::decode(&bundle.encode()).map_err(|e| anyhow!("bundle would be rejected: {e}"))?;
        Ok(bundle)
    }

    // --- certificate storage helpers -------------------------------------

    fn cert_meta_key(id: &CertId) -> String {
        format!("cert:{}", hex(&id.0.to_bytes()))
    }

    fn cert_history_key(id: &CertId) -> String {
        format!("cert_history:{}", hex(&id.0.to_bytes()))
    }

    fn cert_history_state_key(id_hex: &str) -> String {
        format!("cert_history_state:{id_hex}")
    }

    fn cert_state(&self, id_hex: &str) -> Result<CertState> {
        Ok(
            match self.meta(&Self::cert_history_state_key(id_hex))?.as_deref() {
                Some("unknown") => CertState::Unknown,
                Some("returned") => CertState::Returned,
                _ => CertState::Known,
            },
        )
    }

    fn mark_cert_history_unknown(&self, id_hex: &str) -> Result<()> {
        if self.cert_state(id_hex)? == CertState::Returned {
            return Ok(());
        }
        self.set_meta(&Self::cert_history_state_key(id_hex), "unknown")
    }

    fn held_cert_ids(&self) -> Result<Vec<String>> {
        Ok(WalletMeta::new(&self.db)
            .all()?
            .into_iter()
            .filter_map(|(k, _)| k.strip_prefix("cert:").map(str::to_string))
            .collect())
    }

    /// Decodes a certificate envelope and checks it is the pinned station's,
    /// issued to this wallet's member.
    fn verify_cert(&self, cert_hex: &str) -> Result<(escrow::SignedHeadroomCertificate, Vec<u8>)> {
        let bytes =
            rrn_station::core::unhex(cert_hex).ok_or_else(|| anyhow!("certificate is not hex"))?;
        let cert = escrow::decode_certificate_envelope(&bytes)
            .ok_or_else(|| anyhow!("certificate envelope is malformed"))?;
        let pin = self.pin_address()?;
        if &cert.signer != pin.public_key() || cert.verify().is_err() {
            bail!("certificate is not signed by the pinned station");
        }
        if cert.payload.member != self.address()? {
            bail!("certificate is for another member, not this wallet");
        }
        Ok((cert, bytes))
    }

    /// Stores a verified certificate. An unknown history is marked before the
    /// certificate is written, so no crash leaves it spendable.
    fn store_cert(
        &self,
        cert: &escrow::SignedHeadroomCertificate,
        bytes: &[u8],
        history: CertState,
    ) -> Result<()> {
        if history == CertState::Unknown {
            self.mark_cert_history_unknown(&hex(&cert.payload.cert_id.0.to_bytes()))?;
        }
        self.set_meta(&Self::cert_meta_key(&cert.payload.cert_id), &hex(bytes))
    }

    fn load_cert_by_id(&self, id_hex: &str) -> Result<Option<escrow::SignedHeadroomCertificate>> {
        match self.meta(&format!("cert:{id_hex}"))? {
            Some(h) => {
                let bytes = rrn_station::core::unhex(&h)
                    .ok_or_else(|| anyhow!("stored certificate is not hex"))?;
                Ok(escrow::decode_certificate_envelope(&bytes))
            }
            None => Ok(None),
        }
    }

    /// Resolves a certificate id hex or unique prefix to the held certificate.
    fn load_held_cert(&self, prefix: &str) -> Result<escrow::SignedHeadroomCertificate> {
        let matches: Vec<String> = self
            .held_cert_ids()?
            .into_iter()
            .filter(|id| id.starts_with(&prefix.to_lowercase()))
            .collect();
        match matches.as_slice() {
            [] => bail!("no held certificate matches {prefix:?}"),
            [id] => self
                .load_cert_by_id(id)?
                .ok_or_else(|| anyhow!("certificate {id} is stored but unreadable")),
            _ => bail!("{prefix:?} matches more than one held certificate; use the full id"),
        }
    }

    fn cert_history_spent(&self, id: &CertId) -> Result<i64> {
        let mut total = 0i64;
        for env_hex in self.cert_history(id)? {
            if let Some(bytes) = rrn_station::core::unhex(&env_hex) {
                if let Some((_, _, body)) = decode_envelope(&bytes) {
                    if let Ok(p) =
                        rrn_crypto::serialize::from_canonical_bytes::<TransactionProposal>(&body)
                    {
                        total = total.saturating_add(p.amount_centi);
                    }
                }
            }
        }
        Ok(total)
    }

    fn cert_history(&self, id: &CertId) -> Result<Vec<String>> {
        match self.meta(&Self::cert_history_key(id))? {
            Some(s) => Ok(serde_json::from_str(&s).unwrap_or_default()),
            None => Ok(Vec::new()),
        }
    }

    fn cert_history_with(&self, id: &CertId, proposal_envelope: &[u8]) -> Result<String> {
        let mut history = self.cert_history(id)?;
        history.push(hex(proposal_envelope));
        serde_json::to_string(&history).context("encode cert history")
    }

    fn cmd_note(&self, fmt: Format, tx_id: &str, out: &Path) -> Result<()> {
        let proposal = self.pending_payment(tx_id)?;
        let tx_id = hex(&proposal.payload.id.to_bytes());
        if is_cert_backed_spend(&proposal.payload) {
            bail!(
                "payment {tx_id} spends a certificate. Hand over its voucher: `rrn wallet voucher \
                 {tx_id} --out <file>`"
            );
        }
        let lines = paper::encode_payment_note(&signed_record_envelope(&proposal))
            .map_err(|e| anyhow!("encode payment note: {e}"))?;
        write_lines(out, &lines)?;
        eprintln!(
            "This is a payment note. No certificate backs it: the receiver is paid only if this \
             payment reaches the station (`rrn wallet submit`, or `rrn wallet export` and a \
             courier) and you have the credit. The payment stays signed whether or not they take \
             the note, so before you pay them again another way, or after losing this wallet, ask \
             them, or they can be paid twice. Whoever reads the note sees this payment, with its \
             amount and memo, and can deliver it."
        );
        crate::emit(
            fmt,
            &json!({ "tx_id": tx_id, "written": out.display().to_string() }),
            |_| Ok(format!("wrote the payment note to {}", out.display())),
        )
    }

    fn cmd_voucher(&self, fmt: Format, tx_id: &str, out: &Path) -> Result<()> {
        let proposal = self.pending_payment(tx_id)?;
        let tx_id = hex(&proposal.payload.id.to_bytes());
        let Some(cert_id) = proposal
            .payload
            .cert_id
            .filter(|_| is_cert_backed_spend(&proposal.payload))
        else {
            bail!(
                "payment {tx_id} spends no certificate, so it has no voucher. Write its payment \
                 note: `rrn wallet note {tx_id} --out <file>`"
            );
        };
        self.write_spend_voucher(out, &cert_id, &signed_record_envelope(&proposal))?;
        crate::emit(
            fmt,
            &json!({ "tx_id": tx_id, "written": out.display().to_string() }),
            |_| Ok(format!("wrote the voucher to {}", out.display())),
        )
    }

    /// The payment `tx_id` that this member signed and has no answer on yet.
    fn pending_payment(&self, tx_id: &str) -> Result<SignedProposal> {
        let id = TransactionId(Hash::from_bytes(parse_hash(tx_id)?));
        let author = self.author()?;
        let entry = OutboxStore::new(&self.db)
            .all_rows(&author)?
            .iter()
            .filter(|r| r.record_hash == id.0.to_bytes() && r.acked_outcome.is_none())
            .filter_map(wrapped_entry)
            .find(|e| e.record_signer.to_bytes() == author)
            .with_context(|| {
                format!(
                    "this wallet has no pending payment of yours with id {}. If the station has \
                     it, its receiver confirms it by id: `rrn wallet confirm <tx_id>`",
                    hex(&id.0.to_bytes())
                )
            })?;
        rrn_ledger::transaction::open_signed_proposal(
            &entry.record_signer,
            &entry.record_sig,
            &entry.record_bytes,
            &id,
        )
        .map_err(|err| anyhow!("that record is not a payment of yours: {err}"))
    }

    /// Writes the voucher of a cert-backed spend, which its receiver can verify
    /// with `rrn paper show`, and says what handing it over does.
    fn write_spend_voucher(
        &self,
        path: &Path,
        id: &CertId,
        proposal_envelope: &[u8],
    ) -> Result<()> {
        let cert = self
            .load_cert_by_id(&hex(&id.0.to_bytes()))?
            .ok_or_else(|| anyhow!("certificate not held"))?;
        let cert_env = escrow::encode_certificate_envelope(&cert);
        let voucher = SpendVoucher {
            proposal: proposal_envelope.to_vec(),
            cert: cert_env,
        };
        let lines = paper::encode_chunks(PaperKind::SpendVoucher, &voucher.encode())
            .map_err(|e| anyhow!("chunk voucher: {e}"))?;
        write_lines(path, &lines)?;
        eprintln!(
            "Handing over this voucher is paying: a receiver with `rrn wallet` can deliver the \
             payment without you (the phone app cannot). Your time to dispute it starts when they \
             deliver it, even while you are offline. If you lose this wallet, ask the receiver \
             before paying again."
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Free helpers
// ---------------------------------------------------------------------------

/// What a receiver is told about a payment note, before and as they sign it.
const UNBACKED_NOTE: &str =
    "No certificate. You are paid only if the payer delivers this and has the credit.";

/// One payment found in a carried file: its proposal envelope and, from a
/// voucher, the certificate envelope that backs it.
struct Carried {
    proposal: Vec<u8>,
    cert: Option<Vec<u8>>,
}

impl Carried {
    fn voucher(bytes: &[u8]) -> Result<Self> {
        SpendVoucher::decode(bytes)
            .map(Self::from)
            .map_err(|e| anyhow!("bad voucher: {e}"))
    }

    fn note(proposal: Vec<u8>) -> Self {
        Self {
            proposal,
            cert: None,
        }
    }
}

impl From<SpendVoucher> for Carried {
    fn from(v: SpendVoucher) -> Self {
        Self {
            proposal: v.proposal,
            cert: Some(v.cert),
        }
    }
}

/// Reads a carried file, refusing one larger than any delivery before it is
/// held in memory.
fn read_carried_file(path: &Path) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_DELIVERY_BYTES as u64 + 1).read_to_end(&mut raw))
        .with_context(|| format!("read {}", path.display()))?;
    if raw.len() > MAX_DELIVERY_BYTES {
        bail!("{} is too large to be a carried file", path.display());
    }
    Ok(raw)
}

fn write_lines(path: &Path, lines: &[String]) -> Result<()> {
    std::fs::write(path, lines.join("\n") + "\n")
        .with_context(|| format!("write {}", path.display()))
}

fn is_cert_backed_spend(p: &TransactionProposal) -> bool {
    p.cert_id.is_some() && p.amount_centi > 0
}

/// Fails if a file cannot be written at `path`, leaving what is there as it was.
/// A pipe or device is not opened: closing a pipe ends its reader.
fn check_writable(path: &Path) -> Result<()> {
    if std::fs::metadata(path).is_ok_and(|m| !m.is_file() && !m.is_dir()) {
        return Ok(());
    }
    let existed = path.symlink_metadata().is_ok();
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(path)
        .and_then(|_| {
            if existed {
                Ok(())
            } else {
                std::fs::remove_file(path)
            }
        })
        .with_context(|| format!("write {}", path.display()))
}

/// The current Unix time in seconds — read only at the CLI edge.
fn now() -> i64 {
    debug_test_clock_override().unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    })
}

fn debug_test_clock_override() -> Option<i64> {
    if !cfg!(debug_assertions) {
        return None;
    }
    std::env::var("RRN_WALLET_TEST_CLOCK").ok()?.parse().ok()
}

/// The transport nonce that follows `last` at `now_millis`: one past it, or the
/// clock in milliseconds when that is higher.
fn transport_nonce_after(last: u64, now_millis: u64) -> u64 {
    last.saturating_add(1).max(now_millis)
}

/// The current Unix time in milliseconds — the floor of the next transport
/// nonce. Read only at the CLI edge.
fn now_millis() -> u64 {
    if let Some(at) = debug_test_clock_override() {
        return u64::try_from(at).unwrap_or(0).saturating_mul(1_000);
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Reads the wallet passphrase: `RRN_WALLET_PASSPHRASE` (never `RRN_PASSPHRASE`)
/// else a hidden prompt. Never taken on argv, never logged, wiped on drop.
fn read_passphrase(confirm: bool) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("RRN_WALLET_PASSPHRASE") {
        return Ok(Zeroizing::new(p));
    }
    let p = Zeroizing::new(
        rpassword::prompt_password("wallet passphrase: ").context("read passphrase")?,
    );
    if confirm {
        let again = Zeroizing::new(
            rpassword::prompt_password("confirm passphrase: ").context("read passphrase")?,
        );
        if again != p {
            bail!("passphrases did not match");
        }
    }
    Ok(p)
}

/// Reads the passphrase that will seal a new wallet file, refusing one shorter
/// than [`MIN_NEW_PASSPHRASE_CHARS`] or made only of whitespace.
fn read_new_passphrase() -> Result<Zeroizing<String>> {
    let p = read_passphrase(true)?;
    check_new_passphrase(&p)?;
    Ok(p)
}

fn check_new_passphrase(p: &str) -> Result<()> {
    if p.trim().is_empty() || p.chars().count() < MIN_NEW_PASSPHRASE_CHARS {
        bail!("choose a passphrase of at least {MIN_NEW_PASSPHRASE_CHARS} characters");
    }
    Ok(())
}

fn stored_address(db: &Database) -> Result<Address> {
    WalletMeta::new(db)
        .get(K_ADDRESS)?
        .ok_or_else(|| anyhow!("wallet metadata missing its address"))?
        .parse()
        .map_err(|_| anyhow!("stored wallet address is not a valid rrn1… address"))
}

/// The head a `sync` reconciles the local chain against.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Witness {
    /// The station's answer.
    Station,
    /// A copy of the home on this machine signed past both the local head and
    /// the station's head: a re-anchor must not go below it.
    Guard(ChainHead),
    /// A copy on this machine signed a different entry at the local head's
    /// position.
    GuardConflict(u64),
}

/// Chooses the seen head from the local head, the station's highest-seen
/// position and the guard. The station governs whenever it has seen at least
/// as far as the guard; a guard below the local head is ignored.
fn witness(local: Option<ChainHead>, station: Option<u64>, guard: Option<ChainHead>) -> Witness {
    let station_reaches = |position: u64| station.is_some_and(|s| s >= position);
    match (local, guard) {
        (_, None) => Witness::Station,
        (None, Some(g)) if station_reaches(g.position) => Witness::Station,
        (None, Some(g)) => Witness::Guard(g),
        (Some(l), Some(g)) if g.position > l.position && station_reaches(g.position) => {
            Witness::Station
        }
        (Some(l), Some(g)) if g.position > l.position => Witness::Guard(g),
        (Some(l), Some(g))
            if g.position == l.position
                && g.entry_hash != l.entry_hash
                && !station_reaches(l.position + 1) =>
        {
            Witness::GuardConflict(l.position)
        }
        (Some(_), Some(_)) => Witness::Station,
    }
}

/// The instance binding of a wallet home: a hash over the home's canonical
/// path and the identity (device, inode) of its `wallet.db`. An in-place
/// overwrite or snapshot revert keeps the inode, and a filesystem that reuses
/// freed inode numbers can hand a re-created home the old one.
fn instance_binding(home: &Path) -> Result<String> {
    let home = std::fs::canonicalize(home).context("resolve the wallet home")?;
    let path = home.as_os_str().as_encoded_bytes();
    let path_len = u32::try_from(path.len()).context("wallet home path is too long")?;
    let db = std::fs::metadata(home.join("wallet.db")).context("read wallet.db metadata")?;
    #[cfg(unix)]
    let (dev, ino) = {
        use std::os::unix::fs::MetadataExt;
        (db.dev(), db.ino())
    };
    #[cfg(not(unix))]
    let (dev, ino) = {
        let _ = db;
        (0u64, 0u64)
    };
    let mut bytes = b"rrn.wallet.instance.v1".to_vec();
    bytes.extend_from_slice(&path_len.to_le_bytes());
    bytes.extend_from_slice(path);
    bytes.extend_from_slice(&dev.to_le_bytes());
    bytes.extend_from_slice(&ino.to_le_bytes());
    Ok(hex(&Hash::of(&bytes).to_bytes()))
}

/// Refuses a home another `rrn wallet` command holds (or a stale lock names).
fn refuse_locked_home(home: &Path) -> Result<()> {
    if home.join("wallet.lock").exists() {
        bail!(
            "another `rrn wallet` command is using {} (or a stale wallet.lock remains — \
             remove it by hand if no wallet command is running); nothing changed",
            home.display()
        );
    }
    Ok(())
}

/// The staging directory `recover` builds the new home in, checked before the
/// ceremony so a home in use or a path with no name fails before the holders
/// answer.
fn recover_staging_path(home: &Path, stamp: i64) -> Result<PathBuf> {
    refuse_locked_home(home)?;
    sibling_path(home, "recovering", stamp)
}

/// `<path>.<tag>-<stamp>`, beside `path`.
fn sibling_path(path: &Path, tag: &str, stamp: i64) -> Result<PathBuf> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("{} does not name a directory", path.display()))?;
    let mut sibling = name.to_os_string();
    sibling.push(format!(".{tag}-{stamp}"));
    Ok(path.with_file_name(sibling))
}

/// The directory holding `path`; `.` for a bare relative name.
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Flushes every file in `dir`, then `dir` itself, to stable storage.
fn sync_dir_and_files(dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_file() {
            std::fs::File::open(&path)
                .and_then(|f| f.sync_all())
                .with_context(|| format!("sync {}", path.display()))?;
        }
    }
    sync_dir(dir)
}

/// Flushes a directory's entries (a rename into or out of it) to stable
/// storage. Directories cannot be opened for syncing off unix.
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|f| f.sync_all())
        .with_context(|| format!("sync {}", dir.display()))?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// The one-line refusal for a verb that needs the channel but has no URL.
fn offline_error() -> anyhow::Error {
    anyhow!(
        "the station is not reachable (no paired URL); sign offline and carry with \
         `rrn wallet export`, or run `rrn wallet pair --url host:port` first"
    )
}

fn clock_advice(mine: i64, station: i64, seen: Option<i64>) -> String {
    let skew = rrn_station::rpc_envelope::TIMESTAMP_SKEW_SECS;
    let verdict = match seen {
        Some(seen) if station.saturating_add(skew) < seen => format!(
            "The station's clock looks wrong: it has told this wallet it was {}, later than it \
             says now. Tell whoever runs it. If they have just set it right, check this \
             computer's clock instead.",
            refused::utc(seen)
        ),
        Some(seen) if mine.saturating_add(skew) < seen => format!(
            "This computer's clock looks wrong: the station has already said it was {}. Set it \
             and try again.",
            refused::utc(seen)
        ),
        _ => "This wallet cannot tell which is wrong. Check this computer's date, time and time \
              zone first; if they are right, tell whoever runs your station."
            .to_string(),
    };
    format!(
        "your station refused this: this computer's clock and the station's are more than five \
         minutes apart. This computer says {}, the station says {}. {verdict}",
        refused::utc(mine),
        refused::utc(station)
    )
}

/// Maps a channel-client error to an anyhow error, with a friendlier line for
/// the pairing-not-confirmed case.
fn map_channel_error(e: ChannelClientError) -> anyhow::Error {
    match e {
        ChannelClientError::Method { code, params, .. }
            if code == rrn_station::rpc::OVER_ALLOWANCE =>
        {
            let after = params
                .as_ref()
                .and_then(|p| p.get("retry_after_secs"))
                .and_then(|v| v.as_i64())
                .map(|secs| format!("after {}", from_minute(now().saturating_add(secs))))
                .unwrap_or_else(|| "later".into());
            anyhow!(
                "you have sent your station as much as it takes from one member for now. Try \
                 again {after}. Confirmations, disputes and votes are still taken."
            )
        }
        ChannelClientError::NotPaired => anyhow!(
            "the station has not confirmed this device is paired yet — ask the operator to \
             run `station pair-mobile <your rrn1…> --code <code>`, then retry"
        ),
        other => anyhow!(display::one_line(&other.to_string())),
    }
}

/// What a pending row is noted with when the station had no allowance for it:
/// the slug a receipt answers it with.
const WRITE_LIMIT: &str = "write-limit";

const WRITE_LIMIT_WORDS: &str = "your station has no room for more from you for now. It stays \
     queued, and a later `rrn wallet submit` or export sends it, so do not pay it again";

/// Where a pending record stands when one bundle cannot take them all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Standing {
    /// An ordinary payment, which holds a number of this wallet's sequence.
    Payment,
    /// One the station had no allowance for.
    PaymentWaiting,
    /// Any other record, not answered yet. A station takes these from a member
    /// out of allowance (ADR-0054).
    Untried,
    /// Any other record, refused for now.
    Tried,
}

fn standing(row: &OutboxRow) -> Standing {
    let waiting = row.last_refusal_reason.as_deref() == Some(WRITE_LIMIT);
    match proposal_of(row) {
        Some(p) if p.cert_id.is_none() && waiting => Standing::PaymentWaiting,
        Some(p) if p.cert_id.is_none() => Standing::Payment,
        _ if row.last_refusal_reason.is_none() => Standing::Untried,
        _ => Standing::Tried,
    }
}

/// The first `cap` of `rows`, except that an untried record left out takes the
/// place of the last waiting payment taken, so that payments the station has no
/// room for do not hold it back. No payment is sent ahead of an earlier one,
/// which would have it refused for its number.
fn cut_to_cap<T>(mut rows: Vec<T>, cap: usize, standing: impl Fn(&T) -> Standing) -> Vec<T> {
    if rows.len() <= cap {
        return rows;
    }
    let left = rows.split_off(cap);
    let mut untried: Vec<T> = left
        .into_iter()
        .filter(|row| standing(row) == Standing::Untried)
        .collect();
    let mut displaced = Vec::new();
    for (at, row) in rows.iter().enumerate().rev() {
        if displaced.len() == untried.len() {
            break;
        }
        match standing(row) {
            Standing::PaymentWaiting => displaced.push(at),
            Standing::Payment => break,
            Standing::Untried | Standing::Tried => {}
        }
    }
    untried.truncate(displaced.len());
    for at in displaced {
        rows.remove(at);
    }
    rows.extend(untried);
    rows
}

/// The first whole minute at or after `at`: the printed time has no seconds, and
/// one rounded down would send the member back too early.
fn from_minute(at: i64) -> String {
    refused::utc(at.saturating_add(59))
}

/// The records a `bundle_submit` reply says are waiting for this member's write
/// allowance (ADR-0054), and when to send them again.
fn waiting_records(reply: &serde_json::Value) -> Result<(BTreeSet<[u8; 32]>, Option<i64>)> {
    let waiting = &reply["write_allowance"];
    if waiting.is_null() {
        return Ok((BTreeSet::new(), None));
    }
    let records = waiting["records"]
        .as_array()
        .ok_or_else(|| anyhow!("station reply names no waiting records"))?
        .iter()
        .map(|record| {
            record
                .as_str()
                .and_then(rrn_station::core::unhex)
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| anyhow!("station named a malformed waiting record"))
        })
        .collect::<Result<_>>()?;
    let wait = waiting["params"]["retry_after_secs"].as_i64().unwrap_or(0);
    Ok((records, Some(now().saturating_add(wait))))
}

/// Frames a signed record for a channel `submit_*` / `cert_request` param, the
/// way the mobile FFI does: `len ‖ canonical-payload ‖ signer ‖ sig`. This is
/// distinct from [`signed_record_envelope`], the `{signer,sig,body}` CBOR map
/// used for outbox entries and spend vouchers.
fn channel_frame<T: Clone + Into<CBOR>>(signed: &SignedPayload<T>) -> Vec<u8> {
    rrn_station::rpc_envelope::frame_signed_record(
        &to_canonical_bytes(signed.payload.clone()),
        &signed.signer,
        &signed.signature,
    )
}

fn size_refusal(record: &[u8]) -> Option<String> {
    use rrn_crypto::serialize::from_canonical_bytes;
    let memo = from_canonical_bytes::<TransactionProposal>(record)
        .ok()
        .filter(|p| !p.memo_within_bounds())
        .and_then(|p| p.memo)
        .map(|memo| ("memo", memo.len(), MAX_MEMO_BYTES));
    let reason = || {
        from_canonical_bytes::<DisputeRecord>(record)
            .ok()
            .filter(|d| !d.reason_within_bound())
            .map(|d| ("reason", d.reason.len(), MAX_DISPUTE_REASON_BYTES))
    };
    let statement = || {
        from_canonical_bytes::<DisputeResponse>(record)
            .ok()
            .filter(|r| !r.statement_within_bound())
            .map(|r| ("statement", r.statement.len(), MAX_DISPUTE_REASON_BYTES))
    };
    let whole = || {
        (record.len() > MAX_MEMBER_RECORD_BYTES).then_some((
            "record",
            record.len(),
            MAX_MEMBER_RECORD_BYTES,
        ))
    };
    let (what, len, max) = memo.or_else(reason).or_else(statement).or_else(whole)?;
    Some(format!("the {what} is {len} bytes; the limit is {max}"))
}

/// Encodes a signed record as the repo's portable `{signer, sig, body}` envelope.
fn signed_record_envelope<T: Clone + Into<CBOR>>(signed: &SignedPayload<T>) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("signer", CBOR::to_byte_string(signed.signer.to_bytes()));
    m.insert("sig", CBOR::to_byte_string(signed.signature.to_bytes()));
    m.insert(
        "body",
        CBOR::to_byte_string(to_canonical_bytes(signed.payload.clone())),
    );
    CBOR::from(m).to_cbor_data()
}

/// A carried answer, as far as this wallet can read it.
enum Opening {
    Mine(OpenedAnswer),
    AnotherMembers,
    /// Sealed to this member and not to be applied, with why.
    Refused(String),
}

/// Which presentation a receipt answers.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answers {
    /// The bundle this wallet has just submitted.
    OwnSubmit,
    /// A fetched or carried receipt, possibly of an older entry or another
    /// copy's.
    Unknown,
}

impl Answers {
    fn caller_lists_refusals(self) -> bool {
        self == Answers::OwnSubmit
    }
}

struct Payment {
    signed: Signed,
    unanswered: bool,
    /// A proposal no longer carried: dead to `sync`, or dropped by the member.
    ended: bool,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct RequestFacts {
    receiver: String,
    amount_centi: i64,
    expires_at: i64,
}

fn request_key(tx_id: &str) -> String {
    format!("request:{tx_id}")
}

fn wrapped_entry(row: &OutboxRow) -> Option<OutboxEntry> {
    let envelope: EntryEnvelope =
        rrn_crypto::serialize::from_canonical_bytes(&row.envelope).ok()?;
    Some(envelope.to_signed().ok()?.payload)
}

/// Whether `row` carries a payment that somebody else signed to `own`.
fn carries_a_payment_from_another(row: &OutboxRow, own: &Address) -> bool {
    row.record_kind == rrn_ledger::transaction::PROPOSAL_KIND
        && is_carried(row)
        // The member's own, with the signer's name damaged, is not another's.
        && carried_proposal(row).is_none_or(|p| p.sender != *own)
}

/// The payment the confirmation in `row` names, whoever the entry says signed
/// it.
fn named_by_confirmation(row: &OutboxRow) -> Option<String> {
    let confirmation: TransactionConfirmation =
        rrn_crypto::serialize::from_canonical_bytes(&wrapped_entry(row)?.record_bytes).ok()?;
    Some(hex(&confirmation.proposal_id.0.to_bytes()))
}

/// [`named_by_confirmation`], only where the record is still the one stored, so
/// that the id can be shown to the member.
fn intact_confirmation(row: &OutboxRow) -> Option<String> {
    let intact = Hash::of(&wrapped_entry(row)?.record_bytes).to_bytes() == row.record_hash;
    named_by_confirmation(row).filter(|_| intact)
}

/// What a member does about a carried copy or a confirmation that was not sent.
/// Another copy of it may have reached the station, so nothing here says that
/// the payment went unpaid.
fn after_a_damaged_entry(row: &OutboxRow) -> String {
    if row.record_kind == rrn_ledger::transaction::PROPOSAL_CLOSE_KIND {
        return "It was a no or a take-back: look at `rrn wallet transactions`, and if what it \
                answered is still pending, decline or take it back again."
            .to_string();
    }
    let look = |tx_id: &str| {
        format!("Look at `rrn wallet transactions`: if {tx_id} is not there, or is pending")
    };
    if row.record_kind != rrn_ledger::transaction::CONFIRMATION_KIND {
        // A carried proposal's record hash is its transaction id.
        return format!(
            "{}, confirm from the voucher again, or ask the payer to deliver the payment.",
            look(&hex(&row.record_hash))
        );
    }
    match intact_confirmation(row) {
        Some(tx_id) => format!(
            "{}, run `rrn wallet confirm {tx_id}` again (with `--accept-debit` for a payment \
             request, and `--from` and the file you used if the station does not have it). Do not \
             pay a requester any other way.",
            look(&tx_id)
        ),
        None => "It is too damaged to say which payment it confirmed: look at `rrn wallet \
                 transactions` for one waiting for your confirmation, and confirm that again. If \
                 it was a payment request, do not pay the requester any other way."
            .to_string(),
    }
}

/// Whether the entry `row` holds passes the check a station makes of it.
fn entry_verifies(row: &OutboxRow) -> bool {
    rrn_crypto::serialize::from_canonical_bytes::<EntryEnvelope>(&row.envelope)
        .ok()
        .and_then(|envelope| envelope.to_signed().ok())
        .is_some_and(|signed| rrn_protocol::outbox::validate(&signed).is_ok())
}

/// The record `row` wraps, if another key signed it: the payer's proposal,
/// which its receiver delivers (ADR-0042).
fn carried_record(row: &OutboxRow) -> Option<Vec<u8>> {
    wrapped_entry(row)
        .filter(|e| e.record_signer.to_bytes() != row.author)
        .map(|e| e.record_bytes)
}

struct Sent {
    record_hash: [u8; 32],
    record_kind: String,
    what: String,
    carried: bool,
    fate: Fate,
    status_line: Option<String>,
}

#[derive(Clone, Copy)]
enum Fate {
    Taken,
    AlreadyHad,
    Waiting,
    RefusedKept(RefusalReason),
    RefusedDropped(RefusalReason),
    Unanswered,
}

impl Sent {
    fn words(&self, reason: RefusalReason) -> &'static str {
        let close = self.record_kind == rrn_ledger::transaction::PROPOSAL_CLOSE_KIND;
        words_of(reason, close, self.carried)
    }

    fn dropped(&self) -> bool {
        matches!(self.fate, Fate::RefusedDropped(_))
    }

    fn outcome(&self) -> (&'static str, Option<RefusalReason>, String) {
        match self.fate {
            Fate::Taken => ("taken", None, "the station took it".into()),
            Fate::AlreadyHad => ("already_had", None, "the station already had it".into()),
            Fate::Waiting => ("waiting", None, format!("waiting: {WRITE_LIMIT_WORDS}")),
            Fate::RefusedKept(reason) => (
                "refused_for_now",
                Some(reason),
                format!(
                    "refused for now ({}): {}. It stays in your outbox",
                    reason.as_slug(),
                    self.words(reason)
                ),
            ),
            Fate::RefusedDropped(reason) => (
                "refused",
                Some(reason),
                format!(
                    "refused ({}): {}{}",
                    reason.as_slug(),
                    self.words(reason),
                    if self.record_kind == rrn_ledger::transaction::PROPOSAL_CLOSE_KIND {
                        ". `rrn wallet transactions` shows how it stands"
                    } else {
                        ""
                    }
                ),
            ),
            Fate::Unanswered => (
                "unanswered",
                None,
                "the station did not answer for it. It stays in your outbox".into(),
            ),
        }
    }

    fn line(&self) -> String {
        let mut line = format!(
            "{} {}: {}",
            short_hex(&self.record_hash),
            self.what,
            self.outcome().2
        );
        if let Some(status_line) = &self.status_line {
            line.push_str(&format!("\n  {status_line}"));
        }
        line
    }

    fn json(&self) -> serde_json::Value {
        let (outcome, reason, words) = self.outcome();
        json!({
            "record_hash": hex(&self.record_hash),
            "record_kind": self.record_kind,
            "what": self.what,
            "outcome": outcome,
            "reason": reason.map(|r| r.as_slug()),
            "words": words,
        })
    }
}

fn what_was_sent(row: &OutboxRow) -> String {
    if let Some(p) = carried_proposal(row) {
        return format!(
            "payment of {} from {} that you deliver",
            fmt_commons(p.amount_centi),
            p.sender
        );
    }
    if let Some(p) = proposal_of(row) {
        return if p.amount_centi < 0 {
            format!(
                "your request for {} from {}",
                fmt_commons(p.amount_centi.saturating_neg()),
                p.receiver
            )
        } else {
            format!(
                "your payment of {} to {}",
                fmt_commons(p.amount_centi),
                p.receiver
            )
        };
    }
    if let Some(tx_id) = confirmed_id(row) {
        return format!("your confirmation of {tx_id}");
    }
    if let Some(tx_id) = close::closed_id(row) {
        return format!("your no or take-back of {tx_id}");
    }
    let noun = match row.record_kind.as_str() {
        rrn_ledger::dispute::DISPUTE_KIND => "dispute",
        rrn_ledger::dispute::DISPUTE_RESPONSE_KIND => "answer to a dispute",
        "rrn.gov.vote" => "vote",
        "rrn.credit.cert_return" => "return of a certificate",
        other => other,
    };
    format!("your {noun}")
}

fn is_carried(row: &OutboxRow) -> bool {
    carried_record(row).is_some()
}

/// The record `row` wraps, if this member signed it.
fn own_record(row: &OutboxRow) -> Option<Vec<u8>> {
    wrapped_entry(row)
        .filter(|e| e.record_signer.to_bytes() == row.author)
        .map(|e| e.record_bytes)
}

fn proposal_of(row: &OutboxRow) -> Option<TransactionProposal> {
    rrn_crypto::serialize::from_canonical_bytes(&own_record(row)?).ok()
}

fn carried_proposal(row: &OutboxRow) -> Option<TransactionProposal> {
    rrn_crypto::serialize::from_canonical_bytes(&carried_record(row)?).ok()
}

fn refused_since_key(record_hash: &[u8; 32]) -> String {
    format!("refused_since:{}", hex(record_hash))
}

/// The position a carried record was at when a receipt first refused it for
/// good.
fn refusal_read_key(record_hash: &[u8; 32], receipt: &Hash) -> String {
    format!(
        "refusal_read:{}:{}",
        hex(record_hash),
        hex(&receipt.to_bytes())
    )
}

fn arrived(row: &OutboxRow) -> bool {
    matches!(
        row.acked_outcome,
        Some(AckOutcome::Admitted | AckOutcome::Known)
    )
}

/// Whether `row` sits below a restore anchor, where another copy of the key may
/// have signed: a station from before ADR-0052 records that against the member.
fn below_anchor(row: &OutboxRow, rows: &[OutboxRow]) -> bool {
    rows.iter()
        .any(|r| r.record_kind == ANCHOR_KIND && r.position > row.position)
}

/// The receiver's check on a voucher (ADR-0042). `Ok(true)` means it passes
/// but for its expiries: the station takes a payment for a delivery grace past
/// them that no wallet holds.
fn check_voucher(
    cert: &SignedHeadroomCertificate,
    proposal: &SignedProposal,
    own: &Address,
    station: &PublicKey,
    now: i64,
) -> std::result::Result<bool, OfflineSpendVerdict> {
    use OfflineSpendVerdict::{CertExpired, ProposalExpired};
    let check = |at| verify_offline_spend(cert, proposal, own, station, at);
    let mut verdict = check(now);
    let expired = matches!(verdict, ProposalExpired | CertExpired);
    if expired {
        // The cap check comes after the expiry ones, so run it as of the
        // expiry.
        verdict = check(cert.payload.expires_at);
    }
    match verdict {
        OfflineSpendVerdict::Ok { .. } => Ok(expired),
        refused => Err(refused),
    }
}

fn confirmed_id(row: &OutboxRow) -> Option<String> {
    let confirmation: TransactionConfirmation =
        rrn_crypto::serialize::from_canonical_bytes(&own_record(row)?).ok()?;
    Some(hex(&confirmation.proposal_id.0.to_bytes()))
}

fn signed_facts(row: &OutboxRow, proposal: &TransactionProposal) -> Signed {
    Signed {
        tx_id: hex(&proposal.id.0.to_bytes()),
        record_hash: row.record_hash,
        receiver: proposal.receiver.to_string(),
        amount_centi: proposal.amount_centi,
        // A cert-backed spend takes no number (ADR-0041).
        kind: match proposal.cert_id {
            Some(_) => Kind::Certificate {},
            None => Kind::Ordinary {
                number: proposal.nonce,
                expires_at: proposal.expires_at,
            },
        },
    }
}

fn words_of(reason: RefusalReason, close: bool, carried: bool) -> &'static str {
    close
        .then(|| close::refused_words(reason))
        .flatten()
        .unwrap_or_else(|| refusal_words(reason, carried))
}

fn refusal_words(reason: RefusalReason, carried: bool) -> &'static str {
    use RefusalReason as R;
    match reason {
        // A station answers this for another's record only when whoever
        // delivers it is paired for their money alone.
        R::NotEnrolled if carried => {
            "this wallet is paired for paying out only, so it cannot deliver this: ask the \
             payer to deliver it"
        }
        R::CertUnknown if carried => "the station issued the payer no such certificate",
        R::CertOverspent if carried => {
            "it is more than the payer's certificate had left, which the station records \
             against the payer"
        }
        R::NotConfirmed => {
            "the station has no payment here to dispute: it is not confirmed yet, is already \
             disputed, or has settled or been cancelled (`rrn wallet transactions` shows which, \
             when you can reach the station)"
        }
        R::NotDisputed => {
            "there is no open dispute to answer (`rrn wallet transactions` shows the payment, \
             when you can reach the station)"
        }
        R::DisputeClosed => "the time to dispute this payment has passed",
        R::TextTooLong => "the text is over the length limit, so send a shorter one",
        R::AlreadyAnswered => "your first answer stands, so there is nothing more to send",
        R::AlreadyConfirmed => "the payment had already been confirmed, so do not confirm it again",
        R::VotingClosed => "voting on this proposal has closed",
        R::NotAVoter => {
            "you could not vote on this proposal when its voters were decided, so there is nothing \
             more to send"
        }
        R::AlreadyVoted => "your first vote stands, so there is nothing more to send",
        R::CosignClosed => "the time to co-sign this proposal has passed",
        R::NotACosigner => {
            "only members who were eligible when the proposal opened may co-sign it, so there is \
             nothing more to send"
        }
        R::AlreadyCosigned => {
            "you have already co-signed this proposal, so there is nothing more to send"
        }
        R::WriteLimit => WRITE_LIMIT_WORDS,
        R::NotAProposer => "only members who can vote here may start a proposal",
        R::TooManyOpen => {
            "you have as many proposals open as one member may, so wait for one to close"
        }
        R::NoEmergency => {
            "a measure waits for an emergency: keep it and send it again once one is in force"
        }
        R::CharterFrozen => "the charter can't be changed while an emergency is in force",
        R::CharterChanged => {
            "the charter has changed since this was written, so write it again from the new one"
        }
        R::BadSignature => "a signature on it did not check out",
        R::NonceGap => "it is out of order with your other payments: run `rrn wallet sync`",
        R::DebtFloor => "it would leave you owing more than this community allows",
        R::NotEnrolled => {
            "you are not enrolled here, so for now you may spend only what you hold: ask your \
             operator"
        }
        R::Expired => "it reached the station after it had expired",
        R::UnroutableKind => "the station does not take this kind of record this way",
        R::OutboxFork => "another copy of your key signed at the same place",
        R::Duplicate => "the station already holds the same record",
        R::TierUnsupported => "the amount is more than this community can take yet",
        R::NotProposed => "the station does not have the payment this is about",
        R::TransactionClosed => "the payment this is about is no longer open",
        R::Tier2Stake => "you do not yet have the standing to confirm a payment this large",
        R::CertMisuse => "a certificate cannot be used for this",
        R::CertUnknown => "the station issued you no such certificate",
        R::CertReturned => "the certificate has already been returned",
        R::CertWrongMember => "the certificate is another member's",
        R::CertExpired => "the certificate had expired",
        R::CertOverspent => {
            "it is more than the certificate had left, which the station records against you"
        }
        R::DeclarationDead | R::DeclarationExpired => "the emergency declaration has lapsed",
        R::AlreadyActivated => "the emergency is already in force",
        R::Rejected => "the station could not accept it",
        R::Unrecognized => "the station gave a reason this version of `rrn` does not know",
    }
}

fn lifts_when(blocker: &Refused) -> String {
    // A request's confirmation may have been abandoned, with nothing left to
    // submit, so it keeps the remedy below.
    if blocker.reason == RefusalReason::Unrecognized.as_slug()
        && !matches!(blocker.signed.kind, Kind::Request { .. })
    {
        return "Do not pay it again. Update `rrn`, then run `rrn wallet submit`: this version \
                does not know the reason the station gave."
            .to_string();
    }
    match blocker.signed.kind {
        Kind::Ordinary { number, .. } => format!(
            "Run `rrn wallet sync`. If this stays, it lifts when the station admits another \
             payment of yours at number {number}, or after the refused one expires."
        ),
        Kind::Request { .. } => "Do not pay it again. Run `rrn wallet sync`: this lifts when the \
             station shows it admitted, or after the request expires."
            .to_string(),
        Kind::Certificate {} => "Do not pay it again. It stays pending: run `rrn wallet submit` \
             (or carry it again), then `rrn wallet sync`. This lifts when the station admits it \
             or refuses it for good."
            .to_string(),
    }
}

/// Why nothing is signed to a receiver with a refused payment still live.
fn blocked_message(blocker: &Refused, remedy: &str, now: i64) -> String {
    let until = match blocker.admissible_until() {
        _ if closed(blocker) => "may already have been paid".to_string(),
        Some(until) if now > until => format!(
            "expired {} but may have been admitted before that",
            refused::utc(until)
        ),
        Some(until) => format!("can still be admitted until {}", refused::utc(until)),
        None => "can still go through".to_string(),
    };
    let why = match blocker.reason.as_str() {
        refused::UNANSWERED => refused::UNANSWERED.to_string(),
        slug if slug == RefusalReason::Unrecognized.as_slug() => {
            "refused for a reason this version does not know".to_string()
        }
        reason => format!("refused {reason}"),
    };
    format!(
        "not signed: your payment of {} to {} ({}, {why}) {until}, so this could pay them \
         twice. {remedy}",
        fmt_commons(blocker.signed.amount_centi),
        blocker.signed.receiver,
        which(blocker),
    )
}

fn which(r: &Refused) -> String {
    match r.signed.kind {
        Kind::Ordinary { number, .. } => format!("number {number}"),
        Kind::Request { .. } => "their payment request".to_string(),
        Kind::Certificate {} => "against a certificate".to_string(),
    }
}

/// Refused because the request was no longer open, which leaves only whether
/// another confirmation paid it.
fn closed(r: &Refused) -> bool {
    RefusalReason::from_slug(&r.reason).is_some_and(refused::says_closed)
}

/// How a refused payment the station turned out to hold stands.
fn held_words(r: &Refused) -> Option<String> {
    Some(match r.held? {
        Held::Admitted => "admitted after all; do not pay it again".to_string(),
        Held::Waiting => {
            let by = r
                .admissible_until()
                .map(|until| format!(" by {}", refused::utc(until)))
                .unwrap_or_default();
            format!("admitted after all, waiting for confirmation{by}; do not pay it again")
        }
        Held::Confirmed => "admitted after all and confirmed; do not pay it again".to_string(),
        Held::PaidNothing => {
            "admitted after all, but it paid nothing; you can pay it again".to_string()
        }
    })
}

/// One refused payment, as `status` and `show` list it.
fn refused_line(r: &Refused, now: i64) -> String {
    let standing = match (held_words(r), r.admissible_until()) {
        (Some(words), _) => words,
        (None, _) if closed(r) => "may already have been paid; run `rrn wallet sync`".to_string(),
        (None, Some(until)) if now > until => format!(
            "could be admitted until {}; run `rrn wallet sync`",
            refused::utc(until)
        ),
        (None, Some(until)) => format!("can still be admitted until {}", refused::utc(until)),
        (None, None) => "can still go through; do not pay it again".to_string(),
    };
    format!(
        "{}: {} to {} ({}, {}), {standing}",
        r.noun(),
        fmt_commons(r.signed.amount_centi),
        r.signed.receiver,
        which(r),
        r.reason,
    )
}

fn refused_json(refused: &[Refused]) -> Vec<serde_json::Value> {
    refused
        .iter()
        .map(|r| {
            json!({
                "tx_id": r.signed.tx_id,
                "record_hash": hex(&r.signed.record_hash),
                "receiver": r.signed.receiver,
                "amount_centi": r.signed.amount_centi,
                "number": r.signed.number(),
                "reason": r.reason,
                "admissible_until": r.admissible_until(),
                "admitted": r.held.is_some(),
                "confirmed": r.held == Some(Held::Confirmed),
                "paid_nothing": r.held == Some(Held::PaidNothing),
            })
        })
        .collect()
}

/// Tells the member how each refused payment ended.
fn report_settled(settled: &[(Refused, Outcome)]) {
    for (r, outcome) in settled {
        let what = format!(
            "{} to {}",
            fmt_commons(r.signed.amount_centi),
            r.signed.receiver
        );
        let short = short_hex(&r.signed.record_hash);
        let noun = r.noun();
        match outcome {
            Outcome::Admitted(state) => {
                let next = match state.as_deref() {
                    None if matches!(r.signed.kind, Kind::Request { .. }) => {
                        "your confirmation of their request is in".to_string()
                    }
                    None => "`rrn wallet sync` says whether they have confirmed it".to_string(),
                    Some("pending") => match r.admissible_until() {
                        Some(until) => {
                            format!("it stands once they confirm it, by {}", refused::utc(until))
                        }
                        None => "it stands once they confirm it".to_string(),
                    },
                    Some(state) => format!("it is {}", display::one_line(state)),
                };
                eprintln!(
                    "{short}: the station has your {noun} of {what} after all; {next}. \
                     Do not pay it again."
                );
            }
            Outcome::Cancelled => eprintln!(
                "{short}: the station admitted your {noun} of {what} and then cancelled \
                 it, so it paid nothing; you can pay it again."
            ),
            Outcome::Lapsed => eprintln!(
                "{short}: the station admitted your {noun} of {what}, but it was not \
                 confirmed in time, so it paid nothing; you can pay it again."
            ),
            Outcome::Dead => {
                eprintln!(
                    "{short}: your {noun} of {what} can no longer be admitted by your \
                     station."
                )
            }
        }
    }
}

/// Decodes the repo's `{signer, sig, body}` envelope (signer, sig, body bytes).
fn decode_envelope(
    bytes: &[u8],
) -> Option<(
    rrn_crypto::keypair::PublicKey,
    rrn_crypto::keypair::Signature,
    Vec<u8>,
)> {
    use rrn_crypto::serialize::checked_from_data;
    let cbor = checked_from_data(bytes).ok()?;
    let map = match cbor.into_case() {
        CBORCase::Map(map) => map,
        _ => return None,
    };
    let signer: [u8; 32] = map
        .extract::<&str, CBOR>("signer")
        .ok()?
        .try_into_byte_string()
        .ok()?
        .as_slice()
        .try_into()
        .ok()?;
    let sig: [u8; 64] = map
        .extract::<&str, CBOR>("sig")
        .ok()?
        .try_into_byte_string()
        .ok()?
        .as_slice()
        .try_into()
        .ok()?;
    let body = map
        .extract::<&str, CBOR>("body")
        .ok()?
        .try_into_byte_string()
        .ok()?
        .as_slice()
        .to_vec();
    Some((
        rrn_crypto::keypair::PublicKey::from_bytes(signer).ok()?,
        rrn_crypto::keypair::Signature::from_bytes(sig).ok()?,
        body,
    ))
}

/// Opens the `signed_record` reply for transaction `id`: it must be a
/// transaction proposal whose verbatim bytes hash to `id`, signed by its sender.
fn open_served_proposal(served: &serde_json::Value, id: &TransactionId) -> Result<SignedProposal> {
    if served.get("kind").and_then(|k| k.as_str()) != Some("rrn.tx.proposal") {
        bail!("{} is not a transaction proposal", hex(&id.to_bytes()));
    }
    let field = |name: &str| -> Result<Vec<u8>> {
        served
            .get(name)
            .and_then(|v| v.as_str())
            .and_then(rrn_station::core::unhex)
            .ok_or_else(|| anyhow!("station reply has no {name}"))
    };
    let body = field("body_hex")?;
    let signer = <[u8; 32]>::try_from(field("signer_hex")?.as_slice())
        .ok()
        .and_then(|b| rrn_crypto::keypair::PublicKey::from_bytes(b).ok())
        .ok_or_else(|| anyhow!("station reply has a malformed signer"))?;
    let sig = <[u8; 64]>::try_from(field("signature_hex")?.as_slice())
        .ok()
        .and_then(|b| rrn_crypto::keypair::Signature::from_bytes(b).ok())
        .ok_or_else(|| anyhow!("station reply has a malformed signature"))?;
    rrn_ledger::transaction::open_signed_proposal(&signer, &sig, &body, id)
        .map_err(|err| anyhow!("the station's copy of this proposal does not check out: {err}"))
}

/// What confirming `p` does, from the confirmer's side: who pays whom, then
/// the memo, tier and expiry.
/// Until when the payment could be contested if the member said yes at `now`,
/// as a line of the summary. The station's window runs from when it takes the
/// yes, so this is an estimate.
fn contest_line(amount_centi: i64, now: i64, window_secs: u64) -> Option<String> {
    let whose = match amount_centi.signum() {
        1 => "yours",
        -1 => "paid",
        _ => return None,
    };
    let until = now.saturating_add_unsigned(window_secs);
    Some(format!(
        "\n  if you confirm now: {whose} on {} unless contested",
        refused::utc(until)
    ))
}

fn confirm_summary(p: &TransactionProposal) -> String {
    let head = match p.amount_centi.signum() {
        -1 => format!(
            "PAYMENT REQUEST: you would PAY {} to {}",
            fmt_commons(p.amount_centi.saturating_abs()),
            p.sender
        ),
        1 => format!(
            "{} pays you {}\n  accept before you hand anything over",
            p.sender,
            fmt_commons(p.amount_centi)
        ),
        _ => format!("{}: no money moves (0.00)", p.sender),
    };
    format!(
        "{head}\n  memo: {}\n  tier: {}\n  expires: {}",
        display::one_line(p.memo.as_deref().unwrap_or("(none)")),
        p.effective_tier(),
        p.expires_at
    )
}

/// Parses a 32-byte hex hash (transaction/proposal/cert/evidence id).
fn parse_hash(s: &str) -> Result<[u8; 32]> {
    rrn_station::core::unhex(s.trim())
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| anyhow!("{s:?} is not a 32-byte hex hash"))
}

/// Hex of bytes (shared with the daemon's encoder so the two cannot drift).
fn hex(bytes: &[u8]) -> String {
    rrn_station::core::hex(bytes)
}

/// A short hex prefix for messages.
fn short_hex(bytes: &[u8]) -> String {
    let full = rrn_station::core::hex(bytes);
    full.chars().take(12).collect()
}

/// Sets `0o600` on a file the wallet writes (best effort; unsupported off-unix).
fn set_file_private(file: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = file;
}

/// Sets `0o700` on the wallet home (best effort; unsupported off-unix).
fn set_dir_private(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// The `expires_at` a signed proposal should carry: the carrier's default TTL,
/// overridden by an explicit `--expires-in`, and then — for a cert-backed spend —
/// floored at the certificate's own expiry so the spend never expires before the
/// certificate it draws against (ADR-0028; the engine does not enforce this).
/// The cert floor is applied *last* so an override cannot undercut it.
fn resolve_expiry(
    now: i64,
    carrier: Carrier,
    expires_in: Option<i64>,
    cert_expires_at: Option<i64>,
) -> i64 {
    let mut expires_at = match carrier {
        Carrier::Fast => now.saturating_add(PROPOSAL_TTL_SECS),
        Carrier::Slow => now.saturating_add(rrn_ledger::credit::DEFAULT_CERT_DELIVERY_GRACE_SECS),
    };
    if let Some(secs) = expires_in {
        expires_at = now.saturating_add(secs);
    }
    if let Some(cert) = cert_expires_at {
        expires_at = expires_at.max(cert);
    }
    expires_at
}

fn decode_case(reply: serde_json::Value) -> Result<EquivocationCaseView> {
    serde_json::from_value(reply).map_err(|e| {
        // An unknown-variant error quotes the station's string as sent.
        anyhow!(
            "decode the station's equivocation case: {}",
            display::one_line(&e.to_string())
        )
    })
}

/// The record `requested` names, once the case the station answered with is
/// shown to include it. A ballot or re-seat is signed over that record and never
/// over an id the station chose, so a station that answers a query for one case
/// with another cannot get this member's decision signed on the other.
fn named_record(requested: &str, case: &EquivocationCaseView) -> Result<EquivocationId> {
    let asked = Hash::from_hex(requested).ok().filter(|asked| {
        std::iter::once(&case.case_id)
            .chain(&case.attached)
            .any(|record| Hash::from_hex(record).is_ok_and(|record| record == *asked))
    });
    let Some(asked) = asked else {
        bail!(
            "the station answered with case {}, which does not include record {requested}; \
             nothing was signed",
            display::one_line(&case.case_id)
        );
    };
    Ok(EquivocationId(asked))
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_clock_is_blamed_only_on_what_the_station_has_signed_before() {
        let at = 1_800_000_000;
        let said = |mine, station, seen| super::clock_advice(mine, station, seen);
        assert!(said(at, at - 900, Some(at)).contains("station's clock looks wrong"));
        assert!(said(at - 900, at, Some(at)).contains("This computer's clock looks wrong"));
        assert!(said(at + 900, at, Some(at)).contains("cannot tell which"));
        assert!(said(at - 900, at, None).contains("cannot tell which"));
    }

    #[test]
    fn a_bundle_cut_short_takes_what_cannot_wait_only_from_waiting_payments() {
        use Standing::{Payment, PaymentWaiting, Tried, Untried};
        let cut = |rows: &[Standing], cap| {
            let numbered: Vec<_> = rows.iter().copied().enumerate().collect();
            cut_to_cap(numbered, cap, |(_, standing)| *standing)
                .into_iter()
                .map(|(at, _)| at)
                .collect::<Vec<_>>()
        };
        let waiting = PaymentWaiting;

        assert_eq!(cut(&[waiting, waiting, waiting, Untried], 2), [0, 3]);
        assert_eq!(cut(&[Untried, waiting, Untried], 2), [0, 2]);
        assert_eq!(cut(&[Payment, Untried], 1), [0]);
        assert_eq!(cut(&[waiting, Tried], 1), [0]);
        assert_eq!(cut(&[waiting, Payment, Untried], 2), [0, 1]);
        assert_eq!(cut(&[waiting, Untried], 2), [0, 1]);
    }

    use super::*;

    #[test]
    fn a_case_that_does_not_decode_cannot_add_a_line() {
        let reply = json!({ "basis": "x\nballot recorded: overturn\u{1b}[2J" });
        let shown = format!("{:#}", decode_case(reply).unwrap_err());
        assert!(!shown.contains(['\n', '\u{1b}']), "{shown:?}");
        assert!(shown.contains("x\\nballot recorded"), "{shown:?}");
    }

    #[test]
    fn an_equivocation_ruling_parses_to_its_verdict_and_nothing_else() {
        use clap::Parser;
        let decision = |word: &str| -> Result<EquivocationDecision, clap::Error> {
            let cli =
                crate::Cli::try_parse_from(["rrn", "wallet", "equivocation", "rule", "ab", word])?;
            match cli.command {
                crate::Command::Wallet {
                    cmd:
                        WalletCmd::Equivocation {
                            cmd: WalletEquivocationCmd::Rule { decision, .. },
                        },
                    ..
                } => Ok(decision.into()),
                _ => panic!("parsed as another command"),
            }
        };
        assert_eq!(decision("confirm").unwrap(), EquivocationDecision::Confirm);
        assert_eq!(
            decision("overturn").unwrap(),
            EquivocationDecision::Overturn
        );
        assert!(decision("uphold").is_err());
    }

    #[test]
    fn a_ruling_is_signed_only_on_the_case_the_member_named() {
        let [opening, attached, other] = [1u8, 2, 3].map(|b| Hash::from_bytes([b; 32]).to_hex());
        let case = EquivocationCaseView {
            case_id: opening.clone(),
            subject: String::new(),
            basis: rrn_station::dispute_view::EquivocationBasisView::CertReturn,
            cert_id: None,
            attached: vec![opening.clone(), attached.clone()],
            round: 0,
            round_opened_at: 0,
            round_closes_at: 0,
            panel: Vec::new(),
            eligible_pool_size: 0,
            resolution: EquivocationResolutionView::Pending,
            next_reseat_round: None,
            votes_hidden: false,
        };
        for (named, signed) in [
            (&opening, &opening),
            (&attached, &attached),
            (&attached.to_uppercase(), &attached),
        ] {
            assert_eq!(
                &named_record(named, &case).unwrap().0.to_hex(),
                signed,
                "{named} is what is signed"
            );
        }
        for stranger in [other.as_str(), "not hex"] {
            let err = named_record(stranger, &case).unwrap_err().to_string();
            assert!(err.contains("nothing was signed"), "{stranger}: {err}");
        }
    }

    #[test]
    fn sync_never_anchors_below_a_guard_ahead_of_the_home() {
        let head = |position, tag| ChainHead {
            position,
            entry_hash: [tag; 32],
        };
        let rows = [
            (None, None, None, Witness::Station),
            (Some(head(3, 1)), Some(5), None, Witness::Station),
            (None, None, Some(head(2, 9)), Witness::Guard(head(2, 9))),
            (None, Some(1), Some(head(2, 9)), Witness::Guard(head(2, 9))),
            (None, Some(2), Some(head(2, 9)), Witness::Station),
            (
                Some(head(1, 1)),
                None,
                Some(head(2, 9)),
                Witness::Guard(head(2, 9)),
            ),
            (
                Some(head(1, 1)),
                Some(1),
                Some(head(2, 9)),
                Witness::Guard(head(2, 9)),
            ),
            (
                Some(head(1, 1)),
                Some(3),
                Some(head(2, 9)),
                Witness::Station,
            ),
            (
                Some(head(2, 1)),
                Some(2),
                Some(head(2, 1)),
                Witness::Station,
            ),
            (
                Some(head(2, 1)),
                Some(2),
                Some(head(2, 9)),
                Witness::GuardConflict(2),
            ),
            (
                Some(head(2, 1)),
                None,
                Some(head(2, 9)),
                Witness::GuardConflict(2),
            ),
            (
                Some(head(2, 1)),
                Some(3),
                Some(head(2, 9)),
                Witness::Station,
            ),
            (
                Some(head(4, 1)),
                Some(4),
                Some(head(2, 9)),
                Witness::Station,
            ),
        ];
        for (local, station, guard, expected) in rows {
            assert_eq!(
                witness(local, station, guard),
                expected,
                "local {local:?}, station {station:?}, guard {guard:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_named_pipe_is_not_opened_to_check_it() {
        let dir = tempfile::tempdir().unwrap();
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        assert!(made.unwrap().success());
        let (done, checked) = std::sync::mpsc::channel();

        std::thread::spawn(move || done.send(check_writable(&pipe).is_ok()));

        let waited = std::time::Duration::from_secs(5);
        assert_eq!(checked.recv_timeout(waited), Ok(true));
    }

    #[test]
    fn transport_nonce_is_floored_at_the_clock() {
        // A fresh or restored counter jumps to the clock, above any mark a
        // previous pairing of this member could have left on the station.
        assert_eq!(
            transport_nonce_after(0, 1_760_400_000_000),
            1_760_400_000_000
        );
        // Within one millisecond, or with a clock behind, it still increases.
        assert_eq!(
            transport_nonce_after(1_760_400_000_000, 1_760_400_000_000),
            1_760_400_000_001
        );
        assert_eq!(transport_nonce_after(9_000, 5), 9_001);
        assert_eq!(transport_nonce_after(u64::MAX, 5), u64::MAX);
    }

    #[test]
    fn expiry_carrier_defaults() {
        let now = 1_000_000;
        assert_eq!(
            resolve_expiry(now, Carrier::Fast, None, None),
            now + PROPOSAL_TTL_SECS
        );
        assert_eq!(
            resolve_expiry(now, Carrier::Slow, None, None),
            now + rrn_ledger::credit::DEFAULT_CERT_DELIVERY_GRACE_SECS
        );
    }

    #[test]
    fn explicit_override_replaces_the_carrier_default() {
        let now = 1_000_000;
        assert_eq!(resolve_expiry(now, Carrier::Fast, Some(60), None), now + 60);
        // …but the cert floor still wins over a too-short override, so a
        // cert-backed spend never expires before its certificate.
        let cert_exp = now + 500_000;
        assert_eq!(
            resolve_expiry(now, Carrier::Fast, Some(60), Some(cert_exp)),
            cert_exp,
            "the cert floor must not be undercut by --expires-in"
        );
    }

    #[test]
    fn cert_floor_only_raises_never_lowers() {
        let now = 1_000_000;
        // A generous carrier default already past the cert expiry stays as-is.
        let cert_exp = now + 10;
        assert_eq!(
            resolve_expiry(now, Carrier::Slow, None, Some(cert_exp)),
            now + rrn_ledger::credit::DEFAULT_CERT_DELIVERY_GRACE_SECS
        );
    }

    #[test]
    fn guard_rejects_a_station_data_dir() {
        let dir = tempfile::tempdir().unwrap();
        // A directory carrying any station-layout file is refused.
        std::fs::write(dir.path().join(DB_FILE), b"x").unwrap();
        let err = guard_home(dir.path()).unwrap_err().to_string();
        assert!(err.contains("station data directory"), "{err}");
    }

    #[test]
    fn guard_rejects_an_uninitialized_home() {
        let dir = tempfile::tempdir().unwrap();
        let err = guard_home(dir.path()).unwrap_err().to_string();
        assert!(err.contains("no member wallet"), "{err}");
    }
}
