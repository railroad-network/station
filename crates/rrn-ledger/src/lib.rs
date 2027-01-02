//! Ledger and transaction engine for Railroad Network.
//!
//! This crate is the load-bearing core of Phase 0: it turns two signatures (a
//! sender's and a receiver's) plus the passage of time into a balance change,
//! recorded immutably. The pieces:
//!
//! - [`transaction`] — the canonical, content-addressed [`transaction::TransactionProposal`]
//!   and [`transaction::TransactionConfirmation`] records, each signed via
//!   [`rrn_crypto::signed::SignedPayload`].
//! - [`state`] — the [`state::TransactionState`] lifecycle
//!   (`Proposed → Confirmed → Settled` / `Cancelled`) and the rules for which
//!   transitions are legal. State is *derived from the log*, never the reverse.
//! - [`cache`] — the [`cache::LedgerCache`], which keeps that derived state
//!   between reads and folds only the entries appended since.
//! - [`settlement`] — the [`settlement::Settler`], which sweeps confirmed
//!   transactions whose settlement window has elapsed and moves the Commons,
//!   plus [`settlement::BalanceView`] for reading log-derived balances.
//! - [`engine`] — the [`engine::Engine`] front door: submit a proposal, submit a
//!   confirmation, cancel, or query state, with nonce + timestamp replay
//!   protection.
//! - [`tier`] — the oracle tier ladder (Overview §4.3): a pure function from a
//!   transaction's amount to the scrutiny it needs (Tier 1 settlement-window
//!   only vs. Tier 2 reputation stake + dispute window), plus the opt-up rules.
//! - [`contract`] — the [`contract::ContractCharge`], a second station-signed
//!   balance record: the per-period direct debit a recurring service contract
//!   executes, a sibling of the settlement record.
//! - [`credit`] — the debt floor (ADR-0018): the engine refuses a debit whose
//!   signer would be committed below a bounded negative balance, counting both
//!   the settled balance and every pending debit they have already signed.
//! - [`escrow`] — headroom certificates (ADR-0021): station-signed, expiring,
//!   amount-capped instruments a member reserves *before* going offline. An
//!   outstanding certificate's remaining cap counts against its member's
//!   committed position exactly like a pending debit, so a cert-backed spend can
//!   later be admitted under partition without a fresh floor check.
//! - [`offline_spend`] — the receiver's offline verdict on a cert-backed spend
//!   (ADR-0021 §3), the one verifier the mobile FFI and the CLI share.
//! - [`enrollment`] — who may go into debt (ADR-0038): the station-signed
//!   enrollment record the writer appends at an in-person ceremony. Only an
//!   enrolled identity runs the configured debt floor; any other key is held at
//!   zero, so it can spend only what it holds.
//!
//! # The log is the source of truth
//!
//! Every lifecycle transition appends a signed entry to
//! [`rrn_storage::log`]'s append-only, hash-chained log. The current
//! [`state::TransactionState`] of any transaction is *derived* by replaying
//! those entries (see [`state::LedgerSnapshot`]), and so is every balance —
//! folded from the station-signed settlement and contract-charge records, never
//! stored ([`state::LedgerSnapshot::balance_of`], ADR-0018).
//!
//! # Who signs a settlement
//!
//! A proposal is signed by the sender and a confirmation by the receiver — but
//! settlement is *automatic* after the window elapses, so no transacting party
//! is present to sign it. The local **station** (the running software, which
//! owns a keypair) signs settlement and cancellation records with its own key.
//! This is why [`engine::Engine`] and [`settlement::Settler`] are constructed
//! with a station [`rrn_crypto::keypair::Keypair`], which the task spec's
//! sketches omitted (they predate the realization that the log only accepts
//! *signed* entries). See ADR-0005.
//!
//! # Time is injected
//!
//! No ledger code reads the system clock. Every operation that depends on "now"
//! takes `now: i64` (Unix seconds) as a parameter, so tests fast-forward across
//! settlement windows without sleeping.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod cache;
pub mod contract;
pub mod credit;
pub mod dispute;
pub mod engine;
pub mod enrollment;
pub mod equivocation_proof;
pub mod escrow;
pub mod offline_spend;
pub mod removal;
pub mod settlement;
pub mod state;
pub mod tier;
pub mod transaction;

/// Errors from the ledger and transaction engine.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// An error from the underlying storage layer (database, log).
    #[error("storage: {0}")]
    Storage(#[from] rrn_storage::Error),
    /// A presented signature did not verify against its claimed signer.
    #[error("signature verification failed")]
    BadSignature,
    /// A proposal's signer is not the sender it names — only the sender may
    /// propose a transaction that debits the sender.
    #[error("proposal signer does not match the named sender")]
    SenderMismatch,
    /// A proposal names its sender as its receiver (ADR-0038 §7). A payment to
    /// oneself moves nothing and has no economic meaning, so it is refused at
    /// the front door rather than admitted and left unscored.
    #[error("a payment to yourself is not a transaction")]
    SelfPayment,
    /// A confirmation was not signed by, or does not name, the proposal's
    /// receiver — only the receiver may confirm.
    #[error("confirmer does not match the proposal's receiver")]
    ConfirmerMismatch,
    /// A proposal with this id is already in the log; replaying it is rejected.
    #[error("duplicate proposal (already in the log)")]
    DuplicateProposal,
    /// The proposal's nonce is out of order for its sender (a gap or a
    /// duplicate) — either a bug or a replay/reorder attack.
    #[error("bad nonce for sender: expected {expected}, got {got}")]
    BadNonce {
        /// The next nonce the sender was expected to use.
        expected: u64,
        /// The nonce actually presented.
        got: u64,
    },
    /// The proposal's `proposed_at` — or a confirmation's `confirmed_at` — is
    /// too far in the future to be plausible, even allowing for clock skew. Under
    /// the admission clock (ADR-0022 §3) future-dating is the *only* freshness
    /// bound that survives: a record from the future is a forgery or a broken
    /// clock, but an arbitrarily *old* one is legal — old means carried.
    #[error("record is dated too far in the future (beyond clock-skew tolerance)")]
    FutureDated,
    /// The proposal (or confirmation) is past its `expires_at`, allowing for
    /// clock skew. Judged by the admission clock alone (ADR-0022 §4).
    #[error("proposal has expired")]
    Expired,
    /// A party-asserted timestamp is internally inconsistent with the record it
    /// belongs to: a confirmation's `confirmed_at` claims to predate its own
    /// proposal's `proposed_at` (beyond clock-skew tolerance). Under the
    /// admission clock old timestamps are legal — old means carried — but a
    /// confirmation cannot have happened before the proposal it confirms
    /// (ADR-0022 §3). Supersedes the ADR-0019 staleness refusal.
    #[error(
        "confirmation timestamp {confirmed_at} predates its proposal's \
         proposed_at {proposed_at} (beyond clock-skew tolerance)"
    )]
    InconsistentTimestamp {
        /// The confirmation's claimed `confirmed_at`.
        confirmed_at: i64,
        /// The proposal's `proposed_at`, which the confirmation cannot precede.
        proposed_at: i64,
    },
    /// The proposal's window is degenerate: `proposed_at` is after `expires_at`.
    #[error("proposal window is invalid: proposed_at is after expires_at")]
    InvalidWindow,
    /// The transaction's amount (or opt-up) puts it at an oracle tier Phase 1
    /// cannot service — Tier 3+ needs artifact evidence, community witnesses, or
    /// cross-community validation, none of which exist yet. Rejected rather than
    /// serviced at a lower tier, so a large transaction is never quietly stripped
    /// of the scrutiny its value demands (Overview §4.3; see [`tier`]).
    #[error("oracle tier {tier} is not supported in Phase 1 (max {max}); transaction too large")]
    TierNotSupported {
        /// The effective tier the transaction required.
        tier: u8,
        /// The highest tier Phase 1 can service ([`tier::MAX_PHASE1_TIER`]).
        max: u8,
    },
    /// Signing this debit would take the member's projected balance — settled
    /// balance minus every pending debit they have already signed — below the
    /// community's debt floor. Mutual credit runs on negative balances, but not
    /// unbounded ones: the floor caps what a member can owe the community when
    /// they stop participating (ADR-0018; see [`credit`]).
    #[error(
        "debt floor exceeded: this debit would take the projected balance to \
         {projected_centi} centicommons, below the floor of {floor_centi}"
    )]
    DebtFloorExceeded {
        /// The configured floor, in centicommons (≤ 0).
        floor_centi: i64,
        /// The balance the member would be committed to if this debit were
        /// accepted, in centicommons.
        projected_centi: i64,
    },
    /// The debtor is not enrolled in this community (ADR-0038 §4), so its floor
    /// is zero: it may spend only what it holds, and this debit would take its
    /// projected balance below that. Like [`Error::DebtFloorExceeded`] it
    /// depends on state — the same record can be admitted after an inflow or
    /// after enrollment.
    #[error(
        "not enrolled in this community: you can spend only what you hold (this would \
         leave {projected_centi} centicommons)"
    )]
    NotEnrolled {
        /// The balance the key would be committed to if this debit were
        /// accepted, in centicommons.
        projected_centi: i64,
    },
    /// No transaction with the given id exists in the log.
    #[error("transaction not found")]
    UnknownTransaction,
    /// The sender of a payment tried to end it. Only its receiver can
    /// (ADR-0057).
    #[error("a payment cannot be taken back; its receiver can say no to it, or it expires")]
    PaymentNotTakenBack,
    /// The transaction is already `Confirmed`, so it cannot be confirmed again or
    /// cancelled.
    #[error("transaction has already been confirmed")]
    AlreadyConfirmed,
    /// The transaction is `Settled`, `Cancelled` or `Disputed`, so it can no
    /// longer be confirmed or cancelled.
    #[error("transaction is no longer open: it was settled, cancelled or disputed")]
    NoLongerOpen,
    /// The transaction is not in `Confirmed` state, so it cannot be settled.
    #[error("transaction is not in the Confirmed state")]
    NotConfirmed,
    /// The transaction is not in `Disputed` state, so a dispute resolution
    /// cannot be applied to it.
    #[error("transaction is not in the Disputed state")]
    NotDisputed,
    /// The dispute raiser is neither the sender nor the receiver of the disputed
    /// transaction; only a party may contest it.
    #[error("dispute raiser is not a party to the transaction")]
    NotAParty,
    /// The dispute was opened outside the transaction's settlement window — too
    /// early (before it confirmed) or too late (after it should have settled).
    #[error("dispute opened outside the transaction's settlement window")]
    DisputeWindowClosed,
    /// The dispute's free-text reason (or a response's statement) exceeds
    /// [`MAX_DISPUTE_REASON_BYTES`](dispute::MAX_DISPUTE_REASON_BYTES).
    #[error("dispute reason exceeds the maximum length")]
    DisputeReasonTooLong,
    /// The responder has already filed a response to this dispute; a party may
    /// respond at most once (bounds log growth from a frozen transaction).
    #[error("this party has already responded to the dispute")]
    AlreadyResponded,
    /// A certificate request or return was not signed by, or does not name, the
    /// member it debits headroom for — only that member may request or return
    /// their own certificate (ADR-0021).
    #[error("certificate signer does not match the named member")]
    MemberMismatch,
    /// A certificate request's `cap_centi` is out of range: it must be strictly
    /// positive and no larger than the configured `cert_max_cap_centi`
    /// (ADR-0021 §1).
    #[error("certificate cap {cap_centi} is invalid (must be 1..={max_centi} centicommons)")]
    InvalidCertificateCap {
        /// The cap the request asked for.
        cap_centi: i64,
        /// The configured maximum ([`credit::CreditConfig::cert_max_cap_centi`]).
        max_centi: i64,
    },
    /// The member already holds the maximum number of certificates that still
    /// reserve headroom ([`credit::CreditConfig::cert_max_outstanding`]),
    /// returned or not; one must be spent out, returned with a declaration that
    /// releases it, or reach its admissibility boundary before another is issued
    /// (ADR-0021 §1).
    #[error("too many outstanding certificates: {reserving} held, max {max}")]
    TooManyCertificates {
        /// How many of the member's certificates still reserve headroom.
        reserving: u32,
        /// The configured ceiling.
        max: u32,
    },
    /// The signing member holds no headroom certificate with the given id: none
    /// exists, or it is another member's.
    #[error("certificate not found")]
    UnknownCertificate,
    /// The certificate is not `Outstanding` (already returned), so it cannot be
    /// returned again — returning is idempotent (ADR-0021 §2).
    #[error("certificate is not outstanding (already returned)")]
    CertificateNotOutstanding,
    /// A proposal names a certificate but is not a spend the certificate can back:
    /// its amount is not strictly positive. A cert-backed record must debit its
    /// signer (the certificate holder must be the debtor) — a payment request
    /// (a `<= 0` amount, which would debit the *receiver*) cannot ride an escrow
    /// (ADR-0021 §3–§4).
    #[error("certificate misuse: a cert-backed proposal must be a positive-amount spend")]
    CertificateMisuse,
    /// A cert-backed proposal arrived after the certificate's spend-admissibility
    /// boundary — its validity plus the DTN delivery grace and clock skew
    /// ([`escrow::spend_admissible_until`](crate::escrow::spend_admissible_until)),
    /// judged by the admission clock (ADR-0021 §4, ADR-0022). Past it the
    /// certificate's reservation has already released, so the spend can never be
    /// honored.
    #[error("certificate has expired (past its spend-admissibility boundary)")]
    CertificateExpired,
    /// A cert-backed spend would push the certificate's cumulative admitted spend
    /// past its cap (ADR-0021 §5). The excess spend is refused; the conjunction of
    /// the admitted spends and this refused one is a self-contained proof of
    /// equivocation that ingest assembles — so this error carries the
    /// three amounts *structurally* (never string-matched) for that evidence.
    #[error(
        "certificate overspent: cap {cap_centi}, already consumed {consumed_centi}, \
         this spend of {attempted_centi} exceeds the remaining allowance"
    )]
    CertificateOverspent {
        /// The certificate's reserved cap, in centicommons.
        cap_centi: i64,
        /// Cumulative admitted cert-backed spend before this one, in centicommons.
        consumed_centi: i64,
        /// The amount this refused spend attempted, in centicommons.
        attempted_centi: i64,
    },
    /// A cert-backed spend against a returned certificate would push its
    /// cumulative admitted spend past the amount the return declared, while
    /// staying within the cap (ADR-0040 §3). The return and the spends are
    /// member-signed, so ingest records the conflict as `cert-return`
    /// equivocation.
    #[error(
        "certificate returned: declared {declared_centi} spent, already consumed \
         {consumed_centi}, this spend of {attempted_centi} exceeds the declaration"
    )]
    CertificateReturnExceeded {
        /// The amount the admitted return declared spent, in centicommons.
        declared_centi: i64,
        /// Cumulative admitted cert-backed spend before this one, in centicommons.
        consumed_centi: i64,
        /// The amount this refused spend attempted, in centicommons.
        attempted_centi: i64,
    },
    /// A certificate return declares less than was already admitted against the
    /// certificate, or more than its cap (ADR-0040 §1).
    #[error(
        "return declaration invalid: declared {declared_centi}, consumed \
         {consumed_centi}, cap {cap_centi}"
    )]
    ReturnDeclarationInvalid {
        /// The declared amount (the cap when the return omitted it).
        declared_centi: i64,
        /// Cumulative admitted cert-backed spend, in centicommons.
        consumed_centi: i64,
        /// The certificate's cap, in centicommons.
        cap_centi: i64,
    },
    /// A proposal's `memo` exceeds [`transaction::MAX_MEMO_BYTES`]. Bounded at the
    /// front door so an admitted cert-backed spend is always small enough to embed
    /// verbatim as equivocation evidence (well under
    /// [`escrow::MAX_EVIDENCE_ITEM_BYTES`]) — ADR-0021 §5.
    #[error("proposal memo exceeds the maximum length ({max} bytes)")]
    MemoTooLong {
        /// The configured maximum ([`transaction::MAX_MEMO_BYTES`]).
        max: usize,
    },
    /// A cert-backed spend was refused because the certificate has already
    /// admitted the maximum number of cert-backed spends
    /// ([`escrow::MAX_CERT_BACKED_SPENDS`]). The cap keeps every cumulative
    /// overspend or declaration breach provable within
    /// [`escrow::MAX_EVIDENCE_ITEMS`] evidence items (slots reserved for the
    /// refused spend and a return) — ADR-0021 §5, ADR-0040 §4. The spend is
    /// refused; it is not itself an equivocation (there is no second commitment).
    #[error("certificate has reached its cert-backed spend limit ({max} admitted spends)")]
    CertBackedSpendLimit {
        /// The per-certificate admitted-spend ceiling.
        max: usize,
    },
    /// A certificate request was refused because the member has a verified,
    /// un-overturned equivocation on the log: they double-committed offline credit,
    /// so they get no fresh offline credit until a jury overturns it — a derived
    /// eligibility gate in the spirit of the Tier-2 stake (ADR-0025 §7, ADR-0011).
    #[error("member is disqualified from issuing certificates by an un-overturned equivocation")]
    EquivocationBlocked,
    /// A derived [`state::TransactionState`] failed its internal integrity check
    /// (e.g. an embedded signature did not verify).
    #[error("invalid transaction state: {0}")]
    Invalid(String),
}

/// Convenience alias for ledger results.
pub type Result<T> = std::result::Result<T, Error>;

rrn_reason::reasons! {
    Error = "ledger";
    coded {
        BadNonce { expected, got } => "bad_nonce",
        Expired => "expired",
        TierNotSupported { tier, max } => "tier_not_supported",
        DebtFloorExceeded { floor_centi, projected_centi } => "debt_floor_exceeded",
        NotEnrolled { projected_centi } => "not_enrolled",
        AlreadyConfirmed => "already_confirmed",
        NoLongerOpen => "no_longer_open",
        PaymentNotTakenBack => "payment_not_taken_back",
        NotConfirmed => "not_confirmed",
        NotDisputed => "not_disputed",
        DisputeWindowClosed => "dispute_window_closed",
        DisputeReasonTooLong => "dispute_reason_too_long",
        AlreadyResponded => "already_responded",
        InvalidCertificateCap { cap_centi, max_centi } => "invalid_certificate_cap",
        TooManyCertificates { reserving, max } => "too_many_certificates",
    }
    internal { Storage, Invalid }
    unassigned {
        BadSignature, SenderMismatch, SelfPayment, ConfirmerMismatch, DuplicateProposal,
        FutureDated, InconsistentTimestamp, InvalidWindow, UnknownTransaction, NotAParty,
        MemberMismatch, UnknownCertificate, CertificateNotOutstanding, CertificateMisuse,
        CertificateExpired, CertificateOverspent,
        CertificateReturnExceeded, ReturnDeclarationInvalid, MemoTooLong, CertBackedSpendLimit,
        EquivocationBlocked,
    }
}
