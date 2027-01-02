//! Dispute resolution: a standing-weighted sortition jury over the ledger's
//! frozen `Disputed` state (ADR-0014).
//!
//! [`rrn-ledger`](rrn_ledger) laid the rail — a confirmed transaction a party
//! contests enters a real `Disputed` state and freezes, and the ledger exposes
//! the two primitives that close it: settle it (dispute rejected or lapsed) or
//! void it (dispute upheld). This crate is the machine that decides *which*, and
//! it decides by **sortition**: members are called in a deterministic,
//! standing-weighted order, the first [`PANEL_SIZE`] rulings from those called
//! are the jury, majority rules, inside a bounded window that fails open
//! (ADR-0043).
//!
//! # Everything derives from the log
//!
//! Nothing here is stored as mutable state. The eligible pool, the calling
//! order, who has been called, the tally, and the outcome are all *recomputed*
//! from the log on demand, exactly like a `LedgerSnapshot` or a governance tally.
//! The only new record a dispute writes is a juror's signed [`JurorVerdict`]; a
//! juror is called by derivation, not appointed, so whoever holds the station's
//! database recomputes the identical jury.
//!
//! # The pieces
//!
//! - [`sortition`] — the seed, the eligible pool (the electorate and the
//!   founders, minus the parties, in three groups), and the deterministic weighted
//!   draw.
//! - [`verdict`] — the signed juror verdict record and its replay.
//! - [`panel`] — calling the jury, calling one more for each juror whose time
//!   runs out, and tallying a majority.
//! - [`resolution`] — appending a verdict (gated on having been called) and the
//!   [`resolve`](resolution::resolve) sweep that enacts a terminal outcome, or
//!   lets an unresolved dispute lapse to the confirmed status quo.
//!
//! [`case`] says who has a part in a case, and so may see it (ADR-0044), and
//! [`docket`] what each case asks of a member and by when (ADR-0048).
//!
//! The optional escalation/appeal path (ADR-0014 §5) layers on top: when the jury
//! cannot seat a panel, or a party contests its ruling, [`escalation`] puts the
//! question to the whole established-member electorate for a bounded vote that
//! changes nothing unless enough vote against what stands (ADR-0045).
//!
//! # Time is the admission clock
//!
//! Every window, call, tally, and ruling time on these paths reads the **admission
//! time** of the record it concerns — the log entry's `created_at`, stamped by the
//! station when it appends the record (ADR-0022 §1, §5). A juror's or voter's signed
//! `cast_at` and a party's signed `opened_at` are testimony: kept on the record and
//! never fed into window arithmetic. A `cast_at` or `opened_at` is refused only when
//! dated into the future beyond the clock-skew tolerance (ADR-0022 §3). The write
//! gates and replay read the same value, so a record a gate admits counts
//! identically on replay. Rulings are ordered by log position, never by a time
//! inside a record.

#![forbid(unsafe_code)]

pub mod case;
pub mod docket;
pub mod equivocation;
pub mod escalation;
pub mod kept;
pub mod panel;
pub mod resolution;
pub mod sortition;
pub mod verdict;

pub use rrn_ledger::dispute::DEFAULT_DISPUTE_WINDOW_SECONDS;

use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::escalation::EscalationReason;

/// The number of rulings that make a jury: three, so a single bad or bought juror
/// is outvoted and a clean 2–1 still terminates (ADR-0014 §3).
pub const PANEL_SIZE: usize = 3;

/// How long after being called a juror has to rule before one more member is
/// called as well (ADR-0043 §4). The late juror may still rule.
pub const DEFAULT_JUROR_RESPONSE_SECONDS: i64 = 3 * 24 * 3600;

/// How long the jury waits for the other party's answer before it starts without
/// it (ADR-0043 §3).
pub const DEFAULT_ANSWER_SECONDS: i64 = 2 * 24 * 3600;

/// How long a jury ruling's enactment is held so a party may appeal it to the
/// electorate (ADR-0014 §5), in full whenever the ruling came (ADR-0045). A
/// dispute nobody appeals waits this out, then enacts.
pub const DEFAULT_APPEAL_WINDOW_SECONDS: i64 = 2 * 24 * 3600;

/// How long an escalation vote runs, in full whenever it was opened (ADR-0045).
pub const DEFAULT_ESCALATION_WINDOW_SECONDS: i64 = 5 * 24 * 3600;

/// Tunable dispute-resolution parameters. Fixed for uniform Phase-1 behavior
/// (ADR-0014 says panel size and windows are not governance-tunable yet); a
/// demo/test collapses the windows so a resolution fires promptly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DisputeParams {
    /// How long the jury has. Past it, a dispute with no ruling and no vote
    /// open lapses and the transaction settles as confirmed. An appeal and a
    /// vote run their own windows in full, past it if need be (ADR-0045).
    pub window_seconds: i64,
    /// How long after being called a juror has before one more is called.
    pub juror_response_seconds: i64,
    /// How long after a dispute the jury starts if the other party has not
    /// answered.
    pub answer_seconds: i64,
    /// The number of rulings that make a jury.
    pub panel_size: usize,
    /// How long a jury ruling's enactment is held so a party may appeal it. Zero
    /// enacts a ruling immediately (the single-round test/demo behaviour).
    pub appeal_window_seconds: i64,
    /// How long an escalation vote runs.
    pub escalation_window_seconds: i64,
}

impl Default for DisputeParams {
    fn default() -> Self {
        Self {
            window_seconds: DEFAULT_DISPUTE_WINDOW_SECONDS,
            juror_response_seconds: DEFAULT_JUROR_RESPONSE_SECONDS,
            answer_seconds: DEFAULT_ANSWER_SECONDS,
            panel_size: PANEL_SIZE,
            appeal_window_seconds: DEFAULT_APPEAL_WINDOW_SECONDS,
            escalation_window_seconds: DEFAULT_ESCALATION_WINDOW_SECONDS,
        }
    }
}

impl DisputeParams {
    /// A config whose juror deadline equals its overall window `secs`, panel size is
    /// the default, and answer and appeal windows are zero — the test/demo knob
    /// for a single-round jury with no reserves and no delay.
    pub fn uniform(secs: i64) -> Self {
        Self {
            window_seconds: secs,
            juror_response_seconds: secs,
            answer_seconds: 0,
            panel_size: PANEL_SIZE,
            appeal_window_seconds: 0,
            escalation_window_seconds: secs,
        }
    }
}

/// Errors from the dispute layer.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// The underlying storage/log failed.
    #[error("storage: {0}")]
    Storage(#[from] rrn_storage::Error),
    /// A ledger operation failed (deriving state, upholding, or settling).
    #[error("ledger: {0}")]
    Ledger(#[from] rrn_ledger::Error),
    /// A reputation query failed (scoring the eligible pool or a juror's weight).
    #[error("reputation: {0}")]
    Reputation(#[from] rrn_reputation::Error),
    /// The referenced transaction is not in the `Disputed` state, so there is no
    /// live dispute to seat a jury for or resolve.
    #[error("transaction is not in the Disputed state")]
    NotDisputed,
    /// A `Disputed` transaction is missing its dispute admission-clock reading
    /// (ADR-0022) — a corrupt or partially-replayed log. The draw and resolution
    /// window key on the admitted time and refuse to fall back to the party's
    /// signed `opened_at`.
    #[error("disputed transaction is missing its admission-clock reading")]
    MissingAdmission,
    /// A verdict's signature did not verify, or its signer is not the juror it
    /// names.
    #[error("verdict signature is invalid or does not match the named juror")]
    BadVerdict,
    /// The juror cannot rule as of the verdict's or ballot's admission — not
    /// called, or the jury already has its rulings — or an equivocation ballot
    /// names a round that does not exist.
    #[error("juror does not hold a live seat on the panel")]
    NotSeated,
    /// The record was admitted outside the window for what it does: a verdict
    /// after its dispute's window, an escalation after the appeal or dispute
    /// window, an escalation ballot after the vote closed, or an equivocation
    /// ballot at or after its round closed.
    #[error("the window for this action has closed")]
    WindowClosed,
    /// The record's signed time is later than the station allows.
    #[error("record is dated ahead of the station's clock; check this device's date and time")]
    FutureDated,
    /// The juror has already cast a verdict on this dispute; a verdict is final.
    #[error("juror has already voted on this dispute")]
    AlreadyVoted,
    /// An escalation record's signature did not verify, or its signer is not the
    /// named initiator.
    #[error("escalation signature is invalid or does not match the named initiator")]
    BadEscalation,
    /// The escalation's initiator is not a party to the disputed transaction.
    #[error("only a party to the dispute may escalate it")]
    NotAParty,
    /// An escalation ballot's signature did not verify, or its signer is not the
    /// named voter.
    #[error("escalation ballot signature is invalid or does not match the named voter")]
    BadBallot,
    /// The escalation's reason does not match the dispute's state — an appeal with
    /// no jury ruling, or a cannot-seat escalation when the pool can in fact seat
    /// a panel.
    #[error("the dispute cannot be escalated for the stated reason right now")]
    NotEscalatable,
    /// The member appealing a ruling is the side it went for (ADR-0045).
    #[error("the jury ruled your way, so only the other side may appeal")]
    RuledForYou,
    /// Too few can vote for a vote to change anything, so none is opened
    /// (ADR-0045).
    #[error("{}", too_few_voters(*.asked))]
    TooFewVoters {
        /// Which vote was asked for.
        asked: EscalationReason,
    },
    /// The dispute has already been escalated; a dispute escalates at most once.
    #[error("this dispute has already been escalated")]
    AlreadyEscalated,
    /// An escalation ballot's voter is a party to the disputed transaction.
    #[error("a party to the dispute may not vote on its escalation")]
    PartyCannotVote,
    /// An escalation ballot's voter is not in the electorate as of the
    /// escalation's admission.
    #[error("voter was not an established member when the dispute was escalated")]
    VoterNotEstablished,
    /// There is no open escalation on this dispute to vote in.
    #[error("this dispute has not been escalated")]
    NotEscalated,
    /// No equivocation case matches the record id a ballot or re-seat names — the
    /// log carries no verified [`EquivocationRecord`](rrn_ledger::escrow::EquivocationRecord)
    /// with that content address.
    #[error("no equivocation case matches the named record")]
    NoEquivocationCase,
    /// An equivocation ballot's signature did not verify, or its signer is not the
    /// named juror.
    #[error("equivocation ballot signature is invalid or does not match the named juror")]
    BadEquivocationBallot,
    /// An equivocation re-seat request's signature did not verify, or its signer is
    /// not the named requester.
    #[error("re-seat request signature is invalid or does not match the named requester")]
    BadReseat,
    /// An equivocation case cannot be re-seated for the stated round right now — the
    /// case is not in a `Lapsed` state, or the round does not follow the current
    /// one.
    #[error("this equivocation case cannot be re-seated right now")]
    NotReseatable,
    /// The member asking to re-seat an equivocation case is its subject.
    #[error("the subject of a case cannot re-seat it")]
    SubjectCannotReseat,
    /// The member asking to re-seat an equivocation case is not an established
    /// member.
    #[error("the requester is not an established member")]
    RequesterNotEstablished,
}

fn too_few_voters(asked: EscalationReason) -> &'static str {
    match asked {
        EscalationReason::CannotSeat => {
            "too few members can vote to change anything yet; ask again later, before the \
             dispute's window closes"
        }
        EscalationReason::Appeal => {
            "there is no appeal to make: fewer than two members can vote on it, and one vote \
             can change nothing"
        }
    }
}

/// Convenience alias for dispute results.
pub type Result<T> = std::result::Result<T, Error>;

/// The admission time a record appended at `now` will be stamped with: `now`,
/// clamped up to the log tail's `created_at` — exactly the monotone clamp
/// [`AppendLog::append`] applies (ADR-0022 §6). Every write gate in this crate judges
/// windows and seats at this value, so a gate and a later replay of the admitted
/// record read the same instant even after the station's clock steps backwards.
pub(crate) fn admission_instant(db: &Database, now: i64) -> Result<i64> {
    Ok(AppendLog::new(db)
        .tail()?
        .map_or(now, |t| now.max(t.created_at)))
}

rrn_reason::reasons! {
    Error = "dispute";
    coded {
        NotDisputed => "not_disputed",
        NotSeated => "not_seated",
        WindowClosed => "window_closed",
        AlreadyVoted => "already_voted",
        NotEscalatable => "not_escalatable",
        AlreadyEscalated => "already_escalated",
        RuledForYou => "ruled_for_you",
        TooFewVoters => "too_few_voters",
        VoterNotEstablished => "voter_not_established",
        NotReseatable => "not_reseatable",
        SubjectCannotReseat => "subject_cannot_reseat",
        RequesterNotEstablished => "requester_not_established",
    }
    wraps { Ledger }
    internal { Storage, Reputation, MissingAdmission }
    unassigned {
        BadVerdict, FutureDated, BadEscalation, NotAParty, BadBallot, PartyCannotVote,
        NotEscalated, NoEquivocationCase, BadEquivocationBallot, BadReseat,
    }
}
