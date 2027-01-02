//! What the station takes from a member: how large one record may be, and the
//! write allowance that bounds new storage (ADR-0054).
//!
//! These are admission rules. Replay never applies them, so a record already on
//! a log keeps every effect it had.

use std::collections::HashMap;

use rrn_identity::address::Address;

/// The largest record, in canonical bytes, a member may submit over the sealed
/// channel or in a bundle.
pub const MAX_MEMBER_RECORD_BYTES: usize = 128 * 1024;

/// The default [`WriteLimits::burst_bytes`].
pub const DEFAULT_WRITE_BURST_BYTES: u64 = 4 * 1024 * 1024;

/// The default [`WriteLimits::bytes_per_day`].
pub const DEFAULT_WRITE_BYTES_PER_DAY: u64 = 1024 * 1024;

/// Charged for a record on top of the bytes stored for it: the rows and hashes
/// kept beside them, and the work of judging it.
pub(crate) const RECORD_OVERHEAD_BYTES: u64 = 512;

const SECS_PER_DAY: i128 = 86_400;

/// The two settings of a member's write allowance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteLimits {
    /// The full allowance, in bytes.
    pub burst_bytes: u64,
    /// Bytes of allowance regained in a day.
    pub bytes_per_day: u64,
}

impl Default for WriteLimits {
    fn default() -> Self {
        WriteLimits {
            burst_bytes: DEFAULT_WRITE_BURST_BYTES,
            bytes_per_day: DEFAULT_WRITE_BYTES_PER_DAY,
        }
    }
}

/// Every kind of record a member can hand the station. Both the sealed channel
/// and bundles are routed through it, so a new kind cannot be served before
/// [`taken_over_allowance`](Self::taken_over_allowance) says whether it waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MemberRecord {
    Payment,
    Confirmation,
    ProposalClose,
    Dispute,
    DisputeResponse,
    Verdict,
    Escalation,
    EscalationBallot,
    EquivocationBallot,
    EquivocationReseat,
    CertificateRequest,
    CertificateReturn,
    Vouch,
    Listing,
    ListingUpdate,
    ListingClose,
    Inquiry,
    InquiryMessage,
    InquiryClose,
    ServiceContract,
    ContractTermination,
    GovernanceProposal,
    GovernanceCosign,
    GovernanceVote,
    CharterSignature,
    EmergencyDeclaration,
    EmergencyCosign,
    EmergencyLapse,
    SmsBinding,
    TransportBinding,
}

impl MemberRecord {
    /// Whether a member whose allowance is used up may still hand this in.
    ///
    /// `true` is for a record with a deadline whose number something else
    /// bounds; ADR-0054 tables what. It is still charged for.
    pub(crate) fn taken_over_allowance(self, names_certificate: impl FnOnce() -> bool) -> bool {
        match self {
            Self::Confirmation
            | Self::ProposalClose
            | Self::Dispute
            | Self::DisputeResponse
            | Self::Verdict
            | Self::Escalation
            | Self::EscalationBallot
            | Self::EquivocationBallot
            | Self::EquivocationReseat
            | Self::CertificateReturn
            | Self::InquiryClose
            | Self::ServiceContract
            | Self::ContractTermination
            | Self::GovernanceCosign
            | Self::GovernanceVote
            | Self::CharterSignature
            | Self::EmergencyCosign
            | Self::EmergencyLapse => true,
            Self::Payment => names_certificate(),
            Self::CertificateRequest
            | Self::Vouch
            | Self::Listing
            | Self::ListingUpdate
            | Self::ListingClose
            | Self::Inquiry
            | Self::InquiryMessage
            | Self::GovernanceProposal
            | Self::EmergencyDeclaration
            | Self::SmsBinding
            | Self::TransportBinding => false,
        }
    }
}

/// Who a write is charged to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Account {
    Member(Address),
    /// Every key that is neither paired nor enrolled, together: a fresh key
    /// costs nothing, so each cannot have an allowance of its own.
    Strangers,
}

/// Held in memory: after a restart every account is full.
#[derive(Debug, Default)]
pub(crate) struct WriteAllowance {
    limits: WriteLimits,
    accounts: HashMap<Account, Left>,
}

#[derive(Debug)]
struct Left {
    /// Bytes times seconds in a day, so that a refill loses nothing to
    /// rounding.
    byte_seconds: i128,
    at: i64,
    /// When running out was last reported.
    told: Option<i64>,
}

impl WriteAllowance {
    pub(crate) fn new(limits: WriteLimits) -> Self {
        WriteAllowance {
            limits,
            accounts: HashMap::new(),
        }
    }

    fn left(&mut self, account: Account, now: i64) -> &mut Left {
        let full = i128::from(self.limits.burst_bytes) * SECS_PER_DAY;
        let per_day = i128::from(self.limits.bytes_per_day);
        let left = self.accounts.entry(account).or_insert(Left {
            byte_seconds: full,
            at: now,
            told: None,
        });
        // A clock that stepped back refills from where it now stands.
        let elapsed = i128::from(now.saturating_sub(left.at).max(0));
        left.byte_seconds = left
            .byte_seconds
            .saturating_add(elapsed.saturating_mul(per_day))
            .min(full);
        left.at = now;
        left
    }

    pub(crate) fn funded(&mut self, account: Account, now: i64) -> bool {
        self.left(account, now).byte_seconds > 0
    }

    /// May take `account` below zero. `true` when this charge used it up and
    /// that has not been reported for a day: a phone in a loop runs out again
    /// after every small refill.
    pub(crate) fn charge(&mut self, account: Account, bytes: u64, now: i64) -> bool {
        let left = self.left(account, now);
        let was_funded = left.byte_seconds > 0;
        left.byte_seconds = left
            .byte_seconds
            .saturating_sub(i128::from(bytes) * SECS_PER_DAY);
        let news = was_funded
            && left.byte_seconds <= 0
            && left
                .told
                .is_none_or(|told| now.saturating_sub(told) >= SECS_PER_DAY as i64);
        if news {
            left.told = Some(now);
        }
        news
    }

    #[cfg(test)]
    pub(crate) fn used(&mut self, account: Account, now: i64) -> u64 {
        let full = i128::from(self.limits.burst_bytes) * SECS_PER_DAY;
        u64::try_from((full - self.left(account, now).byte_seconds) / SECS_PER_DAY).unwrap()
    }

    pub(crate) fn retry_after_secs(&mut self, account: Account, now: i64) -> i64 {
        let per_day = i128::from(self.limits.bytes_per_day.max(1));
        let byte_seconds = self.left(account, now).byte_seconds;
        if byte_seconds > 0 {
            return 0;
        }
        i64::try_from(-byte_seconds / per_day + 1).unwrap_or(i64::MAX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowance(burst_bytes: u64, bytes_per_day: u64) -> WriteAllowance {
        WriteAllowance::new(WriteLimits {
            burst_bytes,
            bytes_per_day,
        })
    }

    const WHO: Account = Account::Strangers;

    #[test]
    fn a_used_up_allowance_is_funded_again_at_the_time_it_says() {
        let mut a = allowance(1_000, 86_400);
        assert!(a.charge(WHO, 1_500, 0));
        assert!(!a.funded(WHO, 0));
        let wait = a.retry_after_secs(WHO, 0);
        assert_eq!(wait, 501);
        assert!(!a.funded(WHO, wait - 1));
        assert!(a.funded(WHO, wait));
    }

    #[test]
    fn running_out_is_news_once_a_day() {
        let mut a = allowance(1_000, 86_400);
        assert!(a.charge(WHO, 1_000, 0));
        assert!(!a.charge(WHO, 1_000, 2_000));
        assert!(!a.charge(WHO, 1_000, 86_399));
        assert!(a.charge(WHO, 1_000, 90_000));
    }

    #[test]
    fn a_refill_stops_at_the_burst() {
        let mut a = allowance(1_000, 86_400);
        a.charge(WHO, 10, 0);
        assert!(a.charge(WHO, 1_000, 1_000_000));
    }

    #[test]
    fn a_clock_that_steps_back_refills_from_where_it_stands() {
        let mut a = allowance(1_000, 86_400);
        a.charge(WHO, 1_000, 1_000_000);
        assert!(!a.funded(WHO, 10));
        assert!(a.funded(WHO, 11));
    }

    #[test]
    fn a_slow_refill_asked_often_loses_nothing() {
        let mut a = allowance(100, 100);
        a.charge(WHO, 100, 0);
        for now in 1..=86_400 {
            a.funded(WHO, now);
        }
        assert!(!a.charge(WHO, 99, 86_400));
    }
}
