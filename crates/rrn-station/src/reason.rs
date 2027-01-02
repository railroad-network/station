//! The station's own refusal codes, for refusals that are not a domain error
//! (ADR-0037 §1). Domain errors declare theirs beside the enum.

/// A refusal the station words itself, or classifies itself.
#[derive(Clone, Copy, Debug)]
pub enum StationReason {
    /// The station is a read-replica and the method writes (ADR-0020 §7).
    ReadOnly,
    /// An inquiry names a listing that is closed, expired or unknown.
    ListingNotOnOffer,
    /// A listing, inquiry, yes or contract would tie a key whose enrollment is
    /// ended, on either side. It does not say which side, or how it ended
    /// (ADR-0049).
    MemberEnded,
    /// A device paired for its money only asked for something other than its
    /// own money or paying it out (ADR-0049).
    MoneyOnly,
    /// A new vouch or listing is signed under a community name this station
    /// does not use (ADR-0032 §7).
    CommunityMismatch,
    /// A Tier-2 confirmation by a member below the Member band.
    ConfirmationNeedsStanding,
    /// A founder signature for a charter that already has enough.
    CharterAlreadyPublished,
    /// A paired device asked for another member's balance, payments or next
    /// number.
    OwnLedgerOnly,
    /// A member's write allowance is used up (ADR-0054).
    WriteAllowanceExhausted {
        /// Seconds until something new is stored for them again.
        retry_after_secs: i64,
    },
    /// A member's request was stamped too far from the station's clock.
    ClockSkew {
        /// The station's clock, Unix seconds.
        station_time: i64,
    },
}

rrn_reason::reasons! {
    StationReason = "station";
    coded {
        ReadOnly => "read_only",
        ListingNotOnOffer => "listing_not_on_offer",
        MemberEnded => "member_ended",
        MoneyOnly => "money_only",
        CommunityMismatch => "community_mismatch",
        ConfirmationNeedsStanding => "confirmation_needs_standing",
        CharterAlreadyPublished => "charter_already_published",
        OwnLedgerOnly => "own_ledger_only",
        WriteAllowanceExhausted { retry_after_secs } => "write_allowance_exhausted",
        ClockSkew { station_time } => "clock_skew",
    }
}
