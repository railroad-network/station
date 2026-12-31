//! How much one member record may hold.
//!
//! These are admission rules. Replay never applies them, so a record already on
//! a log keeps every effect it had.

/// The largest record, in canonical bytes, a member may submit over the sealed
/// channel or in a bundle.
pub const MAX_MEMBER_RECORD_BYTES: usize = 128 * 1024;
