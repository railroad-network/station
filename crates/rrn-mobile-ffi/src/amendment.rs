//! What a charter amendment changes, worked out on the member's own device.

use rrn_crypto::hash::Hash;
use rrn_crypto::serialize::{from_canonical_bytes, to_canonical_bytes};
use rrn_governance::charter::Charter;
use rrn_governance::compare::{charter_changes, ChangeEffect, CharterValue as Compared};
use rrn_governance::proposal::{check_amendment_chains, Proposal, ProposalKind};

use crate::record::{decode_exact, GOV_PROPOSAL_KIND};

/// Why [`charter_amendment_open`] refused, in check order.
#[derive(Debug, thiserror::Error)]
pub enum AmendmentError {
    /// `proposal_body` is not a governance proposal that encodes back to the
    /// same bytes.
    #[error("malformed proposal")]
    Malformed,
    /// The proposal does not amend the Charter.
    #[error("the proposal does not amend the charter")]
    NotAnAmendment,
    /// The replaced Charter's bytes are not the ones the author named.
    #[error("this is not the charter the proposal replaces")]
    WrongCharter,
    /// The replaced Charter holds something this build does not read.
    #[error("the charter cannot be read in full")]
    UnreadableCharter,
    /// The two Charters differ, but in nothing that can be listed.
    #[error("the change cannot be shown")]
    NothingToShow,
}

/// An amendment compared with the Charter it replaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharterAmendment {
    /// False for an amendment that can never take effect, whatever the vote:
    /// one whose proposal or Charter breaks their own rules, or whose Charter
    /// does not follow on from the replaced one keeping its founders and
    /// community. True does not say the replaced Charter is still the one in
    /// force.
    pub can_take_effect: bool,
    /// What it changes, in a fixed order: see
    /// [`rrn_governance::compare::charter_changes`].
    pub changes: Vec<CharterChange>,
}

/// A Charter field's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CharterValue {
    /// A percentage, a count, a number of days or of seconds.
    Count {
        /// The number.
        value: i64,
    },
    /// A single text.
    Words {
        /// The text.
        value: String,
    },
    /// A list of clauses or of founder addresses.
    Entries {
        /// The entries, in the Charter's order.
        values: Vec<String>,
    },
}

/// What a written change does for members; see
/// [`rrn_governance::compare::ChangeEffect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CharterEffect {
    /// Members get the new value in place of the old one.
    AsWritten,
    /// A software limit: what is in force goes from `from` to `to`.
    InForce {
        /// In force under the replaced Charter.
        from: i64,
        /// In force after the amendment.
        to: i64,
    },
    /// A software limit keeps `in_force`.
    NoEffect {
        /// In force before and after.
        in_force: i64,
    },
    /// No amendment can change it: the founding Charter's value stands.
    FixedAtFounding,
    /// The same entries in another order.
    Reordered,
}

/// One field an amendment changes. In its text, a character that could pass for
/// another or that a reader would not see is written out as `⟨U+0430⟩`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharterChange {
    /// The Charter field's name.
    pub field: String,
    /// What the replaced Charter says.
    pub from: CharterValue,
    /// What the replacement says.
    pub to: CharterValue,
    /// What that does for members.
    pub effect: CharterEffect,
}

/// Compares the Charter a proposal would put in force with the one it replaces.
///
/// `proposal_body` is the body [`signed_record_open`](crate::signed_record_open)
/// opened. `replaced_charter_body` is a Charter's canonical bytes: the founding
/// Charter's `body_hex`, or the `new_charter_body` of the amendment that put it
/// in force. Where it came from does not matter, because it must hash to the
/// `previous_hash` the author signed. Whether that Charter is the one in force
/// is the caller's to check, against the `amends_charter_hash` it opened.
pub fn charter_amendment_open(
    proposal_body: Vec<u8>,
    replaced_charter_body: Vec<u8>,
) -> Result<CharterAmendment, AmendmentError> {
    let proposal: Proposal =
        decode_exact(&proposal_body, GOV_PROPOSAL_KIND).ok_or(AmendmentError::Malformed)?;
    // The station drops a proposal that fails these rules, whatever the vote.
    let well_formed = Proposal::new(
        proposal.author,
        proposal.title,
        proposal.body,
        proposal.kind.clone(),
        proposal.created_at,
    )
    .is_ok();
    let ProposalKind::CharterAmendment { new_charter } = proposal.kind else {
        return Err(AmendmentError::NotAnAmendment);
    };
    if new_charter.previous_hash != Some(Hash::of(&replaced_charter_body)) {
        return Err(AmendmentError::WrongCharter);
    }
    let replaced = from_canonical_bytes::<Charter>(&replaced_charter_body)
        .ok()
        .filter(|c| to_canonical_bytes(c.clone()) == replaced_charter_body)
        .ok_or(AmendmentError::UnreadableCharter)?;
    let changes = charter_changes(&replaced, &new_charter)
        .map_err(|_| AmendmentError::NothingToShow)?
        .into_iter()
        .map(|c| CharterChange {
            field: c.field.to_string(),
            from: value(c.from),
            to: value(c.to),
            effect: effect(c.effect),
        })
        .collect();
    Ok(CharterAmendment {
        can_take_effect: well_formed && check_amendment_chains(&new_charter, &replaced).is_ok(),
        changes,
    })
}

fn value(value: Compared) -> CharterValue {
    match value {
        Compared::Number(value) => CharterValue::Count { value },
        Compared::Text(value) => CharterValue::Words { value },
        Compared::List(values) => CharterValue::Entries { values },
    }
}

fn effect(effect: ChangeEffect) -> CharterEffect {
    match effect {
        ChangeEffect::AsWritten => CharterEffect::AsWritten,
        ChangeEffect::InForce { from, to } => CharterEffect::InForce { from, to },
        ChangeEffect::NoEffect { in_force } => CharterEffect::NoEffect { in_force },
        ChangeEffect::FixedAtFounding => CharterEffect::FixedAtFounding,
        ChangeEffect::Reordered => CharterEffect::Reordered,
    }
}
