//! Who has a part in a case, and so may see it (ADR-0044).

use std::collections::HashSet;

use rrn_crypto::keypair::PublicKey;
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::transaction::TransactionId;
use rrn_storage::db::Database;

use crate::equivocation::{EquivCase, EquivCaseStatus};
use crate::escalation::{escalation_close, escalation_electorate, escalation_of, EscalationRecord};
use crate::resolution::{jury, Jury};
use crate::sortition::{disputed_info_from_snapshot, DisputedInfo};
use crate::{admission_instant, DisputeParams, Error, Result};

/// The part a member has in a disputed payment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// Its sender or receiver.
    Party,
    /// Called to its jury. Lasts until the case closes.
    Juror,
    /// May vote in the community vote open on it now.
    Voter,
}

/// The community vote a party opened on a dispute.
#[derive(Clone, Debug)]
pub struct OpenedEscalation {
    /// The party's signed request.
    pub record: EscalationRecord,
    /// Its admission time.
    pub admitted_at: i64,
    /// The last instant a ballot counts.
    pub closes_at: i64,
    /// Its log position.
    pub seq: u64,
    /// Who may vote.
    pub electorate: HashSet<Address>,
}

/// A payment dispute as of an instant.
#[derive(Clone, Debug)]
pub struct Case {
    /// The payment's parties and when the dispute opened.
    pub info: DisputedInfo,
    /// The jury.
    pub jury: Jury,
    /// The community vote, if a party has opened one.
    pub escalation: Option<OpenedEscalation>,
    /// The instant this was derived for: the one a record admitted now would be
    /// stamped with, so a read and a write gate agree.
    pub now: i64,
}

impl Case {
    /// The dispute over `tx_id` as of `now`, or `None` if there is no open one.
    pub fn load(
        db: &Database,
        founders: &[Address],
        tx_id: &TransactionId,
        params: &DisputeParams,
        anchor: &[u8],
        now: i64,
        station: &PublicKey,
    ) -> Result<Option<Case>> {
        let snapshot = ledger(db, station)?;
        let info = match disputed_info_from_snapshot(&snapshot, tx_id) {
            Ok(info) => info,
            Err(Error::NotDisputed) => return Ok(None),
            Err(e) => return Err(e),
        };
        let now = admission_instant(db, now)?;
        Case::derive(db, founders, tx_id, info, params, anchor, now, station).map(Some)
    }

    /// The case over `tx_id` as of `now`, which for a closed dispute is the
    /// instant it closed.
    #[allow(clippy::too_many_arguments)]
    pub fn derive(
        db: &Database,
        founders: &[Address],
        tx_id: &TransactionId,
        info: DisputedInfo,
        params: &DisputeParams,
        anchor: &[u8],
        now: i64,
        station: &PublicKey,
    ) -> Result<Case> {
        let jury = jury(db, founders, tx_id, &info, params, anchor, now, station)?;
        let escalation = escalation_of(db, tx_id, info.opened_seq)?
            .map(|(record, admitted_at, seq)| -> Result<OpenedEscalation> {
                Ok(OpenedEscalation {
                    record,
                    admitted_at,
                    closes_at: escalation_close(admitted_at, params),
                    seq,
                    electorate: escalation_electorate(
                        db,
                        founders,
                        &info,
                        admitted_at,
                        seq,
                        station,
                    )?,
                })
            })
            .transpose()?;
        Ok(Case {
            info,
            jury,
            escalation,
            now,
        })
    }

    /// `who`'s part in the dispute. `None` means it is to them as if it did not
    /// exist.
    pub fn role_of(&self, who: &Address) -> Option<Role> {
        if *who == self.info.sender || *who == self.info.receiver {
            Some(Role::Party)
        } else if self.jury.panel.called.iter().any(|c| c.juror == *who) {
            Some(Role::Juror)
        } else if self
            .escalation
            .as_ref()
            .is_some_and(|e| self.now <= e.closes_at && e.electorate.contains(who))
        {
            Some(Role::Voter)
        } else {
            None
        }
    }
}

/// Whether `who` may read the evidence of an equivocation case, which holds
/// payments: the accused, the members who were to be paid, and the jurors called
/// in the current round.
pub fn may_read_evidence(case: &EquivCase, status: &EquivCaseStatus, who: &Address) -> bool {
    *who == case.subject
        || case.payees.contains(who)
        || status.panel.called.iter().any(|c| c.juror == *who)
}
