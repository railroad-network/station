//! Payments this wallet knows of that the receiver has not confirmed, so `pay`
//! can say so before a member pays the same person twice. Nothing here stops a
//! payment.
//!
//! The list holds what this home signed, and after a `sync` what the station
//! lists as unconfirmed, which takes in what another copy of the key signed and
//! delivered. A payment signed on a copy that has not reached the station is on
//! neither.

use std::collections::BTreeSet;

use rrn_ledger::credit::DEFAULT_CERT_DELIVERY_GRACE_SECS;
use rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
use rrn_ledger::transaction::TransactionProposal;
use rrn_station::history::fmt_commons;
use rrn_station::rpc::TransactionRow;
use serde::{Deserialize, Serialize};

use crate::display;
use crate::refused::utc;

/// One payment with no confirmation this wallet knows of.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Open {
    pub tx_id: String,
    pub receiver: String,
    /// Centicommons, above zero.
    pub amount_centi: i64,
    pub memo: Option<String>,
    pub signed_at: i64,
    pub expires_at: i64,
    /// The station listed it unconfirmed at the last `sync`.
    pub at_station: bool,
}

impl Open {
    /// A payment this home signed. A certificate-backed one can be confirmed
    /// until its delivery grace ends (ADR-0040 §6), which only the station
    /// knows exactly. `None` for a request for money.
    pub(crate) fn signed_here(proposal: &TransactionProposal) -> Option<Open> {
        let grace = proposal
            .cert_id
            .map_or(0, |_| DEFAULT_CERT_DELIVERY_GRACE_SECS);
        (proposal.amount_centi > 0).then(|| Open {
            tx_id: rrn_station::core::hex(&proposal.id.0.to_bytes()),
            receiver: proposal.receiver.to_string(),
            amount_centi: proposal.amount_centi,
            memo: proposal.memo.clone(),
            signed_at: proposal.proposed_at,
            expires_at: proposal.expires_at.saturating_add(grace),
            at_station: false,
        })
    }

    /// Whether it can still be confirmed.
    pub(crate) fn is_live(&self, now: i64) -> bool {
        now <= self.expires_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
    }

    /// What `pay` says of it after signing another payment to its receiver.
    pub(crate) fn warning(&self) -> String {
        let memo = self.memo.as_deref().map_or_else(String::new, |memo| {
            format!(", memo \"{}\"", display::one_line(memo))
        });
        let standing = if self.at_station {
            "was still unconfirmed at your last sync"
        } else {
            "has no confirmation this wallet knows of (`rrn wallet sync` asks the station)"
        };
        format!(
            "warning: your payment of {} to {}{memo}, signed {}, {standing}. This one is signed \
             as well.",
            fmt_commons(self.amount_centi),
            display::one_line(&self.receiver),
            utc(self.signed_at),
        )
    }
}

/// The list after a `sync`: the member's unconfirmed payments among the
/// station's `rows`, and those this home has still to deliver, `undelivered`,
/// that the station does not list.
pub(crate) fn synced(rows: &[TransactionRow], undelivered: Vec<Open>) -> Vec<Open> {
    let listed: BTreeSet<&str> = rows.iter().map(|row| row.id.as_str()).collect();
    let at_station = rows
        .iter()
        // `out` is a proposal the member signed; money leaving makes it a
        // payment and not a request for one.
        .filter(|row| row.direction == "out" && row.state == "pending" && row.amount_centi < 0)
        .map(|row| Open {
            tx_id: row.id.clone(),
            receiver: row.counterparty_address.clone(),
            amount_centi: row.amount_centi.saturating_neg(),
            memo: row.memo.clone(),
            signed_at: row.timestamp,
            expires_at: row.expires_at.unwrap_or(i64::MAX),
            at_station: true,
        });
    let on_the_way = undelivered
        .into_iter()
        .filter(|open| !listed.contains(open.tx_id.as_str()));
    at_station.chain(on_the_way).collect()
}
