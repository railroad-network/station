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

/// The most payments one `pay` names, and the most of a memo it repeats. A
/// standard error nobody is reading must not fill and stall a signed payment.
const NAMED: usize = 5;
const MEMO_SHOWN: usize = 80;

/// What `pay` says after signing another payment to `receiver`: the newest
/// payments to them still open, then how many more there are.
pub(crate) fn warnings(open: &[Open], receiver: &str) -> Vec<String> {
    let mut theirs: Vec<&Open> = open.iter().filter(|o| o.receiver == receiver).collect();
    theirs.sort_by_key(|o| std::cmp::Reverse(o.signed_at));
    let more = theirs.len().saturating_sub(NAMED);
    let mut lines: Vec<String> = theirs.into_iter().take(NAMED).map(Open::warning).collect();
    if more > 0 {
        lines.push(format!(
            "warning: and {more} more payments to them with no confirmation this wallet knows of."
        ));
    }
    lines
}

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

    fn warning(&self) -> String {
        let memo = self.memo.as_deref().map_or_else(String::new, |memo| {
            let mut shown: String = memo.chars().take(MEMO_SHOWN).collect();
            if shown.len() < memo.len() {
                shown.push('…');
            }
            format!(", memo \"{}\"", display::one_line(&shown))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn open(receiver: &str, signed_at: i64, memo: &str) -> Open {
        Open {
            tx_id: signed_at.to_string(),
            receiver: receiver.to_string(),
            amount_centi: 100,
            memo: Some(memo.to_string()),
            signed_at,
            expires_at: i64::MAX,
            at_station: false,
        }
    }

    #[test]
    fn the_warning_stays_small_however_much_is_open() {
        let long = "\u{202e}".repeat(2_000);
        let listed: Vec<Open> = (0..500).map(|at| open("them", at, &long)).collect();

        let lines = warnings(&listed, "them");

        assert_eq!(lines.len(), NAMED + 1);
        assert!(lines[NAMED].contains("and 495 more"), "{}", lines[NAMED]);
        let bytes: usize = lines.iter().map(String::len).sum();
        assert!(bytes < 8_192, "{bytes}");
        assert!(warnings(&listed, "someone else").is_empty());
    }
}
