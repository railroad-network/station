//! Which payment the member wallet may sign after the station has refused one
//! (ADR-0041 decision 3). Pure state: `wallet` loads a [`Numbering`] from its
//! own store, tells it what the station said, and stores it again.
//!
//! An ordinary proposal refused for a reason that can change may still be
//! admitted, by whoever holds a copy. The station admits at most one ordinary
//! record per number, so a second payment to the same receiver is safe only if
//! it carries the refused one's number.

use std::collections::BTreeSet;

use rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
use rrn_protocol::receipt::{Disposition, RefusalReason};
use rrn_station::rpc_envelope::TIMESTAMP_SKEW_SECS;
use serde::{Deserialize, Serialize};

/// An ordinary proposal this wallet signed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signed {
    /// The transaction id, hex.
    pub tx_id: String,
    /// Blake3 of the signed record, as a delivery receipt names it.
    pub record_hash: [u8; 32],
    pub number: u64,
    pub receiver: String,
    pub amount_centi: i64,
    pub expires_at: i64,
}

/// A refused proposal that may still be admitted.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Refused {
    pub signed: Signed,
    /// The refusal slug the receipt gave.
    pub reason: String,
}

impl Refused {
    /// The last second, by the station's clock, at which it can be admitted.
    pub fn admissible_until(&self) -> i64 {
        self.signed
            .expires_at
            .saturating_add(CLOCK_SKEW_TOLERANCE_SECS)
    }
}

/// What settled a refused proposal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The station has it, in this state where the station said.
    Admitted(Option<String>),
    /// The station admitted it and then cancelled it, so it paid nothing.
    Cancelled,
    /// It can no longer be admitted.
    Dead,
}

/// The station's word on the proposals it has and on the sender's sequence.
/// `next` must be read before the transactions that `state` comes from, so that
/// a number seen as used includes whichever record used it.
pub struct StationWord<'a> {
    /// The sender's next number.
    pub next: u64,
    /// The state of a transaction the station lists for this member.
    pub state: &'a dyn Fn(&str) -> Option<String>,
    /// A replica lags the writer, so only the writer's silence means anything.
    pub from_writer: bool,
    /// The wallet's clock when it asked. The sealed channel answers only a
    /// request stamped within [`TIMESTAMP_SKEW_SECS`] of the station's clock.
    pub asked_at: i64,
}

/// The wallet's nonce cursor and the refused proposals it has not seen settled.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Numbering {
    pub cursor: u64,
    pub refused: Vec<Refused>,
}

impl Numbering {
    /// Reads the stored form. No stored list is an empty one (a wallet written
    /// before it existed); an unreadable one is an error, never empty.
    pub fn load(cursor: u64, refused: Option<&str>) -> serde_json::Result<Self> {
        let refused = match refused {
            Some(json) => serde_json::from_str(json)?,
            None => Vec::new(),
        };
        Ok(Self { cursor, refused })
    }

    /// The number the next ordinary record takes: the cursor, passing over any
    /// number a pending record of this wallet holds.
    pub fn next_number(&self, held_by_pending: &BTreeSet<u64>) -> u64 {
        let mut number = self.cursor;
        while number < u64::MAX && held_by_pending.contains(&number) {
            number += 1;
        }
        number
    }

    /// The refused proposal that forbids signing a new one to `receiver`. A
    /// cert-backed spend takes no number, so any refused proposal to the
    /// receiver forbids it.
    pub fn blocker(&self, receiver: &str, cert_backed: bool, number: u64) -> Option<&Refused> {
        self.refused
            .iter()
            .find(|r| r.signed.receiver == receiver && (cert_backed || r.signed.number != number))
    }

    /// Records that an ordinary record was signed at `number`.
    pub fn signed(&mut self, number: u64) {
        self.cursor = number.saturating_add(1);
    }

    /// Returns the cursor to the number of a proposal that can never be
    /// admitted.
    pub fn free(&mut self, number: u64) {
        self.cursor = self.cursor.min(number);
    }

    /// Applies a receipt, given by record hash, and returns the refused
    /// proposals it settles. `pending` is the ordinary proposals this wallet
    /// had not yet had an answer for.
    ///
    /// Of a proposal already on record, only its admission counts: an old
    /// refusal read again must not move the cursor back.
    pub fn receipt(
        &mut self,
        pending: &[Signed],
        outcomes: &[([u8; 32], Disposition)],
    ) -> Vec<(Refused, Outcome)> {
        let answers: Vec<(Signed, &Disposition)> = outcomes
            .iter()
            .filter_map(|(hash, disposition)| {
                let waiting = pending.iter().find(|s| s.record_hash == *hash);
                let on_record = || {
                    let held = self.refused.iter().map(|r| &r.signed);
                    admits(disposition)
                        .then(|| held.into_iter().find(|s| s.record_hash == *hash))
                        .flatten()
                };
                waiting.or_else(on_record).map(|s| (s.clone(), disposition))
            })
            .collect();
        let admitted: Vec<&Signed> = answers
            .iter()
            .filter(|(_, disposition)| admits(disposition))
            .map(|(signed, _)| signed)
            .collect();
        for (signed, disposition) in &answers {
            let Disposition::Refused { reason } = disposition else {
                continue;
            };
            if reason.is_final() || admitted.iter().any(|a| a.number == signed.number) {
                continue;
            }
            self.refused
                .retain(|r| r.signed.record_hash != signed.record_hash);
            self.refused.push(Refused {
                signed: signed.clone(),
                reason: reason.as_slug().to_string(),
            });
            self.refused
                .sort_by_key(|r| (r.signed.number, r.signed.record_hash));
            if *reason != RefusalReason::NonceGap {
                self.free(signed.number);
            }
        }
        self.drop_settled(|r| {
            if admitted
                .iter()
                .any(|a| a.record_hash == r.signed.record_hash)
            {
                Some(Outcome::Admitted(None))
            } else {
                admitted
                    .iter()
                    .any(|a| a.number == r.signed.number)
                    .then_some(Outcome::Dead)
            }
        })
    }

    /// The station issued a certificate for a request at `number`.
    pub fn request_admitted(&mut self, number: u64) -> Vec<(Refused, Outcome)> {
        self.drop_settled(|r| (r.signed.number == number).then_some(Outcome::Dead))
    }

    /// Reconciles the cursor with the station's next number. A pending ordinary
    /// proposal holds the cursor up.
    pub fn synced(&mut self, station_next: u64, has_pending_ordinary: bool) {
        self.cursor = if has_pending_ordinary {
            station_next.max(self.cursor)
        } else {
            station_next
        };
    }

    /// Drops each refused proposal the station's word settles. The wallet's own
    /// clock settles none: one may have been admitted before it expired.
    pub fn resolve(&mut self, word: &StationWord) -> Vec<(Refused, Outcome)> {
        self.drop_settled(|r| {
            if let Some(state) = (word.state)(&r.signed.tx_id) {
                return Some(match state.as_str() {
                    "cancelled" => Outcome::Cancelled,
                    _ => Outcome::Admitted(Some(state)),
                });
            }
            let number_used = word.next > r.signed.number;
            let expired = word.asked_at > r.admissible_until().saturating_add(TIMESTAMP_SKEW_SECS);
            (word.from_writer && (number_used || expired)).then_some(Outcome::Dead)
        })
    }

    fn drop_settled(
        &mut self,
        outcome: impl Fn(&Refused) -> Option<Outcome>,
    ) -> Vec<(Refused, Outcome)> {
        let mut settled = Vec::new();
        self.refused.retain(|r| match outcome(r) {
            Some(how) => {
                settled.push((r.clone(), how));
                false
            }
            None => true,
        });
        settled
    }
}

/// Whether an answer says the log holds the record.
fn admits(disposition: &Disposition) -> bool {
    matches!(
        disposition,
        Disposition::Admitted { .. }
            | Disposition::Known { .. }
            | Disposition::Refused {
                reason: RefusalReason::Duplicate
            }
    )
}

/// `YYYY-MM-DD HH:MM UTC`.
pub fn utc(secs: i64) -> String {
    let (days, in_day) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Howard Hinnant's `civil_from_days`.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02} UTC",
        in_day / 3_600,
        in_day % 3_600 / 60
    )
}

#[cfg(test)]
mod search;

#[cfg(test)]
mod tests {
    use super::*;

    const EXPIRES: i64 = 1_000_000;

    fn refused(number: u64) -> Refused {
        Refused {
            signed: Signed {
                tx_id: "ab".into(),
                record_hash: [1; 32],
                number,
                receiver: "seller".into(),
                amount_centi: 300,
                expires_at: EXPIRES,
            },
            reason: "debt-floor".into(),
        }
    }

    fn silent_station(next: u64, from_writer: bool, asked_at: i64) -> usize {
        let mut numbering = Numbering {
            cursor: 2,
            refused: vec![refused(2)],
        };
        numbering
            .resolve(&StationWord {
                next,
                state: &|_| None,
                from_writer,
                asked_at,
            })
            .len()
    }

    #[test]
    fn only_the_writer_can_say_a_missing_payment_is_dead() {
        let late = EXPIRES + CLOCK_SKEW_TOLERANCE_SECS + TIMESTAMP_SKEW_SECS + 1;
        assert_eq!(silent_station(3, false, late), 0);
        assert_eq!(silent_station(3, true, 0), 1, "its number is used");
        assert_eq!(silent_station(2, true, late), 1, "expired at the station");
        assert_eq!(
            silent_station(2, true, late - 1),
            0,
            "the station's clock may still be short of the expiry"
        );
    }

    #[test]
    fn a_listed_payment_is_settled_whoever_answers() {
        for (state, outcome) in [
            ("pending", Outcome::Admitted(Some("pending".into()))),
            ("cancelled", Outcome::Cancelled),
        ] {
            let mut numbering = Numbering {
                cursor: 2,
                refused: vec![refused(2)],
            };
            let settled = numbering.resolve(&StationWord {
                next: 2,
                state: &|_| Some(state.to_string()),
                from_writer: false,
                asked_at: 0,
            });
            assert_eq!(settled, [(refused(2), outcome)]);
        }
    }

    #[test]
    fn one_receipt_that_admits_a_number_keeps_nothing_refused_at_it() {
        let signed = |n: u8| Signed {
            record_hash: [n; 32],
            ..refused(2).signed
        };
        let mut numbering = Numbering {
            cursor: 3,
            refused: Vec::new(),
        };
        let floor = Disposition::Refused {
            reason: RefusalReason::DebtFloor,
        };
        numbering.receipt(
            &[signed(1), signed(2)],
            &[
                ([1; 32], floor),
                ([2; 32], Disposition::Admitted { seq: 4 }),
            ],
        );
        assert_eq!(numbering.refused, []);
    }

    #[test]
    fn an_old_refusal_read_again_changes_nothing() {
        let mut numbering = Numbering {
            cursor: 5,
            refused: vec![refused(2)],
        };
        let floor = Disposition::Refused {
            reason: RefusalReason::DebtFloor,
        };
        numbering.receipt(&[], &[([1; 32], floor)]);
        assert_eq!((numbering.cursor, numbering.refused.len()), (5, 1));
    }

    #[test]
    fn a_certificate_request_frees_only_the_number_it_took() {
        let mut numbering = Numbering {
            cursor: 2,
            refused: vec![refused(2), refused(3)],
        };
        assert_eq!(numbering.request_admitted(2), [(refused(2), Outcome::Dead)]);
        assert_eq!(numbering.refused, [refused(3)]);
    }

    #[test]
    fn a_missing_list_is_empty_and_an_unreadable_one_is_an_error() {
        assert!(Numbering::load(3, None).unwrap().refused.is_empty());
        assert!(Numbering::load(3, Some("not json")).is_err());
        let stored = serde_json::to_string(&[refused(2)]).unwrap();
        assert_eq!(
            Numbering::load(3, Some(&stored)).unwrap().refused,
            [refused(2)]
        );
    }

    #[test]
    fn a_time_prints_as_a_utc_date() {
        assert_eq!(utc(0), "1970-01-01 00:00 UTC");
        assert_eq!(utc(951_782_400 + 3_660), "2000-02-29 01:01 UTC");
        assert_eq!(utc(1_798_761_599), "2026-12-31 23:59 UTC");
    }
}
