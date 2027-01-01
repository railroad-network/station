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

/// The station's last word on a refused proposal it turned out to hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Held {
    /// A receipt says the log has it.
    Admitted,
    /// It awaits the receiver's confirmation.
    Waiting,
    Confirmed,
    /// Cancelled, or not confirmed in time.
    PaidNothing,
}

/// A proposal the station refused and the wallet has not seen die.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Refused {
    pub signed: Signed,
    /// The refusal slug the receipt gave.
    pub reason: String,
    /// Set once the station holds it. It then blocks nothing, and stays, to
    /// say what its outbox row does not, until that row goes.
    pub held: Option<Held>,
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
    /// The station admitted and then cancelled it, so it paid nothing.
    Cancelled,
    /// The station admitted it and nobody confirmed it in time, so it paid
    /// nothing.
    Lapsed,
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

    /// The refused proposal that forbids signing a new payment to `receiver`
    /// at `number`. A payment that takes none of this wallet's numbers (a
    /// cert-backed spend, or confirming the receiver's payment request) is
    /// forbidden by any refused proposal to them that may still be admitted.
    pub fn blocker(&self, receiver: &str, number: Option<u64>) -> Option<&Refused> {
        self.refused.iter().find(|r| {
            r.held.is_none() && r.signed.receiver == receiver && number != Some(r.signed.number)
        })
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
            if !may_still_land(*reason) || admitted.iter().any(|a| a.number == signed.number) {
                continue;
            }
            self.refused
                .retain(|r| r.signed.record_hash != signed.record_hash);
            self.refused.push(Refused {
                signed: signed.clone(),
                reason: reason.as_slug().to_string(),
                held: None,
            });
            self.refused
                .sort_by_key(|r| (r.signed.number, r.signed.record_hash));
            // A final reason here judges only the carriage, and may name a
            // record the log already holds, so `sync` sets the cursor.
            if !reason.is_final() && *reason != RefusalReason::NonceGap {
                self.free(signed.number);
            }
        }
        for a in &admitted {
            self.cursor = self.cursor.max(a.number.saturating_add(1));
        }
        self.settle(|r| {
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
        self.settle(|r| (r.signed.number == number).then_some(Outcome::Dead))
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

    /// Settles each refused proposal the station's word settles. The wallet's
    /// own clock settles none: one may have been admitted before it expired.
    pub fn resolve(&mut self, word: &StationWord) -> Vec<(Refused, Outcome)> {
        self.settle(|r| {
            // Past the expiry at the station, whatever this clock reads.
            let expired = word.from_writer
                && word.asked_at > r.admissible_until().saturating_add(TIMESTAMP_SKEW_SECS);
            if let Some(state) = (word.state)(&r.signed.tx_id) {
                return Some(match state.as_str() {
                    "cancelled" => Outcome::Cancelled,
                    "pending" if expired => Outcome::Lapsed,
                    _ => Outcome::Admitted(Some(state)),
                });
            }
            let number_used = word.from_writer && word.next > r.signed.number;
            (r.held.is_none() && (number_used || expired)).then_some(Outcome::Dead)
        })
    }

    /// Drops the records of held proposals whose outbox row is gone, given the
    /// record hashes of the rows that remain.
    pub fn forget_gone(&mut self, rows: &BTreeSet<[u8; 32]>) {
        self.refused
            .retain(|r| r.held.is_none() || rows.contains(&r.signed.record_hash));
    }

    /// Applies `outcome` to each record and returns those it has news of: that
    /// the station holds it, that it paid nothing, or that it is dead.
    fn settle(&mut self, outcome: impl Fn(&Refused) -> Option<Outcome>) -> Vec<(Refused, Outcome)> {
        let mut settled = Vec::new();
        self.refused.retain_mut(|r| {
            let Some(how) = outcome(r) else {
                return true;
            };
            let held = match (&how, r.held) {
                (Outcome::Dead, None) => {
                    settled.push((r.clone(), how));
                    return false;
                }
                (Outcome::Dead, _) | (_, Some(Held::PaidNothing)) => return true,
                (Outcome::Cancelled, _) => Held::PaidNothing,
                // A replica behind the writer may still list it unconfirmed.
                (Outcome::Lapsed, Some(Held::Confirmed)) => return true,
                (Outcome::Lapsed, _) => Held::PaidNothing,
                (Outcome::Admitted(Some(state)), _) if state != "pending" => Held::Confirmed,
                (Outcome::Admitted(_), Some(Held::Confirmed)) => return true,
                (Outcome::Admitted(Some(_)), _) => Held::Waiting,
                (Outcome::Admitted(None), was) => was.unwrap_or(Held::Admitted),
            };
            let news = r.held.is_none() || held == Held::PaidNothing;
            r.held = Some(held);
            if news {
                settled.push((r.clone(), how));
            }
            true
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

/// Whether a record refused for `reason` can still be admitted. `outbox-fork`
/// and `bad-signature` are final for the carriage that was presented, which
/// whoever carries the record chooses, and say nothing about the record.
fn may_still_land(reason: RefusalReason) -> bool {
    !reason.is_final()
        || matches!(
            reason,
            RefusalReason::OutboxFork | RefusalReason::BadSignature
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
            held: None,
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

    fn listed(numbering: &mut Numbering, state: &str, asked_at: i64) -> Vec<Outcome> {
        numbering
            .resolve(&StationWord {
                next: 3,
                state: &|_| Some(state.to_string()),
                from_writer: true,
                asked_at,
            })
            .into_iter()
            .map(|(_, outcome)| outcome)
            .collect()
    }

    const LATE: i64 = EXPIRES + CLOCK_SKEW_TOLERANCE_SECS + TIMESTAMP_SKEW_SECS + 1;

    fn admitted(state: &str) -> Outcome {
        Outcome::Admitted(Some(state.to_string()))
    }

    fn one_refused() -> Numbering {
        Numbering {
            cursor: 2,
            refused: vec![refused(2)],
        }
    }

    #[test]
    fn an_unconfirmed_payment_past_its_expiry_paid_nothing() {
        let mut numbering = one_refused();
        assert_eq!(listed(&mut numbering, "pending", 0), [admitted("pending")]);
        assert_eq!(numbering.blocker("seller", None), None);
        assert_eq!(listed(&mut numbering, "pending", 0), [], "said once");
        assert_eq!(numbering.refused[0].held, Some(Held::Waiting));
        assert_eq!(listed(&mut numbering, "pending", LATE), [Outcome::Lapsed]);
        assert_eq!(listed(&mut numbering, "pending", LATE), [], "said once");
        assert_eq!(numbering.refused[0].held, Some(Held::PaidNothing));
    }

    #[test]
    fn a_confirmed_payment_stays_listed_and_can_still_be_cancelled() {
        let mut numbering = one_refused();
        listed(&mut numbering, "pending", 0);
        assert_eq!(listed(&mut numbering, "settled", 0), []);
        // A replica behind the writer, and a late clock, take nothing back.
        assert_eq!(listed(&mut numbering, "pending", LATE), []);
        assert_eq!(numbering.refused[0].held, Some(Held::Confirmed));
        assert_eq!(listed(&mut numbering, "cancelled", 0), [Outcome::Cancelled]);
        assert_eq!(numbering.refused[0].held, Some(Held::PaidNothing));
    }

    #[test]
    fn a_held_record_goes_with_its_row_and_a_live_one_does_not() {
        let mut numbering = one_refused();
        numbering.forget_gone(&BTreeSet::new());
        assert_eq!(numbering.refused.len(), 1, "it may still be admitted");
        listed(&mut numbering, "confirmed", 0);
        numbering.forget_gone(&BTreeSet::from([[1; 32]]));
        assert_eq!(numbering.refused.len(), 1);
        numbering.forget_gone(&BTreeSet::new());
        assert_eq!(numbering.refused, []);
    }

    #[test]
    fn a_refusal_read_before_its_admission_leaves_the_number_used() {
        let signed = refused(2).signed;
        let mut numbering = Numbering {
            cursor: 3,
            refused: Vec::new(),
        };
        let floor = Disposition::Refused {
            reason: RefusalReason::DebtFloor,
        };
        numbering.receipt(std::slice::from_ref(&signed), &[([1; 32], floor)]);
        assert_eq!(numbering.cursor, 2);
        numbering.receipt(&[], &[([1; 32], Disposition::Admitted { seq: 4 })]);
        assert_eq!(numbering.cursor, 3);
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
    fn a_refusal_of_the_carriage_alone_leaves_the_cursor() {
        let signed = refused(2).signed;
        let mut numbering = Numbering {
            cursor: 3,
            refused: Vec::new(),
        };
        let forked = Disposition::Refused {
            reason: RefusalReason::OutboxFork,
        };
        numbering.receipt(std::slice::from_ref(&signed), &[([1; 32], forked)]);
        assert_eq!((numbering.cursor, numbering.refused.len()), (3, 1));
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
