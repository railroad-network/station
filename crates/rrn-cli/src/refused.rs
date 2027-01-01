//! Which payment the member wallet may sign after the station has refused one
//! (ADR-0041 decision 3). Pure state: `wallet` loads a [`Numbering`] from its
//! own store, tells it what the station said, and stores it again.
//!
//! A payment refused for a reason that can change may still be admitted, by
//! whoever holds a copy. A second payment to the same receiver is safe only if
//! the station can never admit both: an ordinary proposal at the refused
//! ordinary one's number, or a second confirmation of the same payment request.
//! Nothing excludes a certificate-backed spend.

use std::collections::BTreeSet;

use rrn_ledger::engine::CLOCK_SKEW_TOLERANCE_SECS;
use rrn_protocol::receipt::{Disposition, RefusalReason};
use rrn_station::rpc_envelope::TIMESTAMP_SKEW_SECS;
use serde::{Deserialize, Serialize};

/// A record of this wallet that pays someone.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Signed {
    /// The transaction id, hex.
    pub tx_id: String,
    /// Blake3 of the signed record, as a delivery receipt names it.
    pub record_hash: [u8; 32],
    pub receiver: String,
    /// What the member pays, as a positive amount.
    pub amount_centi: i64,
    #[serde(flatten)]
    pub kind: Kind,
}

/// Which record pays, and what bounds its admission. The order matters to the
/// untagged decoding: each variant's fields include the next one's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Kind {
    /// An ordinary proposal, at a number of this wallet's sequence.
    Ordinary { number: u64, expires_at: i64 },
    /// The confirmation of the receiver's payment request, which they numbered.
    Request { expires_at: i64 },
    /// A certificate-backed spend. It has no number, and only the station knows
    /// how long it can still be admitted or confirmed.
    Certificate {},
}

impl Signed {
    /// The number of this wallet's sequence the record holds.
    pub fn number(&self) -> Option<u64> {
        match self.kind {
            Kind::Ordinary { number, .. } => Some(number),
            Kind::Request { .. } | Kind::Certificate {} => None,
        }
    }

    /// Whether the station can never admit both this and `next`.
    fn excludes(&self, next: Attempt) -> bool {
        match (self.kind, next) {
            (Kind::Ordinary { number, .. }, Attempt::Ordinary { number: n }) => number == n,
            (Kind::Request { .. }, Attempt::Request { tx_id }) => tx_id == self.tx_id,
            _ => false,
        }
    }

    /// Whether both confirm one payment request.
    fn same_request(&self, other: &Signed) -> bool {
        matches!(self.kind, Kind::Request { .. }) && self.tx_id == other.tx_id
    }
}

/// A payment the member asks the wallet to sign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Attempt<'a> {
    Ordinary {
        number: u64,
    },
    Certificate,
    /// Confirming the receiver's payment request.
    Request {
        tx_id: &'a str,
    },
}

/// The station's last word on a refused payment it turned out to hold.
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

/// A payment the station refused and the wallet has not seen die.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Refused {
    pub signed: Signed,
    /// The refusal slug the receipt gave.
    pub reason: String,
    /// Set once the station holds it. It then blocks nothing, and stays, to
    /// say what its outbox row does not, until it is finished and that row is
    /// gone.
    pub held: Option<Held>,
}

/// The [`Refused::reason`] of a payment no station had answered when the wallet
/// stopped naming the one it was queued for. It blocks as a refused one does.
pub const UNANSWERED: &str = "unanswered";

impl Refused {
    pub fn noun(&self) -> &'static str {
        if self.reason == UNANSWERED {
            "unanswered payment"
        } else {
            "refused payment"
        }
    }

    /// The last second, by the station's clock, at which it can be admitted,
    /// where the wallet can tell.
    pub fn admissible_until(&self) -> Option<i64> {
        match self.signed.kind {
            Kind::Ordinary { expires_at, .. } | Kind::Request { expires_at } => {
                Some(expires_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS))
            }
            Kind::Certificate {} => None,
        }
    }
}

/// What settled a refused payment.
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

/// A transaction as the station lists it for this member.
pub struct Listed {
    pub state: String,
    /// For a pending one, the station's own last second to confirm it, which
    /// for a certificate-backed spend is its admissibility boundary.
    pub confirmable_until: Option<i64>,
}

/// The station's word on the transactions it has and on the sender's sequence.
/// `next` must be read before the transactions that `listed` answers from, so that
/// a number seen as used includes whichever record used it.
pub struct StationWord<'a> {
    /// The sender's next number.
    pub next: u64,
    /// A transaction the station lists for this member.
    pub listed: &'a dyn Fn(&str) -> Option<Listed>,
    /// A replica lags the writer, so only the writer's silence means anything.
    pub from_writer: bool,
    /// The wallet's clock when it asked. The sealed channel answers only a
    /// request stamped within [`TIMESTAMP_SKEW_SECS`] of the station's clock.
    pub asked_at: i64,
}

/// The wallet's nonce cursor and the refused payments it has not seen settled.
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

    /// The refused payment that forbids signing `next` to `receiver`: one to
    /// them that may still be admitted, and that `next` does not exclude.
    pub fn blocker(&self, receiver: &str, next: Attempt) -> Option<&Refused> {
        self.refused
            .iter()
            .find(|r| r.held.is_none() && r.signed.receiver == receiver && !r.signed.excludes(next))
    }

    /// Puts back what was on record with a station being named again, over
    /// anything another station has since said of the same records.
    pub fn restore(&mut self, theirs: Vec<Refused>) {
        for refused in theirs {
            self.refused
                .retain(|r| r.signed.record_hash != refused.signed.record_hash);
            self.refused.push(refused);
        }
        self.refused
            .sort_by_key(|r| (r.signed.number(), r.signed.record_hash));
    }

    /// Puts `signed`, which no station has answered, on record with the
    /// refused payments.
    pub fn unanswered(&mut self, signed: Signed) {
        let on_record = self
            .refused
            .iter()
            .any(|r| r.signed.record_hash == signed.record_hash);
        if !on_record {
            self.refused.push(Refused {
                signed,
                reason: UNANSWERED.to_string(),
                held: None,
            });
        }
    }

    /// Records that the member stopped carrying `signed`, a copy of which may
    /// still arrive. Its number is freed, but never below `station_next`, so
    /// that the payment which excludes it can be signed.
    pub fn abandoned(&mut self, signed: Signed, station_next: u64) {
        let number = signed.number();
        // A refusal still standing said to submit it again, which nothing will.
        self.refused
            .retain(|r| r.signed.record_hash != signed.record_hash || r.held.is_some());
        self.unanswered(signed);
        if let Some(number) = number {
            self.free(number.max(station_next));
        }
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
    /// payments it settles. `pending` is the payments whose outbox row still
    /// awaits an answer.
    ///
    /// Of a payment already on record and no longer pending, only its admission
    /// counts: an old refusal read again must not move the cursor back.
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
        let uses_number_of = |signed: &Signed| {
            signed
                .number()
                .is_some_and(|n| admitted.iter().any(|a| a.number() == Some(n)))
        };
        let mut dead = BTreeSet::new();
        for (signed, disposition) in &answers {
            let Disposition::Refused { reason } = disposition else {
                continue;
            };
            // Neither says the request went unpaid, since another confirmation
            // of it may have paid: `sync` says.
            let closed = says_closed(*reason);
            if !may_still_land(*reason) && !closed {
                dead.insert(signed.record_hash);
                continue;
            }
            let on_record_as_held = self
                .refused
                .iter()
                .any(|r| r.signed.record_hash == signed.record_hash && r.held.is_some());
            if on_record_as_held
                || uses_number_of(signed)
                || (!closed && admitted.iter().any(|a| signed.same_request(a)))
            {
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
                .sort_by_key(|r| (r.signed.number(), r.signed.record_hash));
            // A final reason here judges only the carriage, and may name a
            // record the log already holds, so `sync` sets the cursor. So it
            // does for a reason this version does not know.
            let leaves_the_number = matches!(
                reason,
                RefusalReason::NonceGap | RefusalReason::Unrecognized
            );
            if !reason.is_final() && !leaves_the_number {
                if let Some(number) = signed.number() {
                    self.free(number);
                }
            }
        }
        for number in admitted.iter().filter_map(|a| a.number()) {
            self.cursor = self.cursor.max(number.saturating_add(1));
        }
        self.settle(|r| {
            if admitted
                .iter()
                .any(|a| a.record_hash == r.signed.record_hash || r.signed.same_request(a))
            {
                Some(Outcome::Admitted(None))
            } else {
                (uses_number_of(&r.signed) || dead.contains(&r.signed.record_hash))
                    .then_some(Outcome::Dead)
            }
        })
    }

    /// The station issued a certificate for a request at `number`.
    pub fn request_admitted(&mut self, number: u64) -> Vec<(Refused, Outcome)> {
        self.settle(|r| (r.signed.number() == Some(number)).then_some(Outcome::Dead))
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

    /// Settles each refused payment the station's word settles. The wallet's
    /// own clock settles none: one may have been admitted before it expired.
    pub fn resolve(&mut self, word: &StationWord) -> Vec<(Refused, Outcome)> {
        self.settle(|r| {
            let listed = (word.listed)(&r.signed.tx_id);
            let station_until = listed.as_ref().and_then(|l| l.confirmable_until);
            // Past the expiry at the station, whatever this clock reads.
            let expired = word.from_writer
                && r.admissible_until()
                    .or(station_until)
                    .is_some_and(|until| word.asked_at > until.saturating_add(TIMESTAMP_SKEW_SECS));
            if let Some(Listed { state, .. }) = listed {
                return match state.as_str() {
                    "cancelled" => Some(Outcome::Cancelled),
                    // The request is listed whether or not it was confirmed.
                    "pending" if matches!(r.signed.kind, Kind::Request { .. }) => {
                        (r.held.is_none() && expired).then_some(Outcome::Dead)
                    }
                    "pending" if expired => Some(Outcome::Lapsed),
                    _ => Some(Outcome::Admitted(Some(state))),
                };
            }
            let number_used = word.from_writer && r.signed.number().is_some_and(|n| word.next > n);
            (r.held.is_none() && (number_used || expired)).then_some(Outcome::Dead)
        })
    }

    /// Drops the records of finished payments (confirmed, or paid nothing)
    /// whose outbox row is gone, given the record hashes of the rows that
    /// remain. One still waiting stays until `sync` settles it.
    pub fn forget_finished(&mut self, rows: &BTreeSet<[u8; 32]>) {
        self.refused.retain(|r| {
            !matches!(r.held, Some(Held::Confirmed | Held::PaidNothing))
                || rows.contains(&r.signed.record_hash)
        });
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
pub fn may_still_land(reason: RefusalReason) -> bool {
    !reason.is_final()
        || matches!(
            reason,
            RefusalReason::OutboxFork | RefusalReason::BadSignature
        )
}

/// Whether `reason` refuses a confirmation because its request was no longer
/// open to one: `tx-closed`, or `tx-confirmed`.
pub fn says_closed(reason: RefusalReason) -> bool {
    matches!(
        reason,
        RefusalReason::TransactionClosed | RefusalReason::AlreadyConfirmed
    )
}

/// What an answer tells a receiver about the certificate-backed payment they
/// deliver (ADR-0042).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Delivery {
    /// The station has it.
    Arrived,
    /// It may still arrive, so it stays pending.
    Retry,
    /// `cert-overspent`, `cert-returned` or `cert-expired`: the receiver has
    /// not been paid.
    NotPaid,
    /// Refused for good for any other reason, which does not say that the
    /// payment can never be made.
    Inconclusive,
}

pub fn delivery(disposition: &Disposition) -> Delivery {
    match disposition {
        d if admits(d) => Delivery::Arrived,
        Disposition::Refused { reason } if may_still_land(*reason) => Delivery::Retry,
        Disposition::Refused {
            reason:
                RefusalReason::CertOverspent | RefusalReason::CertReturned | RefusalReason::CertExpired,
        } => Delivery::NotPaid,
        _ => Delivery::Inconclusive,
    }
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
                receiver: "seller".into(),
                amount_centi: 300,
                kind: Kind::Ordinary {
                    number,
                    expires_at: EXPIRES,
                },
            },
            reason: "debt-floor".into(),
            held: None,
        }
    }

    #[test]
    fn a_dropped_payment_keeps_no_word_of_the_refusal_it_had() {
        let mut numbering = Numbering {
            cursor: 3,
            refused: vec![Refused {
                reason: RefusalReason::Unrecognized.as_slug().into(),
                ..refused(2)
            }],
        };

        numbering.abandoned(refused(2).signed, 2);

        assert_eq!(numbering.cursor, 2);
        let reasons: Vec<_> = numbering
            .refused
            .iter()
            .map(|r| r.reason.as_str())
            .collect();
        assert_eq!(reasons, [UNANSWERED]);
    }

    fn silent_station(next: u64, from_writer: bool, asked_at: i64) -> usize {
        let mut numbering = Numbering {
            cursor: 2,
            refused: vec![refused(2)],
        };
        numbering
            .resolve(&StationWord {
                next,
                listed: &|_| None,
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
                listed: &|_| {
                    Some(Listed {
                        state: state.to_string(),
                        confirmable_until: None,
                    })
                },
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
        assert_eq!(numbering.blocker("seller", Attempt::Certificate), None);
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
    fn only_a_finished_payment_goes_with_its_row() {
        let mut numbering = one_refused();
        numbering.forget_finished(&BTreeSet::new());
        assert_eq!(numbering.refused.len(), 1, "it may still be admitted");
        listed(&mut numbering, "pending", 0);
        numbering.forget_finished(&BTreeSet::new());
        assert_eq!(numbering.refused.len(), 1, "it may still be confirmed");
        listed(&mut numbering, "confirmed", 0);
        numbering.forget_finished(&BTreeSet::from([[1; 32]]));
        assert_eq!(numbering.refused.len(), 1);
        numbering.forget_finished(&BTreeSet::new());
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

    fn of_kind(kind: Kind) -> Refused {
        let mut r = refused(0);
        r.signed.kind = kind;
        r
    }

    #[test]
    fn only_a_payment_the_station_cannot_admit_as_well_is_allowed() {
        let next = [
            Attempt::Ordinary { number: 2 },
            Attempt::Certificate,
            Attempt::Request { tx_id: "ab" },
            Attempt::Request { tx_id: "cd" },
        ];
        let allowed = |kind| {
            let numbering = Numbering {
                cursor: 2,
                refused: vec![of_kind(kind)],
            };
            next.map(|n| numbering.blocker("seller", n).is_none())
        };
        let ordinary = Kind::Ordinary {
            number: 2,
            expires_at: EXPIRES,
        };
        assert_eq!(allowed(ordinary), [true, false, false, false]);
        let request = Kind::Request {
            expires_at: EXPIRES,
        };
        assert_eq!(allowed(request), [false, false, true, false]);
        assert_eq!(allowed(Kind::Certificate {}), [false, false, false, false]);
    }

    #[test]
    fn every_kind_reads_back_as_itself() {
        let stored = [
            of_kind(Kind::Ordinary {
                number: 2,
                expires_at: EXPIRES,
            }),
            of_kind(Kind::Request {
                expires_at: EXPIRES,
            }),
            of_kind(Kind::Certificate {}),
        ];
        let json = serde_json::to_string(&stored).unwrap();
        assert_eq!(Numbering::load(0, Some(&json)).unwrap().refused, stored);
    }

    /// The station lists a cert-backed spend with its admissibility boundary,
    /// and a payment request whether or not it was confirmed.
    #[test]
    fn a_listing_says_what_it_can_of_a_payment_with_no_number() {
        let listed = |kind, state: &str, confirmable_until, asked_at| {
            let mut numbering = Numbering {
                cursor: 0,
                refused: vec![of_kind(kind)],
            };
            let settled = numbering.resolve(&StationWord {
                next: 9,
                listed: &|_| {
                    (!state.is_empty()).then(|| Listed {
                        state: state.to_string(),
                        confirmable_until,
                    })
                },
                from_writer: true,
                asked_at,
            });
            settled.into_iter().map(|(_, o)| o).next()
        };
        let cert = Kind::Certificate {};
        assert_eq!(listed(cert, "", None, i64::MAX), None, "no number, no end");
        let pending = Some(admitted("pending"));
        assert_eq!(listed(cert, "pending", Some(LATE), LATE), pending);
        assert_eq!(
            listed(cert, "pending", Some(EXPIRES), LATE),
            Some(Outcome::Lapsed)
        );

        let request = Kind::Request {
            expires_at: EXPIRES,
        };
        assert_eq!(listed(request, "pending", None, 0), None, "not confirmed");
        assert_eq!(listed(request, "pending", None, LATE), Some(Outcome::Dead));
        assert_eq!(listed(request, "", None, LATE), Some(Outcome::Dead));
        let confirmed = Some(admitted("confirmed"));
        assert_eq!(listed(request, "confirmed", None, 0), confirmed);
    }

    #[test]
    fn a_final_refusal_of_a_payment_still_pending_ends_it() {
        let answer = |reason| Disposition::Refused { reason };
        let mut on_record = of_kind(Kind::Certificate {});
        on_record.reason = "rejected".into();
        let signed = on_record.signed.clone();
        for (reason, left) in [
            (RefusalReason::Rejected, 1),
            (RefusalReason::OutboxFork, 1),
            (RefusalReason::TransactionClosed, 1),
            (RefusalReason::CertExpired, 0),
        ] {
            let mut numbering = Numbering {
                cursor: 2,
                refused: vec![on_record.clone()],
            };
            numbering.receipt(std::slice::from_ref(&signed), &[([1; 32], answer(reason))]);
            assert_eq!(numbering.refused.len(), left, "{reason:?}");
            assert_eq!(numbering.cursor, 2, "it holds no number");
        }
    }

    #[test]
    fn a_confirmation_refused_as_closed_is_kept_until_the_station_says_if_it_paid() {
        let request = Kind::Request {
            expires_at: EXPIRES,
        };
        let signed = |n: u8| Signed {
            record_hash: [n; 32],
            ..of_kind(request).signed
        };
        for reason in [
            RefusalReason::TransactionClosed,
            RefusalReason::AlreadyConfirmed,
        ] {
            let closed = Disposition::Refused { reason };
            let mut alone = Numbering::default();
            alone.receipt(&[signed(2)], &[([2; 32], closed)]);
            assert!(alone.blocker("seller", Attempt::Certificate).is_some());

            let mut beside_the_one_that_paid = Numbering::default();
            beside_the_one_that_paid.receipt(
                &[signed(1), signed(2)],
                &[([1; 32], Disposition::Known { seq: 4 }), ([2; 32], closed)],
            );
            assert_eq!(
                beside_the_one_that_paid.refused[0].held,
                Some(Held::Admitted)
            );
        }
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
