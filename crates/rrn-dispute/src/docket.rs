//! What each open case asks of a member, and by when (ADR-0048).
//!
//! A [`Docket`] folds every case once from one state of the log, keeping what
//! the clock does not change, and answers any member from it without reading the
//! log again. A handle that [keeps caches](Database::keep_caches) folds once per
//! log entry.

use std::cell::OnceCell;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::PublicKey;
use rrn_identity::address::Address;
use rrn_ledger::cache::ledger;
use rrn_ledger::escrow::VerdictDecision;
use rrn_ledger::state::TransactionState;
use rrn_ledger::transaction::TransactionId;
use rrn_reputation::staking::grace_electorate_asof;
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry};
use serde::{Deserialize, Serialize};

use crate::equivocation::{current_rounds, CurrentRound};
use crate::escalation::{
    enough_voters, escalation_ballots, escalation_close, escalation_electorate, escalation_of,
};
use crate::panel::{can_decide, CalledJuror};
use crate::resolution::{appeal_deadline, JuryRecord};
use crate::sortition::{
    calling_order, closed_dispute, disputed_info_from_snapshot, ClosedDispute, DisputedInfo,
};
use crate::{DisputeParams, Result, DEFAULT_DISPUTE_WINDOW_SECONDS};

/// The most cards one reply lists. The rest are only counted.
pub const MAX_CARDS: usize = 50;

/// How long after a case closes its outcome stays listed.
pub const CLOSED_CARD_SECONDS: i64 = DEFAULT_DISPUTE_WINDOW_SECONDS;

/// What a case is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardKind {
    /// A disputed payment.
    Payment,
    /// A proven equivocation (ADR-0025).
    Equivocation,
}

/// The part the reader has in a case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CardRole {
    /// The payment's sender.
    Payer,
    /// The payment's receiver.
    Payee,
    /// Called to the jury.
    Juror,
    /// May vote, or has voted, in the community vote open on it.
    Voter,
    /// The member an equivocation case is about.
    Accused,
}

/// Where a case stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The jury is not called yet: the other side still has time to answer.
    Answering,
    /// No ruling yet.
    Jury,
    /// The jury has ruled and the ruling has not taken effect.
    Ruled,
    /// A party has put it to the community.
    Community,
    Closed,
}

/// What a case asks of the reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Move {
    /// Give their side of a dispute raised against them.
    Answer,
    /// Rule as a juror.
    Rule,
    /// Appeal a ruling that went against them.
    Appeal,
    /// Put a dispute no jury can decide to the community.
    AskCommunity,
    Vote,
}

/// How a closed case ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The disputed payment was cancelled.
    Cancelled,
    /// The disputed payment stood.
    Stood,
    /// The jury upheld the proof of equivocation.
    Confirmed,
    /// The jury rejected it, and the penalty is lifted.
    Overturned,
    /// No jury ruled in time on an equivocation, and the penalty stands.
    Lapsed,
}

/// One case as one member may list it: no amount, name, member text or count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    /// The disputed transaction's id, or the equivocation case's, hex.
    pub case_id: String,
    /// What the case is about.
    pub kind: CardKind,
    /// The reader's part in it.
    pub role: CardRole,
    /// Where it stands.
    pub stage: Stage,
    /// What is asked of the reader now.
    pub your_move: Option<Move>,
    /// The date to make that move by. For a juror within their first days this
    /// is when one more member is called; they can still rule afterwards.
    pub move_by: Option<i64>,
    /// When the case ends if nobody else acts, or when it closed.
    pub ends_at: i64,
    /// How a closed case ended.
    pub outcome: Option<Outcome>,
}

/// A member's cards: the ones that ask for a move, soonest first, then the other
/// open ones, soonest to end first, then the closed ones, newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cases {
    /// At most [`MAX_CARDS`].
    pub cards: Vec<Card>,
    /// How many more there are.
    pub more: usize,
}

impl Cases {
    fn of(mut cards: Vec<Card>) -> Self {
        cards.sort_by_cached_key(|card| {
            let (group, date) = match (card.move_by, card.outcome) {
                (Some(by), _) => (0, by),
                (None, None) => (1, card.ends_at),
                (None, Some(_)) => (2, card.ends_at.saturating_neg()),
            };
            (group, date, card.case_id.clone())
        });
        let more = cards.len().saturating_sub(MAX_CARDS);
        cards.truncate(MAX_CARDS);
        Self { cards, more }
    }
}

struct Vote {
    admitted_at: i64,
    electorate: HashSet<Address>,
    voted: HashSet<Address>,
}

struct OpenDispute {
    tx_id: TransactionId,
    info: DisputedInfo,
    jury: JuryRecord,
    vote: Option<Vote>,
}

/// Every case, as one state of the log holds it.
pub struct Docket {
    params: DisputeParams,
    founders: Vec<Address>,
    /// The log position it was folded at.
    tail_seq: u64,
    open: Vec<OpenDispute>,
    closed: Vec<(TransactionId, ClosedDispute)>,
    accusations: Vec<CurrentRound>,
}

impl Docket {
    /// The docket this handle folded earlier, if the log has not changed since.
    pub fn kept(
        db: &Database,
        params: &DisputeParams,
        anchor: &[u8],
        station: &PublicKey,
    ) -> Result<Option<Arc<Docket>>> {
        if db.in_transaction() {
            return Ok(None);
        }
        let data_version = db.data_version()?;
        let tail = AppendLog::new(db).tail()?;
        Ok(db
            .with_cache(|cache: &mut DocketCache| {
                cache
                    .kept
                    .as_ref()
                    .filter(|kept| {
                        kept.station == *station
                            && kept.anchor == anchor
                            && kept.docket.params == *params
                            && kept.data_version == data_version
                            && kept.tail == tail
                    })
                    .map(|kept| Arc::clone(&kept.docket))
            })
            .flatten())
    }

    /// Folds every case from the log, and keeps the result for [`kept`](Self::kept).
    /// `founders` are the effective Charter's, which only the log changes.
    pub fn fold(
        db: &Database,
        founders: &[Address],
        params: &DisputeParams,
        anchor: &[u8],
        station: &PublicKey,
    ) -> Result<Arc<Docket>> {
        let log = AppendLog::new(db);
        let data_version = db.data_version()?;
        let tail = log.tail()?;
        if db.in_transaction() {
            let draws = &mut Draws::default();
            let docket = Self::read(db, founders, params, anchor, station, tail.as_ref(), draws)?;
            return Ok(Arc::new(docket));
        }
        let previous = db
            .with_cache(|cache: &mut DocketCache| {
                cache.folds += 1;
                cache
                    .kept
                    .take()
                    .map(|kept| (kept, std::mem::take(&mut cache.draws)))
            })
            .flatten();
        let mut draws = match previous {
            Some((kept, draws))
                if kept.draws_still_hold(&log, station, anchor, founders, data_version)? =>
            {
                draws
            }
            _ => Draws::default(),
        };
        let docket = Arc::new(Self::read(
            db,
            founders,
            params,
            anchor,
            station,
            tail.as_ref(),
            &mut draws,
        )?);
        // A commit by another connection while folding can mix two states.
        if db.data_version()? == data_version {
            db.with_cache(|cache: &mut DocketCache| {
                cache.draws = draws;
                cache.kept = Some(Kept {
                    station: *station,
                    anchor: anchor.to_vec(),
                    founders: founders.to_vec(),
                    data_version,
                    tail,
                    docket: Arc::clone(&docket),
                });
            });
        }
        Ok(docket)
    }

    #[doc(hidden)]
    pub fn fold_count(db: &Database) -> u64 {
        db.with_cache(|cache: &mut DocketCache| cache.folds)
            .unwrap_or(0)
    }

    fn read(
        db: &Database,
        founders: &[Address],
        params: &DisputeParams,
        anchor: &[u8],
        station: &PublicKey,
        tail: Option<&LogEntry>,
        draws: &mut Draws,
    ) -> Result<Docket> {
        let snapshot = ledger(db, station)?;
        let mut open = Vec::new();
        let mut closed = Vec::new();
        for (tx_id, state) in snapshot.iter() {
            if !matches!(state, TransactionState::Disputed { .. }) {
                closed.extend(closed_dispute(&snapshot, tx_id).map(|c| (*tx_id, c)));
                continue;
            }
            let info = disputed_info_from_snapshot(&snapshot, tx_id)?;
            let order = draws.order(tx_id.0, info.opened_seq, || {
                calling_order(db, founders, tx_id, &info, anchor, station)
            })?;
            let jury = JuryRecord::read(db, tx_id, &info, order)?;
            let vote = escalation_of(db, tx_id, info.opened_seq)?
                .map(|(_, admitted_at, seq)| -> Result<Vote> {
                    let electorate = draws.electorate(tx_id.0, seq, || {
                        escalation_electorate(db, founders, &info, admitted_at, seq, station)
                    })?;
                    Ok(Vote {
                        admitted_at,
                        electorate,
                        voted: escalation_ballots(db, tx_id, seq)?.into_keys().collect(),
                    })
                })
                .transpose()?;
            open.push(OpenDispute {
                tx_id: *tx_id,
                jury,
                info,
                vote,
            });
        }
        Ok(Docket {
            params: *params,
            founders: founders.to_vec(),
            tail_seq: tail.map_or(0, |entry| entry.seq),
            open,
            closed,
            accusations: current_rounds(db, founders, params, anchor, station, draws)?,
        })
    }

    /// The cards `who` has as of `now`. `db` and `station` are the ones it was
    /// folded with, read only to learn who could vote on a vote not yet opened:
    /// that changes with time alone.
    pub fn cases_for(
        &self,
        db: &Database,
        station: &PublicKey,
        who: &Address,
        now: i64,
    ) -> Result<Cases> {
        // Who could vote on a vote admitted now, as the write gate would judge it
        // (ADR-0045), before the parties are taken out. Scored once, if asked.
        let voters = OnceCell::new();
        let could_overturn = |info: &DisputedInfo| -> Result<bool> {
            let everyone: &Vec<Address> = match voters.get() {
                Some(everyone) => everyone,
                None => {
                    let scored =
                        grace_electorate_asof(db, &self.founders, now, self.tail_seq, station)?;
                    voters.get_or_init(|| scored)
                }
            };
            let parties = [info.sender, info.receiver];
            Ok(enough(
                everyone.iter().filter(|v| !parties.contains(v)).count(),
            ))
        };
        let mut cards = Vec::new();
        for case in &self.open {
            cards.extend(case.card(who, &self.params, now, could_overturn)?);
        }
        cards.extend(
            self.closed
                .iter()
                .filter_map(|(tx_id, case)| closed_card(tx_id, case, who, now)),
        );
        cards.extend(
            self.accusations
                .iter()
                .filter_map(|round| equivocation_card(round, who, &self.params, now)),
        );
        Ok(Cases::of(cards))
    }
}

fn enough(voters: usize) -> bool {
    enough_voters(u32::try_from(voters).unwrap_or(u32::MAX))
}

impl OpenDispute {
    fn card(
        &self,
        who: &Address,
        params: &DisputeParams,
        now: i64,
        could_overturn: impl Fn(&DisputedInfo) -> Result<bool>,
    ) -> Result<Option<Card>> {
        let info = &self.info;
        let jury = self.jury.at(info, params, now);
        let ruling = jury.panel.decision;
        let closes_at = info.closes_at(params);
        let vote = self
            .vote
            .as_ref()
            .map(|vote| (vote, escalation_close(vote.admitted_at, params)));
        let ballot = vote.filter(|(vote, closes)| now <= *closes && vote.electorate.contains(who));
        let may_still_vote = ballot.is_some_and(|(vote, _)| !vote.voted.contains(who));
        let called = jury.panel.called.iter().find(|c| c.juror == *who);

        let role = if *who == info.sender {
            CardRole::Payer
        } else if *who == info.receiver {
            CardRole::Payee
        } else if may_still_vote {
            CardRole::Voter
        } else if called.is_some() {
            CardRole::Juror
        } else if ballot.is_some() {
            CardRole::Voter
        } else {
            return Ok(None);
        };

        let appeal_by = ruling.map(|ruling| appeal_deadline(ruling.at, params));
        let ends_at = vote
            .map(|(_, closes)| closes)
            .or(appeal_by)
            .unwrap_or(closes_at);
        let stage = if vote.is_some() {
            Stage::Community
        } else if ruling.is_some() {
            Stage::Ruled
        } else if now < self.jury.start(info, params).at {
            Stage::Answering
        } else {
            Stage::Jury
        };

        let ask = match role {
            CardRole::Payer | CardRole::Payee => {
                let loser = ruling.map(|ruling| info.losing_side(ruling.outcome));
                let unanswered = info.opened_at.saturating_add(params.answer_seconds);
                match appeal_by {
                    Some(by) => (vote.is_none()
                        && loser == Some(*who)
                        && now <= by
                        && could_overturn(info)?)
                    .then_some((Move::Appeal, by)),
                    None if *who == info.raiser => (vote.is_none()
                        && !can_decide(jury.pool_size, params)
                        && now <= closes_at
                        && could_overturn(info)?)
                    .then_some((Move::AskCommunity, closes_at)),
                    None => (!self.jury.answered() && now <= ends_at).then_some((
                        Move::Answer,
                        if now < unanswered {
                            unanswered
                        } else {
                            ends_at
                        },
                    )),
                }
            }
            CardRole::Voter => ballot
                .filter(|(vote, _)| may_still_vote && enough(vote.electorate.len()))
                .map(|(_, closes)| (Move::Vote, closes)),
            CardRole::Juror => called
                .filter(|_| {
                    ruling.is_none()
                        && can_decide(jury.pool_size, params)
                        && jury.panel.may_rule(who)
                        && now <= closes_at
                })
                .map(|called| (Move::Rule, juror_due(called, closes_at, params, now))),
            CardRole::Accused => None,
        };

        Ok(Some(Card {
            case_id: self.tx_id.0.to_string(),
            kind: CardKind::Payment,
            role,
            stage,
            your_move: ask.map(|(your_move, _)| your_move),
            move_by: ask.map(|(_, by)| by),
            ends_at,
            outcome: None,
        }))
    }
}

fn juror_due(called: &CalledJuror, last_ruling_at: i64, params: &DisputeParams, now: i64) -> i64 {
    let next_call = called
        .called_at
        .saturating_add(params.juror_response_seconds);
    if now <= next_call {
        next_call.min(last_ruling_at)
    } else {
        last_ruling_at
    }
}

fn closed_card(
    tx_id: &TransactionId,
    case: &ClosedDispute,
    who: &Address,
    now: i64,
) -> Option<Card> {
    let role = if *who == case.info.sender {
        CardRole::Payer
    } else if *who == case.info.receiver {
        CardRole::Payee
    } else {
        return None;
    };
    let outcome = if case.cancelled {
        Outcome::Cancelled
    } else {
        Outcome::Stood
    };
    outcome_card(
        tx_id.0,
        CardKind::Payment,
        role,
        outcome,
        case.closed_at,
        now,
    )
}

fn outcome_card(
    case_id: Hash,
    kind: CardKind,
    role: CardRole,
    outcome: Outcome,
    closed_at: i64,
    now: i64,
) -> Option<Card> {
    (now < closed_at.saturating_add(CLOSED_CARD_SECONDS)).then(|| Card {
        case_id: case_id.to_string(),
        kind,
        role,
        stage: Stage::Closed,
        your_move: None,
        move_by: None,
        ends_at: closed_at,
        outcome: Some(outcome),
    })
}

fn equivocation_card(
    round: &CurrentRound,
    who: &Address,
    params: &DisputeParams,
    now: i64,
) -> Option<Card> {
    let (panel, decision) = round.at(params, now);
    let closes_at = round.closes_at(params);
    let closed = match decision {
        Some(decision) => Some((
            match decision {
                VerdictDecision::Confirm => Outcome::Confirmed,
                VerdictDecision::Overturn => Outcome::Overturned,
            },
            panel.decision.map_or(closes_at, |ruling| ruling.at),
        )),
        None => (now >= closes_at).then_some((Outcome::Lapsed, closes_at)),
    };
    if let Some((outcome, closed_at)) = closed {
        return (*who == round.subject)
            .then(|| {
                outcome_card(
                    round.case_id.0,
                    CardKind::Equivocation,
                    CardRole::Accused,
                    outcome,
                    closed_at,
                    now,
                )
            })
            .flatten();
    }

    let called = panel.called.iter().find(|c| c.juror == *who);
    let role = if *who == round.subject {
        CardRole::Accused
    } else if called.is_some() {
        CardRole::Juror
    } else {
        return None;
    };
    let last_ballot_at = round.last_ballot_at(params);
    let ask = called
        .filter(|_| can_decide(round.pool_size(), params) && panel.may_rule(who))
        .map(|called| (Move::Rule, juror_due(called, last_ballot_at, params, now)));
    Some(Card {
        case_id: round.case_id.0.to_string(),
        kind: CardKind::Equivocation,
        role,
        stage: Stage::Jury,
        your_move: ask.map(|(your_move, _)| your_move),
        move_by: ask.map(|(_, by)| by),
        ends_at: closes_at,
        outcome: None,
    })
}

/// Who a case drew on at a log position: a jury's calling order, or the members
/// who may vote. The position fixes each one, and working one out replays the
/// log up to it, which is the costly part of a case.
#[derive(Default)]
pub(crate) struct Draws {
    orders: HashMap<(Hash, u64), Vec<Address>>,
    electorates: HashMap<(Hash, u64), HashSet<Address>>,
}

impl Draws {
    pub(crate) fn order(
        &mut self,
        case: Hash,
        seq: u64,
        draw: impl FnOnce() -> Result<Vec<Address>>,
    ) -> Result<Vec<Address>> {
        kept_or(&mut self.orders, (case, seq), draw)
    }

    pub(crate) fn electorate(
        &mut self,
        case: Hash,
        seq: u64,
        derive: impl FnOnce() -> Result<HashSet<Address>>,
    ) -> Result<HashSet<Address>> {
        kept_or(&mut self.electorates, (case, seq), derive)
    }
}

fn kept_or<T: Clone>(
    map: &mut HashMap<(Hash, u64), T>,
    key: (Hash, u64),
    derive: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if let Some(kept) = map.get(&key) {
        return Ok(kept.clone());
    }
    let derived = derive()?;
    map.insert(key, derived.clone());
    Ok(derived)
}

#[derive(Default)]
struct DocketCache {
    kept: Option<Kept>,
    draws: Draws,
    folds: u64,
}

struct Kept {
    station: PublicKey,
    anchor: Vec<u8>,
    founders: Vec<Address>,
    data_version: i64,
    tail: Option<LogEntry>,
    docket: Arc<Docket>,
}

impl Kept {
    /// A draw is fixed by the log up to its case's opening, so one made earlier
    /// holds for as long as the log has only grown.
    fn draws_still_hold(
        &self,
        log: &AppendLog,
        station: &PublicKey,
        anchor: &[u8],
        founders: &[Address],
        data_version: i64,
    ) -> Result<bool> {
        let same_inputs = self.station == *station
            && self.anchor == anchor
            && self.founders == founders
            && self.data_version == data_version;
        Ok(same_inputs
            && match &self.tail {
                Some(last) => log.get(last.seq)?.as_ref() == Some(last),
                None => true,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card(case_id: u32, move_by: Option<i64>, ends_at: i64, closed: bool) -> Card {
        Card {
            case_id: format!("{case_id:04}"),
            kind: CardKind::Payment,
            role: CardRole::Payer,
            stage: if closed { Stage::Closed } else { Stage::Jury },
            your_move: move_by.map(|_| Move::Rule),
            move_by,
            ends_at,
            outcome: closed.then_some(Outcome::Stood),
        }
    }

    #[test]
    fn a_list_past_fifty_keeps_what_needs_the_member_soonest() {
        let mut cards: Vec<Card> = (0..48).map(|i| card(i, None, 10, false)).collect();
        cards.extend([
            card(100, None, 5, true),
            card(101, None, 8, true),
            card(102, Some(90), 90, false),
            card(103, Some(40), 95, false),
        ]);
        let listed = Cases::of(cards);

        assert_eq!((listed.cards.len(), listed.more), (MAX_CARDS, 2));
        let ids: Vec<&str> = listed.cards.iter().map(|c| c.case_id.as_str()).collect();
        assert_eq!(ids[..3], ["0103", "0102", "0000"]);
        assert_eq!(ids[49], "0047", "the closed cards go first");
    }
}
