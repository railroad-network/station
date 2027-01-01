//! An exhaustive search for a bill paid twice (ADR-0041 decision 3).
//!
//! One payer's 3.00 payment is refused for a reason that can change. From then
//! on the member pays bills, anyone delivers any signed copy at any time, the
//! wallet reads each receipt late or never, syncs, and time passes. Every
//! reachable state is visited. The station is the real ledger engine and the
//! wallet's decisions are [`Numbering`]'s; the search stands in only for the
//! wallet's store.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::credit::CreditConfig;
use rrn_ledger::engine::Engine;
use rrn_ledger::enrollment::{append_enrollment, EnrollmentAction, EnrollmentBasis};
use rrn_ledger::escrow::{CertId, CertificateRequest};
use rrn_ledger::state::LedgerSnapshot;
use rrn_ledger::transaction::{SignedProposal, TransactionProposal};
use rrn_ledger::Error;
use rrn_protocol::receipt::{Disposition, RefusalReason};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use super::{Numbering, Outcome, Refused, Signed, StationWord};

const T0: i64 = 1_000_000;
/// An ordinary payment signed before the last phase expires here.
const EXPIRES: i64 = T0 + 100_000;
const NEVER: i64 = T0 + 50_000_000;

/// Who bills are owed to. Bill 0 is the refused 3.00 one; the gap scene's
/// undelivered payment is bill 2.
const AMOUNTS: [i64; 3] = [300, 100, 100];

/// The station's time in each phase: the floor is exhausted, then free again,
/// then every earlier ordinary payment is past its expiry.
const PHASE_TIMES: [i64; 3] = [T0 + 100, T0 + 2_000, T0 + 200_000];
const LAST: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Scene {
    /// A pending 15.00 holds the headroom until it lapses, so the 3.00 payment
    /// is refused `debt-floor`.
    Floor,
    /// An earlier 1.00 payment is undelivered, so the 3.00 one is refused
    /// `nonce-gap` until it lands.
    Gap,
}

/// How the wallet under search differs from the real one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flaw {
    None,
    /// Signs whatever it is asked.
    NoGuard,
    /// Also drops a refused payment once its own clock passes the expiry.
    DropsOnOwnClock,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Payment {
    bill: usize,
    cert_backed: bool,
    number: u64,
    signed_phase: u8,
    /// Its position among the payments signed, which dates it.
    order: u8,
}

/// What the member sees of one payment.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Shown {
    Pending,
    Admitted,
    Refused,
}

/// Admitted payments in log order, with the phase of admission.
type Log = Vec<(Payment, u8)>;

#[derive(Clone, PartialEq, Eq, Hash)]
struct State {
    phase: u8,
    wallet: Numbering,
    signed: Vec<Payment>,
    shown: Vec<Shown>,
    /// The station's last answer to each payment, a receipt the wallet may read.
    answers: Vec<Option<Answer>>,
    /// Refused since the log or the phase last changed: asking again is moot.
    tried: Vec<bool>,
    log: Log,
}

/// The station's [`Disposition`], with the equality and hash a state needs.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Answer {
    Admitted,
    Known,
    NonceGap,
    DebtFloor,
    Expired,
}

impl From<Answer> for Disposition {
    fn from(d: Answer) -> Self {
        let refused = |reason| Disposition::Refused { reason };
        match d {
            Answer::Admitted => Disposition::Admitted { seq: 0 },
            Answer::Known => Disposition::Known { seq: 0 },
            Answer::NonceGap => refused(RefusalReason::NonceGap),
            Answer::DebtFloor => refused(RefusalReason::DebtFloor),
            Answer::Expired => refused(RefusalReason::Expired),
        }
    }
}

struct Search {
    scene: Scene,
    flaw: Flaw,
    most_payments: usize,
    station: Keypair,
    payer: Keypair,
    payees: [Keypair; 3],
    cert: CertId,
    answered: HashMap<(Log, u8, Payment), Answer>,
    next_numbers: HashMap<Log, u64>,
}

/// What the search saw, beyond that no bill was paid twice.
#[derive(Default)]
struct Seen {
    states: usize,
    refused_to_sign: usize,
    bill_paid_by_certificate: bool,
    bill_paid_by_replacement: bool,
}

fn address(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

impl Search {
    fn new(scene: Scene, flaw: Flaw, most_payments: usize) -> Self {
        let mut search = Self {
            scene,
            flaw,
            most_payments,
            station: Keypair::generate(),
            payer: Keypair::generate(),
            payees: std::array::from_fn(|_| Keypair::generate()),
            cert: CertId(rrn_crypto::hash::Hash::from_bytes([0; 32])),
            answered: HashMap::new(),
            next_numbers: HashMap::new(),
        };
        search.cert = search.world().1;
        search
    }

    fn engine<'db>(&self, db: &'db Database) -> Engine<'db> {
        Engine::new(db, self.station.clone()).with_credit_config(CreditConfig::default())
    }

    /// A fresh station: the payer holds a 3.00 certificate (number 0) and, in
    /// the floor scene, has a 15.00 payment pending (number 1).
    fn world(&self) -> (Database, CertId) {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        for member in [&self.payer].into_iter().chain(&self.payees) {
            append_enrollment(
                &mut AppendLog::new(&db),
                &self.station,
                address(member),
                EnrollmentAction::Enroll,
                EnrollmentBasis::Pairing,
                0,
            )
            .unwrap();
        }
        let request = CertificateRequest::new(address(&self.payer), 300, 0, T0);
        let cert = self
            .engine(&db)
            .submit_certificate_request(SignedPayload::sign(request, &self.payer), T0)
            .unwrap()
            .payload
            .cert_id;
        if self.scene == Scene::Floor {
            let held = TransactionProposal::new(
                address(&self.payer),
                address(&self.payees[1]),
                1_500,
                None,
                1,
                T0,
                T0 + 1_000,
            );
            self.engine(&db)
                .submit_proposal(SignedProposal::sign(held, &self.payer), T0)
                .unwrap();
        }
        (db, cert)
    }

    fn proposal(&self, p: Payment) -> TransactionProposal {
        let (proposed_at, expires_at) = if p.signed_phase < LAST {
            (T0 + i64::from(p.order), EXPIRES)
        } else {
            (PHASE_TIMES[2] - 10 + i64::from(p.order), NEVER)
        };
        let proposal = TransactionProposal::new(
            address(&self.payer),
            address(&self.payees[p.bill]),
            AMOUNTS[p.bill],
            None,
            p.number,
            proposed_at,
            if p.cert_backed {
                T0 + 604_800
            } else {
                expires_at
            },
        );
        if p.cert_backed {
            proposal.with_certificate(self.cert)
        } else {
            proposal
        }
    }

    /// The facts the wallet keeps of `p`.
    fn facts(&self, p: Payment) -> Signed {
        let proposal = self.proposal(p);
        Signed {
            tx_id: rrn_station::core::hex(&proposal.id.0.to_bytes()),
            record_hash: proposal.id.0.to_bytes(),
            number: proposal.nonce,
            receiver: proposal.receiver.to_string(),
            amount_centi: proposal.amount_centi,
            expires_at: proposal.expires_at,
        }
    }

    fn submit(&self, db: &Database, p: Payment, phase: u8) -> Answer {
        let signed = SignedProposal::sign(self.proposal(p), &self.payer);
        match self
            .engine(db)
            .submit_proposal(signed, PHASE_TIMES[usize::from(phase)])
        {
            Ok(()) => Answer::Admitted,
            Err(Error::DuplicateProposal) => Answer::Known,
            Err(Error::BadNonce { .. }) => Answer::NonceGap,
            Err(Error::DebtFloorExceeded { .. }) => Answer::DebtFloor,
            Err(Error::Expired) => Answer::Expired,
            Err(other) => panic!("unexpected refusal: {other:?}"),
        }
    }

    fn replay(&self, log: &[(Payment, u8)]) -> Database {
        let db = self.world().0;
        for (p, phase) in log {
            assert_eq!(self.submit(&db, *p, *phase), Answer::Admitted);
        }
        db
    }

    fn station_answer(&mut self, s: &State, p: Payment) -> Answer {
        let key = (s.log.clone(), s.phase, p);
        if let Some(answer) = self.answered.get(&key) {
            return *answer;
        }
        let answer = self.submit(&self.replay(&s.log), p, s.phase);
        self.answered.insert(key, answer);
        answer
    }

    fn station_next(&mut self, log: &[(Payment, u8)]) -> u64 {
        if let Some(next) = self.next_numbers.get(log) {
            return *next;
        }
        let db = self.replay(log);
        let next = LedgerSnapshot::derive(&AppendLog::new(&db), &self.station.public_key())
            .unwrap()
            .next_nonce(&self.payer.public_key().to_bytes());
        self.next_numbers.insert(log.to_vec(), next);
        next
    }

    fn start(&self) -> State {
        let mut signed = Vec::new();
        if self.scene == Scene::Gap {
            signed.push(Payment {
                bill: 2,
                cert_backed: false,
                number: 1,
                signed_phase: 0,
                order: 0,
            });
        }
        signed.push(Payment {
            bill: 0,
            cert_backed: false,
            number: 2,
            signed_phase: 0,
            order: signed.len() as u8,
        });
        State {
            phase: 0,
            wallet: Numbering {
                cursor: 3,
                refused: Vec::new(),
            },
            shown: vec![Shown::Pending; signed.len()],
            answers: vec![None; signed.len()],
            tried: vec![false; signed.len()],
            signed,
            log: Vec::new(),
        }
    }

    fn pending_numbers(s: &State) -> BTreeSet<u64> {
        s.signed
            .iter()
            .zip(&s.shown)
            .filter(|(p, shown)| !p.cert_backed && **shown == Shown::Pending)
            .map(|(p, _)| p.number)
            .collect()
    }

    fn mark_admitted(&self, s: &mut State, settled: &[(Refused, Outcome)]) {
        for (refused, outcome) in settled {
            if matches!(outcome, Outcome::Admitted(_)) {
                for (i, p) in s.signed.iter().enumerate() {
                    if self.facts(*p) == refused.signed {
                        s.shown[i] = Shown::Admitted;
                    }
                }
            }
        }
    }

    /// The member pays a bill: the 1.00 one once, and any bill again once every
    /// payment of it shows as refused.
    fn payments(&mut self, s: &State, next: &mut Vec<State>, seen: &mut Seen) {
        if s.signed.len() >= self.most_payments {
            return;
        }
        for bill in 0..AMOUNTS.len() {
            let mut earlier = s
                .signed
                .iter()
                .zip(&s.shown)
                .filter(|(p, _)| p.bill == bill)
                .map(|(_, shown)| *shown)
                .peekable();
            let first = earlier.peek().is_none();
            if (first && bill != 1) || !earlier.all(|shown| shown == Shown::Refused) {
                continue;
            }
            for cert_backed in [false, true] {
                let cert_used = s.signed.iter().any(|p| p.cert_backed);
                if cert_backed && (bill != 0 || cert_used) {
                    continue;
                }
                let number = if cert_backed {
                    0
                } else {
                    s.wallet.next_number(&Self::pending_numbers(s))
                };
                let receiver = address(&self.payees[bill]).to_string();
                if self.flaw != Flaw::NoGuard
                    && s.wallet
                        .blocker(&receiver, (!cert_backed).then_some(number))
                        .is_some()
                {
                    seen.refused_to_sign += 1;
                    continue;
                }
                let mut n = s.clone();
                n.signed.push(Payment {
                    bill,
                    cert_backed,
                    number,
                    signed_phase: n.phase,
                    order: n.signed.len() as u8,
                });
                n.shown.push(Shown::Pending);
                n.answers.push(None);
                n.tried.push(false);
                if !cert_backed {
                    n.wallet.signed(number);
                }
                next.push(n);
            }
        }
    }

    /// Anyone presents any signed copy that is not on the log.
    fn deliveries(&mut self, s: &State, next: &mut Vec<State>) {
        for (i, p) in s.signed.iter().enumerate() {
            if s.tried[i] || s.log.iter().any(|(logged, _)| logged == p) {
                continue;
            }
            let answer = self.station_answer(s, *p);
            let mut n = s.clone();
            n.answers[i] = Some(answer);
            if answer == Answer::Admitted {
                n.log.push((*p, s.phase));
                n.tried.fill(false);
            } else {
                n.tried[i] = true;
            }
            next.push(n);
        }
    }

    /// A receipt reaches the wallet, however late or often.
    fn receipts(&self, s: &State, next: &mut Vec<State>) {
        let pending: Vec<Signed> = s
            .signed
            .iter()
            .zip(&s.shown)
            .filter(|(p, shown)| !p.cert_backed && **shown == Shown::Pending)
            .map(|(p, _)| self.facts(*p))
            .collect();
        for (i, p) in s.signed.iter().enumerate() {
            // Whoever carries a copy can carry it badly, and hand the wallet
            // the station's refusal of the carriage. Searched in one scene,
            // where it takes the space from thousands of states to tens of them.
            if self.scene == Scene::Floor && !p.cert_backed && s.shown[i] == Shown::Pending {
                let forked = Disposition::Refused {
                    reason: RefusalReason::OutboxFork,
                };
                let mut n = s.clone();
                n.shown[i] = Shown::Refused;
                let outcome = (self.facts(*p).record_hash, forked);
                let settled = n.wallet.receipt(&pending, &[outcome]);
                self.mark_admitted(&mut n, &settled);
                next.push(n);
            }
            let Some(answer) = s.answers[i] else { continue };
            let admitted = matches!(answer, Answer::Admitted | Answer::Known);
            // A refused cert-backed spend is not kept on record yet.
            if p.cert_backed && !admitted {
                continue;
            }
            let mut n = s.clone();
            if s.shown[i] == Shown::Pending {
                n.shown[i] = if admitted {
                    Shown::Admitted
                } else {
                    Shown::Refused
                };
            }
            if !p.cert_backed {
                let outcome = (self.facts(*p).record_hash, answer.into());
                let settled = n.wallet.receipt(&pending, &[outcome]);
                self.mark_admitted(&mut n, &settled);
            }
            if n != *s {
                next.push(n);
            }
        }
    }

    fn sync(&mut self, s: &State, next: &mut Vec<State>) {
        let station_next = self.station_next(&s.log);
        let listed: HashSet<String> = s.log.iter().map(|(p, _)| self.facts(*p).tx_id).collect();
        let mut n = s.clone();
        n.wallet
            .synced(station_next, !Self::pending_numbers(s).is_empty());
        let settled = n.wallet.resolve(&StationWord {
            next: station_next,
            // The receiver confirms whatever is admitted.
            state: &|tx_id| listed.contains(tx_id).then(|| "confirmed".to_string()),
            from_writer: true,
            asked_at: PHASE_TIMES[usize::from(s.phase)],
        });
        self.mark_admitted(&mut n, &settled);
        next.push(n);
    }

    fn time_passes(&self, s: &State, next: &mut Vec<State>) {
        if s.phase == LAST {
            return;
        }
        let mut n = s.clone();
        n.phase = match self.scene {
            Scene::Floor => s.phase + 1,
            Scene::Gap => LAST,
        };
        n.tried.fill(false);
        if n.phase == LAST && self.flaw == Flaw::DropsOnOwnClock {
            n.wallet.refused.clear();
        }
        next.push(n);
    }

    /// Visits every reachable state, breadth first, until a bill is on the log
    /// twice. `Err` holds what was on the log then.
    fn run(&mut self) -> Result<Seen, Vec<Payment>> {
        let mut seen = Seen::default();
        let start = self.start();
        let mut visited = HashSet::from([start.clone()]);
        let mut queue = VecDeque::from([start]);
        while let Some(s) = queue.pop_front() {
            let mut next = Vec::new();
            self.payments(&s, &mut next, &mut seen);
            self.deliveries(&s, &mut next);
            self.receipts(&s, &mut next);
            self.sync(&s, &mut next);
            self.time_passes(&s, &mut next);
            for n in next {
                if !visited.insert(n.clone()) {
                    continue;
                }
                for bill in 0..AMOUNTS.len() {
                    let paid: Vec<Payment> = n
                        .log
                        .iter()
                        .map(|(p, _)| *p)
                        .filter(|p| p.bill == bill)
                        .collect();
                    if paid.len() > 1 {
                        return Err(paid);
                    }
                    if let (0, [p]) = (bill, paid.as_slice()) {
                        seen.bill_paid_by_certificate |= p.cert_backed;
                        seen.bill_paid_by_replacement |= !p.cert_backed && p.number != 2;
                        seen.bill_paid_by_replacement |= !p.cert_backed && p.signed_phase > 0;
                    }
                }
                queue.push_back(n);
            }
        }
        seen.states = visited.len();
        Ok(seen)
    }
}

/// The wallet's decisions keep every bill at one payment, without blocking a
/// bill for ever.
fn holds(scene: Scene, most_payments: usize) {
    let seen = Search::new(scene, Flaw::None, most_payments)
        .run()
        .unwrap_or_else(|paid| panic!("one bill paid twice: {paid:?}"));
    assert!(seen.refused_to_sign > 0);
    assert!(seen.bill_paid_by_certificate && seen.bill_paid_by_replacement);
}

/// The deep lane (`PROPTEST_CASES`) searches the gap scene one payment further.
fn deeper() -> usize {
    usize::from(std::env::var_os("PROPTEST_CASES").is_some())
}

#[test]
fn no_bill_is_paid_twice_after_a_refusal_at_the_floor() {
    holds(Scene::Floor, 3);
}

#[test]
fn no_bill_is_paid_twice_after_a_refusal_for_a_gap() {
    holds(Scene::Gap, 4 + deeper());
}

#[test]
fn without_the_guard_the_search_finds_a_bill_paid_twice() {
    for (scene, most_payments) in [(Scene::Floor, 3), (Scene::Gap, 4)] {
        let found = Search::new(scene, Flaw::NoGuard, most_payments).run();
        assert!(found.is_err(), "{scene:?}");
    }
}

#[test]
fn dropping_on_the_wallets_clock_lets_a_bill_be_paid_twice() {
    let found = Search::new(Scene::Floor, Flaw::DropsOnOwnClock, 3).run();
    assert!(found.is_err());
}
