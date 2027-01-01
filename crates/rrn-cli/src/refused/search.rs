//! An exhaustive search for a bill paid twice (ADR-0041 decision 3), and for a
//! receiver told the wrong thing about a payment they deliver (ADR-0042).
//!
//! One payer's 3.00 payment is refused for a reason that can change: an
//! ordinary proposal, a cert-backed spend, or the confirmation of a payment
//! request. From then on the member pays bills, anyone delivers any signed copy
//! at any time, the wallet reads each receipt late or never, syncs, and time
//! passes. The receiver of a cert-backed spend delivers their own copy of it
//! and reads their own receipts. Every reachable state is visited. The station
//! is the real ledger engine and the wallets' decisions are [`Numbering`]'s and
//! [`delivery`]'s; the search stands in only for the wallets' stores.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::credit::CreditConfig;
use rrn_ledger::engine::Engine;
use rrn_ledger::enrollment::{append_enrollment, EnrollmentAction, EnrollmentBasis};
use rrn_ledger::escrow::{spend_admissible_until, CertId, CertificateRequest};
use rrn_ledger::state::LedgerSnapshot;
use rrn_ledger::transaction::{
    SignedConfirmation, SignedProposal, TransactionConfirmation, TransactionProposal,
};
use rrn_ledger::Error;
use rrn_protocol::receipt::{Disposition, RefusalReason};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use rrn_storage::migrations;

use super::{
    delivery, may_still_land, Attempt, Delivery, Kind, Listed, Numbering, Outcome, Refused, Signed,
    StationWord,
};

const T0: i64 = 1_000_000;
/// An ordinary payment or request signed before the last phase expires here.
const EXPIRES: i64 = T0 + 100_000;
const NEVER: i64 = T0 + 50_000_000;
const CERT_EXPIRES: i64 = T0 + 604_800;

/// Who bills are owed to. Bill 0 is the refused 3.00 one; the gap scene's
/// undelivered payment is bill 2.
const AMOUNTS: [i64; 3] = [300, 100, 100];

const LAST: u8 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Scene {
    /// A pending 15.00 holds the headroom until it lapses, so the 3.00 payment
    /// is refused `debt-floor`.
    Floor,
    /// An earlier 1.00 payment is undelivered, so the 3.00 one is refused
    /// `nonce-gap` until it lands.
    Gap,
    /// The station's clock is behind, so the 3.00 cert-backed spend is refused
    /// `rejected` (future-dated) until it is put right.
    SlowClock,
    /// The 3.00 bill is the payee's payment request, and confirming it is
    /// refused `debt-floor` like the floor scene.
    Request,
}

impl Scene {
    /// The station's time in each phase: what refuses the first payment holds,
    /// then it does not, then the first payment can never be admitted.
    fn time(self, phase: u8) -> i64 {
        let times = match self {
            Scene::Floor | Scene::Gap | Scene::Request => [T0 + 100, T0 + 2_000, T0 + 200_000],
            Scene::SlowClock => [T0 - 2_000, T0 + 2_000, T0 + 3_000_000],
        };
        times[usize::from(phase)]
    }

    /// Enough for two 3.00 spends where one is retried, so that the cap is not
    /// what stops the second.
    fn cap(self) -> i64 {
        match self {
            Scene::SlowClock => 2 * AMOUNTS[0],
            _ => AMOUNTS[0],
        }
    }
}

/// How the wallet under search differs from the real one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Flaw {
    None,
    /// Signs whatever it is asked.
    NoGuard,
    /// Also drops a refused payment once its own clock passes the expiry.
    DropsOnOwnClock,
    /// Keeps no record of a refused cert-backed spend.
    ForgetsCertificateSpends,
    /// Keeps no record of a refused confirmation of a payment request.
    ForgetsConfirmations,
    /// Keeps no record of an ordinary payment the member dropped.
    ForgetsAbandoned,
    /// Signs an ordinary payment beside a refused cert-backed spend.
    OrdinaryBesideCertificate,
    /// Signs a second cert-backed spend beside a refused one.
    CertificateBesideCertificate,
    /// Tells a receiver they are not paid on any final refusal.
    GivesUpOnAnyFinal,
    /// Tells a receiver they are not paid on a refusal the wallet should retry.
    GivesUpOnRetry,
}

/// Which record pays.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum How {
    Ordinary { number: u64 },
    Certificate { nonce: u64 },
    Confirmation,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Payment {
    bill: usize,
    how: How,
    signed_phase: u8,
    /// Its position among the payments signed, which dates it.
    order: u8,
}

/// What the member sees of one payment.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Shown {
    Pending,
    Admitted,
    /// Refused for now, its row still pending: every submit carries it again.
    Retrying,
    /// Refused, its row closed.
    Refused,
    /// Dropped by the member: its row takes only an admission.
    Abandoned,
}

impl Payment {
    fn numbered(self) -> bool {
        matches!(self.how, How::Ordinary { .. })
    }

    /// Whether the wallet's outbox row still awaits an answer.
    fn open(self, shown: Shown) -> bool {
        shown == Shown::Pending || shown == Shown::Retrying
    }

    /// How its row stands once the wallet reads `answer`.
    fn read(self, shown: Shown, answer: Answer) -> Shown {
        if shown == Shown::Abandoned && matches!(answer, Answer::Admitted | Answer::Known) {
            return Shown::Admitted;
        }
        if !self.open(shown) {
            return shown;
        }
        match Disposition::from(answer) {
            Disposition::Refused { reason } if reason != RefusalReason::Duplicate => {
                if !self.numbered() && may_still_land(reason) {
                    Shown::Retrying
                } else {
                    Shown::Refused
                }
            }
            _ => Shown::Admitted,
        }
    }
}

/// The copy of a cert-backed spend its receiver delivers.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Carriage {
    /// The station's last answer to them.
    answer: Option<Answer>,
    /// What their wallet last told them; they carry it while it says `Retry`.
    told: Delivery,
}

const UNDELIVERED: Carriage = Carriage {
    answer: None,
    told: Delivery::Retry,
};

/// Admitted paying records in log order, with the phase of admission.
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
    /// The receivers' copies, beside the payer's records. Only a cert-backed
    /// spend is handed over.
    carried: Vec<Carriage>,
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
    Rejected,
    CertExpired,
    TransactionClosed,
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
            Answer::Rejected => refused(RefusalReason::Rejected),
            Answer::CertExpired => refused(RefusalReason::CertExpired),
            Answer::TransactionClosed => refused(RefusalReason::TransactionClosed),
        }
    }
}

struct Search {
    scene: Scene,
    flaw: Flaw,
    most_payments: usize,
    /// Whether the member also drops queued ordinary payments, which makes the
    /// space far larger.
    drops: bool,
    station: Keypair,
    payer: Keypair,
    payees: [Keypair; 3],
    cert: CertId,
    /// The payee of bill 0's payment request, on the log from the start.
    request: TransactionProposal,
    answered: HashMap<(Log, u8, Payment), Answer>,
    next_numbers: HashMap<Log, u64>,
}

/// What the search saw, beyond that no bill was paid twice.
#[derive(Default)]
struct Seen {
    states: usize,
    refused_to_sign: usize,
    /// How bill 0 came to be paid, and whether by a record signed after its
    /// first payment was refused.
    bill_paid: HashSet<(&'static str, bool)>,
    receiver_delivered: bool,
    receiver_told_unpaid: bool,
}

/// What the search must never reach.
#[derive(Debug)]
#[allow(dead_code)] // The fields are read through `Debug`.
enum Broken {
    PaidTwice(Vec<Payment>),
    /// A receiver's wallet said the opposite of what the log holds.
    Misled(Payment, Delivery),
}

fn address(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

impl Search {
    fn new(scene: Scene, flaw: Flaw, most_payments: usize) -> Self {
        let payer = Keypair::generate();
        let payees: [Keypair; 3] = std::array::from_fn(|_| Keypair::generate());
        let request = TransactionProposal::new(
            address(&payees[0]),
            address(&payer),
            -AMOUNTS[0],
            None,
            0,
            T0,
            EXPIRES,
        );
        let mut search = Self {
            scene,
            flaw,
            most_payments,
            drops: false,
            station: Keypair::generate(),
            payer,
            payees,
            cert: CertId(rrn_crypto::hash::Hash::from_bytes([0; 32])),
            request,
            answered: HashMap::new(),
            next_numbers: HashMap::new(),
        };
        search.cert = search.world().1;
        search
    }

    fn dropping(scene: Scene, flaw: Flaw, most_payments: usize) -> Self {
        Self {
            drops: true,
            ..Self::new(scene, flaw, most_payments)
        }
    }

    fn engine<'db>(&self, db: &'db Database) -> Engine<'db> {
        Engine::new(db, self.station.clone()).with_credit_config(CreditConfig::default())
    }

    /// A fresh station: the payer holds a certificate (number 0) and, where the
    /// floor refuses the first payment, has a 15.00 payment pending (number 1).
    /// The request scene also has the payee's request.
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
        let request = CertificateRequest::new(address(&self.payer), self.scene.cap(), 0, T0);
        let certificate = self
            .engine(&db)
            .submit_certificate_request(SignedPayload::sign(request, &self.payer), T0)
            .unwrap()
            .payload;
        // The last phase of the slow-clock scene is past the spend's boundary.
        assert!(
            Scene::SlowClock.time(LAST)
                > spend_admissible_until(&certificate, &CreditConfig::default())
        );
        if matches!(self.scene, Scene::Floor | Scene::Request) {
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
        if self.scene == Scene::Request {
            self.engine(&db)
                .submit_proposal(
                    SignedProposal::sign(self.request.clone(), &self.payees[0]),
                    T0,
                )
                .unwrap();
        }
        (db, certificate.cert_id)
    }

    fn proposal(&self, p: Payment) -> TransactionProposal {
        let (proposed_at, mut expires_at) = if p.signed_phase < LAST {
            (T0 + i64::from(p.order), EXPIRES)
        } else {
            (self.scene.time(LAST) - 10 + i64::from(p.order), NEVER)
        };
        let number = match p.how {
            How::Ordinary { number } => number,
            How::Certificate { nonce } => {
                expires_at = CERT_EXPIRES;
                nonce
            }
            How::Confirmation => return self.request.clone(),
        };
        let proposal = TransactionProposal::new(
            address(&self.payer),
            address(&self.payees[p.bill]),
            AMOUNTS[p.bill],
            None,
            number,
            proposed_at,
            expires_at,
        );
        match p.how {
            How::Certificate { .. } => proposal.with_certificate(self.cert),
            _ => proposal,
        }
    }

    fn confirmation(&self, p: Payment) -> TransactionConfirmation {
        TransactionConfirmation {
            proposal_id: self.request.id,
            confirmer: address(&self.payer),
            confirmed_at: T0 + i64::from(p.order),
        }
    }

    /// The facts the wallet keeps of `p`.
    fn facts(&self, p: Payment) -> Signed {
        let proposal = self.proposal(p);
        let tx_id = rrn_station::core::hex(&proposal.id.0.to_bytes());
        let (record_hash, kind) = match p.how {
            How::Ordinary { number } => (
                proposal.id.0.to_bytes(),
                Kind::Ordinary {
                    number,
                    expires_at: proposal.expires_at,
                },
            ),
            How::Certificate { .. } => (proposal.id.0.to_bytes(), Kind::Certificate {}),
            How::Confirmation => {
                let mut hash = proposal.id.0.to_bytes();
                hash[0] ^= 1;
                hash[1] = p.order;
                (
                    hash,
                    Kind::Request {
                        expires_at: proposal.expires_at,
                    },
                )
            }
        };
        Signed {
            tx_id,
            record_hash,
            receiver: address(&self.payees[p.bill]).to_string(),
            amount_centi: AMOUNTS[p.bill],
            kind,
        }
    }

    fn submit(&self, db: &Database, p: Payment, phase: u8) -> Answer {
        let now = self.scene.time(phase);
        let mut engine = self.engine(db);
        let result = match p.how {
            How::Confirmation => engine.submit_confirmation(
                SignedConfirmation::sign(self.confirmation(p), &self.payer),
                now,
            ),
            _ => engine.submit_proposal(SignedProposal::sign(self.proposal(p), &self.payer), now),
        };
        match result {
            Ok(()) => Answer::Admitted,
            Err(Error::DuplicateProposal) => Answer::Known,
            Err(Error::BadNonce { .. }) => Answer::NonceGap,
            Err(Error::DebtFloorExceeded { .. }) => Answer::DebtFloor,
            Err(Error::Expired) => Answer::Expired,
            Err(Error::FutureDated) => Answer::Rejected,
            Err(Error::CertificateExpired) => Answer::CertExpired,
            Err(Error::AlreadyConfirmed) => Answer::TransactionClosed,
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
                how: How::Ordinary { number: 1 },
                signed_phase: 0,
                order: 0,
            });
        }
        let how = match self.scene {
            Scene::Floor | Scene::Gap => How::Ordinary { number: 2 },
            Scene::SlowClock => How::Certificate { nonce: 0 },
            Scene::Request => How::Confirmation,
        };
        signed.push(Payment {
            bill: 0,
            how,
            signed_phase: 0,
            order: signed.len() as u8,
        });
        State {
            phase: 0,
            wallet: Numbering {
                cursor: match self.scene {
                    Scene::Floor | Scene::Gap => 3,
                    Scene::SlowClock => 1,
                    Scene::Request => 2,
                },
                refused: Vec::new(),
            },
            shown: vec![Shown::Pending; signed.len()],
            answers: vec![None; signed.len()],
            tried: vec![false; signed.len()],
            carried: vec![UNDELIVERED; signed.len()],
            signed,
            log: Vec::new(),
        }
    }

    fn pending_numbers(s: &State) -> BTreeSet<u64> {
        s.signed
            .iter()
            .zip(&s.shown)
            .filter(|(_, shown)| **shown == Shown::Pending)
            .filter_map(|(p, _)| match p.how {
                How::Ordinary { number } => Some(number),
                _ => None,
            })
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

    /// Whether the wallet signs `how` as a payment to bill `bill`.
    fn signs(&self, wallet: &Numbering, bill: usize, how: How) -> bool {
        let tx_id = rrn_station::core::hex(&self.request.id.0.to_bytes());
        let attempt = match how {
            How::Ordinary { number } => Attempt::Ordinary { number },
            How::Certificate { .. } => Attempt::Certificate,
            How::Confirmation => Attempt::Request { tx_id: &tx_id },
        };
        let mut wallet = wallet.clone();
        let overlooked = match (self.flaw, how) {
            (Flaw::NoGuard, _) => return true,
            (Flaw::OrdinaryBesideCertificate, How::Ordinary { .. })
            | (Flaw::CertificateBesideCertificate, How::Certificate { .. }) => true,
            _ => false,
        };
        if overlooked {
            wallet
                .refused
                .retain(|r| r.signed.kind != Kind::Certificate {});
        }
        let receiver = address(&self.payees[bill]).to_string();
        wallet.blocker(&receiver, attempt).is_none()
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
            if (first && bill != 1)
                || !earlier.all(|shown| {
                    matches!(shown, Shown::Refused | Shown::Retrying | Shown::Abandoned)
                })
            {
                continue;
            }
            let spends = s
                .signed
                .iter()
                .filter(|p| matches!(p.how, How::Certificate { .. }))
                .count();
            let cert_usable = bill == 0
                && spends < (self.scene.cap() / AMOUNTS[0]) as usize
                && self.scene.time(s.phase) <= CERT_EXPIRES;
            let ways = [
                Some(How::Ordinary {
                    number: s.wallet.next_number(&Self::pending_numbers(s)),
                }),
                cert_usable.then_some(How::Certificate {
                    nonce: spends as u64,
                }),
                (bill == 0 && self.scene == Scene::Request).then_some(How::Confirmation),
            ];
            for how in ways.into_iter().flatten() {
                if !self.signs(&s.wallet, bill, how) {
                    seen.refused_to_sign += 1;
                    continue;
                }
                let mut n = s.clone();
                n.signed.push(Payment {
                    bill,
                    how,
                    signed_phase: n.phase,
                    order: n.signed.len() as u8,
                });
                n.shown.push(Shown::Pending);
                n.answers.push(None);
                n.tried.push(false);
                n.carried.push(UNDELIVERED);
                if let How::Ordinary { number } = how {
                    n.wallet.signed(number);
                }
                next.push(n);
            }
        }
    }

    /// The member drops a queued ordinary payment.
    fn abandons(&self, s: &State, next: &mut Vec<State>) {
        if !self.drops {
            return;
        }
        for (i, p) in s.signed.iter().enumerate() {
            if !p.numbered() || s.shown[i] != Shown::Pending {
                continue;
            }
            let mut n = s.clone();
            n.shown[i] = Shown::Abandoned;
            // The lowest the station's next number can have been heard to be,
            // which frees the most.
            if self.flaw != Flaw::ForgetsAbandoned {
                n.wallet.abandoned(self.facts(*p), 0);
            }
            next.push(n);
        }
    }

    /// Anyone presents any signed copy that is not on the log, and the payer
    /// presents their own cert-backed spend after its receiver delivered it.
    fn deliveries(&mut self, s: &State, next: &mut Vec<State>) {
        for (i, p) in s.signed.iter().enumerate() {
            if s.log.iter().any(|(logged, _)| logged == p) {
                if s.carried[i].answer.is_some() && s.answers[i] != Some(Answer::Admitted) {
                    let mut n = s.clone();
                    n.answers[i] = Some(Answer::Known);
                    next.push(n);
                }
                continue;
            }
            if s.tried[i] {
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

    /// A receiver delivers their copy, and reads the station's last answer to
    /// them, or a refusal of a badly made one, late or never.
    fn receivers(&mut self, s: &State, next: &mut Vec<State>, seen: &mut Seen) {
        for (i, p) in s.signed.iter().enumerate() {
            if !matches!(p.how, How::Certificate { .. }) || s.carried[i].told != Delivery::Retry {
                continue;
            }
            let logged = s.log.iter().any(|(logged, _)| logged == p);
            let answer = if logged {
                Answer::Known
            } else {
                self.station_answer(s, *p)
            };
            let mut n = s.clone();
            n.carried[i].answer = Some(answer);
            if answer == Answer::Admitted {
                seen.receiver_delivered = true;
                n.log.push((*p, s.phase));
                n.tried.fill(false);
            }
            next.push(n);
            let forked = Disposition::Refused {
                reason: RefusalReason::OutboxFork,
            };
            let last = s.carried[i].answer.map(Disposition::from);
            for disposition in last.into_iter().chain([forked]) {
                let mut n = s.clone();
                n.carried[i].told = self.tells(&disposition);
                seen.receiver_told_unpaid |= n.carried[i].told == Delivery::NotPaid;
                next.push(n);
            }
        }
    }

    fn tells(&self, disposition: &Disposition) -> Delivery {
        let told = delivery(disposition);
        match (self.flaw, disposition) {
            (Flaw::GivesUpOnAnyFinal, Disposition::Refused { reason }) if reason.is_final() => {
                Delivery::NotPaid
            }
            (Flaw::GivesUpOnRetry, _) if told == Delivery::Retry => Delivery::NotPaid,
            _ => told,
        }
    }

    /// The records the wallet hands a receipt: those whose row is open, less
    /// the sort a flawed wallet keeps no record of.
    fn waiting(&self, s: &State) -> Vec<Signed> {
        s.signed
            .iter()
            .zip(&s.shown)
            .filter(|(p, shown)| p.open(**shown) || **shown == Shown::Abandoned)
            .filter(|(p, _)| {
                !matches!(
                    (self.flaw, p.how),
                    (Flaw::ForgetsCertificateSpends, How::Certificate { .. })
                        | (Flaw::ForgetsConfirmations, How::Confirmation)
                )
            })
            .map(|(p, _)| self.facts(*p))
            .collect()
    }

    /// A receipt reaches the wallet, however late or often.
    fn receipts(&self, s: &State, next: &mut Vec<State>) {
        let waiting = self.waiting(s);
        for (i, p) in s.signed.iter().enumerate() {
            // Whoever carries a copy can carry it badly, and hand the wallet
            // the station's refusal of the carriage. Searched in one scene,
            // where it takes the space from thousands of states to tens of them.
            if self.scene == Scene::Floor && p.numbered() && s.shown[i] == Shown::Pending {
                let forked = Disposition::Refused {
                    reason: RefusalReason::OutboxFork,
                };
                let mut n = s.clone();
                n.shown[i] = Shown::Refused;
                let outcome = (self.facts(*p).record_hash, forked);
                let settled = n.wallet.receipt(&waiting, &[outcome]);
                self.mark_admitted(&mut n, &settled);
                next.push(n);
            }
            let Some(answer) = s.answers[i] else { continue };
            let mut n = s.clone();
            n.shown[i] = p.read(s.shown[i], answer);
            let outcome = (self.facts(*p).record_hash, answer.into());
            let settled = n.wallet.receipt(&waiting, &[outcome]);
            self.mark_admitted(&mut n, &settled);
            if n != *s {
                next.push(n);
            }
        }
    }

    fn sync(&mut self, s: &State, next: &mut Vec<State>) {
        let station_next = self.station_next(&s.log);
        let request = rrn_station::core::hex(&self.request.id.0.to_bytes());
        // The receiver confirms whatever proposal is admitted.
        let mut listed: HashMap<String, &str> = s
            .log
            .iter()
            .map(|(p, _)| (self.facts(*p).tx_id, "confirmed"))
            .collect();
        if self.scene == Scene::Request {
            listed.entry(request).or_insert("pending");
        }
        let mut n = s.clone();
        n.wallet
            .synced(station_next, !Self::pending_numbers(s).is_empty());
        let settled = n.wallet.resolve(&StationWord {
            next: station_next,
            listed: &|tx_id| {
                listed.get(tx_id).map(|state| Listed {
                    state: state.to_string(),
                    confirmable_until: None,
                })
            },
            from_writer: true,
            asked_at: self.scene.time(s.phase),
        });
        self.mark_admitted(&mut n, &settled);
        // The wallet stops carrying what `sync` finds dead.
        for (refused, outcome) in &settled {
            for (i, p) in n.signed.iter().enumerate() {
                if *outcome == Outcome::Dead && self.facts(*p) == refused.signed {
                    n.shown[i] = Shown::Refused;
                }
            }
        }
        next.push(n);
    }

    fn time_passes(&self, s: &State, next: &mut Vec<State>) {
        if s.phase == LAST {
            return;
        }
        let mut n = s.clone();
        n.phase = match self.scene {
            Scene::Gap => LAST,
            _ => s.phase + 1,
        };
        n.tried.fill(false);
        if n.phase == LAST && self.flaw == Flaw::DropsOnOwnClock {
            n.wallet.refused.clear();
        }
        next.push(n);
    }

    /// Visits every reachable state, breadth first, until one is [`Broken`].
    fn run(&mut self) -> Result<Seen, Broken> {
        let mut seen = Seen::default();
        let start = self.start();
        let mut visited = HashSet::from([start.clone()]);
        let mut queue = VecDeque::from([start]);
        while let Some(s) = queue.pop_front() {
            let mut next = Vec::new();
            self.payments(&s, &mut next, &mut seen);
            self.abandons(&s, &mut next);
            self.deliveries(&s, &mut next);
            self.receivers(&s, &mut next, &mut seen);
            self.receipts(&s, &mut next);
            self.sync(&s, &mut next);
            self.time_passes(&s, &mut next);
            for n in next {
                if !visited.insert(n.clone()) {
                    continue;
                }
                for (p, carried) in n.signed.iter().zip(&n.carried) {
                    let logged = n.log.iter().any(|(logged, _)| logged == p);
                    if matches!(
                        (carried.told, logged),
                        (Delivery::NotPaid, true) | (Delivery::Arrived, false)
                    ) {
                        return Err(Broken::Misled(*p, carried.told));
                    }
                }
                for bill in 0..AMOUNTS.len() {
                    let paid: Vec<Payment> = n
                        .log
                        .iter()
                        .map(|(p, _)| *p)
                        .filter(|p| p.bill == bill)
                        .collect();
                    if paid.len() > 1 {
                        return Err(Broken::PaidTwice(paid));
                    }
                    if let (0, [p]) = (bill, paid.as_slice()) {
                        let how = match p.how {
                            How::Ordinary { .. } => "ordinary",
                            How::Certificate { .. } => "certificate",
                            How::Confirmation => "confirmation",
                        };
                        seen.bill_paid.insert((how, p.order > 0));
                    }
                }
                queue.push_back(n);
            }
        }
        seen.states = visited.len();
        Ok(seen)
    }
}

/// The wallets' decisions keep every bill at one payment and tell no receiver
/// wrong. `paid` is the ways the first bill must still be payable, so that no
/// block is for ever.
fn holds(scene: Scene, most_payments: usize, paid: &[(&'static str, bool)]) -> Seen {
    let seen = Search::new(scene, Flaw::None, most_payments)
        .run()
        .unwrap_or_else(|broken| panic!("{broken:?}"));
    assert!(seen.refused_to_sign > 0);
    assert!(seen.receiver_delivered);
    for way in paid {
        assert!(
            seen.bill_paid.contains(way),
            "{way:?} in {:?}",
            seen.bill_paid
        );
    }
    seen
}

/// The deep lane (`PROPTEST_CASES`) searches the gap scene one payment further.
fn deeper() -> usize {
    usize::from(std::env::var_os("PROPTEST_CASES").is_some())
}

fn pays_twice(scene: Scene, flaw: Flaw, most_payments: usize) {
    let found = Search::new(scene, flaw, most_payments).run();
    assert!(
        matches!(found, Err(Broken::PaidTwice(_))),
        "{scene:?} {flaw:?}"
    );
}

#[test]
fn no_bill_is_paid_twice_after_a_refusal_at_the_floor() {
    holds(
        Scene::Floor,
        3,
        &[("certificate", true), ("ordinary", true)],
    );
}

#[test]
fn no_bill_is_paid_twice_after_a_refusal_for_a_gap() {
    holds(
        Scene::Gap,
        4 + deeper(),
        &[("certificate", true), ("ordinary", true)],
    );
}

/// The refused spend is retried as it is, and pays the bill once the station
/// takes it. Once the station refuses it for good, the bill is paid afresh.
#[test]
fn no_bill_is_paid_twice_after_a_certificate_spend_is_refused() {
    let seen = holds(
        Scene::SlowClock,
        3,
        &[("certificate", false), ("ordinary", true)],
    );
    assert!(seen.receiver_told_unpaid, "past the certificate's boundary");
}

#[test]
fn a_receiver_told_too_soon_that_they_are_not_paid_is_found() {
    for flaw in [Flaw::GivesUpOnAnyFinal, Flaw::GivesUpOnRetry] {
        let found = Search::new(Scene::SlowClock, flaw, 3).run();
        assert!(
            matches!(found, Err(Broken::Misled(_, Delivery::NotPaid))),
            "{flaw:?}"
        );
    }
}

/// Confirming the same request again is safe, and so is paying afresh once the
/// request can no longer be confirmed.
#[test]
fn no_bill_is_paid_twice_after_a_confirmation_is_refused() {
    holds(
        Scene::Request,
        3,
        &[("confirmation", true), ("ordinary", true)],
    );
}

#[test]
fn without_the_guard_the_search_finds_a_bill_paid_twice() {
    pays_twice(Scene::Floor, Flaw::NoGuard, 3);
    pays_twice(Scene::Gap, Flaw::NoGuard, 4);
    pays_twice(Scene::SlowClock, Flaw::NoGuard, 3);
    pays_twice(Scene::Request, Flaw::NoGuard, 3);
}

/// The member drops queued payments too, and the dropped copies can still
/// arrive.
#[test]
fn no_bill_is_paid_twice_after_a_payment_is_abandoned() {
    let seen = Search::dropping(Scene::Floor, Flaw::None, 2)
        .run()
        .unwrap_or_else(|broken| panic!("{broken:?}"));
    assert!(seen.refused_to_sign > 0);
}

#[test]
fn an_abandoned_payment_has_to_be_kept() {
    let found = Search::dropping(Scene::Floor, Flaw::ForgetsAbandoned, 2).run();
    assert!(matches!(found, Err(Broken::PaidTwice(_))));
}

#[test]
fn a_refused_certificate_spend_has_to_be_kept() {
    pays_twice(Scene::SlowClock, Flaw::ForgetsCertificateSpends, 3);
}

#[test]
fn a_refused_confirmation_has_to_be_kept() {
    pays_twice(Scene::Request, Flaw::ForgetsConfirmations, 3);
}

/// It has no number, so no other payment excludes it: neither an ordinary one
/// nor a second spend against the certificate.
#[test]
fn nothing_new_is_safe_beside_a_refused_certificate_spend() {
    pays_twice(Scene::SlowClock, Flaw::OrdinaryBesideCertificate, 3);
    pays_twice(Scene::SlowClock, Flaw::CertificateBesideCertificate, 3);
}

#[test]
fn dropping_on_the_wallets_clock_lets_a_bill_be_paid_twice() {
    pays_twice(Scene::Floor, Flaw::DropsOnOwnClock, 3);
}
