//! Scoring — replay the log into a [`ReputationProfile`].
//!
//! [`ReputationScorer`] walks the evidence involving an address and folds each
//! qualifying event into the relevant dimension, then applies time decay so the
//! result is always "as of" the scoring instant. The log is canonical; a profile
//! is a derived view — the same log and the same clock always reduce to the same
//! profile, on any station.
//!
//! # Phase 1 inputs
//!
//! Only two dimensions have live inputs (ADR-0009); the other three are
//! structurally zero until later milestones.
//!
//! Only events between enrolled identities count, and a self-send counts for no
//! one (ADR-0038 §7–§8; see [`crate::context`]).
//!
//! - **Trade reliability** — each settled transaction the address is a party to
//!   (sender or receiver) is one positive event, at its station-signed
//!   `settled_at`. Cancelled proposals are neutral
//!   (they contribute nothing). Its reserved negative slot is now populated by a
//!   proven equivocation (a false headroom claim; ADR-0021 §5), which zeroes it.
//! - **Attestation accuracy** — each signed statement the address made about a
//!   transaction or another member: the vouches it signed (at `issued_at`), plus
//!   the confirmations it signed as a receiver, credited once the transaction
//!   settles (at `settled_at`). Each counts as accurate *unless later
//!   proven wrong*: a dispute upheld against a confirmation (ADR-0014) strips its
//!   positive credit and, unless the confirmer raised the dispute, levies a
//!   penalty, at most one a week for each member who proposed (ADR-0046). That is
//!   the "proven wrong" negative event ADR-0009 always reserved for this
//!   dimension, and the forfeiture the Tier-2 stake finally pays. A proven
//!   equivocation zeroes this dimension too (ADR-0021 §5 / ADR-0025).
//!
//! # The count-to-score mapping
//!
//! A dimension's raw value is `EVENT_INCREMENT` (0.5) per *credited* event —
//! at most one per trailing week (ADR-0038 §10,
//! [`crate::sybil::credited_events`]) — capped at
//! [`DIMENSION_MAX`](crate::model::DIMENSION_MAX); [`crate::decay`] then subtracts
//! its monthly rate per 30-day month since that dimension's most recent eligible
//! event.
//! These constants are protocol-locked alongside the ADR-0009 weights: they must
//! be identical on every station, or a reputation exported from one would not
//! reconcile on another.
//!
//! # A thin facade over [`crate::context`]
//!
//! [`ReputationScorer`] now builds a [`ScoringContext`](crate::context::ScoringContext)
//! per call and delegates: the actual replay-and-fold lives there, once, indexed
//! by address so a whole scoring query costs `O(N + A)` rather than one full
//! replay per address (see the context module for the algorithm). A caller making several queries at the same
//! `(at_time, max_seq)` should build one `ScoringContext` and reuse it instead of
//! calling these wrappers repeatedly.

use rrn_crypto::keypair::PublicKey;
use rrn_identity::address::Address;
use rrn_storage::db::Database;

use crate::context::ScoringContext;
use crate::model::ReputationProfile;
use crate::Result;

// Re-exported so `rrn_reputation::scoring::EQUIVOCATION_WEIGHT` keeps resolving;
// the constant and its rationale now live with the tally in [`crate::context`].
pub use crate::context::EQUIVOCATION_WEIGHT;

/// Computes reputation profiles by replaying the log behind a borrowed database.
///
/// A thin handle over a database and the community station key; each scoring
/// method builds a [`ScoringContext`] for the requested position and answers from
/// it. It carries no state of its own beyond those two, so constructing one is
/// free — the replay happens in the context.
pub struct ReputationScorer<'db> {
    db: &'db Database,
    /// The community station key (ADR-0020). Ledger derivation and the
    /// equivocation-verdict gate pin station-signed records to this key, so a
    /// forged settlement or self-signed `Overturn` on the log counts for nothing. The caller supplies it — the writer's own key on the writer;
    /// for a portable bundle, the bundle's authenticated exporting-station key
    /// (`signed_root.signer`).
    station: PublicKey,
}

impl<'db> ReputationScorer<'db> {
    /// Wraps a database handle for scoring, pinning station-signed records to the
    /// community station key `station` (ADR-0020).
    pub fn new(db: &'db Database, station: &PublicKey) -> Self {
        Self {
            db,
            station: *station,
        }
    }

    /// The address's reputation as of `now`.
    ///
    /// Equivalent to [`score_at`](Self::score_at) at `now`. Builds one
    /// [`ScoringContext`] over the whole log; [`crate::snapshot`] caches the
    /// result for hot paths.
    pub fn score(&self, address: &Address, now: i64) -> Result<ReputationProfile> {
        self.score_at(address, now)
    }

    /// The address's reputation as it stood at `at_time`.
    ///
    /// Only evidence whose own signed timestamp is at or before `at_time` counts,
    /// and decay is measured to `at_time` — so a historical profile is exactly
    /// what this station would have computed then, which is what makes portability
    /// and dispute review replayable. Timestamps come from the signed payloads
    /// (`settled_at`, `issued_at`), never the log's per-replica append time, so
    /// two stations with the same log agree byte-for-byte.
    ///
    /// An identity that is not anchored (ADR-0038 §11) is held to
    /// [`ANCHOR_DIMENSION_CAP`](crate::sybil::ANCHOR_DIMENSION_CAP) — the
    /// evidence still accrues underneath, so being anchored later reveals the
    /// score rather than starting it.
    pub fn score_at(&self, address: &Address, at_time: i64) -> Result<ReputationProfile> {
        self.score_at_position(address, at_time, u64::MAX)
    }

    /// The address's reputation as it stood at `at_time`, computed from only the
    /// log prefix `[1, max_seq]` — the position-bounded profile used to pin
    /// a governance electorate at a window's log position.
    ///
    /// Both the evidence and the anchoring vouch are bounded to the prefix, so a
    /// member cannot be lifted over the band (nor anchored) by records admitted
    /// after `max_seq`, whatever timestamp those records assert. Passing
    /// `u64::MAX` is exactly [`score_at`](Self::score_at).
    pub fn score_at_position(
        &self,
        address: &Address,
        at_time: i64,
        max_seq: u64,
    ) -> Result<ReputationProfile> {
        Ok(ScoringContext::new(self.db, &self.station, max_seq)?.score(address, at_time))
    }

    /// The address's reputation from evidence alone, before identity anchoring —
    /// the uncapped score an anchoring edge judges a voucher on (production reads
    /// it through [`ScoringContext::score_raw`], which is where the anchoring rule
    /// lives; this thin wrapper is retained for the crate's own tests).
    #[cfg(test)]
    pub(crate) fn score_raw_at(
        &self,
        address: &Address,
        at_time: i64,
    ) -> Result<ReputationProfile> {
        self.score_raw_at_bounded(address, at_time, u64::MAX)
    }

    /// Like [`score_raw_at`](Self::score_raw_at), but only evidence admitted within
    /// the log prefix `[1, max_seq]` counts — the position-bounded form.
    /// Retained for the crate's tests; production builds a [`ScoringContext`]
    /// directly.
    #[cfg(test)]
    pub(crate) fn score_raw_at_bounded(
        &self,
        address: &Address,
        at_time: i64,
        max_seq: u64,
    ) -> Result<ReputationProfile> {
        Ok(ScoringContext::new(self.db, &self.station, max_seq)?.score_raw(address, at_time))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::signed::SignedPayload;
    use rrn_ledger::dispute::{DisputeRecord, SignedDispute};
    use rrn_ledger::escrow::{
        EquivocationBasis, EquivocationId, EquivocationRecord, EquivocationVerdictRecord,
        VerdictDecision,
    };
    use rrn_ledger::state::{CancelReason, CancellationRecord};
    use rrn_ledger::transaction::{TransactionConfirmation, TransactionProposal};
    use rrn_storage::log::AppendLog;
    use rrn_storage::migrations;

    use rrn_ledger::enrollment::EnrollmentBasis;

    use crate::model::{ReputationBand, DIMENSION_MAX};
    use crate::sybil::ANCHOR_DIMENSION_CAP;
    use crate::testutil::WEEK;

    const MONTH: i64 = 30 * 86_400;

    fn fresh_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    fn addr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    /// Enrolls `who` under `station` (basis `pairing`), so its events are
    /// eligible (ADR-0038 §8). Re-enrolling an enrolled member is a no-op.
    fn enroll(db: &Database, station: &Keypair, who: &Address) {
        crate::testutil::enroll(db, station, who, EnrollmentBasis::Pairing, 0);
    }

    /// Appends a proposal → confirmation → settlement chain for one transaction
    /// settled at `at`, between two parties this helper enrolls first.
    fn append_settled(
        db: &Database,
        sender: &Keypair,
        receiver: &Keypair,
        station: &Keypair,
        nonce: u64,
        at: i64,
    ) {
        enroll(db, station, &addr(sender));
        enroll(db, station, &addr(receiver));
        crate::testutil::settle_trade(db, station, sender, receiver, nonce, at);
    }

    /// Appends a proposal that is then cancelled (never confirmed or settled).
    fn append_cancelled(
        db: &Database,
        sender: &Keypair,
        receiver: &Keypair,
        station: &Keypair,
        nonce: u64,
        at: i64,
    ) {
        let mut log = AppendLog::new(db);
        let proposal = TransactionProposal::new(
            addr(sender),
            addr(receiver),
            300,
            None,
            nonce,
            1,
            i64::MAX / 2,
        );
        let pid = proposal.id;
        log.append(SignedPayload::sign(proposal, sender), 0)
            .unwrap();
        let cancellation = CancellationRecord {
            proposal_id: pid,
            reason: CancelReason::Expired,
            cancelled_at: at,
        };
        log.append(SignedPayload::sign(cancellation, station), 0)
            .unwrap();
    }

    /// Appends a proposal → confirmation → dispute → upheld-cancellation chain,
    /// leaving the transaction `Cancelled { DisputeUpheld }`. The receiver is the
    /// confirmer whose attestation is thereby proven wrong; `sender` raises the
    /// dispute (a party).
    fn append_disputed_upheld(
        db: &Database,
        sender: &Keypair,
        receiver: &Keypair,
        station: &Keypair,
        nonce: u64,
        confirmed_at: i64,
        resolved_at: i64,
    ) {
        let mut log = AppendLog::new(db);
        let proposal = TransactionProposal::new(
            addr(sender),
            addr(receiver),
            300,
            None,
            nonce,
            1,
            i64::MAX / 2,
        );
        let pid = proposal.id;
        log.append(SignedPayload::sign(proposal, sender), 0)
            .unwrap();
        let confirmation = TransactionConfirmation {
            proposal_id: pid,
            confirmer: addr(receiver),
            confirmed_at,
        };
        log.append(SignedPayload::sign(confirmation, receiver), 0)
            .unwrap();
        let dispute = DisputeRecord {
            proposal_id: pid,
            raiser: addr(sender),
            reason: "goods never arrived".into(),
            evidence_hash: None,
            opened_at: confirmed_at,
        };
        log.append(SignedDispute::sign(dispute, sender), 0).unwrap();
        let cancellation = CancellationRecord {
            proposal_id: pid,
            reason: CancelReason::DisputeUpheld,
            cancelled_at: resolved_at,
        };
        log.append(SignedPayload::sign(cancellation, station), 0)
            .unwrap();
    }

    /// Appends a vouch from `voucher` for `subject`, issued at `at`, between two
    /// parties this helper enrolls first.
    fn append_vouch(
        db: &Database,
        station: &Keypair,
        voucher: &Keypair,
        subject: &Address,
        at: i64,
    ) {
        enroll(db, station, &addr(voucher));
        enroll(db, station, subject);
        crate::testutil::vouch(db, voucher, subject, at);
    }

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 1e-6
    }

    // --- equivocation -------------------------------------------------------

    use rrn_ledger::escrow::{CertId, CertificateRequest, EvidenceItem, HeadroomCertificate};

    /// Puts a `cap`-centi certificate for `member` on the log (request then
    /// station grant, request-first per ADR-0021 §1), returning its id so an
    /// overspend proof can reference it and scoring can read the cap.
    fn append_certificate(
        db: &Database,
        member: &Keypair,
        station: &Keypair,
        cap: i64,
        nonce: u64,
        at: i64,
    ) -> CertId {
        let mut log = AppendLog::new(db);
        let req = CertificateRequest::new(addr(member), cap, nonce, at);
        let rid = req.request_id;
        log.append(SignedPayload::sign(req, member), 0).unwrap();
        let cert = HeadroomCertificate::new(addr(member), cap, rid, at, at + 1_000_000);
        let cid = cert.cert_id;
        log.append(SignedPayload::sign(cert, station), 0).unwrap();
        cid
    }

    /// A `member`-signed cert-backed spend against `cert`, as an evidence item.
    fn cert_evidence(member: &Keypair, cert: CertId, amount: i64, nonce: u64) -> EvidenceItem {
        let p = TransactionProposal::new(
            addr(member),
            addr(&Keypair::generate()),
            amount,
            None,
            nonce,
            1,
            i64::MAX / 2,
        )
        .with_certificate(cert);
        EvidenceItem::from_signed(&SignedPayload::sign(p, member))
    }

    /// Appends a station-signed cert-overspend equivocation against `member`
    /// (two 300-spends over a 500 cap), returning its id.
    fn append_equivocation(
        db: &Database,
        member: &Keypair,
        station: &Keypair,
        cert: CertId,
        recorded_at: i64,
    ) -> EquivocationId {
        let evidence = vec![
            cert_evidence(member, cert, 300, 1),
            cert_evidence(member, cert, 300, 2),
        ];
        let record = EquivocationRecord::new(
            addr(member),
            EquivocationBasis::CertOverspend,
            Some(cert),
            evidence,
            recorded_at,
        );
        let id = record.equivocation_id;
        AppendLog::new(db)
            .append(SignedPayload::sign(record, station), 0)
            .unwrap();
        id
    }

    /// Appends a station-signed `Overturn` verdict neutralizing `id`.
    fn append_overturn(db: &Database, station: &Keypair, id: EquivocationId, decided_at: i64) {
        let verdict = EquivocationVerdictRecord {
            equivocation_id: id,
            decision: VerdictDecision::Overturn,
            decided_at,
        };
        AppendLog::new(db)
            .append(SignedPayload::sign(verdict, station), 0)
            .unwrap();
    }

    /// Gives `member` three vouch attestations a week apart, the last at `at`
    /// (raw 1.5), as a clean baseline the equivocation penalty can visibly erode.
    fn seed_attestation_baseline(db: &Database, member: &Keypair, station: &Keypair, at: i64) {
        for w in 0..3 {
            append_vouch(
                db,
                station,
                member,
                &addr(&Keypair::generate()),
                at - (2 - w) * WEEK,
            );
        }
    }

    /// Gives `member` a two-trade, three-vouch baseline a week apart (trade 1.0,
    /// attestation 1.5) so the equivocation penalty can be seen to zero **both** live
    /// dimensions. `member` is the *sender* of both trades, so the trades give no
    /// attestation credit (the receiver confirms), keeping the two dimensions
    /// independent.
    fn seed_trade_and_attestation_baseline(
        db: &Database,
        member: &Keypair,
        station: &Keypair,
        at: i64,
    ) {
        let other = Keypair::generate();
        // Settlements must be signed by the same `station` the test scores against,
        // or the signer pin skips them and the trade baseline reads zero.
        append_settled(db, member, &other, station, 0, at - WEEK);
        append_settled(db, member, &other, station, 1, at);
        seed_attestation_baseline(db, member, station, at);
    }

    #[test]
    fn a_proven_equivocation_zeroes_both_live_dimensions() {
        let db = fresh_db();
        let (mallory, station) = (Keypair::generate(), Keypair::generate());
        let t = 10 * MONTH;

        seed_trade_and_attestation_baseline(&db, &mallory, &station, t);
        let base = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        assert!(
            approx(base.trade_reliability, 1.0),
            "trade base {}",
            base.trade_reliability
        );
        assert!(
            approx(base.attestation_accuracy, 1.5),
            "attn base {}",
            base.attestation_accuracy
        );

        let cert = append_certificate(&db, &mallory, &station, 500, 2, t);
        append_equivocation(&db, &mallory, &station, cert, t);

        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        // Both live dimensions floor at zero — the equivocator is de-established.
        assert!(
            approx(after.trade_reliability, 0.0),
            "trade {}",
            after.trade_reliability
        );
        assert!(
            approx(after.attestation_accuracy, 0.0),
            "attn {}",
            after.attestation_accuracy
        );
        assert!(
            approx(after.composite(), 0.0),
            "composite {}",
            after.composite()
        );
    }

    #[test]
    fn an_overturned_equivocation_is_neutralized() {
        let db = fresh_db();
        let (mallory, station) = (Keypair::generate(), Keypair::generate());
        let t = 10 * MONTH;

        seed_trade_and_attestation_baseline(&db, &mallory, &station, t);
        let cert = append_certificate(&db, &mallory, &station, 500, 2, t);
        let id = append_equivocation(&db, &mallory, &station, cert, t);
        append_overturn(&db, &station, id, t);

        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        // The overturn lifts the penalty on both dimensions: clean baseline.
        assert!(
            approx(after.trade_reliability, 1.0),
            "trade {}",
            after.trade_reliability
        );
        assert!(
            approx(after.attestation_accuracy, 1.5),
            "attn {}",
            after.attestation_accuracy
        );
    }

    #[test]
    fn only_a_station_signed_overturn_neutralizes_the_penalty() {
        // The overturn must be signed by the same key that signed the equivocation
        // record (ADR-0025). Mallory self-signing an `Overturn` does not lift
        // her own penalty; the station's does.
        let db = fresh_db();
        let (mallory, station) = (Keypair::generate(), Keypair::generate());
        let t = 10 * MONTH;

        seed_trade_and_attestation_baseline(&db, &mallory, &station, t);
        let cert = append_certificate(&db, &mallory, &station, 500, 2, t);
        let id = append_equivocation(&db, &mallory, &station, cert, t);

        // Mallory signs her own "overturn" — wrong signer, so the penalty stands.
        append_overturn(&db, &mallory, id, t);
        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        assert!(
            approx(after.trade_reliability, 0.0),
            "trade {}",
            after.trade_reliability
        );
        assert!(
            approx(after.attestation_accuracy, 0.0),
            "attn {}",
            after.attestation_accuracy
        );

        // The station's overturn does lift it.
        append_overturn(&db, &station, id, t);
        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        assert!(
            approx(after.trade_reliability, 1.0),
            "trade {}",
            after.trade_reliability
        );
    }

    #[test]
    fn a_bogus_equivocation_record_convicts_no_one() {
        let db = fresh_db();
        let (mallory, station) = (Keypair::generate(), Keypair::generate());
        let t = 10 * MONTH;

        seed_trade_and_attestation_baseline(&db, &mallory, &station, t);
        let cert = append_certificate(&db, &mallory, &station, 500, 2, t);

        // A station-signed record whose evidence has been tampered: one embedded
        // signature no longer verifies, so `verify_evidence` rejects it.
        let mut evidence = vec![
            cert_evidence(&mallory, cert, 300, 1),
            cert_evidence(&mallory, cert, 300, 2),
        ];
        let last = evidence[0].bytes.len() - 1;
        evidence[0].bytes[last] ^= 0x01;
        let record = EquivocationRecord::new(
            addr(&mallory),
            EquivocationBasis::CertOverspend,
            Some(cert),
            evidence,
            t,
        );
        AppendLog::new(&db)
            .append(SignedPayload::sign(record, &station), 0)
            .unwrap();

        // No penalty: both baselines stand.
        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        assert!(
            approx(after.trade_reliability, 1.0),
            "trade {}",
            after.trade_reliability
        );
        assert!(
            approx(after.attestation_accuracy, 1.5),
            "bogus record must not dent: {}",
            after.attestation_accuracy
        );
    }

    #[test]
    fn a_non_station_equivocation_record_levies_no_penalty() {
        // A record carrying genuine, verifying evidence of the member's own
        // overspend, but signed by the MEMBER rather than the station — the shape a
        // member would inject to zero their own reputation with a penalty no jury
        // could ever overturn (no case forms for a record the snapshot skipped).
        // The scorer pins the record signer to the community station key, so it
        // levies nothing; a genuine station-signed record then does.
        let db = fresh_db();
        let (mallory, station) = (Keypair::generate(), Keypair::generate());
        let t = 10 * MONTH;

        seed_trade_and_attestation_baseline(&db, &mallory, &station, t);
        let cert = append_certificate(&db, &mallory, &station, 500, 2, t);

        // Genuine evidence, but the record is self-signed by mallory (not station).
        let record = EquivocationRecord::new(
            addr(&mallory),
            EquivocationBasis::CertOverspend,
            Some(cert),
            vec![
                cert_evidence(&mallory, cert, 300, 1),
                cert_evidence(&mallory, cert, 300, 2),
            ],
            t,
        );
        AppendLog::new(&db)
            .append(SignedPayload::sign(record, &mallory), 0)
            .unwrap();

        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        assert!(
            approx(after.trade_reliability, 1.0),
            "self-signed record must not dent trade: {}",
            after.trade_reliability
        );
        assert!(
            approx(after.attestation_accuracy, 1.5),
            "self-signed record must not dent attestation: {}",
            after.attestation_accuracy
        );

        // The station's genuine record then zeroes both dimensions.
        append_equivocation(&db, &mallory, &station, cert, t);
        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        assert!(approx(after.trade_reliability, 0.0));
        assert!(approx(after.attestation_accuracy, 0.0));
    }

    #[test]
    fn equivocation_scoring_is_deterministic_across_replays() {
        // Two independent replays of the same log reduce to the same score — the
        // property `verify_history` and dispute review depend on — both with and
        // without the overturning verdict present.
        let db = fresh_db();
        let (mallory, station) = (Keypair::generate(), Keypair::generate());
        let t = 10 * MONTH;
        seed_trade_and_attestation_baseline(&db, &mallory, &station, t);
        let cert = append_certificate(&db, &mallory, &station, 500, 2, t);
        let id = append_equivocation(&db, &mallory, &station, cert, t);

        let replay = || {
            let p = ReputationScorer::new(&db, &station.public_key())
                .score_raw_at(&addr(&mallory), t)
                .unwrap();
            (p.trade_reliability, p.attestation_accuracy)
        };
        assert_eq!(replay(), replay(), "two replays agree (penalty present)");
        assert_eq!(replay(), (0.0, 0.0));

        append_overturn(&db, &station, id, t);
        assert_eq!(
            replay(),
            replay(),
            "two replays agree (penalty neutralized)"
        );
        let (trade, attn) = replay();
        assert!(approx(trade, 1.0) && approx(attn, 1.5));
    }

    #[test]
    fn the_equivocation_penalty_applies_only_from_recorded_at_onward() {
        let db = fresh_db();
        let (mallory, station) = (Keypair::generate(), Keypair::generate());
        let t = 10 * MONTH;

        seed_trade_and_attestation_baseline(&db, &mallory, &station, t);
        let cert = append_certificate(&db, &mallory, &station, 500, 2, t);
        // The equivocation is recorded a month after the baseline activity.
        append_equivocation(&db, &mallory, &station, cert, t + MONTH);

        // Scored before the record exists: no penalty.
        let before = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t)
            .unwrap();
        assert!(
            approx(before.attestation_accuracy, 1.5),
            "before {}",
            before.attestation_accuracy
        );

        // Scored at the record's instant: both dimensions are zeroed.
        let at = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&mallory), t + MONTH)
            .unwrap();
        assert!(
            approx(at.trade_reliability, 0.0),
            "trade {}",
            at.trade_reliability
        );
        assert!(
            approx(at.attestation_accuracy, 0.0),
            "attn {}",
            at.attestation_accuracy
        );
    }

    #[test]
    fn known_sequence_yields_known_profile() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;

        // Trade: alice receives one, then sends one a week later → 2 credited
        // → raw 1.0 (one event per week per dimension, ADR-0038 §10).
        append_settled(&db, &bob, &alice, &station, 0, t - WEEK);
        append_settled(&db, &alice, &bob, &station, 0, t);
        // Attestation: alice confirmed the one she received (1) + one vouch (1)
        // → 2 attestations → raw 1.0.
        append_vouch(&db, &station, &alice, &addr(&bob), t);

        // Scored exactly at the activity instant, so no decay applies.
        let p = ReputationScorer::new(&db, &station.public_key())
            .score(&addr(&alice), t)
            .unwrap();
        assert!(
            approx(p.trade_reliability, 1.0),
            "trade = {}",
            p.trade_reliability
        );
        assert!(
            approx(p.attestation_accuracy, 1.0),
            "attn = {}",
            p.attestation_accuracy
        );
        // 0.30·1.0 + 0.25·1.0 = 0.55.
        assert!(approx(p.composite(), 0.55), "composite = {}", p.composite());
        assert_eq!(p.band(), ReputationBand::New);
        assert_eq!(p.last_updated, t);
    }

    #[test]
    fn cancelled_transactions_contribute_nothing() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;
        append_cancelled(&db, &alice, &bob, &station, 0, t);

        let p = ReputationScorer::new(&db, &station.public_key())
            .score(&addr(&alice), t)
            .unwrap();
        assert!(approx(p.trade_reliability, 0.0));
        assert!(approx(p.attestation_accuracy, 0.0));
    }

    #[test]
    fn an_upheld_dispute_dents_the_confirmers_attestation_accuracy() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;

        // Bob confirms two clean settled trades a week apart → 2 attestations,
        // raw 1.0.
        append_settled(&db, &alice, &bob, &station, 0, t - WEEK);
        append_settled(&db, &alice, &bob, &station, 1, t);
        let base = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&bob), t)
            .unwrap();
        assert!(
            approx(base.attestation_accuracy, 1.0),
            "baseline attn = {}",
            base.attestation_accuracy
        );

        // A third trade Bob confirmed is disputed and upheld against him. It earns
        // no attestation credit (a cancelled state carries no confirmation) *and*
        // levies a 0.5 penalty: 1.0 − 0.5 = 0.5, below the clean baseline.
        append_disputed_upheld(&db, &alice, &bob, &station, 2, t, t);
        let after = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&bob), t)
            .unwrap();
        assert!(
            approx(after.attestation_accuracy, 0.5),
            "dented attn = {}",
            after.attestation_accuracy
        );
        // The raiser (alice) is untouched — the dent lands only on the confirmer.
        let alice_p = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&alice), t)
            .unwrap();
        assert!(approx(alice_p.attestation_accuracy, 0.0));
    }

    const DAY: i64 = 86_400;

    /// A confirmer's attestation accuracy after ten weekly confirmations that
    /// stood and a ruling against them for each `(buyer, ruled_at)`, both
    /// relative to the instant it is scored at.
    fn confirmer_after_rulings(rulings: &[(usize, i64)]) -> f32 {
        let db = fresh_db();
        let (bob, station) = (Keypair::generate(), Keypair::generate());
        let buyers = [Keypair::generate(), Keypair::generate()];
        let at = 10 * MONTH;
        for w in 0..10 {
            let settled_at = at - (9 - w as i64) * WEEK;
            append_settled(&db, &buyers[0], &bob, &station, w, settled_at);
        }
        // Every payment was confirmed at the same instant, so only when each was
        // ruled on can tell them apart.
        let confirmed_at = at - 2 * MONTH;
        for (nonce, &(buyer, ago)) in (10..).zip(rulings) {
            let (buyer, ruled_at) = (&buyers[buyer], at - ago);
            append_disputed_upheld(&db, buyer, &bob, &station, nonce, confirmed_at, ruled_at);
        }
        ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&bob), at)
            .unwrap()
            .attestation_accuracy
    }

    #[test]
    fn six_upheld_disputes_from_one_buyer_in_a_week_cost_one_penalty() {
        let six: Vec<_> = (0..6).rev().map(|i| (0, i * DAY)).collect();
        assert_eq!(confirmer_after_rulings(&six), 4.5);
    }

    #[test]
    fn upheld_disputes_from_two_buyers_cost_two_penalties() {
        assert_eq!(confirmer_after_rulings(&[(0, 0), (1, 0)]), 4.0);
    }

    #[test]
    fn one_buyers_next_penalty_counts_a_week_after_the_last_that_did() {
        assert_eq!(confirmer_after_rulings(&[(0, WEEK), (0, 1)]), 4.5);
        assert_eq!(confirmer_after_rulings(&[(0, WEEK), (0, 0)]), 4.0);
        // The one in between cost nothing, so it does not hold the third off.
        assert_eq!(
            confirmer_after_rulings(&[(0, 12 * DAY), (0, 6 * DAY), (0, 0)]),
            4.0
        );
    }

    #[test]
    fn a_penalty_against_one_of_a_pair_never_shields_the_other() {
        let db = fresh_db();
        let station = Keypair::generate();
        let [alice, bob, carol, dave] = std::array::from_fn(|_| Keypair::generate());
        let at = 10 * MONTH;
        // Each has confirmed two payments that stood.
        for (a, b) in [(&alice, &bob), (&carol, &dave)] {
            for (nonce, ago) in [(0, WEEK), (1, 0)] {
                append_settled(&db, a, b, &station, nonce, at - ago);
                append_settled(&db, b, a, &station, nonce, at - ago);
            }
        }
        // The false confirmation of the first in each pair is ruled on before the
        // second's.
        for (proposer, confirmer, ago) in [
            (&bob, &alice, DAY),
            (&alice, &bob, 0),
            (&carol, &dave, DAY),
            (&dave, &carol, 0),
        ] {
            append_disputed_upheld(&db, proposer, confirmer, &station, 2, at - ago, at - ago);
        }

        let scorer = ReputationScorer::new(&db, &station.public_key());
        for confirmer in [&alice, &bob, &carol, &dave] {
            let profile = scorer.score_raw_at(&addr(confirmer), at).unwrap();
            assert_eq!(profile.attestation_accuracy, 0.5);
        }
    }

    #[test]
    fn the_attestation_dent_applies_only_from_the_ruling_onward() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;

        // One clean confirmation by Bob at `t` (raw 0.5), plus a trade he
        // confirmed at `t` that is upheld-disputed a month later.
        let ruling = t + MONTH;
        append_settled(&db, &alice, &bob, &station, 0, t);
        append_disputed_upheld(&db, &alice, &bob, &station, 1, t, ruling);

        // Scored at `t`, before the ruling: the disputed confirmation is not yet
        // proven wrong, so no penalty — only the clean 0.5 remains (the disputed
        // one already carries no confirmation credit). Scored at its own instant,
        // so no decay either.
        let before = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&bob), t)
            .unwrap();
        assert!(
            approx(before.attestation_accuracy, 0.5),
            "pre-ruling attn = {}",
            before.attestation_accuracy
        );

        // Scored at the ruling: the 0.5 penalty applies, bottoming the dimension
        // out at zero (a dimension floors at zero, not below) — 0.5 earned − 0.5
        // penalty, then a month of decay, all floored.
        let at_ruling = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&bob), ruling)
            .unwrap();
        assert!(
            approx(at_ruling.attestation_accuracy, 0.0),
            "at-ruling attn = {}",
            at_ruling.attestation_accuracy
        );
    }

    #[test]
    fn accrual_caps_at_five() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;
        // 12 settled sends a week apart → raw 6.0 before the cap → clamped to 5.0.
        for nonce in 0..12 {
            append_settled(
                &db,
                &alice,
                &bob,
                &station,
                nonce,
                t - (11 - nonce as i64) * WEEK,
            );
        }
        let p = ReputationScorer::new(&db, &station.public_key())
            .score_raw_at(&addr(&alice), t)
            .unwrap();
        assert!(
            approx(p.trade_reliability, DIMENSION_MAX),
            "trade = {}",
            p.trade_reliability
        );
    }

    #[test]
    fn an_unvouched_identity_is_held_at_the_anchor_cap() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;
        for nonce in 0..12 {
            append_settled(
                &db,
                &alice,
                &bob,
                &station,
                nonce,
                t - (11 - nonce as i64) * WEEK,
            );
        }

        // Nobody has vouched for alice, so the evidence accrues but does not show.
        let scorer = ReputationScorer::new(&db, &station.public_key());
        let scored = scorer.score(&addr(&alice), t).unwrap();
        assert!(
            approx(scored.trade_reliability, ANCHOR_DIMENSION_CAP),
            "trade = {}",
            scored.trade_reliability
        );
        assert!(approx(
            scorer
                .score_raw_at(&addr(&alice), t)
                .unwrap()
                .trade_reliability,
            DIMENSION_MAX
        ));
    }

    #[test]
    fn an_anchoring_vouch_reveals_the_score_already_earned() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;
        for nonce in 0..12 {
            append_settled(
                &db,
                &alice,
                &bob,
                &station,
                nonce,
                t - (11 - nonce as i64) * WEEK,
            );
        }
        // The patron is an established founder — a root with standing, so their
        // vouch forms an anchoring edge (ADR-0038 §11).
        let patron = crate::testutil::establish_members(&db, &station, 2, t).remove(0);

        let scorer = ReputationScorer::new(&db, &station.public_key());
        assert!(approx(
            scorer.score(&addr(&alice), t).unwrap().trade_reliability,
            ANCHOR_DIMENSION_CAP
        ));

        // One vouch, and the history alice already had reads at full value —
        // the cap hid it, it did not erase it.
        append_vouch(&db, &station, &patron, &addr(&alice), t);
        assert!(approx(
            scorer.score(&addr(&alice), t).unwrap().trade_reliability,
            DIMENSION_MAX
        ));
    }

    #[test]
    fn decay_reduces_a_dimension_over_time() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 10 * MONTH;
        // 2 settled sends a week apart → raw 1.0.
        append_settled(&db, &alice, &bob, &station, 0, t - WEEK);
        append_settled(&db, &alice, &bob, &station, 1, t);

        let scorer = ReputationScorer::new(&db, &station.public_key());
        let now = scorer.score(&addr(&alice), t).unwrap();
        assert!(approx(now.trade_reliability, 1.0));
        // Two months later: 1.0 − 0.1·2 = 0.8.
        let later = scorer.score(&addr(&alice), t + 2 * MONTH).unwrap();
        assert!(
            approx(later.trade_reliability, 0.8),
            "decayed = {}",
            later.trade_reliability
        );
    }

    #[test]
    fn score_at_excludes_events_after_the_cutoff() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let settled_at = 5 * MONTH;
        append_settled(&db, &alice, &bob, &station, 0, settled_at);

        let scorer = ReputationScorer::new(&db, &station.public_key());
        // One second before settlement: the event has not happened yet.
        let before = scorer.score_at(&addr(&alice), settled_at - 1).unwrap();
        assert!(approx(before.trade_reliability, 0.0));
        // At settlement: one event → raw 0.5, no decay.
        let at = scorer.score_at(&addr(&alice), settled_at).unwrap();
        assert!(
            approx(at.trade_reliability, 0.5),
            "trade = {}",
            at.trade_reliability
        );
    }

    #[test]
    fn two_stations_with_the_same_log_agree() {
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let t = 7 * MONTH;

        // Same keypairs and fields → identical signed bytes on both databases.
        let build = |db: &Database| {
            append_settled(db, &alice, &bob, &station, 0, t - WEEK);
            append_settled(db, &bob, &alice, &station, 0, t);
            append_vouch(db, &station, &alice, &addr(&bob), t);
        };
        let db_a = fresh_db();
        let db_b = fresh_db();
        build(&db_a);
        build(&db_b);

        let now = t + 3 * MONTH;
        let pa = ReputationScorer::new(&db_a, &station.public_key())
            .score(&addr(&alice), now)
            .unwrap();
        let pb = ReputationScorer::new(&db_b, &station.public_key())
            .score(&addr(&alice), now)
            .unwrap();
        assert_eq!(pa, pb);
    }
}
