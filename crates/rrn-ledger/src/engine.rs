//! The transaction engine: the front door for submitting and querying
//! transactions, with replay protection.
//!
//! A signed proposal is just bytes — without replay protection the same one
//! could be processed many times. The [`Engine`] enforces, on the way in:
//!
//! - **signatures** verify, and a proposal is signed by the sender it names (a
//!   confirmation by the receiver it names);
//! - a **per-sender monotonic nonce** with no gaps and no duplicates, except
//!   for a certificate-backed spend (ADR-0040 §5);
//! - a **timestamp window**: `proposed_at <= now <= expires_at`, with
//!   [`CLOCK_SKEW_TOLERANCE_SECS`] of drift allowance either side; a
//!   certificate-backed spend's end is its certificate's (ADR-0040 §6);
//! - **uniqueness**: a proposal whose id is already in the log is rejected;
//! - the **debt floor** ([`crate::credit`], ADR-0018): a debit whose signer
//!   would be committed below the floor — counting settled balance and every
//!   pending debit they already signed — is rejected at the point they sign it
//!   (propose for the sender, confirm for a payment request's receiver).
//!
//! Each accepted operation appends one signed entry to the log; the engine keeps
//! no mutable state of its own, deriving everything from the log on demand.

use rrn_crypto::keypair::Keypair;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use rrn_identity::address::Address;

use crate::credit::{check_floor, CreditConfig};
use crate::dispute::{dispute_responses, SignedDispute, SignedDisputeResponse};
use crate::escrow::{
    spend_admissible_until, CertBreach, CertId, CertificateStatus, HeadroomCertificate,
    SignedCertificateRequest, SignedCertificateReturn, SignedHeadroomCertificate,
    MAX_CERT_BACKED_SPENDS,
};
use crate::settlement::SettlementConfig;
use crate::state::{CancelReason, CancellationRecord, LedgerSnapshot, TransactionState};
use crate::transaction::{SignedConfirmation, SignedProposal, TransactionId};
use crate::{Error, Result};

/// How much clock drift to tolerate when checking a proposal's time window, in
/// seconds (±5 minutes). Documented in the threat model.
pub const CLOCK_SKEW_TOLERANCE_SECS: i64 = 5 * 60;

/// The transaction engine over a borrowed [`Database`].
///
/// Holds the station keypair so it can sign cancellation records (withdrawals,
/// rejections, and expiries are not signed by a transacting party).
pub struct Engine<'db> {
    station: Keypair,
    db: &'db Database,
    credit: CreditConfig,
}

impl<'db> Engine<'db> {
    /// Creates an engine over `db`, signing station-authored records (e.g.
    /// cancellations) with `station`. Uses the default [`CreditConfig`]; see
    /// [`Engine::with_credit_config`] to override the debt floor.
    pub fn new(db: &'db Database, station: Keypair) -> Self {
        Self {
            station,
            db,
            credit: CreditConfig::default(),
        }
    }

    /// Overrides the credit parameters (the debt floor) this engine enforces.
    pub fn with_credit_config(mut self, credit: CreditConfig) -> Self {
        self.credit = credit;
        self
    }

    /// Rejects a new `debit_centi` (> 0) against `debtor` that would commit
    /// them below the debt floor, under this engine's [`CreditConfig`] — see
    /// [`check_floor`] (ADR-0018, ADR-0038 §4). Every debit door — proposal,
    /// payment-request confirmation, certificate issuance — reaches this one
    /// check, so every carrier gets the rule by construction.
    fn check_debt_floor(
        &self,
        snapshot: &LedgerSnapshot,
        debtor: &Address,
        debit_centi: i64,
        now: i64,
    ) -> Result<()> {
        check_floor(snapshot, debtor, debit_centi, now, &self.credit)
    }

    /// Validates a cert-backed spend against the certificate it names (ADR-0021
    /// §3–§4, ADR-0040). All checks pass ⇒ the caller admits the spend **without**
    /// a debt-floor check, a nonce-ordering check or a proposal-expiry check: the
    /// headroom was reserved at issuance, and the certificate's window is the
    /// spend's window.
    ///
    /// The checks, in order, each with a typed error: the proposal is a
    /// positive-amount spend (the certificate holder must be the debtor — a
    /// payment request cannot ride an escrow); the certificate exists; its member
    /// is the proposal's sender; `now` is at or before the shared
    /// spend-admissibility boundary ([`spend_admissible_until`]); this spend keeps
    /// cumulative consumption within the cap, and then within the amount a return
    /// declared ([`CertificateState::breach_by`]); and the certificate has room
    /// for one more admitted spend. The breach errors carry their amounts
    /// structurally — equivocation assembly reads them at ingest, never by
    /// string-matching.
    fn check_cert_backed(
        &self,
        snapshot: &LedgerSnapshot,
        p: &crate::transaction::TransactionProposal,
        cert_id: &CertId,
        now: i64,
    ) -> Result<()> {
        // A cert-backed record must debit its signer; a payment request (≤ 0,
        // which debits the receiver) cannot ride an escrow (ADR-0021 §3–§4).
        if p.amount_centi <= 0 {
            return Err(Error::CertificateMisuse);
        }
        let state = snapshot
            .certificate(cert_id)
            .ok_or(Error::UnknownCertificate)?;
        let cert = &state.certificate.payload;
        // A member may only spend against their own certificate.
        if cert.member != p.sender {
            return Err(Error::CertificateWrongMember);
        }
        // Validity + DTN delivery grace + skew — the single shared boundary the
        // reservation-release condition also uses (ADR-0021 §2/§4). Past it the
        // reservation has released, so the spend can never be honored.
        if now > spend_admissible_until(cert, &self.credit) {
            return Err(Error::CertificateExpired);
        }
        // Consumption is monotone (a cancellation never replenishes — ADR-0021
        // §5), so the cap and a return's declaration bound cert-backed exposure.
        match state.breach_by(p.amount_centi) {
            Some(CertBreach::Cap) => {
                return Err(Error::CertificateOverspent {
                    cap_centi: cert.cap_centi,
                    consumed_centi: state.consumed_centi,
                    attempted_centi: p.amount_centi,
                })
            }
            Some(CertBreach::Declaration) => {
                return Err(Error::CertificateReturnExceeded {
                    declared_centi: state.spend_limit_centi(),
                    consumed_centi: state.consumed_centi,
                    attempted_centi: p.amount_centi,
                })
            }
            None => {}
        }
        // Bound the number of admitted cert-backed spends per certificate so a
        // breach always stays provable within `MAX_EVIDENCE_ITEMS` evidence items
        // (ADR-0021 §5, ADR-0040 §4). Without this a member could fragment a cap
        // into hundreds of tiny spends, so that proving a later breach would need
        // more admitted spends than one evidence bundle can carry. This runs
        // *after* the breach check, so a genuine breach is still reported as such
        // (the refused half of its own proof); only a further *within-limit*
        // spend beyond the count is refused here.
        if snapshot.cert_backed_spends(cert_id).len() >= MAX_CERT_BACKED_SPENDS {
            return Err(Error::CertBackedSpendLimit {
                max: MAX_CERT_BACKED_SPENDS,
            });
        }
        Ok(())
    }

    /// Submits a sender-signed proposal, enforcing replay protection.
    ///
    /// Errors (without writing) on a bad signature, a sender/signer mismatch, a
    /// self-payment, a time window violation, an out-of-order nonce, or a duplicate id.
    pub fn submit_proposal(&mut self, proposal: SignedProposal, now: i64) -> Result<()> {
        proposal.verify().map_err(|_| Error::BadSignature)?;
        let p = &proposal.payload;

        // The signer must be the sender it claims to be — otherwise anyone could
        // author a debit against someone else's account.
        if &proposal.signer != p.sender.public_key() {
            return Err(Error::SenderMismatch);
        }

        // A payment to oneself is not a transaction (ADR-0038 §7).
        if p.sender == p.receiver {
            return Err(Error::SelfPayment);
        }

        // Front-door memo bound: an admitted spend must stay small enough to embed
        // verbatim as equivocation evidence (ADR-0021 §5), so no
        // overspend is ever unprovable for want of an unembeddable admitted half.
        if !p.memo_within_bounds() {
            return Err(Error::MemoTooLong {
                max: crate::transaction::MAX_MEMO_BYTES,
            });
        }

        // Time window, with clock-skew tolerance on both ends.
        if p.proposed_at > p.expires_at {
            return Err(Error::InvalidWindow);
        }
        if p.proposed_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::FutureDated);
        }
        // A cert-backed spend's window is its certificate's, judged in
        // `check_cert_backed` (ADR-0040 §6).
        if p.cert_id.is_none() && now > p.expires_at.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::Expired);
        }

        // Oracle tier: Phase 1 services Tiers 1 and 2 only. A transaction whose
        // amount (or opt-up) reaches Tier 3+ is refused here, at the front door,
        // so it never reaches the log — value sets the floor and is never lowered
        // to fit what the phase can do (Overview §4.3).
        let tier = p.effective_tier();
        if !crate::tier::is_phase1_serviceable(tier) {
            return Err(Error::TierNotSupported {
                tier,
                max: crate::tier::MAX_PHASE1_TIER,
            });
        }

        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;

        // Uniqueness: never process the same proposal twice.
        if snapshot.get(&p.id).is_some() {
            return Err(Error::DuplicateProposal);
        }

        // A cert-backed spend rides the escrow reserved at issuance, so it is
        // admitted **without a fresh debt-floor check** — the headroom was paid
        // for when the certificate was issued (ADR-0021 §4). This is the single
        // deliberate bypass of the debt floor in the codebase. It is also exempt
        // from nonce ordering (ADR-0040 §5): another record at its nonce cannot
        // void it, and uniqueness, the cap and the spend-count limit still bound
        // replay. Its nonce still folds into the sender's highest seen at replay.
        if let Some(cert_id) = p.cert_id {
            self.check_cert_backed(&snapshot, p, &cert_id, now)?;
        } else {
            // Nonce ordering: exactly the next expected value for this sender.
            let expected = snapshot.next_nonce(&p.sender.public_key().to_bytes());
            if p.nonce != expected {
                return Err(Error::BadNonce {
                    expected,
                    got: p.nonce,
                });
            }
            // Ordinary spend: a positive amount debits the sender, and their
            // signature on this proposal is their commitment to it. A negative
            // amount (a payment request) debits the receiver, who has signed
            // nothing yet — that side is checked at confirmation time instead.
            if p.amount_centi > 0 {
                self.check_debt_floor(&snapshot, &p.sender, p.amount_centi, now)?;
            }
        }

        let (id, nonce) = (p.id, p.nonce);
        AppendLog::new(self.db).append(proposal, now)?;
        tracing::info!(tx = ?id, nonce, "proposal accepted");
        Ok(())
    }

    /// Submits a receiver-signed confirmation of an existing proposal.
    ///
    /// Errors on a bad signature, an unknown or non-`Proposed` transaction, a
    /// confirmer that is not the receiver, a proposal past expiry *by the
    /// admission clock*, a `confirmed_at` dated into the future beyond clock-skew
    /// tolerance, or a `confirmed_at` that predates its own proposal.
    ///
    /// Under the admission clock (ADR-0022 §3), `confirmed_at` is testimony, not
    /// a window anchor: an arbitrarily *old* confirmation is admissible — old
    /// means carried by a slow transport — because the settlement and dispute
    /// windows run from when this station admits the confirmation, not from the
    /// receiver's claim. This supersedes ADR-0019's staleness refusal.
    pub fn submit_confirmation(
        &mut self,
        confirmation: SignedConfirmation,
        now: i64,
    ) -> Result<()> {
        confirmation.verify().map_err(|_| Error::BadSignature)?;
        let c = &confirmation.payload;

        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;
        let proposal = match snapshot.get(&c.proposal_id) {
            Some(TransactionState::Proposed { proposal }) => proposal,
            Some(_) => return Err(Error::NotProposed),
            None => return Err(Error::UnknownTransaction),
        };
        let p = &proposal.payload;

        // The confirmer must be the named receiver, and must have signed it.
        if c.confirmer != p.receiver || &confirmation.signer != p.receiver.public_key() {
            return Err(Error::ConfirmerMismatch);
        }

        // Proposal expiry is judged by the admission clock alone (ADR-0022 §4):
        // the station admits a confirmation only while `now` is still within the
        // sender's offer window (plus skew). The parallel check against the
        // claimed `confirmed_at` is dropped — it was testimony comparison, now
        // meaningless. This boundary is also what lets the debt floor release the
        // headroom of an expired unconfirmed proposal: past it the debit can
        // never land (see [`crate::credit`]). A cert-backed spend's window is its
        // certificate's (ADR-0040 §6).
        if now > snapshot.confirmable_until(p, &self.credit) {
            return Err(Error::Expired);
        }

        // `confirmed_at` is plausibility-bounded testimony (ADR-0022 §3), not a
        // window anchor: the only bounds left are that it may not be dated into
        // the future beyond skew (a record from the future is a forgery or a
        // broken clock), and that it must be internally consistent — a
        // confirmation cannot claim to predate its own proposal. Arbitrarily
        // *old* is legal: the settlement/dispute windows run from admission.
        if c.confirmed_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::FutureDated);
        }
        if c.confirmed_at < p.proposed_at.saturating_sub(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::InconsistentTimestamp {
                confirmed_at: c.confirmed_at,
                proposed_at: p.proposed_at,
            });
        }

        // Debt floor: confirming a negative-amount proposal (a payment request)
        // is the receiver signing a debit against themselves — the still-
        // `Proposed` request is not yet in their committed debits, so it is
        // added explicitly here. (Positive amounts debit the sender, checked
        // when the proposal was submitted.)
        if p.amount_centi < 0 {
            self.check_debt_floor(&snapshot, &p.receiver, p.amount_centi.saturating_abs(), now)?;
        }

        let proposal_id = c.proposal_id;
        AppendLog::new(self.db).append(confirmation, now)?;
        tracing::info!(tx = ?proposal_id, "confirmation accepted");
        Ok(())
    }

    /// Issues a headroom certificate for a member-signed request, reserving its
    /// full cap against the member's debt-floor headroom (ADR-0021 §1–§2).
    ///
    /// Front-door checks, in order, each with a typed error and **nothing written
    /// on failure**: the request signature verifies; the signer is the named
    /// member; `cap_centi` is `1..=cert_max_cap_centi`; the nonce is exactly the
    /// member's next (certificate requests share the member's proposal nonce
    /// sequence); `requested_at` is not future-dated beyond skew; the member holds
    /// fewer than `cert_max_outstanding` certificates; and the cap fits the
    /// headroom — settled balance minus committed debits (which already counts the
    /// member's *other* outstanding certificates) minus this cap stays at or above
    /// the debt floor.
    ///
    /// On success it appends the request (at `now`), then builds a
    /// station-signed [`HeadroomCertificate`] (`issued_at = now`,
    /// `expires_at = now + cert_validity_seconds`), appends it (at `now`), and
    /// returns it. The two appends are not atomic: if the second fails after the
    /// first, replay tolerates the dangling request — a request alone reserves
    /// nothing (only certificates do), so no headroom is stranded and the member
    /// simply requests again (the ADR-0005 settlement-crash-window discipline).
    pub fn submit_certificate_request(
        &mut self,
        request: SignedCertificateRequest,
        now: i64,
    ) -> Result<SignedHeadroomCertificate> {
        request.verify().map_err(|_| Error::BadSignature)?;
        let r = &request.payload;

        // The signer must be the member the request debits headroom for.
        if &request.signer != r.member.public_key() {
            return Err(Error::MemberMismatch);
        }

        // Cap bounds: strictly positive and within the configured ceiling.
        if r.cap_centi <= 0 || r.cap_centi > self.credit.cert_max_cap_centi {
            return Err(Error::InvalidCertificateCap {
                cap_centi: r.cap_centi,
                max: self.credit.cert_max_cap_centi,
            });
        }

        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;

        // Nonce ordering: exactly the member's next, shared with proposals.
        let expected = snapshot.next_nonce(&r.member.public_key().to_bytes());
        if r.nonce != expected {
            return Err(Error::BadNonce {
                expected,
                got: r.nonce,
            });
        }

        // `requested_at` is plausibility-bounded testimony (ADR-0022 §3): it may
        // not be dated into the future beyond skew, but arbitrarily old is legal.
        if r.requested_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::FutureDated);
        }

        // Equivocation disqualification (ADR-0025 §7): a member with a verified,
        // un-overturned equivocation gets no fresh offline credit — they
        // double-committed the credit they already held, so a new headroom
        // certificate is refused until a jury `Overturn` lands. A derived
        // eligibility gate (cf. the Tier-2 stake, ADR-0011); it needs no reputation
        // read because it covers the newcomer-with-nothing-to-lose case the
        // reputation zeroing alone does not bite.
        if snapshot.has_active_equivocation(&r.member) {
            return Err(Error::EquivocationBlocked);
        }

        // Bound per-member idle-escrow sprawl. A certificate counts while it
        // reserves headroom, returned or not, since a spend against it can still
        // be admitted.
        let outstanding = snapshot
            .certs_of(&r.member)
            .filter(|c| c.reserved_centi(now, &self.credit) > 0)
            .count() as u32;
        if outstanding >= self.credit.cert_max_outstanding {
            return Err(Error::TooManyCertificates {
                outstanding,
                max: self.credit.cert_max_outstanding,
            });
        }

        // Headroom: reserving this cap must not commit the member below the floor.
        // `committed_debits_centi` already counts the member's other outstanding
        // certificates, so stacking requests can never jointly breach the floor.
        self.check_debt_floor(&snapshot, &r.member, r.cap_centi, now)?;

        // Append the member's request first, then the station's grant — replay
        // must be able to prove consent and grant independently (ADR-0021 §1).
        AppendLog::new(self.db).append(request.clone(), now)?;
        let certificate = HeadroomCertificate::new(
            r.member,
            r.cap_centi,
            r.request_id,
            now,
            now.saturating_add(self.credit.cert_validity_seconds),
        );
        let signed = SignedHeadroomCertificate::sign(certificate, &self.station);
        AppendLog::new(self.db).append(signed.clone(), now)?;
        tracing::info!(
            member = ?r.member,
            cert = ?signed.payload.cert_id,
            cap_centi = r.cap_centi,
            expires_at = signed.payload.expires_at,
            "headroom certificate issued"
        );
        Ok(signed)
    }

    /// Returns an outstanding headroom certificate early, declaring what was spent
    /// against it (ADR-0021 §2, ADR-0040 §1–§2). Once admitted, `cap − declared`
    /// releases and later spends admit up to the declaration.
    ///
    /// Checks, each with a typed error and nothing written on failure: the return
    /// signature verifies; the signer is the named member; the certificate exists,
    /// its member matches, and it is still `Outstanding`; and the declaration (the
    /// cap when absent) is at least what was already consumed and at most the
    /// cap. Returning is idempotent
    /// — a second return of the same certificate is refused here as
    /// already-returned ([`Error::CertificateNotOutstanding`]); unlike a request
    /// it needs no nonce, because there is nothing to reorder.
    pub fn submit_certificate_return(
        &mut self,
        return_record: SignedCertificateReturn,
        now: i64,
    ) -> Result<()> {
        return_record.verify().map_err(|_| Error::BadSignature)?;
        let r = &return_record.payload;

        if &return_record.signer != r.member.public_key() {
            return Err(Error::MemberMismatch);
        }

        // `returned_at` is plausibility-bounded testimony (ADR-0022 §3): it may
        // not be dated into the future beyond skew. It anchors no window, so an
        // arbitrarily old value is fine.
        if r.returned_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::FutureDated);
        }

        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;
        let state = snapshot
            .certificate(&r.cert_id)
            .ok_or(Error::UnknownCertificate)?;
        if state.certificate.payload.member != r.member {
            return Err(Error::MemberMismatch);
        }
        if !matches!(state.status, CertificateStatus::Outstanding) {
            return Err(Error::CertificateNotOutstanding);
        }
        let declared = state.declared_by(r.spent_centi);
        if !state.admits_declaration(declared) {
            return Err(Error::ReturnDeclarationInvalid {
                declared_centi: declared,
                consumed_centi: state.consumed_centi,
                cap_centi: state.certificate.payload.cap_centi,
            });
        }

        let cert_id = r.cert_id;
        AppendLog::new(self.db).append(return_record, now)?;
        tracing::info!(cert = ?cert_id, "headroom certificate returned");
        Ok(())
    }

    /// Cancels a still-`Proposed` transaction (withdrawal, rejection, or
    /// expiry), appending a station-signed cancellation record.
    pub fn cancel_proposal(
        &mut self,
        tx_id: &TransactionId,
        reason: CancelReason,
        now: i64,
    ) -> Result<()> {
        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;
        match snapshot.get(tx_id) {
            Some(TransactionState::Proposed { .. }) => {}
            Some(_) => return Err(Error::NotProposed),
            None => return Err(Error::UnknownTransaction),
        }

        let record = CancellationRecord {
            proposal_id: *tx_id,
            reason,
            cancelled_at: now,
        };
        AppendLog::new(self.db).append(
            rrn_crypto::signed::SignedPayload::sign(record, &self.station),
            now,
        )?;
        tracing::info!(tx = ?tx_id, ?reason, "proposal cancelled");
        Ok(())
    }

    /// Raises a party-signed dispute against a `Confirmed` transaction, freezing
    /// its settlement (ADR-0014). Appends the [`SignedDispute`] after validating,
    /// without writing on failure.
    ///
    /// Errors on a bad signature, an over-long reason, an unknown or
    /// non-`Confirmed` transaction, a raiser who is not a party (or did not sign
    /// it), or a dispute opened outside the transaction's settlement window — the
    /// same window a settlement would otherwise fire at, so a dispute must land
    /// before the transfer settles. `settlement` supplies that window per tier.
    pub fn raise_dispute(
        &mut self,
        dispute: SignedDispute,
        settlement: &SettlementConfig,
        now: i64,
    ) -> Result<()> {
        dispute.verify().map_err(|_| Error::BadSignature)?;
        let d = &dispute.payload;
        if !d.reason_within_bound() {
            return Err(Error::DisputeReasonTooLong);
        }

        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;
        // The window now runs from confirmation *admission* (below), not from any
        // field of the confirmation record, so only the proposal is bound here.
        let proposal = match snapshot.get(&d.proposal_id) {
            Some(TransactionState::Confirmed { proposal, .. }) => proposal,
            Some(_) => return Err(Error::NotConfirmed),
            None => return Err(Error::UnknownTransaction),
        };
        let p = &proposal.payload;

        // Only a party may contest, and they must have signed the dispute.
        if (d.raiser != p.sender && d.raiser != p.receiver)
            || &dispute.signer != d.raiser.public_key()
        {
            return Err(Error::NotAParty);
        }

        // The dispute window is the settlement window, measured from when this
        // station *admitted* the confirmation (ADR-0022 §2) — not from the
        // receiver's claimed `confirmed_at`, which is testimony. A confirmation
        // carried offline for days therefore serves its full window from arrival.
        // The station's own clock decides the window is shut ("first" means first
        // admitted, §5); the raiser's `opened_at` is testimony too, bounded only
        // against future-dating. A dispute that arrives after settlement finds the
        // transaction already `Settled` and fails the `Confirmed` check above.
        let window = settlement.window_for(p.effective_tier()) as i64;
        let admitted_at = snapshot
            .admission(&d.proposal_id)
            .and_then(|a| a.confirmation_admitted_at)
            .ok_or_else(|| {
                Error::Invalid(
                    "confirmed transaction missing confirmation admission metadata".into(),
                )
            })?;
        let deadline = admitted_at
            .saturating_add(window)
            .saturating_add(CLOCK_SKEW_TOLERANCE_SECS);
        if d.opened_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::FutureDated);
        }
        if now > deadline {
            return Err(Error::DisputeWindowClosed);
        }

        let proposal_id = d.proposal_id;
        let raiser = d.raiser;
        AppendLog::new(self.db).append(dispute, now)?;
        tracing::info!(tx = ?proposal_id, ?raiser, "dispute raised");
        Ok(())
    }

    /// Upholds a dispute against a `Disputed` transaction: voids the pending
    /// transfer by appending a station-signed cancellation with
    /// [`CancelReason::DisputeUpheld`] (ADR-0014 §6). No balance moved (the freeze
    /// preceded settlement), so there is nothing to reverse.
    ///
    /// The complementary "dispute rejected / lapsed" outcome settles the frozen
    /// transaction instead — see [`Settler::settle`](crate::settlement::Settler::settle).
    /// Deciding *which* outcome applies is the dispute layer's job; this method is
    /// the ledger primitive that enacts an upheld ruling.
    pub fn uphold_dispute(&mut self, tx_id: &TransactionId, now: i64) -> Result<()> {
        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;
        match snapshot.get(tx_id) {
            Some(TransactionState::Disputed { .. }) => {}
            Some(_) => return Err(Error::NotDisputed),
            None => return Err(Error::UnknownTransaction),
        }

        let record = CancellationRecord {
            proposal_id: *tx_id,
            reason: CancelReason::DisputeUpheld,
            cancelled_at: now,
        };
        AppendLog::new(self.db).append(
            rrn_crypto::signed::SignedPayload::sign(record, &self.station),
            now,
        )?;
        tracing::info!(tx = ?tx_id, "dispute upheld: transfer voided");
        Ok(())
    }

    /// Records a party's signed response to a live dispute — their side of the
    /// story for the jury (ADR-0014 §1). Appends the [`SignedDisputeResponse`]
    /// after validating, without writing on failure. Unlike raising a dispute,
    /// this changes no ledger state; the transaction stays `Disputed`.
    ///
    /// Errors on a bad signature, an over-long statement, an unknown or
    /// non-`Disputed` transaction, a responder who is not a party (or did not sign
    /// it), a response dated implausibly into the future, or a party who has
    /// already responded (one response per party — [`Error::AlreadyResponded`]).
    pub fn respond_to_dispute(&mut self, response: SignedDisputeResponse, now: i64) -> Result<()> {
        response.verify().map_err(|_| Error::BadSignature)?;
        let r = &response.payload;
        if !r.statement_within_bound() {
            return Err(Error::DisputeReasonTooLong);
        }
        if r.responded_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(Error::FutureDated);
        }

        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;
        let proposal = match snapshot.get(&r.proposal_id) {
            Some(TransactionState::Disputed { proposal, .. }) => proposal,
            Some(_) => return Err(Error::NotDisputed),
            None => return Err(Error::UnknownTransaction),
        };
        let p = &proposal.payload;

        // Only a party may respond, and they must have signed the response.
        if (r.responder != p.sender && r.responder != p.receiver)
            || &response.signer != r.responder.public_key()
        {
            return Err(Error::NotAParty);
        }

        // One response per party: the record is a bounded statement, but an
        // unbounded stream of them would let a frozen transaction bloat the log.
        if dispute_responses(self.db, &r.proposal_id)?
            .iter()
            .any(|existing| existing.responder == r.responder)
        {
            return Err(Error::AlreadyResponded);
        }

        let (proposal_id, responder) = (r.proposal_id, r.responder);
        AppendLog::new(self.db).append(response, now)?;
        tracing::info!(tx = ?proposal_id, ?responder, "dispute response recorded");
        Ok(())
    }

    /// The current derived state of a transaction, or `None` if unknown.
    pub fn get_state(&self, tx_id: &TransactionId) -> Result<Option<TransactionState>> {
        let snapshot =
            LedgerSnapshot::derive(&AppendLog::new(self.db), &self.station.public_key())?;
        Ok(snapshot.get(tx_id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_identity::address::Address;
    use rrn_storage::migrations;

    use crate::transaction::{TransactionConfirmation, TransactionProposal};

    fn fresh_db() -> Database {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        db
    }

    fn addr(kp: &Keypair) -> Address {
        Address::from_public_key(kp.public_key())
    }

    impl Engine<'_> {
        /// Test setup: enrolls `kp` under this engine's station key (ADR-0038),
        /// so a member who spends from zero runs the configured floor.
        fn enroll(&self, kp: &Keypair) {
            self.enrollment(kp, crate::enrollment::EnrollmentAction::Enroll);
        }

        /// The operator's revocation of `kp` (ADR-0038 §5).
        fn revoke(&self, kp: &Keypair) {
            self.enrollment(kp, crate::enrollment::EnrollmentAction::Revoke);
        }

        fn enrollment(&self, kp: &Keypair, action: crate::enrollment::EnrollmentAction) {
            let basis = match action {
                crate::enrollment::EnrollmentAction::Enroll => {
                    crate::enrollment::EnrollmentBasis::Pairing
                }
                crate::enrollment::EnrollmentAction::Revoke => {
                    crate::enrollment::EnrollmentBasis::Operator
                }
            };
            crate::enrollment::append_enrollment(
                &mut AppendLog::new(self.db),
                &self.station,
                addr(kp),
                action,
                basis,
                0,
            )
            .unwrap();
        }
    }

    fn signed_proposal(
        sender: &Keypair,
        receiver: &Keypair,
        nonce: u64,
        proposed_at: i64,
        expires_at: i64,
    ) -> SignedProposal {
        let p = TransactionProposal::new(
            addr(sender),
            addr(receiver),
            300,
            None,
            nonce,
            proposed_at,
            expires_at,
        );
        SignedProposal::sign(p, sender)
    }

    #[test]
    fn a_self_payment_is_refused() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        // Enrolled, well-formed, within the floor — refused only because the
        // sender pays itself (ADR-0038 §7), and nothing is written.
        let p = signed_proposal(&alice, &alice, 0, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(p, 100),
            Err(Error::SelfPayment)
        ));
        let log = AppendLog::new(&db);
        let snapshot = LedgerSnapshot::derive(&log, &engine.station.public_key()).unwrap();
        assert_eq!(snapshot.iter().count(), 0);
    }

    #[test]
    fn duplicate_nonce_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p0 = signed_proposal(&alice, &bob, 0, 100, 100_000);
        engine.submit_proposal(p0, 100).unwrap();

        // A second proposal reusing nonce 0 is a duplicate id → rejected.
        let again = signed_proposal(&alice, &bob, 0, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(again, 100),
            Err(Error::DuplicateProposal)
        ));
    }

    #[test]
    fn a_tier_three_amount_is_rejected_at_the_front_door() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // 50 Commons (5_000 centi) is Tier 3, which Phase 1 cannot service.
        let p = TransactionProposal::new(addr(&alice), addr(&bob), 5_000, None, 0, 100, 100_000);
        let signed = SignedProposal::sign(p, &alice);
        assert!(matches!(
            engine.submit_proposal(signed, 100),
            Err(Error::TierNotSupported { tier: 3, max: 2 })
        ));

        // Nothing was written: the next nonce is still 0, so a valid Tier-1/2
        // proposal can follow without a gap.
        let ok = signed_proposal(&alice, &bob, 0, 100, 100_000);
        assert!(engine.submit_proposal(ok, 100).is_ok());
    }

    #[test]
    fn nonce_gap_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);

        // Skipping nonce 0 and going straight to 1 (here labelled 2 in the spec
        // wording: "nonce 2 skipping 1") is rejected.
        let skip = signed_proposal(&alice, &bob, 2, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(skip, 100),
            Err(Error::BadNonce {
                expected: 0,
                got: 2
            })
        ));
    }

    #[test]
    fn future_dated_beyond_skew_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);

        // proposed_at far in the future relative to `now`.
        let p = signed_proposal(&alice, &bob, 0, 10_000, 100_000);
        assert!(matches!(
            engine.submit_proposal(p, 100),
            Err(Error::FutureDated)
        ));
    }

    #[test]
    fn expired_proposal_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);

        // expires_at well before `now`.
        let p = signed_proposal(&alice, &bob, 0, 100, 200);
        assert!(matches!(
            engine.submit_proposal(p, 100_000),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn proposal_signed_by_a_stranger_is_rejected() {
        let db = fresh_db();
        let (alice, bob, mallory, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);

        // Mallory signs a proposal that names Alice as the sender.
        let p = TransactionProposal::new(addr(&alice), addr(&bob), 300, None, 0, 100, 100_000);
        let forged = SignedProposal::sign(p, &mallory);
        assert!(matches!(
            engine.submit_proposal(forged, 100),
            Err(Error::SenderMismatch)
        ));
    }

    #[test]
    fn nonces_advance_in_order() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        for nonce in 0..3 {
            let p = signed_proposal(&alice, &bob, nonce, 100, 100_000);
            engine.submit_proposal(p, 100).unwrap();
        }
    }

    #[test]
    fn confirm_then_state_is_confirmed() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p = signed_proposal(&alice, &bob, 0, 100, 100_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Proposed { .. })
        ));

        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: 200,
        };
        engine
            .submit_confirmation(SignedConfirmation::sign(c, &bob), 200)
            .unwrap();
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Confirmed { .. })
        ));
    }

    #[test]
    fn confirmation_by_non_receiver_is_rejected() {
        let db = fresh_db();
        let (alice, bob, mallory, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p = signed_proposal(&alice, &bob, 0, 100, 100_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();

        // Mallory tries to confirm a transaction addressed to Bob.
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&mallory),
            confirmed_at: 200,
        };
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &mallory), 200),
            Err(Error::ConfirmerMismatch)
        ));
    }

    #[test]
    fn cancel_moves_proposed_to_cancelled() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p = signed_proposal(&alice, &bob, 0, 100, 100_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();
        engine
            .cancel_proposal(&id, CancelReason::WithdrawnBySender, 150)
            .unwrap();
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Cancelled {
                reason: CancelReason::WithdrawnBySender,
                ..
            })
        ));

        // A cancelled proposal can no longer be confirmed.
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: 200,
        };
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &bob), 200),
            Err(Error::NotProposed)
        ));
    }

    #[test]
    fn a_proposal_below_the_debt_floor_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine =
            Engine::new(&db, station).with_credit_config(crate::credit::CreditConfig {
                debt_floor_centi: -500,
                ..crate::credit::CreditConfig::default()
            });
        engine.enroll(&alice);
        engine.enroll(&bob);

        // 5 Commons (500 centi) down to exactly the floor: allowed.
        let at_floor =
            TransactionProposal::new(addr(&alice), addr(&bob), 500, None, 0, 100, 100_000);
        engine
            .submit_proposal(SignedProposal::sign(at_floor, &alice), 100)
            .unwrap();

        // One more centicommon of committed debt breaches the floor. The pending
        // (unsettled) 500 must count: the projected position is -501.
        let over = TransactionProposal::new(addr(&alice), addr(&bob), 1, None, 1, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(over, &alice), 100),
            Err(Error::DebtFloorExceeded {
                floor_centi: -500,
                projected_centi: -501,
            })
        ));

        // Nothing was written: nonce 1 is still free for a proposal that fits.
        let recipient_pays =
            TransactionProposal::new(addr(&alice), addr(&bob), -300, None, 1, 100, 100_000);
        engine
            .submit_proposal(SignedProposal::sign(recipient_pays, &alice), 100)
            .unwrap();
    }

    #[test]
    fn confirming_a_payment_request_checks_the_receivers_floor() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine =
            Engine::new(&db, station).with_credit_config(crate::credit::CreditConfig {
                debt_floor_centi: -500,
                ..crate::credit::CreditConfig::default()
            });
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Alice requests 501 from Bob (negative amount = receiver pays). The
        // proposal itself is fine — Bob has signed nothing yet.
        let request =
            TransactionProposal::new(addr(&alice), addr(&bob), -501, None, 0, 100, 100_000);
        let id = request.id;
        engine
            .submit_proposal(SignedProposal::sign(request, &alice), 100)
            .unwrap();

        // Bob's confirmation is his signature on the debit, and it breaches
        // his floor.
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: 200,
        };
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &bob), 200),
            Err(Error::DebtFloorExceeded {
                floor_centi: -500,
                projected_centi: -501,
            })
        ));
    }

    #[test]
    fn settled_debt_counts_against_the_floor() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine =
            Engine::new(&db, station.clone()).with_credit_config(crate::credit::CreditConfig {
                debt_floor_centi: -500,
                ..crate::credit::CreditConfig::default()
            });
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Alice pays Bob 300 and it settles: her settled balance is -300.
        let id = confirmed(&mut engine, &alice, &bob, 200);
        let mut settler =
            crate::settlement::Settler::new(&db, station, SettlementConfig::uniform(10));
        settler.settle(&id, 1_000).unwrap();

        // `confirmed` used amount 300, so Alice sits at -300 settled. 200 more
        // reaches -500 exactly; 201 would breach.
        let breach =
            TransactionProposal::new(addr(&alice), addr(&bob), 201, None, 1, 2_000, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(breach, &alice), 2_000),
            Err(Error::DebtFloorExceeded {
                floor_centi: -500,
                projected_centi: -501,
            })
        ));
        let fits = TransactionProposal::new(addr(&alice), addr(&bob), 200, None, 1, 2_000, 100_000);
        engine
            .submit_proposal(SignedProposal::sign(fits, &alice), 2_000)
            .unwrap();
    }

    #[test]
    fn a_cancelled_proposal_releases_its_headroom() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine =
            Engine::new(&db, station).with_credit_config(crate::credit::CreditConfig {
                debt_floor_centi: -500,
                ..crate::credit::CreditConfig::default()
            });
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p = signed_proposal(&alice, &bob, 0, 100, 100_000); // 300 centi
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();

        // With 300 pending, another 300 would project to -600: rejected.
        let too_much =
            TransactionProposal::new(addr(&alice), addr(&bob), 300, None, 1, 100, 100_000);
        assert!(engine
            .submit_proposal(SignedProposal::sign(too_much, &alice), 100)
            .is_err());

        // Withdrawing the first releases its 300; the same amount now fits.
        engine
            .cancel_proposal(&id, CancelReason::WithdrawnBySender, 150)
            .unwrap();
        let fits = TransactionProposal::new(addr(&alice), addr(&bob), 300, None, 1, 100, 100_000);
        engine
            .submit_proposal(SignedProposal::sign(fits, &alice), 100)
            .unwrap();
    }

    #[test]
    fn an_expired_unconfirmed_proposal_releases_its_headroom() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine =
            Engine::new(&db, station).with_credit_config(crate::credit::CreditConfig {
                debt_floor_centi: -500,
                ..crate::credit::CreditConfig::default()
            });
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Alice signs 500 down to exactly the floor; Bob never confirms.
        let stale = TransactionProposal::new(addr(&alice), addr(&bob), 500, None, 0, 100, 1_000);
        engine
            .submit_proposal(SignedProposal::sign(stale, &alice), 100)
            .unwrap();

        // While the stale proposal is still confirmable, its 500 stays committed.
        let blocked = TransactionProposal::new(addr(&alice), addr(&bob), 100, None, 1, 100, 9_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(blocked, &alice), 500),
            Err(Error::DebtFloorExceeded { .. })
        ));

        // Once it is past expiry (plus skew) it can never land, so the same
        // amount fits again — without anyone writing a cancellation.
        let after = 1_000 + CLOCK_SKEW_TOLERANCE_SECS + 1;
        let fits = TransactionProposal::new(addr(&alice), addr(&bob), 100, None, 1, 100, 9_000);
        engine
            .submit_proposal(SignedProposal::sign(fits, &alice), after)
            .unwrap();
    }

    #[test]
    fn a_backdated_confirmation_of_an_expired_proposal_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p = signed_proposal(&alice, &bob, 0, 100, 1_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();

        // Long after expiry, Bob backdates `confirmed_at` into the window. The
        // station's own clock still refuses it — otherwise the expiry boundary
        // (and the debt-floor headroom released past it) would be spoofable.
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: 900,
        };
        let after = 1_000 + CLOCK_SKEW_TOLERANCE_SECS + 1;
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &bob), after),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn an_old_confirmation_is_admissible() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Propose at t=100 with a long validity window.
        let p = signed_proposal(&alice, &bob, 0, 100, 1_000_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();

        // A confirmation carried offline arrives at t=500_000 still claiming an
        // old `confirmed_at=150`. Under the admission clock this is admissible —
        // old means carried; the windows run from admission (ADR-0022 §3). Under
        // the retired ADR-0019 staleness refusal it would have been rejected.
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: 150,
        };
        engine
            .submit_confirmation(SignedConfirmation::sign(c, &bob), 500_000)
            .unwrap();
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Confirmed { .. })
        ));
    }

    #[test]
    fn a_confirmation_predating_its_proposal_is_refused() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Proposed at t=10_000; a confirmation cannot claim to have happened
        // before that (beyond skew) — that is not "carried", it is inconsistent
        // testimony (ADR-0022 §3).
        let p = signed_proposal(&alice, &bob, 0, 10_000, 1_000_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 10_000).unwrap();

        let confirmed_at = 10_000 - CLOCK_SKEW_TOLERANCE_SECS - 1;
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at,
        };
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &bob), 20_000),
            Err(Error::InconsistentTimestamp {
                confirmed_at: got_confirmed,
                proposed_at: 10_000,
            }) if got_confirmed == confirmed_at
        ));
    }

    #[test]
    fn expiry_is_judged_by_the_admission_clock() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Offer stands only until t=1_000. A confirmation admitted past that
        // boundary (plus skew) is `Expired` regardless of a small, in-window
        // `confirmed_at` — expiry is the admission clock's call alone (§4).
        let p = signed_proposal(&alice, &bob, 0, 100, 1_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();

        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: 150,
        };
        let after = 1_000 + CLOCK_SKEW_TOLERANCE_SECS + 1;
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &bob), after),
            Err(Error::Expired)
        ));
    }

    #[test]
    fn a_future_dated_confirmation_is_still_refused() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p = signed_proposal(&alice, &bob, 0, 100, 1_000_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();

        // A `confirmed_at` ahead of the station clock (beyond skew) would defer
        // the settlement clock; it is refused symmetrically.
        let now = 500;
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: now + CLOCK_SKEW_TOLERANCE_SECS + 1,
        };
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &bob), now),
            Err(Error::FutureDated)
        ));
    }

    #[test]
    fn a_confirmation_within_skew_of_the_station_clock_is_accepted() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let p = signed_proposal(&alice, &bob, 0, 100, 1_000_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();

        // A mobile clock a full skew tolerance behind the station's is
        // legitimate testimony — accepted, as any non-future, internally
        // consistent `confirmed_at` now is (ADR-0022 §3).
        let now = 200_000;
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: now - CLOCK_SKEW_TOLERANCE_SECS,
        };
        engine
            .submit_confirmation(SignedConfirmation::sign(c, &bob), now)
            .unwrap();
    }

    #[test]
    fn get_state_unknown_is_none() {
        let db = fresh_db();
        let station = Keypair::generate();
        let engine = Engine::new(&db, station);
        let missing = TransactionId(rrn_crypto::hash::Hash::of(b"missing"));
        assert!(engine.get_state(&missing).unwrap().is_none());
    }

    /// Proposes and confirms a transaction through the engine, returning its id
    /// in the `Confirmed` state.
    fn confirmed(
        engine: &mut Engine,
        alice: &Keypair,
        bob: &Keypair,
        confirmed_at: i64,
    ) -> TransactionId {
        let p = signed_proposal(alice, bob, 0, 100, 1_000_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(bob),
            confirmed_at,
        };
        engine
            .submit_confirmation(SignedConfirmation::sign(c, bob), confirmed_at)
            .unwrap();
        id
    }

    /// Proposes and confirms a transaction, admitting the confirmation at a
    /// `admitted_at` distinct from its claimed `confirmed_at`, so window
    /// arithmetic can be tested against admission time specifically.
    fn confirmed_with_admission(
        engine: &mut Engine,
        alice: &Keypair,
        bob: &Keypair,
        confirmed_at: i64,
        admitted_at: i64,
    ) -> TransactionId {
        let p = signed_proposal(alice, bob, 0, 100, 1_000_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(bob),
            confirmed_at,
        };
        engine
            .submit_confirmation(SignedConfirmation::sign(c, bob), admitted_at)
            .unwrap();
        id
    }

    fn signed_dispute(id: TransactionId, raiser: &Keypair, opened_at: i64) -> SignedDispute {
        let d = crate::dispute::DisputeRecord {
            proposal_id: id,
            raiser: addr(raiser),
            reason: "goods never arrived".into(),
            evidence_hash: None,
            opened_at,
        };
        SignedDispute::sign(d, raiser)
    }

    #[test]
    fn raise_dispute_freezes_a_confirmed_transaction() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = confirmed(&mut engine, &alice, &bob, 200);
        // The sender contests it inside the window.
        engine
            .raise_dispute(signed_dispute(id, &alice, 300), &cfg, 300)
            .unwrap();
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Disputed { .. })
        ));
    }

    #[test]
    fn dispute_window_runs_from_confirmation_admission() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let w = 5_000i64;
        let cfg = SettlementConfig::uniform(w as u64);

        // Confirmed with a backdated `confirmed_at=100` but admitted at 10_000.
        // The window is measured from admission, so it closes at 10_000 + w, not
        // at the claimed 100 + w (which is already long past).
        let id = confirmed_with_admission(&mut engine, &alice, &bob, 100, 10_000);

        // Just inside the window from admission → admitted, even with an ancient
        // claimed `opened_at` (testimony is not staleness-checked, ADR-0022 §5).
        engine
            .raise_dispute(signed_dispute(id, &alice, 100), &cfg, 10_000 + w - 1)
            .unwrap();
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Disputed { .. })
        ));

        // Past the window from admission (plus skew) → refused, even though the
        // same `now` is well within `confirmed_at + w` under the old anchor.
        let db2 = fresh_db();
        let (a2, b2, s2) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine2 = Engine::new(&db2, s2);
        engine2.enroll(&a2);
        let id2 = confirmed_with_admission(&mut engine2, &a2, &b2, 100, 10_000);
        let too_late = 10_000 + w + CLOCK_SKEW_TOLERANCE_SECS + 1;
        assert!(matches!(
            engine2.raise_dispute(signed_dispute(id2, &a2, too_late), &cfg, too_late),
            Err(Error::DisputeWindowClosed)
        ));
    }

    #[test]
    fn dispute_by_a_stranger_is_rejected() {
        let db = fresh_db();
        let (alice, bob, mallory, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = confirmed(&mut engine, &alice, &bob, 200);
        assert!(matches!(
            engine.raise_dispute(signed_dispute(id, &mallory, 300), &cfg, 300),
            Err(Error::NotAParty)
        ));
        // Nothing was frozen.
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Confirmed { .. })
        ));
    }

    #[test]
    fn dispute_after_the_window_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = confirmed(&mut engine, &alice, &bob, 200);
        // Opened well past confirmed_at + window (+ skew).
        assert!(matches!(
            engine.raise_dispute(signed_dispute(id, &bob, 50_000), &cfg, 50_000),
            Err(Error::DisputeWindowClosed)
        ));
    }

    #[test]
    fn disputing_an_unconfirmed_transaction_is_rejected() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        // Proposed but not confirmed.
        let p = signed_proposal(&alice, &bob, 0, 100, 1_000_000);
        let id = p.payload.id;
        engine.submit_proposal(p, 100).unwrap();
        assert!(matches!(
            engine.raise_dispute(signed_dispute(id, &alice, 300), &cfg, 300),
            Err(Error::NotConfirmed)
        ));
    }

    #[test]
    fn upholding_a_dispute_voids_the_transfer() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = confirmed(&mut engine, &alice, &bob, 200);
        engine
            .raise_dispute(signed_dispute(id, &bob, 300), &cfg, 300)
            .unwrap();
        engine.uphold_dispute(&id, 400).unwrap();
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Cancelled {
                reason: CancelReason::DisputeUpheld,
                ..
            })
        ));
    }

    #[test]
    fn upholding_requires_a_disputed_transaction() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Confirmed but never disputed.
        let id = confirmed(&mut engine, &alice, &bob, 200);
        assert!(matches!(
            engine.uphold_dispute(&id, 400),
            Err(Error::NotDisputed)
        ));
    }

    fn signed_response(
        id: TransactionId,
        responder: &Keypair,
        responded_at: i64,
    ) -> SignedDisputeResponse {
        let r = crate::dispute::DisputeResponse {
            proposal_id: id,
            responder: addr(responder),
            statement: "the goods were delivered on time".into(),
            evidence_hash: None,
            responded_at,
        };
        SignedDisputeResponse::sign(r, responder)
    }

    /// Confirms a transaction and freezes it with a dispute the sender raised,
    /// returning its id in the `Disputed` state.
    fn disputed(
        engine: &mut Engine,
        alice: &Keypair,
        bob: &Keypair,
        cfg: &SettlementConfig,
    ) -> TransactionId {
        let id = confirmed(engine, alice, bob, 200);
        engine
            .raise_dispute(signed_dispute(id, alice, 300), cfg, 300)
            .unwrap();
        id
    }

    #[test]
    fn counterparty_can_respond_to_a_dispute() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = disputed(&mut engine, &alice, &bob, &cfg);
        // The receiver (the confirmer under contest) states their side.
        engine
            .respond_to_dispute(signed_response(id, &bob, 400), 400)
            .unwrap();
        // A response changes no state — the transaction stays frozen.
        assert!(matches!(
            engine.get_state(&id).unwrap(),
            Some(TransactionState::Disputed { .. })
        ));
        let responses = crate::dispute::dispute_responses(&db, &id).unwrap();
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].responder, addr(&bob));
    }

    #[test]
    fn a_stranger_cannot_respond() {
        let db = fresh_db();
        let (alice, bob, mallory, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = disputed(&mut engine, &alice, &bob, &cfg);
        assert!(matches!(
            engine.respond_to_dispute(signed_response(id, &mallory, 400), 400),
            Err(Error::NotAParty)
        ));
        assert!(crate::dispute::dispute_responses(&db, &id)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_party_responds_only_once() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = disputed(&mut engine, &alice, &bob, &cfg);
        engine
            .respond_to_dispute(signed_response(id, &bob, 400), 400)
            .unwrap();
        assert!(matches!(
            engine.respond_to_dispute(signed_response(id, &bob, 500), 500),
            Err(Error::AlreadyResponded)
        ));
        // Both parties may respond, so the raiser adding their own is fine.
        engine
            .respond_to_dispute(signed_response(id, &alice, 500), 500)
            .unwrap();
        assert_eq!(
            crate::dispute::dispute_responses(&db, &id).unwrap().len(),
            2
        );
    }

    #[test]
    fn a_response_signed_by_someone_other_than_the_named_responder_is_ignored() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = SettlementConfig::uniform(10_000);

        let id = disputed(&mut engine, &alice, &bob, &cfg);
        let forged = SignedDisputeResponse::sign(
            crate::dispute::DisputeResponse {
                proposal_id: id,
                responder: addr(&bob),
                statement: "I never delivered anything".into(),
                evidence_hash: None,
                responded_at: 400,
            },
            &Keypair::generate(),
        );
        AppendLog::new(&db).append(forged, 400).unwrap();

        assert!(crate::dispute::dispute_responses(&db, &id)
            .unwrap()
            .is_empty());
        engine
            .respond_to_dispute(signed_response(id, &bob, 500), 500)
            .unwrap();
        let responses = crate::dispute::dispute_responses(&db, &id).unwrap();
        assert_eq!(responses.len(), 1);
        assert_eq!(responses[0].responder, addr(&bob));
    }

    #[test]
    fn responding_requires_a_disputed_transaction() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // Confirmed but never disputed.
        let id = confirmed(&mut engine, &alice, &bob, 200);
        assert!(matches!(
            engine.respond_to_dispute(signed_response(id, &bob, 400), 400),
            Err(Error::NotDisputed)
        ));
    }

    // --- Headroom certificates (ADR-0021) -----------------------------------

    use crate::credit::CreditConfig;
    use crate::escrow::{CertId, CertificateRequest, CertificateReturn};

    fn signed_cert_request(
        member: &Keypair,
        cap_centi: i64,
        nonce: u64,
        requested_at: i64,
    ) -> SignedCertificateRequest {
        let r = CertificateRequest::new(addr(member), cap_centi, nonce, requested_at);
        SignedCertificateRequest::sign(r, member)
    }

    fn signed_cert_return(
        member: &Keypair,
        cert_id: CertId,
        returned_at: i64,
        spent_centi: Option<i64>,
    ) -> SignedCertificateReturn {
        let r = CertificateReturn {
            member: addr(member),
            cert_id,
            returned_at,
            spent_centi,
        };
        SignedCertificateReturn::sign(r, member)
    }

    #[test]
    fn issuing_a_certificate_reserves_its_cap() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // A 1000-cap request at now=1000 → certificate with the default 7-day
        // validity, Outstanding.
        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 1_000, 0, 1_000), 1_000)
            .unwrap();
        assert_eq!(
            cert.payload.expires_at,
            1_000 + crate::credit::DEFAULT_CERT_VALIDITY_SECS
        );
        assert_eq!(cert.payload.member, addr(&alice));
        assert!(engine
            .get_state(&TransactionId(rrn_crypto::hash::Hash::of(b"never")))
            .unwrap()
            .is_none()); // sanity: unrelated id absent

        // The cap shrank Alice's spendable headroom: a 1500 proposal that would
        // have fit before (0 − 1500 = −1500 ≥ −2000) is now refused, since the
        // 1000 cap is committed too (−2500 < −2000). The request consumed nonce
        // 0, so the proposal must carry nonce 1.
        let over =
            TransactionProposal::new(addr(&alice), addr(&bob), 1_500, None, 1, 1_000, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(over, &alice), 1_000),
            Err(Error::DebtFloorExceeded {
                floor_centi: -2_000,
                projected_centi: -2_500,
            })
        ));
    }

    #[test]
    fn certificate_cap_bounds_are_enforced() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        // Above the default max cap (1000).
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 1_001, 0, 100), 100),
            Err(Error::InvalidCertificateCap {
                cap_centi: 1_001,
                max: 1_000
            })
        ));
        // Zero and negative caps.
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 0, 0, 100), 100),
            Err(Error::InvalidCertificateCap { cap_centi: 0, .. })
        ));
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, -5, 0, 100), 100),
            Err(Error::InvalidCertificateCap { cap_centi: -5, .. })
        ));
        // Nothing was written: nonce 0 is still free.
        engine
            .submit_certificate_request(signed_cert_request(&alice, 500, 0, 100), 100)
            .unwrap();
    }

    #[test]
    fn a_certificate_request_by_a_stranger_is_rejected() {
        let db = fresh_db();
        let (alice, mallory, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);

        // Mallory signs a request that names Alice as the member.
        let r = CertificateRequest::new(addr(&alice), 500, 0, 100);
        let forged = SignedCertificateRequest::sign(r, &mallory);
        assert!(matches!(
            engine.submit_certificate_request(forged, 100),
            Err(Error::MemberMismatch)
        ));
    }

    #[test]
    fn certificate_requests_share_the_proposal_nonce_sequence() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // A bad nonce (skipping 0) is refused.
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 100, 2, 100), 100),
            Err(Error::BadNonce {
                expected: 0,
                got: 2
            })
        ));

        // Interleave: request(0) → proposal(1) → request(2), each taking the next
        // shared nonce.
        engine
            .submit_certificate_request(signed_cert_request(&alice, 100, 0, 100), 100)
            .unwrap();
        let p = signed_proposal(&alice, &bob, 1, 100, 100_000);
        engine.submit_proposal(p, 100).unwrap();
        engine
            .submit_certificate_request(signed_cert_request(&alice, 100, 2, 100), 100)
            .unwrap();
    }

    #[test]
    fn the_outstanding_certificate_limit_is_enforced() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        // Four small certificates fit (4 × 100 = 400 ≤ 2000 headroom); the fifth
        // hits the default cap of 4 outstanding.
        for nonce in 0..4 {
            engine
                .submit_certificate_request(signed_cert_request(&alice, 100, nonce, 100), 100)
                .unwrap();
        }
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 100, 4, 100), 100),
            Err(Error::TooManyCertificates {
                outstanding: 4,
                max: 4
            })
        ));
    }

    #[test]
    fn a_certificate_that_would_breach_the_floor_is_refused() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        // Default floor −2000, but a cap ceiling high enough that the *floor*, not
        // the cap bound, is what refuses the second request.
        let mut engine = Engine::new(&db, station).with_credit_config(CreditConfig {
            cert_max_cap_centi: 2_000,
            ..CreditConfig::default()
        });
        engine.enroll(&alice);

        // First a 1000-cap certificate (projected −1000, fits).
        engine
            .submit_certificate_request(signed_cert_request(&alice, 1_000, 0, 100), 100)
            .unwrap();
        // A second request for 1001 would project to −2001 (the first cap counts
        // against headroom already): refused with the exact projected value.
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 1_001, 1, 100), 100),
            Err(Error::DebtFloorExceeded {
                floor_centi: -2_000,
                projected_centi: -2_001,
            })
        ));
    }

    #[test]
    fn returning_a_certificate_releases_its_headroom() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 1_000, 0, 100), 100)
            .unwrap();
        let cert_id = cert.payload.cert_id;

        // With 1000 reserved, a 1500 proposal (nonce 1) is refused.
        let blocked =
            TransactionProposal::new(addr(&alice), addr(&bob), 1_500, None, 1, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(blocked, &alice), 100),
            Err(Error::DebtFloorExceeded { .. })
        ));

        // Returning the certificate declaring nothing spent releases its cap
        // (ADR-0040 §1); the same proposal now fits.
        engine
            .submit_certificate_return(signed_cert_return(&alice, cert_id, 200, Some(0)), 200)
            .unwrap();
        let fits = TransactionProposal::new(addr(&alice), addr(&bob), 1_500, None, 1, 100, 100_000);
        engine
            .submit_proposal(SignedProposal::sign(fits, &alice), 200)
            .unwrap();
    }

    #[test]
    fn expiry_and_grace_release_a_certificates_headroom() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);
        let cfg = CreditConfig::default();

        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 1_000, 0, 100), 100)
            .unwrap();
        let boundary = crate::escrow::spend_admissible_until(&cert.payload, &cfg);

        // Just before the boundary, the 1000 cap is still committed: a 1500
        // proposal is refused.
        let blocked =
            TransactionProposal::new(addr(&alice), addr(&bob), 1_500, None, 1, 100, i64::MAX);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(blocked, &alice), boundary - 1),
            Err(Error::DebtFloorExceeded { .. })
        ));
        // One second past it, the reservation has released — the same proposal
        // fits, with no return record written.
        let fits =
            TransactionProposal::new(addr(&alice), addr(&bob), 1_500, None, 1, 100, i64::MAX);
        engine
            .submit_proposal(SignedProposal::sign(fits, &alice), boundary + 1)
            .unwrap();
    }

    #[test]
    fn a_future_dated_request_is_refused() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);

        // `requested_at` beyond `now + skew` is a forgery or a broken clock.
        let future = 100 + CLOCK_SKEW_TOLERANCE_SECS + 1;
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 500, 0, future), 100),
            Err(Error::FutureDated)
        ));
    }

    #[test]
    fn a_future_dated_return_is_refused() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 500, 0, 100), 100)
            .unwrap();
        let future = 200 + CLOCK_SKEW_TOLERANCE_SECS + 1;
        assert!(matches!(
            engine.submit_certificate_return(
                signed_cert_return(&alice, cert.payload.cert_id, future, None),
                200
            ),
            Err(Error::FutureDated)
        ));
    }

    #[test]
    fn an_expired_certificate_frees_the_outstanding_slot() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        let cfg = CreditConfig::default();

        // Fill the four-certificate limit (4 × 100 ≤ 2000, so the count binds, not
        // the floor), all issued at now=100 with the same validity.
        for nonce in 0..4 {
            engine
                .submit_certificate_request(signed_cert_request(&alice, 100, nonce, 100), 100)
                .unwrap();
        }
        // A fifth is refused while all four are live.
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 100, 4, 100), 100),
            Err(Error::TooManyCertificates { .. })
        ));

        // The boundary is a pure function of expires_at (= 100 + validity), the
        // same for all four. Past it they are no longer live, so a fifth request
        // is admitted — no return needed.
        let probe = HeadroomCertificate::new(
            addr(&alice),
            100,
            crate::escrow::RequestId(rrn_crypto::hash::Hash::of(b"probe")),
            100,
            100 + cfg.cert_validity_seconds,
        );
        let boundary = crate::escrow::spend_admissible_until(&probe, &cfg);
        engine
            .submit_certificate_request(
                signed_cert_request(&alice, 100, 4, boundary + 1),
                boundary + 1,
            )
            .unwrap();
    }

    #[test]
    fn a_duplicate_return_is_refused() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 500, 0, 100), 100)
            .unwrap();
        let cert_id = cert.payload.cert_id;
        engine
            .submit_certificate_return(signed_cert_return(&alice, cert_id, 200, None), 200)
            .unwrap();
        assert!(matches!(
            engine.submit_certificate_return(signed_cert_return(&alice, cert_id, 300, None), 300),
            Err(Error::CertificateNotOutstanding)
        ));
    }

    #[test]
    fn returning_an_unknown_certificate_is_refused() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);

        let missing = CertId(rrn_crypto::hash::Hash::of(b"missing"));
        assert!(matches!(
            engine.submit_certificate_return(signed_cert_return(&alice, missing, 100, None), 100),
            Err(Error::UnknownCertificate)
        ));
    }

    #[test]
    fn a_return_by_a_non_owner_is_refused() {
        let db = fresh_db();
        let (alice, mallory, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 500, 0, 100), 100)
            .unwrap();
        // Mallory signs a return naming themselves as member for Alice's cert.
        assert!(matches!(
            engine.submit_certificate_return(
                signed_cert_return(&mallory, cert.payload.cert_id, 200, None),
                200
            ),
            Err(Error::MemberMismatch)
        ));
    }

    // --- memo bound + cert-backed spend limit + equivocation gate ------------

    use crate::escrow::{
        EquivocationBasis, EquivocationRecord, EquivocationVerdictRecord, EvidenceItem,
        VerdictDecision, MAX_EVIDENCE_ITEM_BYTES,
    };
    use crate::transaction::MAX_MEMO_BYTES;
    use rrn_crypto::signed::SignedPayload;

    /// A member-signed cert-backed spend against `cert`, as an evidence item.
    fn cert_spend_item(member: &Keypair, cert: CertId, amount: i64, nonce: u64) -> EvidenceItem {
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

    /// Appends a station-signed cert-overspend equivocation (two 300-spends over a
    /// 500 cap) against `member`, returning its id.
    fn append_overspend_equivocation(
        db: &Database,
        member: &Keypair,
        station: &Keypair,
        cert: CertId,
        at: i64,
    ) -> crate::escrow::EquivocationId {
        let evidence = vec![
            cert_spend_item(member, cert, 300, 1),
            cert_spend_item(member, cert, 300, 2),
        ];
        let record = EquivocationRecord::new(
            addr(member),
            EquivocationBasis::CertOverspend,
            Some(cert),
            evidence,
            at,
        );
        assert!(record.verify_evidence(Some(500)));
        let id = record.equivocation_id;
        AppendLog::new(db)
            .append(SignedPayload::sign(record, station), at)
            .unwrap();
        id
    }

    /// A proposal carrying `memo`, with its content id recomputed to match.
    fn proposal_with_memo(
        sender: &Keypair,
        receiver: &Keypair,
        memo: String,
    ) -> TransactionProposal {
        use rrn_crypto::hash::Hash;
        use rrn_crypto::serialize::to_canonical_bytes;
        let mut p =
            TransactionProposal::new(addr(sender), addr(receiver), 100, None, 0, 100, 100_000);
        p.memo = Some(memo);
        p.id = TransactionId(Hash::from_bytes([0u8; 32]));
        p.id = TransactionId(Hash::of(&to_canonical_bytes(p.clone())));
        p
    }

    #[test]
    fn a_proposal_with_an_oversized_memo_is_refused() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);
        engine.enroll(&bob);

        // The bound sits far below the evidence-item ceiling (checked at compile
        // time), so an admitted spend is always embeddable as equivocation evidence.
        const _: () = assert!(MAX_MEMO_BYTES < MAX_EVIDENCE_ITEM_BYTES);

        // One byte over is refused.
        let over = proposal_with_memo(&alice, &bob, "x".repeat(MAX_MEMO_BYTES + 1));
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(over, &alice), 100),
            Err(Error::MemoTooLong { .. })
        ));

        // Exactly at the bound is accepted.
        let ok = proposal_with_memo(&alice, &bob, "x".repeat(MAX_MEMO_BYTES));
        engine
            .submit_proposal(SignedProposal::sign(ok, &alice), 100)
            .unwrap();
    }

    #[test]
    fn cert_backed_spends_are_capped_so_an_overspend_stays_provable() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        // A generous cap so every spend is within it; the *count* limit, not the
        // cap, is what bites.
        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 1_000, 0, 100), 100)
            .unwrap();
        let cert_id = cert.payload.cert_id;

        // MAX_CERT_BACKED_SPENDS within-cap spends are admitted; the next is
        // refused with the distinct limit error (not an overspend — it is within
        // the cap).
        for i in 0..MAX_CERT_BACKED_SPENDS {
            let p = TransactionProposal::new(
                addr(&alice),
                addr(&Keypair::generate()),
                1,
                None,
                (i + 1) as u64, // nonce 0 was the cert request
                100,
                i64::MAX / 2,
            )
            .with_certificate(cert_id);
            engine
                .submit_proposal(SignedProposal::sign(p, &alice), 100)
                .unwrap();
        }
        let over = TransactionProposal::new(
            addr(&alice),
            addr(&Keypair::generate()),
            1,
            None,
            (MAX_CERT_BACKED_SPENDS + 1) as u64,
            100,
            i64::MAX / 2,
        )
        .with_certificate(cert_id);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(over, &alice), 100),
            Err(Error::CertBackedSpendLimit { .. })
        ));
    }

    #[test]
    fn an_unoverturned_equivocation_blocks_certificate_issuance() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station.clone());
        engine.enroll(&alice);

        // Alice holds a 500-cap cert (nonce 0), then equivocates against it.
        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 500, 0, 100), 100)
            .unwrap();
        let id = append_overspend_equivocation(&db, &alice, &station, cert.payload.cert_id, 150);

        // A fresh request (nonce 1) is refused while the equivocation stands.
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 100, 1, 200), 200),
            Err(Error::EquivocationBlocked)
        ));

        // A station-signed Overturn lifts the gate; the request then succeeds.
        let overturn = EquivocationVerdictRecord {
            equivocation_id: id,
            decision: VerdictDecision::Overturn,
            decided_at: 250,
        };
        AppendLog::new(&db)
            .append(SignedPayload::sign(overturn, &station), 250)
            .unwrap();
        engine
            .submit_certificate_request(signed_cert_request(&alice, 100, 1, 300), 300)
            .unwrap();
    }

    #[test]
    fn a_member_signed_overturn_does_not_lift_the_gate() {
        let db = fresh_db();
        let (alice, station) = (Keypair::generate(), Keypair::generate());
        let mut engine = Engine::new(&db, station.clone());
        engine.enroll(&alice);
        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 500, 0, 100), 100)
            .unwrap();
        let id = append_overspend_equivocation(&db, &alice, &station, cert.payload.cert_id, 150);

        // Alice signs her own "overturn" — the signer does not match the station
        // that recorded the equivocation, so it is ignored and the gate stands.
        let forged = EquivocationVerdictRecord {
            equivocation_id: id,
            decision: VerdictDecision::Overturn,
            decided_at: 250,
        };
        AppendLog::new(&db)
            .append(SignedPayload::sign(forged, &alice), 250)
            .unwrap();
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 100, 1, 300), 300),
            Err(Error::EquivocationBlocked)
        ));
    }
    // --- Enrollment and the floor (ADR-0038 §3–§5) ---------------------------

    /// Settles a `amount`-centi payment from enrolled `payer` to `payee`, so
    /// `payee` holds a settled inflow.
    fn settled_inflow(
        engine: &mut Engine,
        db: &Database,
        station: &Keypair,
        payer: &Keypair,
        payee: &Keypair,
        amount: i64,
        nonce: u64,
    ) {
        let p =
            TransactionProposal::new(addr(payer), addr(payee), amount, None, nonce, 100, 100_000);
        let id = p.id;
        engine
            .submit_proposal(SignedProposal::sign(p, payer), 100)
            .unwrap();
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(payee),
            confirmed_at: 200,
        };
        engine
            .submit_confirmation(SignedConfirmation::sign(c, payee), 200)
            .unwrap();
        crate::settlement::Settler::new(db, station.clone(), SettlementConfig::uniform(10))
            .settle(&id, 1_000)
            .unwrap();
    }

    #[test]
    fn an_unenrolled_sender_spends_only_what_it_holds() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station.clone());
        engine.enroll(&bob);

        // From zero, one centicommon is refused: an unenrolled key's floor is 0.
        let one = TransactionProposal::new(addr(&alice), addr(&bob), 1, None, 0, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(one, &alice), 100),
            Err(Error::NotEnrolled {
                projected_centi: -1
            })
        ));

        // After a settled +300 inflow, exactly 300 admits and one more refuses.
        settled_inflow(&mut engine, &db, &station, &bob, &alice, 300, 0);
        let all = TransactionProposal::new(addr(&alice), addr(&bob), 300, None, 0, 2_000, 100_000);
        engine
            .submit_proposal(SignedProposal::sign(all, &alice), 2_000)
            .unwrap();
        let more = TransactionProposal::new(addr(&alice), addr(&bob), 1, None, 1, 2_000, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(more, &alice), 2_000),
            Err(Error::NotEnrolled {
                projected_centi: -1
            })
        ));
    }

    #[test]
    fn an_unenrolled_payment_request_confirmer_is_held_at_zero() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        // Enrolled Alice requests 1 from unenrolled Bob; Bob's confirmation is his
        // signature on the debit, and his floor is zero.
        let request = TransactionProposal::new(addr(&alice), addr(&bob), -1, None, 0, 100, 100_000);
        let id = request.id;
        engine
            .submit_proposal(SignedProposal::sign(request, &alice), 100)
            .unwrap();
        let c = TransactionConfirmation {
            proposal_id: id,
            confirmer: addr(&bob),
            confirmed_at: 200,
        };
        assert!(matches!(
            engine.submit_confirmation(SignedConfirmation::sign(c, &bob), 200),
            Err(Error::NotEnrolled {
                projected_centi: -1
            })
        ));
    }

    #[test]
    fn an_enrolled_sender_keeps_the_configured_floor() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        // Down to exactly the default −2000 floor: admitted.
        let to_floor =
            TransactionProposal::new(addr(&alice), addr(&bob), 2_000, None, 0, 100, 100_000);
        engine
            .submit_proposal(SignedProposal::sign(to_floor, &alice), 100)
            .unwrap();
        // One more is the enrolled breach, not the unenrolled one.
        let over = TransactionProposal::new(addr(&alice), addr(&bob), 1, None, 1, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(over, &alice), 100),
            Err(Error::DebtFloorExceeded {
                floor_centi: -2_000,
                projected_centi: -2_001,
            })
        ));
    }

    #[test]
    fn certificate_headroom_of_an_unenrolled_key_is_its_balance() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station.clone());
        engine.enroll(&bob);

        // No positive headroom, no certificate.
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 1, 0, 100), 100),
            Err(Error::NotEnrolled {
                projected_centi: -1
            })
        ));

        // With 300 settled, a 300-cap certificate is issued and nothing more.
        settled_inflow(&mut engine, &db, &station, &bob, &alice, 300, 0);
        engine
            .submit_certificate_request(signed_cert_request(&alice, 300, 0, 2_000), 2_000)
            .unwrap();
        assert!(matches!(
            engine.submit_certificate_request(signed_cert_request(&alice, 1, 1, 2_000), 2_000),
            Err(Error::NotEnrolled {
                projected_centi: -1
            })
        ));
    }

    #[test]
    fn a_revoked_members_cert_backed_spend_is_still_admitted() {
        let db = fresh_db();
        let (alice, bob, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let mut engine = Engine::new(&db, station);
        engine.enroll(&alice);

        // Enrolled, Alice reserves a 500-cap certificate from zero.
        let cert = engine
            .submit_certificate_request(signed_cert_request(&alice, 500, 0, 100), 100)
            .unwrap();
        let cert_id = cert.payload.cert_id;

        // The operator revokes her: a plain debit is now held at zero …
        engine.revoke(&alice);
        let plain = TransactionProposal::new(addr(&alice), addr(&bob), 1, None, 1, 100, 100_000);
        assert!(matches!(
            engine.submit_proposal(SignedProposal::sign(plain, &alice), 100),
            Err(Error::NotEnrolled { .. })
        ));

        // … but the headroom reserved at issuance is honored (ADR-0021 §4).
        let spend =
            TransactionProposal::new(addr(&alice), addr(&bob), 300, None, 1, 100, i64::MAX / 2)
                .with_certificate(cert_id);
        engine
            .submit_proposal(SignedProposal::sign(spend, &alice), 100)
            .unwrap();
    }
}
