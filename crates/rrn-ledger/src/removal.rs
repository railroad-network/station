//! Whom the community has put out: an ended enrollment (ADR-0038, ADR-0049) or a
//! proven equivocation no jury has overturned (ADR-0025).
//!
//! [`Removals`] is fed the log in order, so it answers for the position reached.
//! It folds through the ledger's own rules, over only the kinds they read.

use rrn_crypto::keypair::PublicKey;
use rrn_identity::address::Address;
use rrn_storage::log::LogEntry;

use crate::enrollment::{EnrollmentAction, ENROLLMENT_KIND};
use crate::escrow::{
    VerdictDecision, CERTIFICATE_KIND, CERT_REQUEST_KIND, EQUIVOCATION_KIND,
    EQUIVOCATION_VERDICT_KIND,
};
use crate::state::LedgerSnapshot;

/// Why a member is put out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Removal {
    /// Their enrollment was ended, by retirement or revocation.
    MembershipEnded,
    /// A proven equivocation stands against them.
    Equivocation,
}

/// Who is put out at the log position reached.
///
/// Every record that decides it is station-signed and pinned to `station`, so a
/// replica deriving under its own key finds nobody put out.
pub struct Removals {
    station: PublicKey,
    ledger: LedgerSnapshot,
}

impl Removals {
    /// Every kind [`fold`](Self::fold) has to be shown. A certificate's cap is
    /// what proves an overspend of it.
    pub const KINDS: [&'static str; 5] = [
        ENROLLMENT_KIND,
        CERT_REQUEST_KIND,
        CERTIFICATE_KIND,
        EQUIVOCATION_KIND,
        EQUIVOCATION_VERDICT_KIND,
    ];

    /// An empty fold for the community whose station key is `station`.
    pub fn new(station: &PublicKey) -> Self {
        Self {
            station: *station,
            ledger: LedgerSnapshot::empty(station),
        }
    }

    /// Folds the next entry of one of [`KINDS`](Self::KINDS).
    pub fn fold(&mut self, entry: &LogEntry) {
        // Only a corrupted log fails here, and deriving the ledger refuses it.
        if let Err(e) = self.ledger.apply(entry, &self.station) {
            tracing::warn!(error = %e, seq = entry.seq, "skipping a record that does not apply");
        }
    }

    /// Why `member` is put out, if they are.
    pub fn of(&self, member: &Address) -> Option<Removal> {
        let last = self.ledger.enrollments().events(member).last();
        if last.is_some_and(|event| {
            matches!(
                event.action,
                EnrollmentAction::Revoke | EnrollmentAction::Retire
            )
        }) {
            return Some(Removal::MembershipEnded);
        }
        self.ledger
            .equivocations()
            .map(|record| &record.payload)
            .any(|record| {
                record.member == *member
                    && self.ledger.equivocation_terminal(&record.equivocation_id)
                        != Some(VerdictDecision::Overturn)
            })
            .then_some(Removal::Equivocation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrollment::{append_enrollment, EnrollmentBasis};
    use rrn_crypto::keypair::Keypair;
    use rrn_storage::{db::Database, log::AppendLog, migrations};

    #[test]
    fn a_member_is_put_out_while_their_enrollment_is_ended() {
        let db = Database::open_in_memory().unwrap();
        migrations::run(&db).unwrap();
        let mut log = AppendLog::new(&db);
        let station = Keypair::generate();
        let address = || Address::from_public_key(Keypair::generate().public_key());
        let (member, stranger) = (address(), address());
        let mut record = |action, basis| {
            append_enrollment(&mut log, &station, member, action, basis, 0).unwrap()
        };
        let entries = [
            record(EnrollmentAction::Enroll, EnrollmentBasis::Pairing),
            record(EnrollmentAction::Retire, EnrollmentBasis::Operator),
            record(EnrollmentAction::Enroll, EnrollmentBasis::Pairing),
            record(EnrollmentAction::Revoke, EnrollmentBasis::Operator),
        ];

        let mut removals = Removals::new(&station.public_key());
        let after_each = entries.map(|entry| {
            removals.fold(&entry);
            removals.of(&member)
        });

        let ended = Some(Removal::MembershipEnded);
        assert_eq!(after_each, [None, ended, None, ended]);
        assert_eq!(removals.of(&stranger), None);
    }
}
