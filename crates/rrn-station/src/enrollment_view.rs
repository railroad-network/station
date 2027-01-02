//! Ending a member's enrollment (ADR-0049): the two endings the operator can
//! name, and what one would do, to be read before doing it. The preview is an
//! operator's view; no member method returns it.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};

use rrn_crypto::keypair::{Keypair, PublicKey};
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_governance::charter::root_founder_charter;
use rrn_governance::derive::GovernanceState;
use rrn_identity::address::Address;
use rrn_identity::vouch::{Vouch, VOUCH_KIND_TAG};
use rrn_ledger::cache::ledger;
use rrn_ledger::credit::CreditConfig;
use rrn_ledger::enrollment::{
    sign_enrollment, sign_fake_revocation, EnrollmentAction, EnrollmentBasis, SignedEnrollment,
};
use rrn_ledger::state::{Enrollments, TransactionState};
use rrn_marketplace::contract::{all_contract_records, ContractState};
use rrn_marketplace::lifecycle::compute_all;
use rrn_reputation::context::{ScoringContext, VouchEffect, FAKE_VOUCH_PENALTY};
use rrn_reputation::staking::{composite_to_centi, BOOTSTRAP_GRACE_THRESHOLD};
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;

use crate::core::{charged_of, charged_periods_by_contract};

/// How far back [`EndingPreview::recent_vouches`] reaches.
pub const RECENT_VOUCH_SECS: i64 = 30 * 86_400;

/// How many names a [`Cut`] list carries.
pub const PREVIEW_LIST_LEN: usize = 50;

/// How the operator ends an enrollment. Nothing chooses for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ending {
    /// A real person's finished key. The vouches it gave stand.
    Retire,
    /// A key that is not a real, separate person. Its vouches are void, and the
    /// record states why.
    RevokeFake,
}

impl Ending {
    /// The operator-socket form.
    pub fn as_str(self) -> &'static str {
        match self {
            Ending::Retire => "retire",
            Ending::RevokeFake => "revoke_fake",
        }
    }

    /// The action its record carries.
    pub fn action(self) -> EnrollmentAction {
        match self {
            Ending::Retire => EnrollmentAction::Retire,
            Ending::RevokeFake => EnrollmentAction::Revoke,
        }
    }

    /// The station-signed record of this ending.
    pub fn sign(
        self,
        station: &Keypair,
        member: Address,
        now: i64,
    ) -> rrn_ledger::Result<SignedEnrollment> {
        match self {
            Ending::Retire => sign_enrollment(
                station,
                member,
                EnrollmentAction::Retire,
                EnrollmentBasis::Operator,
                now,
            ),
            Ending::RevokeFake => sign_fake_revocation(station, member, now),
        }
    }
}

/// An enrollment that is ended now: how, and when.
#[derive(Debug, Clone, Serialize)]
pub struct Ended {
    /// `retired`, `revoked_fake` for a key stated to be no real, separate
    /// person, or `revoked` for a revocation that states nothing.
    pub how: &'static str,
    /// The ending record's `recorded_at`.
    pub at: i64,
}

/// How `member`'s enrollment was ended, if it is ended now.
pub fn ended(enrollments: &Enrollments, member: &Address) -> Option<Ended> {
    let last = enrollments
        .events(member)
        .last()
        .filter(|_| enrollments.has_ended(member))?;
    let how = match last.action {
        EnrollmentAction::Retire => "retired",
        _ if last.fake => "revoked_fake",
        _ => "revoked",
    };
    Some(Ended {
        how,
        at: last.recorded_at,
    })
}

/// A list of names, cut to the first [`PREVIEW_LIST_LEN`].
#[derive(Debug, Clone, Serialize)]
pub struct Cut {
    /// The names that are listed, in order.
    pub first: Vec<String>,
    /// How many there are in all.
    pub total: usize,
}

impl Cut {
    fn of(names: impl IntoIterator<Item = String>) -> Self {
        let mut first: Vec<String> = names.into_iter().collect();
        first.sort();
        let total = first.len();
        first.truncate(PREVIEW_LIST_LEN);
        Cut { first, total }
    }
}

/// What one ending would do, read before it is recorded.
#[derive(Debug, Clone, Serialize)]
pub struct EndingPreview {
    /// The member's address in its canonical form.
    pub address: String,
    /// Whether a phone is still paired under it.
    pub paired: bool,
    /// The station clock the preview was taken at.
    pub now: i64,
    /// Other members who would stop being established.
    pub unseated: Vec<String>,
    /// Other members, not established, who would lose their anchoring and be
    /// held to the newcomer limit again.
    pub unanchored: Vec<String>,
    /// How many members are established now.
    pub established_now: usize,
    /// How many would be afterwards, the ended member never among them.
    pub established_after: usize,
    /// Whether the founders would hold the electorate afterwards (ADR-0015).
    pub founders_govern_after: bool,
    /// Enrolled members who would lose standing for having vouched for the
    /// member, if it is ended as a fake: those with a vouch for it that earned
    /// credit (ADR-0051). Empty for a retirement. Those who would stop being
    /// established are in [`unseated`](Self::unseated) too.
    pub charged: Vec<String>,
    /// What each of them loses, in centipoints of attestation accuracy.
    pub fake_cost_centi: u64,
    /// Whether the root founder charter names the member, whose seat while the
    /// founders govern no ending removes.
    pub charter_founder: bool,
    /// Open proposals whose electorate holds the member: an ending leaves the
    /// electorate of an open proposal as it was.
    pub open_proposals: Vec<OpenProposal>,
    /// Whether an emergency in force holds the member in the electorate it
    /// pinned, so that an ending leaves them a vote on the emergency proposals
    /// opened later too (ADR-0023 §3c).
    pub emergency_vote: bool,
    /// The member's vouches of the last [`RECENT_VOUCH_SECS`], newest first.
    pub recent_vouches: Vec<RecentVouch>,
    /// How many vouches the member gave before that.
    pub older_vouches: usize,
    /// How many of all their vouches have not started (ADR-0050). After the
    /// ending they do not start, unless a retired key is enrolled again.
    pub waiting_vouches: usize,
    /// The titles of the member's listings the ending takes off the market.
    pub listings: Cut,
    /// The other members of the payments still waiting for a yes that would pay
    /// the member. The ending does not stop that yes.
    pub waiting_payers: Cut,
    /// The other parties of the member's running contracts. Those not put out
    /// themselves may leave at once afterwards (ADR-0010).
    pub contract_partners: Cut,
}

/// An open proposal the member is in the electorate of.
#[derive(Debug, Clone, Serialize)]
pub struct OpenProposal {
    /// The proposal's title.
    pub title: String,
    /// When its vote closes.
    pub voting_ends_at: i64,
    /// Whether the member's ballot is already counted.
    pub voted: bool,
}

/// One vouch the member gave.
#[derive(Debug, Clone, Serialize)]
pub struct RecentVouch {
    /// The vouched-for member.
    pub subject_address: String,
    /// When the station admitted the vouch.
    pub admitted_at: i64,
}

/// What ending `member`'s enrollment by `ending` at `now` would do. `paired`
/// is the caller's, since the paired list is not on the log.
///
/// The ending is appended in a log batch that is rolled back, and the community
/// read inside it, so the answer comes from the same scoring as the real one.
pub fn ending_preview(
    db: &Database,
    station: &Keypair,
    member: Address,
    ending: Ending,
    now: i64,
    paired: bool,
    credit: &CreditConfig,
) -> anyhow::Result<EndingPreview> {
    let station_key = station.public_key();
    let before = ScoringContext::unbounded(db, &station_key)?;
    let after = {
        let record = ending.sign(station, member, now)?;
        let log = AppendLog::new(db);
        let mut batch = log.begin_batch()?;
        batch.append(record, now)?;
        ScoringContext::unbounded(db, &station_key)?
    };

    let established_before: HashSet<Address> =
        before.established_members(now).into_iter().collect();
    let established_after: HashSet<Address> = after.established_members(now).into_iter().collect();
    let others = |a: &&Address| **a != member;
    let unseated = established_before
        .difference(&established_after)
        .filter(others);
    let unanchored = before.known_addresses().iter().filter(others).filter(|a| {
        !established_before.contains(a) && before.is_anchored(a, now) && !after.is_anchored(a, now)
    });

    let governance = GovernanceState::derive(db, &station_key)?;
    let charged = match ending {
        Ending::RevokeFake => before
            .vouchers_of(&member)
            .into_iter()
            .filter(|v| before.is_enrolled(v))
            .collect(),
        Ending::Retire => Vec::new(),
    };

    let mut open_proposals = Vec::new();
    for (proposal, voted) in governance.open_to(&member, now)? {
        open_proposals.push(OpenProposal {
            title: proposal.title,
            voting_ends_at: proposal.voting_ends_at,
            voted,
        });
    }

    let mut recent_vouches = Vec::new();
    let mut older_vouches = 0;
    let mut waiting_vouches = 0;
    for entry in AppendLog::new(db).iter_kinds(1, &[VOUCH_KIND_TAG]) {
        let entry = entry?;
        if entry.payload.signer != *member.public_key() {
            continue;
        }
        let Ok(vouch) = from_canonical_bytes::<Vouch>(&entry.payload.bytes) else {
            continue;
        };
        let effect = before.vouch_effect(&member, &vouch.subject, entry.seq, now);
        if effect == VouchEffect::Waiting && !before.has_started(entry.seq) {
            waiting_vouches += 1;
        }
        if entry.created_at < now - RECENT_VOUCH_SECS {
            older_vouches += 1;
            continue;
        }
        recent_vouches.push(RecentVouch {
            subject_address: vouch.subject.to_string(),
            admitted_at: entry.created_at,
        });
    }
    recent_vouches.reverse();

    let charter_founder = root_founder_charter(db)?
        .is_some_and(|charter| charter.charter().founders.contains(&member));
    let market = MarketEffect::of(db, &station_key, member, now, credit)?;

    Ok(EndingPreview {
        address: member.to_string(),
        paired,
        now,
        unseated: sorted(unseated),
        unanchored: sorted(unanchored),
        established_now: established_before.len(),
        established_after: established_after.len(),
        founders_govern_after: established_after.len() < BOOTSTRAP_GRACE_THRESHOLD,
        charged: sorted(charged.iter()),
        fake_cost_centi: composite_to_centi(FAKE_VOUCH_PENALTY),
        charter_founder,
        open_proposals,
        emergency_vote: governance.holds_emergency_vote(&member, now)?,
        recent_vouches,
        older_vouches,
        waiting_vouches,
        listings: market.listings,
        waiting_payers: market.waiting_payers,
        contract_partners: market.contract_partners,
    })
}

struct MarketEffect {
    listings: Cut,
    waiting_payers: Cut,
    contract_partners: Cut,
}

impl MarketEffect {
    fn of(
        db: &Database,
        station: &PublicKey,
        member: Address,
        now: i64,
        credit: &CreditConfig,
    ) -> anyhow::Result<Self> {
        let log = AppendLog::new(db);
        let snapshot = ledger(db, station)?;

        let mut titles = Vec::new();
        for state in compute_all(&log, station, now)?.values() {
            if let Some(listing) = state.offered_listing(snapshot.enrollments()) {
                if listing.provider == member {
                    titles.push(listing.title.clone());
                }
            }
        }

        let mut payers = BTreeSet::new();
        for (_, state) in snapshot.iter() {
            let TransactionState::Proposed { proposal } = state else {
                continue;
            };
            let p = &proposal.payload;
            let (paid, payer) = if p.amount_centi < 0 {
                (p.sender, p.receiver)
            } else {
                (p.receiver, p.sender)
            };
            if paid == member && now <= snapshot.confirmable_until(p, credit) {
                payers.insert(payer.to_string());
            }
        }

        let charged = charged_periods_by_contract(&log, station);
        let mut partners = BTreeSet::new();
        for (id, records) in all_contract_records(&log, station)? {
            let partner = if records.buyer() == member {
                records.provider()
            } else if records.provider() == member {
                records.buyer()
            } else {
                continue;
            };
            let periods = charged_of(&charged, &id).periods(records.total_periods());
            if !matches!(records.state(now, periods), ContractState::Ended { .. }) {
                partners.insert(partner.to_string());
            }
        }

        Ok(MarketEffect {
            listings: Cut::of(titles),
            waiting_payers: Cut::of(payers),
            contract_partners: Cut::of(partners),
        })
    }
}

fn sorted<'a>(addresses: impl Iterator<Item = &'a Address>) -> Vec<String> {
    let mut out: Vec<String> = addresses.map(Address::to_string).collect();
    out.sort();
    out
}
