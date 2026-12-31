use dcbor::prelude::*;
use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_dispute::equivocation::{EquivocationBallot, EquivocationReseat};
use rrn_dispute::escalation::{EscalationBallot, EscalationReason, EscalationRecord};
use rrn_dispute::verdict::JurorVerdict;
use rrn_governance::proposal::{ProposalCosign, ProposalId};
use rrn_governance::vote::{Vote, VoteChoice};
use rrn_identity::address::Address;
use rrn_identity::vouch::{create_vouch_at, MAX_VOUCH_COMMUNITY_BYTES, MAX_VOUCH_STATEMENT_BYTES};
use rrn_ledger::dispute::{DisputeRecord, DisputeResponse, MAX_DISPUTE_REASON_BYTES};
use rrn_ledger::escrow::{
    CertId, CertificateRequest, CertificateReturn, EquivocationId, VerdictDecision,
};
use rrn_ledger::transaction::{
    TransactionConfirmation, TransactionId, TransactionProposal, MAX_MEMO_BYTES,
};
use rrn_marketplace::contract::{
    ContractId, ContractTermination, ContractTerms, ServiceContract, TerminatedBy,
    MAX_METRIC_KEY_BYTES, MAX_METRIC_VALUE_BYTES, MAX_PERFORMANCE_METRICS,
};
use rrn_marketplace::inquiry::{
    InquiryClosed, InquiryId, InquiryMessage, InquiryOpened, InquiryOutcome, MAX_MESSAGE_BYTES,
};
use rrn_marketplace::lifecycle::{
    CloseReason, ExpiryPatch, ListingClosed, ListingPatch, ListingUpdated,
};
use rrn_marketplace::listing::{
    Availability, AvailabilityStatus, Frequency, Listing, ListingId, Pricing, PricingModel,
    Requirements, Surface, MAX_DESCRIPTION_BYTES, MAX_TITLE_BYTES,
};
use rrn_station::limits::MAX_MEMBER_RECORD_BYTES;

const PHONE_VOUCH_STATEMENT_CHARS: usize = 200;

fn text(bytes: usize) -> String {
    let text = "é".repeat(bytes / 2);
    assert_eq!(text.len(), bytes);
    text
}

fn size(record: impl Into<CBOR>) -> usize {
    to_canonical_bytes(record.into()).len()
}

#[test]
fn every_record_a_phone_or_wallet_signs_fits() {
    let kp = Keypair::generate();
    let me = Address::from_public_key(kp.public_key());
    let hash = Hash::of(b"a record");
    let tx = TransactionId(hash);
    let now = i64::from(u32::MAX);
    let amount = i64::from(u32::MAX);

    let phone_statement = "€".repeat(PHONE_VOUCH_STATEMENT_CHARS);
    assert!(phone_statement.len() <= MAX_VOUCH_STATEMENT_BYTES);
    let vouch = create_vouch_at(
        &kp,
        &me,
        &text(MAX_VOUCH_COMMUNITY_BYTES),
        &text(MAX_VOUCH_STATEMENT_BYTES),
        u64::MAX,
        now,
    );

    let price = Pricing {
        amount_centi: amount,
        model: PricingModel::Fixed,
        negotiable: true,
    };
    let availability = Availability {
        status: AvailabilityStatus::LimitedStock,
        capacity: Some(u32::MAX),
        next_slot: Some(now),
    };
    let listing = Listing::new(
        me,
        "rrn-phase0".into(),
        Surface::Services,
        "transportation".into(),
        text(MAX_TITLE_BYTES),
        text(MAX_DESCRIPTION_BYTES),
        price,
        availability,
        Requirements {
            min_reputation: 0.5,
            community_member_only: true,
            federation_only: false,
        },
        2,
        false,
        1,
        Some(now),
    )
    .unwrap();

    let records = [
        (
            "payment",
            size(
                TransactionProposal::new(
                    me,
                    me,
                    amount,
                    Some(text(MAX_MEMO_BYTES)),
                    u64::MAX,
                    now,
                    now,
                )
                .with_certificate(CertId(hash)),
            ),
        ),
        (
            "confirmation",
            size(TransactionConfirmation {
                proposal_id: tx,
                confirmer: me,
                confirmed_at: now,
            }),
        ),
        (
            "dispute",
            size(DisputeRecord {
                proposal_id: tx,
                raiser: me,
                reason: text(MAX_DISPUTE_REASON_BYTES),
                evidence_hash: Some(hash),
                opened_at: now,
            }),
        ),
        (
            "dispute response",
            size(DisputeResponse {
                proposal_id: tx,
                responder: me,
                statement: text(MAX_DISPUTE_REASON_BYTES),
                evidence_hash: Some(hash),
                responded_at: now,
            }),
        ),
        (
            "juror verdict",
            size(JurorVerdict {
                proposal_id: tx,
                juror: me,
                uphold: true,
                cast_at: now,
            }),
        ),
        (
            "escalation",
            size(EscalationRecord {
                proposal_id: tx,
                initiator: me,
                reason: EscalationReason::Appeal,
                opened_at: now,
            }),
        ),
        (
            "escalation ballot",
            size(EscalationBallot {
                proposal_id: tx,
                voter: me,
                uphold: true,
                cast_at: now,
            }),
        ),
        (
            "equivocation ballot",
            size(EquivocationBallot {
                equivocation_id: EquivocationId(hash),
                juror: me,
                round: u64::MAX,
                decision: VerdictDecision::Overturn,
                cast_at: now,
            }),
        ),
        (
            "equivocation re-seat",
            size(EquivocationReseat {
                equivocation_id: EquivocationId(hash),
                requester: me,
                round: u64::MAX,
                requested_at: now,
            }),
        ),
        (
            "certificate request",
            size(CertificateRequest::new(me, amount, u64::MAX, now)),
        ),
        (
            "certificate return",
            size(CertificateReturn {
                member: me,
                cert_id: CertId(hash),
                returned_at: now,
                spent_centi: Some(amount),
            }),
        ),
        ("vouch", size(vouch.payload)),
        ("listing", size(listing)),
        (
            "listing update",
            size(ListingUpdated {
                listing_id: ListingId(hash),
                patch: ListingPatch {
                    pricing: Some(price),
                    description: Some(text(MAX_DESCRIPTION_BYTES)),
                    availability: Some(availability),
                    expires_at: ExpiryPatch::Set(now),
                },
                signed_by: me,
            }),
        ),
        (
            "listing close",
            size(ListingClosed {
                listing_id: ListingId(hash),
                reason: CloseReason::ProviderClosed,
                closed_at: now,
            }),
        ),
        (
            "inquiry",
            size(InquiryOpened {
                inquiry_id: InquiryId(hash),
                listing_id: ListingId(hash),
                buyer: me,
                initial_message: text(MAX_MESSAGE_BYTES),
                initial_offer_centi: Some(amount),
                opened_at: now,
            }),
        ),
        (
            "inquiry message",
            size(InquiryMessage {
                inquiry_id: InquiryId(hash),
                sender: me,
                body: text(MAX_MESSAGE_BYTES),
                counter_offer_centi: Some(amount),
                sent_at: now,
            }),
        ),
        (
            "inquiry close",
            size(InquiryClosed {
                inquiry_id: InquiryId(hash),
                outcome: InquiryOutcome::Agreed {
                    final_price_centi: amount,
                },
                closed_at: now,
            }),
        ),
        (
            "contract",
            size(
                ServiceContract::new(
                    InquiryId(hash),
                    ListingId(hash),
                    me,
                    me,
                    ContractTerms {
                        frequency: Frequency::Weekly,
                        duration_periods: 52,
                        commons_per_period_centi: 100,
                        performance_metrics: (0..MAX_PERFORMANCE_METRICS)
                            .map(|i| {
                                let key = format!("{i:0>MAX_METRIC_KEY_BYTES$}");
                                (key, text(MAX_METRIC_VALUE_BYTES))
                            })
                            .collect(),
                        notice_period_days: 30,
                        early_termination_penalty_centi: 100,
                    },
                    now,
                )
                .unwrap(),
            ),
        ),
        (
            "contract termination",
            size(ContractTermination {
                contract_id: ContractId(hash),
                terminated_by: TerminatedBy::Provider,
                requested_at: now,
            }),
        ),
        (
            "co-signature",
            size(ProposalCosign {
                proposal_id: ProposalId(hash),
                cosigner: me,
                cosigned_at: now,
            }),
        ),
        (
            "vote",
            size(Vote {
                proposal_id: ProposalId(hash),
                voter: me,
                choice: VoteChoice::Abstain,
                cast_at: now,
            }),
        ),
    ];

    for (kind, bytes) in records {
        println!("{kind}: {bytes} of {MAX_MEMBER_RECORD_BYTES}");
        assert!(bytes <= MAX_MEMBER_RECORD_BYTES, "{kind} is {bytes} bytes");
    }
}
