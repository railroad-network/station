//! How large one real payment is once sealed (ADR-0047). A paper code carries
//! 720 bytes, so the memo decides whether a sealed payment is one code or two.
//! The limits here are a member's first payments: the numbers in the proposal
//! and the entry grow, and take a few bytes of memo with them.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::escrow::CertId;
use rrn_ledger::transaction::TransactionProposal;
use rrn_protocol::bundle::{Bundle, EntryEnvelope};
use rrn_protocol::delivery::SealedDelivery;
use rrn_protocol::outbox::OutboxEntry;

const NOW: i64 = 1_800_000_000;

fn sealed_len(memo_bytes: usize, certificate: bool) -> usize {
    let (payer, payee, station) = (
        Keypair::generate(),
        Keypair::generate(),
        Keypair::generate(),
    );
    let author = Address::from_public_key(payer.public_key());
    let memo = (memo_bytes > 0).then(|| "x".repeat(memo_bytes));
    let mut proposal = TransactionProposal::new(
        author,
        Address::from_public_key(payee.public_key()),
        300,
        memo,
        1,
        NOW,
        NOW + 86_400,
    );
    if certificate {
        proposal = proposal.with_certificate(CertId(Hash::of(b"cert")));
    }
    let record = SignedPayload::sign(proposal, &payer);
    let entry = OutboxEntry::wrapping(author, 1, Hash::of(b"prev"), &record, NOW);
    let entry = EntryEnvelope::from_signed(&SignedPayload::sign(entry, &payer));
    SealedDelivery::seal(&Bundle::new(vec![entry], NOW), &station.public_key())
        .unwrap()
        .as_bytes()
        .len()
}

#[test]
fn a_sealed_payment_is_one_paper_code_only_with_a_short_memo() {
    assert_eq!(sealed_len(0, false), 720);
    assert_eq!(sealed_len(50, false), 720);
    assert_eq!(sealed_len(51, false), 960);
    assert_eq!(sealed_len(9, true), 720);
    assert_eq!(sealed_len(10, true), 960);
}
