//! Decoding raw log entries into the human-readable [`HistoryEntry`] rows the
//! `rrn history` command shows.
//!
//! A log entry is opaque signed CBOR; to summarize it we try the known record
//! types in turn — proposal, confirmation, close, settlement, cancellation,
//! vouch — then name anything else from its `kind` tag (a forward-compatible
//! record from a newer station, say), or call it `unknown`. This is
//! presentation only; nothing here is authoritative.

use dcbor::prelude::*;

use rrn_crypto::keypair::PublicKey;
use rrn_crypto::serialize::{checked_from_data, from_canonical_bytes};
use rrn_identity::vouch::Vouch;
use rrn_ledger::settlement::SettlementRecord;
use rrn_ledger::state::CancellationRecord;
use rrn_ledger::transaction::{
    ProposalClose, TransactionConfirmation, TransactionId, TransactionProposal,
};
use rrn_storage::db::Database;
use rrn_storage::log::{AppendLog, LogEntry};

use crate::rpc::HistoryEntry;

/// Returns decoded history, most recent first, after skipping `offset` entries
/// and taking at most `limit` (both from the most-recent end).
pub fn history(
    db: &Database,
    limit: Option<u64>,
    offset: Option<u64>,
    station: &PublicKey,
) -> rrn_storage::Result<Vec<HistoryEntry>> {
    let log = AppendLog::new(db);
    let mut all: Vec<HistoryEntry> = Vec::new();
    for entry in log.iter_from(1) {
        all.push(summarize(&entry?, station));
    }
    // Most recent first.
    all.reverse();

    let offset = offset.unwrap_or(0) as usize;
    let mut out: Vec<HistoryEntry> = all.into_iter().skip(offset).collect();
    if let Some(limit) = limit {
        out.truncate(limit as usize);
    }
    Ok(out)
}

/// Decodes one entry's payload into a `(kind, summary)` row.
fn summarize(entry: &LogEntry, station: &PublicKey) -> HistoryEntry {
    let bytes = &entry.payload.bytes;
    let (kind, summary) = decode_summary(bytes, &entry.payload.signer, station);
    HistoryEntry {
        seq: entry.seq,
        kind,
        summary,
        created_at: entry.created_at,
    }
}

/// `signer`/`station`: the rich summary of a payment record — its amount and
/// parties — is shown only when the member it names (proposal, confirmation,
/// close) or the community station (settlement, cancellation) signed it. A
/// forged one falls through to the generic `kind`-tag naming, so it still names
/// itself by its `kind` (e.g. "settlement") but carries none of the numbers a
/// reader would take as real. History is presentation only and nothing here is
/// authoritative, but it should not dress a forgery in the full detail of a
/// genuine record.
fn decode_summary(bytes: &[u8], signer: &PublicKey, station: &PublicKey) -> (String, String) {
    let station_signed = signer == station;
    if let Some(p) = from_canonical_bytes::<TransactionProposal>(bytes)
        .ok()
        .filter(|p| signer == p.sender.public_key())
    {
        return (
            "proposal".into(),
            format!(
                "propose {} from {} to {} (tx {})",
                fmt_commons(p.amount_centi),
                short_addr(&p.sender.to_string()),
                short_addr(&p.receiver.to_string()),
                short_tx(&p.id),
            ),
        );
    }
    if let Some(c) = from_canonical_bytes::<TransactionConfirmation>(bytes)
        .ok()
        .filter(|c| signer == c.confirmer.public_key())
    {
        return (
            "confirmation".into(),
            format!(
                "confirm tx {} by {}",
                short_tx(&c.proposal_id),
                short_addr(&c.confirmer.to_string()),
            ),
        );
    }
    if let Some(c) = from_canonical_bytes::<ProposalClose>(bytes)
        .ok()
        .filter(|c| signer == c.closer.public_key())
    {
        return (
            "close".into(),
            format!(
                "close tx {} by {}",
                short_tx(&c.proposal_id),
                short_addr(&c.closer.to_string()),
            ),
        );
    }
    if let Some(s) = from_canonical_bytes::<SettlementRecord>(bytes)
        .ok()
        .filter(|_| station_signed)
    {
        return (
            "settlement".into(),
            format!(
                "settle {} from {} to {} (tx {})",
                fmt_commons(s.amount_centi),
                short_addr(&s.sender.to_string()),
                short_addr(&s.receiver.to_string()),
                short_tx(&s.proposal_id),
            ),
        );
    }
    if let Some(c) = from_canonical_bytes::<CancellationRecord>(bytes)
        .ok()
        .filter(|_| station_signed)
    {
        return (
            "cancellation".into(),
            format!("cancel tx {} ({:?})", short_tx(&c.proposal_id), c.reason),
        );
    }
    if let Ok(v) = from_canonical_bytes::<Vouch>(bytes) {
        return (
            "vouch".into(),
            format!(
                "vouch for {}: {:?}",
                short_addr(&v.subject.to_string()),
                v.body.statement,
            ),
        );
    }
    // Anything without a bespoke summary above — every marketplace and contract
    // record — still names itself from the `kind` tag every record carries,
    // rather than reading "unknown". No concrete type is decoded, so this holds
    // for a forward-compatible record from a newer station too.
    if let Some(kind) = record_kind(bytes) {
        return friendly_kind(&kind);
    }
    ("unknown".into(), format!("{} bytes", bytes.len()))
}

/// The `kind` string every signed record carries at its CBOR map's `"kind"` key,
/// read without decoding the concrete type. `None` if the payload is not a CBOR
/// map or carries no `kind`.
fn record_kind(bytes: &[u8]) -> Option<String> {
    let cbor = checked_from_data(bytes).ok()?;
    let CBORCase::Map(map) = cbor.into_case() else {
        return None;
    };
    map.extract::<&str, String>("kind").ok()
}

/// Turns a record `kind` tag into a `(kind column, summary)` pair. Drops the
/// `rrn.` prefix and any trailing `.vN` version, names the row by its final
/// segment, and reads the summary as a plain phrase — e.g.
/// `rrn.marketplace.stock_consumed.v1` → (`stock_consumed`, "marketplace stock consumed").
fn friendly_kind(kind: &str) -> (String, String) {
    let trimmed = kind.strip_prefix("rrn.").unwrap_or(kind);
    let mut parts: Vec<&str> = trimmed.split('.').collect();
    if parts.last().is_some_and(|s| is_version(s)) {
        parts.pop();
    }
    let name = parts.last().copied().unwrap_or(kind);
    let summary = parts.join(" ").replace('_', " ");
    (name.to_string(), summary)
}

/// Whether a dotted segment is a version tag like `v1`, `v2`.
fn is_version(s: &str) -> bool {
    s.strip_prefix('v')
        .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
}

/// Formats centicommons as `<int>.<2-digit> Commons`.
pub fn fmt_commons(centi: i64) -> String {
    let sign = if centi < 0 { "-" } else { "" };
    let abs = centi.unsigned_abs();
    format!("{sign}{}.{:02} Commons", abs / 100, abs % 100)
}

/// Hex of the first 4 bytes of a transaction id, for compact display.
fn short_tx(id: &TransactionId) -> String {
    let b = id.to_bytes();
    format!("{:02x}{:02x}{:02x}{:02x}…", b[0], b[1], b[2], b[3])
}

/// First 12 chars of an `rrn1…` address, for compact display.
fn short_addr(addr: &str) -> String {
    let take: String = addr.chars().take(12).collect();
    format!("{take}…")
}

#[cfg(test)]
mod tests {
    use super::*;
    use rrn_crypto::hash::Hash;
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::serialize::to_canonical_bytes;
    use rrn_identity::address::Address;

    #[test]
    fn fmt_commons_handles_sign_and_padding() {
        assert_eq!(fmt_commons(350), "3.50 Commons");
        assert_eq!(fmt_commons(1), "0.01 Commons");
        assert_eq!(fmt_commons(0), "0.00 Commons");
        assert_eq!(fmt_commons(-300), "-3.00 Commons");
    }

    #[test]
    fn friendly_kind_names_records_from_their_tag() {
        // A versioned marketplace record: prefix and `.v1` dropped, name is the
        // final segment, summary reads as a plain phrase.
        assert_eq!(
            friendly_kind("rrn.marketplace.stock_consumed.v1"),
            (
                "stock_consumed".to_string(),
                "marketplace stock consumed".to_string()
            )
        );
        // An unversioned ledger record.
        assert_eq!(
            friendly_kind("rrn.tx.contract_charge"),
            (
                "contract_charge".to_string(),
                "tx contract charge".to_string()
            )
        );
        // A tag in no recognized shape still names itself rather than panicking.
        assert_eq!(
            friendly_kind("weird"),
            ("weird".to_string(), "weird".to_string())
        );
    }

    #[test]
    fn a_proposal_its_sender_did_not_sign_is_only_named() {
        let (alice, mallory) = (Keypair::generate(), Keypair::generate());
        let address = Address::from_public_key(alice.public_key());
        let proposal = TransactionProposal::new(address, address, 500, None, 0, 1, 2);
        let bytes = to_canonical_bytes(proposal);
        let station = Keypair::generate().public_key();

        let (_, genuine) = decode_summary(&bytes, &alice.public_key(), &station);
        assert!(genuine.contains("5.00 Commons"), "{genuine}");
        let (kind, copy) = decode_summary(&bytes, &mallory.public_key(), &station);
        assert_eq!(kind, "proposal");
        assert!(!copy.contains("Commons"), "{copy}");
    }

    #[test]
    fn a_close_its_closer_did_not_sign_is_only_named() {
        let (bob, mallory) = (Keypair::generate(), Keypair::generate());
        let close = ProposalClose {
            proposal_id: TransactionId(Hash::of(b"a payment")),
            closer: Address::from_public_key(bob.public_key()),
        };
        let bytes = to_canonical_bytes(close);
        let station = Keypair::generate().public_key();

        let (_, copy) = decode_summary(&bytes, &mallory.public_key(), &station);

        assert_eq!(copy, "tx close");
    }

    #[test]
    fn only_real_version_segments_are_dropped() {
        assert!(is_version("v1"));
        assert!(is_version("v12"));
        assert!(!is_version("v"));
        assert!(!is_version("valve"));
        assert!(!is_version("1"));
    }
}
