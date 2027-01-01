//! What proves an equivocation case, checked on this device and shown to a
//! juror in plain words.
//!
//! The check is `rrn_ledger::equivocation_proof::open_equivocation`, the one the
//! phone uses. Everything shown here comes from the record it opened, never from
//! the station's case view.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_identity::address::Address;
use rrn_ledger::dispute::{DisputeRecord, DisputeResponse};
use rrn_ledger::equivocation_proof::{open_equivocation, OpenedEquivocation, OpenedEvidence};
use rrn_ledger::escrow::{
    CertificateRequest, CertificateReturn, EquivocationBasis, EQUIVOCATION_KIND,
};
use rrn_ledger::transaction::{TransactionConfirmation, TransactionProposal};
use rrn_station::dispute_view::EquivocationBasisView;
use rrn_station::history::fmt_commons;
use serde::{Deserialize, Serialize};

use crate::refused::utc;

/// One record of a case, as far as this wallet could read it.
#[derive(Serialize, Deserialize, Debug)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Proof {
    /// Opened and checked on this device.
    Checked {
        record_id: String,
        /// `cert_overspend`, `cert_return` or `outbox_fork`.
        basis: String,
        /// The accused, who signed every item.
        subject: String,
        /// The certificate concerned, for a certificate basis.
        cert_id: Option<String>,
        /// The outbox position both entries took, for a fork.
        position: Option<u64>,
        items: Vec<Item>,
    },
    /// The station does not show the record to this member.
    Private { record_id: String },
    /// It was served and did not check out.
    Failed { record_id: String, why: String },
}

/// One signed record of the evidence.
#[derive(Serialize, Deserialize, Debug, Default)]
pub(crate) struct Item {
    /// Who signed it. An outbox entry of the accused can carry a record another
    /// member signed.
    signer: String,
    /// The record's kind.
    kind: String,
    /// A payment's signed amount, what a return declares spent, or the cap a
    /// request asks for.
    amount_centi: Option<i64>,
    receiver: Option<String>,
    /// A payment's memo, or the words of a dispute or of an answer to one.
    text: Option<String>,
    /// The payment this one is about.
    tx_id: Option<String>,
    cert_id: Option<String>,
    /// When it says it was signed, by the signer's own clock.
    signed_at: Option<i64>,
}

impl Proof {
    pub(crate) fn is_checked(&self) -> bool {
        matches!(self, Proof::Checked { .. })
    }
}

/// What the station's view of a case says a record of it should show.
pub(crate) struct Expected<'a> {
    pub subject: &'a str,
    pub basis: EquivocationBasisView,
}

/// Opens the `signed_record` reply for record `id` against the pinned station.
pub(crate) fn open(
    served: &serde_json::Value,
    id: &Hash,
    station: &PublicKey,
    expected: &Expected,
) -> Proof {
    let record_id = rrn_station::core::hex(&id.to_bytes());
    match checked(served, id, station, expected) {
        Ok(opened) => described(record_id, &opened),
        Err(why) => Proof::Failed { record_id, why },
    }
}

fn checked(
    served: &serde_json::Value,
    id: &Hash,
    station: &PublicKey,
    expected: &Expected,
) -> Result<OpenedEquivocation, String> {
    if served.get("kind").and_then(|k| k.as_str()) != Some(EQUIVOCATION_KIND) {
        return Err("it is not an equivocation record".to_string());
    }
    let field = |name: &str| -> Result<Vec<u8>, String> {
        served
            .get(name)
            .and_then(|v| v.as_str())
            .and_then(rrn_station::core::unhex)
            .ok_or_else(|| format!("the station's reply has no {name}"))
    };
    let body = field("body_hex")?;
    let signer = <[u8; 32]>::try_from(field("signer_hex")?.as_slice())
        .ok()
        .and_then(|b| PublicKey::from_bytes(b).ok());
    let signature = <[u8; 64]>::try_from(field("signature_hex")?.as_slice())
        .ok()
        .and_then(|b| Signature::from_bytes(b).ok());
    let opened = open_equivocation(&body, id, signer, signature, &station.to_bytes())
        .map_err(|e| e.to_string())?;
    if opened.record.member.to_string() != expected.subject {
        return Err("it accuses another member than the case does".to_string());
    }
    if EquivocationBasisView::from(opened.record.basis) != expected.basis {
        return Err("it proves another offence than the case names".to_string());
    }
    Ok(opened)
}

fn described(record_id: String, opened: &OpenedEquivocation) -> Proof {
    let record = &opened.record;
    let subject = record.member.to_string();
    Proof::Checked {
        record_id,
        basis: match record.basis {
            EquivocationBasis::CertOverspend => "cert_overspend",
            EquivocationBasis::CertReturn => "cert_return",
            EquivocationBasis::OutboxFork => "outbox_fork",
        }
        .to_string(),
        cert_id: record
            .cert_id
            .map(|c| rrn_station::core::hex(&c.0.to_bytes())),
        position: record.fork_position(),
        items: opened
            .evidence
            .iter()
            .map(|evidence| item(evidence, &subject))
            .collect(),
        subject,
    }
}

fn item(evidence: &OpenedEvidence, subject: &str) -> Item {
    let bytes = evidence.record.as_slice();
    let hex = |hash: Hash| rrn_station::core::hex(&hash.to_bytes());
    let signer = evidence.entry.as_ref().map_or_else(
        || subject.to_string(),
        |e| Address::from_public_key(e.record_signer).to_string(),
    );
    let kind = match &evidence.entry {
        Some(entry) => entry.record_kind().unwrap_or_default(),
        None => evidence.kind.clone(),
    };
    let item = Item {
        signer,
        kind,
        ..Item::default()
    };
    if let Ok(p) = from_canonical_bytes::<TransactionProposal>(bytes) {
        Item {
            amount_centi: Some(p.amount_centi),
            receiver: Some(p.receiver.to_string()),
            text: p.memo,
            tx_id: Some(hex(p.id.0)),
            cert_id: p.cert_id.map(|c| hex(c.0)),
            signed_at: Some(p.proposed_at),
            ..item
        }
    } else if let Ok(c) = from_canonical_bytes::<TransactionConfirmation>(bytes) {
        Item {
            tx_id: Some(hex(c.proposal_id.0)),
            signed_at: Some(c.confirmed_at),
            ..item
        }
    } else if let Ok(r) = from_canonical_bytes::<CertificateReturn>(bytes) {
        Item {
            amount_centi: r.spent_centi,
            cert_id: Some(hex(r.cert_id.0)),
            signed_at: Some(r.returned_at),
            ..item
        }
    } else if let Ok(r) = from_canonical_bytes::<CertificateRequest>(bytes) {
        Item {
            amount_centi: Some(r.cap_centi),
            signed_at: Some(r.requested_at),
            ..item
        }
    } else if let Ok(d) = from_canonical_bytes::<DisputeRecord>(bytes) {
        Item {
            text: Some(d.reason),
            tx_id: Some(hex(d.proposal_id.0)),
            signed_at: Some(d.opened_at),
            ..item
        }
    } else if let Ok(r) = from_canonical_bytes::<DisputeResponse>(bytes) {
        Item {
            text: Some(r.statement),
            tx_id: Some(hex(r.proposal_id.0)),
            signed_at: Some(r.responded_at),
            ..item
        }
    } else {
        item
    }
}

/// The records in plain words. `proofs` must already have had the characters a
/// terminal obeys escaped, as `display::safe_copy` does.
pub(crate) fn render(proofs: &[Proof]) -> String {
    proofs.iter().map(render_one).collect::<Vec<_>>().join("\n")
}

fn render_one(proof: &Proof) -> String {
    match proof {
        Proof::Private { .. } => "proof: private. The station shows it only to the member \
                                  accused, the members who were to be paid and the jurors of \
                                  the current round."
            .to_string(),
        Proof::Failed { record_id, why } => {
            format!("proof: record {record_id} DOES NOT CHECK OUT: {why}.")
        }
        Proof::Checked {
            record_id,
            basis,
            subject,
            cert_id,
            position,
            items,
        } => {
            let mut out = format!(
                "proof: record {record_id}\n  checked on this device: your station recorded it, \
                 and {subject} signed each of the entries below.\n  {}",
                claim(basis, cert_id.as_deref(), *position, items)
            );
            for (number, item) in items.iter().enumerate() {
                out.push_str(&format!("\n  {}. {}", number + 1, sentence(item, subject)));
            }
            out
        }
    }
}

fn claim(basis: &str, cert_id: Option<&str>, position: Option<u64>, items: &[Item]) -> String {
    let cert = cert_id.unwrap_or("?");
    let spent = || {
        let total = items
            .iter()
            .filter(|i| i.receiver.is_some())
            .filter_map(|i| i.amount_centi)
            .fold(0i64, i64::saturating_add);
        fmt_commons(total)
    };
    match basis {
        "cert_overspend" => format!(
            "The payments below are drawn on certificate {cert} and add up to {}. The \
             certificate's own limit is not in this record, so the record does not show that the \
             limit was passed.",
            spent()
        ),
        "cert_return" => {
            let declared = items
                .iter()
                .find(|i| i.receiver.is_none())
                .and_then(|i| i.amount_centi)
                .map_or_else(|| "?".to_string(), fmt_commons);
            format!(
                "Certificate {cert} was returned as having spent {declared}, and the \
                 payments below drawn on it add up to {}.",
                spent()
            )
        }
        _ => format!(
            "Two different entries were signed at position {} of one outbox, which has one \
             entry at each position.",
            position.map_or_else(|| "?".to_string(), |p| p.to_string())
        ),
    }
}

fn sentence(item: &Item, subject: &str) -> String {
    let who = if item.signer == subject {
        "the accused".to_string()
    } else {
        item.signer.clone()
    };
    let amount = item.amount_centi.unwrap_or_default();
    let tx = item.tx_id.as_deref().unwrap_or("?");
    let mut out = match item.kind.as_str() {
        "rrn.tx.proposal" => {
            let other = item.receiver.as_deref().unwrap_or("?");
            let mut out = if amount < 0 {
                format!(
                    "a request, signed by {who}, that {other} pay {}",
                    fmt_commons(amount.saturating_abs())
                )
            } else {
                format!(
                    "a payment of {}, signed by {who}, to {other}",
                    fmt_commons(amount)
                )
            };
            if let Some(cert) = &item.cert_id {
                out.push_str(&format!(", on certificate {cert}"));
            }
            out
        }
        "rrn.tx.confirmation" => format!("a confirmation, signed by {who}, of payment {tx}"),
        "rrn.credit.cert_return" => format!(
            "a return, signed by {who}, of certificate {} saying {} was spent",
            item.cert_id.as_deref().unwrap_or("?"),
            item.amount_centi
                .map_or_else(|| "nothing declared".to_string(), fmt_commons)
        ),
        "rrn.credit.cert_request" => format!(
            "a request, signed by {who}, for a certificate of up to {}",
            fmt_commons(amount)
        ),
        "rrn.tx.dispute" => format!("a dispute, signed by {who}, of payment {tx}"),
        "rrn.tx.dispute.response" => {
            format!("an answer, signed by {who}, in the dispute of payment {tx}")
        }
        other => format!("a {other} record signed by {who}"),
    };
    if let Some(at) = item.signed_at {
        out.push_str(&format!(", dated {}", utc(at)));
    }
    if let Some(text) = &item.text {
        out.push_str(&format!("\n     text: \"{}\"", text.replace('"', "\\\"")));
    }
    out
}

#[cfg(test)]
mod tests {
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::serialize::to_canonical_bytes;
    use rrn_crypto::signed::SignedPayload;
    use rrn_ledger::escrow::{CertId, EquivocationRecord, EvidenceItem};
    use serde_json::json;

    use super::*;
    use crate::display;

    fn address(key: &Keypair) -> Address {
        Address::from_public_key(key.public_key())
    }

    fn cert() -> CertId {
        CertId(Hash::of(b"a certificate"))
    }

    fn spend(subject: &Keypair, amount: i64, memo: &str, nonce: u64) -> EvidenceItem {
        let p = TransactionProposal::new(
            address(subject),
            address(&Keypair::generate()),
            amount,
            Some(memo.to_string()),
            nonce,
            1_000,
            2_000,
        )
        .with_certificate(cert());
        EvidenceItem::from_signed(&SignedPayload::sign(p, subject))
    }

    /// `record` as `signed_record` serves it, signed by `signer`.
    fn served(record: &EquivocationRecord, signer: &Keypair) -> serde_json::Value {
        let body = to_canonical_bytes(record.clone());
        json!({
            "kind": EQUIVOCATION_KIND,
            "body_hex": rrn_station::core::hex(&body),
            "signer_hex": rrn_station::core::hex(&signer.public_key().to_bytes()),
            "signature_hex": rrn_station::core::hex(&signer.sign(&body).to_bytes()),
        })
    }

    /// The text a juror reads for `record`, served by `signer` to a wallet that
    /// pins `station`.
    fn read(record: &EquivocationRecord, signer: &Keypair, station: &Keypair) -> String {
        let proof = open(
            &served(record, signer),
            &record.equivocation_id.0,
            &station.public_key(),
            &Expected {
                subject: &record.member.to_string(),
                basis: record.basis.into(),
            },
        );
        let cleaned = display::safe_copy(&serde_json::to_value([proof]).unwrap());
        render(&serde_json::from_value::<Vec<Proof>>(cleaned).unwrap())
    }

    #[test]
    fn an_overspend_says_the_limit_is_not_in_the_record() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let record = EquivocationRecord::new(
            address(&subject),
            EquivocationBasis::CertOverspend,
            Some(cert()),
            vec![
                spend(&subject, 300, "eggs", 0),
                spend(&subject, 400, "bread", 1),
            ],
            1_500,
        );
        let said = read(&record, &station, &station);
        for part in [
            "add up to 7.00 Commons",
            "does not show that the limit was passed",
            "a payment of 3.00 Commons",
            "text: \"eggs\"",
            "text: \"bread\"",
        ] {
            assert!(said.contains(part), "no {part:?} in: {said}");
        }
    }

    #[test]
    fn a_return_says_what_was_declared_and_what_was_signed() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let returned = CertificateReturn {
            member: address(&subject),
            cert_id: cert(),
            returned_at: 1_200,
            spent_centi: Some(100),
        };
        let record = EquivocationRecord::new(
            address(&subject),
            EquivocationBasis::CertReturn,
            Some(cert()),
            vec![
                EvidenceItem::from_signed(&SignedPayload::sign(returned, &subject)),
                spend(&subject, 300, "eggs", 0),
            ],
            1_500,
        );
        let said = read(&record, &station, &station);
        for part in [
            "returned as having spent 1.00 Commons",
            "add up to 3.00 Commons",
            "a return, signed by the accused",
        ] {
            assert!(said.contains(part), "no {part:?} in: {said}");
        }
    }

    #[test]
    fn a_record_the_pinned_station_did_not_sign_does_not_check_out() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let record = EquivocationRecord::new(
            address(&subject),
            EquivocationBasis::CertOverspend,
            Some(cert()),
            vec![
                spend(&subject, 300, "eggs", 0),
                spend(&subject, 400, "bread", 1),
            ],
            1_500,
        );
        let said = read(&record, &Keypair::generate(), &station);
        assert!(said.contains("DOES NOT CHECK OUT"), "{said}");
        assert!(!said.contains("eggs"), "{said}");
    }

    #[test]
    fn a_memo_cannot_write_lines_of_its_own() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let record = EquivocationRecord::new(
            address(&subject),
            EquivocationBasis::CertOverspend,
            Some(cert()),
            vec![
                spend(&subject, 300, "a\"\n  3. forged\u{1b}[2J\u{202e}", 0),
                spend(&subject, 400, "bread", 1),
            ],
            1_500,
        );
        let said = read(&record, &station, &station);
        assert!(
            said.contains(r#"text: "a\"\n  3. forged\u{1b}[2J\u{202e}""#),
            "{said}"
        );
        assert!(
            !said.contains('\u{1b}') && !said.contains('\u{202e}'),
            "{said}"
        );
    }
}
