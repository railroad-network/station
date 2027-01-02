//! What proves an equivocation case, checked on this device and shown to a
//! juror in plain words.
//!
//! The check is `rrn_ledger::equivocation_proof::open_equivocation`, the one the
//! phone uses. Everything shown here comes from the record it opened, never from
//! the station's case view. The accused chose much of it, so a sentence is
//! picked by what decoded and never by what a record calls itself, and their
//! words are shown only quoted.

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::{PublicKey, Signature};
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_ledger::equivocation_proof::{open_equivocation, OpenedEquivocation, OpenedEvidence};
use rrn_ledger::escrow::{CertificateReturn, EQUIVOCATION_KIND};
use rrn_ledger::transaction::TransactionProposal;
use rrn_station::dispute_view::EquivocationBasisView;
use rrn_station::history::fmt_commons;
use serde::Serialize;

use crate::display;
use crate::refused::utc;

/// The most characters of a member's words, or of a record's own kind, that are
/// shown.
const TEXT_SHOWN: usize = 280;
const KIND_SHOWN: usize = 64;

/// One record of a case, as far as this wallet could read it.
#[derive(Serialize, Debug)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(crate) enum Proof {
    /// Opened and checked on this device.
    Checked {
        record_id: String,
        basis: EquivocationBasisView,
        /// The accused, who signed every record of the evidence.
        subject: String,
        /// The certificate concerned.
        cert_id: Option<String>,
        items: Vec<Item>,
    },
    /// The station does not show the record to this member, who has no part in
    /// the case that it shows.
    Private { record_id: String },
    /// The station did not give the record to the accused or a juror.
    Withheld { record_id: String },
    /// The station answered with an error, so nothing was checked.
    Unfetched {
        record_id: String,
        station_said: String,
    },
    /// It did not check out.
    Failed { record_id: String, why: String },
}

/// One signed record of the evidence.
#[derive(Serialize, Debug)]
pub(crate) struct Item {
    /// Who signed it, which is the accused.
    signer: String,
    /// The hash of the bytes signed.
    id: String,
    #[serde(flatten)]
    said: Said,
}

/// What a record says. `signed_at` is the signer's own clock.
#[derive(Serialize, Debug)]
#[serde(tag = "what", rename_all = "snake_case")]
pub(crate) enum Said {
    Payment {
        payment_id: String,
        /// The proposer the record names, who need not be who signed it.
        sender: String,
        receiver: String,
        /// Negative for a request that the receiver pay the sender.
        amount_centi: i64,
        memo: Option<String>,
        cert_id: Option<String>,
        signed_at: i64,
    },
    CertificateReturn {
        cert_id: String,
        spent_centi: Option<i64>,
        signed_at: i64,
    },
    /// Nothing this wallet shows the contents of.
    Unreadable { kind: String },
}

impl Proof {
    pub(crate) fn is_checked(&self) -> bool {
        matches!(self, Proof::Checked { .. })
    }
}

/// The offence the station's view of a case names (ADR-0025 §1). Every record
/// shown for the case must prove this one.
pub(crate) struct Expected<'a> {
    pub subject: &'a str,
    pub basis: EquivocationBasisView,
    pub cert_id: Option<&'a str>,
}

/// Opens the `signed_record` reply for record `id` against the pinned station.
pub(crate) fn open(
    served: &serde_json::Value,
    id: &Hash,
    station: &PublicKey,
    expected: &Expected,
) -> Proof {
    let record_id = hex(*id);
    match checked(served, id, station, expected) {
        Ok(opened) => described(record_id, &opened),
        Err(why) => Proof::Failed { record_id, why },
    }
}

fn hex(hash: Hash) -> String {
    rrn_station::core::hex(&hash.to_bytes())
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
    let record = &opened.record;
    let cert_id = record.cert_id.map(|c| hex(c.0));
    if record.member.to_string() != expected.subject
        || EquivocationBasisView::from(record.basis) != expected.basis
        || cert_id.as_deref() != expected.cert_id
    {
        return Err(
            "it does not prove the offence the station says this case is about".to_string(),
        );
    }
    Ok(opened)
}

fn described(record_id: String, opened: &OpenedEquivocation) -> Proof {
    let record = &opened.record;
    let subject = record.member.to_string();
    Proof::Checked {
        record_id,
        basis: record.basis.into(),
        cert_id: record.cert_id.map(|c| hex(c.0)),
        items: opened
            .evidence
            .iter()
            .map(|evidence| item(evidence, &subject))
            .collect(),
        subject,
    }
}

fn item(evidence: &OpenedEvidence, subject: &str) -> Item {
    Item {
        signer: subject.to_string(),
        id: hex(Hash::of(&evidence.record)),
        said: said(evidence),
    }
}

fn said(evidence: &OpenedEvidence) -> Said {
    let bytes = evidence.record.as_slice();
    if let Ok(p) = from_canonical_bytes::<TransactionProposal>(bytes) {
        Said::Payment {
            payment_id: hex(p.id.0),
            sender: p.sender.to_string(),
            receiver: p.receiver.to_string(),
            amount_centi: p.amount_centi,
            memo: p.memo,
            cert_id: p.cert_id.map(|c| hex(c.0)),
            signed_at: p.proposed_at,
        }
    } else if let Ok(r) = from_canonical_bytes::<CertificateReturn>(bytes) {
        Said::CertificateReturn {
            cert_id: hex(r.cert_id.0),
            spent_centi: r.spent_centi,
            signed_at: r.returned_at,
        }
    } else {
        Said::Unreadable {
            kind: evidence.kind.clone(),
        }
    }
}

/// The records in plain words, safe to write to a terminal.
pub(crate) fn render(proofs: &[Proof]) -> String {
    proofs.iter().map(render_one).collect::<Vec<_>>().join("\n")
}

fn render_one(proof: &Proof) -> String {
    match proof {
        Proof::Private { .. } => "proof: private. The station shows it only to the member \
                                  accused, the members who were to be paid and the jurors of \
                                  the current round."
            .to_string(),
        Proof::Withheld { record_id } => format!(
            "proof: the station did not give you record {}, although you have a part in this \
             case.",
            display::one_line(record_id)
        ),
        Proof::Unfetched {
            record_id,
            station_said,
        } => format!(
            "proof: record {} could not be fetched, so it was not checked. The station said: {}",
            display::one_line(record_id),
            quoted(station_said, TEXT_SHOWN)
        ),
        Proof::Failed { record_id, why } => format!(
            "proof: record {} DOES NOT CHECK OUT: {}.",
            display::one_line(record_id),
            display::one_line(why)
        ),
        Proof::Checked {
            record_id,
            basis,
            subject,
            cert_id,
            items,
        } => {
            let mut out = format!(
                "proof: record {}\n  checked on this device: your station recorded it, and \
                 {subject} signed each record below.\n  {}",
                display::one_line(record_id),
                claim(*basis, cert_id.as_deref(), items)
            );
            for (number, item) in items.iter().enumerate() {
                out.push_str(&format!(
                    "\n  {}. {}\n     record {}",
                    number + 1,
                    sentence(item, subject),
                    item.id
                ));
            }
            out
        }
    }
}

fn claim(basis: EquivocationBasisView, cert_id: Option<&str>, items: &[Item]) -> String {
    let cert = cert_id.unwrap_or("?");
    let spent = fmt_commons(items.iter().fold(0i64, |total, item| match item.said {
        Said::Payment { amount_centi, .. } => total.saturating_add(amount_centi),
        _ => total,
    }));
    match basis {
        EquivocationBasisView::CertOverspend => format!(
            "The payments below are drawn on certificate {cert} and add up to {spent}. The \
             certificate's own limit is not in this record, so the record does not show that the \
             limit was passed."
        ),
        EquivocationBasisView::CertReturn => {
            let declared = items
                .iter()
                .find_map(|item| match item.said {
                    Said::CertificateReturn { spent_centi, .. } => spent_centi,
                    _ => None,
                })
                .map_or_else(|| "?".to_string(), fmt_commons);
            format!(
                "Certificate {cert} was returned as having spent {declared}, and the payments \
                 below drawn on it add up to {spent}."
            )
        }
    }
}

fn sentence(item: &Item, subject: &str) -> String {
    let named = |address: &str| {
        if address == subject {
            "the accused".to_string()
        } else {
            address.to_string()
        }
    };
    let who = named(&item.signer);
    let dated = |at: &i64| format!(", dated {}", utc(*at));
    match &item.said {
        Said::Payment {
            payment_id,
            sender,
            receiver,
            amount_centi,
            memo,
            cert_id,
            signed_at,
        } => {
            let (from, to) = (named(sender), named(receiver));
            let mut out = if *amount_centi < 0 {
                format!(
                    "a request, signed by {who}, that {to} pay {from} {}",
                    fmt_commons(amount_centi.saturating_abs())
                )
            } else {
                format!(
                    "a payment of {} from {from} to {to}, signed by {who}",
                    fmt_commons(*amount_centi)
                )
            };
            if let Some(cert) = cert_id {
                out.push_str(&format!(", on certificate {cert}"));
            }
            out.push_str(&dated(signed_at));
            out.push_str(&format!("\n     payment {payment_id}"));
            if let Some(memo) = memo {
                out.push_str(&format!("\n     memo: {}", quoted(memo, TEXT_SHOWN)));
            }
            out
        }
        Said::CertificateReturn {
            cert_id,
            spent_centi,
            signed_at,
        } => format!(
            "a return, signed by {who}{}, of certificate {cert_id} {}",
            dated(signed_at),
            spent_centi.map_or_else(
                || "without saying how much was spent".to_string(),
                |spent| format!("saying {} was spent", fmt_commons(spent))
            )
        ),
        Said::Unreadable { kind } => format!(
            "a record whose contents this wallet does not show, signed by {who}, which calls \
             itself {}",
            quoted(kind, KIND_SHOWN)
        ),
    }
}

/// Characters that take up room and show nothing, though not space by Unicode's
/// count. Padding with them would push a member's words onto a line of their own.
const BLANKS: [char; 5] = ['\u{2800}', '\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}'];

/// `text` as its author wrote it, on one line between quotes it cannot close:
/// runs of space collapsed, and no more than `limit` characters.
pub(crate) fn quoted(text: &str, limit: usize) -> String {
    let flat = text
        .split(|c: char| c.is_whitespace() || BLANKS.contains(&c))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut shown: String = flat.chars().take(limit).collect();
    let cut = shown.len() < flat.len();
    shown = shown.replace('\\', "\\\\").replace('"', "\\\"");
    let mut out = format!("\"{}\"", display::one_line(&shown));
    if cut {
        out.push_str(&format!(" (cut; {} bytes in all)", text.len()));
    }
    out
}

#[cfg(test)]
mod tests {
    use rrn_crypto::keypair::Keypair;
    use rrn_crypto::serialize::to_canonical_bytes;
    use rrn_crypto::signed::SignedPayload;
    use rrn_identity::address::Address;
    use rrn_ledger::escrow::{CertId, EquivocationBasis, EquivocationRecord, EvidenceItem};
    use serde_json::json;

    use super::*;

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

    /// The case the station's view would name for `record`.
    fn its_own_case(record: &EquivocationRecord) -> (String, Option<String>) {
        (record.member.to_string(), record.cert_id.map(|c| hex(c.0)))
    }

    /// The text a juror reads for `record`, served by `signer` to a wallet that
    /// pins `station` and was told the case is `case`.
    fn read_as(
        record: &EquivocationRecord,
        signer: &Keypair,
        station: &Keypair,
        case: (String, Option<String>),
    ) -> String {
        let (subject, cert_id) = case;
        let proof = open(
            &served(record, signer),
            &record.equivocation_id.0,
            &station.public_key(),
            &Expected {
                subject: &subject,
                basis: record.basis.into(),
                cert_id: cert_id.as_deref(),
            },
        );
        render(&[proof])
    }

    fn read(record: &EquivocationRecord, signer: &Keypair, station: &Keypair) -> String {
        read_as(record, signer, station, its_own_case(record))
    }

    /// `subject`'s spends recorded as a cert overspend.
    fn overspend(subject: &Keypair, spends: Vec<EvidenceItem>) -> EquivocationRecord {
        EquivocationRecord::new(
            address(subject),
            EquivocationBasis::CertOverspend,
            Some(cert()),
            spends,
            1_500,
        )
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
            "memo: \"eggs\"",
            "memo: \"bread\"",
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
    fn a_memo_cannot_write_lines_or_close_its_quotes() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let memo = "a\\\", dated never\n\u{2800}\u{3164}\u{2800}3. forged\u{1b}[2J\u{202e}";
        let record = overspend(
            &subject,
            vec![
                spend(&subject, 300, memo, 0),
                spend(&subject, 400, &"x ".repeat(400), 1),
            ],
        );
        let said = read(&record, &station, &station);
        assert!(
            said.contains(r#"memo: "a\\\", dated never 3. forged\u{1b}[2J\u{202e}""#),
            "{said}"
        );
        assert!(said.contains("(cut; 800 bytes in all)"), "{said}");
        assert!(
            !said.contains('\u{1b}') && !said.contains('\u{202e}'),
            "{said}"
        );
    }

    #[test]
    fn an_error_from_the_station_is_not_called_bad_evidence() {
        let said = render(&[Proof::Unfetched {
            record_id: "ab".repeat(32),
            station_said: "disk \"busy\"".to_string(),
        }]);
        assert!(said.contains("was not checked"), "{said}");
        assert!(
            said.contains(r#"The station said: "disk \"busy\"""#),
            "{said}"
        );
        assert!(!said.contains("DOES NOT CHECK OUT"), "{said}");
    }

    #[test]
    fn a_record_of_another_case_does_not_check_out() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let record = overspend(
            &subject,
            vec![
                spend(&subject, 300, "one", 0),
                spend(&subject, 400, "two", 1),
            ],
        );
        let (subject, _) = its_own_case(&record);
        let another = Some(hex(Hash::of(b"another certificate")));
        let said = read_as(&record, &station, &station, (subject, another));
        assert!(
            said.contains("DOES NOT CHECK OUT: it does not prove the offence"),
            "{said}"
        );
    }
}
