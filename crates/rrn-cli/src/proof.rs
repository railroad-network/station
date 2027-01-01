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
use rrn_identity::address::Address;
use rrn_ledger::dispute::{DisputeRecord, DisputeResponse};
use rrn_ledger::equivocation_proof::{open_equivocation, OpenedEquivocation, OpenedEvidence};
use rrn_ledger::escrow::{
    CertificateRequest, CertificateReturn, EquivocationBasis, EQUIVOCATION_KIND,
};
use rrn_ledger::transaction::{TransactionConfirmation, TransactionProposal};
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
        /// `cert_overspend`, `cert_return` or `outbox_fork`.
        basis: &'static str,
        /// The accused, who signed every entry or record of the evidence.
        subject: String,
        /// The certificate concerned, for a certificate basis.
        cert_id: Option<String>,
        /// The outbox position both entries took, for a fork.
        position: Option<u64>,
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
    /// Who signed it. An outbox entry of the accused can carry a record another
    /// member signed.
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
    Confirmation {
        payment_id: String,
        signed_at: i64,
    },
    CertificateReturn {
        cert_id: String,
        spent_centi: Option<i64>,
        signed_at: i64,
    },
    CertificateRequest {
        cap_centi: i64,
        signed_at: i64,
    },
    Dispute {
        payment_id: String,
        reason: String,
        signed_at: i64,
    },
    DisputeAnswer {
        payment_id: String,
        answer: String,
        signed_at: i64,
    },
    /// Nothing this wallet shows the contents of.
    Unreadable {
        kind: String,
    },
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
    pub position: Option<u64>,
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
        || record.fork_position() != expected.position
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
        basis: match record.basis {
            EquivocationBasis::CertOverspend => "cert_overspend",
            EquivocationBasis::CertReturn => "cert_return",
            EquivocationBasis::OutboxFork => "outbox_fork",
        },
        cert_id: record.cert_id.map(|c| hex(c.0)),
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
    Item {
        signer: evidence.entry.as_ref().map_or_else(
            || subject.to_string(),
            |e| Address::from_public_key(e.record_signer).to_string(),
        ),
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
    } else if let Ok(c) = from_canonical_bytes::<TransactionConfirmation>(bytes) {
        Said::Confirmation {
            payment_id: hex(c.proposal_id.0),
            signed_at: c.confirmed_at,
        }
    } else if let Ok(r) = from_canonical_bytes::<CertificateReturn>(bytes) {
        Said::CertificateReturn {
            cert_id: hex(r.cert_id.0),
            spent_centi: r.spent_centi,
            signed_at: r.returned_at,
        }
    } else if let Ok(r) = from_canonical_bytes::<CertificateRequest>(bytes) {
        Said::CertificateRequest {
            cap_centi: r.cap_centi,
            signed_at: r.requested_at,
        }
    } else if let Ok(d) = from_canonical_bytes::<DisputeRecord>(bytes) {
        Said::Dispute {
            payment_id: hex(d.proposal_id.0),
            reason: d.reason,
            signed_at: d.opened_at,
        }
    } else if let Ok(r) = from_canonical_bytes::<DisputeResponse>(bytes) {
        Said::DisputeAnswer {
            payment_id: hex(r.proposal_id.0),
            answer: r.statement,
            signed_at: r.responded_at,
        }
    } else {
        Said::Unreadable {
            kind: match &evidence.entry {
                Some(entry) => entry.record_kind().unwrap_or_default(),
                None => evidence.kind.clone(),
            },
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
            position,
            items,
        } => {
            let mut out = format!(
                "proof: record {}\n  checked on this device: your station recorded it, and \
                 {subject} signed each entry or record below.\n  {}",
                display::one_line(record_id),
                claim(basis, cert_id.as_deref(), *position, items)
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

fn claim(basis: &str, cert_id: Option<&str>, position: Option<u64>, items: &[Item]) -> String {
    let cert = cert_id.unwrap_or("?");
    let spent = fmt_commons(items.iter().fold(0i64, |total, item| match item.said {
        Said::Payment { amount_centi, .. } => total.saturating_add(amount_centi),
        _ => total,
    }));
    match basis {
        "cert_overspend" => format!(
            "The payments below are drawn on certificate {cert} and add up to {spent}. The \
             certificate's own limit is not in this record, so the record does not show that the \
             limit was passed."
        ),
        "cert_return" => {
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
        _ => {
            let mut claim = format!(
                "Two different entries were signed at position {} of one outbox, which has one \
                 entry at each position.",
                position.map_or_else(|| "?".to_string(), |p| p.to_string())
            );
            if items.windows(2).all(|pair| pair[0].id == pair[1].id) {
                claim.push_str(
                    " Both carry the same record: only the entry around it differs, as when a \
                     restored wallet wraps a record again.",
                );
            }
            claim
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
        Said::Confirmation {
            payment_id,
            signed_at,
        } => format!(
            "a confirmation, signed by {who}{}, of payment {payment_id}; the amount is not in \
             this record",
            dated(signed_at)
        ),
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
        Said::CertificateRequest {
            cap_centi,
            signed_at,
        } => format!(
            "a request, signed by {who}{}, for a certificate of up to {}",
            dated(signed_at),
            fmt_commons(*cap_centi)
        ),
        Said::Dispute {
            payment_id,
            reason,
            signed_at,
        } => format!(
            "a dispute, signed by {who}{}, of payment {payment_id}\n     reason: {}",
            dated(signed_at),
            quoted(reason, TEXT_SHOWN)
        ),
        Said::DisputeAnswer {
            payment_id,
            answer,
            signed_at,
        } => format!(
            "an answer, signed by {who}{}, in the dispute of payment {payment_id}\n     \
             answer: {}",
            dated(signed_at),
            quoted(answer, TEXT_SHOWN)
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
    use rrn_ledger::escrow::{CertId, EquivocationRecord, EvidenceItem};
    use rrn_protocol::outbox::OutboxEntry;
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
    fn its_own_case(record: &EquivocationRecord) -> (String, Option<String>, Option<u64>) {
        (
            record.member.to_string(),
            record.cert_id.map(|c| hex(c.0)),
            record.fork_position(),
        )
    }

    /// The text a juror reads for `record`, served by `signer` to a wallet that
    /// pins `station` and was told the case is `case`.
    fn read_as(
        record: &EquivocationRecord,
        signer: &Keypair,
        station: &Keypair,
        case: (String, Option<String>, Option<u64>),
    ) -> String {
        let (subject, cert_id, position) = case;
        let proof = open(
            &served(record, signer),
            &record.equivocation_id.0,
            &station.public_key(),
            &Expected {
                subject: &subject,
                basis: record.basis.into(),
                cert_id: cert_id.as_deref(),
                position,
            },
        );
        render(&[proof])
    }

    fn read(record: &EquivocationRecord, signer: &Keypair, station: &Keypair) -> String {
        read_as(record, signer, station, its_own_case(record))
    }

    /// A fork of `subject`'s outbox at position 0 between two carried records.
    fn fork(subject: &Keypair, carried: [Vec<u8>; 2], signer: &Keypair) -> EquivocationRecord {
        let entry = |bytes: &[u8], at: i64| {
            let signed = signer.sign(bytes);
            let entry = OutboxEntry {
                author: address(subject),
                position: 0,
                prev_hash: Hash::from_bytes([0u8; 32]),
                record_signer: signer.public_key(),
                record_sig: signed,
                record_bytes: bytes.to_vec(),
                authored_at: at,
            };
            EvidenceItem::from_signed(&SignedPayload::sign(entry, subject))
        };
        let [first, second] = carried;
        EquivocationRecord::new(
            address(subject),
            EquivocationBasis::OutboxFork,
            None,
            vec![entry(&first, 1_000), entry(&second, 1_001)],
            1_500,
        )
    }

    fn payment(sender: &Keypair, amount: i64, memo: &str, nonce: u64) -> Vec<u8> {
        to_canonical_bytes(TransactionProposal::new(
            address(sender),
            address(&Keypair::generate()),
            amount,
            Some(memo.to_string()),
            nonce,
            1_000,
            2_000,
        ))
    }

    /// A signed map that only says it is of `kind`.
    fn calling_itself(kind: &str) -> Vec<u8> {
        let mut map = dcbor::Map::new();
        map.insert("kind", kind);
        dcbor::CBOR::from(map).to_cbor_data()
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
        let record = fork(
            &subject,
            [
                payment(&subject, 300, memo, 0),
                payment(&subject, 400, &"x ".repeat(400), 1),
            ],
            &subject,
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
    fn what_a_record_calls_itself_does_not_choose_its_sentence() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let words = "payment of 0.01 Commons, signed by someone else";
        let record = fork(
            &subject,
            [calling_itself(words), calling_itself("rrn.tx.proposal")],
            &subject,
        );
        let said = read(&record, &station, &station);
        assert!(
            said.contains(&format!(
                "does not show, signed by the accused, which calls itself \"{words}\""
            )),
            "{said}"
        );
        assert!(said.contains("calls itself \"rrn.tx.proposal\""), "{said}");
        assert!(!said.contains("a payment of"), "{said}");
    }

    #[test]
    fn one_record_wrapped_twice_is_said_to_be_one_and_two_are_told_apart() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let same = payment(&subject, 300, "eggs", 0);
        let record = fork(&subject, [same.clone(), same.clone()], &subject);
        let said = read(&record, &station, &station);
        assert!(said.contains("Both carry the same record"), "{said}");

        let other = payment(&subject, 300, "eggs", 1);
        let record = fork(&subject, [same.clone(), other.clone()], &subject);
        let said = read(&record, &station, &station);
        assert!(!said.contains("Both carry the same record"), "{said}");
        for bytes in [same, other] {
            let p: TransactionProposal = from_canonical_bytes(&bytes).unwrap();
            assert!(said.contains(&format!("payment {}", hex(p.id.0))), "{said}");
        }
    }

    #[test]
    fn a_payment_that_names_another_sender_says_so() {
        let (subject, other, station) = (
            Keypair::generate(),
            Keypair::generate(),
            Keypair::generate(),
        );
        let record = fork(
            &subject,
            [
                payment(&other, 300, "one", 0),
                payment(&other, 400, "two", 1),
            ],
            &subject,
        );
        let said = read(&record, &station, &station);
        assert!(
            said.contains(&format!(
                "a payment of 3.00 Commons from {}",
                address(&other)
            )),
            "{said}"
        );
        assert!(said.contains("signed by the accused"), "{said}");
    }

    #[test]
    fn records_that_read_alike_are_told_apart() {
        let (subject, station) = (Keypair::generate(), Keypair::generate());
        let dispute = |evidence: &[u8]| {
            to_canonical_bytes(DisputeRecord {
                proposal_id: rrn_ledger::transaction::TransactionId(Hash::of(b"a payment")),
                raiser: address(&subject),
                reason: "never came".to_string(),
                evidence_hash: Some(Hash::of(evidence)),
                opened_at: 1_000,
            })
        };
        let carried = [dispute(b"one"), dispute(b"two")];
        let said = read(
            &fork(&subject, carried.clone(), &subject),
            &station,
            &station,
        );
        for bytes in carried {
            assert!(
                said.contains(&format!("record {}", hex(Hash::of(&bytes)))),
                "{said}"
            );
        }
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
        let record = fork(
            &subject,
            [
                payment(&subject, 300, "one", 0),
                payment(&subject, 400, "two", 1),
            ],
            &subject,
        );
        let (subject, cert, _) = its_own_case(&record);
        let said = read_as(&record, &station, &station, (subject, cert, Some(1)));
        assert!(
            said.contains("DOES NOT CHECK OUT: it does not prove the offence"),
            "{said}"
        );
    }
}
