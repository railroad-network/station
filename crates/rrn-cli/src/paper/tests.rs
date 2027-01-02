//! Unit tests for the local paper codecs and renderers (no station needed).
//! The end-to-end export→ingest→receipts path is exercised against a real
//! station daemon in `tests/it/paper_roundtrip.rs`.

use super::*;

/// A minimal valid PNG: signature, an 8-bit grayscale IHDR of the right size,
/// and a decodable stored-DEFLATE IDAT.
#[test]
fn qr_png_is_a_well_formed_png() {
    let png = qr_png("rrn1exampleaddress").expect("render");
    assert_eq!(&png[..8], &[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
    // IHDR length (13) + type at bytes 8..16.
    assert_eq!(&png[12..16], b"IHDR");
    // Width and height are equal and positive.
    let w = u32::from_be_bytes([png[16], png[17], png[18], png[19]]);
    let h = u32::from_be_bytes([png[20], png[21], png[22], png[23]]);
    assert!(w > 0 && w == h, "square, non-empty: {w}x{h}");
    assert_eq!(png[24], 8, "8-bit depth");
    assert_eq!(png[25], 0, "grayscale");
    // Ends with an IEND chunk.
    assert_eq!(&png[png.len() - 8..png.len() - 4], b"IEND");
}

#[test]
fn empty_zlib_stored_roundtrips_adler() {
    // A stored zlib stream of empty input is still well-formed (header + one
    // final empty block + adler of empty = 1).
    let z = zlib_stored(&[]);
    assert_eq!(&z[..2], &[0x78, 0x01]);
    assert_eq!(&z[z.len() - 4..], &1u32.to_be_bytes());
}

#[test]
fn sheet_pdf_is_well_formed() {
    let items = vec![
        SheetItem {
            qr_text: "rrnp:b/AAAAAAAA/1/2/abc".to_string(),
            caption: vec!["AAAAAAAA  1/2".to_string(), "bundle".to_string()],
        },
        SheetItem {
            qr_text: "rrnp:b/AAAAAAAA/2/2/def".to_string(),
            caption: vec!["AAAAAAAA  2/2".to_string(), "bundle".to_string()],
        },
    ];
    let pdf = render_sheet_pdf(&items, Some(FROM_LINE)).expect("render");
    assert!(pdf.starts_with(b"%PDF-1.4"));
    assert!(pdf.ends_with(b"%%EOF\n"));
    let s = String::from_utf8_lossy(&pdf);
    assert!(s.contains("/Type /Catalog"));
    assert!(s.contains("startxref"));
    assert!(
        s.contains("(From: ____"),
        "a line for the courier to fill in"
    );
}

#[test]
fn card_pdf_renders() {
    let pdf = render_card_pdf(
        "Railroad Network — Member Credential",
        "rrn1exampleaddress",
        &[
            "name    Alice".to_string(),
            "address rrn1example".to_string(),
        ],
    )
    .expect("render");
    assert!(pdf.starts_with(b"%PDF-1.4"));
    assert!(pdf.ends_with(b"%%EOF\n"));
}

#[test]
fn multipart_header_parses() {
    let (kind, id8, index, count) =
        parse_multipart_header("rrnp:b/Ab_cD3fg/2/7/somedata").expect("parse");
    assert_eq!(kind, 'b');
    assert_eq!(id8, "Ab_cD3fg");
    assert_eq!(index, 2);
    assert_eq!(count, 7);
    assert!(parse_multipart_header("rrncert:abc").is_none());
}

#[test]
fn pdf_escape_neutralizes_delimiters() {
    assert_eq!(pdf_escape("a(b)c\\d"), "a\\(b\\)c\\\\d");
    assert_eq!(pdf_escape("Common — €"), "Common ? ?");
}

#[test]
fn short_hash_never_panics_on_multibyte_input() {
    // Scanned text can carry multi-byte chars straddling the 8th / (len-4)th
    // byte; short_hash must slice by char, not byte (finding: no CLI abort).
    for s in [
        "rrn1€€€€€€€€€€",
        "———————————————",
        "a",
        "🚂🚂🚂🚂🚂🚂🚂🚂🚂🚂",
    ] {
        let _ = short_hash(s); // must not panic
    }
    assert_eq!(short_hash("short"), "short");
    assert_eq!(short_hash("0123456789abcdef0123"), "01234567…0123");
}

#[test]
fn crc32_and_adler32_known_answers() {
    // CRC-32/IEEE and Adler-32 vectors — a regression here silently corrupts
    // every generated PNG, so pin the checksums.
    assert_eq!(crc32(b"IEND"), 0xAE42_6082);
    assert_eq!(crc32(b""), 0);
    assert_eq!(adler32(b""), 1);
    assert_eq!(adler32(b"abc"), 0x024d_0127);
}

#[test]
fn wrap_breaks_on_char_boundary() {
    assert_eq!(wrap("abc", 8), vec!["abc"]);
    assert_eq!(wrap("abcdefghij", 4), vec!["abcd", "efgh", "ij"]);
    // Multi-byte chars are never split.
    assert_eq!(wrap("€€€€€", 2), vec!["€€", "€€", "€"]);
}

#[test]
fn read_payloads_dedups_rescan_and_reports_bad_lines() {
    // A complete multi-part group, scanned twice (a common re-read), plus one
    // mangled line among the good ones. Expect: exactly one recovered payload for
    // the group (no phantom "incomplete"), and the bad line reported — never an
    // abort that hides the good payload.
    let fixture = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../rrn-protocol/tests/fixtures/paper/multipart_bundle.txt"
    );
    let group = std::fs::read_to_string(fixture).expect("read fixture");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scanned.txt");
    // group, then a garbage certificate line, then the whole group again.
    std::fs::write(&path, format!("{group}\nrrncert:!!not-base64!!\n{group}\n")).unwrap();

    let payloads = read_payloads(&[path]).expect("read_payloads must not abort");
    let complete: Vec<_> = payloads.iter().filter(|p| p.bytes.is_some()).collect();
    assert_eq!(complete.len(), 1, "the re-scanned group is deduped to one");
    assert!(
        payloads.iter().any(|p| p.note.is_some()),
        "the mangled certificate line is reported, not fatal"
    );
    assert!(
        payloads.iter().all(|p| p.missing.is_empty()),
        "no phantom incomplete group from the re-scan"
    );
}

fn read(lines: &[&str]) -> Vec<Payload> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scanned.txt");
    std::fs::write(&path, lines.join("\n")).unwrap();
    read_payloads(&[path]).unwrap()
}

#[test]
fn a_rejected_line_keeps_the_pages_already_read() {
    let pages = encode_chunks(PaperKind::Bundle, &[1; 1000]).unwrap();
    let misread = format!("{}!", pages[1]);
    let found = read(&[&pages[0], &misread, &pages[1]]);
    assert_eq!(found.len(), 1);
    assert!(found[0].bytes.is_some());

    // With no good copy of the page, it is reported once, as incomplete.
    let found = read(&[&pages[0], &misread]);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].missing, [2]);
}

#[test]
fn a_misread_header_does_not_hide_a_delivery() {
    let pages = encode_chunks(PaperKind::Bundle, &[1; 1000]).unwrap();
    let as_receipt = pages[0].replacen(":b/", ":r/", 1);
    let miscounted = pages[0].replacen("/1/2/", "/1/3/", 1);

    // Never completed, it still counts as what may be a delivery.
    let found = read(&[&as_receipt, &pages[1]]);
    assert_eq!(found.len(), 1);
    assert!(found[0].kind == PayloadKind::Unknown);
    assert_eq!(found[0].missing.len(), 1);

    // Scanned again, it completes, and nothing else is said of it.
    for bad in [&as_receipt, &miscounted] {
        let found = read(&[bad, &pages[1], &pages[0], &pages[1]]);
        assert_eq!(found.len(), 1);
        assert!(found[0].bytes.is_some());
    }
}

#[test]
fn a_wrong_page_read_first_gives_way_to_a_good_one() {
    let pages = encode_chunks(PaperKind::Bundle, &[1; 1000]).unwrap();
    let other = encode_chunks(PaperKind::Bundle, &[2; 1000]).unwrap();
    let (head, _) = pages[0].rsplit_once('/').unwrap();
    let (_, data) = other[0].rsplit_once('/').unwrap();
    let wrong = format!("{head}/{data}");

    let found = read(&[&wrong, &pages[0], &pages[0], &pages[1]]);
    assert_eq!(found.len(), 1);
    assert!(found[0].bytes.is_some());
}

#[test]
fn a_page_misread_as_another_kind_does_not_hide_the_good_scan() {
    let page = encode_chunks(PaperKind::Bundle, &[1; 100])
        .unwrap()
        .remove(0);
    let as_receipt = page.replacen(":b/", ":r/", 1);
    let found = read(&[&as_receipt, &page, &page]);
    let deliveries = found.iter().filter(|p| p.kind == PayloadKind::Delivery);
    assert_eq!(deliveries.count(), 1);
}

// --- `show` pins station-signed artifacts to `--station` -------------------

use rrn_crypto::hash::Hash;
use rrn_crypto::keypair::Keypair;
use rrn_crypto::serialize::to_canonical_bytes;
use rrn_ledger::escrow::{CertId, RequestId};
use rrn_protocol::receipt::{DeliveryReceipt, Outcome, SignedReceipt};

fn addr_of(kp: &Keypair) -> Address {
    Address::from_public_key(kp.public_key())
}

fn pinned(station: Option<&Keypair>, receiver: Option<&Keypair>) -> ShowPins {
    ShowPins {
        station: station.map(addr_of),
        receiver: receiver.map(addr_of),
    }
}

/// A certificate for `member` signed by `signer`, as envelope bytes.
fn cert_bytes(signer: &Keypair, member: &Keypair, cap: i64, expires_at: i64) -> Vec<u8> {
    let cert = HeadroomCertificate::new(
        addr_of(member),
        cap,
        RequestId(Hash::of(b"req")),
        100,
        expires_at,
    );
    escrow::encode_certificate_envelope(&SignedPayload::sign(cert, signer))
}

/// A `{signer, sig, body}` proposal envelope.
fn proposal_bytes(signed: &SignedProposal) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("signer", CBOR::to_byte_string(signed.signer.to_bytes()));
    m.insert("sig", CBOR::to_byte_string(signed.signature.to_bytes()));
    m.insert(
        "body",
        CBOR::to_byte_string(to_canonical_bytes(signed.payload.clone())),
    );
    CBOR::from(m).to_cbor_data()
}

fn spend(
    member: &Keypair,
    receiver: &Keypair,
    cert: CertId,
    amount: i64,
    nonce: u64,
) -> SignedProposal {
    let p = TransactionProposal::new(
        addr_of(member),
        addr_of(receiver),
        amount,
        None,
        nonce,
        1_000,
        9_000,
    )
    .with_certificate(cert);
    SignedPayload::sign(p, member)
}

#[test]
fn certificate_signed_by_throwaway_key_is_not_verified() {
    let station = Keypair::generate();
    let throwaway = Keypair::generate();
    let member = Keypair::generate();
    let bytes = cert_bytes(&throwaway, &member, 1_000, 5_000);

    // No pin: the signature is self-consistent but the signer is unknown.
    let insp = inspect_certificate(&bytes, &ShowPins::default(), 1_000);
    assert_eq!(insp.json["verified"], false);
    assert_eq!(insp.json["signer_checked"], false);
    assert_eq!(insp.json["signature_valid"], true);
    assert_eq!(insp.json["signer"], addr_of(&throwaway).to_string());
    assert!(insp.text.contains("UNKNOWN key"), "{}", insp.text);
    assert!(!insp.text.contains("station signature ok"), "{}", insp.text);

    // Pinned to the real station: the other key is named.
    let insp = inspect_certificate(&bytes, &pinned(Some(&station), None), 1_000);
    assert_eq!(insp.json["verified"], false);
    assert_eq!(insp.json["signer_checked"], true);
    assert!(insp.text.contains("SIGNED BY ANOTHER KEY"), "{}", insp.text);

    // The real station's certificate verifies when pinned, until it expires.
    let real = cert_bytes(&station, &member, 1_000, 5_000);
    let insp = inspect_certificate(&real, &pinned(Some(&station), None), 1_000);
    assert_eq!(insp.json["verified"], true);
    assert!(
        insp.text.contains("station signature ok (pinned"),
        "{}",
        insp.text
    );
    let insp = inspect_certificate(&real, &pinned(Some(&station), None), 6_000);
    assert_eq!(insp.json["verified"], false);
    assert_eq!(insp.json["expired"], true);
}

#[test]
fn a_carried_receipt_shows_only_the_sheet_it_answers() {
    let station = Keypair::generate();
    let member = Keypair::generate();
    let record = Hash::of(b"record");
    let receipt = SignedReceipt::sign(
        DeliveryReceipt {
            station: addr_of(&station),
            outcomes: vec![Outcome {
                record_hash: record,
                disposition: Disposition::Admitted { seq: 7 },
            }],
            received_at: 1_000,
        },
        &station,
    );
    let sheet = Hash::of(b"sheet");
    let sealed = SealedAnswer::seal(&receipt, &member.public_key(), Some(sheet)).unwrap();

    let insp = inspect_receipt(sealed.as_bytes());
    assert_eq!(insp.json["kind"], "sealed-receipt");
    assert_eq!(insp.json["answers_sheet"], paper::hash_id8(&sheet));
    assert!(insp.json.get("outcomes").is_none(), "{}", insp.json);
    assert!(!insp.text.contains("admitted"), "{}", insp.text);

    let plain = inspect_receipt(&receipt::encode_signed(&receipt));
    assert!(plain.text.contains("not sealed"), "{}", plain.text);
}

#[test]
fn voucher_verdicts_come_from_the_shared_verifier() {
    let station = Keypair::generate();
    let member = Keypair::generate();
    let receiver = Keypair::generate();
    let cert = cert_bytes(&station, &member, 1_000, 5_000);
    let cert_id = escrow::decode_certificate_envelope(&cert)
        .unwrap()
        .payload
        .cert_id;
    let voucher = |proposal: Vec<u8>| {
        SpendVoucher {
            proposal,
            cert: cert.clone(),
        }
        .encode()
    };
    let both = pinned(Some(&station), Some(&receiver));

    let v = voucher(proposal_bytes(&spend(&member, &receiver, cert_id, 200, 1)));
    let insp = inspect_spend_voucher(&v, &both, 1_000);
    assert_eq!(insp.json["verdict"], "ok");
    assert_eq!(insp.json["verified"], true);
    assert_eq!(insp.json["cap_centi"], 1_000);
    for needed in [
        "limit is 10.00",
        "may have spent from it already",
        "no more than 10.00",
        "past the 15th",
    ] {
        assert!(insp.text.contains(needed), "{}", insp.text);
    }

    let earlier = spend(&member, &Keypair::generate(), cert_id, 987, 0);
    let mut old = dcbor::Map::new();
    old.insert("v", 1u64);
    old.insert(
        "proposal",
        dcbor::CBOR::to_byte_string(proposal_bytes(&spend(&member, &receiver, cert_id, 200, 1))),
    );
    old.insert("cert", dcbor::CBOR::to_byte_string(cert.clone()));
    old.insert(
        "history",
        vec![dcbor::CBOR::to_byte_string(proposal_bytes(&earlier))],
    );
    let old = dcbor::CBOR::from(old).to_cbor_data();
    let insp = inspect_spend_voucher(&old, &both, 1_000);
    assert_eq!(insp.json["verdict"], "ok");
    let shown = format!("{}{}{}", insp.text, insp.summary, insp.json);
    assert!(
        !shown.contains("9.87") && !shown.contains("history"),
        "{shown}"
    );

    // wrong-receiver: the voucher pays someone else.
    let stranger = Keypair::generate();
    let v = voucher(proposal_bytes(&spend(&member, &stranger, cert_id, 200, 1)));
    let insp = inspect_spend_voucher(&v, &both, 1_000);
    assert_eq!(insp.json["verdict"], "wrong-receiver");
    assert_eq!(insp.json["verified"], false);

    let v = voucher(proposal_bytes(&spend(
        &member, &receiver, cert_id, 1_100, 1,
    )));
    let insp = inspect_spend_voucher(&v, &both, 1_000);
    assert_eq!(insp.json["verdict"], "overspent");
    assert_eq!(insp.json["verified"], false);

    // bad-proposal-signature: signed by someone other than the sender.
    let mut forged = spend(&member, &receiver, cert_id, 200, 1);
    let impostor = Keypair::generate();
    forged.signer = impostor.public_key();
    forged.signature = impostor.sign(&to_canonical_bytes(forged.payload.clone()));
    let v = voucher(proposal_bytes(&forged));
    let insp = inspect_spend_voucher(&v, &both, 1_000);
    assert_eq!(insp.json["verdict"], "bad-proposal-signature");
    assert_eq!(insp.json["verified"], false);

    // A missing pin: no verdict, never verified — even for a good voucher.
    let good = voucher(proposal_bytes(&spend(&member, &receiver, cert_id, 200, 1)));
    for pins in [
        ShowPins::default(),
        pinned(Some(&station), None),
        pinned(None, Some(&receiver)),
    ] {
        let insp = inspect_spend_voucher(&good, &pins, 1_000);
        assert!(insp.json["verdict"].is_null());
        assert_eq!(insp.json["verified"], false);
        assert!(insp.text.contains("verdict: not checked"), "{}", insp.text);
    }
}

#[test]
fn a_measure_that_came_too_early_says_to_keep_the_sheet() {
    let (text, seq) = disposition_text(&Disposition::Refused {
        reason: RefusalReason::NoEmergency,
    });
    assert_eq!(
        text,
        "refused (no-emergency): keep the sheet and scan it again once an emergency is in force"
    );
    assert_eq!(seq, None);
}
