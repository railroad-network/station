//! ADR-0028, Clarification of 2027-01-01.

use std::collections::BTreeSet;
use std::io::Write;

use super::*;

/// What has shown that someone holds the key of the pinned address.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(super) enum Proof {
    Pairing,
    Certificate,
    Receipt,
}

impl Proof {
    fn words(self) -> &'static str {
        match self {
            Proof::Pairing => "a pairing",
            Proof::Certificate => "a certificate it signed",
            Proof::Receipt => "a receipt it signed",
        }
    }
}

fn receipt_from_key(station: &Address) -> String {
    format!("receipt_from:{station}")
}

fn previous_station_key(station: &Address) -> String {
    format!("{PREVIOUS_STATION}{station}")
}

const PREVIOUS_STATION: &str = "previous_station:";

/// The refused payments on record when the wallet stopped naming `station`.
fn refused_at_key(station: &Address) -> String {
    format!("refused_at:{station}")
}

impl Wallet {
    pub(super) fn station_proof(&self) -> Result<Option<Proof>> {
        if matches!(
            self.meta(K_PAIRED)?.as_deref(),
            Some("pending") | Some("yes")
        ) {
            return Ok(Some(Proof::Pairing));
        }
        if self
            .meta(&receipt_from_key(&self.pin_address()?))?
            .is_some()
        {
            return Ok(Some(Proof::Receipt));
        }
        for id in self.held_cert_ids()? {
            if let Some(cert) = self.load_cert_by_id(&id)? {
                if self.issued_by_pin(&cert)? {
                    return Ok(Some(Proof::Certificate));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn issued_by_pin(&self, cert: &escrow::SignedHeadroomCertificate) -> Result<bool> {
        Ok(&cert.signer == self.pin_address()?.public_key() && cert.verify().is_ok())
    }

    /// The stations this wallet named before.
    pub(super) fn previous_stations(&self) -> Result<Vec<String>> {
        Ok(WalletMeta::new(&self.db)
            .all()?
            .into_iter()
            .filter_map(|(k, _)| k.strip_prefix(PREVIOUS_STATION).map(str::to_string))
            .collect())
    }

    /// What a member about to continue a chain must check where the station
    /// they name cannot know all of it.
    pub(super) fn previous_station_warning(&self) -> Result<String> {
        let previous = self.previous_stations()?;
        if previous.is_empty() {
            return Ok(String::new());
        }
        Ok(format!(
            " Anything this key signed that reached {} counts too: if this home may be older \
             than that, name that station again and `sync` with it first.",
            previous.join(" or ")
        ))
    }

    pub(super) fn note_receipt_from_pin(&self) -> Result<()> {
        self.set_meta(&receipt_from_key(&self.pin_address()?), "yes")
    }

    /// Tells the member what a receipt from a station this wallet named before
    /// says, and applies none of it: it would stop the wallet carrying records
    /// to the station it names now. `false` if `signed` is not one.
    pub(super) fn read_previous_receipt(&self, signed: &receipt::SignedReceipt) -> Result<bool> {
        let signer = Address::from_public_key(*signed.signer());
        if signed.payload().station != signer
            || signed.verify().is_err()
            || self.meta(&previous_station_key(&signer))?.is_none()
        {
            return Ok(false);
        }
        eprintln!(
            "a receipt from {signer}, which this wallet named before, is not applied: it says \
             what that station did, not the one named now."
        );
        let rows = OutboxStore::new(&self.db).all_rows(&self.author()?)?;
        let payments = self.payments(&rows)?;
        for outcome in &signed.payload().outcomes {
            let hash = outcome.record_hash.to_bytes();
            let own = payments.iter().find(|p| p.signed.record_hash == hash);
            let carried = rows
                .iter()
                .find(|r| r.record_hash == hash)
                .and_then(carried_proposal);
            let what = match (own, carried) {
                (Some(p), _) => format!(
                    "{} to {}",
                    fmt_commons(p.signed.amount_centi),
                    p.signed.receiver
                ),
                (None, Some(p)) => format!("{} from {}", fmt_commons(p.amount_centi), p.sender),
                (None, None) => continue,
            };
            let did = match outcome.disposition {
                Disposition::Admitted { .. } | Disposition::Known { .. } => "admitted".to_string(),
                Disposition::Refused { reason } => format!("refused ({})", reason.as_slug()),
            };
            eprintln!("  {what}: it {did}");
        }
        Ok(true)
    }

    pub(super) fn cmd_station(&self, fmt: Format, new: Option<&str>) -> Result<()> {
        let current = self.pin_address()?;
        let Some(new) = new else {
            let proof = self.station_proof()?.map(Proof::words);
            return crate::emit(
                fmt,
                &json!({ "station_address": current.to_string(), "proved_by": proof }),
                |_| {
                    Ok(format!(
                        "station: {current}\nproved by: {}",
                        proof.unwrap_or("nothing yet")
                    ))
                },
            );
        };
        let new: Address = new
            .parse()
            .map_err(|_| anyhow!("invalid station address {new:?} (expected rrn1…)"))?;
        if new == self.address()? {
            bail!("that is your own address, not a station's; nothing changed");
        }
        if new != current {
            self.explain_change(&current, &new)?;
            eprint!("Type yes to change the station: ");
            std::io::stderr().flush().ok();
            let mut answer = String::new();
            std::io::stdin()
                .read_line(&mut answer)
                .context("read the answer")?;
            if answer.trim() != "yes" {
                bail!("nothing changed");
            }
            self.change_station(&current, &new)?;
        }
        crate::emit(
            fmt,
            &json!({
                "station_address": new.to_string(),
                "changed": new != current,
                "chain_state": self.chain_state()?,
            }),
            |_| {
                Ok(if new == current {
                    format!("this wallet already names {new}")
                } else {
                    format!(
                        "station: {new}\nNext: `rrn wallet pair --url host:port`, then `rrn \
                         wallet sync` before signing. `rrn wallet export` works now."
                    )
                })
            },
        )
    }

    fn explain_change(&self, current: &Address, new: &Address) -> Result<()> {
        let proved = self
            .station_proof()?
            .map_or("nothing has proved it", Proof::words);
        eprintln!(
            "This wallet names {current} ({proved}).\nIt would name {new}.\n\
             Check the new address with your operator in person: whoever holds its key answers \
             as your station, and its receipts mark your waiting records delivered.\n\
             Your outbox is kept, and what waits in it goes to the new station. The pairing is \
             forgotten: pair again and run `rrn wallet sync` before signing."
        );
        let payments = self.payments_a_station_may_hold()?;
        if !payments.is_empty() {
            eprintln!(
                "{current} may have admitted these payments, and this wallet cannot find out \
                 while it names another station. It may also have admitted earlier ones the \
                 wallet no longer lists. Do not pay one again without asking the receiver:"
            );
            for line in payments {
                eprintln!("  {line}");
            }
        }
        if !self.pending_ordinary_numbers()?.is_empty() {
            eprintln!(
                "A waiting payment without a certificate keeps its number. A station that has \
                 counted your payments differently refuses it, and you then sign it again."
            );
        }
        for id in self.held_cert_ids()? {
            let Some(cert) = self.load_cert_by_id(&id)? else {
                continue;
            };
            if &cert.signer != new.public_key() && self.cert_state(&id)? != CertState::Returned {
                eprintln!(
                    "Certificate {id} (cap {}) was not issued by {new}: this wallet will not \
                     spend against it there.",
                    fmt_commons(cert.payload.cap_centi)
                );
            }
        }
        Ok(())
    }

    fn payments_a_station_may_hold(&self) -> Result<Vec<String>> {
        let rows = OutboxStore::new(&self.db).all_rows(&self.author()?)?;
        let refused = self.numbering()?.refused;
        let line = |amount, way, who: &str, tx_id: &str, how| {
            format!(
                "{} {way} {who} ({}): {how}",
                fmt_commons(amount),
                &tx_id[..8]
            )
        };
        let mut listed = BTreeSet::new();
        let mut lines = Vec::new();
        for r in refused.iter().filter(|r| r.held != Some(Held::PaidNothing)) {
            let s = &r.signed;
            let how = held_words(r).unwrap_or_else(|| "refused, but may still be admitted".into());
            listed.insert(s.tx_id.clone());
            lines.push(line(s.amount_centi, "to", &s.receiver, &s.tx_id, how));
        }
        for payment in self.payments(&rows)? {
            let s = payment.signed;
            let Some(row) = rows.iter().find(|r| r.record_hash == s.record_hash) else {
                continue;
            };
            let how = match row.acked_outcome {
                None => "no answer yet",
                Some(AckOutcome::Abandoned) => "abandoned, but a copy may have been carried",
                Some(AckOutcome::Admitted | AckOutcome::Known) => "admitted",
                Some(AckOutcome::Refused) => continue,
            };
            if listed.insert(s.tx_id.clone()) {
                lines.push(line(
                    s.amount_centi,
                    "to",
                    &s.receiver,
                    &s.tx_id,
                    how.into(),
                ));
            }
        }
        for row in rows.iter().filter(|r| r.acked_outcome.is_none()) {
            if let Some(p) = carried_proposal(row) {
                lines.push(line(
                    p.amount_centi,
                    "from",
                    &p.sender.to_string(),
                    &hex(&p.id.to_bytes()),
                    "you are delivering it".into(),
                ));
            }
        }
        Ok(lines)
    }

    /// The pin is written last: stopped partway, the wallet still names
    /// `current` and has to pair with it again.
    fn change_station(&self, current: &Address, new: &Address) -> Result<()> {
        if self.head_is_trusted()? {
            self.mark_unknown(UnknownReason::StationChanged)?;
        }
        let mut numbering = self.numbering()?;
        // Only a station's own word settles what was queued for it.
        let mut left = numbering.refused.clone();
        let rows = OutboxStore::new(&self.db).all_rows(&self.author()?)?;
        for payment in self.payments(&rows)? {
            let signed = payment.signed;
            let on_record = left
                .iter()
                .any(|r| r.signed.record_hash == signed.record_hash);
            if payment.unanswered && !on_record && matches!(signed.kind, Kind::Ordinary { .. }) {
                left.push(Refused {
                    signed,
                    reason: refused::UNANSWERED.to_string(),
                    held: None,
                });
            }
        }
        self.set_meta(&refused_at_key(current), &serde_json::to_string(&left)?)?;
        if let Some(theirs) = self.meta(&refused_at_key(new))? {
            numbering.restore(
                serde_json::from_str(&theirs).context("read the stored refused payments")?,
            );
        }
        // Before the reset, for a home from before the numbers it signed were
        // kept: it counts them from the cursor.
        self.numbers_signed()?;
        // Numbers are counted by a station, and `sync` reads the new one's.
        numbering.cursor = 0;
        self.store_numbering(&numbering)?;
        let mut meta = WalletMeta::new(&self.db);
        meta.delete(K_STATION_URL)?;
        meta.delete(K_LAST_SYNC_AT)?;
        meta.delete(K_STATION_NEXT)?;
        meta.delete(&previous_station_key(new))?;
        meta.set(K_PAIRED, "no")?;
        meta.set(&previous_station_key(current), "yes")?;
        meta.set(K_STATION_ADDRESS, &new.to_string())?;
        Ok(())
    }
}
