//! The deliveries this wallet has made: what it wrote for a courier, and what it
//! submitted. A sealed answer names one by its id (ADR-0047).

use std::collections::HashSet;

use anyhow::{Context, Result};

use rrn_crypto::hash::Hash;
use rrn_protocol::bundle::Bundle;
use rrn_protocol::paper;
use rrn_protocol::receipt::SignedReceipt;
use rrn_storage::outbox::OutboxStore;

use super::{hex, now, parse_hash, Wallet};

const K_SHEETS: &str = "sheets";

#[derive(serde::Serialize, serde::Deserialize)]
struct Sheet {
    /// The delivery id, hex: Blake3 of the bundle's bytes.
    id: String,
    written_at: i64,
    /// The records handed to a courier, hex. None for a submit, which the
    /// station answers on the spot.
    records: Vec<String>,
}

/// A sheet with records still waiting and no carried answer naming it read. The
/// station may have answered them over `sync` or `submit`, which name no sheet.
#[derive(serde::Serialize)]
pub(super) struct Unanswered {
    /// The id its pages print.
    pub sheet: String,
    pub written_at: i64,
    /// How many of its records are still waiting.
    pub records: usize,
}

impl Wallet {
    fn sheets(&self) -> Result<Vec<Sheet>> {
        match self.meta(K_SHEETS)? {
            Some(stored) => serde_json::from_str(&stored).context("read the stored sheets"),
            None => Ok(Vec::new()),
        }
    }

    /// Remembers that this wallet made the delivery `bundle`. `carried` is true
    /// when a courier takes it, so that it is listed until it is answered.
    pub(super) fn remember_delivery(&self, bundle: &[u8], carried: bool) -> Result<()> {
        let records: Vec<String> = if carried {
            Bundle::decode(bundle)
                .context("read the bundle just written")?
                .entries
                .iter()
                .filter_map(|e| Some(hex(&e.to_signed().ok()?.payload.record_hash().to_bytes())))
                .collect()
        } else {
            Vec::new()
        };
        let unfinished = self.unfinished_records()?;
        let mut sheets = self.sheets()?;
        for sheet in &mut sheets {
            sheet.records.retain(|r| unfinished.contains(r));
        }
        let id = hex(&Hash::of(bundle).to_bytes());
        // The same bytes written again within a second are the same delivery.
        match sheets.iter_mut().find(|s| s.id == id) {
            Some(made) if made.records.is_empty() => made.records = records,
            Some(_) => {}
            None => sheets.push(Sheet {
                id,
                written_at: now(),
                records,
            }),
        }
        self.store_sheets(&sheets)
    }

    pub(super) fn made_delivery(&self, id: &Hash) -> Result<bool> {
        let id = hex(&id.to_bytes());
        Ok(self.sheets()?.iter().any(|s| s.id == id))
    }

    /// Takes off the sheet an answer names the records the answer speaks of.
    /// Nothing signs that name, so this changes what `status` lists and nothing
    /// else.
    pub(super) fn sheet_answered(&self, id: &Hash, receipt: &SignedReceipt) -> Result<()> {
        let id = hex(&id.to_bytes());
        let answered: HashSet<String> = receipt
            .payload
            .outcomes
            .iter()
            .map(|o| hex(&o.record_hash.to_bytes()))
            .collect();
        let mut sheets = self.sheets()?;
        for sheet in sheets.iter_mut().filter(|s| s.id == id) {
            sheet.records.retain(|r| !answered.contains(r));
        }
        self.store_sheets(&sheets)
    }

    /// The sheets with records still pending that no carried answer naming them
    /// has been read for.
    pub(super) fn unanswered_sheets(&self) -> Result<Vec<Unanswered>> {
        let unfinished = self.unfinished_records()?;
        self.sheets()?
            .into_iter()
            .filter_map(|sheet| {
                let records = sheet
                    .records
                    .iter()
                    .filter(|r| unfinished.contains(*r))
                    .count();
                (records > 0).then(|| {
                    Ok(Unanswered {
                        sheet: paper::hash_id8(&Hash::from_bytes(parse_hash(&sheet.id)?)),
                        written_at: sheet.written_at,
                        records,
                    })
                })
            })
            .collect()
    }

    /// The records of this wallet's outbox with no final answer.
    fn unfinished_records(&self) -> Result<HashSet<String>> {
        Ok(OutboxStore::new(&self.db)
            .all_rows(&self.author()?)?
            .iter()
            .filter(|r| r.acked_outcome.is_none())
            .map(|r| hex(&r.record_hash))
            .collect())
    }

    fn store_sheets(&self, sheets: &[Sheet]) -> Result<()> {
        self.set_meta(K_SHEETS, &serde_json::to_string(sheets)?)
    }
}
