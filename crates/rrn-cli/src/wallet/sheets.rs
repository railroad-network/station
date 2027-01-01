//! The deliveries this wallet has made: what it wrote for a courier, and what it
//! submitted. A sealed answer names one by its id (ADR-0047).

use std::collections::HashSet;

use anyhow::{Context, Result};

use rrn_crypto::hash::Hash;
use rrn_protocol::bundle::Bundle;
use rrn_protocol::paper;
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

/// A sheet the station has said nothing about, in whole or in part.
#[derive(serde::Serialize)]
pub(super) struct Unanswered {
    /// The id its pages print.
    pub sheet: String,
    pub written_at: i64,
    /// How many of its records have had no answer.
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
        let records = if carried {
            Bundle::decode(bundle)
                .context("read the bundle just written")?
                .entries
                .iter()
                .filter_map(|e| Some(hex(&e.to_signed().ok()?.payload.record_hash().to_bytes())))
                .collect()
        } else {
            Vec::new()
        };
        let mut sheets = self.sheets()?;
        sheets.push(Sheet {
            id: hex(&Hash::of(bundle).to_bytes()),
            written_at: now(),
            records,
        });
        self.set_meta(K_SHEETS, &serde_json::to_string(&sheets)?)
    }

    pub(super) fn made_delivery(&self, id: &Hash) -> Result<bool> {
        let id = hex(&id.to_bytes());
        Ok(self.sheets()?.iter().any(|s| s.id == id))
    }

    /// The sheets with records still waiting for the station's first word.
    pub(super) fn unanswered_sheets(&self) -> Result<Vec<Unanswered>> {
        let waiting: HashSet<String> = OutboxStore::new(&self.db)
            .all_rows(&self.author()?)?
            .iter()
            .filter(|r| r.acked_outcome.is_none() && r.last_refusal_reason.is_none())
            .map(|r| hex(&r.record_hash))
            .collect();
        self.sheets()?
            .into_iter()
            .filter_map(|sheet| {
                let records = sheet
                    .records
                    .iter()
                    .filter(|r| waiting.contains(*r))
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
}
