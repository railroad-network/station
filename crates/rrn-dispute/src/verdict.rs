//! The one record a dispute writes: a juror's signed verdict.
//!
//! A called juror casts a signed [`JurorVerdict`] — uphold the dispute or reject
//! it — over the disputed transaction. Who is called is *derived* (see
//! [`crate::sortition`] and [`crate::panel`]), so a verdict is the only appended
//! artifact; the tally recomputes the jury from the log and counts only verdicts
//! whose juror had been called, so a stray or gossiped verdict is inert.

use dcbor::prelude::*;
use rrn_crypto::serialize::from_canonical_bytes;
use rrn_crypto::signed::SignedPayload;
use rrn_identity::address::Address;
use rrn_ledger::transaction::TransactionId;
use rrn_storage::db::Database;
use rrn_storage::log::AppendLog;
use std::collections::{HashMap, HashSet};

use crate::panel::Ruling;
use crate::Result;

/// Discriminant string carried in a verdict's canonical CBOR.
pub(crate) const VERDICT_KIND: &str = "rrn.dispute.verdict";

/// A juror's signed ruling on a dispute.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JurorVerdict {
    /// The disputed transaction this verdict rules on.
    pub proposal_id: TransactionId,
    /// The juror casting the verdict (must have been called to the case).
    pub juror: Address,
    /// `true` to uphold the dispute (void the transfer), `false` to reject it
    /// (let the transaction settle as confirmed).
    pub uphold: bool,
    /// Unix seconds when the juror says they cast the verdict — testimony only
    /// (ADR-0022 §3). The panel seats and times the verdict by its admission time;
    /// this value is refused only when dated into the future beyond the clock-skew
    /// tolerance.
    pub cast_at: i64,
}

/// A [`JurorVerdict`] signed by the juror who cast it.
pub type SignedVerdict = SignedPayload<JurorVerdict>;

impl From<JurorVerdict> for CBOR {
    fn from(v: JurorVerdict) -> Self {
        let mut m = Map::new();
        m.insert("kind", VERDICT_KIND);
        m.insert("proposal_id", v.proposal_id);
        m.insert("juror", v.juror);
        // A binary ruling as a text discriminant, matching the house style for
        // small enumerations (e.g. governance `VoteChoice`) rather than a bare
        // CBOR bool.
        m.insert("ruling", if v.uphold { "uphold" } else { "reject" });
        m.insert("cast_at", v.cast_at);
        m.into()
    }
}

impl TryFrom<CBOR> for JurorVerdict {
    type Error = dcbor::Error;

    fn try_from(cbor: CBOR) -> std::result::Result<Self, Self::Error> {
        let map = match cbor.into_case() {
            CBORCase::Map(map) => map,
            _ => return Err(dcbor::Error::WrongType),
        };
        if map.extract::<&str, String>("kind")? != VERDICT_KIND {
            return Err(dcbor::Error::WrongType);
        }
        let uphold = match map.extract::<&str, String>("ruling")?.as_str() {
            "uphold" => true,
            "reject" => false,
            _ => return Err(dcbor::Error::WrongType),
        };
        Ok(JurorVerdict {
            proposal_id: map.extract::<&str, TransactionId>("proposal_id")?,
            juror: map.extract::<&str, Address>("juror")?,
            uphold,
            cast_at: map.extract::<&str, i64>("cast_at")?,
        })
    }
}

/// Every juror's verdict on `tx_id`, in log order — the rulings
/// [`resolve_panel`](crate::panel::resolve_panel) consumes.
///
/// Each carries its **admission** time (its log entry's `created_at`), never the
/// juror-signed [`cast_at`](JurorVerdict::cast_at) (ADR-0022 §1, §5): a
/// party-asserted timestamp must not enter window or ruling-time arithmetic.
///
/// Replay derivation: scans the log after `after_seq` (pass the dispute's admission
/// `seq`; a verdict cannot precede the dispute it rules on) for verdicts naming this
/// transaction, from a signer who is the juror they name, keeping the **first**
/// admitted per juror (a verdict is final — a later one from the same juror is
/// ignored). This is a thin read; whether a verdict *counts* is decided by the
/// panel, which only credits a verdict whose juror had been called.
pub fn verdicts(db: &Database, tx_id: &TransactionId, after_seq: u64) -> Result<Vec<Ruling>> {
    let wanted = HashMap::from([(*tx_id, after_seq)]);
    Ok(verdicts_by_dispute(db, &wanted)?
        .remove(tx_id)
        .unwrap_or_default())
}

pub(crate) fn verdicts_by_dispute(
    db: &Database,
    wanted: &HashMap<TransactionId, u64>,
) -> Result<HashMap<TransactionId, Vec<Ruling>>> {
    let mut out: HashMap<TransactionId, Vec<Ruling>> = HashMap::new();
    let Some(after) = wanted.values().copied().min() else {
        return Ok(out);
    };
    let log = AppendLog::new(db);
    let mut seen = HashSet::new();
    for entry in log.iter_kinds(after.saturating_add(1), &[VERDICT_KIND]) {
        let entry = entry?;
        let Ok(verdict) = from_canonical_bytes::<JurorVerdict>(&entry.payload.bytes) else {
            continue;
        };
        let asked = wanted.get(&verdict.proposal_id);
        if asked.is_none_or(|after_seq| entry.seq <= *after_seq) {
            continue;
        }
        // The signer must be the named juror (defends a hostile log copy).
        if Address::from_public_key(entry.payload.signer) != verdict.juror {
            continue;
        }
        if seen.insert((verdict.proposal_id, verdict.juror)) {
            out.entry(verdict.proposal_id).or_default().push(Ruling {
                juror: verdict.juror,
                uphold: verdict.uphold,
                seq: entry.seq,
                admitted_at: entry.created_at,
            });
        }
    }
    Ok(out)
}
