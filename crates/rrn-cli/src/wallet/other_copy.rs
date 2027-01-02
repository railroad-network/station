//! Noticing that another copy of the key has signed, and telling the member
//! (ADR-0052).
//!
//! Two things show it: an entry in a chain head that this home did not sign,
//! and a payment number at the station above every number this home has
//! signed. Neither is an offence; both may be a thief.

use rrn_station::rpc::TransactionRow;

use super::*;

const K_OTHER_COPY: &str = "other_copy";

/// Every payment number below this was signed by this home, or the member has
/// been told that another copy used it.
const K_NUMBERS_SIGNED: &str = "numbers_signed";

/// A station head above a home known to be old, not yet judged: that waits for
/// the receipts and the station's list.
const K_UNSETTLED: &str = "other_copy_unsettled";

/// What has shown that another copy of the key signed. It is kept: from then on
/// a queued ordinary payment may be abandoned.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct OtherCopy {
    /// The latest head seen that this home did not sign.
    head: Option<String>,
    /// Set until a `sync` has printed the warning.
    untold: bool,
}

#[derive(serde::Serialize)]
pub(super) struct Waiting {
    record_hash: String,
    amount_centi: i64,
    receiver: String,
    certificate: bool,
}

fn head_key(head: ChainHead) -> String {
    format!("{}:{}", head.position, hex(&head.entry_hash))
}

impl Wallet {
    pub(super) fn other_copy(&self) -> Result<Option<OtherCopy>> {
        self.meta(K_OTHER_COPY)?
            .map(|json| serde_json::from_str(&json).context("read what showed another copy"))
            .transpose()
    }

    fn store_other_copy(&self, found: &OtherCopy) -> Result<()> {
        self.set_meta(K_OTHER_COPY, &serde_json::to_string(found)?)
    }

    /// `seen`, if this home holds a chain and did not sign that entry: it is
    /// above the home's head, or the home signed another at its position.
    pub(super) fn signed_elsewhere(&self, seen: Option<ChainHead>) -> Result<Option<ChainHead>> {
        let (Some(seen), Some(local)) = (seen, self.local_head()?) else {
            return Ok(None);
        };
        if seen.position > local.position {
            return Ok(Some(seen));
        }
        let differs = OutboxStore::new(&self.db)
            .all_rows(&self.author()?)?
            .iter()
            .any(|r| r.position == seen.position && r.entry_hash != seen.entry_hash);
        Ok(differs.then_some(seen))
    }

    /// Whether no `sync` has yet printed a warning of `head`.
    pub(super) fn untold_of(&self, head: ChainHead) -> Result<bool> {
        Ok(self
            .other_copy()?
            .is_none_or(|found| found.untold || found.head != Some(head_key(head))))
    }

    /// Records a sign of another copy, a head or, with `None`, a payment
    /// number. A head already warned of is no news.
    pub(super) fn note_other_copy(&self, head: Option<ChainHead>) -> Result<()> {
        self.note(head.map(head_key))
    }

    fn note(&self, head: Option<String>) -> Result<()> {
        let mut found = self.other_copy()?.unwrap_or_default();
        match head {
            Some(head) if found.head.as_ref() == Some(&head) => return Ok(()),
            Some(head) => found.head = Some(head),
            None => {}
        }
        found.untold = true;
        self.store_other_copy(&found)
    }

    /// Keeps `head`, above a home known to be old, until
    /// [`settle_suspicion`](Self::settle_suspicion) judges it.
    pub(super) fn suspect_other_copy(&self, head: ChainHead) -> Result<()> {
        self.set_meta(K_UNSETTLED, &head_key(head))
    }

    /// An old home is expected to be behind. It is warned only where it still
    /// has a payment queued that the station does not list, which the copy that
    /// signed above it may have made again.
    pub(super) fn settle_suspicion(&self, station: &[TransactionRow]) -> Result<()> {
        let Some(head) = self.meta(K_UNSETTLED)? else {
            return Ok(());
        };
        if !self.waiting_payments(station)?.is_empty() {
            self.note(Some(head))?;
        }
        WalletMeta::new(&self.db).delete(K_UNSETTLED)?;
        Ok(())
    }

    /// Records that the warning has been printed. Called after it has, so a
    /// `sync` stopped before then says it again.
    pub(super) fn told_of_other_copy(&self) -> Result<()> {
        let Some(mut found) = self.other_copy()? else {
            return Ok(());
        };
        found.untold = false;
        self.store_other_copy(&found)
    }

    pub(super) fn owes_other_copy_warning(&self) -> Result<bool> {
        Ok(self.other_copy()?.is_some_and(|found| found.untold))
    }

    /// The first payment number this home has neither signed nor warned of.
    pub(super) fn numbers_signed(&self) -> Result<u64> {
        if let Some(stored) = self.meta(K_NUMBERS_SIGNED)? {
            return stored.parse().context("read the numbers this home signed");
        }
        // A home from before this was kept, or a new one.
        let pending = self.pending_ordinary_numbers()?;
        let through = pending
            .last()
            .map_or(0, |number| number.saturating_add(1))
            .max(self.meta_u64(K_NONCE_CURSOR)?);
        self.set_meta(K_NUMBERS_SIGNED, &through.to_string())?;
        Ok(through)
    }

    /// The write that counts the numbers below `end` as this home's, to be
    /// committed with what signs the last of them.
    pub(super) fn numbers_signed_below(&self, end: u64) -> Result<(String, String)> {
        let end = end.max(self.numbers_signed()?);
        Ok((K_NUMBERS_SIGNED.to_string(), end.to_string()))
    }

    pub(super) fn count_numbers_below(&self, end: u64) -> Result<()> {
        let (key, value) = self.numbers_signed_below(end)?;
        self.set_meta(&key, &value)
    }

    fn queued_payments(&self) -> Result<Vec<Signed>> {
        let pending = OutboxStore::new(&self.db).pending(&self.author()?, None)?;
        Ok(self
            .payments(&pending)?
            .into_iter()
            .map(|p| p.signed)
            .filter(|s| s.amount_centi > 0)
            .collect())
    }

    /// The payments queued here that the station does not list, which `submit`
    /// and `export` still send. A request is listed before it is confirmed.
    pub(super) fn waiting_payments(&self, station: &[TransactionRow]) -> Result<Vec<Waiting>> {
        Ok(self
            .queued_payments()?
            .into_iter()
            .filter(|s| {
                let unconfirmed_request =
                    |state: &str| matches!(s.kind, Kind::Request { .. }) && state == "pending";
                !station
                    .iter()
                    .any(|row| row.id == s.tx_id && !unconfirmed_request(&row.state))
            })
            .map(|s| Waiting {
                record_hash: hex(&s.record_hash),
                amount_centi: s.amount_centi,
                receiver: s.receiver,
                certificate: matches!(s.kind, Kind::Certificate {}),
            })
            .collect())
    }

    /// What to say when the payment at `number`, which the last `sync` showed
    /// unused, is dropped while others queued here hold later numbers. The
    /// station may have the dropped one or a later one by now, so this states
    /// no fact about either, and `pay` alone says when paying again is safe.
    pub(super) fn held_behind(&self, short: &str, number: u64) -> Result<Option<String>> {
        let later: Vec<String> = self
            .queued_payments()?
            .iter()
            .filter(|s| s.number().is_some_and(|n| n > number))
            .map(|s| {
                format!(
                    "\n  {}: {} to {}",
                    &hex(&s.record_hash)[..12],
                    fmt_commons(s.amount_centi),
                    display::one_line(&s.receiver),
                )
            })
            .collect();
        Ok((!later.is_empty()).then(|| {
            format!(
                "note: {short} held payment number {number}. These are queued after it, and \
                 `rrn wallet submit` still sends them:{}\nThe station refuses one for as long as \
                 no payment has taken that number. Do not pay one again unless the station has \
                 refused it, and then run `rrn wallet sync` first.",
                later.concat()
            )
        }))
    }
}

pub(super) fn warning(waiting: &[Waiting]) -> String {
    let mut text = "Another copy of your key has signed since this wallet last synced: another \
                    computer, a restored copy or your phone. If it was you, use only one of them \
                    from now on. If it was not you, someone else has your key: tell your operator \
                    now."
        .to_string();
    if waiting.is_empty() {
        return text;
    }
    text.push_str(" Payments still queued here:");
    for payment in waiting {
        let kind = if payment.certificate {
            ", a certificate payment"
        } else {
            ""
        };
        text.push_str(&format!(
            "\n  {}: {} to {}{kind}",
            &payment.record_hash[..12],
            fmt_commons(payment.amount_centi),
            display::one_line(&payment.receiver),
        ));
    }
    text.push_str(
        "\n`submit` and `export` still send them. If another copy already paid one, `rrn wallet \
         abandon <record>` stops sending it, unless it is a certificate payment. A copy already \
         handed to a courier or the station can still arrive.",
    );
    text
}
