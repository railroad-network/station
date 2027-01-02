//! Saying no to a payment or a request, taking a request back (ADR-0057), and
//! saying how one ended unpaid.

use std::collections::{BTreeMap, BTreeSet};

use rrn_ledger::state::CancelReason;
use rrn_ledger::transaction::{ProposalClose, SignedProposalClose};
use rrn_station::rpc::TransactionRow;
use rrn_station::rpc_envelope::TIMESTAMP_SKEW_SECS;

use super::*;

/// The payments and requests `sync` has already said ended unpaid.
const K_TOLD_ENDED: &str = "told_ended";

/// The most endings one `sync` spells out.
const ENDINGS_NAMED: usize = 5;

/// How long past `expires_at` before this wallet calls a row expired. The
/// station still takes a yes for the first margin, and this machine's clock may
/// be the second ahead of the station's.
const EXPIRED_AFTER_SECS: i64 = CLOCK_SKEW_TOLERANCE_SECS + TIMESTAMP_SKEW_SECS;

/// A close's record hash is fixed by what it answers and who signs, so this
/// names the payment for a receipt that arrives after the row is gone.
pub(super) fn close_of_key(record_hash: &[u8; 32]) -> String {
    format!("close_of:{}", hex(record_hash))
}

pub(super) fn said_no_key(tx_id: &str) -> String {
    format!("said_no:{tx_id}")
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OnStation {
    Closed,
    /// With how long after a yes the payment could be contested, which a
    /// station too old to say leaves out.
    Waiting {
        window_secs: Option<u64>,
    },
    Confirmed,
    Silent,
}

impl OnStation {
    pub(super) fn is_waiting(self) -> bool {
        matches!(self, OnStation::Waiting { .. })
    }
}

/// A member's own answer to a proposal, as their outbox holds it.
#[derive(Clone, Copy)]
pub(super) enum Reply {
    Yes,
    No,
}

impl Reply {
    fn to(self, row: &OutboxRow) -> Option<String> {
        match self {
            Reply::Yes => confirmed_id(row),
            Reply::No => closed_id(row),
        }
    }

    fn word(self) -> &'static str {
        match self {
            Reply::Yes => "yes",
            Reply::No => "no",
        }
    }
}

/// The proposal the member's own close in `row` ends.
pub(super) fn closed_id(row: &OutboxRow) -> Option<String> {
    let close: ProposalClose =
        rrn_crypto::serialize::from_canonical_bytes(&own_record(row)?).ok()?;
    Some(hex(&close.proposal_id.0.to_bytes()))
}

/// What a refusal of a member's close means, where it is not what the same
/// reason means for another record.
pub(super) fn refused_words(reason: RefusalReason) -> Option<&'static str> {
    match reason {
        RefusalReason::AlreadyConfirmed => Some(
            "it had already been confirmed, and if that was a mistake it can be disputed before \
             it settles",
        ),
        RefusalReason::TransactionClosed => Some("it was no longer waiting"),
        // A no spends nothing: the station answers this only to a wallet
        // paired for paying out.
        RefusalReason::NotEnrolled => Some(
            "this wallet is paired for paying out only, so it cannot send this itself: `rrn \
             wallet export` it and have it carried",
        ),
        _ => None,
    }
}

/// How a listed payment or request ended with nothing paid.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Ended {
    SaidNo,
    Withdrawn,
    /// Nobody answered in time. The station lists it as pending for good.
    Expired,
}

/// How `row` ended with nothing paid, if it has.
pub(crate) fn ended(row: &TransactionRow, now: i64) -> Option<Ended> {
    let reason = row.cancel_reason.as_deref();
    match row.state.as_str() {
        "cancelled" if reason == Some(CancelReason::RejectedByReceiver.tag()) => {
            Some(Ended::SaidNo)
        }
        "cancelled" if reason == Some(CancelReason::WithdrawnBySender.tag()) => {
            Some(Ended::Withdrawn)
        }
        "pending" => row
            .expires_at
            .filter(|until| now > until.saturating_add(EXPIRED_AFTER_SECS))
            .map(|_| Ended::Expired),
        _ => None,
    }
}

impl Ended {
    pub(crate) fn state(self) -> &'static str {
        match self {
            Ended::SaidNo => "said no",
            Ended::Withdrawn => "withdrawn",
            Ended::Expired => "expired",
        }
    }

    /// Whether the member `row` is listed to did it, where someone did.
    pub(crate) fn by_me(self, row: &TransactionRow) -> Option<bool> {
        match self {
            Ended::SaidNo => Some(row.direction == "in"),
            Ended::Withdrawn => Some(row.direction == "out"),
            Ended::Expired => None,
        }
    }
}

/// Whether `row` moves money from its sender, and so is not a request. Its
/// amount is what it does to the balance of the member it is listed to.
fn is_payment(row: &TransactionRow) -> bool {
    match row.direction.as_str() {
        "out" => row.amount_centi < 0,
        _ => row.amount_centi > 0,
    }
}

/// What `sync` says of `row`, unless the member ended it themselves. `queued`
/// is an answer of theirs the station has not had.
fn ending_line(row: &TransactionRow, how: Ended, queued: Option<Reply>) -> Option<String> {
    if how.by_me(row) == Some(true) || matches!(queued, Some(Reply::No)) {
        return None;
    }
    let before = match queued {
        Some(_) => "your yes reached your station",
        None => "you confirmed it",
    };
    let them = display::one_line(&row.counterparty_address);
    let amount = fmt_commons(row.amount_centi.saturating_abs());
    Some(match (how, row.direction == "out", is_payment(row)) {
        (Ended::SaidNo, _, true) => {
            let kept = row.cert_id.as_ref().map_or_else(String::new, |_| {
                format!(
                    " The {amount} stays used on your certificate; ask for a new one when you \
                     are online."
                )
            });
            format!("{them} said no to your payment of {amount}: nothing was paid.{kept}")
        }
        (Ended::SaidNo, _, false) => {
            format!("{them} said no to your request for {amount}: nothing was paid.")
        }
        (Ended::Withdrawn, _, _) => {
            format!("{them} took back their request for {amount}: you pay nothing.")
        }
        (Ended::Expired, true, true) => {
            format!("your payment of {amount} to {them} expired unconfirmed: nothing was paid.")
        }
        (Ended::Expired, true, false) => {
            format!("your request to {them} for {amount} expired: nothing was paid.")
        }
        (Ended::Expired, false, true) => {
            format!(
                "the payment of {amount} from {them} expired before {before}: you were not paid."
            )
        }
        (Ended::Expired, false, false) => {
            format!("{them}'s request for {amount} expired before {before}: you pay nothing.")
        }
    })
}

/// Endings `sync` has not said yet.
#[derive(Default)]
pub(super) struct News {
    lines: Vec<String>,
    pub(super) json: Vec<serde_json::Value>,
    told: BTreeSet<String>,
}

impl News {
    /// The lines to add to what `sync` prints.
    pub(super) fn text(&self) -> String {
        let mut text: String = self
            .lines
            .iter()
            .take(ENDINGS_NAMED)
            .map(|line| format!("\n{line}"))
            .collect();
        let more = self.lines.len().saturating_sub(ENDINGS_NAMED);
        if more > 0 {
            text.push_str(&format!(
                "\nand {more} more ended unpaid: see `rrn wallet transactions`."
            ));
        }
        text
    }
}

/// What `transactions` adds under the list: each payment or request `confirm`
/// would still sign for, under its whole id.
pub(super) fn waiting_for_you(
    rows: &[TransactionRow],
    queued: &BTreeMap<String, Reply>,
    now: i64,
) -> String {
    let mut waiting: Vec<&TransactionRow> = rows
        .iter()
        .filter(|row| row.direction == "in" && row.state == "pending")
        .filter(|row| {
            row.expires_at
                .is_none_or(|until| now <= until.saturating_add(CLOCK_SKEW_TOLERANCE_SECS))
        })
        .collect();
    if waiting.is_empty() {
        return String::new();
    }
    let mut text = "\n\nwaiting for your answer:".to_string();
    for row in &waiting {
        let them = display::one_line(&row.counterparty_address);
        let amount = fmt_commons(row.amount_centi.saturating_abs());
        let what = if is_payment(row) {
            format!("{them} pays you {amount}")
        } else {
            format!("{them} asks you for {amount}")
        };
        let answered = queued.get(&row.id).map_or_else(String::new, |reply| {
            format!(
                ": your {} is queued, so `rrn wallet submit` or `export` it",
                reply.word()
            )
        });
        text.push_str(&format!(
            "\n  {}  {what}{answered}",
            display::one_line(&row.id)
        ));
    }
    waiting.retain(|row| !queued.contains_key(&row.id));
    if waiting.iter().any(|row| is_payment(row)) {
        text.push_str(
            "\nAccept before you hand anything over: a payment is yours only once your station \
             has your yes, so run `rrn wallet confirm <id>` and then `rrn wallet submit` first. \
             `rrn wallet decline <id>` says no.",
        );
    }
    if waiting.iter().any(|row| !is_payment(row)) {
        text.push_str(
            "\n`rrn wallet confirm <id> --accept-debit` pays a request; `rrn wallet decline \
             <id>` declines it.",
        );
    }
    text
}

/// Asks before something that cannot be undone, and takes only `word` for it.
pub(super) fn ask(question: &str, word: &str) -> Result<()> {
    eprintln!("{question}");
    eprint!("Type \"{word}\" to go on: ");
    std::io::stderr().flush().ok();
    let mut answer = String::new();
    std::io::stdin()
        .read_line(&mut answer)
        .context("read the answer")?;
    if answer.trim() != word {
        bail!("nothing was signed");
    }
    Ok(())
}

/// Says that a no or a take-back the member asks for again already stands.
fn already_closed(fmt: Format, tx_id: &str, done: &str) -> Result<()> {
    crate::emit(fmt, &json!({ "tx_id": tx_id, "state": "admitted" }), |_| {
        Ok(format!("already {done} {tx_id}: the station has it"))
    })
}

impl Wallet {
    /// The member's answers this home still has to deliver, by transaction.
    pub(super) fn queued_answers(&self) -> Result<BTreeMap<String, Reply>> {
        let pending = OutboxStore::new(&self.db).pending(&self.author()?, None)?;
        Ok(pending
            .iter()
            .filter_map(|row| {
                [Reply::Yes, Reply::No]
                    .into_iter()
                    .find_map(|reply| Some((reply.to(row)?, reply)))
            })
            .collect())
    }

    /// Stops before signing `reply` where the station no longer lists `tx_id` as
    /// waiting, whoever answered it: this home forgets what it has delivered,
    /// and never knew what the phone did. A replica lists nobody's payments.
    pub(super) async fn stop_unless_waiting(
        &self,
        keypair: &Keypair,
        tx_id: &str,
        reply: Reply,
    ) -> Result<OnStation> {
        let client = self.client()?;
        let address = self.address()?.to_string();
        let listed = self
            .call(
                &client,
                keypair,
                "transactions",
                &json!({ "address": address }),
            )
            .await?;
        let rows: Vec<TransactionRow> = serde_json::from_value(listed["transactions"].clone())
            .context("decode transactions")?;
        let Some(row) = rows.iter().find(|row| row.id == tx_id) else {
            return Ok(OnStation::Silent);
        };
        let refusing = matches!(reply, Reply::No);
        let mine = ended(row, now()).and_then(|how| how.by_me(row)) == Some(true);
        match row.state.as_str() {
            "pending" => Ok(OnStation::Waiting {
                window_secs: row.settlement_window_secs,
            }),
            "cancelled" if refusing && mine => Ok(OnStation::Closed),
            "cancelled" => bail!(
                "not signed: {tx_id} is no longer waiting. `rrn wallet transactions` shows how \
                 it ended."
            ),
            // A second yes is the station's to answer.
            "confirmed" | "settled" | "disputed" if !refusing => Ok(OnStation::Confirmed),
            _ if !refusing => Ok(OnStation::Silent),
            "confirmed" => bail!(
                "not signed: {tx_id} has already been confirmed. If that was a mistake, dispute \
                 it before it settles."
            ),
            state => bail!(
                "not signed: {tx_id} is {}, so it is no longer waiting.",
                display::one_line(state)
            ),
        }
    }

    /// Refuses to sign one answer to `tx_id` while this home holds the other.
    pub(super) fn stop_if_answered(
        &self,
        tx_id: &str,
        earlier: Reply,
        listed: OnStation,
    ) -> Result<bool> {
        let rows = OutboxStore::new(&self.db).all_rows(&self.author()?)?;
        let answers: Vec<&OutboxRow> = rows
            .iter()
            .filter(|row| earlier.to(row).as_deref() == Some(tx_id))
            .collect();
        let word = earlier.word();
        let said = match earlier {
            Reply::Yes => "you already said yes",
            Reply::No => "you said no",
        };
        if let Some(row) = answers.iter().find(|row| row.acked_outcome.is_none()) {
            bail!(
                "not signed: {said} to {tx_id}, and that is queued here. Of a yes and a no, the \
                 first to reach your station stands. To change your answer, stop sending the \
                 {word} with `rrn wallet abandon {}` and run this again; a copy already carried \
                 may still arrive.",
                short_hex(&row.record_hash)
            );
        }
        let delivered = answers.iter().any(|row| arrived(row));
        if delivered && !listed.is_waiting() {
            if listed == OnStation::Confirmed {
                bail!(
                    "not signed: {tx_id} has already been confirmed: `rrn wallet transactions` \
                     shows how it stands."
                );
            }
            let after = match earlier {
                Reply::Yes => " If that was a mistake, dispute it before it settles.",
                Reply::No => " It is final.",
            };
            bail!("not signed: {said} to {tx_id}, and your station has it.{after}");
        }
        if answers
            .iter()
            .any(|row| row.acked_outcome == Some(AckOutcome::Abandoned))
        {
            eprintln!(
                "note: you stopped sending a {word} to {tx_id}. If a copy was already carried, \
                 whichever of your two answers reaches the station first stands."
            );
        }
        Ok(delivered)
    }

    /// Says no to a payment or a request made to this member. It signs only
    /// over a proposal it has checked that is addressed to them, so never over
    /// a payment of their own.
    pub(super) async fn cmd_decline(
        &self,
        fmt: Format,
        tx_id: Option<&str>,
        from: Option<&Path>,
    ) -> Result<()> {
        let now = now();
        let own = self.address()?;
        let expected = tx_id
            .map(|t| parse_hash(t).map(|h| TransactionId(Hash::from_bytes(h))))
            .transpose()?;
        let (proposal, _, online_key) = self
            .proposal_to_answer("decline", expected, from, &own, now)
            .await?;
        let p = &proposal.payload;
        let tx_id = hex(&p.id.to_bytes());
        if p.sender == own {
            bail!(
                "you sent this, so it is not yours to decline. A request of yours: `rrn wallet \
                 take-back {tx_id}`. A payment cannot be taken back."
            );
        }
        if p.receiver != own {
            bail!("this proposal is not addressed to you");
        }
        self.require_signable()?;
        let listed = match &online_key {
            Some(keypair) => self.stop_unless_waiting(keypair, &tx_id, Reply::No).await?,
            None => OnStation::Silent,
        };
        if listed == OnStation::Closed {
            return already_closed(fmt, &tx_id, "said no to");
        }
        self.stop_if_answered(&tx_id, Reply::Yes, listed)?;
        let them = p.sender;
        let amount = fmt_commons(p.amount_centi.saturating_abs());
        let (summary, question, word) = if p.amount_centi > 0 {
            (
                format!("{them} pays you {amount}"),
                format!(
                    "Say no to {amount} from {them}? You will not be paid, and they will see \
                     that you said no. This is final: they would have to send it again."
                ),
                "say no",
            )
        } else {
            (
                format!("{them} asks you for {amount}"),
                format!(
                    "Decline the request for {amount} from {them}? You pay nothing, and they \
                     will see that you said no. This is final."
                ),
                "decline",
            )
        };
        eprintln!(
            "{summary}\n  memo: {}",
            display::one_line(p.memo.as_deref().unwrap_or("(none)"))
        );
        ask(&question, word)?;
        let keypair = match online_key {
            Some(k) => k,
            None => self.unlock()?,
        };
        self.queue_close(fmt, &keypair, p.id, "said no to", listed)
    }

    /// Takes back a request for money this member made. A payment is never
    /// signed for: its payer cannot end it.
    pub(super) async fn cmd_take_back(&self, fmt: Format, tx_id: &str) -> Result<()> {
        let id = TransactionId(Hash::from_bytes(parse_hash(tx_id)?));
        let own = self.address()?;
        let (proposal, keypair) = self
            .fetch_proposal(
                &id,
                "the station is not reachable (no paired URL), and `take-back` reads the request \
                 from it",
            )
            .await?;
        let p = &proposal.payload;
        let tx_id = hex(&p.id.to_bytes());
        if p.sender != own {
            bail!(
                "{tx_id} is not yours to take back: only its sender can. `rrn wallet decline \
                 {tx_id}` says no to one made to you."
            );
        }
        if let Some(payment) = Open::signed_here(p) {
            bail!(
                "not signed: a payment cannot be taken back. Ask {} to say no (`rrn wallet \
                 decline {tx_id}` in their wallet), or wait: unconfirmed, it ends {}.",
                p.receiver,
                refused::utc(payment.expires_at)
            );
        }
        self.require_signable()?;
        let listed = self
            .stop_unless_waiting(&keypair, &tx_id, Reply::No)
            .await?;
        if listed == OnStation::Closed {
            return already_closed(fmt, &tx_id, "took back");
        }
        let amount = fmt_commons(p.amount_centi.saturating_abs());
        ask(
            &format!(
                "Take back your request to {} for {amount}? They pay nothing, and they will see \
                 that you took it back. This is final.",
                p.receiver
            ),
            "take back",
        )?;
        self.queue_close(fmt, &keypair, p.id, "took back", listed)
    }

    /// Signs the close of `proposal_id` and queues it.
    fn queue_close(
        &self,
        fmt: Format,
        keypair: &Keypair,
        proposal_id: TransactionId,
        done: &str,
        listed: OnStation,
    ) -> Result<()> {
        let close = ProposalClose {
            proposal_id,
            closer: Address::from_public_key(keypair.public_key()),
        };
        let signed = SignedProposalClose::sign(close, keypair);
        let record_hash = Hash::of(&to_canonical_bytes(signed.payload.clone())).to_bytes();
        self.give_up_a_close_ahead_of_its_payment(&record_hash, &proposal_id)?;
        let tx_id = hex(&proposal_id.to_bytes());
        let named = [(close_of_key(&record_hash), tx_id.clone())];
        let arrived_already = match self.queue_again(&record_hash, &named, listed)? {
            Some(Queued::Arrived) => true,
            Some(Queued::Again) => false,
            None => {
                self.append_record(keypair, &signed, now(), &named)?;
                false
            }
        };
        let (state, said) = if arrived_already {
            (
                "admitted",
                format!("already {done} {tx_id}: the station has it"),
            )
        } else {
            (
                "pending",
                format!(
                    "{done} {tx_id} (pending): send it with `rrn wallet submit`, or `rrn wallet \
                     export` and have it carried. Nothing changes until your station has it."
                ),
            )
        };
        crate::emit(
            fmt,
            &json!({
                "tx_id": tx_id,
                "state": state,
                "record_hash": hex(&record_hash),
            }),
            |_| Ok(said),
        )
    }

    /// A close queued before this home carried the payment it ends (`confirm
    /// --from`) would be judged first and refused, so it is signed afresh.
    fn give_up_a_close_ahead_of_its_payment(
        &self,
        record_hash: &[u8; 32],
        proposal_id: &TransactionId,
    ) -> Result<()> {
        let author = self.author()?;
        let mut store = OutboxStore::new(&self.db);
        let rows = store.all_rows(&author)?;
        let at = |hash: [u8; 32]| rows.iter().find(|row| row.record_hash == hash);
        let payment = at(proposal_id.to_bytes()).filter(|row| row.acked_outcome.is_none());
        if let (Some(close), Some(payment)) = (at(*record_hash), payment) {
            if !arrived(close) && close.position < payment.position {
                store.supersede(&author, record_hash)?;
            }
        }
        Ok(())
    }

    /// The endings among `rows`, the writer's list, that `sync` has not said.
    pub(super) fn ending_news(&self, rows: &[TransactionRow], now: i64) -> Result<News> {
        let mut news = News {
            told: self
                .meta(K_TOLD_ENDED)?
                .and_then(|json| serde_json::from_str(&json).ok())
                .unwrap_or_default(),
            ..News::default()
        };
        let queued = self.queued_answers()?;
        for row in rows {
            let Some(how) = ended(row, now) else {
                continue;
            };
            let Some(line) = ending_line(row, how, queued.get(&row.id).copied()) else {
                continue;
            };
            if !news.told.insert(row.id.clone()) {
                continue;
            }
            news.lines.push(line);
            news.json.push(json!({
                "tx_id": row.id,
                "outcome": how.state(),
                "counterparty": row.counterparty_address,
                "amount_centi": row.amount_centi,
            }));
        }
        Ok(news)
    }

    /// Records `news` as said. Called once it has been printed.
    pub(super) fn told_of_endings(&self, news: &News) -> Result<()> {
        if news.lines.is_empty() {
            return Ok(());
        }
        self.set_meta(K_TOLD_ENDED, &serde_json::to_string(&news.told)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(direction: &str, amount_centi: i64) -> TransactionRow {
        serde_json::from_value(json!({
            "id": "ab",
            "counterparty_address": "rrn1them",
            "direction": direction,
            "amount_centi": amount_centi,
            "memo": null,
            "state": "pending",
            "oracle_tier": 1,
            "timestamp": 1_000,
            "expires_at": 2_000,
            "nonce": 0,
        }))
        .unwrap()
    }

    #[test]
    fn a_pending_row_is_expired_only_when_no_clock_could_still_confirm_it() {
        let paid = row("out", -300);
        let last_second = 2_000 + CLOCK_SKEW_TOLERANCE_SECS + TIMESTAMP_SKEW_SECS;

        assert_eq!(ended(&paid, last_second), None);
        assert_eq!(ended(&paid, last_second + 1), Some(Ended::Expired));
    }

    #[test]
    fn an_expiry_is_told_to_both_sides_in_their_own_words() {
        let said =
            |direction, amount| ending_line(&row(direction, amount), Ended::Expired, None).unwrap();

        assert!(said("out", -300).starts_with("your payment of 3.00 Commons to rrn1them"));
        assert!(said("out", 300).starts_with("your request to rrn1them for 3.00 Commons"));
        assert!(said("in", 300).ends_with("you were not paid."));
        assert!(said("in", -300).ends_with("you pay nothing."));
    }
}
