use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use rrn_reason::{Code, HasReason, INTERNAL};

const UPDATE: &str = "UPDATE_REGISTRY";

fn tables() -> Vec<&'static [Code]> {
    vec![
        <rrn_station::reason::StationReason as HasReason>::CODES,
        <rrn_identity::vouch::VouchAppendError as HasReason>::CODES,
        <rrn_ledger::Error as HasReason>::CODES,
        <rrn_dispute::Error as HasReason>::CODES,
        <rrn_marketplace::Error as HasReason>::CODES,
        <rrn_marketplace::listing::ListingError as HasReason>::CODES,
        <rrn_marketplace::lifecycle::LifecycleError as HasReason>::CODES,
        <rrn_marketplace::need::NeedError as HasReason>::CODES,
        <rrn_marketplace::inquiry::InquiryError as HasReason>::CODES,
        <rrn_marketplace::inquiry::RequirementUnmet as HasReason>::CODES,
        <rrn_marketplace::contract::ContractError as HasReason>::CODES,
        <rrn_governance::proposal::ProposalError as HasReason>::CODES,
        <rrn_governance::vote::VoteError as HasReason>::CODES,
        <rrn_governance::charter::CharterError as HasReason>::CODES,
        <rrn_governance::emergency::EmergencyError as HasReason>::CODES,
        <rrn_governance::tally::TallyError as HasReason>::CODES,
    ]
}

struct Entry {
    reason: &'static str,
    sent_by_methods: &'static [&'static str],
    param_units: &'static [(&'static str, &'static str)],
    sentence: &'static str,
}

const fn entry(
    reason: &'static str,
    sent_by_methods: &'static [&'static str],
    sentence: &'static str,
) -> Entry {
    with_params(reason, sent_by_methods, &[], sentence)
}

const fn with_params(
    reason: &'static str,
    sent_by_methods: &'static [&'static str],
    param_units: &'static [(&'static str, &'static str)],
    sentence: &'static str,
) -> Entry {
    Entry {
        reason,
        sent_by_methods,
        param_units,
        sentence,
    }
}

const CENTI: &str = "centicommons";
const COUNT: &str = "count";
const UNIX_TIME: &str = "unix seconds";
const BYTES: &str = "bytes";

const PAY: &str = "submit_proposal";
const CONFIRM: &str = "submit_confirmation";
const END: &str = "submit_close";
const SUBSCRIBE: &str = "submit_contract";
const CERT: &str = "cert_request";
const OWN_MONEY: &[&str] = &["balance", "transactions", "next_nonce"];
const DISPUTE: &str = "submit_dispute";
const RESPOND: &str = "submit_dispute_response";
const VERDICT: &str = "submit_verdict";
const ESCALATE: &str = "submit_escalation";
const ESCALATION_VOTE: &str = "submit_escalation_ballot";
const CASE_VOTE: &str = "submit_equivocation_ballot";
const RESEAT: &str = "submit_equivocation_reseat";
const LIST: &str = "submit_listing";
const EDIT: &str = "submit_listing_update";
const CLOSE: &str = "submit_listing_close";
const INQUIRE: &str = "submit_inquiry";
const MESSAGE: &str = "submit_inquiry_message";
const END_INQUIRY: &str = "submit_inquiry_close";
const PROPOSE: &str = "governance_submit_proposal";
const DECLARE: &str = "governance_submit_emergency_declaration";
const EMERGENCY_SIGN: &str = "governance_submit_emergency_cosign";
const COSIGN: &str = "governance_submit_cosign";
const VOTE: &str = "governance_submit_vote";
const SIGN_CHARTER: &str = "governance_submit_charter_signature";
const SECONDS: &str = "seconds";
const UNIX_SECONDS: &str = "unix_seconds";
/// The writes that wait for a member's allowance, and the bundle reply that
/// names the records which did.
const WAITS: &[&str] = &[
    PAY,
    CERT,
    "submit_vouch",
    LIST,
    EDIT,
    CLOSE,
    INQUIRE,
    MESSAGE,
    PROPOSE,
    DECLARE,
    "bundle_submit",
];

#[rustfmt::skip]
const ENTRIES: &[Entry] = &[
    entry("station.internal", &["any"],
        "Your station had a problem. Tell whoever runs it."),
    entry("station.read_only", &["any write"],
        "This station only shows records. Connect to your community’s main station to send this."),
    entry("station.listing_not_on_offer", &[INQUIRE],
        "This listing is no longer on offer."),
    entry("station.money_only", &["any"],
        "Your station paired this device for its money only: you can see your balance and payments and pay out what you hold."),
    entry("station.member_ended", &[LIST, EDIT, INQUIRE, END_INQUIRY, SUBSCRIBE],
        "A membership this needs has ended, so it can’t be done. Ask whoever runs your station."),
    entry("station.community_mismatch", &["submit_vouch", LIST],
        "This carries a name your community does not use. Sync with your station and sign it again. If that fails, update your app."),
    entry("station.confirmation_needs_standing", &[CONFIRM],
        "Confirming a payment this large needs Member standing. Build your standing first."),
    entry("station.charter_already_published", &[SIGN_CHARTER],
        "The charter already has enough signatures."),
    entry("station.own_ledger_only", OWN_MONEY,
        "You can only see your own balance and payments."),
    with_params("station.write_allowance_exhausted", WAITS,
        &[("retry_after_secs", SECONDS)],
        "You have sent your station as much as it takes from one member for now. Try again later. You can still confirm, dispute and vote."),
    with_params("station.clock_skew", &["any"],
        &[("station_time", UNIX_TIME)],
        "This phone’s clock and your station’s are more than five minutes apart. Your station says {station_time}."),
    with_params("ledger.bad_nonce", &[PAY, CERT],
        &[("expected", COUNT), ("got", COUNT)],
        "This arrived out of order. Try again. If that fails, send anything still waiting, sync with your station, then try again."),
    entry("ledger.expired", &[CONFIRM],
        "This request has expired. Ask the sender to make it again."),
    with_params("ledger.tier_not_supported", &[PAY],
        &[("tier", COUNT), ("max", COUNT)],
        "This amount is too large for one payment."),
    with_params("ledger.debt_floor_exceeded", &[PAY, CONFIRM, SUBSCRIBE, CERT],
        &[("floor_centi", CENTI), ("projected_centi", CENTI)],
        "This would take your balance to {projected_centi}, below the lowest allowed, {floor_centi}."),
    with_params("ledger.not_enrolled", &[PAY, CONFIRM, SUBSCRIBE, CERT],
        &[("projected_centi", CENTI)],
        "You’re not enrolled in this community, so you can only spend what you hold. Ask whoever runs your station."),
    entry("ledger.already_confirmed", &[CONFIRM, END],
        "This has already been confirmed."),
    entry("ledger.no_longer_open", &[CONFIRM, END],
        "This payment is no longer waiting for an answer. It was settled, cancelled or disputed."),
    entry("ledger.payment_not_taken_back", &[END],
        "You can’t take back a payment. Ask the other person to say no, or wait for it to expire."),
    entry("ledger.not_confirmed", &[DISPUTE],
        "This payment can’t be disputed now."),
    entry("ledger.not_disputed", &[RESPOND],
        "This dispute is no longer open."),
    entry("ledger.dispute_window_closed", &[DISPUTE],
        "The time to dispute this payment has passed."),
    entry("ledger.dispute_reason_too_long", &[DISPUTE, RESPOND],
        "Your text is too long. Shorten it and send it again."),
    entry("ledger.already_responded", &[RESPOND],
        "You’ve already responded to this dispute."),
    with_params("ledger.invalid_certificate_cap", &[CERT],
        &[("cap_centi", CENTI), ("max_centi", CENTI)],
        "Ask for an amount above zero and no more than {max_centi}."),
    with_params("ledger.too_many_certificates", &[CERT],
        &[("reserving", COUNT), ("max", COUNT)],
        "You already hold {reserving} certificates and the most allowed is {max}. Return one first."),
    entry("dispute.not_disputed", &[VERDICT, ESCALATE, ESCALATION_VOTE],
        "This dispute is no longer open."),
    entry("dispute.not_seated", &[VERDICT, CASE_VOTE],
        "You don’t hold a seat on this panel."),
    entry("dispute.window_closed", &[VERDICT, ESCALATE, ESCALATION_VOTE, CASE_VOTE],
        "The time for this has passed."),
    entry("dispute.already_voted", &[VERDICT, ESCALATION_VOTE, CASE_VOTE],
        "You’ve already voted."),
    entry("dispute.not_escalatable", &[ESCALATE],
        "This dispute can’t be escalated right now."),
    entry("dispute.ruled_for_you", &[ESCALATE],
        "The jury ruled your way, so only the other side can appeal."),
    entry("dispute.too_few_voters", &[ESCALATE],
        "Too few members can vote to change anything, so no vote was opened."),
    entry("dispute.already_escalated", &[ESCALATE],
        "This dispute has already gone to the community."),
    entry("dispute.voter_not_established", &[ESCALATION_VOTE],
        "Only members who were established when this went to the community can vote."),
    entry("dispute.not_reseatable", &[RESEAT],
        "This case can’t get a new jury right now."),
    entry("dispute.subject_cannot_reseat", &[RESEAT],
        "You can’t ask for a new jury on your own case."),
    entry("dispute.requester_not_established", &[RESEAT],
        "Only established members can ask for a new jury."),
    entry("marketplace.search_text_too_long", &["marketplace_search"],
        "Your search is too long. Use fewer words."),
    with_params("marketplace.listing.title_too_long", &[LIST],
        &[("bytes", BYTES), ("max", BYTES)],
        "The title is too long. Shorten it."),
    with_params("marketplace.listing.description_too_long", &[LIST, EDIT],
        &[("bytes", BYTES), ("max", BYTES)],
        "The description is too long. Shorten it."),
    entry("marketplace.lifecycle.already_created", &[LIST],
        "You’ve already published this listing."),
    entry("marketplace.lifecycle.already_closed", &[EDIT, CLOSE],
        "This listing is already closed."),
    with_params("marketplace.inquiry.message_too_long", &[INQUIRE, MESSAGE],
        &[("bytes", BYTES), ("max", BYTES)],
        "Your message is too long. Shorten it."),
    entry("marketplace.inquiry.already_opened", &[INQUIRE],
        "You’ve already sent this inquiry."),
    entry("marketplace.inquiry.already_closed", &[MESSAGE, END_INQUIRY],
        "This conversation is already closed."),
    entry("marketplace.inquiry.agreed_not_buyers_offer", &[END_INQUIRY],
        "The buyer’s offer has changed. Check it and try again."),
    entry("marketplace.inquiry.already_signed_up", &[END_INQUIRY],
        "The buyer has already signed up, so this yes can’t be taken back."),
    with_params("marketplace.contract.amount_out_of_range", &[SUBSCRIBE],
        &[("amount_centi", CENTI), ("max_centi", CENTI)],
        "A recurring service can charge at most {max_centi} each time. Agree a lower price."),
    entry("marketplace.contract.agreement_lapsed", &[SUBSCRIBE],
        "The time to sign up has passed. Ask the seller again."),
    entry("marketplace.contract.already_contracted", &[SUBSCRIBE],
        "This agreement already has a contract."),
    entry("marketplace.contract.already_terminated", &["submit_contract_termination"],
        "This contract is already ending."),
    entry("governance.proposal.author_not_established", &[PROPOSE],
        "Only members who can vote here can start a proposal."),
    entry("governance.proposal.already_proposed", &[PROPOSE],
        "You’ve already sent this proposal."),
    with_params("governance.proposal.too_many_open", &[PROPOSE],
        &[("open", COUNT), ("max", COUNT)],
        "You already have {open} proposals open. Wait for one to close."),
    with_params("governance.proposal.title_too_long", &[PROPOSE],
        &[("bytes", BYTES), ("max", BYTES)],
        "The title is too long. Shorten it."),
    with_params("governance.proposal.body_too_long", &[PROPOSE],
        &[("bytes", BYTES), ("max", BYTES)],
        "The text is too long. Shorten it."),
    with_params("governance.proposal.scope_too_long", &[PROPOSE],
        &[("bytes", BYTES), ("max", BYTES)],
        "What it applies to is too long. Shorten it."),
    entry("governance.proposal.amendment_out_of_date", &[PROPOSE],
        "The charter has changed since this was written. Start again from the new one."),
    entry("governance.proposal.charter_frozen", &[PROPOSE],
        "The charter can’t be changed during an emergency."),
    entry("governance.proposal.no_emergency", &[PROPOSE],
        "No emergency is in force, so this can’t be decided faster. You can send it again once one is."),
    with_params("governance.proposal.measure_too_long", &[PROPOSE],
        &[("max_at", UNIX_SECONDS)],
        "This measure lasts too long. Choose an end no later than {max_at}."),
    with_params("governance.proposal.measure_ends_before_vote", &[PROPOSE],
        &[("voting_ends_at", UNIX_SECONDS)],
        "This measure would end before its vote does. Choose an end after {voting_ends_at}."),
    entry("governance.proposal.author_cannot_cosign", &[COSIGN],
        "Others must co-sign your proposal."),
    entry("governance.emergency.already_cosigned", &[EMERGENCY_SIGN],
        "You’ve already signed this."),
    entry("governance.emergency.already_activated", &[EMERGENCY_SIGN],
        "The emergency is already in force."),
    entry("governance.emergency.declaration_expired", &[EMERGENCY_SIGN],
        "Too few people signed in 7 days. Someone can ask again."),
    entry("governance.emergency.declaration_dead", &[EMERGENCY_SIGN],
        "This can’t take effect. Emergencies have run too long lately."),
    with_params("governance.emergency.too_many_waiting", &[DECLARE],
        &[("open", COUNT), ("max", COUNT)],
        "You already have {open} requests waiting."),
    entry("governance.proposal.window_closed", &[COSIGN],
        "Co-signing on this proposal has closed."),
    entry("governance.proposal.cosigner_not_established", &[COSIGN],
        "Only members who were established when this proposal opened can co-sign."),
    entry("governance.proposal.already_cosigned", &[COSIGN],
        "You’ve already co-signed this proposal."),
    entry("governance.vote.outside_voting_window", &[VOTE],
        "Voting on this proposal has closed."),
    entry("governance.vote.voter_not_established", &[VOTE],
        "Only members who were established when the voter list for this proposal was fixed can vote."),
    entry("governance.vote.already_voted", &[VOTE],
        "You’ve already voted on this proposal."),
    entry("governance.charter.non_founder_signer", &[SIGN_CHARTER],
        "Only the declared founders can sign this charter."),
    entry("governance.charter.bad_signature", &[SIGN_CHARTER],
        "The charter you signed doesn’t match the station’s. Open it again and sign."),
    entry("governance.charter.already_signed", &[SIGN_CHARTER],
        "You’ve already signed this charter."),
];

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn declared() -> BTreeMap<&'static str, Code> {
    let mut codes = BTreeMap::new();
    for code in tables().into_iter().flatten().copied().chain([INTERNAL]) {
        assert!(
            codes.insert(code.slug, code).is_none(),
            "two variants declare {}",
            code.slug
        );
    }
    codes
}

fn json() -> String {
    let reasons: Vec<serde_json::Value> = ENTRIES
        .iter()
        .map(|e| {
            let params: serde_json::Map<String, serde_json::Value> = e
                .param_units
                .iter()
                .map(|(name, unit)| (name.to_string(), (*unit).into()))
                .collect();
            serde_json::json!({
                "reason": e.reason,
                "params": params,
                "methods": e.sent_by_methods,
                "sentence": e.sentence,
            })
        })
        .collect();
    let registry = serde_json::json!({ "reasons": reasons });
    format!("{}\n", serde_json::to_string_pretty(&registry).unwrap())
}

fn markdown() -> String {
    let mut out = String::from(
        "# RPC error reasons\n\n\
         Generated by `crates/rrn-station/tests/it/reason_registry.rs`. Do not edit.\n\
         The same content for programs is in `rpc-error-reasons.json`.\n\n\
         A refusal on the operator socket or the member channel may carry `reason` and\n\
         `params` beside `code` and `message` (ADR-0037 §1). A slug is never renamed.\n\
         Every param is an integer.\n\n\
         A reader shows its own sentence for a `reason` it knows. With no `reason`, or\n\
         one it does not know, it chooses by `code`: `-32010` is a read-only station,\n\
         `-32603` is a station problem, anything else is a refusal. `station.internal`\n\
         has no detail, so a reader may show `message` with it as diagnostic text.\n\n\
         Only refusals a member can meet from the phone app or `rrn wallet` and act on\n\
         have a code. The sentences are the English a member needs, not text the station\n\
         sends.\n\n\
         | Reason | Params | Sent by | What a member reads |\n\
         |---|---|---|---|\n",
    );
    for e in ENTRIES {
        let params: Vec<String> = e
            .param_units
            .iter()
            .map(|(name, unit)| format!("`{name}` ({unit})"))
            .collect();
        let methods: Vec<String> = e.sent_by_methods.iter().map(|m| format!("`{m}`")).collect();
        writeln!(
            out,
            "| `{}` | {} | {} | {} |",
            e.reason,
            params.join(", "),
            methods.join(", "),
            e.sentence
        )
        .unwrap();
    }
    out
}

#[test]
fn every_declared_code_has_one_entry_and_every_entry_a_code() {
    let declared = declared();
    let mut listed = BTreeSet::new();
    for e in ENTRIES {
        assert!(listed.insert(e.reason), "{} is listed twice", e.reason);
        let code = declared
            .get(e.reason)
            .unwrap_or_else(|| panic!("no variant declares {}", e.reason));
        let names: BTreeSet<&str> = e.param_units.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            code.params.iter().copied().collect(),
            "params of {}",
            e.reason
        );
        for (name, unit) in e.param_units {
            assert_eq!(
                name.ends_with("_centi"),
                *unit == CENTI,
                "{}: `{name}` ends in _centi exactly when it is an amount",
                e.reason
            );
        }
        for placeholder in e.sentence.split('{').skip(1) {
            let name = placeholder.split('}').next().unwrap();
            assert!(names.contains(name), "{} has no param {name}", e.reason);
        }
    }
    let unlisted: Vec<_> = declared.keys().filter(|s| !listed.contains(*s)).collect();
    assert!(unlisted.is_empty(), "codes with no entry: {unlisted:?}");
}

#[test]
fn every_table_in_the_workspace_is_published() {
    let mut declarations = 0;
    let mut dirs = vec![workspace().join("crates")];
    while let Some(dir) = dirs.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap();
            if path.is_dir() {
                if !["rrn-reason", "tests", "target"].contains(&name) {
                    dirs.push(path);
                }
            } else if name.ends_with(".rs") {
                let source = std::fs::read_to_string(&path).unwrap();
                declarations += source.matches("rrn_reason::reasons! {").count();
            }
        }
    }
    assert_eq!(
        declarations,
        tables().len(),
        "add the new table to `tables`"
    );
}

#[test]
fn the_published_registry_is_current() {
    for (name, generated) in [
        ("rpc-error-reasons.md", markdown()),
        ("rpc-error-reasons.json", json()),
    ] {
        let path = workspace().join("docs/spec").join(name);
        if std::env::var_os(UPDATE).is_some() {
            std::fs::write(&path, &generated).unwrap();
        }
        let committed = std::fs::read_to_string(&path).unwrap_or_default();
        assert_eq!(
            committed, generated,
            "docs/spec/{name} is stale; rerun this test with {UPDATE}=1"
        );
    }
}
