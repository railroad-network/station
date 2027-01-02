//! What a replacement Charter changes for members.
//!
//! The station's proposal view and the phone's amendment check describe an
//! amendment with [`charter_changes`], so a member reads the same thing on both.
//! It compares what members would have, not only what is written:
//!
//! - a number the software limits is compared by the value in force;
//! - a setting fixed at founding is listed as having no effect;
//! - a list with the same entries in another order is said to be reordered;
//! - text that looks like other text but differs has the odd characters written
//!   out as `⟨U+0430⟩`.
//!
//! `version` and `previous_hash` differ in every amendment and are not listed.
//! `created_at` is not listed either: it changes nothing for members. Two
//! Charters that differ with nothing else to list are a [`NothingToShow`] error,
//! so no caller can read an empty list as "nothing changes".

use crate::charter::{AmendmentRules, Charter, GovernanceStructure, VotingMechanism};

/// A Charter field's value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CharterValue {
    /// A percentage, a count, a number of days or of seconds.
    Number(i64),
    /// A single text.
    Text(String),
    /// A list of clauses or of founder addresses.
    List(Vec<String>),
}

/// What a written change does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChangeEffect {
    /// Members get the new value in place of the old one.
    AsWritten,
    /// The software limits the number, so what members have goes from `from` to
    /// `to`.
    InForce {
        /// The value in force under the replaced Charter.
        from: i64,
        /// The value in force under the replacement.
        to: i64,
    },
    /// The software limits the number, and members keep `in_force`.
    NoEffect {
        /// The value in force under both.
        in_force: i64,
    },
    /// No amendment can change this: it is read from the founding Charter, or a
    /// replacement that changes it never takes effect.
    FixedAtFounding,
    /// The same entries in another order.
    Reordered,
}

/// One field a replacement Charter changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CharterChange {
    /// The Charter field's name.
    pub field: &'static str,
    /// What the replaced Charter says.
    pub from: CharterValue,
    /// What the replacement says.
    pub to: CharterValue,
    /// What that does for members.
    pub effect: ChangeEffect,
}

/// The two Charters differ, but in nothing [`charter_changes`] lists.
#[derive(thiserror::Error, Clone, Copy, Debug, PartialEq, Eq)]
#[error("the two charters differ, but in nothing that can be listed")]
pub struct NothingToShow;

/// The fields, other than `version`, `created_at` and `previous_hash`, in which
/// `to` differs from `from` or the value in force does: the identity and text
/// fields, the governance structure and the amendment rules in declaration
/// order, then the founders.
pub fn charter_changes(from: &Charter, to: &Charter) -> Result<Vec<CharterChange>, NothingToShow> {
    let texts: Vec<&str> = texts(from).chain(texts(to)).collect();
    let changes: Vec<CharterChange> = fields(from)
        .into_iter()
        .zip(fields(to))
        .filter_map(|(old, new)| {
            let effect = effect(&old, &new)?;
            Some(CharterChange {
                field: old.name,
                from: marked(old.written, &texts),
                to: marked(new.written, &texts),
                effect,
            })
        })
        .collect();
    if changes.is_empty() && from != to {
        return Err(NothingToShow);
    }
    Ok(changes)
}

enum Limit {
    None,
    InForce(i64),
    FixedAtFounding,
}

struct Field {
    name: &'static str,
    written: CharterValue,
    limit: Limit,
}

fn effect(old: &Field, new: &Field) -> Option<ChangeEffect> {
    let written_differs = old.written != new.written;
    if let (Limit::InForce(from), Limit::InForce(to)) = (&old.limit, &new.limit) {
        let (from, to) = (*from, *to);
        if from == to {
            return written_differs.then_some(ChangeEffect::NoEffect { in_force: to });
        }
        let as_written =
            old.written == CharterValue::Number(from) && new.written == CharterValue::Number(to);
        return Some(if as_written {
            ChangeEffect::AsWritten
        } else {
            ChangeEffect::InForce { from, to }
        });
    }
    written_differs.then(|| match (&old.limit, &old.written, &new.written) {
        (Limit::FixedAtFounding, ..) => ChangeEffect::FixedAtFounding,
        (_, CharterValue::List(a), CharterValue::List(b)) if reordered(a, b) => {
            ChangeEffect::Reordered
        }
        _ => ChangeEffect::AsWritten,
    })
}

fn reordered(a: &[String], b: &[String]) -> bool {
    let sorted = |list: &[String]| {
        let mut list = list.to_vec();
        list.sort();
        list
    };
    sorted(a) == sorted(b)
}

fn fields(c: &Charter) -> [Field; 17] {
    let Charter {
        version: _,
        community_id,
        founding_principles,
        rights_floor,
        governance_structure,
        amendment_rules,
        created_at: _,
        founders,
        previous_hash: _,
    } = c;
    let GovernanceStructure {
        voting_mechanism,
        statute_quorum_pct,
        statute_approval_pct,
        deliberation_window_days,
        implementation_delay_days,
        emergency_threshold_pct,
        emergency_window_secs,
        emergency_declaration_pct,
        emergency_quorum_pct,
        max_consecutive_renewals,
    } = governance_structure;
    let AmendmentRules {
        charter_quorum_pct,
        charter_approval_pct,
        charter_deliberation_window_days,
    } = amendment_rules;
    let voting_mechanism = match voting_mechanism {
        VotingMechanism::Direct => "direct",
    };

    let field = |name, written, limit| Field {
        name,
        written,
        limit,
    };
    let number = |name, value: i64| field(name, CharterValue::Number(value), Limit::None);
    let limited = |name, written: i64, in_force: i64| {
        field(
            name,
            CharterValue::Number(written),
            Limit::InForce(in_force),
        )
    };
    let fixed = |name, value: i64| field(name, CharterValue::Number(value), Limit::FixedAtFounding);
    let list =
        |name, value: &[String]| field(name, CharterValue::List(value.to_vec()), Limit::None);
    [
        field(
            "community_id",
            CharterValue::Text(community_id.clone()),
            Limit::FixedAtFounding,
        ),
        list("founding_principles", founding_principles),
        list("rights_floor", rights_floor),
        field(
            "voting_mechanism",
            CharterValue::Text(voting_mechanism.into()),
            Limit::None,
        ),
        number("statute_quorum_pct", (*statute_quorum_pct).into()),
        number("statute_approval_pct", (*statute_approval_pct).into()),
        number(
            "deliberation_window_days",
            (*deliberation_window_days).into(),
        ),
        number(
            "implementation_delay_days",
            (*implementation_delay_days).into(),
        ),
        limited(
            "emergency_threshold_pct",
            (*emergency_threshold_pct).into(),
            governance_structure
                .effective_emergency_threshold_pct()
                .into(),
        ),
        limited(
            "emergency_window_secs",
            *emergency_window_secs,
            governance_structure.effective_emergency_window_secs(),
        ),
        fixed(
            "emergency_declaration_pct",
            (*emergency_declaration_pct).into(),
        ),
        limited(
            "emergency_quorum_pct",
            (*emergency_quorum_pct).into(),
            governance_structure.effective_emergency_quorum_pct().into(),
        ),
        fixed(
            "max_consecutive_renewals",
            (*max_consecutive_renewals).into(),
        ),
        number("charter_quorum_pct", (*charter_quorum_pct).into()),
        number("charter_approval_pct", (*charter_approval_pct).into()),
        number(
            "charter_deliberation_window_days",
            (*charter_deliberation_window_days).into(),
        ),
        field(
            "founders",
            CharterValue::List(founders.iter().map(|a| a.to_string()).collect()),
            Limit::FixedAtFounding,
        ),
    ]
}

fn texts(c: &Charter) -> impl Iterator<Item = &str> {
    std::iter::once(&c.community_id)
        .chain(&c.founding_principles)
        .chain(&c.rights_floor)
        .map(String::as_str)
}

fn marked(value: CharterValue, texts: &[&str]) -> CharterValue {
    let mark = |text: String| {
        let has_twin = texts.iter().any(|other| look_alike(&text, other));
        mark_odd_characters(&text, has_twin)
    };
    match value {
        CharterValue::Number(n) => CharterValue::Number(n),
        CharterValue::Text(text) => CharterValue::Text(mark(text)),
        CharterValue::List(list) => CharterValue::List(list.into_iter().map(mark).collect()),
    }
}

/// A character that draws nothing or reorders its neighbours is always odd, and
/// so is `⟨`, which keeps the mark itself unambiguous. Variation selectors and
/// accents, the other characters outside printable ASCII, and spaces a reader
/// would not notice are odd only where another text looks like this one.
fn mark_odd_characters(text: &str, has_twin: bool) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    let mut previous = None;
    while let Some(c) = chars.next() {
        let spare_space =
            c == ' ' && matches!((previous, chars.peek()), (None | Some(' '), _) | (_, None));
        let odd =
            is_unseen(c) || c == '⟨' || (has_twin && (spare_space || !(c.is_ascii() || c == '\n')));
        if odd {
            out.push_str(&format!("⟨U+{:04X}⟩", u32::from(c)));
        } else {
            out.push(c);
        }
        previous = Some(c);
    }
    out
}

/// Of the letters in two look-alike texts, one in this many must be the same.
/// Without the bound, text in another script would pass for any English text of
/// its length.
const SHARED_LETTERS: usize = 3;

/// Whether a reader could take `a` for `b`: they differ, but only in characters
/// that draw nothing, in spacing, or where one has a plain ASCII character and
/// the other does not.
fn look_alike(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    let (a, b) = (visible_shape(a), visible_shape(b));
    if a.len() != b.len() {
        return false;
    }
    let pairs = || a.iter().zip(&b).filter(|(x, _)| **x != ' ');
    pairs().all(|(x, y)| x == y || x.is_ascii() != y.is_ascii())
        && pairs().filter(|(x, y)| x == y).count() * SHARED_LETTERS >= pairs().count()
}

fn visible_shape(text: &str) -> Vec<char> {
    let seen: String = text
        .chars()
        .filter(|&c| c.is_whitespace() || !(is_unseen(c) || is_combining(c)))
        .collect();
    seen.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .collect()
}

/// A control, format or other character that draws nothing or passes for a
/// plain space.
fn is_unseen(c: char) -> bool {
    if matches!(c, ' ' | '\n') {
        return false;
    }
    c.is_control()
        || c.is_whitespace()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{061C}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// An accent or variation selector, which rides on the character before it.
fn is_combining(c: char) -> bool {
    matches!(
        c,
        '\u{0300}'..='\u{036F}'
            | '\u{1AB0}'..='\u{1AFF}'
            | '\u{1DC0}'..='\u{1DFF}'
            | '\u{20D0}'..='\u{20FF}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FE20}'..='\u{FE2F}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use rrn_crypto::keypair::Keypair;
    use rrn_identity::address::Address;

    fn founding() -> Charter {
        Charter {
            version: 1,
            community_id: "commons".into(),
            founding_principles: vec!["Mutual aid".into(), "One member, one vote".into()],
            rights_floor: vec!["Anyone may leave".into()],
            governance_structure: GovernanceStructure::default(),
            amendment_rules: AmendmentRules::default(),
            created_at: 0,
            founders: vec![Address::from_public_key(Keypair::generate().public_key())],
            previous_hash: None,
        }
    }

    fn amended(old: &Charter, edit: impl FnOnce(&mut Charter)) -> Charter {
        let mut new = old.clone();
        new.version += 1;
        new.previous_hash = Some(old.hash());
        edit(&mut new);
        new
    }

    fn changes(edit: impl FnOnce(&mut Charter)) -> Vec<CharterChange> {
        let old = founding();
        charter_changes(&old, &amended(&old, edit)).unwrap()
    }

    fn effects(changes: &[CharterChange]) -> Vec<(&str, ChangeEffect)> {
        changes.iter().map(|c| (c.field, c.effect)).collect()
    }

    fn first_principle_shown(first: &str) -> String {
        match &changes(|c| c.founding_principles[0] = first.into())[0].to {
            CharterValue::List(list) => list[0].clone(),
            other => panic!("not a list: {other:?}"),
        }
    }

    #[test]
    fn a_cut_quorum_is_listed_with_both_numbers() {
        let listed = changes(|c| c.governance_structure.statute_quorum_pct = 1);
        assert_eq!(
            listed,
            [CharterChange {
                field: "statute_quorum_pct",
                from: CharterValue::Number(30),
                to: CharterValue::Number(1),
                effect: ChangeEffect::AsWritten,
            }]
        );
    }

    #[test]
    fn an_emergency_limit_is_compared_by_the_value_in_force() {
        let old = founding();
        let raised = amended(&old, |c| {
            c.governance_structure.emergency_threshold_pct = 80
        });
        assert_eq!(
            effects(&charter_changes(&old, &raised).unwrap()),
            [("emergency_threshold_pct", ChangeEffect::AsWritten)]
        );
        let cut = amended(&raised, |c| {
            c.governance_structure.emergency_threshold_pct = 1
        });
        assert_eq!(
            effects(&charter_changes(&raised, &cut).unwrap()),
            [(
                "emergency_threshold_pct",
                ChangeEffect::InForce { from: 80, to: 67 }
            )]
        );
        assert_eq!(
            effects(&changes(
                |c| c.governance_structure.emergency_window_secs = 60
            )),
            [(
                "emergency_window_secs",
                ChangeEffect::NoEffect { in_force: 86_400 }
            )]
        );
    }

    #[test]
    fn a_shorter_deliberation_shortens_the_emergency_window_in_force() {
        let mut old = founding();
        old.governance_structure.emergency_window_secs = 3 * 86_400;
        let new = amended(&old, |c| {
            c.governance_structure.deliberation_window_days = 1
        });
        assert_eq!(
            effects(&charter_changes(&old, &new).unwrap()),
            [
                ("deliberation_window_days", ChangeEffect::AsWritten),
                (
                    "emergency_window_secs",
                    ChangeEffect::InForce {
                        from: 3 * 86_400,
                        to: 86_400
                    }
                ),
            ]
        );
    }

    #[test]
    fn what_no_amendment_can_change_is_said_to_be_fixed() {
        let listed = changes(|c| {
            c.community_id = "elsewhere".into();
            c.founders.clear();
            c.governance_structure.emergency_declaration_pct = 90;
            c.governance_structure.max_consecutive_renewals = 0;
        });
        assert_eq!(
            effects(&listed),
            [
                ("community_id", ChangeEffect::FixedAtFounding),
                ("emergency_declaration_pct", ChangeEffect::FixedAtFounding),
                ("max_consecutive_renewals", ChangeEffect::FixedAtFounding),
                ("founders", ChangeEffect::FixedAtFounding),
            ]
        );

        let mut old = founding();
        old.founders
            .push(Address::from_public_key(Keypair::generate().public_key()));
        let new = amended(&old, |c| c.founders.reverse());
        assert_eq!(
            effects(&charter_changes(&old, &new).unwrap()),
            [("founders", ChangeEffect::FixedAtFounding)]
        );
    }

    #[test]
    fn a_list_in_another_order_is_reordered_and_not_otherwise() {
        assert_eq!(
            effects(&changes(|c| c.founding_principles.reverse())),
            [("founding_principles", ChangeEffect::Reordered)]
        );
        assert_eq!(
            effects(&changes(|c| c.founding_principles[0] = "Thrift".into())),
            [("founding_principles", ChangeEffect::AsWritten)]
        );
    }

    #[test]
    fn text_that_only_looks_the_same_has_the_odd_character_marked() {
        for (new, expected) in [
            ("Mutual \u{430}id", "Mutual ⟨U+0430⟩id"),
            ("Mutual a\u{200B}id", "Mutual a⟨U+200B⟩id"),
            ("Mutual\u{A0}aid", "Mutual⟨U+00A0⟩aid"),
            ("Mutual  aid", "Mutual ⟨U+0020⟩aid"),
            ("Mutual aid ", "Mutual aid⟨U+0020⟩"),
            ("Mutual a\u{301}id", "Mutual a⟨U+0301⟩id"),
        ] {
            assert_eq!(first_principle_shown(new), expected, "{new:?}");
        }
    }

    #[test]
    fn a_composed_and_a_decomposed_accent_are_both_marked() {
        let mut old = founding();
        old.founding_principles[0] = "Caf\u{e9}".into();
        let new = amended(&old, |c| c.founding_principles[0] = "Cafe\u{301}".into());
        let listed = charter_changes(&old, &new).unwrap();
        let CharterValue::List(from) = &listed[0].from else {
            panic!("not a list");
        };
        let CharterValue::List(to) = &listed[0].to else {
            panic!("not a list");
        };
        assert_eq!(from[0], "Caf⟨U+00E9⟩");
        assert_eq!(to[0], "Cafe⟨U+0301⟩");
    }

    #[test]
    fn a_character_that_draws_nothing_is_marked_even_in_new_text() {
        assert_eq!(
            first_principle_shown("Share \u{202E}alike"),
            "Share ⟨U+202E⟩alike"
        );
        assert_eq!(
            first_principle_shown("a \u{27E8}U+0430\u{27E9}"),
            "a ⟨U+27E8⟩U+0430⟩"
        );
    }

    #[test]
    fn ordinary_text_is_shown_as_written() {
        for text in [
            "Thrift",
            "Caf\u{e9} hours \u{2014} members\u{2019} own",
            "\u{421}\u{432}\u{43e}\u{431}\u{43e}\u{434}\u{430}",
            "Two lines\nof text",
        ] {
            assert_eq!(first_principle_shown(text), text);
        }
    }

    #[test]
    fn charters_that_differ_in_nothing_listed_are_an_error() {
        let old = founding();
        for new in [amended(&old, |_| ()), amended(&old, |c| c.created_at += 1)] {
            assert_eq!(charter_changes(&old, &new), Err(NothingToShow));
        }
        assert_eq!(charter_changes(&old, &old), Ok(vec![]));
    }

    proptest! {
        #[test]
        fn every_difference_is_listed_or_refused(
            quorum in 1u8..=100,
            window in any::<i64>(),
            declaration in 0u8..=100,
            created_at in 0i64..3,
        ) {
            let old = founding();
            let new = amended(&old, |c| {
                c.governance_structure.statute_quorum_pct = quorum;
                c.governance_structure.emergency_window_secs = window;
                c.governance_structure.emergency_declaration_pct = declaration;
                c.created_at = created_at;
            });
            let written = old.governance_structure != new.governance_structure;
            match charter_changes(&old, &new) {
                Ok(listed) => prop_assert!(written && !listed.is_empty()),
                Err(NothingToShow) => prop_assert!(!written),
            }
        }
    }
}
