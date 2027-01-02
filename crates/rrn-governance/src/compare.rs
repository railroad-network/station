//! What a replacement Charter changes for members.
//!
//! The station's proposal view and the phone's amendment check describe an
//! amendment with [`charter_changes`], so a member reads the same thing on both.
//! It compares what members would have, not only what is written:
//!
//! - a number the software limits is compared by the value in force;
//! - a setting fixed at founding is listed as having no effect;
//! - a list with the same entries in another order is said to be reordered;
//! - a character that could pass for another, or that a reader would not see, is
//!   written out as `⟨U+0430⟩`. A short rule decides which, not a table of every
//!   confusable character; the threat model says what it misses.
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
    /// `to`, whatever is written.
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
    /// No amendment can change this: the founding Charter's value stands,
    /// whatever either Charter here says, and a replacement that changes the
    /// founders or the community never takes effect.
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
    let usual = usual_script(texts(from).chain(texts(to)));
    let changes: Vec<CharterChange> = fields(from)
        .into_iter()
        .zip(fields(to))
        .filter_map(|(old, new)| {
            let effect = effect(&old, &new)?;
            Some(CharterChange {
                field: old.name,
                from: marked(old.written, usual),
                to: marked(new.written, usual),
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

fn marked(value: CharterValue, usual: Script) -> CharterValue {
    let mark = |text: String| mark_odd_characters(&text, usual);
    match value {
        CharterValue::Number(n) => CharterValue::Number(n),
        CharterValue::Text(text) => CharterValue::Text(mark(text)),
        CharterValue::List(list) => CharterValue::List(list.into_iter().map(mark).collect()),
    }
}

/// The alphabets whose letters pass for one another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Script {
    Latin,
    Greek,
    Cyrillic,
}

fn script(c: char) -> Option<Script> {
    match c {
        'A'..='Z' | 'a'..='z' => Some(Script::Latin),
        '\u{C0}'..='\u{24F}' | '\u{1E00}'..='\u{1EFF}' if c.is_alphabetic() => Some(Script::Latin),
        '\u{370}'..='\u{3FF}' | '\u{1F00}'..='\u{1FFF}' if c.is_alphabetic() => Some(Script::Greek),
        '\u{400}'..='\u{52F}' if c.is_alphabetic() => Some(Script::Cyrillic),
        _ => None,
    }
}

/// The script with most letters in `chars`, `tie` winning a draw.
fn most_used(chars: impl Iterator<Item = char>, tie: Script) -> Option<Script> {
    let mut count = [0usize; 3];
    for s in chars.filter_map(script) {
        count[s as usize] += 1;
    }
    let most = count.into_iter().max().filter(|&n| n > 0)?;
    [tie, Script::Latin, Script::Cyrillic, Script::Greek]
        .into_iter()
        .find(|&s| count[s as usize] == most)
}

/// The script the two Charters are mostly written in.
fn usual_script<'a>(texts: impl Iterator<Item = &'a str>) -> Script {
    most_used(texts.flat_map(str::chars), Script::Latin).unwrap_or(Script::Latin)
}

/// `text` with each odd character written as `⟨U+XXXX⟩`.
///
/// Odd are a character that draws nothing or passes for a plain one, a space a
/// reader would not notice, and, word by word, a letter that does not belong:
///
/// - in a word with Latin, Greek or Cyrillic letters, a letter of another of
///   the three than most of them, or, where the Charters are mostly Latin and
///   the others could all be taken for Latin ones, than Latin;
/// - in a Latin word, anything else outside ASCII that is not a Latin letter;
/// - a word wholly of letters that pass for Latin ones, where the Charters are
///   mostly Latin and the text is not plainly in another script.
fn mark_odd_characters(text: &str, usual: Script) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut odd = spare_spaces(&chars);
    for (i, odd) in odd.iter_mut().enumerate() {
        *odd |= is_unseen(chars[i])
            || (is_posing(chars[i]) && !(chars[i] == '\u{2139}' && is_emoji_base(&chars, i)))
            || is_stray_selector(&chars, i)
            || is_stray_keycap_box(&chars, i);
    }
    let foreign = most_used(chars.iter().copied(), usual) != Some(Script::Latin)
        && chars.iter().any(|&c| {
            script(c).is_some_and(|s| s != Script::Latin)
                && !passes_for_latin(c)
                && !NEAR_LATIN.contains(c)
        });

    let mut start = 0;
    for word in chars.split_inclusive(|&c| ends_word(c)) {
        let end = start + word.len();
        let letters = word
            .iter()
            .copied()
            .filter(|&c| !ends_word(c) && script(c).is_some());
        if let Some(mut own) = most_used(letters.clone(), usual) {
            if usual == Script::Latin
                && letters.clone().any(|c| script(c) == Some(Script::Latin))
                && letters
                    .clone()
                    .all(|c| script(c) == Some(Script::Latin) || passes_for_latin(c))
            {
                own = Script::Latin;
            }
            let disguised = usual == Script::Latin
                && own != Script::Latin
                && !foreign
                && letters.clone().all(passes_for_latin);
            for (&c, odd) in word.iter().zip(&mut odd[start..end]) {
                if ends_word(c) {
                    continue;
                }
                *odd |= match script(c) {
                    Some(s) => s != own || disguised,
                    None => own == Script::Latin && !c.is_ascii(),
                };
            }
        }
        start = end;
    }

    let mut out = String::with_capacity(text.len());
    for (c, odd) in chars.into_iter().zip(odd) {
        if odd {
            out.push_str(&format!("⟨U+{:04X}⟩", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Cyrillic letters close enough to Latin ones, or to a digit, that they do not
/// show a text to be Russian.
const NEAR_LATIN: &str = "бгкпБГКП";

/// A Cyrillic or Greek letter, or the digit-like Ze, drawn like a Latin
/// character.
fn passes_for_latin(c: char) -> bool {
    "аеорсухіјѕԁһӏԛԝѵүѡьАВЕКМНОРСТУХІЈЅӀԚԜѴҮԌҺЗοναρικυϲϳΑΒΕΖΗΙΚΜΝΟΡΤΥΧϹͿϺ".contains(c)
}

/// What separates words: white space and ASCII punctuation, and the signs,
/// symbols and writing systems that no one takes for Latin letters.
fn ends_word(c: char) -> bool {
    c.is_whitespace()
        || c.is_ascii_punctuation()
        || matches!(
            c,
            '\u{A1}'..='\u{BF}'
                | '×'
                | '÷'
                | '\u{2012}'..='\u{2027}'
                | '\u{20E3}'
                | '\u{2030}'..='\u{205E}'
                | '\u{2070}'..='\u{20CF}'
                | '\u{2100}'..='\u{2BFF}'
                | '\u{2E80}'..='\u{9FFF}'
                | '\u{AC00}'..='\u{D7FF}'
                | '\u{F900}'..='\u{FAFF}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FF00}'..='\u{FF65}'
                | '\u{1F000}'..='\u{1FAFF}'
                | '\u{20000}'..='\u{3FFFF}'
        )
}

/// For each character, whether it is a space or line break a reader would not
/// notice: at either end of the text or of a line, or repeated within one. An
/// indent of two or more is seen.
fn spare_spaces(chars: &[char]) -> Vec<bool> {
    let mut indent = false;
    (0..chars.len())
        .map(|i| {
            let c = chars[i];
            indent = c == '\n' || (indent && c == ' ');
            let at_end = i == 0 || i + 1 == chars.len();
            match c {
                '\n' => at_end,
                ' ' if at_end || chars[i + 1] == '\n' => true,
                ' ' if indent => chars[i - 1] == '\n' && chars[i + 1] != ' ',
                ' ' => chars[i - 1] == ' ',
                _ => false,
            }
        })
        .collect()
}

/// A variation selector, unless it asks for the emoji form of what it follows.
fn is_stray_selector(chars: &[char], i: usize) -> bool {
    let dresses = chars[i] == '\u{FE0F}' && i > 0 && is_emoji_base(chars, i - 1);
    matches!(chars[i], '\u{FE00}'..='\u{FE0F}') && !dresses
}

/// The box that draws a keycap, anywhere but after a digit, `#` or `*`.
fn is_stray_keycap_box(chars: &[char], i: usize) -> bool {
    let mut before = chars[..i].iter().rev();
    let base = match before.next() {
        Some('\u{FE0F}') => before.next(),
        other => other,
    };
    chars[i] == '\u{20E3}' && !matches!(base, Some('0'..='9' | '#' | '*'))
}

/// Whether the character at `i` takes an emoji form: a symbol, the letters and
/// `ℹ` that have one and are also followed by the selector, or the base of a
/// keycap.
fn is_emoji_base(chars: &[char], i: usize) -> bool {
    let c = chars[i];
    let followed_by = |next: char, by: usize| chars.get(i + by) == Some(&next);
    match c {
        '0'..='9' | '#' | '*' => followed_by('\u{FE0F}', 1) && followed_by('\u{20E3}', 2),
        '\u{2139}'
        | '\u{1F170}'..='\u{1F171}'
        | '\u{1F17E}'..='\u{1F17F}'
        | '\u{1F18E}'
        | '\u{1F191}'..='\u{1F19A}' => followed_by('\u{FE0F}', 1),
        '\u{2010}'..='\u{2027}' | '\u{FE00}'..='\u{FE0F}' => false,
        _ => !c.is_ascii() && !c.is_alphanumeric() && !c.is_whitespace(),
    }
}

/// A control, format or other character that draws nothing or passes for a
/// plain space.
pub(crate) fn is_unseen(c: char) -> bool {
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
                | '\u{13430}'..='\u{1343F}'
                | '\u{16FE4}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D159}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// A visible character that reads as a plain one: a hyphen that is not `-`, a
/// bracket that could imitate the mark itself, a ligature, a Roman numeral, or
/// a styled letter or digit.
fn is_posing(c: char) -> bool {
    matches!(
        c,
        '\u{2010}'..='\u{2011}'
            | '\u{2102}'
            | '\u{210A}'..='\u{2113}'
            | '\u{2115}'
            | '\u{2119}'..='\u{211D}'
            | '\u{2124}'
            | '\u{2128}'
            | '\u{212A}'
            | '\u{212C}'..='\u{212D}'
            | '\u{212F}'..='\u{2131}'
            | '\u{2133}'..='\u{2134}'
            | '\u{2139}'
            | '\u{2160}'..='\u{217F}'
            | '\u{2329}'
            | '\u{27E8}'
            | '\u{3008}'
            | '\u{FB00}'..='\u{FB06}'
            | '\u{FF10}'..='\u{FF19}'
            | '\u{FF21}'..='\u{FF3A}'
            | '\u{FF41}'..='\u{FF5A}'
            | '\u{1D400}'..='\u{1D7FF}'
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
        ] {
            assert_eq!(first_principle_shown(new), expected, "{new:?}");
        }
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
    fn a_second_edit_does_not_hide_a_look_alike() {
        for (new, expected) in [
            ("M\u{443}tual aid.", "M⟨U+0443⟩tual aid."),
            ("Mutual \u{430}id Iist", "Mutual ⟨U+0430⟩id Iist"),
            ("\u{FB01}rst aid", "⟨U+FB01⟩rst aid"),
            ("Mutual aid\n", "Mutual aid⟨U+000A⟩"),
            ("Mutual \nAid", "Mutual⟨U+0020⟩\nAid"),
            ("members\u{2BC} own", "members⟨U+02BC⟩ own"),
            ("Mutual ai\u{5BD}d", "Mutual ai⟨U+05BD⟩d"),
            ("Mutual\u{1D159} aid", "Mutual⟨U+1D159⟩ aid"),
            ("one\u{2011}off", "one⟨U+2011⟩off"),
            ("\u{3008}U+0430\u{3009}", "⟨U+3008⟩U+0430〉"),
        ] {
            assert_eq!(first_principle_shown(new), expected, "{new:?}");
        }
    }

    #[test]
    fn a_word_written_wholly_in_look_alike_letters_is_marked() {
        // "a" and "ape" in Cyrillic.
        assert_eq!(first_principle_shown("\u{430} vote"), "⟨U+0430⟩ vote");
        assert_eq!(first_principle_shown("plan \u{430}1"), "plan ⟨U+0430⟩1");
        assert_eq!(
            first_principle_shown("\u{430}\u{440}\u{435} x"),
            "⟨U+0430⟩⟨U+0440⟩⟨U+0435⟩ x"
        );
    }

    #[test]
    fn a_variation_selector_is_marked_unless_it_dresses_a_symbol() {
        for (new, expected) in [
            ("Mutual aid.\u{FE00}", "Mutual aid.⟨U+FE00⟩"),
            ("A quorum is 30\u{FE0E}.", "A quorum is 30⟨U+FE0E⟩."),
            (
                "\u{421}\u{432}\u{43e}\u{FE00}\u{431}",
                "\u{421}\u{432}\u{43e}⟨U+FE00⟩\u{431}",
            ),
            ("Share\u{FE0F}", "Share⟨U+FE0F⟩"),
            ("We \u{2764}\u{FE0F} it", "We \u{2764}\u{FE0F} it"),
            ("aid\u{2014}\u{FE0F}vote", "aid\u{2014}⟨U+FE0F⟩vote"),
            ("a\u{2764}\u{FE0F}\u{FE0F}", "a\u{2764}\u{FE0F}⟨U+FE0F⟩"),
            ("V\u{20E3}ote", "V⟨U+20E3⟩ote"),
            ("\u{2764}V\u{20E3}ote", "\u{2764}V⟨U+20E3⟩ote"),
            (
                "We \u{440}\u{430}\u{443}\u{20E3}\u{43A}",
                "We ⟨U+0440⟩⟨U+0430⟩⟨U+0443⟩⟨U+20E3⟩\u{43A}",
            ),
            ("\u{1F172}\u{FE0F}", "\u{1F172}⟨U+FE0F⟩"),
        ] {
            assert_eq!(first_principle_shown(new), expected, "{new:?}");
        }
    }

    #[test]
    fn look_alikes_from_the_wider_alphabets_are_marked() {
        for (new, expected) in [
            (
                "\u{4bb}\u{430}\u{475}\u{435} it",
                "⟨U+04BB⟩⟨U+0430⟩⟨U+0475⟩⟨U+0435⟩ it",
            ),
            ("\u{51d}\u{435} vote", "⟨U+051D⟩⟨U+0435⟩ vote"),
            ("\u{4c0} vote", "⟨U+04C0⟩ vote"),
            ("Wait \u{417}0 days", "Wait ⟨U+0417⟩0 days"),
            ("Wait \u{FF13}0 days", "Wait ⟨U+FF13⟩0 days"),
            ("\u{217C}eave", "⟨U+217C⟩eave"),
            ("\u{212A}eep", "⟨U+212A⟩eep"),
            ("v\u{2134}te", "v⟨U+2134⟩te"),
            ("\u{210E}ome", "⟨U+210E⟩ome"),
        ] {
            assert_eq!(first_principle_shown(new), expected, "{new:?}");
        }
    }

    #[test]
    fn a_russian_looking_clause_of_near_latin_letters_is_marked() {
        // "Make a copy", letter for letter in Cyrillic.
        let shown = first_principle_shown(
            "\u{41c}\u{430}\u{43a}\u{435} \u{430} \u{441}\u{43e}\u{440}\u{443}",
        );
        assert!(shown.contains("⟨U+0430⟩ ⟨U+0441⟩"), "{shown}");
    }

    #[test]
    fn the_mark_falls_on_the_letter_that_is_not_latin() {
        assert_eq!(
            first_principle_shown("\u{43e}n\u{435} vote"),
            "⟨U+043E⟩n⟨U+0435⟩ vote"
        );
    }

    #[test]
    fn a_greek_letter_in_a_cyrillic_word_is_marked() {
        let mut old = founding();
        old.founding_principles = vec!["\u{421}\u{432}\u{43e}\u{431}\u{43e}\u{434}\u{430}".into()];
        old.rights_floor = vec![];
        old.community_id = "\u{43e}\u{431}\u{449}".into();
        let new = amended(&old, |c| {
            c.founding_principles[0] = "\u{421}\u{432}\u{3bf}\u{431}\u{43e}\u{434}\u{430}".into()
        });
        let listed = charter_changes(&old, &new).unwrap();
        assert_eq!(
            listed[0].to,
            CharterValue::List(vec![
                "\u{421}\u{432}⟨U+03BF⟩\u{431}\u{43e}\u{434}\u{430}".into()
            ])
        );
    }

    /// A station supplies both charters, so the work must grow with their size
    /// and not with its square.
    #[test]
    fn thousands_of_clauses_are_compared_at_once() {
        let mut old = founding();
        old.founding_principles = (0..20_000).map(|i| format!("p{i}")).collect();
        let new = amended(&old, |c| c.founding_principles.reverse());
        let start = std::time::Instant::now();
        assert_eq!(
            effects(&charter_changes(&old, &new).unwrap()),
            [("founding_principles", ChangeEffect::Reordered)]
        );
        assert!(start.elapsed().as_secs() < 30, "{:?}", start.elapsed());
    }

    #[test]
    fn ordinary_text_is_shown_as_written() {
        for text in [
            "Thrift",
            "Caf\u{e9} hours \u{2014} members\u{2019} own",
            "\u{421}\u{432}\u{43e}\u{431}\u{43e}\u{434}\u{430}",
            "Two lines\nof text",
            "Two paragraphs.\n\nOf text",
            "Rooms of 20 m\u{b2}, 5\u{20ac} a n\u{b0}",
            "\u{41c}\u{438}\u{440} \u{438} Wi-Fi",
            "\u{423} \u{43d}\u{430}\u{441} \u{430} \u{438} \u{441} \u{43e}\u{431}\u{44a}",
            "\u{3ba}\u{3b1}\u{3b9} \u{3bd}\u{3b1} \u{3c8}\u{3b7}",
            "\u{6bcf}\u{4e2a}\u{4eba}\u{7528}App\u{6295}\u{7968}\u{ff0c}\u{4e0d}\u{5f97}\u{3002}",
            "PDF\u{b85c}",
            "\u{bf}Qui\u{e9}n? \u{a1}Todos! 10 \u{b5}g N\u{ba} 1\u{b9} CO\u{2082} Brand\u{2122} Aid\u{1F44D}",
            "Bring:\n  - bread\n    - rye",
            "1\u{FE0F}\u{20E3}Vote, \u{2139}\u{FE0F} ask, \u{1F170}\u{FE0F}",
            "1\u{20E3}First clause",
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
