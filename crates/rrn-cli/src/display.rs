//! Shows text from outside this program instead of letting a terminal obey it.

use serde_json::{Map, Value};

const MULTILINE_FIELDS: [&str; 4] = ["body", "description", "initial_message", "statement"];

const INDENTED_BREAK: &str = "\n    ";

const OWN_STYLES: [&str; 3] = [crate::DIM, crate::BOLD, crate::RESET];

/// Characters a terminal acts on rather than shows, or that reorder the text
/// around them.
fn is_active(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}' | '\u{2029}'
            | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn escape(s: &str, keep: impl Fn(char) -> bool) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if is_active(c) && !keep(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn one_line(s: &str) -> String {
    escape(s, |_| false)
}

pub(crate) fn rows(rows: &[String]) -> String {
    rows.iter()
        .map(|row| one_line(row))
        .collect::<Vec<_>>()
        .join("\n")
}

fn multiline(s: &str) -> String {
    escape(&s.replace("\r\n", "\n"), |c| c == '\n' || c == '\t').replace('\n', INDENTED_BREAK)
}

fn unused_key(taken: &Map<String, Value>, mut key: String) -> String {
    while taken.contains_key(&key) {
        key.push('\'');
    }
    key
}

pub(crate) fn safe_copy(v: &Value) -> Value {
    match v {
        Value::String(s) => Value::String(one_line(s)),
        Value::Array(items) => Value::Array(items.iter().map(safe_copy).collect()),
        Value::Object(map) => {
            let mut out = Map::new();
            for (key, value) in map {
                let value = match value {
                    Value::String(s) if MULTILINE_FIELDS.contains(&key.as_str()) => {
                        Value::String(multiline(s))
                    }
                    other => safe_copy(other),
                };
                out.insert(unused_key(&out, one_line(key)), value);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

pub(crate) fn keep_own_styles(s: &str) -> String {
    let layout = |c| c == '\n' || c == '\t';
    let mut parts = s.split('\x1b');
    let mut out = escape(parts.next().unwrap_or_default(), layout);
    for after_esc in parts {
        let styled = OWN_STYLES.iter().find_map(|style| {
            let tail = after_esc.strip_prefix(&style[1..])?;
            Some((*style, tail))
        });
        let (esc, tail) = match styled {
            Some((style, tail)) => (style.to_string(), tail),
            None => (one_line("\x1b"), after_esc),
        };
        out.push_str(&esc);
        out.push_str(&escape(tail, layout));
    }
    out
}

/// Encoded JSON with the active characters an encoder leaves raw (DEL, C1, the
/// line separators and direction marks) written as `\u` escapes. It parses to
/// the same value.
pub(crate) fn json(encoded: &str) -> String {
    let mut out = String::with_capacity(encoded.len());
    for c in encoded.chars() {
        if is_active(c) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_line_shows_active_characters_instead_of_obeying_them() {
        assert_eq!(
            one_line("a\nb\tc\x1b[2Jd\u{9b}e\u{202e}f"),
            "a\\nb\\tc\\u{1b}[2Jd\\u{9b}e\\u{202e}f"
        );
        for ordinary in [
            "Zoë’s 🥚 – 5 €",
            "👩‍🌾 🏴󠁧󠁢󠁷󠁬󠁳󠁿",
            "שלום مرحبا می‌روم 中文 हिन्दी",
            r"C:\eggs",
        ] {
            assert_eq!(one_line(ordinary), ordinary);
        }
    }

    #[test]
    fn prose_keeps_its_breaks_but_cannot_start_a_row() {
        let reply = json!({
            "title": "x\ny",
            "body": "one\r\n\t- two\r",
            "responses": [{ "statement": "a\n\nb" }],
        });
        assert_eq!(
            safe_copy(&reply),
            json!({
                "title": "x\\ny",
                "body": "one\n    \t- two\\r",
                "responses": [{ "statement": "a\n    \n    b" }],
            })
        );
    }

    #[test]
    fn keys_that_look_alike_once_escaped_are_both_kept() {
        let shown = safe_copy(&json!({ "price\n": "1", "price\\n": "2" }));
        assert_eq!(shown, json!({ "price\\n": "1", "price\\n'": "2" }));
    }

    #[test]
    fn only_this_programs_styling_reaches_the_screen() {
        let s = format!(
            "{}t{}\x1b[2J\x1b]0;x\x07\r\n\t\x1b",
            crate::BOLD,
            crate::RESET
        );
        assert_eq!(
            keep_own_styles(&s),
            "\x1b[1mt\x1b[0m\\u{1b}[2J\\u{1b}]0;x\\u{7}\\r\n\t\\u{1b}"
        );
    }

    #[test]
    fn json_parses_to_the_same_value() {
        let v = json!({ "memo\u{9b}": "a\n\x1b\u{9b}\u{7f}\u{202e}\u{2028}🥚" });
        let out = json(&serde_json::to_string(&v).unwrap());
        assert!(!out.chars().any(is_active), "{out:?}");
        assert_eq!(serde_json::from_str::<Value>(&out).unwrap(), v);
    }
}
