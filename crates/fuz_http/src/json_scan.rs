//! The token pre-scan every network JSON parse runs first.
//!
//! A parsed `serde_json::Value` costs far more heap than its text — about 100
//! bytes per input byte for `[{"":0},…]`, where each one-byte-ish token
//! becomes a node and each object a map — so a message under the body cap can
//! still build a tree many times its size. [`count_json_tokens`] counts the
//! nodes a parse would build, without building them, and refuses past
//! [`MAX_JSON_TOKENS`]; the count also prices the message for the in-flight
//! budgets ([`crate::inbound_charge`]).
//!
//! A token is each `{`, each `[`, each string (keys included), each number,
//! and each literal (`true`, `false`, `null`). The scan is linear, allocates
//! nothing, never indexes out of bounds, and ends on any input: it reads
//! bytes, not JSON, so invalid text (an unclosed string, stray bytes) is
//! counted as far as it goes and left for the parse to refuse. It reads the
//! raw bytes ahead of the text decode ([`crate::decode_json_text`]), which
//! changes no ASCII byte, so the tokens it sees are the ones the parse sees.
//!
//! Every site answers a scan refusal as it answers a parse refusal:
//! `parse_error` on a `POST /rpc` body and a WS frame, `invalid_params` on
//! `GET /rpc`'s `?params=`, `invalid_json_body` on a REST body.

/// The most tokens one JSON message may hold ([`count_json_tokens`]).
///
/// 16,384 — a message past it is refused before it is parsed. Fixed, not
/// tunable. Wire contract: the TS twin counts the same tokens and refuses past
/// the same value, with the same answers (module doc).
pub const MAX_JSON_TOKENS: usize = 16_384;

/// Count the JSON tokens in `text`, or `None` past [`MAX_JSON_TOKENS`].
///
/// See the module doc for what counts and how invalid text is read.
#[must_use]
pub fn count_json_tokens(text: &[u8]) -> Option<usize> {
    let mut tokens = 0usize;
    let mut i = 0;
    while let Some(&byte) = text.get(i) {
        i += 1;
        match byte {
            b'"' => {
                // to the closing quote, an escape skipping the byte it escapes
                while let Some(&byte) = text.get(i) {
                    i += 1;
                    match byte {
                        b'\\' => i += 1,
                        b'"' => break,
                        _ => {}
                    }
                }
            }
            b'{' | b'[' => {}
            b'-' | b'0'..=b'9' => {
                while text
                    .get(i)
                    .is_some_and(|b| matches!(b, b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-'))
                {
                    i += 1;
                }
            }
            b't' | b'f' | b'n' => {
                while text.get(i).is_some_and(u8::is_ascii_alphabetic) {
                    i += 1;
                }
            }
            _ => continue,
        }
        tokens += 1;
        if tokens > MAX_JSON_TOKENS {
            return None;
        }
    }
    Some(tokens)
}

/// The keys `serde_json` gives a meaning of its own, each while a feature is on.
const SPECIAL_JSON_KEYS: [&str; 2] = [
    // `raw_value`
    "$serde_json::private::RawValue",
    // `arbitrary_precision`
    "$serde_json::private::Number",
];

/// Refuse a build whose `serde_json` reads an object as something else by its
/// key.
///
/// [`count_json_tokens`] is right about a text, and a stored value is the one
/// sent, only while every object parses as an object. A dependency's feature
/// changes that for the whole build, so it is checked in the running server.
/// [`crate::compose_stack`] calls it.
///
/// # Panics
///
/// When a key of [`SPECIAL_JSON_KEYS`] doesn't parse as an ordinary one.
pub(crate) fn refuse_special_json_keys() {
    for key in SPECIAL_JSON_KEYS {
        // a string that is a value under either feature
        let text = format!(r#"{{"{key}":"0"}}"#);
        let parsed = serde_json::from_str::<serde_json::Value>(&text).ok();
        assert!(
            parsed.as_ref().and_then(|value| value.get(key)) == Some(&"0".into()),
            "this build's serde_json gives the object key `{key}` a meaning of its own, so \
             a request's JSON isn't always read as it was sent: a dependency turned on \
             serde_json's `raw_value` or `arbitrary_precision` feature (axum's `json` \
             turns on the first); find it with `cargo tree -e features -i serde_json` and \
             turn it off"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn count(text: &str) -> Option<usize> {
        count_json_tokens(text.as_bytes())
    }

    /// The parse leaves a string the one token it was counted as, whatever its
    /// key and however that is spelled.
    #[test]
    fn a_string_of_json_stays_one_string() {
        refuse_special_json_keys();
        let many = format!("[{}]", vec!["0"; MAX_JSON_TOKENS * 2].join(","));
        for key in SPECIAL_JSON_KEYS {
            for spelled in [key.to_owned(), key.replace('$', "\\u0024")] {
                let text = format!(r#"[{{"{spelled}":"{many}"}}]"#);
                assert_eq!(count(&text), Some(4));
                let parsed: serde_json::Value = serde_json::from_str(&text).expect("parses");
                assert_eq!(parsed, serde_json::json!([{ key: many.as_str() }]));
            }
        }
    }

    #[test]
    fn counts_each_kind_of_token() {
        assert_eq!(count(""), Some(0));
        assert_eq!(count("  \n"), Some(0));
        assert_eq!(count("{}"), Some(1));
        assert_eq!(count("[]"), Some(1));
        assert_eq!(count("[[],{},[{}]]"), Some(5));
        assert_eq!(count(r#"{"a":1,"b":[true,false,null]}"#), Some(8));
        assert_eq!(count(r#""""#), Some(1));
        assert_eq!(count("[-1.5e+10,0,2E-3,7]"), Some(5));
        assert_eq!(count("-"), Some(1));
    }

    #[test]
    fn structure_inside_a_string_is_not_counted() {
        assert_eq!(count(r#"["{[1,true]}"]"#), Some(2));
        assert_eq!(count(r#"{"[{":"}]"}"#), Some(3));
        // an escaped quote stays inside the string, an escaped backslash ends
        // before the quote that closes it
        assert_eq!(count(r#"["a\"b,1,2"]"#), Some(2));
        assert_eq!(count(r#"["a\\",1,2]"#), Some(4));
        assert_eq!(count(r#"["\\\"",1]"#), Some(3));
        assert_eq!(count(r#"[""",1]"#), Some(3));
    }

    #[test]
    fn invalid_text_terminates() {
        // an unclosed string runs to the end
        assert_eq!(count(r#"["abc"#), Some(2));
        assert_eq!(count(r#"[""#), Some(2));
        // a trailing backslash steps past the end without reading it
        assert_eq!(count(r#"["\"#), Some(2));
        assert_eq!(count_json_tokens(b"\"\\"), Some(1));
        // stray bytes and non-ASCII are skipped
        assert_eq!(count("xyz ] } : , \u{FFFD}"), Some(0));
        assert_eq!(count_json_tokens(b"\xFF\xFE[\xC3\x28]"), Some(1));
        assert_eq!(count("truex nul"), Some(2));
    }

    #[test]
    fn refuses_past_the_cap() {
        let array = |n: usize| format!("[{}]", vec!["0"; n].join(","));
        // the array is one token
        assert_eq!(count(&array(MAX_JSON_TOKENS - 1)), Some(MAX_JSON_TOKENS));
        assert_eq!(count(&array(MAX_JSON_TOKENS)), None);
        let objects = |n: usize| format!("[{}]", vec![r#"{"":0}"#; n].join(","));
        // the array, then three tokens each
        assert_eq!(count(&objects(5461)), Some(16_384));
        assert_eq!(count(&objects(5462)), None);
        assert_eq!(count(&"[".repeat(MAX_JSON_TOKENS)), Some(MAX_JSON_TOKENS));
        assert_eq!(count(&"[".repeat(MAX_JSON_TOKENS + 1)), None);
        // past the cap inside a string is one token
        assert_eq!(
            count(&format!("\"{}\"", "[".repeat(2 * MAX_JSON_TOKENS))),
            Some(1)
        );
    }
}
