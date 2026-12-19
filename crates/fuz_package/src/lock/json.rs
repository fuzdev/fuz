//! The JSON layer of a tool's lock: a reader that keeps every object member
//! (duplicates included) so the schema can refuse them, and the
//! deterministic writer.
//!
//! **Reading.** `serde_json`'s own `Value` keeps the last of two equal keys,
//! which is exactly what a "keep both" merge resolution produces, so the
//! reader parses into [`Json`], whose objects are member lists in document
//! order. Merge-conflict markers are looked for first (a conflicted lock is
//! no JSON), then `serde_json` parses: a byte-order mark, invalid UTF-8, and
//! trailing text all fail there.
//!
//! **Writing.** UTF-8, no BOM, LF line endings, exactly one trailing `\n`;
//! two-space indent, `": "` between key and value, every member and array
//! element on its own line, `{}` and `[]` for empty ones — the layout of
//! `JSON.stringify(value, null, 2)`. Object keys are in code point order at
//! every depth (a [`JsonOut::Object`] is a `BTreeMap`), arrays keep their
//! order. Strings escape `"`, `\` and U+0000–U+001F as `JSON.stringify` does
//! (`\b \f \n \r \t`, otherwise lowercase `\u00xx`), and also every
//! character [`lock_escapes`] names as a lowercase `\uXXXX` escape (a UTF-16
//! pair above U+FFFF), so a bidi control or an invisible character shows in
//! a review. Everything else is raw UTF-8. The reader takes either form.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Number, Value};

/// A JSON value as a lock's reader holds it: objects keep every member in
/// document order, duplicates included.
#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as `serde_json` reads it.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Self>),
    /// An object: its members in document order, duplicates kept.
    Object(Vec<(String, Self)>),
}

impl Json {
    /// The value's shape, for a refusal that names what it expected.
    #[must_use]
    pub const fn shape(&self) -> &'static str {
        match self {
            Self::Null => "null",
            Self::Bool(_) => "a boolean",
            Self::Number(_) => "a number",
            Self::String(_) => "a string",
            Self::Array(_) => "an array",
            Self::Object(_) => "an object",
        }
    }

    /// The value as compact JSON text (members in document order).
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write_text(&mut out);
        out
    }

    fn write_text(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Number(n) => out.push_str(&n.to_string()),
            Self::String(s) => write_string(out, s),
            Self::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_text(out);
                }
                out.push(']');
            }
            Self::Object(members) => {
                out.push('{');
                for (i, (key, value)) in members.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_string(out, key);
                    out.push(':');
                    value.write_text(out);
                }
                out.push('}');
            }
        }
    }
}

impl<'de> Deserialize<'de> for Json {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(JsonVisitor)
    }
}

/// Builds a [`Json`], keeping every object member.
struct JsonVisitor;

impl<'de> Visitor<'de> for JsonVisitor {
    type Value = Json;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Json, E> {
        Ok(Json::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Json, E> {
        Ok(Json::Number(v.into()))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Json, E> {
        Ok(Json::Number(v.into()))
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Json, E> {
        Number::from_f64(v)
            .map(Json::Number)
            .ok_or_else(|| E::custom("a number JSON cannot hold"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Json, E> {
        Ok(Json::String(v.to_string()))
    }

    fn visit_string<E>(self, v: String) -> Result<Json, E> {
        Ok(Json::String(v))
    }

    fn visit_unit<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_none<E>(self) -> Result<Json, E> {
        Ok(Json::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Json, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element()? {
            items.push(item);
        }
        Ok(Json::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Json, A::Error> {
        // Every member, in order: a second one with an equal key is kept for
        // the schema to refuse, never folded into the first.
        let mut members = Vec::new();
        while let Some((key, value)) = map.next_entry::<String, Json>()? {
            members.push((key, value));
        }
        Ok(Json::Object(members))
    }
}

/// Why a lock's text is no JSON document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TextProblem {
    /// A line starts with a merge-conflict marker.
    MergeConflict,
    /// `serde_json` refused it; its message.
    NotJson(String),
}

/// The merge-conflict markers, each at the start of a line.
const CONFLICT_MARKERS: [&str; 3] = ["<<<<<<<", "=======", ">>>>>>>"];

/// Parse a lock's bytes: conflict markers first (a line starting with
/// `<<<<<<<`, `=======` or `>>>>>>>`), then JSON.
///
/// # Errors
///
/// [`TextProblem::MergeConflict`], or [`TextProblem::NotJson`] with
/// `serde_json`'s message (a BOM, invalid UTF-8, a syntax error).
pub fn parse_text(bytes: &[u8]) -> Result<Json, TextProblem> {
    let conflicted = bytes.split(|&b| b == b'\n').any(|line| {
        CONFLICT_MARKERS
            .iter()
            .any(|marker| line.starts_with(marker.as_bytes()))
    });
    if conflicted {
        return Err(TextProblem::MergeConflict);
    }
    serde_json::from_slice(bytes).map_err(|e| TextProblem::NotJson(e.to_string()))
}

/// A JSON value as a lock's writer builds it: objects are key-sorted maps.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonOut {
    /// `null` (only inside a raw value).
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// An array, in its order.
    Array(Vec<Self>),
    /// An object, its keys in code point order.
    Object(BTreeMap<String, Self>),
}

impl JsonOut {
    /// A string value.
    #[must_use]
    pub fn string(text: impl Into<String>) -> Self {
        Self::String(text.into())
    }

    /// An array of strings.
    #[must_use]
    pub fn strings<'a>(items: impl IntoIterator<Item = &'a String>) -> Self {
        Self::Array(items.into_iter().map(|s| Self::String(s.clone())).collect())
    }

    /// An array of strings and nulls (`None`).
    #[must_use]
    pub fn strings_or_nulls(items: &[Option<String>]) -> Self {
        Self::Array(
            items
                .iter()
                .map(|s| s.as_ref().map_or(Self::Null, |s| Self::String(s.clone())))
                .collect(),
        )
    }

    /// An object of strings.
    #[must_use]
    pub fn string_map<'a>(map: impl IntoIterator<Item = (&'a String, &'a String)>) -> Self {
        Self::Object(
            map.into_iter()
                .map(|(k, v)| (k.clone(), Self::String(v.clone())))
                .collect(),
        )
    }

    /// A raw value, its object keys sorted at every depth.
    #[must_use]
    pub fn raw(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => Self::Number(n.clone()),
            Value::String(s) => Self::String(s.clone()),
            Value::Array(items) => Self::Array(items.iter().map(Self::raw).collect()),
            Value::Object(map) => {
                Self::Object(map.iter().map(|(k, v)| (k.clone(), Self::raw(v))).collect())
            }
        }
    }
}

/// `value` as a lock file's bytes (the module doc's layout), with one
/// trailing newline.
#[must_use]
pub fn write_pretty(value: &JsonOut) -> Vec<u8> {
    let mut out = String::new();
    write_value(&mut out, value, 0);
    out.push('\n');
    out.into_bytes()
}

fn indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_value(out: &mut String, value: &JsonOut, depth: usize) {
    match value {
        JsonOut::Null => out.push_str("null"),
        JsonOut::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsonOut::Number(n) => out.push_str(&n.to_string()),
        JsonOut::String(s) => write_string(out, s),
        JsonOut::Array(items) if items.is_empty() => out.push_str("[]"),
        JsonOut::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                indent(out, depth + 1);
                write_value(out, item, depth + 1);
            }
            out.push('\n');
            indent(out, depth);
            out.push(']');
        }
        JsonOut::Object(map) if map.is_empty() => out.push_str("{}"),
        JsonOut::Object(map) => {
            out.push('{');
            for (i, (key, item)) in map.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push('\n');
                indent(out, depth + 1);
                write_string(out, key);
                out.push_str(": ");
                write_value(out, item, depth + 1);
            }
            out.push('\n');
            indent(out, depth);
            out.push('}');
        }
    }
}

/// Whether a lock writes `c` as a `\uXXXX` escape beyond `JSON.stringify`'s
/// own (U+0000–U+001F).
///
/// Every other character [`fuz_sys::text::is_unprintable`] names: DEL and
/// the C1 controls, the soft hyphen, the combining grapheme joiner, the
/// Arabic letter mark, the zero-width characters and joiners, the bidi
/// marks, embeddings, overrides and isolates, the line and paragraph
/// separators, the word joiner and invisible operators, the Hangul fillers
/// and the braille blank, the variation selectors, the BOM, the interlinear
/// annotation, shorthand-format and musical-format characters, and the tag
/// characters.
///
/// The workspace's one named set of characters that change how text reads
/// without showing. A terminal message escapes these and more
/// (`escape_untrusted`: other format characters, spaces, private-use and
/// unassigned code points), which a lock writes raw. A test pins the whole
/// set: a change to `is_unprintable` changes the bytes every lock is
/// written in, and must be made on purpose.
#[must_use]
pub const fn lock_escapes(c: char) -> bool {
    (c as u32) >= 0x20 && fuz_sys::text::is_unprintable(c)
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || lock_escapes(c) => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    // Writing to a String is infallible.
                    let _ = write!(out, "\\u{unit:04x}");
                }
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Where in a lock a refusal is: `packages["eslint@8.57.1"].slots.minimatch`.
///
/// A key that is an identifier (ASCII letters, digits and `_`, not starting
/// with a digit) is written `.key` (bare at the start), any other
/// `["key"]`, an array index `[i]`. The keys are raw: the error holding a
/// path escapes it where it is printed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LockPath(String);

impl LockPath {
    /// The document's top.
    #[must_use]
    pub const fn top() -> Self {
        Self(String::new())
    }

    /// The path of member `key` below this one.
    #[must_use]
    pub fn key(&self, key: &str) -> Self {
        let mut path = self.0.clone();
        let ident = key
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if ident {
            if !path.is_empty() {
                path.push('.');
            }
            path.push_str(key);
        } else {
            let _ = write!(path, "[\"{key}\"]");
        }
        Self(path)
    }

    /// The path of element `index` below this one.
    #[must_use]
    pub fn index(&self, index: usize) -> Self {
        Self(format!("{}[{index}]", self.0))
    }

    /// The path as written, raw.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LockPath {
    /// The path, escaped for a message; the document's top as `the top`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("the top");
        }
        f.write_str(&fuz_sys::text::escape_untrusted(&self.0))
    }
}

/// `value` as a `serde_json::Value`, or the path and key of the first
/// duplicate key inside it.
///
/// # Errors
///
/// The first duplicate, in document order: its object's path and the key.
pub fn to_value(value: &Json, path: &LockPath) -> Result<Value, (LockPath, String)> {
    Ok(match value {
        Json::Null => Value::Null,
        Json::Bool(b) => Value::Bool(*b),
        Json::Number(n) => Value::Number(n.clone()),
        Json::String(s) => Value::String(s.clone()),
        Json::Array(items) => Value::Array(
            items
                .iter()
                .enumerate()
                .map(|(i, item)| to_value(item, &path.index(i)))
                .collect::<Result<_, _>>()?,
        ),
        Json::Object(members) => {
            let mut map = serde_json::Map::new();
            for (key, item) in members {
                if map.contains_key(key) {
                    return Err((path.clone(), key.clone()));
                }
                map.insert(key.clone(), to_value(item, &path.key(key))?);
            }
            Value::Object(map)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Json {
        parse_text(text.as_bytes()).unwrap()
    }

    #[test]
    fn duplicate_members_are_kept_in_order() {
        let json = parse(r#"{"a": 1, "b": {"c": 2, "c": 3}, "a": 4}"#);
        let Json::Object(members) = &json else {
            panic!("{json:?}")
        };
        let keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["a", "b", "a"]);
        let Json::Object(inner) = &members[1].1 else {
            panic!()
        };
        assert_eq!(inner.len(), 2, "serde_json's Value would keep one");
        // `to_value` refuses the first duplicate in document order.
        let (path, key) = to_value(&members[1].1, &LockPath::top().key("b")).unwrap_err();
        assert_eq!((path.as_str(), key.as_str()), ("b", "c"));
    }

    #[test]
    fn conflict_markers_are_found_before_json() {
        for marker in ["<<<<<<< ours", "=======", ">>>>>>> theirs"] {
            let text = format!("{{\n{marker}\n}}\n");
            assert_eq!(
                parse_text(text.as_bytes()),
                Err(TextProblem::MergeConflict),
                "{marker}"
            );
        }
        // Inside a string, not at a line's start: no marker.
        assert!(parse_text(br#"{"a": "<<<<<<<"}"#).is_ok());
    }

    #[test]
    fn a_bom_and_trailing_text_are_no_json() {
        let bom = [b"\xef\xbb\xbf".as_slice(), b"{}"].concat();
        assert!(matches!(parse_text(&bom), Err(TextProblem::NotJson(_))));
        assert!(matches!(parse_text(b"{} {}"), Err(TextProblem::NotJson(_))));
        assert!(matches!(
            parse_text(b"{\"a\": \"\xff\"}"),
            Err(TextProblem::NotJson(_))
        ));
    }

    /// `value` with its keys sorted, as `serde_json`'s pretty printer writes
    /// it: the `JSON.stringify(v, null, 2)` layout.
    fn serde_pretty(value: &Value) -> String {
        serde_json::to_string_pretty(value).unwrap() + "\n"
    }

    #[test]
    fn the_layout_is_serde_jsons_pretty_print() {
        let value: Value = serde_json::from_str(
            r#"{"z": [1, [], {}, {"b": null, "a": [true, false]}], "a": "x\u0001\n\"\\",
                "m": {"10": 1, "3": 2, "@a/b@1": 3}, "n": -1.5e3}"#,
        )
        .unwrap();
        let written = String::from_utf8(write_pretty(&JsonOut::raw(&value))).unwrap();
        assert_eq!(written, serde_pretty(&value));
        assert!(written.ends_with("}\n") && !written.ends_with("\n\n"));
    }

    #[test]
    fn invisible_and_bidi_characters_are_escaped_lowercase() {
        let text = "a\u{202e}b\u{200b}c\u{feff}d\u{e0041}e\u{7f}f\u{ad}g é 日本";
        let written = String::from_utf8(write_pretty(&JsonOut::string(text))).unwrap();
        assert_eq!(
            written,
            "\"a\\u202eb\\u200bc\\ufeffd\\udb40\\udc41e\\u007ff\\u00adg é 日本\"\n"
        );
        // Either form reads back as the same string.
        assert_eq!(parse(&written), Json::String(text.to_string()));
        assert_eq!(
            parse("\"a\u{202e}b\""),
            Json::String("a\u{202e}b".to_string())
        );
    }

    /// The escape set, pinned: every range of characters a lock writes as
    /// `\uXXXX` beyond `JSON.stringify`'s own. The brief's minimum is inside
    /// it (U+200B–U+200F, U+202A–U+202E, U+2060–U+2064, U+2066–U+2069,
    /// U+FEFF, U+00AD, U+061C).
    #[test]
    fn the_escape_set_is_pinned() {
        let expected: &[(u32, u32)] = &[
            (0x7f, 0x9f),
            (0xad, 0xad),
            (0x34f, 0x34f),
            (0x61c, 0x61c),
            (0x115f, 0x1160),
            (0x17b4, 0x17b5),
            (0x180b, 0x180f),
            (0x200b, 0x200f),
            (0x2028, 0x202e),
            (0x2060, 0x206f),
            (0x2800, 0x2800),
            (0x3164, 0x3164),
            (0xfe00, 0xfe0f),
            (0xfeff, 0xfeff),
            (0xffa0, 0xffa0),
            (0xfff0, 0xfffb),
            (0x1bca0, 0x1bca3),
            (0x1d173, 0x1d17a),
            (0xe0000, 0xe0fff),
        ];
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for c in (0..=0x10_ffff).filter_map(char::from_u32) {
            if !lock_escapes(c) {
                continue;
            }
            let cp = c as u32;
            match ranges.last_mut() {
                Some((_, end)) if *end + 1 == cp => *end = cp,
                _ => ranges.push((cp, cp)),
            }
        }
        assert_eq!(ranges, expected);
    }

    #[test]
    fn paths_read_as_the_texts_write_them() {
        let path = LockPath::top()
            .key("packages")
            .key("eslint@8.57.1")
            .key("slots")
            .key("minimatch");
        assert_eq!(
            path.as_str(),
            r#"packages["eslint@8.57.1"].slots.minimatch"#
        );
        assert_eq!(LockPath::top().key("os").index(2).as_str(), "os[2]");
        assert_eq!(
            LockPath::top().key("a\u{202e}").to_string(),
            "[\"a\\u{202e}\"]"
        );
    }
}
