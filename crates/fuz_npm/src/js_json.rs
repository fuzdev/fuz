//! JSON as JS holds and writes it, for the files fuzi writes in npm's exact
//! bytes (`package-lock.json`).
//!
//! - [`JsObject`] is a JS object's own string keys: `Object.keys` lists the
//!   array-index keys (`0` to `2^32 − 2`, spelled canonically) first, in
//!   ascending order, then the rest in insertion order, and setting a key
//!   that exists keeps its place. A value read with `JSON.parse` keeps a
//!   repeated key at its first place, with its last value ([`JsValue::from_json`]).
//! - [`stringify_nice`] is npm's `json-stringify-nice` over
//!   `JSON.stringify`: in every object, scalars (arrays, `null`, booleans,
//!   numbers, strings) before objects; within each group the preferred keys
//!   first, in their list's order, then the rest by
//!   [`locale_compare_en`], a stable sort; and the
//!   object rebuilt by assignment, so array-index keys move first again and
//!   a `__proto__` key is never written (assigning it sets the new object's
//!   prototype instead).
//! - Strings escape as `JSON.stringify` does (`"`, `\`, `\b \f \n \r \t`,
//!   other U+0000–U+001F as lowercase `\u00xx`; everything else raw), and
//!   numbers are written as JS's `Number.prototype.toString` writes the
//!   double they parse to ([`js_number`]): `1500`, not serde's `1500.0`.

use std::cmp::Ordering;
use std::fmt::Write as _;

use fuz_package::Json;
use serde_json::{Number, Value};

use crate::collate::locale_compare_en;

/// A JS object's own string keys (the module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsObject<T> {
    members: Vec<(String, T)>,
}

impl<T> Default for JsObject<T> {
    fn default() -> Self {
        Self {
            members: Vec::new(),
        }
    }
}

impl<T> JsObject<T> {
    /// Define `key` as an own member, as `JSON.parse` does: `object[key] =
    /// value` for every key but `__proto__` ([`assign`](Self::assign)).
    pub fn set(&mut self, key: impl Into<String>, value: T) {
        let key = key.into();
        if let Some(slot) = self.members.iter_mut().find(|(k, _)| *k == key) {
            slot.1 = value;
        } else {
            self.members.push((key, value));
        }
    }

    /// JS assignment, `object[key] = value`: [`set`](Self::set), except
    /// that `__proto__` without an own `__proto__` member reaches
    /// `Object.prototype`'s setter, which ignores a string, and nothing is
    /// set. An own `__proto__` kept here is still never written: npm's
    /// writer then drops it, as json-stringify-nice rebuilds each object by
    /// assignment ([`stringify_nice`]).
    pub fn assign(&mut self, key: impl Into<String>, value: T) {
        let key = key.into();
        if key == "__proto__" && self.get(&key).is_none() {
            return;
        }
        self.set(key, value);
    }

    /// `delete object[key]`.
    pub fn delete(&mut self, key: &str) {
        self.members.retain(|(k, _)| k != key);
    }

    /// `object[key]`, `None` when the key is absent.
    pub fn get(&self, key: &str) -> Option<&T> {
        self.members.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Whether the object has no keys.
    pub const fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// The members in `Object.keys` order.
    pub fn entries(&self) -> Vec<(&str, &T)> {
        let mut indices: Vec<(u32, &str, &T)> = Vec::new();
        let mut rest: Vec<(&str, &T)> = Vec::new();
        for (key, value) in &self.members {
            match array_index(key) {
                Some(index) => indices.push((index, key, value)),
                None => rest.push((key, value)),
            }
        }
        indices.sort_by_key(|(index, _, _)| *index);
        indices
            .into_iter()
            .map(|(_, key, value)| (key, value))
            .chain(rest)
            .collect()
    }

    /// The keys in `Object.keys` order.
    pub fn keys(&self) -> Vec<String> {
        self.entries()
            .into_iter()
            .map(|(key, _)| key.to_string())
            .collect()
    }

    /// The members in insertion order, consumed.
    pub fn into_members(self) -> Vec<(String, T)> {
        self.members
    }
}

/// The array index a key spells (`0` to `2^32 − 2`, no leading zero), or
/// `None`.
fn array_index(key: &str) -> Option<u32> {
    if key.is_empty() || (key.len() > 1 && key.starts_with('0')) {
        return None;
    }
    if !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    key.parse::<u32>().ok().filter(|&n| n != u32::MAX)
}

/// A JSON value as JS holds it.
#[derive(Debug, Clone, PartialEq)]
pub enum JsValue {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number, as parsed (written as the double it reads as).
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Self>),
    /// An object.
    Object(JsObject<Self>),
}

impl JsValue {
    /// A string value.
    pub fn string(text: impl Into<String>) -> Self {
        Self::String(text.into())
    }

    /// A value as `JSON.parse` reads its text: a repeated key at its first
    /// place, with its last value.
    #[must_use]
    pub fn from_json(value: &Json) -> Self {
        match value {
            Json::Null => Self::Null,
            Json::Bool(b) => Self::Bool(*b),
            Json::Number(n) => Self::Number(n.clone()),
            Json::String(s) => Self::String(s.clone()),
            Json::Array(items) => Self::Array(items.iter().map(Self::from_json).collect()),
            Json::Object(members) => {
                let mut object = JsObject::default();
                for (key, value) in members {
                    object.set(key.clone(), Self::from_json(value));
                }
                Self::Object(object)
            }
        }
    }

    /// A `serde_json` value (its object keys in code point order, which
    /// only a key order that sorting leaves alone can tell).
    #[must_use]
    pub fn from_value(value: &Value) -> Self {
        match value {
            Value::Null => Self::Null,
            Value::Bool(b) => Self::Bool(*b),
            Value::Number(n) => Self::Number(n.clone()),
            Value::String(s) => Self::String(s.clone()),
            Value::Array(items) => Self::Array(items.iter().map(Self::from_value).collect()),
            Value::Object(members) => {
                let mut object = JsObject::default();
                for (key, value) in members {
                    object.set(key.clone(), Self::from_value(value));
                }
                Self::Object(object)
            }
        }
    }

    /// JS truthiness.
    #[must_use]
    pub fn truthy(&self) -> bool {
        match self {
            Self::Null => false,
            Self::Bool(b) => *b,
            Self::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
            Self::String(s) => !s.is_empty(),
            Self::Array(_) | Self::Object(_) => true,
        }
    }

    /// The string, when the value is one.
    #[must_use]
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    /// The object, when the value is one.
    #[must_use]
    pub const fn as_object(&self) -> Option<&JsObject<Self>> {
        match self {
            Self::Object(object) => Some(object),
            _ => None,
        }
    }

    /// `typeof value === 'object'` for a non-null value: an object or an
    /// array.
    #[must_use]
    pub const fn is_object_like(&self) -> bool {
        matches!(self, Self::Object(_) | Self::Array(_))
    }

    /// `json-stringify-nice`'s `isObj`: an object, not an array or `null`.
    const fn is_obj(&self) -> bool {
        matches!(self, Self::Object(_))
    }
}

/// `json-stringify-nice(value, preferred, indent)` with every `\n` then
/// replaced by `eol`, as npm writes a lockfile (the module doc). `indent`
/// is `JSON.stringify`'s string `space`: its first ten characters.
#[must_use]
pub fn stringify_nice(value: &JsValue, preferred: &[&str], indent: &str, eol: &str) -> String {
    let gap: String = indent.chars().take(10).collect();
    let mut out = String::new();
    write_value(&mut out, value, preferred, &gap, 0);
    if !gap.is_empty() {
        out.push('\n');
    }
    if eol == "\n" {
        out
    } else {
        out.replace('\n', eol)
    }
}

/// One object's members in the order `json-stringify-nice` writes them.
fn nice_order<'a>(
    object: &'a JsObject<JsValue>,
    preferred: &[&str],
) -> Vec<(&'a str, &'a JsValue)> {
    // `set[k] = v` into a fresh object never makes an own `__proto__`
    // (the setter takes it), so `JSON.stringify` never sees one.
    let mut entries: Vec<_> = object
        .entries()
        .into_iter()
        .filter(|(key, _)| *key != "__proto__")
        .collect();
    entries.sort_by(|(ak, av), (bk, bv)| match (av.is_obj(), bv.is_obj()) {
        (false, true) => Ordering::Less,
        (true, false) => Ordering::Greater,
        _ => {
            let a = preferred.iter().position(|p| p == ak);
            let b = preferred.iter().position(|p| p == bk);
            match (a, b) {
                (Some(a), Some(b)) => a.cmp(&b),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => locale_compare_en(ak, bk),
            }
        }
    });
    // `set[k] = v` into a fresh object: array-index keys move first,
    // ascending, the rest keep the sorted order.
    let (mut indices, rest): (Vec<_>, Vec<_>) = entries
        .into_iter()
        .partition(|(key, _)| array_index(key).is_some());
    indices.sort_by_key(|(key, _)| array_index(key));
    indices.into_iter().chain(rest).collect()
}

fn newline_indent(out: &mut String, gap: &str, depth: usize) {
    out.push('\n');
    for _ in 0..depth {
        out.push_str(gap);
    }
}

fn write_value(out: &mut String, value: &JsValue, preferred: &[&str], gap: &str, depth: usize) {
    match value {
        JsValue::Null => out.push_str("null"),
        JsValue::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        JsValue::Number(n) => out.push_str(&js_number(n)),
        JsValue::String(s) => quote(out, s),
        JsValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if !gap.is_empty() {
                    newline_indent(out, gap, depth + 1);
                }
                write_value(out, item, preferred, gap, depth + 1);
            }
            if !gap.is_empty() {
                newline_indent(out, gap, depth);
            }
            out.push(']');
        }
        JsValue::Object(object) => {
            let members = nice_order(object, preferred);
            if members.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push('{');
            for (i, (key, value)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                if !gap.is_empty() {
                    newline_indent(out, gap, depth + 1);
                }
                quote(out, key);
                out.push(':');
                if !gap.is_empty() {
                    out.push(' ');
                }
                write_value(out, value, preferred, gap, depth + 1);
            }
            if !gap.is_empty() {
                newline_indent(out, gap, depth);
            }
            out.push('}');
        }
    }
}

/// `JSON.stringify`'s string quoting.
fn quote(out: &mut String, text: &str) {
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
            c if u32::from(c) < 0x20 => {
                // Writing to a String is infallible.
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// A JSON number as JS writes the double it parses to
/// (`Number.prototype.toString`): the shortest digits that read back to the
/// double, in plain notation for a decimal exponent from −7 to 20 and
/// exponent notation (`1e+21`, `1.5e-7`) outside it; `-0` is `0`.
#[must_use]
pub fn js_number(number: &Number) -> String {
    // A finite JSON number always reads as an `f64` (a `u64` or `i64` past
    // 2^53 rounds as `JSON.parse` rounds it).
    let value = number.as_f64().unwrap_or(f64::NAN);
    js_double(value)
}

fn js_double(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    if !value.is_finite() {
        return "null".to_string();
    }
    if value < 0.0 {
        return format!("-{}", js_double(-value));
    }
    // Rust's `{:e}` writes the shortest round-tripping digits.
    let exp_form = format!("{value:e}");
    let (mantissa, exponent) = exp_form.split_once('e').unwrap_or((&exp_form, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    let exponent: i64 = exponent.parse().unwrap_or(0);
    let k = i64::try_from(digits.len()).unwrap_or(i64::MAX);
    let n = exponent + 1;
    let zeros = |count: i64| "0".repeat(usize::try_from(count).unwrap_or(0));
    if k <= n && n <= 21 {
        format!("{digits}{}", zeros(n - k))
    } else if 0 < n && n <= 21 {
        let split = usize::try_from(n).unwrap_or(0);
        format!("{}.{}", &digits[..split], &digits[split..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{digits}", zeros(-n))
    } else {
        let e = n - 1;
        let sign = if e >= 0 { '+' } else { '-' };
        let (first, rest) = digits.split_at(1);
        if rest.is_empty() {
            format!("{first}e{sign}{}", e.abs())
        } else {
            format!("{first}.{rest}e{sign}{}", e.abs())
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn number(text: &str) -> String {
        js_number(&serde_json::from_str::<Number>(text).unwrap())
    }

    /// `String(JSON.parse(text))` in node 26.
    #[test]
    fn numbers_are_written_as_js_writes_them() {
        for (text, js) in [
            ("0", "0"),
            ("-0", "0"),
            ("-0.0", "0"),
            ("1500", "1500"),
            ("1500.0", "1500"),
            ("1.5e3", "1500"),
            ("0.1", "0.1"),
            ("-2.5", "-2.5"),
            ("123456789012345678901", "123456789012345680000"),
            ("1e21", "1e+21"),
            ("1.5e21", "1.5e+21"),
            ("0.000001", "0.000001"),
            ("0.0000001", "1e-7"),
            ("1.25e-7", "1.25e-7"),
            ("9007199254740993", "9007199254740992"),
            ("18446744073709551615", "18446744073709552000"),
            ("-9223372036854775808", "-9223372036854776000"),
            ("5e-324", "5e-324"),
            ("1.7976931348623157e308", "1.7976931348623157e+308"),
            ("100", "100"),
            ("1e2", "100"),
            ("12.5", "12.5"),
            ("0.30000000000000004", "0.30000000000000004"),
        ] {
            assert_eq!(number(text), js, "{text}");
        }
    }

    /// `JSON.stringify`'s escapes, and nothing else escaped.
    #[test]
    fn strings_escape_as_json_stringify_does() {
        let mut out = String::new();
        quote(
            &mut out,
            "a\"b\\c\u{8}\u{c}\n\r\t\u{1}\u{1f}\u{7f}\u{2028}é😀",
        );
        assert_eq!(
            out,
            "\"a\\\"b\\\\c\\b\\f\\n\\r\\t\\u0001\\u001f\u{7f}\u{2028}é😀\""
        );
    }

    fn nice(value: &Value, preferred: &[&str]) -> String {
        stringify_nice(&JsValue::from_value(value), preferred, "  ", "\n")
    }

    /// Scalars (arrays included) before objects, preferred keys first in
    /// their order, then the rest by ICU `en`, at every depth. The expected
    /// texts here are npm's `json-stringify-nice` output in node 26.
    #[test]
    fn objects_sort_as_json_stringify_nice_does() {
        let value = json!({
            "packages": {"b": 1, "a_b": 2, "a-b": 3, "A": 4, "a": {"z": 1, "y": [2]}},
            "list": [{"b": 1, "a": 2}],
            "name": "x",
            "zed": null,
            "lockfileVersion": 3,
            "version": "1.0.0",
        });
        assert_eq!(
            nice(&value, &["name", "version", "lockfileVersion", "packages"]),
            r#"{
  "name": "x",
  "version": "1.0.0",
  "lockfileVersion": 3,
  "list": [
    {
      "a": 2,
      "b": 1
    }
  ],
  "zed": null,
  "packages": {
    "A": 4,
    "a_b": 2,
    "a-b": 3,
    "b": 1,
    "a": {
      "y": [
        2
      ],
      "z": 1
    }
  }
}
"#
        );
    }

    /// The rebuilt object puts array-index keys first, ascending, ahead of
    /// even the preferred keys and the scalar group.
    #[test]
    fn array_index_keys_come_first() {
        let value = json!({"b": {}, "10": 1, "name": "n", "2": {}, "01": 0});
        assert_eq!(
            stringify_nice(&JsValue::from_value(&value), &["name"], "\t", "\r\n"),
            "{\r\n\t\"2\": {},\r\n\t\"10\": 1,\r\n\t\"name\": \"n\",\r\n\t\"01\": 0,\r\n\t\"b\": {}\r\n}\r\n"
        );
    }

    /// `JSON.parse`: a repeated key keeps its first place and its last
    /// value.
    #[test]
    fn a_repeated_key_keeps_its_first_place() {
        let json: Json = serde_json::from_str(r#"{"b": 1, "a": 2, "b": 3}"#).unwrap();
        let JsValue::Object(object) = JsValue::from_json(&json) else {
            panic!("an object");
        };
        assert_eq!(object.keys(), ["b", "a"]);
        assert_eq!(object.get("b"), Some(&JsValue::Number(3.into())));
    }

    #[test]
    fn indent_is_at_most_ten_characters() {
        let text = stringify_nice(
            &JsValue::from_value(&json!({"a": 1})),
            &[],
            "            ",
            "\n",
        );
        assert_eq!(text, "{\n          \"a\": 1\n}\n");
    }
}
