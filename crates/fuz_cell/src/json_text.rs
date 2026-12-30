//! [`JsonText`] — JSON carried as text and serialized without a tree.

use std::cell::RefCell;
use std::fmt;

use serde::de::{DeserializeSeed, Deserializer, Error as _, MapAccess, SeqAccess, Visitor};
use serde::ser::{Error as _, SerializeMap, SerializeSeq};
use serde::{Serialize, Serializer};
use serde_json::Value;

/// JSON text that serializes as the JSON it holds.
///
/// Read token by token as it is written, so it costs its bytes and never a
/// `Value`, whose tree can take many times the memory of its text. The output
/// is compact, with numbers as a `Value` writes them and keys in the text's
/// order. A key the text repeats is written each time, which jsonb text never
/// does. Text that isn't JSON, or is nested past `serde_json`'s depth limit,
/// fails the serialization, by then with part of it written: render into a
/// buffer, as `fuz_actions` does, never straight to a client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonText(String);

impl JsonText {
    /// Wrap `text`, unchecked: for a `jsonb` column read as `::text`.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text as it was given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Build the tree, for code that reads into the JSON.
    ///
    /// # Errors
    ///
    /// The `serde_json` error for text that isn't JSON, or is nested past its
    /// depth limit.
    pub fn parse(&self) -> serde_json::Result<Value> {
        serde_json::from_str(&self.0)
    }
}

impl Serialize for JsonText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = serde_json::Deserializer::from_str(&self.0);
        let written = text
            .deserialize_any(Write(serializer))
            .map_err(S::Error::custom)?;
        text.end().map_err(S::Error::custom)?;
        Ok(written)
    }
}

/// Writes the value it visits to a serializer.
struct Write<S>(S);

/// A value not read yet. `Serialize` takes `&self` and reading consumes the
/// deserializer, so it is taken out of the cell.
struct Unread<D>(RefCell<Option<D>>);

impl<D> Unread<D> {
    const fn new(deserializer: D) -> Self {
        Self(RefCell::new(Some(deserializer)))
    }
}

impl<'de, D: Deserializer<'de>> Serialize for Unread<D> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let deserializer = self
            .0
            .borrow_mut()
            .take()
            .ok_or_else(|| S::Error::custom("a value is read once"))?;
        deserializer
            .deserialize_any(Write(serializer))
            .map_err(S::Error::custom)
    }
}

/// Writes the next element of an array.
struct Element<'a, S>(&'a mut S);

impl<'de, S: SerializeSeq> DeserializeSeed<'de> for Element<'_, S> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        self.0
            .serialize_element(&Unread::new(deserializer))
            .map_err(D::Error::custom)
    }
}

/// Writes the value of an object's current key.
struct Entry<'a, S>(&'a mut S);

impl<'de, S: SerializeMap> DeserializeSeed<'de> for Entry<'_, S> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        self.0
            .serialize_value(&Unread::new(deserializer))
            .map_err(D::Error::custom)
    }
}

impl<'de, S: Serializer> Visitor<'de> for Write<S> {
    type Value = S::Ok;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E: serde::de::Error>(self, v: bool) -> Result<S::Ok, E> {
        self.0.serialize_bool(v).map_err(E::custom)
    }

    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<S::Ok, E> {
        self.0.serialize_i64(v).map_err(E::custom)
    }

    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<S::Ok, E> {
        self.0.serialize_u64(v).map_err(E::custom)
    }

    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<S::Ok, E> {
        self.0.serialize_f64(v).map_err(E::custom)
    }

    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<S::Ok, E> {
        self.0.serialize_str(v).map_err(E::custom)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<S::Ok, E> {
        self.0.serialize_unit().map_err(E::custom)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut elements: A) -> Result<S::Ok, A::Error> {
        let mut seq = self.0.serialize_seq(None).map_err(A::Error::custom)?;
        while elements.next_element_seed(Element(&mut seq))?.is_some() {}
        seq.end().map_err(A::Error::custom)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<S::Ok, A::Error> {
        let mut map = self.0.serialize_map(None).map_err(A::Error::custom)?;
        while let Some(key) = entries.next_key::<String>()? {
            map.serialize_key(&key).map_err(A::Error::custom)?;
            entries.next_value_seed(Entry(&mut map))?;
        }
        map.end().map_err(A::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::JsonText;

    fn written(text: &str) -> serde_json::Result<String> {
        serde_json::to_string(&JsonText::new(text.to_owned()))
    }

    #[test]
    fn writes_what_a_value_would_in_the_texts_own_key_order() {
        for (text, expected) in [
            (
                r#"{"b": 1, "aa": [true, null]}"#,
                r#"{"b":1,"aa":[true,null]}"#,
            ),
            (
                "[1e300, 5e-324, -0.0, 0.1, -5, 18446744073709551615]",
                "[1e300,5e-324,-0.0,0.1,-5,18446744073709551615]",
            ),
            (
                r#"{"": {}, "é\n": "\u0000😀"}"#,
                "{\"\":{},\"é\\n\":\"\\u0000😀\"}",
            ),
            ("[]", "[]"),
            (r#""a""#, r#""a""#),
        ] {
            assert_eq!(written(text).unwrap(), expected);
            let tree: Value = serde_json::from_str(text).unwrap();
            assert_eq!(serde_json::from_str::<Value>(expected).unwrap(), tree);
        }
        // a number printed in full reads back as the double it was stored from
        assert_eq!(written(&format!("1{}", "0".repeat(300))).unwrap(), "1e300");
    }

    #[test]
    fn refuses_what_a_parse_refuses() {
        let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
        for text in ["", "{", "[1] 2", "nul", deep.as_str()] {
            assert!(written(text).is_err(), "{text:?}");
            assert!(JsonText::new(text.to_owned()).parse().is_err(), "{text:?}");
        }
    }
}
