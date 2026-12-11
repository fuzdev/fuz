//! The bounds of a registry's key: 1 to a maximum of printable ASCII
//! characters (`!` through `~`, so no whitespace or control characters).
//! ASCII keeps the bound one number on both twins, where a UTF-16 length and
//! a UTF-8 one would differ. A room id and a presence set id share them.

/// Why a string is not a key: its length, or a character.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyError {
    Length,
    Character,
}

/// Whether `raw` is a key of at most `max` characters (module doc).
pub fn check_key(raw: &str, max: usize) -> Result<(), KeyError> {
    if raw.is_empty() || raw.len() > max {
        return Err(KeyError::Length);
    }
    if !raw.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(KeyError::Character);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_is_bounded_printable_ascii() {
        assert_eq!(check_key("a:b-1", 8), Ok(()));
        assert_eq!(check_key("!~", 2), Ok(()));
        assert_eq!(check_key("", 8), Err(KeyError::Length));
        assert_eq!(check_key("abc", 2), Err(KeyError::Length));
        for raw in ["a b", "a\tb", "é", "a\u{7f}"] {
            assert_eq!(check_key(raw, 8), Err(KeyError::Character), "{raw:?}");
        }
    }
}
