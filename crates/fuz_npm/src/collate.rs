//! `a.localeCompare(b, 'en')`: the order npm sorts a lockfile's keys in
//! (`json-stringify-nice`), by ICU's root collation, which `en` uses as is.
//!
//! A hand collator over ASCII, the alphabet of every key npm writes from
//! the registry (package names, `node_modules/` paths, field names, `bin`
//! commands, `engines` keys), held to node's own `localeCompare` by the
//! `collate_diff` test (`scripts/collate-diff/`):
//!
//! - **Primary**: the characters by their primary weight, `\t \n \v \f \r`,
//!   space, `` _ - , ; : ! ? . ' " ( ) [ ] { } @ * / \ & # % ` ^ + < = > | ~ $ ``,
//!   the digits, then the letters, case ignored. No numeric collation
//!   (`a10` before `a2`). The other control characters (U+0000–U+0008,
//!   U+000E–U+001F, U+007F) are ignorable at every level.
//! - **Tertiary**, when the primary weights are equal: lowercase before
//!   uppercase, at the first character where they differ.
//! - Two keys equal at both levels compare equal (`a\u{1}b` and `ab`); a
//!   stable sort keeps them in their input order, as npm's does.
//!
//! **Beyond ASCII** the collator is an approximation, not ICU: a non-ASCII
//! character weighs more than every ASCII one, by code point, with no case
//! or accent levels (ICU sorts `é` with `e`). No key npm writes from the
//! registry carries one; a `bin` command or a raw field's key could.

use std::cmp::Ordering;

/// The ASCII characters in ascending primary weight; those absent are
/// ignorable. A letter's uppercase shares its lowercase weight.
const PRIMARY_ORDER: &[u8] =
    b"\t\n\x0b\x0c\r _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789abcdefghijklmnopqrstuvwxyz";

/// Each ASCII character's primary weight (1-based; 0 is ignorable).
const PRIMARY: [u8; 128] = primary_table();

const fn primary_table() -> [u8; 128] {
    let mut table = [0u8; 128];
    let mut i = 0;
    while i < PRIMARY_ORDER.len() {
        // At most 128 entries, so the weight fits a `u8`.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "PRIMARY_ORDER has fewer than 256 entries"
        )]
        let weight = (i + 1) as u8;
        table[PRIMARY_ORDER[i] as usize] = weight;
        let upper = PRIMARY_ORDER[i].to_ascii_uppercase();
        table[upper as usize] = weight;
        i += 1;
    }
    table
}

/// One character's weights: primary (`None` when ignorable) and tertiary
/// (uppercase ASCII letters 1, the rest 0).
fn weights(c: char) -> (Option<u32>, u8) {
    match u8::try_from(c) {
        Ok(b) if b.is_ascii() => {
            let primary = PRIMARY[usize::from(b)];
            (
                (primary != 0).then_some(u32::from(primary)),
                u8::from(b.is_ascii_uppercase()),
            )
        }
        // Past every ASCII weight, by code point (the module doc).
        _ => (Some(0x100 + u32::from(c)), 0),
    }
}

/// `a.localeCompare(b, 'en')` (the module doc).
#[must_use]
pub fn locale_compare_en(a: &str, b: &str) -> Ordering {
    let level = |text: &str| -> (Vec<u32>, Vec<u8>) {
        text.chars()
            .filter_map(|c| match weights(c) {
                (Some(primary), tertiary) => Some((primary, tertiary)),
                (None, _) => None,
            })
            .unzip()
    };
    let (a_primary, a_tertiary) = level(a);
    let (b_primary, b_tertiary) = level(b);
    a_primary
        .cmp(&b_primary)
        .then_with(|| a_tertiary.cmp(&b_tertiary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_name_alphabet_in_order() {
        let mut keys = vec![
            "a~b",
            "a/b",
            "a@b",
            "a.b",
            "a-b",
            "a_b",
            "a!b",
            "a(b",
            "a*b",
            "a'b",
            "a0",
            "ab",
            "aB",
            "Ab",
            "a",
            "A",
            "a10",
            "a2",
            "@s/a",
            "node_modules/a",
            "",
        ];
        keys.sort_by(|a, b| locale_compare_en(a, b));
        assert_eq!(
            keys,
            [
                "",
                "@s/a",
                "a",
                "A",
                "a_b",
                "a-b",
                "a!b",
                "a.b",
                "a'b",
                "a(b",
                "a@b",
                "a*b",
                "a/b",
                "a~b",
                "a0",
                "a10",
                "a2",
                "ab",
                "aB",
                "Ab",
                "node_modules/a"
            ]
        );
    }

    #[test]
    fn controls_are_ignorable_and_case_is_tertiary() {
        assert_eq!(locale_compare_en("a\u{1}b", "ab"), Ordering::Equal);
        assert_eq!(locale_compare_en("aB", "Ab"), Ordering::Less);
        assert_eq!(locale_compare_en("ab", "Aa"), Ordering::Greater);
        assert_eq!(locale_compare_en("\t", " "), Ordering::Less);
    }
}
