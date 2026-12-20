//! npm's version and range semantics: node-semver's, as npm applies them to
//! dependency specs.
//!
//! [`NpmVersion`] is node-semver's `SemVer` (build metadata outside
//! equality and order), [`NpmRange`] its `Range` (the normalized string is
//! byte-identical to `new Range(r).range`, and [`NpmRange::test`] applies
//! its prerelease rule), and [`NpmSpec::classify`] is npm-package-arg's
//! registry-spec reading (version, range, or tag). [`NpmSemver`] is the
//! three as the resolver's version scheme.
//!
//! The grammar is strict. npm reads every dependency spec in node-semver's
//! loose mode; wherever strict parses, loose reads the same, and what only
//! loose accepts is refused here. The **named differences** from npm
//! ([`RangeError::is_npm_difference`]) are refusals on grounds npm does not
//! apply. npm accepts:
//!
//! - loose-only input: `1.2.3beta`, `>=01.0.0` (npm: `1.2.3-beta`,
//!   `>=1.0.0`). A spec that is `=` and a version strict parses is no
//!   difference: [`NpmSpec::classify`] reads `=1.2.3` as version `1.2.3`,
//!   as npm does;
//! - a numeric prerelease identifier above 2^53−1, which npm keeps and
//!   compares as a lossy float.
//!
//! npm reads on their other merits (and may still refuse):
//!
//! - an empty `||` alternative, also one that is only build metadata: npm
//!   reads `^1.0.0 ||` as `*`;
//! - input with a non-ASCII character npm reads: it trims and splits on
//!   JS whitespace (`^1.0.0` and a no-break space is `^1.0.0`), and its
//!   loose parse drops a comparator it can't read (`>=1.0.0 é` is
//!   `>=1.0.0`); `＾1.0.0` it refuses too;
//! - a range or spec over [`MAX_RANGE_LENGTH`] bytes (node-semver has no
//!   cap on a range).
//!
//! The other refusals npm makes too, among them a major, minor, or patch
//! above 2^53−1, written or produced by desugaring (the upper bound of
//! `^9007199254740991.0.0`), and a version over node-semver's 256 bytes.
//!
//! The pipeline is node-semver's own regex pipeline, run on its own
//! patterns: `re` transcribes them and `pattern` is the small backtracking
//! matcher that runs them with JS's matching rules, as far as this grammar
//! exercises them. `scripts/semver-diff/` generates
//! the expected table this module is tested against, from the
//! node-semver bundled in npm.

mod error;
mod pattern;
mod range;
mod re;
mod scheme;
mod spec;
mod version;

pub use error::RangeError;
pub use range::{MAX_RANGE_LENGTH, NpmRange};
pub use scheme::NpmSemver;
pub use spec::NpmSpec;
pub use version::{MAX_SAFE_COMPONENT, NpmVersion, PrereleaseId, VersionCore, VersionLine};

use pattern::is_js_space;

/// node-semver's two parse modes. Strict is the only one this module
/// accepts; loose is run to name npm's reading in a
/// [`RangeError::LooseOnly`] refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Strict = 0,
    Loose = 1,
}

/// Refuses `text` with a character outside ASCII as
/// [`RangeError::NonAscii`], naming the first that isn't JS whitespace,
/// else the first.
///
/// Whether npm reads it at all is `read`'s answer over an ASCII stand-in
/// for npm's view: each JS whitespace character outside ASCII as a space
/// (npm trims, splits and matches `\s` on it), every other one as
/// [`UNREAD`], which no node-semver pattern matches either. npm reads it
/// when `read` accepts the stand-in or refuses it with a named difference.
/// `read` is the calling parser: the stand-in is ASCII, so the parser
/// re-enters here only to pass.
fn require_ascii<T>(
    text: &str,
    read: impl FnOnce(&str) -> Result<T, RangeError>,
) -> Result<(), RangeError> {
    let outside = || text.chars().filter(|c| !c.is_ascii());
    let Some(found) = outside()
        .find(|&c| !is_js_space_non_ascii(c))
        .or_else(|| outside().next())
    else {
        return Ok(());
    };
    let stand_in: String = text
        .chars()
        .map(|c| match c {
            _ if c.is_ascii() => c,
            _ if is_js_space_non_ascii(c) => ' ',
            _ => UNREAD,
        })
        .collect();
    Err(RangeError::NonAscii {
        found,
        npm_reads: read(&stand_in).map_or_else(|e| e.is_npm_difference(), |_| true),
    })
}

/// A character no node-semver pattern matches, JS's `\s` doesn't, and no
/// tag may hold, so npm reads it as it reads any other character outside
/// ASCII that isn't whitespace (the table's `"\u{1}"` case holds it to
/// npm).
const UNREAD: char = '\u{1}';

/// A character outside ASCII that JS's `\s` matches (Unicode `Zs`, the
/// line and paragraph separators, and the BOM).
const fn is_js_space_non_ascii(c: char) -> bool {
    matches!(
        c,
        '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// JS `String.prototype.trim` over ASCII.
fn js_trim(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_ascii() && is_js_space(c as u8))
}

/// JS `text.split(/\s+/)`: empty strings at the ends are kept.
fn split_ws(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if is_js_space(bytes[i]) {
            out.push(&text[start..i]);
            while i < bytes.len() && is_js_space(bytes[i]) {
                i += 1;
            }
            start = i;
        } else {
            i += 1;
        }
    }
    out.push(&text[start..]);
    out
}

/// JS `text.replace(/\s+/g, ' ')`.
fn collapse_ws(text: &str) -> String {
    split_ws(text).join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_string_helpers() {
        assert_eq!(split_ws(""), [""]);
        assert_eq!(split_ws(" a \t b "), ["", "a", "b", ""]);
        assert_eq!(collapse_ws("a\u{b}\u{c} b"), "a b");
        assert_eq!(js_trim("\u{b} a \r\n"), "a");
    }
}
