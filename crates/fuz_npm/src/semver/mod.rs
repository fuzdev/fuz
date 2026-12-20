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
//! - input with a non-ASCII character: npm trims Unicode whitespace, so
//!   `^1.0.0` followed by a no-break space is `^1.0.0` to it;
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

/// [`RangeError::NonAscii`] naming the first character outside ASCII.
fn require_ascii(text: &str) -> Result<(), RangeError> {
    text.chars()
        .find(|c| !c.is_ascii())
        .map_or(Ok(()), |found| Err(RangeError::NonAscii { found }))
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
