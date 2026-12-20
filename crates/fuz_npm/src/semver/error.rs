//! Why a version, range, or registry spec was refused.

use fuz_sys::text::quoted;
use thiserror::Error;

/// Why a version, range, or registry spec was refused.
///
/// Each `Display` is a reason fragment ("it is not a valid version"), to
/// sit after a caller's own subject line (the package, the spec, who asked
/// for it); nothing here names the input.
///
/// The **named differences** from npm ([`RangeError::is_npm_difference`])
/// are refusals on grounds npm does not apply: npm accepts every input
/// refused as [`RangeError::LooseOnly`] or
/// [`RangeError::PrereleaseTooLarge`], and reads one refused as
/// [`RangeError::TooLong`], [`RangeError::NonAscii`] with `npm_reads`,
/// or [`RangeError::EmptyAlternative`] (the alternative as `*`) on its
/// other merits (it may still refuse it). Every other refusal is one npm
/// makes too.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RangeError {
    /// A range or spec longer than
    /// [`MAX_RANGE_LENGTH`](super::MAX_RANGE_LENGTH); node-semver has no cap
    /// on a range.
    #[error("it is longer than {limit} bytes")]
    TooLong {
        /// The cap that refused it.
        limit: usize,
    },
    /// A version longer than node-semver's own cap of 256 bytes, which npm
    /// refuses too.
    #[error("it is longer than {limit} bytes")]
    VersionTooLong {
        /// The cap that refused it.
        limit: usize,
    },
    /// A character outside ASCII. npm trims JS whitespace (it reads
    /// `"^1.0.0\u{a0}"` as `^1.0.0`, and `"\u{a0}latest"` as the tag), and
    /// its loose parse drops a comparator it can't read (`>=1.0.0 é` is
    /// `>=1.0.0`, silently changing the range); it refuses the rest
    /// (`＾1.0.0`, `1.2.3\u{200b}`).
    #[error("it contains a non-ASCII character (U+{:04X})", u32::from(*found))]
    NonAscii {
        /// The first that isn't JS whitespace, else the first, named by code
        /// point: neither the whitespace npm trims nor a look-alike (`＾`)
        /// shows as non-ASCII when printed.
        found: char,
        /// Whether npm reads it (a named difference) rather than refusing
        /// it too.
        npm_reads: bool,
    },
    /// An `||` alternative with nothing in it. npm reads it as `*`, so
    /// `^1.0.0 ||` accepts every version.
    #[error("it has an empty \"||\" alternative, which npm reads as \"*\"")]
    EmptyAlternative,
    /// A major, minor, or patch above 2^53−1, written or produced by
    /// desugaring (the upper bound of `^9007199254740991.0.0`). npm refuses
    /// it too.
    #[error("a version component exceeds 2^53-1")]
    ComponentTooLarge,
    /// A numeric prerelease identifier above 2^53−1. npm keeps it, as a
    /// string it compares as a lossy float.
    #[error("a prerelease number exceeds 2^53-1")]
    PrereleaseTooLarge,
    /// Valid only under npm's loose parsing, which npm applies to every
    /// dependency spec (`1.2.3beta`, `>=01.0.0`; `=1.2.3` read as a version
    /// alone, which a spec of that form is not: `NpmSpec::classify`).
    ///
    /// The reading is node-semver's text, except for a numeric prerelease
    /// identifier of 2^53−1 written with leading zeros, which npm keeps
    /// as written and this prints without them.
    #[error(
        "it needs npm's loose parsing (npm reads it as {})",
        quoted(display_reading(reading))
    )]
    LooseOnly {
        /// npm's reading: the normalized range or version string.
        reading: String,
    },
    /// A range part that is no comparator after desugaring.
    #[error("{} is not a valid comparator", quoted(comparator))]
    InvalidComparator {
        /// The part, as the pipeline left it.
        comparator: String,
    },
    /// Not a version.
    #[error("it is not a valid version")]
    InvalidVersion,
    /// A registry spec that is no version, range, or tag name a URL can
    /// carry unescaped.
    #[error("it is not a version, a range, or a valid tag name")]
    InvalidSpec,
}

impl RangeError {
    /// Whether this is one of the named differences: a refusal on grounds
    /// npm does not apply (the type's doc).
    #[must_use]
    pub const fn is_npm_difference(&self) -> bool {
        matches!(
            self,
            Self::NonAscii {
                npm_reads: true,
                ..
            } | Self::TooLong { .. }
                | Self::EmptyAlternative
                | Self::PrereleaseTooLarge
                | Self::LooseOnly { .. }
        )
    }
}

/// node-semver normalizes "any version" to the empty string; a message
/// says `*`.
const fn display_reading(reading: &str) -> &str {
    if reading.is_empty() { "*" } else { reading }
}
