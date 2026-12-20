//! `NpmVersion`: a version as node-semver's `SemVer` reads it.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use super::error::RangeError;
use super::re::{MAX_LENGTH, patterns};
use super::{Mode, js_trim, require_ascii};

/// The largest version number npm reads exactly: JS's
/// `Number.MAX_SAFE_INTEGER`, 2^53−1.
pub const MAX_SAFE_COMPONENT: u64 = (1 << 53) - 1;

/// One dot-separated prerelease identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PrereleaseId {
    /// All digits, no leading zero, at most [`MAX_SAFE_COMPONENT`]; sorts
    /// before every alphanumeric identifier.
    Numeric(u64),
    /// Anything else (letters, digits, `-`); sorts by bytes.
    Alpha(String),
}

impl PartialOrd for PrereleaseId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PrereleaseId {
    /// node-semver's `compareIdentifiers`.
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (Self::Numeric(a), Self::Numeric(b)) => a.cmp(b),
            (Self::Numeric(_), Self::Alpha(_)) => Ordering::Less,
            (Self::Alpha(_), Self::Numeric(_)) => Ordering::Greater,
            (Self::Alpha(a), Self::Alpha(b)) => a.as_bytes().cmp(b.as_bytes()),
        }
    }
}

impl fmt::Display for PrereleaseId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Numeric(n) => write!(f, "{n}"),
            Self::Alpha(s) => f.write_str(s),
        }
    }
}

/// A version as npm reads it (node-semver's `SemVer`, strict).
///
/// Unlike the `semver` crate's `Version`, build metadata is outside `Eq`,
/// `Ord`, and `Hash`: `1.0.0+a` and `1.0.0+b` are the same version to npm.
/// The build is kept for `Display` only. Every number is at most
/// [`MAX_SAFE_COMPONENT`], so it compares exactly as npm compares it.
#[derive(Debug, Clone)]
pub struct NpmVersion {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<PrereleaseId>,
    build: Option<String>,
}

/// The compatibility line a version belongs to: what a caret range pins.
///
/// The derived `Ord` is version order (every `0.0.p` line below every
/// `0.m` line, below every major line), so the variants stay in that
/// order: the resolver orders an allowance's slots by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VersionLine {
    /// `0.0.p`; displays as `0.0.p`.
    Patch(u64),
    /// `0.m.x` for a minor above 0; displays as `0.m`.
    Minor(u64),
    /// `M.x.x` for a major above 0; displays as `M`.
    Major(u64),
}

impl fmt::Display for VersionLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Major(m) => write!(f, "{m}"),
            Self::Minor(m) => write!(f, "0.{m}"),
            Self::Patch(p) => write!(f, "0.0.{p}"),
        }
    }
}

impl NpmVersion {
    /// Parse `text` as npm does in strict mode: surrounding whitespace and
    /// one leading `v` are allowed (`" v1.2.3 "` is `1.2.3`).
    ///
    /// # Errors
    ///
    /// [`RangeError::VersionTooLong`] over node-semver's 256 bytes,
    /// [`RangeError::NonAscii`] (named where npm reads it),
    /// [`RangeError::ComponentTooLarge`] and
    /// [`RangeError::PrereleaseTooLarge`] for a number above 2^53−1,
    /// [`RangeError::LooseOnly`] for a version npm reads only loosely
    /// (`=1.2.3`, `1.2.3beta`), else [`RangeError::InvalidVersion`].
    pub fn parse(text: &str) -> Result<Self, RangeError> {
        require_ascii(text, Self::parse)?;
        Self::parse_mode(text, Mode::Strict).map_err(|e| {
            match Self::parse_mode(text, Mode::Loose) {
                Ok(v) => RangeError::LooseOnly {
                    reading: v.core().to_string(),
                },
                // npm reads it loosely; the loose run's refusal is the named one.
                Err(loose) if loose.is_npm_difference() => loose,
                Err(_) => e,
            }
        })
    }

    /// node-semver's `new SemVer(text, loose)`; `text` is ASCII.
    pub(super) fn parse_mode(text: &str, mode: Mode) -> Result<Self, RangeError> {
        if text.len() > MAX_LENGTH {
            return Err(RangeError::VersionTooLong { limit: MAX_LENGTH });
        }
        let re = patterns();
        let pattern = match mode {
            Mode::Strict => &re.full,
            Mode::Loose => &re.loose,
        };
        let caps = pattern
            .captures(js_trim(text))
            .ok_or(RangeError::InvalidVersion)?;
        // The triple first: npm refuses an oversized one, and that refusal
        // outranks an oversized prerelease number, which npm keeps.
        let (major, minor, patch) = (
            component(caps.str(1))?,
            component(caps.str(2))?,
            component(caps.str(3))?,
        );
        let prerelease = caps
            .get(4)
            .map(|pre| {
                pre.split('.')
                    .map(|id| {
                        if id.bytes().all(|b| b.is_ascii_digit()) {
                            component(id).map(PrereleaseId::Numeric).map_err(|e| {
                                if e == RangeError::ComponentTooLarge {
                                    RangeError::PrereleaseTooLarge
                                } else {
                                    e
                                }
                            })
                        } else {
                            Ok(PrereleaseId::Alpha(id.to_string()))
                        }
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            major,
            minor,
            patch,
            prerelease,
            build: caps.get(5).map(str::to_string),
        })
    }

    #[must_use]
    pub const fn major(&self) -> u64 {
        self.major
    }

    #[must_use]
    pub const fn minor(&self) -> u64 {
        self.minor
    }

    #[must_use]
    pub const fn patch(&self) -> u64 {
        self.patch
    }

    #[must_use]
    pub fn prerelease(&self) -> &[PrereleaseId] {
        &self.prerelease
    }

    /// The build metadata after `+`, for display.
    #[must_use]
    pub fn build(&self) -> Option<&str> {
        self.build.as_deref()
    }

    /// The version without its build metadata: node-semver's `.version`, and
    /// how a range prints it.
    #[must_use]
    pub const fn core(&self) -> VersionCore<'_> {
        VersionCore(self)
    }

    /// The compatibility line: the major when above 0, else `0.minor` when
    /// the minor is above 0, else `0.0.patch` — the versions `^` treats as
    /// interchangeable.
    ///
    /// A prerelease takes its base's line (`2.0.0-rc.1` is on line `2`).
    /// That is an assumption, not npm's: npm has no lines, and `^2.0.0`
    /// does not accept `2.0.0-rc.1`.
    #[must_use]
    pub const fn line(&self) -> VersionLine {
        if self.major > 0 {
            VersionLine::Major(self.major)
        } else if self.minor > 0 {
            VersionLine::Minor(self.minor)
        } else {
            VersionLine::Patch(self.patch)
        }
    }

    pub(super) const fn has_prerelease(&self) -> bool {
        !self.prerelease.is_empty()
    }

    /// Whether `self` and `other` share `[major, minor, patch]`.
    pub(super) const fn same_triple(&self, other: &Self) -> bool {
        self.major == other.major && self.minor == other.minor && self.patch == other.patch
    }

    /// node-semver's `<0.0.0-0`, the null set's bound.
    pub(super) fn is_zero_zero(&self) -> bool {
        self.major == 0
            && self.minor == 0
            && self.patch == 0
            && self.prerelease == [PrereleaseId::Numeric(0)]
    }
}

/// A version number: digits, at most [`MAX_SAFE_COMPONENT`].
pub(super) fn component(digits: &str) -> Result<u64, RangeError> {
    match digits.parse::<u64>() {
        Ok(n) if n <= MAX_SAFE_COMPONENT => Ok(n),
        _ if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) => {
            Err(RangeError::ComponentTooLarge)
        }
        _ => Err(RangeError::InvalidVersion),
    }
}

impl PartialEq for NpmVersion {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for NpmVersion {}

impl Hash for NpmVersion {
    fn hash<H: Hasher>(&self, state: &mut H) {
        (self.major, self.minor, self.patch, &self.prerelease).hash(state);
    }
}

impl PartialOrd for NpmVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NpmVersion {
    /// node-semver's `compare`: the triple, then a version without a
    /// prerelease above one with, then the identifiers in order, a shorter
    /// list below a longer one it is a prefix of. Build metadata is ignored.
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
    }
}

/// [`NpmVersion::core`]'s display.
#[derive(Debug, Clone, Copy)]
pub struct VersionCore<'a>(&'a NpmVersion);

impl fmt::Display for VersionCore<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let v = self.0;
        write!(f, "{}.{}.{}", v.major, v.minor, v.patch)?;
        for (i, id) in v.prerelease.iter().enumerate() {
            f.write_str(if i == 0 { "-" } else { "." })?;
            write!(f, "{id}")?;
        }
        Ok(())
    }
}

impl fmt::Display for NpmVersion {
    /// The version with its build metadata: `1.2.3-rc.1+build.5`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.core())?;
        if let Some(build) = &self.build {
            write!(f, "+{build}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> NpmVersion {
        NpmVersion::parse(s).unwrap()
    }

    #[test]
    fn strict_parse_accepts_node_forms() {
        assert_eq!(v(" v1.2.3 ").to_string(), "1.2.3");
        assert_eq!(v("1.2.3-rc.1+b.01").to_string(), "1.2.3-rc.1+b.01");
        assert_eq!(v("1.2.3-rc.1+b.01").core().to_string(), "1.2.3-rc.1");
        assert_eq!(
            v("1.0.0-0a").prerelease(),
            [PrereleaseId::Alpha("0a".into())]
        );
    }

    #[test]
    fn build_is_outside_eq_and_ord() {
        assert_eq!(v("1.0.0+a"), v("1.0.0+b"));
        assert_eq!(v("1.0.0+a").cmp(&v("1.0.0")), Ordering::Equal);
    }

    #[test]
    fn ordering_follows_node() {
        let order = [
            "0.0.0-0",
            "0.0.0-0.0",
            "0.0.0-1",
            "0.0.0-a",
            "0.0.0-a.0",
            "0.0.0-b",
            "0.0.0",
            "0.1.0",
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
        ];
        for pair in order.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
    }

    #[test]
    fn refusals() {
        assert_eq!(
            NpmVersion::parse("1.2.3\u{a0}"),
            Err(RangeError::NonAscii {
                found: '\u{a0}',
                npm_reads: true
            })
        );
        assert_eq!(
            NpmVersion::parse("=1.2.3"),
            Err(RangeError::LooseOnly {
                reading: "1.2.3".into()
            })
        );
        assert_eq!(
            NpmVersion::parse("1.2.3beta"),
            Err(RangeError::LooseOnly {
                reading: "1.2.3-beta".into()
            })
        );
        assert_eq!(
            NpmVersion::parse("01.2.3"),
            Err(RangeError::LooseOnly {
                reading: "1.2.3".into()
            })
        );
        assert_eq!(NpmVersion::parse("1.2"), Err(RangeError::InvalidVersion));
        let long = format!("1.0.0-{}", "a".repeat(251));
        assert_eq!(
            NpmVersion::parse(&long),
            Err(RangeError::VersionTooLong { limit: 256 })
        );
    }

    #[test]
    fn components_are_capped_at_2_53_minus_1() {
        let max = MAX_SAFE_COMPONENT;
        assert_eq!(v(&format!("{max}.0.0")).major(), max);
        assert_eq!(
            v(&format!("1.0.0-{max}")).prerelease(),
            [PrereleaseId::Numeric(max)]
        );
        for s in [
            format!("{}.0.0", max + 1),
            format!("0.{}.0", max + 1),
            format!("0.0.{}", max + 1),
            // The triple's refusal outranks the prerelease's.
            format!("{}.0.0-{}", max + 1, max + 1),
        ] {
            assert_eq!(
                NpmVersion::parse(&s),
                Err(RangeError::ComponentTooLarge),
                "{s}"
            );
        }
        for s in [
            format!("1.0.0-{}", max + 1),
            "1.0.0-99999999999999999999999".to_string(),
            // Loose-only, but npm's loose reading keeps the number: the
            // named refusal is the prerelease's.
            format!("01.2.3-{}", max + 1),
            format!("1.2.3beta.{}", max + 1),
        ] {
            assert_eq!(
                NpmVersion::parse(&s),
                Err(RangeError::PrereleaseTooLarge),
                "{s}"
            );
        }
    }

    #[test]
    fn line() {
        assert_eq!(v("2.3.4").line(), VersionLine::Major(2));
        assert_eq!(v("0.3.4").line(), VersionLine::Minor(3));
        assert_eq!(v("0.0.4").line(), VersionLine::Patch(4));
        assert_eq!(v("2.0.0-rc.1").line(), VersionLine::Major(2));
        assert_eq!(v("0.0.0-rc.1").line(), VersionLine::Patch(0));
        assert_eq!(VersionLine::Minor(3).to_string(), "0.3");
        assert_eq!(VersionLine::Patch(4).to_string(), "0.0.4");
        assert_eq!(VersionLine::Major(2).to_string(), "2");
    }

    #[test]
    fn lines_order_as_their_versions() {
        let lines = ["0.0.4", "0.30.1", "3.0.0", "11.2.0"].map(|s| v(s).line());
        for pair in lines.windows(2) {
            assert!(pair[0] < pair[1], "{} < {}", pair[0], pair[1]);
        }
        assert!(v("0.0.4").line() < v("0.0.5").line());
        assert!(v("0.9.0").line() < v("0.10.0").line());
    }
}
