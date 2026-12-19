//! The version scheme: what the resolver needs from versions and ranges,
//! and the policy's slots.

use std::cmp::Ordering;
use std::fmt::{self, Debug, Display};
use std::hash::Hash;

/// A package ecosystem's versions, ranges, and compatibility lines — the
/// four operations the resolver core needs: order versions, test a range,
/// name a version's line, and read a policy slot.
///
/// Implemented by a zero-sized type (`fuz_npm::NpmSemver` for npm). The
/// supertraits are there so the generic model types can derive their
/// traits: a derive bounds every type parameter, and a scheme has no state
/// to make those bounds cost anything.
///
/// **Slot order is version order.** [`VersionScheme::Line`]'s `Ord` must
/// order two lines as the versions in them order (every version of the
/// lower line sorts below every version of the higher one), because the
/// policy's slots, the allowance block, and the refusals list lines in
/// that order.
///
/// **Not object-safe**: static methods and associated types, used as a
/// type parameter, never `dyn`.
pub trait VersionScheme: Copy + Debug + Default + Eq + Ord + Hash + Send + Sync + 'static {
    /// A published version. Its `Ord` is the scheme's precedence.
    type Version: Ord + Eq + Hash + Clone + Display + Debug + Send + Sync;
    /// A requirement on versions. The core only tests it
    /// ([`VersionScheme::satisfies`]) and carries it into refusal data.
    /// `Display` is the range as the requirer wrote it (surrounding
    /// whitespace aside), never a normalized reading, so a refusal prints
    /// what the requirer can find in its manifest.
    type Range: Clone + Display + Debug + Send + Sync;
    /// A compatibility line: the versions the one-version rule treats as one
    /// package. Ordered as the versions in it (the trait doc).
    type Line: Ord + Eq + Hash + Clone + Display + Debug + Send + Sync;

    /// Whether `version` satisfies `range`, by the scheme's own rules
    /// (prerelease handling included).
    fn satisfies(range: &Self::Range, version: &Self::Version) -> bool;

    /// The line `version` belongs to.
    fn line(version: &Self::Version) -> Self::Line;

    /// Read one slot of a policy allowance: a text in line form is a line,
    /// a longer one an exact version.
    ///
    /// # Errors
    ///
    /// A reason fragment (what is wrong with `text`, without naming it) for
    /// a text that is neither, which a policy refuses as
    /// [`PolicyProblem::BadSlot`](super::PolicyProblem::BadSlot).
    fn parse_slot(text: &str) -> Result<Slot<Self>, String>;
}

/// One slot of a package's allowance: a whole line, or one exact version.
///
/// Ordered as the versions in them: by line, and inside one line a line
/// slot before the exact versions, which order by version. (A line and an
/// exact version inside it never share a valid allowance; the order only has
/// to be total.)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Slot<S: VersionScheme> {
    /// Every version on the line.
    Line(S::Line),
    /// This version alone: a pin.
    Exact(S::Version),
}

impl<S: VersionScheme> Slot<S> {
    /// Whether `version` is in this slot.
    pub fn contains(&self, version: &S::Version) -> bool {
        match self {
            Self::Line(line) => S::line(version) == *line,
            Self::Exact(exact) => version == exact,
        }
    }

    /// The line this slot is on.
    pub fn line(&self) -> S::Line {
        match self {
            Self::Line(line) => line.clone(),
            Self::Exact(version) => S::line(version),
        }
    }

    /// Whether some version could be in both slots: equal slots, or a line
    /// and an exact version on it. Two different lines, or two different
    /// exact versions, never overlap.
    pub fn overlaps(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Line(a), Self::Line(b)) => a == b,
            (Self::Exact(a), Self::Exact(b)) => a == b,
            (Self::Line(line), Self::Exact(version)) | (Self::Exact(version), Self::Line(line)) => {
                S::line(version) == *line
            }
        }
    }

    /// The sort key: the line, then no version (a line slot) before an
    /// exact one.
    fn key(&self) -> (S::Line, Option<&S::Version>) {
        match self {
            Self::Line(line) => (line.clone(), None),
            Self::Exact(version) => (S::line(version), Some(version)),
        }
    }
}

impl<S: VersionScheme> PartialOrd for Slot<S> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<S: VersionScheme> Ord for Slot<S> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl<S: VersionScheme> Display for Slot<S> {
    /// The slot as a policy writes it: the line's or the version's own text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line(line) => Display::fmt(line, f),
            Self::Exact(version) => Display::fmt(version, f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{ToyLine, ToyScheme, tv};

    fn line(text: &str) -> Slot<ToyScheme> {
        ToyScheme::parse_slot(text).unwrap()
    }

    #[test]
    fn slots_order_as_their_versions() {
        let mut slots = [
            line("11"),
            line("2.3.3"),
            line("0.30"),
            line("3"),
            line("0.0.4"),
            line("2.3.2"),
        ];
        slots.sort();
        let texts: Vec<String> = slots.iter().map(ToString::to_string).collect();
        assert_eq!(texts, ["0.0.4", "0.30", "2.3.2", "2.3.3", "3", "11"]);
        // A line before the exact versions on it.
        assert!(Slot::<ToyScheme>::Line(ToyLine::Major(2)) < line("2.0.0"));
    }

    #[test]
    fn contains_and_overlaps() {
        assert!(line("2").contains(&tv("2.9.1")));
        assert!(!line("2").contains(&tv("3.0.0")));
        assert!(line("0.30").contains(&tv("0.30.7")));
        assert!(line("2.3.2").contains(&tv("2.3.2")));
        assert!(!line("2.3.2").contains(&tv("2.3.3")));
        assert!(line("2").overlaps(&line("2.3.2")));
        assert!(line("2.3.2").overlaps(&line("2")));
        assert!(line("2").overlaps(&line("2")));
        assert!(!line("2").overlaps(&line("3")));
        assert!(!line("2.3.2").overlaps(&line("2.3.3")));
        assert!(!line("0.30").overlaps(&line("3.0.0")));
    }
}
