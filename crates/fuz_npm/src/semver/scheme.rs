//! `NpmSemver`: npm's versions and ranges as the resolver's version scheme.

use fuz_package::{Slot, VersionScheme};

use super::range::NpmRange;
use super::version::{MAX_SAFE_COMPONENT, NpmVersion, VersionLine};

/// npm's version scheme for the resolver core: [`NpmVersion`],
/// [`NpmRange`] (node-semver's `test`, prerelease rule included), and
/// [`VersionLine`], the caret line.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NpmSemver;

impl VersionScheme for NpmSemver {
    type Version = NpmVersion;
    type Range = NpmRange;
    type Line = VersionLine;

    fn satisfies(range: &NpmRange, version: &NpmVersion) -> bool {
        range.test(version)
    }

    fn line(version: &NpmVersion) -> VersionLine {
        version.line()
    }

    /// A slot in line form (`3`, `0.30`) is a line; a full version
    /// (`2.3.2`, `1.0.0-rc.1`) is that exact version, spelled as npm prints
    /// it (no `v`, no build metadata, no surrounding space), so a slot reads
    /// back as written.
    ///
    /// `0.0.p` is read as the line `0.0.p`, not the exact version: the line
    /// holds only `0.0.p` and its prereleases, so the two differ only on a
    /// prerelease, and a prerelease is written as its own exact slot.
    fn parse_slot(text: &str) -> Result<Slot<Self>, String> {
        let numbers: Option<Vec<u64>> = text.split('.').map(canonical_number).collect();
        match numbers.as_deref() {
            Some(&[major]) if major > 0 => return Ok(Slot::Line(VersionLine::Major(major))),
            Some(&[0, minor]) if minor > 0 => return Ok(Slot::Line(VersionLine::Minor(minor))),
            Some(&[0, 0, patch]) => return Ok(Slot::Line(VersionLine::Patch(patch))),
            Some(&[_] | &[_, _]) => {
                return Err("it is not a compatibility line (a major above 0, or 0.minor with the minor above 0)".to_string());
            }
            _ => {}
        }
        let version = NpmVersion::parse(text).map_err(|e| e.to_string())?;
        if version.build().is_some() || version.core().to_string() != text {
            return Err(format!(
                "it is not spelled as npm prints the version ({})",
                version.core()
            ));
        }
        Ok(Slot::Exact(version))
    }
}

/// A version number spelled as npm prints it: digits, no leading zero, at
/// most [`MAX_SAFE_COMPONENT`].
fn canonical_number(text: &str) -> Option<u64> {
    let n: u64 = text.parse().ok()?;
    (n <= MAX_SAFE_COMPONENT && n.to_string() == text).then_some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(text: &str) -> Result<String, String> {
        NpmSemver::parse_slot(text).map(|s| match s {
            Slot::Line(line) => format!("line {line}"),
            Slot::Exact(v) => format!("exact {v}"),
        })
    }

    #[test]
    fn line_form_is_a_line_longer_is_an_exact_version() {
        assert_eq!(slot("3").unwrap(), "line 3");
        assert_eq!(slot("11").unwrap(), "line 11");
        assert_eq!(slot("0.30").unwrap(), "line 0.30");
        assert_eq!(slot("2.3.2").unwrap(), "exact 2.3.2");
        assert_eq!(slot("1.0.0-rc.1").unwrap(), "exact 1.0.0-rc.1");
        // The same either way: read as the line.
        assert_eq!(slot("0.0.4").unwrap(), "line 0.0.4");
        assert_eq!(slot("0.0.4-rc.1").unwrap(), "exact 0.0.4-rc.1");
    }

    #[test]
    fn other_texts_are_reasons() {
        for text in [
            "", "0", "0.0", "1.2", "03", "0.03", "v1.2.3", " 1.2.3", "1.2.3+b", "1.2.3.4", "^1",
            "x",
        ] {
            assert!(slot(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn satisfies_is_the_range_test() {
        let range = NpmRange::parse("^1.2.0").unwrap();
        assert!(NpmSemver::satisfies(
            &range,
            &NpmVersion::parse("1.9.0").unwrap()
        ));
        assert!(!NpmSemver::satisfies(
            &range,
            &NpmVersion::parse("1.3.0-rc.1").unwrap()
        ));
        assert_eq!(
            NpmSemver::line(&NpmVersion::parse("0.30.2").unwrap()),
            VersionLine::Minor(30)
        );
    }

    #[test]
    fn slots_order_as_their_versions() {
        let mut slots: Vec<Slot<NpmSemver>> = ["11", "2.3.3", "0.30", "3", "2.3.2", "0.0.4"]
            .iter()
            .map(|t| NpmSemver::parse_slot(t).unwrap())
            .collect();
        slots.sort();
        let texts: Vec<String> = slots.iter().map(ToString::to_string).collect();
        assert_eq!(texts, ["0.0.4", "0.30", "2.3.2", "2.3.3", "3", "11"]);
    }
}
