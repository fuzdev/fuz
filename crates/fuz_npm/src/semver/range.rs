//! `NpmRange`: a range as node-semver's `Range` reads it.
//!
//! The parse is node-semver's pipeline, step for step, over the patterns in
//! `re`: collapse whitespace, split on `||`, and per alternative strip build
//! metadata, expand a hyphen range (anchored to the whole alternative), trim
//! the space after operators, `~`, and `^`, desugar each comparator (caret,
//! tilde, x-range, star), drop `>=0.0.0`, and collect the comparators (a
//! null set wins, duplicates keep the first, "any" goes when others stay).
//! Then across alternatives: null sets go unless all are, and an "any"
//! alternative swallows the rest.

use std::borrow::Cow;
use std::fmt;

use super::error::RangeError;
use super::re::patterns;
use super::version::{MAX_SAFE_COMPONENT, NpmVersion};
use super::{Mode, collapse_ws, js_trim, require_ascii, split_ws};

/// The longest range (or registry spec) fuzi reads, in bytes.
///
/// node-semver has no cap on a range. 256 is its own cap on a version, three
/// times the longest range in the owned manifests, and it keeps every
/// bounded quantifier in node-semver's patterns out of reach, so the bounds
/// never decide a parse.
pub const MAX_RANGE_LENGTH: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// `""` (and `=`, which node-semver drops).
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Op {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Eq => "",
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }
}

/// One comparator; `version: None` is node-semver's `ANY` (`""`).
#[derive(Debug, Clone)]
struct Comparator {
    op: Op,
    version: Option<NpmVersion>,
}

impl Comparator {
    /// node-semver's `new Comparator(comp, loose)`.
    fn parse(comp: &str, mode: Mode) -> Result<Self, RangeError> {
        let comp = split_ws(js_trim(comp)).join(" ");
        let caps = patterns().comparator[mode as usize]
            .captures(&comp)
            .ok_or_else(|| RangeError::InvalidComparator {
                comparator: comp.clone(),
            })?;
        let op = match caps.str(1) {
            "<" => Op::Lt,
            "<=" => Op::Le,
            ">" => Op::Gt,
            ">=" => Op::Ge,
            _ => Op::Eq,
        };
        let version = match caps.get(2) {
            None | Some("") => None,
            Some(text) => Some(NpmVersion::parse_mode(text, mode)?),
        };
        Ok(Self { op, version })
    }

    /// node-semver's `.value`.
    fn value(&self) -> String {
        self.version
            .as_ref()
            .map_or_else(String::new, |v| format!("{}{}", self.op.as_str(), v.core()))
    }

    const fn is_any(&self) -> bool {
        self.version.is_none()
    }

    /// node-semver's `isNullSet`: the comparator `<0.0.0-0`.
    fn is_null_set(&self) -> bool {
        self.op == Op::Lt && self.version.as_ref().is_some_and(NpmVersion::is_zero_zero)
    }

    fn test(&self, v: &NpmVersion) -> bool {
        let Some(bound) = &self.version else {
            return true;
        };
        match self.op {
            Op::Eq => v == bound,
            Op::Lt => v < bound,
            Op::Le => v <= bound,
            Op::Gt => v > bound,
            Op::Ge => v >= bound,
        }
    }
}

/// A range as npm reads it (node-semver's `Range`, strict).
///
/// Two texts: `Display` prints the range as the requirer wrote it, less
/// surrounding whitespace (npm-package-arg's `fetchSpec`, the text npm's own
/// messages print), and [`NpmRange::as_str`] the normalized reading. Equality
/// is the normalized reading's: `^1.2.3` equals `>=1.2.3 <2.0.0-0`.
#[derive(Debug, Clone)]
pub struct NpmRange {
    /// Alternatives (`||`), each a conjunction of comparators.
    set: Vec<Vec<Comparator>>,
    normalized: String,
    /// As written, trimmed.
    raw: String,
}

impl NpmRange {
    /// Parse `text` in strict mode, refusing the named differences from npm.
    ///
    /// # Errors
    ///
    /// The named differences: [`RangeError::TooLong`] over
    /// [`MAX_RANGE_LENGTH`], [`RangeError::NonAscii`] (named where npm
    /// reads it),
    /// [`RangeError::EmptyAlternative`], [`RangeError::PrereleaseTooLarge`],
    /// and [`RangeError::LooseOnly`] for a range npm reads only loosely;
    /// else the refusal npm makes too: [`RangeError::ComponentTooLarge`] or
    /// [`RangeError::InvalidComparator`].
    pub fn parse(text: &str) -> Result<Self, RangeError> {
        require_ascii(text, Self::parse)?;
        if text.len() > MAX_RANGE_LENGTH {
            return Err(RangeError::TooLong {
                limit: MAX_RANGE_LENGTH,
            });
        }
        let raw = collapse_ws(js_trim(text));
        let parts: Vec<&str> = raw.split("||").collect();
        let re = patterns();
        // An alternative that is empty once build metadata is stripped
        // (`1.0.0 || +b`) reads as `*` too.
        if parts.len() > 1
            && parts.iter().any(|p| {
                js_trim(&re.build_strip.replace_all(js_trim(p), |_| String::new())).is_empty()
            })
        {
            return Err(RangeError::EmptyAlternative);
        }
        match Self::parse_mode(&parts, Mode::Strict) {
            Ok(range) => Ok(Self {
                raw: js_trim(text).to_string(),
                ..range
            }),
            Err(e) => match Self::parse_mode(&parts, Mode::Loose) {
                Ok(range) => Err(RangeError::LooseOnly {
                    reading: range.normalized,
                }),
                // npm reads it loosely; the loose run's refusal is the named one.
                Err(loose) if loose.is_npm_difference() => Err(loose),
                Err(_) => Err(e),
            },
        }
    }

    /// node-semver's `new Range(raw, loose)` over the `||` parts of the
    /// collapsed raw text.
    fn parse_mode(parts: &[&str], mode: Mode) -> Result<Self, RangeError> {
        let mut set = Vec::with_capacity(parts.len());
        for comparators in
            collect_ranked(parts.iter().map(|part| parse_range(js_trim(part), mode)))?
        {
            if !comparators.is_empty() {
                set.push(comparators);
            }
        }
        if set.is_empty() {
            // Loose mode only: every alternative lost all its comparators.
            return Err(RangeError::InvalidComparator {
                comparator: parts.join("||"),
            });
        }
        if set.len() > 1 {
            let first = set[0].clone();
            set.retain(|c| !c[0].is_null_set());
            if set.is_empty() {
                set = vec![first];
            } else if set.len() > 1
                && let Some(any) = set.iter().find(|c| c.len() == 1 && c[0].is_any())
            {
                set = vec![any.clone()];
            }
        }
        let normalized = set
            .iter()
            .map(|comps| {
                comps
                    .iter()
                    .map(Comparator::value)
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join("||");
        Ok(Self {
            set,
            normalized,
            raw: String::new(),
        })
    }

    /// The normalized range, identical to node-semver's `new Range(r).range`
    /// (`^1.2.3` is `>=1.2.3 <2.0.0-0`; "any version" is the empty string).
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.normalized
    }

    /// Whether `version` satisfies the range: node-semver's `test`.
    ///
    /// A prerelease satisfies an alternative only when some comparator in
    /// it names a prerelease of the same `[major, minor, patch]`, so
    /// `^1.2.3-rc.1` accepts `1.2.3-rc.2` but not `1.3.0-rc.1`.
    #[must_use]
    pub fn test(&self, version: &NpmVersion) -> bool {
        self.set.iter().any(|comps| test_set(comps, version))
    }

    /// The highest of `versions` that satisfies the range; among equal
    /// versions (differing only in build metadata), the first.
    pub fn max_satisfying<'a>(
        &self,
        versions: impl IntoIterator<Item = &'a NpmVersion>,
    ) -> Option<&'a NpmVersion> {
        let mut max: Option<&'a NpmVersion> = None;
        for v in versions {
            if self.test(v) && max.is_none_or(|m| m < v) {
                max = Some(v);
            }
        }
        max
    }
}

/// Two ranges are equal when they normalize to the same string.
impl PartialEq for NpmRange {
    fn eq(&self, other: &Self) -> bool {
        self.normalized == other.normalized
    }
}

impl Eq for NpmRange {}

/// The range as written, trimmed; the normalized reading is
/// [`NpmRange::as_str`].
impl fmt::Display for NpmRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

/// node-semver's `testSet`.
fn test_set(comps: &[Comparator], version: &NpmVersion) -> bool {
    if !comps.iter().all(|c| c.test(version)) {
        return false;
    }
    if version.has_prerelease() {
        return comps.iter().any(|c| {
            c.version
                .as_ref()
                .is_some_and(|bound| bound.has_prerelease() && bound.same_triple(version))
        });
    }
    true
}

/// node-semver's `parseRange` over one trimmed `||` alternative.
fn parse_range(range: &str, mode: Mode) -> Result<Vec<Comparator>, RangeError> {
    let re = patterns();
    let range = re.build_strip.replace_all(range, |_| String::new());
    let range = re.hyphen_range[mode as usize]
        .replace_first(&range, |c| Ok::<_, RangeError>(hyphen_replace(c)))?;
    let range = re
        .comparator_trim
        .replace_all(&range, |c| format!("{}{}{}", c.str(1), c.str(2), c.str(3)));
    let range = re
        .tilde_trim
        .replace_all(&range, |c| format!("{}~", c.str(1)));
    let range = re
        .caret_trim
        .replace_all(&range, |c| format!("{}^", c.str(1)));

    let parsed = range
        .split(' ')
        .map(|comp| parse_comparator(comp, mode))
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    let mut list: Vec<String> = split_ws(&parsed)
        .into_iter()
        .map(|comp| {
            re.gte0
                .replace_first(js_trim(comp), |_| Ok::<_, RangeError>(String::new()))
        })
        .collect::<Result<_, _>>()?;
    if mode == Mode::Loose {
        list.retain(|comp| re.comparator[Mode::Loose as usize].is_match(comp));
    }

    let comparators = collect_ranked(list.iter().map(|comp| Comparator::parse(comp, mode)))?;
    let mut unique: Vec<(String, Comparator)> = Vec::new();
    for comp in comparators {
        if comp.is_null_set() {
            return Ok(vec![comp]);
        }
        let value = comp.value();
        if !unique.iter().any(|(v, _)| *v == value) {
            unique.push((value, comp));
        }
    }
    if unique.len() > 1 {
        unique.retain(|(v, _)| !v.is_empty());
    }
    Ok(unique.into_iter().map(|(_, c)| c).collect())
}

/// Every result, or the refusal npm would make too: node-semver refuses a
/// range when any of its comparators fails, and keeps an oversized
/// prerelease number, so [`RangeError::PrereleaseTooLarge`] is returned only
/// when nothing else failed.
fn collect_ranked<T>(
    results: impl Iterator<Item = Result<T, RangeError>>,
) -> Result<Vec<T>, RangeError> {
    let mut out = Vec::new();
    let mut prerelease = None;
    for result in results {
        match result {
            Ok(v) => out.push(v),
            Err(RangeError::PrereleaseTooLarge) => {
                prerelease = Some(RangeError::PrereleaseTooLarge);
            }
            Err(e) => return Err(e),
        }
    }
    prerelease.map_or(Ok(out), Err)
}

/// node-semver's `parseComparator`: one space-separated token, desugared.
fn parse_comparator(comp: &str, mode: Mode) -> Result<String, RangeError> {
    let re = patterns();
    let comp = re
        .build
        .replace_first(comp, |_| Ok::<_, RangeError>(String::new()))?;
    let comp = map_ws_tokens(js_trim(&comp), |c| replace_caret(c, mode))?;
    let comp = map_ws_tokens(js_trim(&comp), |c| replace_tilde(c, mode))?;
    let comp = map_ws_tokens(&comp, |c| replace_xrange(js_trim(c), mode))?;
    re.star
        .replace_first(js_trim(&comp), |_| Ok::<_, RangeError>(String::new()))
}

/// `text.split(/\s+/).map(f).join(' ')`.
fn map_ws_tokens(
    text: &str,
    f: impl Fn(&str) -> Result<String, RangeError>,
) -> Result<String, RangeError> {
    Ok(split_ws(text)
        .into_iter()
        .map(f)
        .collect::<Result<Vec<_>, _>>()?
        .join(" "))
}

/// node-semver's `isX`: absent, empty, `x`, `X`, or `*`.
fn is_x(id: Option<&str>) -> bool {
    id.is_none_or(|s| s.is_empty() || s.eq_ignore_ascii_case("x") || s == "*")
}

/// JS `` `${+id + 1}` `` for a run of digits.
///
/// Exact up to 2^53−1. Past it, JS's float arithmetic: a decimal (its
/// digits may differ from JS's, but the version parse refuses any such
/// value as above 2^53−1, as npm does), or from 1e21
/// on an exponent form (`1e+21`), which no comparator pattern matches, so
/// strict refuses the comparator and loose drops it, as npm does.
fn inc(id: Option<&str>) -> String {
    let digits = id.unwrap_or("");
    match digits.parse::<u64>() {
        Ok(n) if n < MAX_SAFE_COMPONENT => (n + 1).to_string(),
        _ => {
            let f = digits.parse::<f64>().unwrap_or(f64::INFINITY) + 1.0;
            if f >= 1e21 {
                format!("{f:e}").replacen('e', "e+", 1)
            } else {
                format!("{f:.0}")
            }
        }
    }
}

fn replace_caret(comp: &str, mode: Mode) -> Result<String, RangeError> {
    patterns().caret[mode as usize].replace_first(comp, |c| {
        let (maj, min, pat, pr) = (c.get(1), c.get(2), c.get(3), c.get(4));
        let (ma, mi, pa) = (c.str(1), c.str(2), c.str(3));
        Ok(if is_x(maj) {
            String::new()
        } else if is_x(min) {
            format!(">={ma}.0.0 <{}.0.0-0", inc(maj))
        } else if is_x(pat) {
            if ma == "0" {
                format!(">={ma}.{mi}.0 <{ma}.{}.0-0", inc(min))
            } else {
                format!(">={ma}.{mi}.0 <{}.0.0-0", inc(maj))
            }
        } else {
            let lower = pr.map_or_else(
                || format!(">={ma}.{mi}.{pa}"),
                |pr| format!(">={ma}.{mi}.{pa}-{pr}"),
            );
            let upper = if ma == "0" {
                if mi == "0" {
                    format!("<{ma}.{mi}.{}-0", inc(pat))
                } else {
                    format!("<{ma}.{}.0-0", inc(min))
                }
            } else {
                format!("<{}.0.0-0", inc(maj))
            };
            format!("{lower} {upper}")
        })
    })
}

fn replace_tilde(comp: &str, mode: Mode) -> Result<String, RangeError> {
    patterns().tilde[mode as usize].replace_first(comp, |c| {
        let (maj, min, pat, pr) = (c.get(1), c.get(2), c.get(3), c.get(4));
        let (ma, mi, pa) = (c.str(1), c.str(2), c.str(3));
        Ok(if is_x(maj) {
            String::new()
        } else if is_x(min) {
            format!(">={ma}.0.0 <{}.0.0-0", inc(maj))
        } else if is_x(pat) {
            format!(">={ma}.{mi}.0 <{ma}.{}.0-0", inc(min))
        } else if let Some(pr) = pr {
            format!(">={ma}.{mi}.{pa}-{pr} <{ma}.{}.0-0", inc(min))
        } else {
            format!(">={ma}.{mi}.{pa} <{ma}.{}.0-0", inc(min))
        })
    })
}

fn replace_xrange(comp: &str, mode: Mode) -> Result<String, RangeError> {
    patterns().xrange[mode as usize].replace_first(comp, |c| {
        let whole = c.str(0);
        let (maj, min, pat) = (c.get(2), c.get(3), c.get(4));
        // `invalidXRangeOrder`: leave `x.1`, `1.x.1` for the comparator
        // parse to refuse.
        if (is_x(maj) && !is_x(min))
            || (is_x(min) && pat.is_some_and(|p| !p.is_empty()) && !is_x(pat))
        {
            return Ok(comp.to_string());
        }
        let xm_major = is_x(maj);
        let xm = xm_major || is_x(min);
        let xp = xm || is_x(pat);
        let mut gtlt = c.str(1);
        if gtlt == "=" && xp {
            gtlt = "";
        }
        let ma: Cow<'_, str> = Cow::Borrowed(c.str(2));
        Ok(if xm_major {
            if gtlt == ">" || gtlt == "<" {
                "<0.0.0-0".to_string()
            } else {
                "*".to_string()
            }
        } else if !gtlt.is_empty() && xp {
            let mut ma = ma;
            let mut mi: Cow<'_, str> = if xm {
                Cow::Borrowed("0")
            } else {
                Cow::Borrowed(c.str(3))
            };
            let mut op = gtlt;
            if op == ">" {
                op = ">=";
                if xm {
                    ma = Cow::Owned(inc(maj));
                    mi = Cow::Borrowed("0");
                } else {
                    mi = Cow::Owned(inc(min));
                }
            } else if op == "<=" {
                op = "<";
                if xm {
                    ma = Cow::Owned(inc(maj));
                } else {
                    mi = Cow::Owned(inc(min));
                }
            }
            let pr = if op == "<" { "-0" } else { "" };
            format!("{op}{ma}.{mi}.0{pr}")
        } else if xm {
            format!(">={ma}.0.0 <{}.0.0-0", inc(maj))
        } else if xp {
            format!(">={ma}.{}.0 <{ma}.{}.0-0", c.str(3), inc(min))
        } else {
            whole.to_string()
        })
    })
}

/// node-semver's `hyphenReplace` (inclusive on both ends; an x in either
/// end widens it).
fn hyphen_replace(c: &super::pattern::Captures<'_>) -> String {
    let (from, f_maj, f_min, f_pat) = (c.str(1), c.get(2), c.get(3), c.get(4));
    let (to, t_maj, t_min, t_pat, t_pr) = (c.str(7), c.get(8), c.get(9), c.get(10), c.get(11));
    let lower = if is_x(f_maj) {
        String::new()
    } else if is_x(f_min) {
        format!(">={}.0.0", c.str(2))
    } else if is_x(f_pat) {
        format!(">={}.{}.0", c.str(2), c.str(3))
    } else {
        format!(">={from}")
    };
    let upper = if is_x(t_maj) {
        String::new()
    } else if is_x(t_min) {
        format!("<{}.0.0-0", inc(t_maj))
    } else if is_x(t_pat) {
        format!("<{}.{}.0-0", c.str(8), inc(t_min))
    } else if let Some(pr) = t_pr {
        format!("<={}.{}.{}-{pr}", c.str(8), c.str(9), c.str(10))
    } else {
        format!("<={to}")
    };
    js_trim(&format!("{lower} {upper}")).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(r: &str) -> String {
        NpmRange::parse(r).unwrap().as_str().to_string()
    }

    fn v(s: &str) -> NpmVersion {
        NpmVersion::parse(s).unwrap()
    }

    #[test]
    fn desugars_like_node() {
        for (range, expected) in [
            ("^1.2.3", ">=1.2.3 <2.0.0-0"),
            ("^0.2.3", ">=0.2.3 <0.3.0-0"),
            ("^0.0.3", ">=0.0.3 <0.0.4-0"),
            ("^0.0", "<0.1.0-0"),
            ("^0.x", "<1.0.0-0"),
            ("~1.2", ">=1.2.0 <1.3.0-0"),
            ("~> 1.2.3", ">=1.2.3 <1.3.0-0"),
            ("1.2.x", ">=1.2.0 <1.3.0-0"),
            (">1.2", ">=1.3.0"),
            ("<=1.x", "<2.0.0-0"),
            (">*", "<0.0.0-0"),
            ("*", ""),
            ("", ""),
            (">=0.0.0", ""),
            ("1.2.3 - 2.3", ">=1.2.3 <2.4.0-0"),
            ("1.2 - 2.3.4", ">=1.2.0 <=2.3.4"),
            ("> 1.0.0 >1.0.0", ">1.0.0"),
            (
                "1.x || >=2.5.0 || 5.0.0 - 7.2.3",
                ">=1.0.0 <2.0.0-0||>=2.5.0||>=5.0.0 <=7.2.3",
            ),
            ("1.x || *", ""),
            ("^1.2.3+build", ">=1.2.3 <2.0.0-0"),
        ] {
            assert_eq!(norm(range), expected, "{range}");
        }
    }

    #[test]
    fn display_is_the_range_as_written_equality_the_reading() {
        let caret = NpmRange::parse("  ^3.0.0 ").unwrap();
        assert_eq!(caret.to_string(), "^3.0.0");
        assert_eq!(caret.as_str(), ">=3.0.0 <4.0.0-0");
        assert_eq!(NpmRange::parse("*").unwrap().to_string(), "*");
        assert_eq!(
            NpmRange::parse("1.x ||  2").unwrap().to_string(),
            "1.x ||  2"
        );
        assert_eq!(caret, NpmRange::parse(">=3.0.0 <4.0.0-0").unwrap());
    }

    #[test]
    fn hyphen_is_anchored_per_alternative() {
        assert_eq!(norm("1 - 2 || 3"), ">=1.0.0 <3.0.0-0||>=3.0.0 <4.0.0-0");
        // Not a hyphen range: no space after the dash.
        assert!(NpmRange::parse("1 -2").is_err());
    }

    #[test]
    fn prerelease_rule() {
        let r = NpmRange::parse("^1.2.3-rc.1").unwrap();
        assert!(r.test(&v("1.2.3-rc.2")));
        assert!(!r.test(&v("1.2.4-rc.1")));
        assert!(r.test(&v("1.9.0")));
        assert!(!NpmRange::parse("*").unwrap().test(&v("1.0.0-0")));
    }

    #[test]
    fn max_satisfying_takes_the_first_of_equals() {
        let vs = [v("1.0.0+a"), v("1.1.0+a"), v("1.1.0+b"), v("2.0.0")];
        let r = NpmRange::parse("^1").unwrap();
        assert_eq!(r.max_satisfying(&vs).and_then(NpmVersion::build), Some("a"));
        assert!(NpmRange::parse("^3").unwrap().max_satisfying(&vs).is_none());
    }

    #[test]
    fn named_differences() {
        assert_eq!(
            NpmRange::parse("^1.0.0 ||"),
            Err(RangeError::EmptyAlternative)
        );
        assert_eq!(NpmRange::parse("|| 1"), Err(RangeError::EmptyAlternative));
        assert_eq!(
            NpmRange::parse("1 || +b"),
            Err(RangeError::EmptyAlternative)
        );
        assert_eq!(
            NpmRange::parse("^1.0.0\u{a0}"),
            Err(RangeError::NonAscii {
                found: '\u{a0}',
                npm_reads: true
            })
        );
        // The look-alike is named over the whitespace before it, and npm
        // reads nothing in the range either.
        assert_eq!(
            NpmRange::parse("\u{a0}\u{ff3e}1.0.0"),
            Err(RangeError::NonAscii {
                found: '\u{ff3e}',
                npm_reads: false
            })
        );
        // npm's loose parse drops the comparator it can't read.
        assert_eq!(
            NpmRange::parse(">=1.0.0 \u{e9}"),
            Err(RangeError::NonAscii {
                found: '\u{e9}',
                npm_reads: true
            })
        );
        assert_eq!(
            RangeError::NonAscii {
                found: '\u{1f600}',
                npm_reads: false
            }
            .to_string(),
            "it contains a non-ASCII character (U+1F600)"
        );
        assert_eq!(
            NpmRange::parse(&format!(">={}", "1".repeat(300))),
            Err(RangeError::TooLong {
                limit: MAX_RANGE_LENGTH
            })
        );
        assert_eq!(
            NpmRange::parse(">=1.2.3beta"),
            Err(RangeError::LooseOnly {
                reading: ">=1.2.3-beta".into()
            })
        );
        assert_eq!(
            NpmRange::parse("^9007199254740991.0.0"),
            Err(RangeError::ComponentTooLarge)
        );
        assert_eq!(
            NpmRange::parse("~0.9007199254740991"),
            Err(RangeError::ComponentTooLarge)
        );
        assert_eq!(
            NpmRange::parse(">=1.0.0-9007199254740992"),
            Err(RangeError::PrereleaseTooLarge)
        );
        // Loose-only, but npm's loose reading keeps the number.
        assert_eq!(
            NpmRange::parse("1.007.211 == v10 <= 2.10.1-9007199254740992.rc"),
            Err(RangeError::PrereleaseTooLarge)
        );
        // npm refuses the whole range when any comparator fails, and that
        // refusal outranks the prerelease's.
        assert_eq!(
            NpmRange::parse(">=1.0.0-9007199254740992 || ^9007199254740991"),
            Err(RangeError::ComponentTooLarge)
        );
        // From 1e21 on, `+1` yields an exponent form loose drops, as npm does.
        assert_eq!(
            NpmRange::parse(">=1 >999999999999999999999.x"),
            Err(RangeError::LooseOnly {
                reading: ">=1.0.0".into()
            })
        );
        assert_eq!(
            norm("^9007199254740990.0.0"),
            ">=9007199254740990.0.0 <9007199254740991.0.0-0"
        );
        assert!(matches!(
            NpmRange::parse("1.2.3.4"),
            Err(RangeError::InvalidComparator { .. })
        ));
    }

    #[test]
    fn reason_fragments() {
        assert_eq!(
            RangeError::LooseOnly {
                reading: String::new()
            }
            .to_string(),
            "it needs npm's loose parsing (npm reads it as \"*\")"
        );
        assert_eq!(
            RangeError::InvalidComparator {
                comparator: "a\u{1b}".into()
            }
            .to_string(),
            "\"a\\u{1b}\" is not a valid comparator"
        );
    }

    #[test]
    fn worst_case_input_is_fast() {
        let start = std::time::Instant::now();
        for text in [
            "1".repeat(MAX_RANGE_LENGTH),
            "1.".repeat(MAX_RANGE_LENGTH / 2),
            format!("1.0.0-{}", "a1-".repeat(80)),
            " v".repeat(MAX_RANGE_LENGTH / 2),
            "> ".repeat(MAX_RANGE_LENGTH / 2),
        ] {
            let _ = NpmRange::parse(&text);
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }
}
