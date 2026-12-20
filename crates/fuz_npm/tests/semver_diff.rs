//! The node-semver differential: `NpmVersion`, `NpmRange`, and
//! `NpmSpec::classify` against the table `scripts/semver-diff/gen.mjs`
//! generates from the node-semver and npm-package-arg bundled in npm.
//!
//! Every case must agree with npm, or be refused as a named difference that
//! applies to its input (`RangeError::is_npm_difference`): checked here from
//! the input itself, so a refusal can't hide a disagreement.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a malformed table"
)]

use std::cmp::Ordering;

use fuz_npm::{MAX_RANGE_LENGTH, MAX_SAFE_COMPONENT, NpmRange, NpmSpec, NpmVersion, RangeError};
use serde_json::Value;

const EXPECTED: &str = include_str!("semver/expected.json");

fn table() -> Value {
    serde_json::from_str(EXPECTED).unwrap()
}

fn opt_str(case: &Value, key: &str) -> Option<String> {
    case.get(key).and_then(Value::as_str).map(str::to_string)
}

/// Whether `text` holds a run of digits worth more than 2^53−1: the only
/// inputs that may be refused as `PrereleaseTooLarge`.
fn has_oversized_number(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_digit())
        .filter(|run| !run.is_empty())
        .any(|run| {
            run.trim_start_matches('0').len() > 16
                || run.parse::<u64>().is_ok_and(|n| n > MAX_SAFE_COMPONENT)
        })
}

/// Whether `text` has an `||` alternative that is blank once build
/// metadata (`+…`) is dropped.
fn has_empty_alternative(text: &str) -> bool {
    let parts: Vec<&str> = text.split("||").collect();
    parts.len() > 1
        && parts.iter().any(|part| {
            let mut rest = String::new();
            let mut chars = part.chars().peekable();
            while let Some(c) = chars.next() {
                if c == '+'
                    && chars
                        .peek()
                        .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '-')
                {
                    while chars
                        .peek()
                        .is_some_and(|n| n.is_ascii_alphanumeric() || matches!(n, '-' | '.'))
                    {
                        chars.next();
                    }
                } else {
                    rest.push(c);
                }
            }
            rest.chars()
                .all(|c| matches!(c, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' '))
        })
}

/// Whether `err` is a named difference (other than `LooseOnly`, which is
/// checked against npm's reading) that `input` actually exhibits.
fn named_and_applies(err: &RangeError, input: &str) -> bool {
    err.is_npm_difference()
        && match err {
            RangeError::TooLong { limit } => input.len() > *limit,
            RangeError::NonAscii { .. } => !input.is_ascii(),
            RangeError::EmptyAlternative => has_empty_alternative(input),
            RangeError::PrereleaseTooLarge => has_oversized_number(input),
            _ => false,
        }
}

/// Non-ASCII input is always refused, named exactly where npm reads it;
/// `tally` counts the read and the refused cases, for non-vacuity.
fn check_non_ascii<T: std::fmt::Debug>(
    input: &str,
    ours: &Result<T, RangeError>,
    npm_reads: bool,
    tally: &mut (u32, u32),
) {
    assert!(
        matches!(ours, Err(RangeError::NonAscii { npm_reads: n, .. }) if *n == npm_reads),
        "{input:?}: {ours:?}, npm reads it: {npm_reads}"
    );
    if npm_reads {
        tally.0 += 1;
    } else {
        tally.1 += 1;
    }
}

/// node-semver's hex bitset: bit `i % 4` of nibble `i / 4`.
fn bit(hex: &str, i: usize) -> bool {
    let nibble = u8::from_str_radix(&hex[i / 4..=i / 4], 16).unwrap();
    nibble & (1 << (i % 4)) != 0
}

fn parse_versions(list: &Value) -> Vec<NpmVersion> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|v| NpmVersion::parse(v.as_str().unwrap()).unwrap())
        .collect()
}

fn index_of(list: &[NpmVersion], found: &NpmVersion) -> u64 {
    list.iter().position(|v| std::ptr::eq(v, found)).unwrap() as u64
}

/// Check `range` over `versions` against the bitset and max index.
fn check_over(input: &str, range: &NpmRange, versions: &[NpmVersion], hex: &str, max: Option<u64>) {
    for (i, v) in versions.iter().enumerate() {
        assert_eq!(range.test(v), bit(hex, i), "{input:?} test {v}");
    }
    assert_eq!(
        range
            .max_satisfying(versions)
            .map(|m| index_of(versions, m)),
        max,
        "{input:?} max"
    );
}

#[test]
fn table_records_its_oracle() {
    let t = table();
    // The CI step regenerates the table and fails on any drift; these are
    // what a regeneration under another npm would change first.
    assert!(t["semver"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(t["npm_package_arg"].as_str().is_some_and(|v| !v.is_empty()));
    assert!(
        t["node_semver_commit"]
            .as_str()
            .is_some_and(|v| v.len() == 40)
    );
}

#[test]
fn ranges_match_node_semver() {
    let t = table();
    let grid = parse_versions(&t["grid"]);
    let (mut agreed, mut loose_only, mut invalid, mut named) = (0, 0, 0, 0);
    let mut non_ascii = (0, 0);
    for case in t["ranges"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let strict = opt_str(case, "strict");
        let ours = NpmRange::parse(input);
        if !input.is_ascii() {
            let npm_reads = strict.is_some() || opt_str(case, "loose").is_some();
            check_non_ascii(input, &ours, npm_reads, &mut non_ascii);
            continue;
        }
        // These differences are decided by the input alone: always refused.
        if input.len() > MAX_RANGE_LENGTH || has_empty_alternative(input) {
            assert!(
                ours.as_ref().is_err_and(|e| named_and_applies(e, input)),
                "{input:?}: {ours:?}"
            );
        }
        match (&ours, &strict) {
            (Ok(range), Some(expected)) => {
                assert_eq!(range.as_str(), expected, "{input:?}");
                if let Some(hex) = case.get("test").and_then(Value::as_str) {
                    check_over(input, range, &grid, hex, case["max"].as_u64());
                }
                if let Some(probes) = case.get("probes") {
                    let probes = parse_versions(probes);
                    let hex = case["probe_test"].as_str().unwrap();
                    check_over(input, range, &probes, hex, case["probe_max"].as_u64());
                }
                agreed += 1;
            }
            (Ok(range), None) => panic!(
                "{input:?}: accepted as {}, npm refuses it strictly",
                range.as_str()
            ),
            (Err(e), Some(_)) => {
                assert!(
                    named_and_applies(e, input),
                    "{input:?}: refused ({e}), npm accepts it"
                );
                named += 1;
            }
            (Err(e), None) => {
                let loose = opt_str(case, "loose");
                // The prerelease difference is npm accepting the number: here
                // only loosely, so never where npm refuses in both modes.
                if named_and_applies(e, input)
                    && (loose.is_some() || *e != RangeError::PrereleaseTooLarge)
                {
                    named += 1;
                } else if let Some(reading) = loose {
                    assert_eq!(e, &RangeError::LooseOnly { reading }, "{input:?}");
                    loose_only += 1;
                } else {
                    assert!(
                        matches!(
                            e,
                            RangeError::InvalidComparator { .. } | RangeError::ComponentTooLarge
                        ),
                        "{input:?}: refused as {e:?}, npm refuses it in both modes"
                    );
                    invalid += 1;
                }
            }
        }
    }
    // Non-vacuity: each outcome is exercised.
    assert!(
        agreed > 1000 && loose_only > 50 && invalid > 50 && named > 10,
        "{agreed} {loose_only} {invalid} {named}"
    );
    assert!(non_ascii.0 > 0 && non_ascii.1 > 0, "{non_ascii:?}");
}

#[test]
fn versions_match_node_semver() {
    let t = table();
    let mut ranked: Vec<(u64, NpmVersion)> = Vec::new();
    let mut non_ascii = (0, 0);
    for case in t["versions"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let ours = NpmVersion::parse(input);
        if !input.is_ascii() {
            let npm_reads = opt_str(case, "strict").is_some() || opt_str(case, "loose").is_some();
            check_non_ascii(input, &ours, npm_reads, &mut non_ascii);
            continue;
        }
        match (&ours, opt_str(case, "strict")) {
            (Ok(v), Some(expected)) => {
                assert_eq!(v.core().to_string(), expected, "{input:?}");
                assert_eq!(
                    v.build().unwrap_or(""),
                    case["build"].as_str().unwrap(),
                    "{input:?}"
                );
                ranked.push((case["rank"].as_u64().unwrap(), v.clone()));
            }
            (Ok(v), None) => panic!("{input:?}: accepted as {v}, npm refuses it"),
            (Err(e), Some(_)) => {
                assert!(
                    named_and_applies(e, input),
                    "{input:?}: refused ({e}), npm accepts it"
                );
            }
            (Err(e), None) => {
                let npm_accepts_loosely = opt_str(case, "loose").is_some();
                if !(named_and_applies(e, input)
                    && (npm_accepts_loosely || *e != RangeError::PrereleaseTooLarge))
                {
                    match opt_str(case, "loose") {
                        Some(reading) => {
                            assert_eq!(e, &RangeError::LooseOnly { reading }, "{input:?}");
                        }
                        None => assert!(
                            matches!(
                                e,
                                RangeError::InvalidVersion | RangeError::ComponentTooLarge
                            ) || matches!(e, RangeError::VersionTooLong { limit } if input.len() > *limit),
                            "{input:?}: refused as {e:?}, npm refuses it in both modes"
                        ),
                    }
                }
            }
        }
    }
    ranked.sort_by(|a, b| a.1.cmp(&b.1));
    for pair in ranked.windows(2) {
        let ((ra, a), (rb, b)) = (&pair[0], &pair[1]);
        let ours = a.cmp(b);
        assert_eq!(ours, ra.cmp(rb), "{a} vs {b}");
        assert_ne!(ours, Ordering::Greater);
    }
    assert!(ranked.len() > 300);
    assert!(non_ascii.0 > 0 && non_ascii.1 > 0, "{non_ascii:?}");
}

#[test]
fn specs_classify_like_npm_package_arg() {
    let t = table();
    let mut non_ascii = (0, 0);
    for case in t["specs"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let npa = case["npa"].as_str().unwrap();
        let reading = opt_str(case, "reading");
        let ours = NpmSpec::classify(input);
        if !input.is_ascii() && !matches!(ours, Ok(NpmSpec::NotRegistry)) {
            let npm_reads = matches!(npa, "version" | "range" | "tag");
            check_non_ascii(input, &ours, npm_reads, &mut non_ascii);
            continue;
        }
        if let Err(e) = &ours
            && named_and_applies(e, input)
        {
            continue;
        }
        match npa {
            "version" => match &ours {
                Ok(NpmSpec::Version(v)) => {
                    assert_eq!(Some(v.core().to_string()), reading, "{input:?}");
                }
                Err(RangeError::LooseOnly { reading: r }) => {
                    assert_eq!(Some(r.clone()), reading, "{input:?}");
                }
                other => panic!("{input:?}: npm reads a version, ours {other:?}"),
            },
            "range" => {
                // `validRange` spells "any" as `*`; `Range.range` as "".
                let reading = reading.map(|r| if r == "*" { String::new() } else { r });
                match &ours {
                    Ok(NpmSpec::Range(r)) => {
                        assert_eq!(Some(r.as_str().to_string()), reading, "{input:?}");
                    }
                    Err(RangeError::LooseOnly { reading: r }) => {
                        assert_eq!(Some(r.clone()), reading, "{input:?}");
                    }
                    other => panic!("{input:?}: npm reads a range, ours {other:?}"),
                }
            }
            "tag" => match &ours {
                Ok(NpmSpec::Tag(tag)) => assert_eq!(tag, input.trim(), "{input:?}"),
                other => panic!("{input:?}: npm reads a tag, ours {other:?}"),
            },
            "alias" | "file" | "directory" | "git" | "remote" | "error:EUNSUPPORTEDPROTOCOL" => {
                assert!(
                    matches!(ours, Ok(NpmSpec::NotRegistry)),
                    "{input:?}: npm routes it away ({npa}), ours {ours:?}"
                );
            }
            "error:EINVALIDTAGNAME" => {
                assert_eq!(ours.err(), Some(RangeError::InvalidSpec), "{input:?}");
            }
            other => panic!("{input:?}: unmapped npa result {other}"),
        }
    }
    assert!(non_ascii.0 > 0 && non_ascii.1 > 0, "{non_ascii:?}");
}
