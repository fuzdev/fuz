//! The `"fuz"` block of the root `package.json`: the project's resolution
//! policy, read into the engine's [`Policy`].
//!
//! ```jsonc
//! "fuz": {
//!   "allow_versions": { "minimatch": ["3", "11"], "fsevents": ["2.3.2", "2.3.3"] },
//!   "cooldown": { "days": 1, "exempt": { "@fuzdev/*": "name" } }
//! }
//! ```
//!
//! - **Closed at every level**: a key outside `allow_versions` and
//!   `cooldown`, or outside `days` and `exempt`, refuses (`unknown key`).
//! - `allow_versions` maps a package name to two or more disjoint slots,
//!   each a line (`3`, `0.30`) or an exact version (`2.3.2`), by the
//!   engine's rules ([`Policy::new`]).
//! - `cooldown.days` is a whole number of days, `0` turning the cooldown
//!   off; `exempt` maps an exact name or `@scope/*` to an evidence level,
//!   `"name"` alone today (`"release_log"` is planned and refuses until the
//!   release record exists). `"*"` refuses as a key: npm accepts it as a
//!   package name, so it would exempt only a package named `*`. An absent
//!   block, or an absent `cooldown`, is
//!   the default: [`DEFAULT_COOLDOWN_DAYS`], no exemptions.
//!
//! The block is read from the parsed manifest by hand rather than through
//! a derived `Deserialize`, so every problem is reported at once, each with
//! its own path and detail ([`PolicyIssue`]): serde stops at the first and
//! says it in its own words. JSON objects are read as `JSON.parse` reads
//! them, so a key written twice is its last value.

use std::fmt;

use serde_json::{Map, Value};

use fuz_package::{Cooldown, DEFAULT_COOLDOWN_DAYS, Evidence, Policy, PolicyProblem, Slot};

use crate::FuziError;
use crate::registry::PackageName;
use crate::semver::NpmSemver;

use super::metadata::NpmNamePattern;

/// A policy as npm's types spell it.
pub type NpmPolicy = Policy<NpmSemver, PackageName, NpmNamePattern>;

/// The keys of the block.
const BLOCK_KEYS: &[&str] = &["allow_versions", "cooldown"];

/// The keys of `cooldown`.
const COOLDOWN_KEYS: &[&str] = &["days", "exempt"];

/// One problem with the block: where, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyIssue {
    /// The path below `"fuz"` (`.allow_versions.minimatch`,
    /// `.cooldown.exempt["@fuzdev/*"]`; empty for the block itself).
    pub path: String,
    /// What is wrong there.
    pub detail: PolicyDetail,
}

/// What is wrong at one place in the block; `Display` is the approved detail.
///
/// The payload strings are raw (JSON text where the block held a value,
/// shown as that JSON), escaped once, where `Display` prints them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDetail {
    /// An allowance with fewer than two slots: the entry as written (JSON).
    TooFewSlots {
        /// The entry, as JSON text.
        entry: String,
        /// How many slots it holds.
        count: usize,
    },
    /// A slot that is neither a line nor a version (JSON text).
    BadSlot {
        /// The slot, as JSON text.
        slot: String,
    },
    /// An exact version inside a line of the same entry.
    InsideLine {
        /// The exact version.
        exact: String,
        /// The line.
        line: String,
    },
    /// A slot listed twice.
    Twice {
        /// The slot.
        slot: String,
    },
    /// `days` that is not a whole number of days.
    NotWholeDays,
    /// An evidence level other than `"name"` (JSON text).
    BadEvidence {
        /// The level, as JSON text.
        level: String,
    },
    /// An exemption key that is neither a package name nor `@scope/*`.
    BadPattern {
        /// The key as written.
        pattern: String,
    },
    /// `"*"` as an exemption key: a package name npm accepts, so it would
    /// exempt only a package named `*`, never every package.
    StarExempt,
    /// A key the block's level doesn't have.
    UnknownKey {
        /// The key as written.
        key: String,
    },
    /// An allowance key that is not a package name.
    BadName {
        /// The key as written.
        name: String,
    },
    /// A value that should be an object.
    NotObject,
    /// An allowance that is not an array.
    NotArray,
}

impl fmt::Display for PolicyDetail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use fuz_sys::text::escape_untrusted as e;
        match self {
            Self::TooFewSlots { entry, count: 1 } => write!(
                f,
                "{} names one version; an entry allows two or more",
                e(entry)
            ),
            Self::TooFewSlots { entry, .. } => write!(
                f,
                "{} names no version; an entry allows two or more",
                e(entry)
            ),
            Self::BadSlot { slot } => write!(
                f,
                "{} is neither a line (3, 0.30) nor a version (2.3.2)",
                e(slot)
            ),
            Self::InsideLine { exact, line } => write!(
                f,
                "\"{}\" falls inside the line \"{}\" in the same entry; slots must not overlap",
                e(exact),
                e(line)
            ),
            Self::Twice { slot } => write!(f, "\"{}\" appears twice", e(slot)),
            Self::NotWholeDays => {
                f.write_str("days must be a whole number of days, 0 to turn the cooldown off")
            }
            Self::BadEvidence { level } => write!(
                f,
                "{} is not an evidence level (expected \"name\")",
                e(level)
            ),
            Self::BadPattern { pattern } => write!(
                f,
                "\"{}\" is neither a package name nor @scope/*",
                e(pattern)
            ),
            Self::StarExempt => f.write_str(
                "\"*\" exempts only a package named \"*\"; to turn the cooldown off, set days to 0",
            ),
            Self::UnknownKey { key } => write!(f, "unknown key \"{}\"", e(key)),
            Self::BadName { name } => write!(f, "\"{}\" is not a package name", e(name)),
            Self::NotObject => f.write_str("it is not an object"),
            Self::NotArray => f.write_str("it is not an array of versions"),
        }
    }
}

impl fmt::Display for PolicyIssue {
    /// `package.json "fuz"<path> is invalid: <detail>`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "package.json \"fuz\"{} is invalid: {}",
            fuz_sys::text::escape_untrusted(&self.path),
            self.detail
        )
    }
}

/// `text` as a JSON string literal.
fn json_string(text: &str) -> String {
    Value::String(text.to_string()).to_string()
}

/// One path segment: `.key` for a plain identifier, `["key"]` otherwise
/// (raw: [`PolicyIssue`]'s `Display` escapes the path).
fn segment(key: &str) -> String {
    let plain = key
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if plain {
        format!(".{key}")
    } else {
        format!("[\"{key}\"]")
    }
}

/// Read the block (module doc).
///
/// # Errors
///
/// [`FuziError::PolicyInvalid`] with every problem found.
pub fn read_policy(block: Option<&Value>) -> Result<NpmPolicy, FuziError> {
    let mut issues = Vec::new();
    let issue = |issues: &mut Vec<PolicyIssue>, path: String, detail| {
        issues.push(PolicyIssue { path, detail });
    };
    let empty = Map::new();
    let block = match block {
        None => &empty,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(FuziError::PolicyInvalid {
                issues: vec![PolicyIssue {
                    path: String::new(),
                    detail: PolicyDetail::NotObject,
                }],
            });
        }
    };
    unknown_keys(block, BLOCK_KEYS, "", &mut issues);

    // allow_versions: name → slot texts.
    let mut allow: Vec<(PackageName, Vec<String>)> = Vec::new();
    let mut written: Vec<(PackageName, String)> = Vec::new();
    match block.get("allow_versions") {
        None => {}
        Some(Value::Object(entries)) => {
            for (key, slots) in entries {
                let path = format!(".allow_versions{}", segment(key));
                let Ok(name) = PackageName::parse(key) else {
                    issue(
                        &mut issues,
                        path,
                        PolicyDetail::BadName { name: key.clone() },
                    );
                    continue;
                };
                let Value::Array(items) = slots else {
                    issue(&mut issues, path, PolicyDetail::NotArray);
                    continue;
                };
                let mut texts = Vec::new();
                let mut fine = true;
                for item in items {
                    match item {
                        Value::String(text) => texts.push(text.clone()),
                        other => {
                            fine = false;
                            issue(
                                &mut issues,
                                path.clone(),
                                PolicyDetail::BadSlot {
                                    slot: other.to_string(),
                                },
                            );
                        }
                    }
                }
                if fine {
                    written.push((name.clone(), slots.to_string()));
                    allow.push((name, texts));
                }
            }
        }
        Some(_) => issue(
            &mut issues,
            ".allow_versions".into(),
            PolicyDetail::NotObject,
        ),
    }

    let cooldown = read_cooldown(block.get("cooldown"), &mut issues);

    let policy = match Policy::new(allow, cooldown) {
        Ok(policy) => Some(policy),
        Err(invalid) => {
            for problem in invalid {
                let path = format!(".allow_versions{}", segment(problem.name.as_str()));
                let entry = written
                    .iter()
                    .find(|(n, _)| *n == problem.name)
                    .map_or_else(String::new, |(_, text)| text.clone());
                let detail = match problem.problem {
                    PolicyProblem::TooFewSlots { count } => {
                        PolicyDetail::TooFewSlots { entry, count }
                    }
                    PolicyProblem::BadSlot { text, .. } => PolicyDetail::BadSlot {
                        slot: json_string(&text),
                    },
                    PolicyProblem::Overlap { first, second } if first == second => {
                        PolicyDetail::Twice {
                            slot: first.to_string(),
                        }
                    }
                    PolicyProblem::Overlap { first, second } => match (&first, &second) {
                        (Slot::<NpmSemver>::Line(line), Slot::Exact(exact))
                        | (Slot::Exact(exact), Slot::Line(line)) => PolicyDetail::InsideLine {
                            exact: exact.to_string(),
                            line: line.to_string(),
                        },
                        // Two different lines or versions never overlap.
                        _ => PolicyDetail::Twice {
                            slot: first.to_string(),
                        },
                    },
                    // A JSON object can't name a package twice.
                    PolicyProblem::Duplicate => PolicyDetail::Twice {
                        slot: problem.name.to_string(),
                    },
                };
                issue(&mut issues, path, detail);
            }
            None
        }
    };
    match policy {
        Some(policy) if issues.is_empty() => Ok(policy),
        _ => Err(FuziError::PolicyInvalid { issues }),
    }
}

/// `cooldown`, or the default when absent; problems go to `issues`.
fn read_cooldown(value: Option<&Value>, issues: &mut Vec<PolicyIssue>) -> Cooldown<NpmNamePattern> {
    let mut cooldown = Cooldown {
        days: DEFAULT_COOLDOWN_DAYS,
        exempt: Vec::new(),
    };
    let block = match value {
        None => return cooldown,
        Some(Value::Object(block)) => block,
        Some(_) => {
            issues.push(PolicyIssue {
                path: ".cooldown".into(),
                detail: PolicyDetail::NotObject,
            });
            return cooldown;
        }
    };
    unknown_keys(block, COOLDOWN_KEYS, ".cooldown", issues);
    if let Some(days) = block.get("days") {
        match whole_days(days) {
            Some(days) => cooldown.days = days,
            None => issues.push(PolicyIssue {
                path: ".cooldown.days".into(),
                detail: PolicyDetail::NotWholeDays,
            }),
        }
    }
    match block.get("exempt") {
        None => {}
        Some(Value::Object(exempt)) => {
            for (key, level) in exempt {
                let path = format!(".cooldown.exempt{}", segment(key));
                let pattern = (key != "*").then(|| NpmNamePattern::parse(key)).flatten();
                if key == "*" {
                    issues.push(PolicyIssue {
                        path: path.clone(),
                        detail: PolicyDetail::StarExempt,
                    });
                } else if pattern.is_none() {
                    issues.push(PolicyIssue {
                        path: path.clone(),
                        detail: PolicyDetail::BadPattern {
                            pattern: key.clone(),
                        },
                    });
                }
                let evidence = match level {
                    Value::String(level) if level == "name" => Some(Evidence::Name),
                    other => {
                        issues.push(PolicyIssue {
                            path,
                            detail: PolicyDetail::BadEvidence {
                                level: other.to_string(),
                            },
                        });
                        None
                    }
                };
                if let (Some(pattern), Some(evidence)) = (pattern, evidence) {
                    cooldown.exempt.push((pattern, evidence));
                }
            }
        }
        Some(_) => issues.push(PolicyIssue {
            path: ".cooldown.exempt".into(),
            detail: PolicyDetail::NotObject,
        }),
    }
    cooldown
}

/// A whole number of days that fits the window: an integer, or a number
/// with no fraction (`1.0`), from 0.
fn whole_days(value: &Value) -> Option<u32> {
    let number = value.as_number()?;
    if let Some(n) = number.as_u64() {
        return u32::try_from(n).ok();
    }
    let f = number.as_f64()?;
    // Exact for every value a `u32` holds.
    (f.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&f)).then(|| {
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "checked whole and within u32 just above"
        )]
        let days = f as u32;
        days
    })
}

/// Every key of `map` outside `known`, as an issue at `path`.
fn unknown_keys(
    map: &Map<String, Value>,
    known: &[&str],
    path: &str,
    issues: &mut Vec<PolicyIssue>,
) {
    for key in map.keys() {
        if !known.contains(&key.as_str()) {
            issues.push(PolicyIssue {
                path: path.to_string(),
                detail: PolicyDetail::UnknownKey { key: key.clone() },
            });
        }
    }
}
