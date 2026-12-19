//! A toy version scheme for the resolver's tests: three-number versions,
//! a small range grammar, and leftmost-nonzero lines.

use std::fmt;

use crate::resolve::{DepClass, Dependency, NamePattern, Slot, Spec, Strictness, VersionScheme};

/// The toy scheme.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ToyScheme;

/// A toy version: `major.minor.patch`, no prerelease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ToyVersion(pub u32, pub u32, pub u32);

impl ToyVersion {
    /// Parse `1.2.3`; `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('.');
        let v = Self(
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        );
        parts.next().is_none().then_some(v)
    }

    /// The first version past this one's line: what `^` stops below.
    const fn next_line(self) -> Self {
        match self {
            Self(0, 0, p) => Self(0, 0, p + 1),
            Self(0, m, _) => Self(0, m + 1, 0),
            Self(major, _, _) => Self(major + 1, 0, 0),
        }
    }
}

impl fmt::Display for ToyVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// A toy version from `1.2.3`, panicking on anything else.
pub fn tv(text: &str) -> ToyVersion {
    ToyVersion::parse(text).unwrap_or_else(|| panic!("not a toy version: {text}"))
}

/// A toy line, its variants in version order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ToyLine {
    /// `0.0.p`.
    Patch(u32),
    /// `0.m`.
    Minor(u32),
    /// `M`.
    Major(u32),
}

impl fmt::Display for ToyLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Patch(p) => write!(f, "0.0.{p}"),
            Self::Minor(m) => write!(f, "0.{m}"),
            Self::Major(m) => write!(f, "{m}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

/// A toy range: `||` alternatives of space-separated comparators, each
/// `*`, `^v`, `~v`, `>=v`, `>v`, `<=v`, `<v`, or a bare `v`. `Display` is
/// the text as written, trimmed, as the scheme's contract asks.
#[derive(Debug, Clone)]
pub struct ToyRange {
    text: String,
    set: Vec<Vec<(Op, ToyVersion)>>,
}

impl ToyRange {
    /// Parse a toy range; `None` when it isn't one.
    pub fn parse(text: &str) -> Option<Self> {
        let mut set = Vec::new();
        for alternative in text.split("||") {
            let mut comparators = Vec::new();
            for comp in alternative.split_whitespace() {
                if comp == "*" {
                    continue;
                }
                let (prefix, op, rest) = [
                    (">=", Op::Ge),
                    ("<=", Op::Le),
                    (">", Op::Gt),
                    ("<", Op::Lt),
                    ("^", Op::Eq),
                    ("~", Op::Eq),
                    ("", Op::Eq),
                ]
                .into_iter()
                .find_map(|(prefix, op)| {
                    comp.strip_prefix(prefix).map(|rest| (prefix, op, rest))
                })?;
                let v = ToyVersion::parse(rest)?;
                match prefix {
                    "^" => {
                        comparators.push((Op::Ge, v));
                        comparators.push((Op::Lt, v.next_line()));
                    }
                    "~" => {
                        comparators.push((Op::Ge, v));
                        comparators.push((Op::Lt, ToyVersion(v.0, v.1 + 1, 0)));
                    }
                    _ => comparators.push((op, v)),
                }
            }
            set.push(comparators);
        }
        Some(Self {
            text: text.trim().to_string(),
            set,
        })
    }

    fn test(&self, v: ToyVersion) -> bool {
        self.set.iter().any(|alternative| {
            alternative.iter().all(|&(op, bound)| match op {
                Op::Eq => v == bound,
                Op::Lt => v < bound,
                Op::Le => v <= bound,
                Op::Gt => v > bound,
                Op::Ge => v >= bound,
            })
        })
    }
}

impl fmt::Display for ToyRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// A toy range, panicking when it isn't one.
pub fn tr(text: &str) -> ToyRange {
    ToyRange::parse(text).unwrap_or_else(|| panic!("not a toy range: {text}"))
}

impl VersionScheme for ToyScheme {
    type Version = ToyVersion;
    type Range = ToyRange;
    type Line = ToyLine;

    fn satisfies(range: &ToyRange, version: &ToyVersion) -> bool {
        range.test(*version)
    }

    fn line(version: &ToyVersion) -> ToyLine {
        match *version {
            ToyVersion(0, 0, p) => ToyLine::Patch(p),
            ToyVersion(0, m, _) => ToyLine::Minor(m),
            ToyVersion(m, _, _) => ToyLine::Major(m),
        }
    }

    fn parse_slot(text: &str) -> Result<Slot<Self>, String> {
        let parts: Vec<u32> = text
            .split('.')
            .map(str::parse)
            .collect::<Result<_, _>>()
            .map_err(|_| "it is not a line or a version".to_string())?;
        match parts[..] {
            [m] if m > 0 => Ok(Slot::Line(ToyLine::Major(m))),
            [0, m] if m > 0 => Ok(Slot::Line(ToyLine::Minor(m))),
            [0, 0, p] => Ok(Slot::Line(ToyLine::Patch(p))),
            [a, b, c] => Ok(Slot::Exact(ToyVersion(a, b, c))),
            _ => Err("it is not a line or a version".to_string()),
        }
    }
}

/// A toy exemption pattern: an exact name, or a `@scope/*` prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToyPattern {
    /// This name.
    Exact(String),
    /// Every name under `@scope/`.
    Scope(String),
}

impl ToyPattern {
    /// `@scope/*` is a scope, anything else an exact name.
    pub fn parse(text: &str) -> Self {
        text.strip_suffix("/*").map_or_else(
            || Self::Exact(text.to_string()),
            |scope| Self::Scope(format!("{scope}/")),
        )
    }
}

impl NamePattern<String> for ToyPattern {
    fn matches(&self, name: &String) -> bool {
        match self {
            Self::Exact(exact) => name == exact,
            Self::Scope(prefix) => name.starts_with(prefix.as_str()),
        }
    }
}

/// A toy edge with a range spec.
pub fn toy_dep(class: DepClass, name: &str, range: &str) -> Dependency<ToyScheme, String> {
    Dependency::Edge {
        name: name.to_string(),
        class,
        spec: Spec::Range(tr(range)),
    }
}

/// A toy edge with any spec.
pub fn toy_dep_spec(
    class: DepClass,
    name: &str,
    spec: Spec<ToyScheme>,
) -> Dependency<ToyScheme, String> {
    Dependency::Edge {
        name: name.to_string(),
        class,
        spec,
    }
}

/// A toy invalid spec.
pub fn toy_invalid(spec: &str, strictness: Strictness) -> Spec<ToyScheme> {
    Spec::Invalid {
        spec: spec.to_string(),
        reason: "it is not a toy range".to_string(),
        strictness,
    }
}

/// A toy edge whose name the grammar refuses.
pub fn toy_bad_name(class: DepClass, raw: &str) -> Dependency<ToyScheme, String> {
    Dependency::BadName {
        raw: raw.to_string(),
        class,
        reason: "it is not a toy name".to_string(),
    }
}
