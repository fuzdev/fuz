//! The resolver's test fixtures: a toy version scheme (three-number
//! versions, a small range grammar, leftmost-nonzero lines) and an
//! in-memory registry over it.

use std::fmt;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use fuz_crypto::ContentHash;

use crate::resolve::{
    DepClass, Dependency, Manifest, MetadataSource, NamePattern, PlatformAxes, PublishedVersion,
    ReleaseAge, Slot, Spec, Strictness, Unusable, VersionList, VersionScheme,
};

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

/// One published toy version: its dependencies and what the candidate
/// order and the cooldown read about it.
#[derive(Debug, Clone)]
#[must_use]
pub struct ToyRelease {
    deps: Vec<Dependency<ToyScheme, String>>,
    deprecated: bool,
    unusable: Option<Unusable>,
    published: Option<SystemTime>,
}

impl Default for ToyRelease {
    /// No dependencies, published at the epoch: older than any cooldown.
    fn default() -> Self {
        Self {
            deps: Vec::new(),
            deprecated: false,
            unusable: None,
            published: Some(SystemTime::UNIX_EPOCH),
        }
    }
}

impl ToyRelease {
    /// A release with no dependencies, published at the epoch.
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an edge with a range spec.
    pub fn dep(mut self, class: DepClass, name: &str, range: &str) -> Self {
        self.deps.push(toy_dep(class, name, range));
        self
    }

    /// Add an edge with any spec.
    pub fn dep_spec(mut self, class: DepClass, name: &str, spec: Spec<ToyScheme>) -> Self {
        self.deps.push(toy_dep_spec(class, name, spec));
        self
    }

    /// Add an edge whose name the grammar refuses.
    pub fn bad_name(mut self, class: DepClass, raw: &str) -> Self {
        self.deps.push(toy_bad_name(class, raw));
        self
    }

    /// Mark it deprecated.
    pub const fn deprecated(mut self) -> Self {
        self.deprecated = true;
        self
    }

    /// Mark it unusable.
    pub fn unusable(mut self, reason: Unusable) -> Self {
        self.unusable = Some(reason);
        self
    }

    /// Set its publish time (`None`: unknown).
    pub const fn published(mut self, at: Option<SystemTime>) -> Self {
        self.published = at;
        self
    }

    /// Its manifest.
    pub fn manifest(&self) -> Manifest<ToyScheme, String, ()> {
        Manifest {
            deps: self.deps.clone(),
            platform: PlatformAxes::default(),
            bins: BTreeMap::new(),
            extra: (),
        }
    }
}

/// How many times each [`FixtureRegistry`] method answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SourceCalls {
    /// `versions`.
    pub versions: usize,
    /// `manifest`.
    pub manifest: usize,
    /// `release_age`.
    pub release_age: usize,
    /// `verify`.
    pub verify: usize,
    /// `check_anchor`.
    pub anchor: usize,
}

impl SourceCalls {
    /// Every call.
    pub const fn total(&self) -> usize {
        self.versions + self.manifest + self.release_age + self.verify + self.anchor
    }
}

/// A [`FixtureRegistry`] failure.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("fixture registry: {what} for {name}")]
pub struct FixtureError {
    /// The package.
    pub name: String,
    /// What failed.
    pub what: &'static str,
}

#[derive(Debug, Clone, Default)]
struct ToyPackage {
    releases: BTreeMap<ToyVersion, ToyRelease>,
    promoted: Option<ToyVersion>,
}

/// An in-memory toy registry: published versions with their flags and
/// publish times, a promoted version per name, injectable failures, per-name
/// call counters, and a seeded jitter that delays every answer by a
/// pseudo-random amount.
#[derive(Debug, Default)]
#[must_use]
pub struct FixtureRegistry {
    packages: BTreeMap<String, ToyPackage>,
    failing: BTreeSet<String>,
    failing_verify: BTreeSet<(String, ToyVersion)>,
    failing_anchor: BTreeSet<(String, ToyVersion)>,
    jitter: Option<u64>,
    ticks: AtomicU64,
    calls: Mutex<BTreeMap<String, SourceCalls>>,
}

impl FixtureRegistry {
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Publish `name@version`.
    pub fn publish(mut self, name: &str, version: &str, release: ToyRelease) -> Self {
        self.packages
            .entry(name.to_string())
            .or_default()
            .releases
            .insert(tv(version), release);
        self
    }

    /// Promote `name@version` (npm's `latest`).
    pub fn promote(mut self, name: &str, version: &str) -> Self {
        self.packages.entry(name.to_string()).or_default().promoted = Some(tv(version));
        self
    }

    /// Make every call about `name` fail.
    pub fn fail(mut self, name: &str) -> Self {
        self.failing.insert(name.to_string());
        self
    }

    /// Make the verification of `name@version` fail.
    pub fn fail_verify(mut self, name: &str, version: &str) -> Self {
        self.failing_verify.insert((name.to_string(), tv(version)));
        self
    }

    /// Make the lock's anchor for `name@version` disagree with this
    /// registry's manifest.
    pub fn fail_anchor(mut self, name: &str, version: &str) -> Self {
        self.failing_anchor.insert((name.to_string(), tv(version)));
        self
    }

    /// Delay every answer by a pseudo-random amount drawn from `seed`.
    pub const fn jitter(mut self, seed: u64) -> Self {
        self.jitter = Some(seed);
        self
    }

    /// The calls answered about `name`.
    pub fn calls(&self, name: &str) -> SourceCalls {
        self.calls
            .lock()
            .expect("calls lock")
            .get(name)
            .copied()
            .unwrap_or_default()
    }

    /// The calls answered about every name.
    pub fn total_calls(&self) -> SourceCalls {
        self.calls
            .lock()
            .expect("calls lock")
            .values()
            .fold(SourceCalls::default(), |a, c| SourceCalls {
                versions: a.versions + c.versions,
                manifest: a.manifest + c.manifest,
                release_age: a.release_age + c.release_age,
                verify: a.verify + c.verify,
                anchor: a.anchor + c.anchor,
            })
    }

    /// A release's manifest, for a preference that carries it.
    pub fn manifest_of(&self, name: &str, version: &str) -> Manifest<ToyScheme, String, ()> {
        self.release(name, &tv(version))
            .expect("published release")
            .manifest()
    }

    fn release(&self, name: &str, version: &ToyVersion) -> Option<&ToyRelease> {
        self.packages.get(name)?.releases.get(version)
    }

    /// Count a call, wait out the jitter, and refuse a failing name.
    async fn answer(
        &self,
        name: &str,
        count: impl FnOnce(&mut SourceCalls),
    ) -> Result<(), FixtureError> {
        count(
            self.calls
                .lock()
                .expect("calls lock")
                .entry(name.to_string())
                .or_default(),
        );
        if let Some(seed) = self.jitter {
            let tick = self.ticks.fetch_add(1, Ordering::SeqCst);
            let x = splitmix64(seed ^ tick.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            for _ in 0..x % 5 {
                tokio::task::yield_now().await;
            }
            if x.is_multiple_of(3) {
                tokio::time::sleep(Duration::from_micros(x % 400)).await;
            }
        }
        if self.failing.contains(name) {
            return Err(FixtureError {
                name: name.to_string(),
                what: "injected failure",
            });
        }
        Ok(())
    }
}

/// splitmix64's finalizer: a seed and a counter into a well-spread number.
const fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

impl MetadataSource for FixtureRegistry {
    type Scheme = ToyScheme;
    type Name = String;
    type Extra = ();
    type Pattern = ToyPattern;
    type Error = FixtureError;

    async fn versions(&self, name: &String) -> Result<VersionList<ToyScheme>, FixtureError> {
        self.answer(name, |c| c.versions += 1).await?;
        let package = self.packages.get(name).ok_or_else(|| FixtureError {
            name: name.clone(),
            what: "not published",
        })?;
        Ok(VersionList {
            versions: package
                .releases
                .iter()
                .map(|(version, release)| PublishedVersion {
                    version: *version,
                    deprecated: release.deprecated,
                    unusable: release.unusable.clone(),
                })
                .collect(),
            promoted: package.promoted,
        })
    }

    async fn manifest(
        &self,
        name: &String,
        version: &ToyVersion,
    ) -> Result<Manifest<ToyScheme, String, ()>, FixtureError> {
        self.answer(name, |c| c.manifest += 1).await?;
        self.release(name, version)
            .map(ToyRelease::manifest)
            .ok_or_else(|| FixtureError {
                name: name.clone(),
                what: "no such version",
            })
    }

    async fn release_age(
        &self,
        name: &String,
        version: &ToyVersion,
        cutoff: SystemTime,
    ) -> Result<ReleaseAge, FixtureError> {
        self.answer(name, |c| c.release_age += 1).await?;
        Ok(
            match self.release(name, version).and_then(|r| r.published) {
                None => ReleaseAge::Unknown,
                Some(published) if published < cutoff => ReleaseAge::Older,
                Some(published) => ReleaseAge::Younger { published },
            },
        )
    }

    async fn verify(&self, name: &String, version: &ToyVersion) -> Result<(), FixtureError> {
        self.answer(name, |c| c.verify += 1).await?;
        if self.failing_verify.contains(&(name.clone(), *version)) {
            return Err(FixtureError {
                name: name.clone(),
                what: "verification failed",
            });
        }
        Ok(())
    }

    fn check_anchor(
        &self,
        name: &String,
        version: &ToyVersion,
        _manifest: &Manifest<ToyScheme, String, ()>,
        _anchor: &ContentHash,
    ) -> Result<(), FixtureError> {
        self.calls
            .lock()
            .expect("calls lock")
            .entry(name.clone())
            .or_default()
            .anchor += 1;
        if self.failing_anchor.contains(&(name.clone(), *version)) {
            return Err(FixtureError {
                name: name.clone(),
                what: "the lock's anchor differs",
            });
        }
        Ok(())
    }
}
