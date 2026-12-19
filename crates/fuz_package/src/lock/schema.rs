//! A tool's lock as data: the envelope, the generic entry and root, the
//! arm trait an ecosystem implements, and the reader and writer.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{Debug, Display};
use std::hash::Hash;

use fuz_sys::text::{escape_untrusted, truncate};
use serde_json::Value;

use crate::entry::{BinCommand, BinTarget, parse_bin_pair};
use crate::platform::{libc_tokens, parse_cpu_axis, parse_libc_axis, parse_os_axis};
use crate::resolve::{
    Dependency, InstanceId, Manifest, PlatformAxes, ResolveRefusal, Slot, VersionScheme,
};

use super::json::{Json, JsonOut, LockPath, TextProblem, parse_text, to_value, write_pretty};

/// The lock version this engine writes, and the only one it reads.
pub const LOCK_VERSION: u64 = 1;

/// The longest a refused value is quoted in a message, in bytes.
const MAX_QUOTED: usize = 200;

/// An ecosystem's side of a lock: its names and versions, the fields its
/// entries and root carry beyond the engine's, and how a lock entry and a
/// resolver manifest convert.
///
/// Implemented by a zero-sized marker (`fuz_npm::NpmLock` for
/// `fuzi.lock`).
///
/// **Not object-safe**: associated types and consts, static methods; used
/// as a type parameter.
pub trait LockArm: Debug + Clone + PartialEq + Sized + 'static {
    /// The version scheme.
    type Scheme: VersionScheme;
    /// A package name, validated by the arm's grammar.
    type Name: Ord + Eq + Hash + Clone + Display + Debug + Send + Sync;
    /// What an entry carries beyond the engine's fields.
    type Entry: Clone + Debug + PartialEq;
    /// What the root carries beyond the engine's fields.
    type Root: Clone + Debug + PartialEq + Default;
    /// The resolver manifest's extra ([`Manifest::extra`]).
    type Extra: Clone + Debug + Send + Sync;

    /// The tool's name: the file is `<TOOL>.lock`, the version key
    /// `<TOOL>_lock_version`.
    const TOOL: &'static str;
    /// The project file the root's maps are copied from, as the texts name
    /// it (npm: `package.json`).
    const ROOT_FILE: &'static str;
    /// The `source` values an entry may name.
    const SOURCES: &'static [&'static str];
    /// The projections `projections` may name.
    const PROJECTIONS: &'static [&'static str];
    /// Where the root file keeps its allowances, as the texts name it
    /// (npm: `"fuz".allow_versions`).
    const ALLOWANCES: &'static str;

    /// Read a package name.
    ///
    /// # Errors
    ///
    /// Why it isn't one, as a reason fragment.
    fn parse_name(text: &str) -> Result<Self::Name, String>;

    /// Read a version, spelled exactly as the scheme writes it.
    ///
    /// # Errors
    ///
    /// Why it isn't one, as a reason fragment.
    fn parse_version(text: &str) -> Result<<Self::Scheme as VersionScheme>::Version, String>;

    /// The detail for a slot the scheme can't read (the policy's text for
    /// the same mistake).
    fn bad_slot(text: &str) -> String;

    /// A placement refusal's text, escaped: the resolver's own for a graph
    /// no `node_modules` tree holds, which a lock encoding one reports as a
    /// [`LockViolation::Placement`](super::LockViolation::Placement) line.
    fn placement_text(refusal: &ResolveRefusal<Self::Scheme, Self::Name>) -> String;

    /// How the root file names a dependency field in a text.
    fn field_name(field: DepField) -> &'static str;

    /// Read an entry's arm fields from `fields`, taking each it reads.
    ///
    /// # Errors
    ///
    /// The first schema problem.
    fn read_entry(fields: &mut Fields<'_>) -> Result<Self::Entry, LockReadError>;

    /// Write an entry's arm fields, each only when the format writes it.
    fn write_entry(entry: &Self::Entry, out: &mut BTreeMap<String, JsonOut>);

    /// Read the root's arm fields.
    ///
    /// # Errors
    ///
    /// The first schema problem.
    fn read_root(fields: &mut Fields<'_>) -> Result<Self::Root, LockReadError>;

    /// Write the root's arm fields.
    fn write_root(root: &Self::Root, out: &mut BTreeMap<String, JsonOut>);

    /// An entry's dependencies as the resolver classes them (no dev), from
    /// its declared maps and arm fields.
    fn dependencies(
        maps: &DependencyMaps,
        entry: &Self::Entry,
    ) -> Vec<Dependency<Self::Scheme, Self::Name>>;

    /// The root's dependencies as the resolver classes them, dev included.
    fn root_dependencies(
        maps: &DependencyMaps,
        root: &Self::Root,
    ) -> Vec<Dependency<Self::Scheme, Self::Name>>;

    /// The manifest extra an entry carries.
    fn extra(entry: &LockEntry<Self>) -> Self::Extra;

    /// The entry a manifest writes (no slots: the engine adds those from
    /// the graph).
    fn entry(manifest: &Manifest<Self::Scheme, Self::Name, Self::Extra>) -> LockEntry<Self>;

    /// The staleness lines for the root's arm fields: the lock's against
    /// the ones the root file gives now.
    fn root_differences(lock: &Self::Root, now: &Self::Root) -> Vec<String>;
}

/// A dependency field of an entry or the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DepField {
    /// `dependencies`.
    Dependencies,
    /// `optional_dependencies`.
    OptionalDependencies,
    /// `peer_dependencies`.
    PeerDependencies,
    /// `dev_dependencies` (the root only).
    DevDependencies,
}

impl DepField {
    /// Every field, in the order the texts list them.
    pub const ALL: [Self; 4] = [
        Self::Dependencies,
        Self::DevDependencies,
        Self::OptionalDependencies,
        Self::PeerDependencies,
    ];

    /// The lock's key.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Dependencies => "dependencies",
            Self::OptionalDependencies => "optional_dependencies",
            Self::PeerDependencies => "peer_dependencies",
            Self::DevDependencies => "dev_dependencies",
        }
    }
}

/// The declared dependency maps: name → spec, as declared.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyMaps {
    /// `dependencies`.
    pub dependencies: BTreeMap<String, String>,
    /// `optional_dependencies`.
    pub optional_dependencies: BTreeMap<String, String>,
    /// `peer_dependencies`.
    pub peer_dependencies: BTreeMap<String, String>,
    /// `dev_dependencies`: the root's only.
    pub dev_dependencies: BTreeMap<String, String>,
}

impl DependencyMaps {
    /// One field's map.
    #[must_use]
    pub const fn get(&self, field: DepField) -> &BTreeMap<String, String> {
        match field {
            DepField::Dependencies => &self.dependencies,
            DepField::OptionalDependencies => &self.optional_dependencies,
            DepField::PeerDependencies => &self.peer_dependencies,
            DepField::DevDependencies => &self.dev_dependencies,
        }
    }

    const fn get_mut(&mut self, field: DepField) -> &mut BTreeMap<String, String> {
        match field {
            DepField::Dependencies => &mut self.dependencies,
            DepField::OptionalDependencies => &mut self.optional_dependencies,
            DepField::PeerDependencies => &mut self.peer_dependencies,
            DepField::DevDependencies => &mut self.dev_dependencies,
        }
    }

    /// The spec a map declares for `name`, the first field holding it in
    /// [`DepField::ALL`] order.
    #[must_use]
    pub fn spec_of(&self, name: &str) -> Option<&str> {
        DepField::ALL
            .iter()
            .find_map(|field| self.get(*field).get(name))
            .map(String::as_str)
    }

    /// Whether any map names `name`.
    #[must_use]
    pub fn declares(&self, name: &str) -> bool {
        self.spec_of(name).is_some()
    }
}

/// One package version in the lock.
#[derive(Debug, Clone, PartialEq)]
pub struct LockEntry<A: LockArm> {
    /// Where its bytes come from: one of [`LockArm::SOURCES`].
    pub source: &'static str,
    /// Its declared dependency maps (no dev).
    pub maps: DependencyMaps,
    /// The slot each edge to a name with two or more instances in the lock
    /// takes, by the name.
    pub slots: BTreeMap<String, Slot<A::Scheme>>,
    /// Its `os` tokens, as declared.
    pub os: Vec<String>,
    /// Its `cpu` tokens, as declared.
    pub cpu: Vec<String>,
    /// Its `libc` tokens, as declared: a `null` element (`None`) is kept,
    /// and the axis reads a list holding one as a token no host matches.
    pub libc: Vec<Option<String>>,
    /// The three axes, read.
    pub platform: PlatformAxes,
    /// Its bins.
    pub bin: BTreeMap<BinCommand, BinTarget>,
    /// The arm's fields.
    pub extra: A::Entry,
}

/// The root project's side of the lock: the staleness guard's comparand.
#[derive(Debug, Clone, PartialEq)]
pub struct LockRoot<A: LockArm> {
    /// Its declared maps, dev included, as the root file declares them.
    pub maps: DependencyMaps,
    /// The slot each root edge to a name with two or more instances takes.
    pub slots: BTreeMap<String, Slot<A::Scheme>>,
    /// The arm's fields.
    pub extra: A::Root,
}

impl<A: LockArm> Default for LockRoot<A> {
    fn default() -> Self {
        Self {
            maps: DependencyMaps::default(),
            slots: BTreeMap::new(),
            extra: A::Root::default(),
        }
    }
}

/// A key of [`Lock::packages`].
pub type LockKey<A> = InstanceId<<A as LockArm>::Scheme, <A as LockArm>::Name>;

/// A whole lock.
#[derive(Debug, Clone, PartialEq)]
pub struct Lock<A: LockArm> {
    /// Every instance, keyed `name@version`.
    pub packages: BTreeMap<LockKey<A>, LockEntry<A>>,
    /// The root.
    pub root: LockRoot<A>,
    /// The blake3 (64 lowercase hex) of each projection written beside the
    /// lock, by its [`LockArm::PROJECTIONS`] name.
    pub projections: BTreeMap<String, String>,
}

impl<A: LockArm> Lock<A> {
    /// The lock's bytes (the `json` module's layout).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut top = BTreeMap::new();
        top.insert(
            version_key::<A>(),
            JsonOut::Number(serde_json::Number::from(LOCK_VERSION)),
        );
        let packages = self
            .packages
            .iter()
            .map(|(id, entry)| (id.to_string(), write_entry(entry)))
            .collect();
        top.insert("packages".into(), JsonOut::Object(packages));
        top.insert("root".into(), write_root(&self.root));
        if !self.projections.is_empty() {
            top.insert("projections".into(), JsonOut::string_map(&self.projections));
        }
        write_pretty(&JsonOut::Object(top))
    }

    /// Read a lock (the `lock` module's rules).
    ///
    /// # Errors
    ///
    /// The first problem: conflict markers, no JSON, no object, the
    /// version (missing, newer, or no version) before anything else, then
    /// the schema in document order.
    pub fn read(bytes: &[u8]) -> Result<Self, LockReadError> {
        let tool = A::TOOL;
        let top = parse_text(bytes).map_err(|problem| match problem {
            TextProblem::MergeConflict => LockReadError::MergeConflict { tool },
            TextProblem::NotJson(detail) => LockReadError::NotJson { tool, detail },
        })?;
        let Json::Object(members) = &top else {
            return Err(LockReadError::NotObject { tool });
        };
        let key = version_key::<A>();
        let mut versions = members.iter().filter(|(k, _)| *k == key).map(|(_, v)| v);
        let version = match (versions.next(), versions.next()) {
            (None, _) => return Err(LockReadError::NoVersion { tool }),
            (Some(_), Some(_)) => {
                return Err(invalid(
                    tool,
                    LockPath::top().key(&key),
                    format!("\"{key}\" appears twice"),
                ));
            }
            (Some(version), None) => version,
        };
        match version {
            Json::Number(n) if n.as_u64() == Some(LOCK_VERSION) => {}
            Json::Number(n) if n.as_u64().is_some_and(|v| v > LOCK_VERSION) => {
                return Err(LockReadError::Newer {
                    tool,
                    version: n.as_u64().unwrap_or_default(),
                });
            }
            other => {
                return Err(LockReadError::NotAVersion {
                    tool,
                    raw: truncate(&other.to_text(), MAX_QUOTED),
                });
            }
        }
        let mut fields = Fields::new(tool, LockPath::top(), &top)?;
        fields.take(&key);
        let packages = match fields.take("packages") {
            Some((path, value)) => read_packages::<A>(tool, &path, value)?,
            None => return Err(fields.missing("packages")),
        };
        let root = match fields.object("root")? {
            Some(root) => read_root::<A>(root)?,
            None => return Err(fields.missing("root")),
        };
        let projections = match fields.object("projections")? {
            Some(projections) => read_projections::<A>(projections)?,
            None => BTreeMap::new(),
        };
        fields.finish()?;
        Ok(Self {
            packages,
            root,
            projections,
        })
    }
}

/// `<tool>_lock_version`.
fn version_key<A: LockArm>() -> String {
    format!("{}_lock_version", A::TOOL)
}

/// A lock the reader refuses. Every text names the file; untrusted parts
/// are escaped here, where they print.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LockReadError {
    /// No JSON document (a BOM, invalid UTF-8, a syntax error).
    #[error("{tool}.lock is not valid JSON: {}", escape_untrusted(.detail))]
    NotJson {
        /// The tool.
        tool: &'static str,
        /// The parser's message.
        detail: String,
    },
    /// A line starts with a merge-conflict marker.
    #[error(
        "{tool}.lock holds merge conflict markers — resolve the conflict in {tool}.lock, then run {tool} again"
    )]
    MergeConflict {
        /// The tool.
        tool: &'static str,
    },
    /// The document is not an object.
    #[error("{tool}.lock is not a JSON object")]
    NotObject {
        /// The tool.
        tool: &'static str,
    },
    /// No version key.
    #[error("{tool}.lock has no {tool}_lock_version, so it is not a {tool}.lock")]
    NoVersion {
        /// The tool.
        tool: &'static str,
    },
    /// A version newer than [`LOCK_VERSION`].
    #[error(
        "{tool}.lock is version {version}; this {tool} reads version {} — upgrade {tool}",
        LOCK_VERSION
    )]
    Newer {
        /// The tool.
        tool: &'static str,
        /// The lock's version.
        version: u64,
    },
    /// A version value that is no version (not an integer, or below 1).
    #[error(
        "{tool}.lock's {tool}_lock_version is {}, which is no version (expected {})",
        escape_untrusted(.raw),
        LOCK_VERSION
    )]
    NotAVersion {
        /// The tool.
        tool: &'static str,
        /// The value as JSON text, cut to a bound.
        raw: String,
    },
    /// A schema problem at `path`.
    #[error("{tool}.lock is invalid at {path}: {}", escape_untrusted(.detail))]
    Invalid {
        /// The tool.
        tool: &'static str,
        /// Where.
        path: LockPath,
        /// What, raw (escaped where it prints).
        detail: String,
    },
}

/// A schema problem at `path`.
#[must_use]
pub fn invalid(tool: &'static str, path: LockPath, detail: impl Into<String>) -> LockReadError {
    LockReadError::Invalid {
        tool,
        path,
        detail: detail.into(),
    }
}

/// `value` cut to the quoting bound.
fn cut(value: &str) -> String {
    truncate(value, MAX_QUOTED)
}

/// An object's members as a reader takes them: each at most once, every
/// key read or refused as unknown when the reader is done
/// ([`Fields::finish`]), and a duplicate key refused up front.
#[derive(Debug)]
pub struct Fields<'a> {
    tool: &'static str,
    path: LockPath,
    members: &'a [(String, Json)],
    taken: Vec<bool>,
}

impl<'a> Fields<'a> {
    /// The members of the object `value` at `path`.
    ///
    /// # Errors
    ///
    /// `it is not an object`, or the first key that appears twice.
    pub fn new(tool: &'static str, path: LockPath, value: &'a Json) -> Result<Self, LockReadError> {
        let Json::Object(members) = value else {
            return Err(invalid(tool, path, "it is not an object"));
        };
        let mut seen = BTreeSet::new();
        for (key, _) in members {
            if !seen.insert(key.as_str()) {
                return Err(invalid(
                    tool,
                    path.key(key),
                    format!("\"{}\" appears twice", cut(key)),
                ));
            }
        }
        Ok(Self {
            tool,
            path,
            taken: vec![false; members.len()],
            members,
        })
    }

    /// The object's path.
    #[must_use]
    pub const fn path(&self) -> &LockPath {
        &self.path
    }

    /// The tool, for an error.
    #[must_use]
    pub const fn tool(&self) -> &'static str {
        self.tool
    }

    /// A schema problem at `path`.
    #[must_use]
    pub fn invalid(&self, path: LockPath, detail: impl Into<String>) -> LockReadError {
        invalid(self.tool, path, detail)
    }

    /// `<field> is missing`, at this object.
    #[must_use]
    pub fn missing(&self, field: &str) -> LockReadError {
        self.invalid(self.path.clone(), format!("{field} is missing"))
    }

    /// Take member `key`, with its path.
    pub fn take(&mut self, key: &str) -> Option<(LockPath, &'a Json)> {
        let i = self.members.iter().position(|(k, _)| k == key)?;
        self.taken[i] = true;
        Some((self.path.key(key), &self.members[i].1))
    }

    /// Every member not yet taken, taking them: for a map whose keys are
    /// data.
    pub fn take_all(&mut self) -> Vec<(LockPath, &'a str, &'a Json)> {
        let mut out = Vec::new();
        for (i, (key, value)) in self.members.iter().enumerate() {
            if !self.taken[i] {
                self.taken[i] = true;
                out.push((self.path.key(key), key.as_str(), value));
            }
        }
        out
    }

    /// Member `key` as a string.
    ///
    /// # Errors
    ///
    /// `it is not a string`.
    pub fn string(&mut self, key: &str) -> Result<Option<(LockPath, &'a str)>, LockReadError> {
        match self.take(key) {
            None => Ok(None),
            Some((path, Json::String(s))) => Ok(Some((path, s.as_str()))),
            Some((path, _)) => Err(self.invalid(path, "it is not a string")),
        }
    }

    /// Member `key` as a flag written only when `true` (`false` reads as
    /// absent).
    ///
    /// # Errors
    ///
    /// `it is not true`.
    pub fn flag(&mut self, key: &str) -> Result<bool, LockReadError> {
        match self.take(key) {
            None => Ok(false),
            Some((_, Json::Bool(b))) => Ok(*b),
            Some((path, _)) => Err(self.invalid(path, "it is not true")),
        }
    }

    /// Member `key` as an object of strings (absent reads as empty).
    ///
    /// # Errors
    ///
    /// `it is not an object`, a duplicate key, or `it is not a string` at
    /// a member.
    pub fn string_map(&mut self, key: &str) -> Result<BTreeMap<String, String>, LockReadError> {
        let Some((path, value)) = self.take(key) else {
            return Ok(BTreeMap::new());
        };
        let mut map = Fields::new(self.tool, path, value)?;
        let mut out = BTreeMap::new();
        for (path, key, value) in map.take_all() {
            let Json::String(text) = value else {
                return Err(map.invalid(path, "it is not a string"));
            };
            out.insert(key.to_string(), text.clone());
        }
        Ok(out)
    }

    /// Member `key` as an array of strings (absent reads as empty).
    ///
    /// # Errors
    ///
    /// `it is not an array of strings`.
    pub fn strings(&mut self, key: &str) -> Result<Vec<String>, LockReadError> {
        let Some((path, value)) = self.take(key) else {
            return Ok(Vec::new());
        };
        let not = || invalid(self.tool, path.clone(), "it is not an array of strings");
        let Json::Array(items) = value else {
            return Err(not());
        };
        items
            .iter()
            .map(|item| match item {
                Json::String(s) => Ok(s.clone()),
                _ => Err(not()),
            })
            .collect()
    }

    /// Member `key` as an array of strings and nulls; empty when absent.
    ///
    /// # Errors
    ///
    /// `it is not an array of strings or nulls`.
    pub fn strings_or_nulls(&mut self, key: &str) -> Result<Vec<Option<String>>, LockReadError> {
        let Some((path, value)) = self.take(key) else {
            return Ok(Vec::new());
        };
        let not = || {
            invalid(
                self.tool,
                path.clone(),
                "it is not an array of strings or nulls",
            )
        };
        let Json::Array(items) = value else {
            return Err(not());
        };
        items
            .iter()
            .map(|item| match item {
                Json::String(s) => Ok(Some(s.clone())),
                Json::Null => Ok(None),
                _ => Err(not()),
            })
            .collect()
    }

    /// Member `key` as a raw JSON value, duplicate keys refused at any
    /// depth.
    ///
    /// # Errors
    ///
    /// The first duplicate key inside it.
    pub fn raw(&mut self, key: &str) -> Result<Option<(LockPath, Value)>, LockReadError> {
        let Some((path, value)) = self.take(key) else {
            return Ok(None);
        };
        match to_value(value, &path) {
            Ok(v) => Ok(Some((path, v))),
            Err((at, key)) => {
                Err(self.invalid(at.key(&key), format!("\"{}\" appears twice", cut(&key))))
            }
        }
    }

    /// Member `key` as an object to read field by field.
    ///
    /// # Errors
    ///
    /// `it is not an object`, or a duplicate key.
    pub fn object(&mut self, key: &str) -> Result<Option<Self>, LockReadError> {
        match self.take(key) {
            None => Ok(None),
            Some((path, value)) => Self::new(self.tool, path, value).map(Some),
        }
    }

    /// Refuse the first member no reader took.
    ///
    /// # Errors
    ///
    /// `unknown key "<k>"`.
    pub fn finish(self) -> Result<(), LockReadError> {
        match self.members.iter().zip(&self.taken).find(|(_, t)| !**t) {
            None => Ok(()),
            Some(((key, _), _)) => Err(invalid(
                self.tool,
                self.path.key(key),
                format!("unknown key \"{}\"", cut(key)),
            )),
        }
    }
}

/// Read `packages`.
fn read_packages<A: LockArm>(
    tool: &'static str,
    path: &LockPath,
    value: &Json,
) -> Result<BTreeMap<LockKey<A>, LockEntry<A>>, LockReadError> {
    let mut packages = Fields::new(tool, path.clone(), value)?;
    let mut out: BTreeMap<LockKey<A>, LockEntry<A>> = BTreeMap::new();
    let mut texts: BTreeMap<LockKey<A>, &str> = BTreeMap::new();
    for (path, key, value) in packages.take_all() {
        let id = parse_key::<A>(key).map_err(|reason| {
            invalid(
                tool,
                path.clone(),
                format!("\"{}\" is not a name@version: {reason}", cut(key)),
            )
        })?;
        if let Some(first) = texts.get(&id) {
            return Err(invalid(
                tool,
                path,
                format!("{} and {} are one version", cut(first), cut(key)),
            ));
        }
        let entry = read_entry::<A>(Fields::new(tool, path, value)?)?;
        texts.insert(id.clone(), key);
        out.insert(id, entry);
    }
    Ok(out)
}

/// `name@version`: the name is everything before the last `@` past the
/// first character (a scope's `@` is the name's).
fn parse_key<A: LockArm>(key: &str) -> Result<LockKey<A>, String> {
    let Some(at) = key
        .char_indices()
        .skip(1)
        .filter(|(_, c)| *c == '@')
        .map(|(i, _)| i)
        .last()
    else {
        return Err("it has no @version".to_string());
    };
    let name = A::parse_name(&key[..at])?;
    let version = A::parse_version(&key[at + 1..])?;
    Ok(InstanceId { name, version })
}

/// Read the engine's entry fields, then the arm's.
fn read_entry<A: LockArm>(mut fields: Fields<'_>) -> Result<LockEntry<A>, LockReadError> {
    let source = match fields.string("source")? {
        None => return Err(fields.missing("source")),
        Some((path, text)) => match A::SOURCES.iter().find(|s| **s == text) {
            Some(source) => *source,
            None => {
                return Err(fields.invalid(
                    path,
                    format!(
                        "source \"{}\" is not one this {} reads ({})",
                        cut(text),
                        A::TOOL,
                        A::SOURCES.join(", ")
                    ),
                ));
            }
        },
    };
    let maps = read_maps(&mut fields, false)?;
    let slots = read_slots::<A>(&mut fields)?;
    let (os, cpu, libc, platform) = read_platform(&mut fields)?;
    let bin = read_bin(&mut fields)?;
    let extra = A::read_entry(&mut fields)?;
    fields.finish()?;
    Ok(LockEntry {
        source,
        maps,
        slots,
        os,
        cpu,
        libc,
        platform,
        bin,
        extra,
    })
}

fn read_root<A: LockArm>(mut fields: Fields<'_>) -> Result<LockRoot<A>, LockReadError> {
    let maps = read_maps(&mut fields, true)?;
    let slots = read_slots::<A>(&mut fields)?;
    let extra = A::read_root(&mut fields)?;
    fields.finish()?;
    Ok(LockRoot { maps, slots, extra })
}

fn read_maps(fields: &mut Fields<'_>, root: bool) -> Result<DependencyMaps, LockReadError> {
    let mut maps = DependencyMaps::default();
    for field in DepField::ALL {
        if field == DepField::DevDependencies && !root {
            continue;
        }
        *maps.get_mut(field) = fields.string_map(field.key())?;
    }
    Ok(maps)
}

fn read_slots<A: LockArm>(
    fields: &mut Fields<'_>,
) -> Result<BTreeMap<String, Slot<A::Scheme>>, LockReadError> {
    let Some(mut slots) = fields.object("slots")? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (path, name, value) in slots.take_all() {
        let Json::String(text) = value else {
            return Err(slots.invalid(path, "it is not a string"));
        };
        let slot = <A::Scheme as VersionScheme>::parse_slot(text)
            .map_err(|_| slots.invalid(path, A::bad_slot(&cut(text))))?;
        out.insert(name.to_string(), slot);
    }
    Ok(out)
}

type Platform = (Vec<String>, Vec<String>, Vec<Option<String>>, PlatformAxes);

fn read_platform(fields: &mut Fields<'_>) -> Result<Platform, LockReadError> {
    let malformed = |fields: &Fields<'_>, key: &str, token: String| {
        fields.invalid(
            fields.path().key(key),
            format!("malformed platform token ({})", cut(&token)),
        )
    };
    let os = fields.strings("os")?;
    let cpu = fields.strings("cpu")?;
    let libc = fields.strings_or_nulls("libc")?;
    let platform = PlatformAxes {
        os: parse_os_axis(&os).map_err(|t| malformed(fields, "os", t))?,
        cpu: parse_cpu_axis(&cpu).map_err(|t| malformed(fields, "cpu", t))?,
        libc: parse_libc_axis(&libc_tokens(&libc)).map_err(|t| malformed(fields, "libc", t))?,
    };
    Ok((os, cpu, libc, platform))
}

fn read_bin(fields: &mut Fields<'_>) -> Result<BTreeMap<BinCommand, BinTarget>, LockReadError> {
    let Some(mut bins) = fields.object("bin")? else {
        return Ok(BTreeMap::new());
    };
    let mut out = BTreeMap::new();
    for (path, command, value) in bins.take_all() {
        let Json::String(target) = value else {
            return Err(bins.invalid(path, "it is not a string"));
        };
        let (command, target) =
            parse_bin_pair(command, target).map_err(|reason| bins.invalid(path, reason))?;
        out.insert(command, target);
    }
    Ok(out)
}

fn read_projections<A: LockArm>(
    mut fields: Fields<'_>,
) -> Result<BTreeMap<String, String>, LockReadError> {
    let mut out = BTreeMap::new();
    for name in A::PROJECTIONS {
        if let Some((path, digest)) = fields.string(name)? {
            if !is_blake3_hex(digest) {
                return Err(fields.invalid(
                    path,
                    format!(
                        "\"{}\" is not a blake3 digest (64 lowercase hex digits)",
                        cut(digest)
                    ),
                ));
            }
            out.insert((*name).to_string(), digest.to_string());
        }
    }
    fields.finish()?;
    Ok(out)
}

/// 64 lowercase hex digits.
fn is_blake3_hex(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn write_maps(maps: &DependencyMaps, out: &mut BTreeMap<String, JsonOut>) {
    for field in DepField::ALL {
        let map = maps.get(field);
        if !map.is_empty() {
            out.insert(field.key().into(), JsonOut::string_map(map));
        }
    }
}

fn write_slots<S: VersionScheme>(
    slots: &BTreeMap<String, Slot<S>>,
    out: &mut BTreeMap<String, JsonOut>,
) {
    if !slots.is_empty() {
        out.insert(
            "slots".into(),
            JsonOut::Object(
                slots
                    .iter()
                    .map(|(name, slot)| (name.clone(), JsonOut::string(slot.to_string())))
                    .collect(),
            ),
        );
    }
}

fn write_entry<A: LockArm>(entry: &LockEntry<A>) -> JsonOut {
    let mut out = BTreeMap::new();
    out.insert("source".into(), JsonOut::string(entry.source));
    write_maps(&entry.maps, &mut out);
    write_slots(&entry.slots, &mut out);
    for (key, tokens) in [("os", &entry.os), ("cpu", &entry.cpu)] {
        if !tokens.is_empty() {
            out.insert(key.into(), JsonOut::strings(tokens));
        }
    }
    if !entry.libc.is_empty() {
        out.insert("libc".into(), JsonOut::strings_or_nulls(&entry.libc));
    }
    if !entry.bin.is_empty() {
        out.insert(
            "bin".into(),
            JsonOut::Object(
                entry
                    .bin
                    .iter()
                    .map(|(c, t)| (c.as_str().to_string(), JsonOut::string(t.as_str())))
                    .collect(),
            ),
        );
    }
    A::write_entry(&entry.extra, &mut out);
    JsonOut::Object(out)
}

fn write_root<A: LockArm>(root: &LockRoot<A>) -> JsonOut {
    let mut out = BTreeMap::new();
    write_maps(&root.maps, &mut out);
    write_slots(&root.slots, &mut out);
    A::write_root(&root.extra, &mut out);
    JsonOut::Object(out)
}
