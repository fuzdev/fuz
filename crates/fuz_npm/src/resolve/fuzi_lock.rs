//! `fuzi.lock`: npm's arm of the engine's lock ([`NpmLock`]), the graph →
//! lock writer ([`write_fuzi_lock`]), and the lock as the resolver's
//! preference.
//!
//! The engine owns the envelope, the `name@version` keys, the declared
//! maps, `slots`, `os` / `cpu` / `libc`, `bin`, the derivation, and the
//! staleness guard (`fuz_package`'s `lock` module). npm's fields:
//!
//! - `resolved` (always; past the resolved-URL policy) and `integrity`
//!   (always; one sha512 SRI token, read through [`Integrity::parse`], so a
//!   lone `sha256-…` or `blake3-…` refuses);
//! - `has_install_script`, written only when `true`;
//! - `engines`, `deprecated` (a message or `true`), and
//!   `peer_dependencies_meta`, raw, each written only when JS-truthy and not
//!   `{}` or `[]`;
//! - `bundle_dependencies` (npm's normalized array, in declared order; its
//!   names get no registry edge) and `bundled` (the `inBundle` children
//!   read from the tarball, by path under the package, each a
//!   [`BundledChild`]: its `package.json` as npm's loader normalizes it,
//!   `license` and `funding` raw; absent until the tarball is read, `{}`
//!   when the read keeps none);
//! - at the root, `peer_dependencies_meta`; in `projections`,
//!   `package_lock_blake3`.
//!
//! [`prefer_fuzi_lock`] makes a lock the resolver's preference: every
//! instance kept with the lock's manifest, and every edge to a name with
//! several instances routed to the slot the lock gave it.
//!
//! The maps are classed into edges as a registry manifest's are
//! (`manifest`'s module: arborist's load order, `optionalDedupe`, the
//! meta's optional peers), so a version kept from the lock has the edges a
//! fresh pick of it has.

use std::collections::BTreeMap;

use fuz_package::{
    DepField, DependencyMaps, Fields, InstallPath, Json, JsonOut, Lock, LockArm, LockEntry,
    LockReadError, LockRoot, Manifest, OutsideSlots, ResolveRefusal, lock_from_resolution,
    parse_bin_pair, prefer_lock, validate_nm_key,
};
use serde_json::Value;

use crate::classify::resolved_refusal;
use crate::integrity::{Integrity, IntegrityParse};
use crate::registry::{Deprecation, PackageName};
use crate::semver::{NpmSemver, NpmVersion};

use super::manifest::{NpmDependency, declared_edges};
use super::metadata::{NpmExtra, kept_raw};
use super::policy::NpmPolicy;
use super::{NpmResolution, NpmResolveInput};

/// npm's arm of the engine's lock: `fuzi.lock`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NpmLock;

/// `fuzi.lock` as npm's types spell it.
pub type FuziLock = Lock<NpmLock>;

/// What a `fuzi.lock` entry carries beyond the engine's fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpmLockEntry {
    /// The tarball URL.
    pub resolved: String,
    /// The tarball's sha512.
    pub integrity: Integrity,
    /// Whether it declares an install script.
    pub has_install_script: bool,
    /// `engines`, raw.
    pub engines: Option<Value>,
    /// The deprecation.
    pub deprecated: Option<Deprecation>,
    /// `peerDependenciesMeta`, raw.
    pub peer_dependencies_meta: Option<Value>,
    /// The names its tarball bundles.
    pub bundle_dependencies: Vec<String>,
    /// Its `inBundle` children, once read from its tarball: `None` (no
    /// `bundled` key) until then, and an empty map (`bundled: {}`) for a
    /// tarball read that keeps none.
    pub bundled: Option<BTreeMap<String, BundledChild>>,
}

/// What a `fuzi.lock` root carries beyond the engine's fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NpmLockRoot {
    /// The root's `peerDependenciesMeta`, raw.
    pub peer_dependencies_meta: Option<Value>,
}

/// A package a tarball carries (`inBundle`), as its own `package.json`
/// declares it: what npm writes of it in `package-lock.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledChild {
    /// Its version.
    pub version: String,
    /// Its name, only when it differs from its folder's.
    pub name: Option<String>,
    /// Its `license`, raw.
    pub license: Option<Value>,
    /// Its `funding`, raw.
    pub funding: Option<Value>,
    /// Its declared maps (no dev).
    pub maps: DependencyMaps,
    /// Its `peerDependenciesMeta`, raw.
    pub peer_dependencies_meta: Option<Value>,
    /// Its `engines`, raw.
    pub engines: Option<Value>,
    /// Its `os` tokens.
    pub os: Vec<String>,
    /// Its `cpu` tokens.
    pub cpu: Vec<String>,
    /// Its `libc` tokens, a `null` element kept.
    pub libc: Vec<Option<String>>,
    /// Its bins, command → target.
    pub bin: BTreeMap<String, String>,
    /// Its deprecation.
    pub deprecated: Option<Deprecation>,
    /// Whether it declares an install script.
    pub has_install_script: bool,
}

/// `projections`' name for the `package-lock.json` written beside the lock.
pub const PACKAGE_LOCK_PROJECTION: &str = "package_lock_blake3";

/// The fields every `fuzi.lock` source carries; `npm` is the one read.
const SOURCE_NPM: &str = "npm";

impl LockArm for NpmLock {
    type Scheme = NpmSemver;
    type Name = PackageName;
    type Entry = NpmLockEntry;
    type Root = NpmLockRoot;
    type Extra = NpmExtra;

    const TOOL: &'static str = "fuzi";
    const ROOT_FILE: &'static str = "package.json";
    const SOURCES: &'static [&'static str] = &[SOURCE_NPM];
    const PROJECTIONS: &'static [&'static str] = &[PACKAGE_LOCK_PROJECTION];
    const ALLOWANCES: &'static str = "\"fuz\".allow_versions";

    fn parse_name(text: &str) -> Result<PackageName, String> {
        PackageName::parse(text).map_err(|e| e.reason.to_string())
    }

    fn parse_version(text: &str) -> Result<NpmVersion, String> {
        let version = NpmVersion::parse(text).map_err(|e| e.to_string())?;
        if version.to_string() != text {
            return Err(format!(
                "it is not spelled as npm prints the version ({version})"
            ));
        }
        Ok(version)
    }

    fn placement_text(refusal: &ResolveRefusal<NpmSemver, PackageName>) -> String {
        super::render::placement_text(refusal)
    }

    fn bad_slot(text: &str) -> String {
        format!(
            "{} is neither a line (3, 0.30) nor a version (2.3.2)",
            Value::String(text.to_string())
        )
    }

    fn field_name(field: DepField) -> &'static str {
        match field {
            DepField::Dependencies => "dependencies",
            DepField::OptionalDependencies => "optionalDependencies",
            DepField::PeerDependencies => "peerDependencies",
            DepField::DevDependencies => "devDependencies",
        }
    }

    fn read_entry(fields: &mut Fields<'_>) -> Result<NpmLockEntry, LockReadError> {
        let resolved = match fields.string("resolved")? {
            None => return Err(fields.missing("resolved")),
            Some((path, text)) => {
                if let Some(reason) = resolved_refusal(text) {
                    return Err(fields.invalid(path, reason.why()));
                }
                text.to_string()
            }
        };
        let integrity = match fields.string("integrity")? {
            None => return Err(fields.missing("integrity")),
            Some((path, text)) => match Integrity::parse(Some(text)) {
                IntegrityParse::Ok(integrity) if integrity.to_sri() == text => integrity,
                _ => {
                    return Err(fields
                        .invalid(path, format!("\"{}\" is not a sha512 integrity", cut(text))));
                }
            },
        };
        let has_install_script = fields.flag("has_install_script")?;
        let engines = read_raw(fields, "engines")?;
        let deprecated = read_deprecated(fields)?;
        let peer_dependencies_meta = read_raw(fields, "peer_dependencies_meta")?;
        let bundle_dependencies = fields.strings("bundle_dependencies")?;
        let bundled = match fields.object("bundled")? {
            None => None,
            Some(children) => {
                let path = children.path().clone();
                let bundled = read_children(children)?;
                if bundle_dependencies.is_empty() {
                    return Err(
                        fields.invalid(path, "bundled packages without bundle_dependencies")
                    );
                }
                Some(bundled)
            }
        };
        Ok(NpmLockEntry {
            resolved,
            integrity,
            has_install_script,
            engines,
            deprecated,
            peer_dependencies_meta,
            bundle_dependencies,
            bundled,
        })
    }

    fn write_entry(entry: &NpmLockEntry, out: &mut BTreeMap<String, JsonOut>) {
        out.insert("resolved".into(), JsonOut::string(&entry.resolved));
        out.insert(
            "integrity".into(),
            JsonOut::string(entry.integrity.to_sri()),
        );
        if entry.has_install_script {
            out.insert("has_install_script".into(), JsonOut::Bool(true));
        }
        write_raw(out, "engines", entry.engines.as_ref());
        write_deprecated(out, entry.deprecated.as_ref());
        write_raw(
            out,
            "peer_dependencies_meta",
            entry.peer_dependencies_meta.as_ref(),
        );
        if !entry.bundle_dependencies.is_empty() {
            out.insert(
                "bundle_dependencies".into(),
                JsonOut::strings(&entry.bundle_dependencies),
            );
        }
        if let Some(bundled) = &entry.bundled {
            out.insert(
                "bundled".into(),
                JsonOut::Object(
                    bundled
                        .iter()
                        .map(|(path, child)| (path.clone(), write_child(child)))
                        .collect(),
                ),
            );
        }
    }

    fn read_root(fields: &mut Fields<'_>) -> Result<NpmLockRoot, LockReadError> {
        Ok(NpmLockRoot {
            peer_dependencies_meta: read_raw(fields, "peer_dependencies_meta")?,
        })
    }

    fn write_root(root: &NpmLockRoot, out: &mut BTreeMap<String, JsonOut>) {
        write_raw(
            out,
            "peer_dependencies_meta",
            root.peer_dependencies_meta.as_ref(),
        );
    }

    fn dependencies(maps: &DependencyMaps, entry: &NpmLockEntry) -> Vec<NpmDependency> {
        declared_edges(
            maps,
            entry.peer_dependencies_meta.as_ref(),
            &entry.bundle_dependencies,
        )
    }

    fn root_dependencies(maps: &DependencyMaps, root: &NpmLockRoot) -> Vec<NpmDependency> {
        declared_edges(maps, root.peer_dependencies_meta.as_ref(), &[])
    }

    fn extra(entry: &LockEntry<Self>) -> NpmExtra {
        let fields = &entry.extra;
        NpmExtra {
            integrity: fields.integrity.clone(),
            resolved: fields.resolved.clone(),
            has_install_script: fields.has_install_script,
            bundled: fields.bundle_dependencies.clone(),
            deprecated: fields.deprecated.clone(),
            engines: fields.engines.clone(),
            declared: entry.maps.clone(),
            peer_dependencies_meta: fields.peer_dependencies_meta.clone(),
            os: entry.os.clone(),
            cpu: entry.cpu.clone(),
            libc: entry.libc.clone(),
            bundled_children: fields.bundled.clone(),
        }
    }

    fn entry(manifest: &Manifest<NpmSemver, PackageName, NpmExtra>) -> LockEntry<Self> {
        let extra = &manifest.extra;
        LockEntry {
            source: SOURCE_NPM,
            maps: extra.declared.clone(),
            slots: BTreeMap::new(),
            os: extra.os.clone(),
            cpu: extra.cpu.clone(),
            libc: extra.libc.clone(),
            platform: manifest.platform.clone(),
            bin: manifest.bins.clone(),
            extra: NpmLockEntry {
                resolved: extra.resolved.clone(),
                integrity: extra.integrity.clone(),
                has_install_script: extra.has_install_script,
                engines: extra.engines.clone(),
                deprecated: extra.deprecated.clone(),
                peer_dependencies_meta: extra.peer_dependencies_meta.clone(),
                bundle_dependencies: extra.bundled.clone(),
                bundled: extra.bundled_children.clone(),
            },
        }
    }

    fn root_differences(lock: &NpmLockRoot, now: &NpmLockRoot) -> Vec<String> {
        if lock.peer_dependencies_meta == now.peer_dependencies_meta {
            Vec::new()
        } else {
            vec!["peerDependenciesMeta: package.json and fuzi.lock differ".to_string()]
        }
    }
}

/// The longest a refused value is quoted, in bytes.
const MAX_QUOTED: usize = 200;

fn cut(text: &str) -> String {
    fuz_sys::text::truncate(text, MAX_QUOTED)
}

/// A raw field, kept only when JS-truthy and not `{}` or `[]`.
fn read_raw(fields: &mut Fields<'_>, key: &str) -> Result<Option<Value>, LockReadError> {
    Ok(fields
        .raw(key)?
        .and_then(|(_, value)| kept_raw(Some(&value))))
}

fn write_raw(out: &mut BTreeMap<String, JsonOut>, key: &str, value: Option<&Value>) {
    if let Some(value) = value {
        out.insert(key.into(), JsonOut::raw(value));
    }
}

/// `deprecated`: a message, or `true`; `false` and `""` read as none.
fn read_deprecated(fields: &mut Fields<'_>) -> Result<Option<Deprecation>, LockReadError> {
    match fields.take("deprecated") {
        None | Some((_, Json::Bool(false))) => Ok(None),
        Some((_, Json::Bool(true))) => Ok(Some(Deprecation::Flag)),
        Some((_, Json::String(message))) if message.is_empty() => Ok(None),
        Some((_, Json::String(message))) => Ok(Some(Deprecation::Message(message.clone()))),
        Some((path, _)) => Err(fields.invalid(path, "it is not a string or true")),
    }
}

fn write_deprecated(out: &mut BTreeMap<String, JsonOut>, deprecated: Option<&Deprecation>) {
    match deprecated {
        None => {}
        Some(Deprecation::Flag) => {
            out.insert("deprecated".into(), JsonOut::Bool(true));
        }
        Some(Deprecation::Message(message)) => {
            out.insert("deprecated".into(), JsonOut::string(message));
        }
    }
}

/// Read `bundled`: each key a `node_modules/…` path the engine's key gate
/// passes.
fn read_children(
    mut children: Fields<'_>,
) -> Result<BTreeMap<String, BundledChild>, LockReadError> {
    let tool = children.tool();
    let mut out = BTreeMap::new();
    for (path, key, value) in children.take_all() {
        if validate_nm_key(&InstallPath::new(key)).is_err() || !key.starts_with("node_modules/") {
            return Err(
                children.invalid(path, format!("\"{}\" is not a node_modules path", cut(key)))
            );
        }
        let child = read_child(Fields::new(tool, path, value)?)?;
        out.insert(key.to_string(), child);
    }
    Ok(out)
}

fn read_child(mut fields: Fields<'_>) -> Result<BundledChild, LockReadError> {
    let version = match fields.string("version")? {
        None => return Err(fields.missing("version")),
        Some((path, text)) => {
            NpmLock::parse_version(text).map_err(|reason| {
                fields.invalid(
                    path.clone(),
                    format!("\"{}\" is not a version: {reason}", cut(text)),
                )
            })?;
            text.to_string()
        }
    };
    let name = fields.string("name")?.map(|(_, name)| name.to_string());
    let license = read_raw(&mut fields, "license")?;
    let funding = read_raw(&mut fields, "funding")?;
    let maps = DependencyMaps {
        dependencies: fields.string_map("dependencies")?,
        optional_dependencies: fields.string_map("optional_dependencies")?,
        peer_dependencies: fields.string_map("peer_dependencies")?,
        dev_dependencies: BTreeMap::new(),
    };
    let peer_dependencies_meta = read_raw(&mut fields, "peer_dependencies_meta")?;
    let engines = read_raw(&mut fields, "engines")?;
    let os = fields.strings("os")?;
    let cpu = fields.strings("cpu")?;
    let libc = fields.strings_or_nulls("libc")?;
    let bin = match fields.object("bin")? {
        None => BTreeMap::new(),
        Some(mut bins) => {
            let mut out = BTreeMap::new();
            for (path, command, target) in bins.take_all() {
                let Json::String(target) = target else {
                    return Err(bins.invalid(path, "it is not a string"));
                };
                parse_bin_pair(command, target).map_err(|reason| bins.invalid(path, reason))?;
                out.insert(command.to_string(), target.clone());
            }
            out
        }
    };
    let deprecated = read_deprecated(&mut fields)?;
    let has_install_script = fields.flag("has_install_script")?;
    fields.finish()?;
    Ok(BundledChild {
        version,
        name,
        license,
        funding,
        maps,
        peer_dependencies_meta,
        engines,
        os,
        cpu,
        libc,
        bin,
        deprecated,
        has_install_script,
    })
}

fn write_child(child: &BundledChild) -> JsonOut {
    let mut out = BTreeMap::new();
    out.insert("version".into(), JsonOut::string(&child.version));
    if let Some(name) = &child.name {
        out.insert("name".into(), JsonOut::string(name));
    }
    write_raw(&mut out, "license", child.license.as_ref());
    write_raw(&mut out, "funding", child.funding.as_ref());
    for field in [
        DepField::Dependencies,
        DepField::OptionalDependencies,
        DepField::PeerDependencies,
    ] {
        let map = child.maps.get(field);
        if !map.is_empty() {
            out.insert(field.key().into(), JsonOut::string_map(map));
        }
    }
    write_raw(
        &mut out,
        "peer_dependencies_meta",
        child.peer_dependencies_meta.as_ref(),
    );
    write_raw(&mut out, "engines", child.engines.as_ref());
    if !child.libc.is_empty() {
        out.insert("libc".into(), JsonOut::strings_or_nulls(&child.libc));
    }
    for (key, tokens) in [("os", &child.os), ("cpu", &child.cpu)] {
        if !tokens.is_empty() {
            out.insert(key.into(), JsonOut::strings(tokens));
        }
    }
    if !child.bin.is_empty() {
        out.insert("bin".into(), JsonOut::string_map(&child.bin));
    }
    write_deprecated(&mut out, child.deprecated.as_ref());
    if child.has_install_script {
        out.insert("has_install_script".into(), JsonOut::Bool(true));
    }
    JsonOut::Object(out)
}

/// The root a `package.json` writes into `fuzi.lock`: its four maps (string
/// specs; npm's `optionalDedupe` applied to `dependencies`) and its raw
/// `peerDependenciesMeta`. The staleness guard's comparand too.
#[must_use]
pub fn fuzi_lock_root(manifest: &Value) -> LockRoot<NpmLock> {
    let map = |field: &str| -> BTreeMap<String, String> {
        manifest
            .get(field)
            .and_then(Value::as_object)
            .map_or_else(BTreeMap::new, |map| {
                map.iter()
                    .filter_map(|(name, spec)| spec.as_str().map(|s| (name.clone(), s.to_string())))
                    .collect()
            })
    };
    let optional = map("optionalDependencies");
    let mut dependencies = map("dependencies");
    // npm's `optionalDedupe`: every name `optionalDependencies` declares
    // leaves `dependencies`.
    if let Some(declared) = manifest
        .get("optionalDependencies")
        .and_then(Value::as_object)
    {
        dependencies.retain(|name, _| !declared.contains_key(name));
    }
    LockRoot {
        maps: DependencyMaps {
            dependencies,
            optional_dependencies: optional,
            peer_dependencies: map("peerDependencies"),
            dev_dependencies: map("devDependencies"),
        },
        slots: BTreeMap::new(),
        extra: NpmLockRoot {
            peer_dependencies_meta: kept_raw(manifest.get("peerDependenciesMeta")),
        },
    }
}

/// The `fuzi.lock` a settled graph writes, `manifest` the root
/// `package.json` it was resolved from and `policy` its policy.
///
/// # Errors
///
/// [`OutsideSlots`] for a graph that breaks its own slot invariant.
pub fn write_fuzi_lock(
    resolution: &NpmResolution,
    manifest: &Value,
    policy: &NpmPolicy,
) -> Result<FuziLock, OutsideSlots> {
    lock_from_resolution(resolution, fuzi_lock_root(manifest), policy)
}

/// Prefer `lock` in `input`.
///
/// Every instance is kept with the manifest the lock carries, so a resolve
/// whose requirements it still answers reads no metadata, and each edge to
/// a name with several instances is routed to the slot the lock gave it.
pub fn prefer_fuzi_lock(input: &mut NpmResolveInput, lock: &FuziLock) {
    prefer_lock(input, lock);
}
