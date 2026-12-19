//! A bundling package's `inBundle` children, read from its tarball when its
//! lock is written ([`read_bundles`]), and the dependency-reason flags npm
//! gives them ([`bundled_flags`]).
//!
//! npm's `--package-lock-only` extracts a bundling package's tarball and
//! loads every folder of its `node_modules` (arborist's `loadActual`), then
//! writes each it keeps as `{version, inBundle: true, …}` at its path under
//! the package, with no `resolved` or `integrity`. fuzi reads the same
//! folders' `package.json` files from the cached tarball, verified against
//! the version's integrity, and keeps what npm's own fixed point keeps:
//!
//! - **Edges inside the bundle** resolve by Node's walk from the requirer's
//!   folder up to the package's own `node_modules`. The package's edges to
//!   its `bundleDependencies` names and every kept child's edges (all three
//!   maps) must land on a carried folder.
//! - **Kept** is what those edges reach from the package, optional peers
//!   aside. A carried folder nothing else reaches is left out, as npm's
//!   fixed point leaves it: its fresh lock writes the folder `extraneous`,
//!   and its next run prunes it.
//! - **Refused** ([`BundleProblem`], every problem of every package in one
//!   [`FuziError::BundleUnmodeled`]), as shapes fuzi does not model:
//!   - a `bundleDependencies` name the package depends on and the tarball
//!     does not carry;
//!   - a kept child's dependency the bundle does not carry — npm leaves it
//!     unresolved, and its next run resolves it from the registry and
//!     places it outside the bundle, which the resolver has already settled
//!     without it;
//!   - a carried top-level folder the package depends on without bundling
//!     it (npm takes the carried copy over the registry's);
//!   - a kept child that bundles packages of its own, or declares
//!     `acceptDependencies`, `workspaces`, or a `directories.bin` npm would
//!     glob; a `package.json` that is not a JSON object with a version spelled
//!     as npm prints it, string dependency specs, and readable `bin` and
//!     platform fields; a path the key gate refuses.
//!
//! A child is stored as its `package.json` declares it, normalized as npm's
//! loader normalizes it (`@npmcli/package-json`'s steps: `optionalDedupe`,
//! string scripts, `bin`), its `license` and `funding` raw: the projection
//! reduces them as `metaFieldFromPkg` and the `funding` step do.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fuz_crypto::ContentHash;
use fuz_package::{
    CopyFlags, DEFAULT_FETCH_CONCURRENCY, DepClass, DependencyMaps, FetchInfo, InstallPath,
    InstallPlan, Json, NpmCache, PackagePlacement, TarballSource, parse_bin_pair,
    read_cached_vendored_manifests, run_fetch_phase, validate_nm_key,
};
use fuz_sys::text::escape_untrusted;
use serde::Serialize;
use serde_json::Value;

use crate::FuziError;
use crate::bin_normalize::root_bins;
use crate::classify::RefuseReason;
use crate::js_json::JsValue;
use crate::registry::Deprecation;

use super::fuzi_lock::{BundledChild, NpmLock};
use super::manifest::declared_edges;
use super::metadata::{NpmExtra, kept_raw};
use super::package_lock::{meta_field, to_json};
use super::{NpmPlacedTree, NpmResolution};
use fuz_package::{Dependency, LockArm as _};

/// One thing fuzi does not model in a package's bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleProblem {
    /// The bundling package, `name@version`.
    pub package: String,
    /// The bundled folder the problem is in, under the package
    /// (`node_modules/…`); for [`BundleProblemKind::PlacedInside`], the path
    /// fuzi placed a copy at.
    pub path: Option<String>,
    /// What is wrong.
    pub problem: BundleProblemKind,
}

/// What [`BundleProblem`] found.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BundleProblemKind {
    /// `bundleDependencies` names a dependency the tarball does not carry.
    NotCarried {
        /// The name.
        name: String,
    },
    /// A kept child depends on a name the bundle does not carry.
    OutsideBundle {
        /// The name.
        name: String,
        /// Its spec, as declared.
        spec: String,
    },
    /// The tarball carries, at the top of its `node_modules`, a package the
    /// bundling package depends on without bundling it.
    CarriesUnbundled,
    /// A kept child declares a field fuzi does not model.
    UnmodeledField {
        /// The field, as npm spells it.
        field: String,
    },
    /// A kept child's `package.json` is not one fuzi reads.
    Manifest {
        /// What is wrong, a reason fragment.
        detail: String,
    },
    /// A kept child's path is one the key gate refuses.
    BadPath {
        /// Why, a reason fragment.
        detail: String,
    },
    /// The projection placed a registry copy inside a bundling copy's
    /// `node_modules`, where its bundle lives.
    PlacedInside {
        /// The copy, `name@version`.
        copy: String,
    },
}

/// The lines of a [`FuziError::BundleUnmodeled`], escaped.
pub fn render_bundle_problems(problems: &[BundleProblem]) -> String {
    let mut out = String::from(
        "fuzi does not model how these packages bundle their dependencies (bundleDependencies):",
    );
    for p in problems {
        let package = escape_untrusted(&p.package);
        let path = p.path.as_deref().map_or_else(String::new, escape_untrusted);
        let line = match &p.problem {
            BundleProblemKind::NotCarried { name } => format!(
                "{package}: bundleDependencies names {}, which its tarball does not carry",
                escape_untrusted(name)
            ),
            BundleProblemKind::OutsideBundle { name, spec } => format!(
                "{package}: {path} depends on {} {}, which the bundle does not carry (npm installs it from the registry, outside the bundle, on its next run)",
                escape_untrusted(name),
                escape_untrusted(spec)
            ),
            BundleProblemKind::CarriesUnbundled => format!(
                "{package}: its tarball carries {path}, a dependency it does not bundle (npm takes the carried copy over the registry's)"
            ),
            BundleProblemKind::UnmodeledField { field } => format!(
                "{package}: {path} declares \"{}\", which fuzi does not model",
                escape_untrusted(field)
            ),
            BundleProblemKind::Manifest { detail } => {
                format!(
                    "{package}: {path}/package.json {}",
                    escape_untrusted(detail)
                )
            }
            BundleProblemKind::BadPath { detail } => format!(
                "{package}: {path} is not a path fuzi installs: {}",
                escape_untrusted(detail)
            ),
            BundleProblemKind::PlacedInside { copy } => format!(
                "{package}: fuzi placed {} at {path}, inside the package's bundle",
                escape_untrusted(copy)
            ),
        };
        out.push_str("\n  ");
        out.push_str(&line);
    }
    out
}

/// Whether an instance bundles dependencies whose children are not read yet.
///
/// A fresh pick, or one kept from `package-lock.json`. One kept from
/// `fuzi.lock` carries the children the lock holds, an empty `bundled`
/// included (read, keeping none).
#[must_use]
pub const fn bundle_unread(extra: &NpmExtra) -> bool {
    !extra.bundled.is_empty() && extra.bundled_children.is_none()
}

/// Read the children of every instance in `resolution` whose bundle is
/// unread ([`bundle_unread`]) from its tarball.
///
/// Each tarball is fetched into `cache` through
/// `source` (`None` offline, when only the cache can serve it), verified
/// against the version's integrity, then read without extracting it (the
/// module doc). `tree` labels each tarball by its first copy's path.
///
/// # Errors
///
/// The fetch phase's errors (an offline miss, a fetch failure, an integrity
/// mismatch, the source's init failure); a tarball whose bytes changed in the
/// cache or that the reader refuses ([`fuz_package::PackageError`]'s
/// `CacheTampered` and `Extract`); and [`FuziError::BundleUnmodeled`] with
/// every problem of every bundle.
pub async fn read_bundles<S>(
    resolution: &mut NpmResolution,
    tree: &NpmPlacedTree,
    cache: &NpmCache,
    source: Option<&S>,
) -> Result<(), FuziError>
where
    S: TarballSource,
    FuziError: From<S::InitError>,
{
    let mut plan = InstallPlan::default();
    let mut unread = Vec::new();
    for (id, instance) in &resolution.instances {
        let extra = &instance.manifest.extra;
        if !bundle_unread(extra) {
            continue;
        }
        let integrity = extra.integrity.content_hash().clone();
        let label = tree
            .copies
            .iter()
            .find(|copy| copy.instance == *id)
            .map_or_else(
                || InstallPath::new(id.to_string()),
                |copy| copy.path.clone(),
            );
        plan.fetch_set.insert(
            integrity.clone(),
            FetchInfo {
                resolved: extra.resolved.clone(),
            },
        );
        plan.placements.push(PackagePlacement {
            path: label.clone(),
            version: Some(id.version.to_string()),
            integrity: integrity.clone(),
            bins: BTreeMap::new(),
        });
        unread.push((id.clone(), integrity, label));
    }
    if unread.is_empty() {
        return Ok(());
    }
    run_fetch_phase(&plan, cache, source, DEFAULT_FETCH_CONCURRENCY).await?;

    let mut problems = Vec::new();
    for (id, integrity, label) in unread {
        let manifests = read_cached(cache, &integrity, label.as_str()).await?;
        let Some(instance) = resolution.instances.get_mut(&id) else {
            continue;
        };
        match bundle_children(&id.to_string(), &instance.manifest.extra, &manifests) {
            Ok(children) => {
                Arc::make_mut(&mut instance.manifest).extra.bundled_children = Some(children);
            }
            Err(found) => problems.extend(found),
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(FuziError::BundleUnmodeled { problems })
    }
}

/// [`read_cached_vendored_manifests`] on the blocking pool.
async fn read_cached(
    cache: &NpmCache,
    integrity: &ContentHash,
    label: &str,
) -> Result<BTreeMap<String, Vec<u8>>, FuziError> {
    let cache = cache.clone();
    let integrity = integrity.clone();
    let label = label.to_string();
    tokio::task::spawn_blocking(move || read_cached_vendored_manifests(&cache, &integrity, &label))
        .await
        .map_err(|e| fuz_package::PackageError::Io {
            what: "read a bundle on the blocking pool",
            source: std::io::Error::other(e.to_string()),
        })?
        .map_err(FuziError::from)
}

/// One edge inside a bundle: its class and the folder it lands on, or
/// `None` when the bundle does not carry the name.
struct BundleEdge {
    name: String,
    class: DepClass,
    target: Option<String>,
}

/// The children `package`'s bundle keeps, from the `manifests` its tarball
/// carries by folder (the module doc), or every problem found.
fn bundle_children(
    package: &str,
    extra: &NpmExtra,
    manifests: &BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, BundledChild>, Vec<BundleProblem>> {
    let problem = |path: Option<&str>, problem: BundleProblemKind| BundleProblem {
        package: package.to_string(),
        path: path.map(str::to_string),
        problem,
    };
    let carried: BTreeSet<&str> = manifests.keys().map(String::as_str).collect();
    let mut problems = Vec::new();

    // The package's own edges: a bundled name must land in the bundle; an
    // unbundled one must not find a carried copy first.
    let mut keep: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<String> = Vec::new();
    for edge in edges_of(
        &extra.declared,
        extra.peer_dependencies_meta.as_ref(),
        "",
        &carried,
    ) {
        let bundled = extra.bundled.contains(&edge.name);
        match (&edge.target, bundled) {
            (Some(target), true) => reach(&edge, target, &mut keep, &mut queue),
            (None, true) => problems.push(problem(
                None,
                BundleProblemKind::NotCarried { name: edge.name },
            )),
            (Some(target), false) => {
                problems.push(problem(Some(target), BundleProblemKind::CarriesUnbundled));
            }
            (None, false) => {}
        }
    }

    // The children's edges, breadth first from what the package reaches.
    let mut children = BTreeMap::new();
    while let Some(key) = queue.pop() {
        let Some(bytes) = manifests.get(&key) else {
            continue;
        };
        let child = match read_child(&key, bytes) {
            Ok(child) => child,
            Err(kind) => {
                problems.push(problem(Some(&key), kind));
                continue;
            }
        };
        for edge in edges_of(
            &child.maps,
            child.peer_dependencies_meta.as_ref(),
            &key,
            &carried,
        ) {
            match &edge.target {
                Some(target) => reach(&edge, target, &mut keep, &mut queue),
                None => problems.push(problem(
                    Some(&key),
                    BundleProblemKind::OutsideBundle {
                        spec: spec_of(&child.maps, &edge.name),
                        name: edge.name,
                    },
                )),
            }
        }
        children.insert(key, child);
    }
    for key in children.keys() {
        if let Err(refusal) = validate_nm_key(&InstallPath::new(key.clone())) {
            problems.push(problem(
                Some(key),
                BundleProblemKind::BadPath {
                    detail: RefuseReason::from(refusal).why(),
                },
            ));
        }
    }
    if problems.is_empty() {
        Ok(children)
    } else {
        // By folder, the package's own first: the walk's order is a stack's.
        problems.sort_by(|a, b| a.path.cmp(&b.path));
        Err(problems)
    }
}

/// Follow `edge` to `target`: an optional peer keeps nothing (npm writes
/// a folder only optional peers reach `extraneous`, and its next run
/// prunes it).
fn reach(edge: &BundleEdge, target: &str, keep: &mut BTreeSet<String>, queue: &mut Vec<String>) {
    if edge.class != DepClass::OptionalPeer && keep.insert(target.to_string()) {
        queue.push(target.to_string());
    }
}

/// A requirer's edges as arborist loads them (peers, then `dependencies`,
/// then `optionalDependencies`, a later map's edge replacing an earlier
/// one's), each resolved by Node's walk inside the bundle from `from`
/// (`""` for the bundling package itself).
fn edges_of(
    maps: &DependencyMaps,
    peer_meta: Option<&Value>,
    from: &str,
    carried: &BTreeSet<&str>,
) -> Vec<BundleEdge> {
    declared_edges(maps, peer_meta, &[])
        .into_iter()
        .map(|dependency| {
            let (name, class) = match dependency {
                Dependency::Edge { name, class, .. } => (name.as_str().to_string(), class),
                Dependency::BadName { raw, class, .. } => (raw, class),
            };
            let target = walk_inside(carried, from, &name);
            BundleEdge {
                name,
                class,
                target,
            }
        })
        .collect()
}

/// Node's walk for `name` from the folder `from` (`""` for the package),
/// up to the package's own `node_modules`: the first carried
/// `<folder>/node_modules/<name>`.
fn walk_inside(carried: &BTreeSet<&str>, from: &str, name: &str) -> Option<String> {
    let mut folder = from;
    loop {
        let candidate = if folder.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{folder}/node_modules/{name}")
        };
        if carried.contains(candidate.as_str()) {
            return Some(candidate);
        }
        if folder.is_empty() {
            return None;
        }
        folder = folder.rfind("/node_modules/").map_or("", |i| &folder[..i]);
    }
}

/// The spec a requirer declares for `name`, from its last map: the one
/// arborist's edge takes.
fn spec_of(maps: &DependencyMaps, name: &str) -> String {
    [
        &maps.optional_dependencies,
        &maps.dependencies,
        &maps.peer_dependencies,
    ]
    .into_iter()
    .find_map(|map| map.get(name))
    .cloned()
    .unwrap_or_default()
}

/// The folder's own name: what follows its last `node_modules/`.
fn folder_name(key: &str) -> &str {
    key.rfind("node_modules/")
        .map_or(key, |i| &key[i + "node_modules/".len()..])
}

/// One carried folder's `package.json`, as npm's loader normalizes it (the
/// module doc). `Err` is what fuzi does not read or model.
fn read_child(key: &str, bytes: &[u8]) -> Result<BundledChild, BundleProblemKind> {
    let manifest = |detail: &str| BundleProblemKind::Manifest {
        detail: detail.to_string(),
    };
    let unmodeled = |field: &str| BundleProblemKind::UnmodeledField {
        field: field.to_string(),
    };
    let text = std::str::from_utf8(bytes).map_err(|_| manifest("is not UTF-8"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let parsed: Json =
        serde_json::from_str(text).map_err(|e| manifest(&format!("is not valid JSON: {e}")))?;
    let JsValue::Object(pkg) = JsValue::from_json(&parsed) else {
        return Err(manifest("is not a JSON object"));
    };
    let raw: Value =
        serde_json::from_str(text).map_err(|e| manifest(&format!("is not valid JSON: {e}")))?;
    let truthy = |key: &str| pkg.get(key).is_some_and(JsValue::truthy);
    let meta = |key: &str| pkg.get(key).and_then(|v| meta_field(key, v));

    // `bundledDependencies` → `bundleDependencies`; a non-empty result bundles.
    let bundles = match pkg
        .get("bundleDependencies")
        .or_else(|| pkg.get("bundledDependencies"))
    {
        Some(JsValue::Array(items)) => !items.is_empty(),
        Some(JsValue::Bool(true)) => pkg
            .get("dependencies")
            .and_then(JsValue::as_object)
            .is_some_and(|d| !d.is_empty()),
        Some(JsValue::Object(names)) => !names.is_empty(),
        _ => false,
    };
    if bundles {
        return Err(unmodeled("bundleDependencies"));
    }
    let dir_bin = pkg
        .get("directories")
        .and_then(JsValue::as_object)
        .and_then(|d| d.get("bin"))
        .is_some_and(JsValue::truthy);
    if dir_bin && !truthy("bin") {
        return Err(unmodeled("directories.bin"));
    }
    for field in ["acceptDependencies", "workspaces"] {
        if meta(field).is_some() {
            return Err(unmodeled(field));
        }
    }

    let version = match meta("version") {
        Some(JsValue::String(version)) => {
            NpmLock::parse_version(&version)
                .map_err(|reason| manifest(&format!("has version \"{version}\": {reason}")))?;
            version
        }
        Some(_) => return Err(manifest("has a version that is not a string")),
        None => return Err(manifest("has no version")),
    };
    let package_name = match pkg.get("name").filter(|n| n.truthy()) {
        None => None,
        Some(JsValue::String(name)) => Some(name.clone()),
        Some(_) => return Err(manifest("has a name that is not a string")),
    };
    let name = package_name.clone().filter(|name| name != folder_name(key));

    let map = |field: &str| -> Result<BTreeMap<String, String>, BundleProblemKind> {
        match pkg.get(field) {
            None => Ok(BTreeMap::new()),
            Some(value) if !value.truthy() => Ok(BTreeMap::new()),
            Some(JsValue::Object(specs)) => specs
                .entries()
                .into_iter()
                .map(|(dep, spec)| match spec {
                    JsValue::String(spec) => Ok((dep.to_string(), spec.clone())),
                    _ => Err(manifest(&format!(
                        "has a {field} spec that is not a string"
                    ))),
                })
                .collect(),
            Some(_) => Err(manifest(&format!("has a {field} that is not an object"))),
        }
    };
    let optional = map("optionalDependencies")?;
    let mut dependencies = map("dependencies")?;
    // `optionalDedupe`.
    dependencies.retain(|dep, _| !optional.contains_key(dep));
    let maps = DependencyMaps {
        dependencies,
        optional_dependencies: optional,
        peer_dependencies: map("peerDependencies")?,
        dev_dependencies: BTreeMap::new(),
    };

    let tokens = |field: &str| -> Result<Vec<Option<String>>, BundleProblemKind> {
        match meta(field) {
            None => Ok(Vec::new()),
            Some(JsValue::String(token)) => Ok(vec![Some(token)]),
            Some(JsValue::Array(items)) => items
                .iter()
                .map(|item| match item {
                    JsValue::String(token) => Ok(Some(token.clone())),
                    JsValue::Null if field == "libc" => Ok(None),
                    _ => Err(manifest(&format!(
                        "has a {field} token that is not a string"
                    ))),
                })
                .collect(),
            Some(_) => Err(manifest(&format!("has a {field} that is not a list"))),
        }
    };
    let strings = |field: &str| -> Result<Vec<String>, BundleProblemKind> {
        Ok(tokens(field)?.into_iter().flatten().collect())
    };

    let mut bin = BTreeMap::new();
    if truthy("bin") {
        let bins = root_bins(
            package_name.as_deref(),
            pkg.get("bin").map(to_json).as_ref(),
        )
        .map_err(|detail| manifest(&format!("has a bin npm refuses: {detail}")))?;
        for (command, target) in bins {
            parse_bin_pair(&command, &target)
                .map_err(|detail| manifest(&format!("has a bin fuzi refuses: {detail}")))?;
            bin.insert(command, target);
        }
    }

    let deprecated = match meta("deprecated") {
        None => None,
        Some(JsValue::String(message)) => Some(Deprecation::Message(message)),
        Some(JsValue::Bool(true)) => Some(Deprecation::Flag),
        Some(_) => return Err(manifest("has a deprecated that is not a string or true")),
    };
    let install_script = match pkg.get("scripts") {
        Some(JsValue::Object(scripts)) => {
            ["install", "preinstall", "postinstall"].iter().any(|s| {
                scripts
                    .get(s)
                    .and_then(JsValue::as_str)
                    .is_some_and(|s| !s.is_empty())
            })
        }
        _ => false,
    };

    Ok(BundledChild {
        version,
        name,
        license: kept_raw(raw.get("license")),
        funding: kept_raw(raw.get("funding")),
        peer_dependencies_meta: kept_raw(raw.get("peerDependenciesMeta")),
        engines: kept_raw(raw.get("engines")),
        maps,
        os: strings("os")?,
        cpu: strings("cpu")?,
        libc: tokens("libc")?,
        bin,
        deprecated,
        has_install_script: truthy("hasInstallScript") || install_script,
    })
}

/// The dependency-reason flags npm gives each of `extra`'s bundled
/// children under a copy whose own flags are `bundler`.
///
/// npm's
/// `calc-dep-flags` over the bundle's edges (none leaves it), each child
/// starting with every flag set and losing one along an edge that does not
/// carry it.
#[must_use]
pub fn bundled_flags(extra: &NpmExtra, bundler: CopyFlags) -> BTreeMap<String, CopyFlags> {
    let all = CopyFlags {
        dev: true,
        optional: true,
        dev_optional: true,
        peer: true,
        extraneous: true,
    };
    let none = BTreeMap::new();
    let children = extra.bundled_children.as_ref().unwrap_or(&none);
    let carried: BTreeSet<&str> = children.keys().map(String::as_str).collect();
    let mut flags: BTreeMap<String, CopyFlags> =
        children.keys().map(|key| (key.clone(), all)).collect();
    let edges = |from: &str| -> Vec<BundleEdge> {
        if from.is_empty() {
            edges_of(
                &extra.declared,
                extra.peer_dependencies_meta.as_ref(),
                "",
                &carried,
            )
            .into_iter()
            .filter(|edge| extra.bundled.contains(&edge.name))
            .collect()
        } else {
            children.get(from).map_or_else(Vec::new, |child| {
                edges_of(
                    &child.maps,
                    child.peer_dependencies_meta.as_ref(),
                    from,
                    &carried,
                )
            })
        }
    };
    let mut queue = vec![String::new()];
    while let Some(from) = queue.pop() {
        let node = if from.is_empty() {
            bundler
        } else {
            flags[&from]
        };
        for edge in edges(&from) {
            let Some(target) = edge.target else {
                continue;
            };
            let peer = matches!(edge.class, DepClass::Peer | DepClass::OptionalPeer);
            let optional = matches!(edge.class, DepClass::Optional | DepClass::OptionalPeer);
            let Some(to) = flags.get_mut(&target) else {
                continue;
            };
            let before = *to;
            if to.extraneous && !node.extraneous && !(peer && optional) {
                to.extraneous = false;
            }
            if to.dev && !node.dev {
                to.dev = false;
            }
            if to.optional && !node.optional && !optional {
                to.optional = false;
            }
            if to.dev_optional && !node.dev_optional && !node.dev && !node.optional && !optional {
                to.dev_optional = false;
            }
            if to.peer && !node.peer && !peer {
                to.peer = false;
            }
            if *to != before {
                queue.push(target);
            }
        }
    }
    for to in flags.values_mut() {
        if to.dev_optional && (to.dev || to.optional) {
            to.dev_optional = false;
        }
    }
    flags
}
