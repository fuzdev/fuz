//! `package-lock.json` (v3) projected from a settled graph, its placed
//! tree, and the root `package.json`: the file npm itself writes for that
//! tree, byte for byte where npm's input is the same (npm 12's
//! `Shrinkwrap.commit` and `toString`).
//!
//! The graph decides it whole: `fuzi.lock` (through `derive_graph` and
//! `place`) and `package.json` alone determine the bytes, so re-projecting
//! from a re-read lock writes the same file, and the digest `fuzi.lock`
//! records ([`record_package_lock`]) detects a hand or npm edit.
//!
//! - **Top level**: `name` (`package.json`'s, else the project folder's
//!   name), `version` when `package.json` has one, `lockfileVersion: 3`,
//!   `requires: true` (always: npm's starting data, never cleared in v3), and
//!   `packages`.
//! - **The root entry** (`""`) is `package.json` normalized as npm reads it
//!   (`@npmcli/package-json`'s steps, then `metaFieldFromPkg`): `name`,
//!   `version`, the dependency maps (`optionalDedupe` applied), `devDependencies`,
//!   `peerDependenciesMeta`, `acceptDependencies`, `license` (an object's
//!   `type`), `funding` (a string becomes `{url}`), `engines`,
//!   `os` / `cpu` / `libc`, `bin` (normalized, `root_bins`), `deprecated`,
//!   and `hasInstallScript` from an install script; each written only when
//!   JS-truthy and, for an object or array, not empty (`devDependencies`
//!   whenever truthy). `bin` is read in the document's order, which decides
//!   what two keys normalizing to one command leave. A root that bundles
//!   dependencies, or whose `bin` npm would read from `directories.bin`, is
//!   refused (`unmodeled_field`): npm marks bundled children and globs the
//!   folder, and neither is modeled.
//! - **Every placed copy** (every platform's: the projection, like npm's
//!   lock, is platform-agnostic), keyed by its path: `version`, `resolved`,
//!   `integrity`, the dependency-reason flags (`copy_flags`; `extraneous`
//!   alone when set, `devOptional` only without `dev` and `optional`),
//!   `os` / `cpu` / `libc` as declared, `bin`, `engines`, `deprecated`,
//!   `hasInstallScript`, and the dependency maps as declared (an optional
//!   dependency only in `optionalDependencies`, `peerDependenciesMeta`
//!   whole, never `devDependencies`). No `license` or `funding` (inert, and
//!   `license` a per-version fetch). `name` only where the folder differs
//!   from the package, which a registry pick never does.
//! - **A package that bundles dependencies** writes `bundleDependencies` (in
//!   declared order) and an entry per child its tarball carries
//!   (`read_bundles`), at the child's path under the copy, as npm writes a
//!   package loaded from a tarball (`metaFromNode`): `name` where the
//!   folder differs, `version`, `inBundle`, the flags of npm's walk inside
//!   the bundle (`bundled_flags`), `license` (an object's `type`), `funding`
//!   (a string becomes `{url}`), the platform axes, `engines`, `deprecated`,
//!   `hasInstallScript`, the maps, and `bin`; never `resolved` or
//!   `integrity`. One whose children were never read refuses
//!   ([`RefuseReason::BundledUnsupported`], every copy listed), and a copy
//!   placed inside a bundle's `node_modules/` is
//!   [`FuziError::BundleUnmodeled`].
//! - **The bytes**: `json-stringify-nice` order with npm's preferred keys
//!   (`js_json`), indented and line-ended as `package.json` is
//!   (`json-parse-even-better-errors`' detection: the whitespace after the
//!   first line break; two spaces and `\n` when there is none), one
//!   trailing line ending.
//!
//! A bare-string `os` / `cpu` / `libc` (`"os": "linux"`) is written as a
//! one-element array: both lock readers keep the axis as a list, and npm
//! keeps an existing lock entry's as written, so only a fresh npm lock
//! differs.

use std::path::Path;

use fuz_crypto::ContentHash;
use fuz_package::{CopyFlags, Json, copy_flags};

use crate::FuziError;
use crate::bin_normalize::root_bins;
use crate::classify::{Refusal, RefuseReason};
use crate::error::Unmodeled;
use crate::js_json::{JsObject, JsValue, stringify_nice};
use crate::registry::Deprecation;

use super::bundle::{BundleProblem, BundleProblemKind, bundle_unread, bundled_flags};
use super::fuzi_lock::{BundledChild, FuziLock, PACKAGE_LOCK_PROJECTION};
use super::metadata::NpmExtra;
use super::{NpmPlacedTree, NpmResolution};

/// npm's preferred keys (`shrinkwrap.js`'s `swKeyOrder`), first in every
/// object they appear in, in this order.
const PREFERRED_KEYS: &[&str] = &[
    "name",
    "version",
    "lockfileVersion",
    "resolved",
    "integrity",
    "requires",
    "packages",
    "dependencies",
];

/// The `package.json` fields `metaFieldFromPkg` copies into the root entry
/// (`pkgMetaKeys`, less `_integrity`, which normalization removes).
const ROOT_META_KEYS: &[&str] = &[
    "version",
    "dependencies",
    "peerDependencies",
    "peerDependenciesMeta",
    "optionalDependencies",
    "bundleDependencies",
    "acceptDependencies",
    "funding",
    "engines",
    "os",
    "cpu",
    "libc",
    "license",
    "bin",
    "deprecated",
    "workspaces",
];

/// The scripts that make `hasInstallScript`.
const INSTALL_SCRIPTS: &[&str] = &["install", "preinstall", "postinstall"];

/// The `package-lock.json` (v3) bytes `resolution`, placed as `tree`,
/// projects to (the module doc).
///
/// `package_json` is the root `package.json` as read; `folder_name` the
/// project folder's name as npm reads it ([`name_from_folder`]), the
/// lock's `name` when `package.json` has none.
///
/// # Errors
///
/// - [`FuziError::Lockfile`] when `package.json` is not UTF-8 JSON, not an
///   object, or has an array `bin` with an element that isn't a string
///   (where npm reads the whole `package.json` as `{}` without a word, and
///   would write a lock that declares nothing);
/// - [`FuziError::UnmodeledField`] when the root bundles dependencies or
///   takes its `bin` from `directories.bin`;
/// - [`FuziError::Refused`] listing every copy of a package that bundles
///   dependencies whose children were never read (`read_bundles`);
/// - [`FuziError::BundleUnmodeled`] for every copy placed inside a bundling
///   copy's `node_modules/`.
pub fn project_package_lock(
    resolution: &NpmResolution,
    tree: &NpmPlacedTree,
    package_json: &[u8],
    folder_name: &str,
) -> Result<Vec<u8>, FuziError> {
    let invalid = |message: String| FuziError::Lockfile { message };
    let text = std::str::from_utf8(package_json)
        .map_err(|e| invalid(format!("package.json is not UTF-8: {e}")))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let parsed: Json = serde_json::from_str(text)
        .map_err(|e| invalid(format!("package.json is not valid JSON: {e}")))?;
    let JsValue::Object(manifest) = JsValue::from_json(&parsed) else {
        return Err(invalid("package.json is not a JSON object".to_string()));
    };
    let (indent, eol) = formatting(text);

    let bundling: Vec<Refusal> = tree
        .copies
        .iter()
        .filter(|copy| {
            resolution
                .instances
                .get(&copy.instance)
                .is_some_and(|instance| bundle_unread(&instance.manifest.extra))
        })
        .map(|copy| Refusal {
            path: copy.path.clone(),
            reason: RefuseReason::BundledUnsupported,
        })
        .collect();
    if !bundling.is_empty() {
        return Err(FuziError::Refused { refusals: bundling });
    }
    let inside = placed_inside_bundles(resolution, tree);
    if !inside.is_empty() {
        return Err(FuziError::BundleUnmodeled { problems: inside });
    }

    let root = root_entry(&manifest)?;
    let mut packages = JsObject::default();
    if !root.is_empty() {
        packages.set("", JsValue::Object(root));
    }
    let flags = copy_flags(resolution, tree);
    for copy in &tree.copies {
        let Some(instance) = resolution.instances.get(&copy.instance) else {
            continue;
        };
        let manifest = &instance.manifest;
        let mut entry = JsObject::default();
        if copy.path.package_portion() != copy.instance.name.as_str() {
            entry.set("name", JsValue::string(copy.instance.name.as_str()));
        }
        entry.set(
            "version",
            JsValue::string(copy.instance.version.to_string()),
        );
        package_fields(&mut entry, &manifest.extra);
        if let Some(flags) = flags.get(&copy.path) {
            flag_fields(&mut entry, *flags);
        }
        if !manifest.bins.is_empty() {
            let mut bin = JsObject::default();
            for (command, target) in &manifest.bins {
                bin.set(command.as_str(), JsValue::string(target.as_str()));
            }
            entry.set("bin", JsValue::Object(bin));
        }
        packages.set(copy.path.as_str(), JsValue::Object(entry));
        let extra = &manifest.extra;
        if let Some(children) = extra.bundled_children.as_ref().filter(|c| !c.is_empty()) {
            let bundler = flags.get(&copy.path).copied().unwrap_or(NO_FLAGS);
            let child_flags = bundled_flags(extra, bundler);
            for (key, child) in children {
                let mut entry = child_entry(child);
                if let Some(flags) = child_flags.get(key) {
                    flag_fields(&mut entry, *flags);
                }
                packages.set(
                    format!("{}/{key}", copy.path.as_str()),
                    JsValue::Object(entry),
                );
            }
        }
    }

    let mut top = JsObject::default();
    let name = manifest
        .get("name")
        .filter(|name| name.truthy())
        .cloned()
        .unwrap_or_else(|| JsValue::string(folder_name));
    top.set("name", name);
    if let Some(version) = manifest.get("version").filter(|v| v.truthy()) {
        top.set("version", version.clone());
    }
    top.set("lockfileVersion", JsValue::Number(3.into()));
    top.set("requires", JsValue::Bool(true));
    top.set("packages", JsValue::Object(packages));
    Ok(stringify_nice(&JsValue::Object(top), PREFERRED_KEYS, &indent, &eol).into_bytes())
}

/// Record `bytes` as the `package-lock.json` written beside `lock`: its
/// blake3 under `projections.package_lock_blake3`.
pub fn record_package_lock(lock: &mut FuziLock, bytes: &[u8]) {
    lock.projections.insert(
        PACKAGE_LOCK_PROJECTION.to_string(),
        ContentHash::blake3(bytes).to_hex(),
    );
}

/// The name npm gives a project from its folder
/// (`@npmcli/name-from-folder`): the folder's name, or `@scope/name` when
/// its parent's name starts with `@`.
#[must_use]
pub fn name_from_folder(dir: &Path) -> String {
    let base = dir
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    match dir.parent().and_then(Path::file_name) {
        Some(parent) if parent.to_string_lossy().starts_with('@') => {
            format!("{}/{base}", parent.to_string_lossy())
        }
        _ => base,
    }
}

/// `package.json` normalized as npm reads the root (the module doc).
fn root_entry(manifest: &JsObject<JsValue>) -> Result<JsObject<JsValue>, FuziError> {
    let mut pkg = manifest.clone();
    let truthy = |pkg: &JsObject<JsValue>, key: &str| pkg.get(key).is_some_and(JsValue::truthy);

    // `binDir`: a `directories.bin` with no `bin` is globbed from disk.
    let dir_bin = pkg
        .get("directories")
        .and_then(JsValue::as_object)
        .and_then(|d| d.get("bin"))
        .is_some_and(JsValue::truthy);
    if dir_bin && !truthy(&pkg, "bin") {
        return Err(FuziError::UnmodeledField {
            fields: vec![Unmodeled::DirectoriesBin],
        });
    }

    // `bundledDependencies` → `bundleDependencies`, then its shapes.
    let misspelled = pkg
        .get("bundledDependencies")
        .filter(|_| pkg.get("bundleDependencies").is_none())
        .cloned();
    let bundle_field = misspelled.map_or("bundleDependencies", |misspelled| {
        pkg.set("bundleDependencies", misspelled);
        "bundledDependencies"
    });
    pkg.delete("bundledDependencies");
    match pkg.get("bundleDependencies").cloned() {
        Some(JsValue::Bool(false)) => pkg.set("bundleDependencies", JsValue::Array(Vec::new())),
        Some(JsValue::Bool(true)) => {
            let names = pkg
                .get("dependencies")
                .and_then(JsValue::as_object)
                .map_or_else(Vec::new, JsObject::keys);
            pkg.set(
                "bundleDependencies",
                JsValue::Array(names.into_iter().map(JsValue::String).collect()),
            );
        }
        Some(JsValue::Object(names)) => pkg.set(
            "bundleDependencies",
            JsValue::Array(names.keys().into_iter().map(JsValue::String).collect()),
        ),
        Some(JsValue::Array(_)) | None => {}
        Some(_) => pkg.delete("bundleDependencies"),
    }
    if let Some(JsValue::Array(names)) = pkg.get("bundleDependencies")
        && !names.is_empty()
    {
        return Err(FuziError::UnmodeledField {
            fields: vec![Unmodeled::Field(bundle_field.to_string())],
        });
    }

    // `optionalDedupe`.
    if truthy(&pkg, "dependencies")
        && let Some(optional) = pkg.get("optionalDependencies").cloned()
        && optional.is_object_like()
        && let Some(JsValue::Object(mut dependencies)) = pkg.get("dependencies").cloned()
    {
        let names = match &optional {
            JsValue::Object(names) => names.keys(),
            JsValue::Array(items) => (0..items.len()).map(|i| i.to_string()).collect(),
            _ => Vec::new(),
        };
        for name in names {
            dependencies.delete(&name);
        }
        if dependencies.is_empty() {
            pkg.delete("dependencies");
        } else {
            pkg.set("dependencies", JsValue::Object(dependencies));
        }
    }

    // `scripts`: only string scripts count.
    let install_script = match pkg.get("scripts") {
        Some(JsValue::Object(scripts)) => INSTALL_SCRIPTS.iter().any(|s| {
            scripts
                .get(s)
                .and_then(JsValue::as_str)
                .is_some_and(|s| !s.is_empty())
        }),
        _ => false,
    };

    // `funding`: a string is `{url}`.
    if let Some(JsValue::String(url)) = pkg.get("funding").cloned()
        && !url.is_empty()
    {
        let mut funding = JsObject::default();
        funding.set("url", JsValue::String(url));
        pkg.set("funding", JsValue::Object(funding));
    }

    // `bin`.
    if truthy(&pkg, "bin") {
        let name = pkg.get("name").and_then(JsValue::as_str);
        let bin = pkg.get("bin").map(to_json);
        let bins = root_bins(name, bin.as_ref()).map_err(|detail| FuziError::Lockfile {
            message: format!("package.json \"bin\" is invalid: {detail}"),
        })?;
        if bins.is_empty() {
            pkg.delete("bin");
        } else {
            let mut object = JsObject::default();
            for (command, target) in bins {
                object.set(command, JsValue::String(target));
            }
            pkg.set("bin", JsValue::Object(object));
        }
    }

    let mut entry = JsObject::default();
    for key in ROOT_META_KEYS {
        if let Some(value) = pkg.get(key).and_then(|v| meta_field(key, v)) {
            entry.set(*key, value);
        }
    }
    if truthy(&pkg, "hasInstallScript") || install_script {
        entry.set("hasInstallScript", JsValue::Bool(true));
    }
    if let Some(name) = pkg.get("name").filter(|n| n.truthy()) {
        entry.set("name", name.clone());
    }
    if let Some(dev) = pkg.get("devDependencies").filter(|d| d.truthy()) {
        entry.set("devDependencies", dev.clone());
    }
    Ok(entry)
}

/// `metaFieldFromPkg`: a JS-truthy value, an object or array only when not
/// empty, a `license` object read down to a truthy `type`.
pub(super) fn meta_field(key: &str, value: &JsValue) -> Option<JsValue> {
    if !value.truthy() {
        return None;
    }
    if key == "license"
        && let Some(kind) = value
            .as_object()
            .and_then(|o| o.get("type"))
            .filter(|t| t.truthy())
    {
        return Some(kind.clone());
    }
    match value {
        JsValue::Object(object) if object.is_empty() => None,
        JsValue::Array(items) if items.is_empty() => None,
        _ => Some(value.clone()),
    }
}

/// A value back to a [`Json`], members in the order `JSON.parse` left
/// them, for the `bin` normalizer: which of two keys normalizing to one
/// command wins depends on it.
pub(super) fn to_json(value: &JsValue) -> Json {
    match value {
        JsValue::Null => Json::Null,
        JsValue::Bool(b) => Json::Bool(*b),
        JsValue::Number(n) => Json::Number(n.clone()),
        JsValue::String(s) => Json::String(s.clone()),
        JsValue::Array(items) => Json::Array(items.iter().map(to_json).collect()),
        JsValue::Object(object) => Json::Object(
            object
                .entries()
                .into_iter()
                .map(|(k, v)| (k.to_string(), to_json(v)))
                .collect(),
        ),
    }
}

/// A copy's fields from its version's `NpmExtra` (the module doc).
fn package_fields(entry: &mut JsObject<JsValue>, extra: &NpmExtra) {
    entry.set("resolved", JsValue::string(&extra.resolved));
    entry.set("integrity", JsValue::string(extra.integrity.to_sri()));
    for (key, tokens) in [("os", &extra.os), ("cpu", &extra.cpu)] {
        if !tokens.is_empty() {
            entry.set(
                key,
                JsValue::Array(tokens.iter().map(JsValue::string).collect()),
            );
        }
    }
    if !extra.libc.is_empty() {
        entry.set(
            "libc",
            JsValue::Array(
                extra
                    .libc
                    .iter()
                    .map(|t| t.as_ref().map_or(JsValue::Null, JsValue::string))
                    .collect(),
            ),
        );
    }
    if let Some(engines) = &extra.engines {
        entry.set("engines", JsValue::from_value(engines));
    }
    match &extra.deprecated {
        None => {}
        Some(Deprecation::Flag) => entry.set("deprecated", JsValue::Bool(true)),
        Some(Deprecation::Message(message)) => entry.set("deprecated", JsValue::string(message)),
    }
    if extra.has_install_script {
        entry.set("hasInstallScript", JsValue::Bool(true));
    }
    if !extra.bundled.is_empty() {
        entry.set(
            "bundleDependencies",
            JsValue::Array(extra.bundled.iter().map(JsValue::string).collect()),
        );
    }
    write_maps(
        entry,
        &extra.declared,
        extra.peer_dependencies_meta.as_ref(),
    );
}

/// The declared maps (an optional dependency only in
/// `optionalDependencies`, never `devDependencies`) and
/// `peerDependenciesMeta` whole.
fn write_maps(
    entry: &mut JsObject<JsValue>,
    maps: &fuz_package::DependencyMaps,
    peer_meta: Option<&serde_json::Value>,
) {
    for (key, map) in [
        ("dependencies", &maps.dependencies),
        ("optionalDependencies", &maps.optional_dependencies),
        ("peerDependencies", &maps.peer_dependencies),
    ] {
        if !map.is_empty() {
            let mut object = JsObject::default();
            for (name, spec) in map {
                object.set(name.as_str(), JsValue::string(spec));
            }
            entry.set(key, JsValue::Object(object));
        }
    }
    if let Some(meta) = peer_meta {
        entry.set("peerDependenciesMeta", JsValue::from_value(meta));
    }
}

/// No dependency-reason flag: a copy `copy_flags` has none for.
const NO_FLAGS: CopyFlags = CopyFlags {
    dev: false,
    optional: false,
    dev_optional: false,
    peer: false,
    extraneous: false,
};

/// A bundled child's entry as npm's `metaFromNode` writes a node loaded
/// from a tarball: its `package.json` fields (`license` an object's `type`,
/// a string `funding` as `{url}`), `name` where it differs from its folder,
/// and `inBundle`; never `resolved` or `integrity`.
fn child_entry(child: &BundledChild) -> JsObject<JsValue> {
    let mut entry = JsObject::default();
    if let Some(name) = &child.name {
        entry.set("name", JsValue::string(name));
    }
    entry.set("version", JsValue::string(&child.version));
    entry.set("inBundle", JsValue::Bool(true));
    if let Some(license) = child
        .license
        .as_ref()
        .and_then(|license| meta_field("license", &JsValue::from_value(license)))
    {
        entry.set("license", license);
    }
    if let Some(funding) = &child.funding {
        let funding = match funding {
            serde_json::Value::String(url) => {
                let mut object = JsObject::default();
                object.set("url", JsValue::string(url));
                JsValue::Object(object)
            }
            other => JsValue::from_value(other),
        };
        entry.set("funding", funding);
    }
    for (key, tokens) in [("os", &child.os), ("cpu", &child.cpu)] {
        if !tokens.is_empty() {
            entry.set(
                key,
                JsValue::Array(tokens.iter().map(JsValue::string).collect()),
            );
        }
    }
    if !child.libc.is_empty() {
        entry.set(
            "libc",
            JsValue::Array(
                child
                    .libc
                    .iter()
                    .map(|t| t.as_ref().map_or(JsValue::Null, JsValue::string))
                    .collect(),
            ),
        );
    }
    if let Some(engines) = &child.engines {
        entry.set("engines", JsValue::from_value(engines));
    }
    match &child.deprecated {
        None => {}
        Some(Deprecation::Flag) => entry.set("deprecated", JsValue::Bool(true)),
        Some(Deprecation::Message(message)) => entry.set("deprecated", JsValue::string(message)),
    }
    if child.has_install_script {
        entry.set("hasInstallScript", JsValue::Bool(true));
    }
    write_maps(
        &mut entry,
        &child.maps,
        child.peer_dependencies_meta.as_ref(),
    );
    if !child.bin.is_empty() {
        let mut bin = JsObject::default();
        for (command, target) in &child.bin {
            bin.set(command.as_str(), JsValue::string(target));
        }
        entry.set("bin", JsValue::Object(bin));
    }
    entry
}

/// Every copy placed inside a bundling copy's `node_modules`, where its
/// bundle lives: Node's walk from it, and from the bundle, would meet the
/// other's packages, which neither placement nor the bundle's reading
/// models.
fn placed_inside_bundles(resolution: &NpmResolution, tree: &NpmPlacedTree) -> Vec<BundleProblem> {
    let mut problems = Vec::new();
    for bundler in &tree.copies {
        let Some(instance) = resolution.instances.get(&bundler.instance) else {
            continue;
        };
        if instance.manifest.extra.bundled.is_empty() {
            continue;
        }
        let prefix = format!("{}/node_modules/", bundler.path.as_str());
        for copy in &tree.copies {
            if copy.path.as_str().starts_with(&prefix) {
                problems.push(BundleProblem {
                    package: bundler.instance.to_string(),
                    path: Some(copy.path.as_str().to_string()),
                    problem: BundleProblemKind::PlacedInside {
                        copy: copy.instance.to_string(),
                    },
                });
            }
        }
    }
    problems
}

/// npm's flags as a lockfile writes them: `extraneous` alone, else `peer`,
/// `dev`, `optional`, and `devOptional` only without `dev` and `optional`.
fn flag_fields(entry: &mut JsObject<JsValue>, flags: CopyFlags) {
    if flags.extraneous {
        entry.set("extraneous", JsValue::Bool(true));
        return;
    }
    for (on, key) in [
        (flags.peer, "peer"),
        (flags.dev, "dev"),
        (flags.optional, "optional"),
        (
            flags.dev_optional && !flags.dev && !flags.optional,
            "devOptional",
        ),
    ] {
        if on {
            entry.set(key, JsValue::Bool(true));
        }
    }
}

/// JS's `\s`, as `json-parse-even-better-errors`' patterns read it.
const fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'
            ..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
                | '\u{feff}'
    )
}

/// The indent and line ending npm writes `package.json`'s lock with
/// (`json-parse-even-better-errors`, then `Shrinkwrap`'s defaults): text
/// that is exactly `{}` or `[]` (and line breaks) gives two spaces and its
/// line break or `\n`; otherwise the line breaks after the opening brace
/// and the whitespace after them, an empty indent reading as two spaces and
/// none as `\n`.
fn formatting(text: &str) -> (String, String) {
    const DEFAULT_INDENT: &str = "  ";
    const DEFAULT_EOL: &str = "\n";
    // `^(?:\{\}|\[\])((?:\r?\n)+)?$`
    if let Some(rest) = text.strip_prefix("{}").or_else(|| text.strip_prefix("[]")) {
        let breaks = line_breaks(rest);
        if breaks.len() == rest.len() {
            let eol = Some(breaks)
                .filter(|b| !b.is_empty())
                .unwrap_or(DEFAULT_EOL);
            return (DEFAULT_INDENT.to_string(), eol.to_string());
        }
    }
    // `^\s*[{[]((?:\r?\n)+)([\s\t]*)`
    let after_space = text.trim_start_matches(js_space);
    let opened = after_space
        .strip_prefix('{')
        .or_else(|| after_space.strip_prefix('['));
    let (newline, indent) = opened.map_or(("", ""), |rest| {
        let breaks = line_breaks(rest);
        if breaks.is_empty() {
            return ("", "");
        }
        let after = &rest[breaks.len()..];
        let indent_len = after.len() - after.trim_start_matches(js_space).len();
        (breaks, &after[..indent_len])
    });
    let indent = if indent.is_empty() {
        DEFAULT_INDENT
    } else {
        indent
    };
    let eol = if newline.is_empty() {
        DEFAULT_EOL
    } else {
        newline
    };
    (indent.to_string(), eol.to_string())
}

/// The longest prefix of `text` that is line breaks (`(?:\r?\n)+`).
fn line_breaks(text: &str) -> &str {
    let mut end = 0;
    let bytes = text.as_bytes();
    loop {
        if bytes.get(end) == Some(&b'\n') {
            end += 1;
        } else if bytes.get(end) == Some(&b'\r') && bytes.get(end + 1) == Some(&b'\n') {
            end += 2;
        } else {
            return &text[..end];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `json-parse-even-better-errors`' detection in npm 12.2.1, then
    /// `Shrinkwrap`'s defaults for an empty indent or line ending.
    #[test]
    fn the_indent_and_line_ending_are_npms() {
        for (text, indent, eol) in [
            ("{}", "  ", "\n"),
            ("{}\r\n", "  ", "\r\n"),
            ("{}\n\n", "  ", "\n\n"),
            ("{\"a\":1}", "  ", "\n"),
            ("{\n\"a\":1}", "  ", "\n"),
            ("  {\r\n\r\n    \"a\": 1}", "    ", "\r\n\r\n"),
            ("{\r\"a\":1}", "  ", "\n"),
            ("\n{\n\t\"a\": 1\n}", "\t", "\n"),
            ("{ \n  \"a\": 1}", "  ", "\n"),
        ] {
            assert_eq!(
                formatting(text),
                (indent.to_string(), eol.to_string()),
                "{text:?}"
            );
        }
    }

    /// `extraneous` alone; `devOptional` only without `dev` and `optional`.
    #[test]
    fn flags_are_written_as_npm_writes_them() {
        let written = |flags: CopyFlags| {
            let mut entry = JsObject::default();
            flag_fields(&mut entry, flags);
            entry.keys()
        };
        let none = CopyFlags {
            dev: false,
            optional: false,
            dev_optional: false,
            peer: false,
            extraneous: false,
        };
        assert_eq!(
            written(CopyFlags {
                extraneous: true,
                dev: true,
                peer: true,
                ..none
            }),
            ["extraneous"]
        );
        assert_eq!(
            written(CopyFlags {
                dev: true,
                dev_optional: true,
                peer: true,
                ..none
            }),
            ["peer", "dev"]
        );
        assert_eq!(
            written(CopyFlags {
                dev_optional: true,
                ..none
            }),
            ["devOptional"]
        );
        assert_eq!(
            written(CopyFlags {
                optional: true,
                dev_optional: true,
                ..none
            }),
            ["optional"]
        );
        assert!(written(none).is_empty());
    }
}
