//! The root project's `package.json` as the resolver reads it: its
//! dependency edges, and the fields fuzi does not model.
//!
//! The four dependency maps (with `peerDependenciesMeta`) become root
//! [`Dependency`](fuz_package::Dependency) values by the manifest rules
//! (`manifest`'s module: arborist's load order, names first, specs
//! classified). A bad name, a tag, a non-registry spec, or an invalid range
//! is passed through as its edge variant: the core refuses each at the
//! root, in every class. What the reader refuses itself is what the core
//! can't see: a `package.json` that declares a field changing how npm
//! resolves ([`UNMODELED_FIELDS`]: `overrides`, `workspaces`, and npm 12's
//! `packageExtensions` and `patchedDependencies`), a root
//! `.npm-extension.mjs` or `.npm-extension.cjs` that npm 12 runs to
//! rewrite manifests ([`EXTENSION_FILES`]), each
//! [`FuziError::UnmodeledField`], and a dependency field that is not an
//! object.

use std::path::Path;

use serde_json::{Map, Value};

use fuz_package::PackageError;

use crate::FuziError;
use crate::error::{ProjectFile, Unmodeled, read_project_file};

use super::manifest::{NpmDependency, edges, load_order, meta_marks_optional, value_specs};

/// The `package.json` fields fuzi does not model; one present refuses the
/// resolve.
pub const UNMODELED_FIELDS: &[&str] = &[
    "overrides",
    "workspaces",
    "packageExtensions",
    "patchedDependencies",
];

/// The root files npm 12 imports to rewrite manifests as it resolves
/// (`.npm-extension`'s `transformManifest`); one present refuses the
/// resolve. An `extension-file` set in npm's config is not read.
pub const EXTENSION_FILES: &[&str] = &[".npm-extension.mjs", ".npm-extension.cjs"];

/// The dependency maps a root manifest declares, in arborist's load order.
const DEPENDENCY_FIELDS: &[&str] = &[
    "peerDependencies",
    "dependencies",
    "optionalDependencies",
    "devDependencies",
];

/// Read `<dir>/package.json` as JSON, with the drift guard's kinds: absent
/// is [`FuziError::MissingInput`], unreadable [`PackageError::Io`],
/// not JSON (or not an object) [`FuziError::Lockfile`].
///
/// A leading byte order mark is skipped, as npm skips it.
///
/// # Errors
///
/// As above.
pub fn read_root_manifest(dir: &Path) -> Result<Value, FuziError> {
    let text = read_project_file(dir, ProjectFile::Manifest)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let manifest: Value = serde_json::from_str(text).map_err(|e| FuziError::Lockfile {
        message: format!("package.json is not valid JSON: {e}"),
    })?;
    if !manifest.is_object() {
        return Err(FuziError::Lockfile {
            message: "package.json is not a JSON object".to_string(),
        });
    }
    Ok(manifest)
}

/// The [`EXTENSION_FILES`] present in `dir`, as npm finds them: a file
/// that can be opened, a symlink followed (a dangling one is absent, as
/// npm reads it).
///
/// # Errors
///
/// [`PackageError::Io`] when whether one
/// exists can't be told.
pub fn root_extension_files(dir: &Path) -> Result<Vec<Unmodeled>, FuziError> {
    let mut found = Vec::new();
    for file in EXTENSION_FILES {
        let present = dir
            .join(file)
            .try_exists()
            .map_err(|source| PackageError::Io {
                what: "check for .npm-extension files",
                source,
            })?;
        if present {
            found.push(Unmodeled::ExtensionFile(file));
        }
    }
    Ok(found)
}

/// The root's dependency edges (module doc).
///
/// # Errors
///
/// [`FuziError::UnmodeledField`] naming every unmodeled field present;
/// [`FuziError::Lockfile`] for a dependency field that is neither an object
/// nor `null`.
pub fn root_dependencies(manifest: &Value) -> Result<Vec<NpmDependency>, FuziError> {
    let fields: Vec<Unmodeled> = UNMODELED_FIELDS
        .iter()
        .filter(|field| manifest.get(**field).is_some())
        .map(|field| Unmodeled::Field((*field).to_string()))
        .collect();
    if !fields.is_empty() {
        return Err(FuziError::UnmodeledField { fields });
    }
    let empty = Map::new();
    let mut maps = Vec::with_capacity(DEPENDENCY_FIELDS.len());
    for field in DEPENDENCY_FIELDS {
        maps.push(match manifest.get(*field) {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return Err(FuziError::Lockfile {
                    message: format!("package.json \"{field}\" is not an object"),
                });
            }
        });
    }
    let entries = value_specs;
    let meta = manifest.get("peerDependenciesMeta");
    Ok(edges(
        load_order(
            entries(maps[0]),
            |name| meta_marks_optional(meta, name),
            entries(maps[1]),
            entries(maps[2]),
            entries(maps[3]),
        ),
        &[],
    ))
}
