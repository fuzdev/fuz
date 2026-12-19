//! The root project's `package.json` as the resolver reads it: its
//! dependency edges, and the fields fuzi does not model.
//!
//! The four dependency maps (with `peerDependenciesMeta`) become root
//! [`Dependency`](fuz_package::Dependency) values by the manifest rules
//! (`manifest`'s module: arborist's load order, names first, specs
//! classified). A bad name, a tag, a non-registry spec, or an invalid range
//! is passed through as its edge variant: the core refuses each at the
//! root, in every class. What the reader refuses itself is what the core
//! can't see: a `package.json` that declares `overrides` or `workspaces`
//! ([`FuziError::UnmodeledField`]), and a dependency field that is not an
//! object.

use std::path::Path;

use serde_json::{Map, Value};

use crate::FuziError;
use crate::error::{ProjectFile, read_project_file};

use super::manifest::{NpmDependency, edges, load_order, meta_marks_optional, value_specs};

/// The `package.json` fields fuzi does not model; one present refuses the
/// resolve.
pub const UNMODELED_FIELDS: &[&str] = &["overrides", "workspaces"];

/// The dependency maps a root manifest declares, in arborist's load order.
const DEPENDENCY_FIELDS: &[&str] = &[
    "peerDependencies",
    "dependencies",
    "optionalDependencies",
    "devDependencies",
];

/// Read `<dir>/package.json` as JSON, with the drift guard's kinds: absent
/// is [`FuziError::MissingInput`], unreadable [`PackageError::Io`](fuz_package::PackageError::Io),
/// not JSON (or not an object) [`FuziError::Lockfile`].
///
/// # Errors
///
/// As above.
pub fn read_root_manifest(dir: &Path) -> Result<Value, FuziError> {
    let text = read_project_file(dir, ProjectFile::Manifest)?;
    let manifest: Value = serde_json::from_str(&text).map_err(|e| FuziError::Lockfile {
        message: format!("package.json is not valid JSON: {e}"),
    })?;
    if !manifest.is_object() {
        return Err(FuziError::Lockfile {
            message: "package.json is not a JSON object".to_string(),
        });
    }
    Ok(manifest)
}

/// The root's dependency edges (module doc).
///
/// # Errors
///
/// [`FuziError::UnmodeledField`] naming every unmodeled field present;
/// [`FuziError::Lockfile`] for a dependency field that is neither an object
/// nor `null`.
pub fn root_dependencies(manifest: &Value) -> Result<Vec<NpmDependency>, FuziError> {
    let fields: Vec<String> = UNMODELED_FIELDS
        .iter()
        .filter(|field| manifest.get(**field).is_some())
        .map(ToString::to_string)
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
