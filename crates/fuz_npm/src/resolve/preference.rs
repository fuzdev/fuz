//! The previous lock's versions as the resolver's preference, read from
//! `package-lock.json`.
//!
//! Every registry entry counts: not the root, not a link, not an `inBundle`
//! child (its bytes are its parent's), not `extraneous`, and not a key the
//! installer would refuse to place (it must be contained and pass the
//! engine's `node_modules` key gate). An entry is keyed
//! by its `name` field when it has one (an `npm:` alias's real package),
//! else by the last `node_modules/` segment of its key. Each carries a
//! manifest built from the entry itself (its dependency maps with
//! `peerDependenciesMeta`, `os` / `cpu` / `libc`, bins, integrity,
//! `resolved`, `hasInstallScript`), so keeping it reads nothing.
//!
//! The preference is advisory: an entry that doesn't convert (a name or
//! version that doesn't parse, no sha512 integrity, a `resolved` the policy
//! refuses, a malformed platform token or bin, a version that bundles
//! dependencies, whose children the lock lists apart) is left out, and the
//! core selects that name afresh.

use std::collections::BTreeMap;
use std::sync::Arc;

use fuz_package::{
    Containment, InstallPath, Integrity, IntegrityParse, LockedVersion, Manifest, Preference,
    parse_bins, validate_nm_key,
};

use crate::classify::resolved_refusal;
use crate::lockfile::raw::{RawLockfile, RawPackageEntry};
use crate::registry::PackageName;
use crate::semver::{NpmSemver, NpmVersion};

use super::manifest::{
    NpmManifest, edges, load_order, meta_marks_optional, platform_axes, text_specs,
};
use super::metadata::NpmExtra;

/// A preference as npm's types spell it.
pub type NpmPreference = Preference<NpmSemver, PackageName, NpmExtra>;

/// The lock's registry entries as a preference (module doc). Versions per
/// name in version order, each once.
#[must_use]
pub fn lock_preference(raw: &RawLockfile) -> NpmPreference {
    let mut preference: NpmPreference = BTreeMap::new();
    for (key, entry) in &raw.packages {
        let Some((name, version, manifest)) = locked_entry(key, entry) else {
            continue;
        };
        let versions = preference.entry(name).or_default();
        if !versions.iter().any(|v| v.version == version) {
            versions.push(LockedVersion {
                version,
                manifest: Some(Arc::new(manifest)),
            });
        }
    }
    for versions in preference.values_mut() {
        versions.sort_by(|a, b| a.version.cmp(&b.version));
    }
    preference
}

/// One entry as a locked version, or `None` when it doesn't convert.
fn locked_entry(
    key: &str,
    entry: &RawPackageEntry,
) -> Option<(PackageName, NpmVersion, NpmManifest)> {
    let (_, last) = key.rsplit_once("node_modules/")?;
    let path = InstallPath::new(key);
    if path.containment() != Containment::Contained || validate_nm_key(&path).is_err() {
        return None;
    }
    if entry.link == Some(true)
        || entry.in_bundle
        || entry.extraneous
        || entry.unknown.contains_key("bundleDependencies")
    {
        return None;
    }
    let name = PackageName::parse(entry.name.as_deref().unwrap_or(last)).ok()?;
    let version = NpmVersion::parse(entry.version.as_deref()?).ok()?;
    let IntegrityParse::Ok(integrity) = Integrity::parse(entry.integrity.as_deref()) else {
        return None;
    };
    let resolved = entry.resolved.clone()?;
    if resolved_refusal(&resolved).is_some() {
        return None;
    }
    let empty = BTreeMap::new();
    let meta = entry.peer_dependencies_meta.as_ref();
    let deps = edges(
        load_order(
            text_specs(entry.peer_dependencies.as_ref().unwrap_or(&empty)),
            |n| meta_marks_optional(meta, n),
            text_specs(entry.dependencies.as_ref().unwrap_or(&empty)),
            text_specs(entry.optional_dependencies.as_ref().unwrap_or(&empty)),
            Vec::new(),
        ),
        &[],
    );
    let platform = platform_axes(&entry.os, &entry.cpu, &entry.libc).ok()?;
    let bins = parse_bins(entry.bin.as_ref(), &path).ok()?;
    Some((
        name,
        version,
        Manifest {
            deps,
            platform,
            bins,
            extra: NpmExtra {
                integrity,
                resolved,
                has_install_script: entry.has_install_script,
                bundled: Vec::new(),
                deprecated: None,
            },
        },
    ))
}
