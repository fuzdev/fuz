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
//! `resolved`, `hasInstallScript`, `deprecated`), so keeping it reads
//! nothing. An entry npm wrote with less still pins its version, and
//! keeping it reads the version's manifest from the source: with an
//! `integrity` and no `resolved` (npm's `omit-lockfile-registry-resolved`),
//! the lock's integrity anchors it, and a registry manifest with another
//! integrity ends the run (`lock_integrity_differs`), however the name is
//! selected afterwards; with no `integrity`, nothing anchors it, and the
//! registry's signatures are checked as for a new selection. The lock's
//! word counts only for a version kept from it: a fresh pick of the same
//! version reads the source and is verified. Where one version has
//! several copies, the most anchored one counts (the manifest, then the
//! integrity, then the version alone), unless two of them carry different
//! integrities: then the lock anchors nothing for that version, and it is
//! verified from the source like an entry with no integrity.
//!
//! The preference is advisory: an entry that doesn't convert (a name or
//! version that doesn't parse, an integrity that isn't sha512, a `resolved`
//! the policy refuses, a malformed platform token or bin, a version that
//! bundles dependencies, whose children the lock lists apart) is left out,
//! and the core selects that name afresh.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use fuz_crypto::ContentHash;
use fuz_package::{
    Containment, InstallPath, Integrity, IntegrityParse, LockedManifest, LockedVersion, Manifest,
    Preference, parse_bins, validate_nm_key,
};

use crate::classify::resolved_refusal;
use crate::lockfile::raw::{RawLockfile, RawPackageEntry};
use crate::registry::PackageName;
use crate::semver::{NpmSemver, NpmVersion};

use super::manifest::{edges, load_order, meta_marks_optional, platform_axes, text_specs};
use super::metadata::NpmExtra;

/// A preference as npm's types spell it.
pub type NpmPreference = Preference<NpmSemver, PackageName, NpmExtra>;

/// The lock's registry entries as a preference (module doc). Versions per
/// name in version order, each once.
#[must_use]
pub fn lock_preference(raw: &RawLockfile) -> NpmPreference {
    let mut preference: NpmPreference = BTreeMap::new();
    // Each version's integrity as its first copy with one gave it, and
    // the versions whose copies disagree.
    let mut hashes: BTreeMap<(PackageName, NpmVersion), ContentHash> = BTreeMap::new();
    let mut conflicted: BTreeSet<(PackageName, NpmVersion)> = BTreeSet::new();
    for (key, entry) in &raw.packages {
        let Some((name, version, manifest)) = locked_entry(key, entry) else {
            continue;
        };
        if let Some(hash) = anchor_of(&manifest) {
            let id = (name.clone(), version.clone());
            match hashes.get(&id) {
                Some(seen) if seen != hash => {
                    conflicted.insert(id);
                }
                Some(_) => {}
                None => {
                    hashes.insert(id, hash.clone());
                }
            }
        }
        let versions = preference.entry(name).or_default();
        match versions.iter_mut().find(|v| v.version == version) {
            // A copy elsewhere in the tree that the lock anchors further.
            Some(held) => {
                if anchoring(&manifest) > anchoring(&held.manifest) {
                    held.manifest = manifest;
                }
            }
            None => versions.push(LockedVersion { version, manifest }),
        }
    }
    for (name, version) in conflicted {
        if let Some(held) = preference
            .get_mut(&name)
            .and_then(|v| v.iter_mut().find(|v| v.version == version))
        {
            held.manifest = LockedManifest::Unanchored;
        }
    }
    for versions in preference.values_mut() {
        versions.sort_by(|a, b| a.version.cmp(&b.version));
    }
    preference
}

/// The content hash a copy anchors its version to, if any.
fn anchor_of(manifest: &NpmLockedManifest) -> Option<&ContentHash> {
    match manifest {
        LockedManifest::Held(manifest) => Some(manifest.extra.integrity.content_hash()),
        LockedManifest::Anchored(hash) => Some(hash),
        LockedManifest::Unanchored => None,
    }
}

/// How far the lock anchors a copy: the order a version's copies are
/// ranked in.
const fn anchoring(manifest: &NpmLockedManifest) -> u8 {
    match manifest {
        LockedManifest::Unanchored => 0,
        LockedManifest::Anchored(_) => 1,
        LockedManifest::Held(_) => 2,
    }
}

/// What the lock says of a locked version, as npm's types spell it.
type NpmLockedManifest = LockedManifest<NpmSemver, PackageName, NpmExtra>;

/// One entry as a locked version, with what anchors it (module doc);
/// `None` when it doesn't convert.
fn locked_entry(
    key: &str,
    entry: &RawPackageEntry,
) -> Option<(PackageName, NpmVersion, NpmLockedManifest)> {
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
    // A `resolved` npm wrote is held to the policy (a git or file source is
    // no registry pin); an integrity must be a sha512 one.
    if entry
        .resolved
        .as_deref()
        .is_some_and(|resolved| resolved_refusal(resolved).is_some())
    {
        return None;
    }
    let integrity = match entry.integrity.as_deref() {
        None => None,
        Some(text) => match Integrity::parse(Some(text)) {
            IntegrityParse::Ok(integrity) => Some(integrity),
            _ => return None,
        },
    };
    let (resolved, integrity) = match (entry.resolved.clone(), integrity) {
        (Some(resolved), Some(integrity)) => (resolved, integrity),
        (_, Some(integrity)) => {
            let hash = integrity.content_hash().clone();
            return Some((name, version, LockedManifest::Anchored(hash)));
        }
        (_, None) => return Some((name, version, LockedManifest::Unanchored)),
    };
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
        LockedManifest::Held(Arc::new(Manifest {
            deps,
            platform,
            bins,
            extra: NpmExtra {
                integrity,
                resolved,
                has_install_script: entry.has_install_script,
                bundled: Vec::new(),
                deprecated: entry.deprecated.clone(),
            },
        })),
    ))
}
