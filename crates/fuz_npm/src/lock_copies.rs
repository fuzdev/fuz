//! A lock's copies of each registry version, and the check that they agree:
//! the one rule the resolver's preference and the installer's plan share, so
//! the two can't drift.
//!
//! **A copy** is a `packages` entry under a `node_modules/` key that is
//! contained and passes the engine's key gate, is not a link, an `inBundle`
//! child (its bytes are its parent's), or `extraneous`, has a name (its
//! `name` field when it has one, an `npm:` alias's real package, else the
//! key's last `node_modules/` segment) and a version that parse, and has a
//! `resolved` that is absent or one the policy accepts (a git, `file:`, or
//! `http:` source can honestly carry other bytes). An `https` tarball the
//! policy accepts counts as the registry's: a fork served from a plain
//! `https` URL under a registry copy's version refuses as a conflict, a
//! known over-refusal.
//!
//! **A copy counts toward a conflict** when, beyond that, its `integrity`
//! parses to sha512. Nothing else about it matters: a bin, a platform token,
//! or `bundleDependencies` that doesn't convert, an `optional` copy off this
//! host, or a dev copy an install omits still counts, because each is
//! evidence of what the lock claims. A field that doesn't parse (two
//! different sha512 tokens in one `integrity` included) counts for nothing
//! here.
//!
//! **The check**: two counted copies of one version whose sha512 digests
//! differ (one digest spelled two ways is no conflict) are a lock that
//! contradicts itself, [`FuziError::LockIntegrityConflict`]. It names the
//! first such version in name then version order, with each distinct
//! integrity as the lock wrote it and the first key carrying it, in key
//! order.

use std::collections::BTreeMap;

use fuz_crypto::ContentHash;
use fuz_package::{Containment, InstallPath, validate_nm_key};

use crate::classify::resolved_refusal;
use crate::integrity::{Integrity, IntegrityParse};
use crate::lockfile::raw::{RawLockfile, RawPackageEntry};
use crate::registry::PackageName;
use crate::semver::NpmVersion;
use crate::{FuziError, LockIntegrityCopy};

/// A copy's place and identity (module doc); `None` when the entry is no
/// copy.
pub fn registry_copy(
    key: &str,
    entry: &RawPackageEntry,
) -> Option<(InstallPath, PackageName, NpmVersion)> {
    let (_, last) = key.rsplit_once("node_modules/")?;
    let path = InstallPath::new(key);
    if path.containment() != Containment::Contained || validate_nm_key(&path).is_err() {
        return None;
    }
    if entry.link == Some(true) || entry.in_bundle || entry.extraneous {
        return None;
    }
    if entry
        .resolved
        .as_deref()
        .is_some_and(|resolved| resolved_refusal(resolved).is_some())
    {
        return None;
    }
    let name = PackageName::parse(entry.name.as_deref().unwrap_or(last)).ok()?;
    let version = NpmVersion::parse(entry.version.as_deref()?).ok()?;
    Some((path, name, version))
}

/// Refuse a lock whose counted copies of one version carry different
/// integrities (module doc).
///
/// # Errors
///
/// [`FuziError::LockIntegrityConflict`] for the first such version.
pub fn check_copies_agree(raw: &RawLockfile) -> Result<(), FuziError> {
    // Each version's distinct digests, with the first copy carrying each,
    // in key order.
    let mut seen: BTreeMap<(PackageName, NpmVersion), Vec<(ContentHash, LockIntegrityCopy)>> =
        BTreeMap::new();
    for (key, entry) in &raw.packages {
        let Some((_, name, version)) = registry_copy(key, entry) else {
            continue;
        };
        let Some(text) = entry.integrity.as_deref() else {
            continue;
        };
        let IntegrityParse::Ok(integrity) = Integrity::parse(Some(text)) else {
            continue;
        };
        let hashes = seen.entry((name, version)).or_default();
        let hash = integrity.content_hash();
        if !hashes.iter().any(|(held, _)| held == hash) {
            hashes.push((
                hash.clone(),
                LockIntegrityCopy {
                    path: key.clone(),
                    integrity: text.to_string(),
                },
            ));
        }
    }
    match seen.into_iter().find(|(_, copies)| copies.len() > 1) {
        Some(((name, version), copies)) => Err(FuziError::LockIntegrityConflict {
            name: name.to_string(),
            version: version.to_string(),
            copies: copies.into_iter().map(|(_, copy)| copy).collect(),
        }),
        None => Ok(()),
    }
}
