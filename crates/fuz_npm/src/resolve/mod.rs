//! The resolver's npm adapter: the registry as its metadata source, a
//! project's files as its input, and its refusals as fuzi prints them.
//!
//! - `metadata` — [`NpmMetadata`], the engine's `MetadataSource` over a
//!   run's [`MetadataSession`](crate::MetadataSession): versions, lazily
//!   built manifests (`libc` from per-version documents), release ages by
//!   the `modified` shortcut, and the signature check; [`NpmExtra`] and
//!   [`NpmNamePattern`].
//! - `manifest` — a version's dependency edges, platform axes, and bins,
//!   from a registry document or a lock entry, in arborist's load order.
//! - `project` — the root `package.json`: its edges, and the fields fuzi
//!   does not model.
//! - `policy` — the `"fuz"` block, read into the engine's `Policy`.
//! - `preference` — `package-lock.json`'s entries as the preference.
//! - `fuzi_lock` — `fuzi.lock`: npm's arm of the engine's lock
//!   ([`NpmLock`]), the graph → lock writer, and the lock as the
//!   preference.
//! - `bundle` — a bundling package's `inBundle` children, read from its
//!   tarball as its lock is written ([`read_bundles`]), and their flags.
//! - `package_lock` — `package-lock.json` projected from a settled graph
//!   ([`project_package_lock`]), and its digest in `fuzi.lock`.
//! - `render` — [`Unresolvable`]: the approved texts, the `--json` shape,
//!   and the exit code of a refused resolve.
//!
//! [`resolve_project`] is the one entry: read the project, build the
//! source over the registry or the cache alone, resolve. It prints
//! nothing; the notes stay data.

mod bundle;
mod fuzi_lock;
mod manifest;
mod metadata;
mod package_lock;
mod policy;
mod preference;
mod project;
mod render;
#[cfg(test)]
mod tests;

pub use bundle::render_bundle_problems;
pub use bundle::{BundleProblem, BundleProblemKind, bundle_unread, bundled_flags, read_bundles};
pub use fuzi_lock::{
    BundledChild, FuziLock, NpmLock, NpmLockEntry, NpmLockRoot, PACKAGE_LOCK_PROJECTION,
    fuzi_lock_root, prefer_fuzi_lock, write_fuzi_lock,
};
pub use manifest::{NpmDependency, NpmManifest};
pub use metadata::{NpmExtra, NpmMetadata, NpmNamePattern, kept_raw};
pub use package_lock::{name_from_folder, project_package_lock, record_package_lock};
pub use policy::{NpmPolicy, PolicyDetail, PolicyIssue, read_policy};
pub use preference::{NpmPreference, lock_preference};
pub use project::{
    EXTENSION_FILES, UNMODELED_FIELDS, read_root_manifest, root_dependencies, root_extension_files,
};
pub use render::{NpmRefusal, NpmRefused, RefusalKind, RefusalWire, Unresolvable};

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use fuz_package::{
    DEFAULT_RESOLVE_CONCURRENCY, PackageError, PlacedTree, Resolution, ResolveError, ResolveInput,
    resolve,
};

use crate::FuziError;
use crate::error::{ProjectFile, read_project_file};
use crate::lockfile::parse_lockfile;
use crate::registry::{
    MetadataCache, OfflineMetadata, OnlineMetadata, PackageName, PackumentSource,
};
use crate::semver::NpmSemver;

/// A resolve's input as npm's types spell it.
pub type NpmResolveInput = ResolveInput<NpmSemver, PackageName, NpmExtra, NpmNamePattern>;

/// A settled graph as npm's types spell it.
pub type NpmResolution = Resolution<NpmSemver, PackageName, NpmExtra>;

/// A settled graph's `node_modules` tree as npm's types spell it.
pub type NpmPlacedTree = PlacedTree<NpmSemver, PackageName>;

/// What [`resolve_project`] reads, and where.
#[derive(Debug, Clone)]
pub struct ResolveProjectOptions {
    /// The project root holding `package.json` (and `package-lock.json`).
    pub dir: PathBuf,
    /// Read only the metadata cache: a miss is `offline_metadata_miss`.
    pub offline: bool,
    /// The metadata cache's root; `None` is `~/.fuz/cache/npm-meta/`.
    pub cache_root: Option<PathBuf>,
    /// The time the cooldown counts back from.
    pub now: SystemTime,
    /// Prefer the versions `package-lock.json` holds (an absent lock is no
    /// preference).
    pub prefer_lock: bool,
    /// A `"fuz"` block to use in place of the one `package.json` holds.
    pub policy: Option<serde_json::Value>,
}

/// Read the project's resolve input: the root's edges and policy from
/// `package.json` (or `policy` in place of its `"fuz"` block), and, with
/// `prefer_lock`, the preference from `package-lock.json`.
///
/// # Errors
///
/// `package.json`'s read and parse kinds ([`read_root_manifest`]),
/// [`FuziError::UnmodeledField`] for its fields and the root's
/// extension files together, [`FuziError::PolicyInvalid`], a
/// lockfile that exists but can't be read or parsed, and
/// [`FuziError::LockIntegrityConflict`] for one that contradicts itself.
pub fn read_resolve_input(
    dir: &Path,
    prefer_lock: bool,
    policy: Option<&serde_json::Value>,
    now: SystemTime,
) -> Result<NpmResolveInput, FuziError> {
    let manifest = read_root_manifest(dir)?;
    let files = root_extension_files(dir)?;
    let root = match root_dependencies(&manifest) {
        Err(FuziError::UnmodeledField { mut fields }) => {
            fields.extend(files);
            return Err(FuziError::UnmodeledField { fields });
        }
        Ok(_) if !files.is_empty() => return Err(FuziError::UnmodeledField { fields: files }),
        other => other?,
    };
    let policy = read_policy(policy.or_else(|| manifest.get("fuz")))?;
    let preference = if prefer_lock {
        match read_project_file(dir, ProjectFile::Lockfile) {
            Ok(text) => lock_preference(&parse_lockfile(&text)?)?,
            Err(FuziError::MissingInput { .. }) => NpmPreference::new(),
            Err(e) => return Err(e),
        }
    } else {
        NpmPreference::new()
    };
    Ok(ResolveInput {
        root,
        policy,
        preference,
        routes: BTreeMap::new(),
        unlock: BTreeSet::new(),
        now,
    })
}

/// Resolve `input` against `metadata`.
///
/// # Errors
///
/// The source's error untouched (the first by name the settled graph
/// reaches, or a verification failure), or [`FuziError::Unresolvable`]
/// with every refusal.
pub async fn resolve_input<P: PackumentSource + Sync>(
    input: &NpmResolveInput,
    metadata: &NpmMetadata<P>,
) -> Result<NpmResolution, FuziError> {
    resolve(metadata, input, DEFAULT_RESOLVE_CONCURRENCY)
        .await
        .map_err(|e| match e {
            ResolveError::Source(e) => e,
            ResolveError::Refused(refused) => FuziError::Unresolvable(Box::new(Unresolvable {
                refused: *refused,
                allowances: input.policy.allowances().clone(),
                cooldown_days: input.policy.cooldown().days,
            })),
        })
}

/// Read the project in `options.dir` and resolve it: against the registry
/// through the metadata cache, or (`offline`) the cache alone. Owns a
/// runtime for the call, as an install does for its fetch phase.
///
/// # Errors
///
/// [`read_resolve_input`]'s and [`resolve_input`]'s, and the cache
/// directory's resolution as [`PackageError::Io`].
pub fn resolve_project(options: &ResolveProjectOptions) -> Result<NpmResolution, FuziError> {
    let input = read_resolve_input(
        &options.dir,
        options.prefer_lock,
        options.policy.as_ref(),
        options.now,
    )?;
    let cache = match &options.cache_root {
        Some(root) => MetadataCache::at(root.clone()),
        None => MetadataCache::open_default()?,
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|source| PackageError::Io {
            what: "start async runtime",
            source,
        })?;
    if options.offline {
        runtime.block_on(resolve_input(
            &input,
            &NpmMetadata::new(OfflineMetadata::new(cache)),
        ))
    } else {
        runtime.block_on(resolve_input(
            &input,
            &NpmMetadata::new(OnlineMetadata::new(cache)),
        ))
    }
}
