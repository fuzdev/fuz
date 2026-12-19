//! fuz package engine — the installer and the resolver core of a package
//! manager.
//!
//! Consumes an [`InstallPlan`] — the stable, format-agnostic seam a lockfile
//! reader produces (`fuz_npm` reads `package-lock.json` into one) — and does
//! everything downstream of it: verifies and content-addresses tarballs into
//! a local cache under `~/.fuz/cache/npm/`, then materializes `node_modules`.
//! No install/lifecycle scripts, no compilation.
//!
//! The plan, the cache, and the fetch key on a bare
//! [`fuz_crypto::ContentHash`], and each check hashes with the key's own
//! algorithm; which digests a lockfile may name (npm: one sha512 out of its
//! multi-token `integrity` field) is the reader's rule. The plan's other
//! vocabulary — [`InstallPath`], [`LinkTarget`], [`BinCommand`] /
//! [`BinTarget`] and the `bin` map parse ([`parse_bin_map`]), [`Omit`] — is
//! the engine's; a lockfile's own entry schema (npm's dependency-reason
//! flags, its bare-string `bin`) is not.
//!
//! The resolver lives here too ([`resolve()`]): generic over a version
//! scheme and a metadata source a bridge implements, it settles one version
//! per package (or per allowed slot) from the root's dependencies, the
//! project's policy, and the previous lock's versions, and reports what it
//! refuses as data. No verb drives it yet. Placement ([`place()`]) turns a
//! settled graph into a `node_modules` tree, [`check_placement`] holds the
//! tree to the graph, and [`host_plan`] filters it for a host into an
//! [`InstallPlan`].
//!
//! # Pipeline
//!
//! `check_link_targets` (every sibling `link: true` target name-checked
//! through a bounded no-follow `package.json` read) and
//! `check_node_modules_target` (no symlinked, non-directory, or mounted
//! `node_modules`) run before any network → the up-to-date check
//! (`install_state`: a matching `node_modules/.fuzi-state.json` marker, no
//! foreign installer's marker, every top-level placement present — then the
//! install is a no-op) → the fetch phase (`run_fetch_phase`, over a
//! [`TarballSource`]) → `materialize` (extract every placement, *then* place
//! the links as relative symlinks, link the bins, write the marker, check the
//! link targets once more, check the tree is complete, swap). A link target is
//! local source the engine never writes to — no extraction through it, no
//! chmod of its bins. The `link` module's docs carry the link threat notes.
//!
//! The `node_modules` key gate ([`validate_nm_key`]) is the engine's: a reader
//! runs it on every entry it would place, and the staging entry points run it
//! again on every key a plan hands them.
//!
//! Lockfile and sibling text is untrusted in two ways the `text` module owns:
//! a name the engine would create is refused when it holds the wrong
//! characters (a placed key anything but npm's package-name characters; a
//! link's sibling segment or a bin's command or target a control or invisible
//! character), and every human rendering of a payload string goes through
//! [`fuz_sys::text::escape_untrusted`].

mod cache;
mod clean;
mod entry;
mod error;
mod extract;
mod fetch;
mod install;
mod install_state;
mod interrupt;
mod key;
mod link;
mod lock;
mod materialize;
mod place;
mod plan;
mod platform;
mod report;
mod resolve;
mod staging;
#[cfg(any(test, feature = "test_fixtures"))]
pub mod test_support;
mod text;

// Every type that appears in an exported signature is itself exported — a
// `pub` item in a private module is otherwise unnameable to a consumer (e.g. a
// `PackagePlacement`'s `bins` map, or whatever `InstallPath::containment` returns).
pub use cache::{CacheError, CacheProbe, MAX_NPM_TARBALL_SIZE, NpmCache};
pub use clean::{CleanReport, SkippedArtifact, clean};
pub use entry::{
    BinCommand, BinTarget, Containment, InstallPath, LinkTarget, LinkTargetParse, json_shape,
    package_portion_of, parse_bin_map, parse_bin_pair,
};
pub use error::{
    CorruptCacheItem, FetchFailure, IntegrityMismatchItem, LinkTargetProblem,
    NodeModulesObstruction, PackageError, StagingEntry, io_from_cache, render_block,
};
pub use extract::{
    MAX_NPM_EXTRACTED_FILE, MAX_NPM_EXTRACTED_TOTAL, MAX_NPM_HEADER_SIZE, MAX_NPM_PATH_LENGTH,
    MAX_VENDORED_MANIFESTS, extract_package, read_cached_vendored_manifests,
    read_vendored_manifests,
};
pub use fetch::{
    DEFAULT_FETCH_CONCURRENCY, FetchError, FixtureSource, InstallError, LazySource, TarballSource,
    removing_dest_on_error, run_fetch_phase,
};
// Re-export the archive types the engine's public surface returns/carries, so
// a consumer doesn't depend on `fuz_archive` directly.
pub use fuz_archive::{ArchiveError, ExtractReport, ExtractedFile};
pub use install::{dry_run_report_with, fetch_and_materialize, up_to_date_report};
pub use install_state::{
    HostRecord, INSTALL_STATE_FILE, InstallState, LockSource, MAX_INSTALL_STATE_SIZE,
    node_modules_up_to_date, read_install_state,
};
pub use interrupt::{DrainReport, drain_fired, drain_staging_roots};
pub use key::{KeyRefusal, validate_nm_key};
pub use link::{
    MAX_LINK_PACKAGE_JSON, check_link_target, check_link_targets, linked_bin_is_linkable,
};
pub use lock::{
    DepField, DependencyMaps, Fields, GraphDrift, Json, JsonOut, LOCK_VERSION, Lock, LockArm,
    LockEntry, LockKey, LockPath, LockReadError, LockResolution, LockRoot, LockViolation,
    NoPattern, OutsideSlots, Stale, StaleLine, check_stale, derive_graph, entry_manifest,
    graph_differences, invalid, lock_escapes, lock_from_resolution, prefer_lock,
};
pub use materialize::materialize;
pub use place::{
    Artifact, CopyFlags, HostRefusal, MAX_PLACE_DEPTH, PlacedCopy, PlacedTree, PlacementViolation,
    check_placement, copy_flags, host_plan, place, placement_refusals,
};
pub use plan::{FetchInfo, InstallPlan, LinkPlacement, PackagePlacement};
pub use platform::{
    Cpu, Libc, NULL_PLATFORM_TOKEN, Os, Platform, PlatformToken, libc_tokens, parse_cpu_axis,
    parse_libc_axis, parse_os_axis,
};
pub use report::{FetchOutcome, InstallReport};
pub use resolve::{
    Absence, AllowanceBlock, BoundPeer, Changing, Cooldown, DEFAULT_COOLDOWN_DAYS,
    DEFAULT_RESOLVE_CONCURRENCY, DepClass, Dependency, DependencyOf, DropReason, Dropped, EdgeMap,
    EdgeTarget, Evidence, Exposure, HeldBack, Instance, InstanceId, InvariantViolation, LineOf,
    LockedManifest, LockedVersion, MAX_RESOLVE_ROUNDS, Manifest, ManifestOf, MetadataSource,
    NamePattern, Origin, PlatformAxes, Policy, PolicyInvalid, PolicyOf, PolicyProblem, Preference,
    PreferenceOf, PublishedVersion, RangeNeed, RangeOf, Refused, ReleaseAge, Requirement, Requirer,
    Resolution, ResolutionOf, ResolveError, ResolveErrorOf, ResolveInput, ResolveInputOf,
    ResolveNote, ResolveRefusal, ResolvedEdge, Routes, Slot, Spec, Strictness, TopHolder, Unusable,
    UnusableVersion, VersionList, VersionOf, VersionScheme, check_invariants, resolve,
};
pub use staging::{StagingDir, StagingTree, check_node_modules_target};
pub use text::is_package_name_char;

use serde::{Deserialize, Serialize};

/// Dependency classes a `fuzi install` can omit, mirroring npm's `--omit`.
///
/// Ordered and serialized (as `dev` / `optional` / `peer`) for the
/// install-state marker, which records the set sorted and deduplicated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Omit {
    /// `devDependencies`.
    Dev,
    /// `optionalDependencies`.
    Optional,
    /// `peerDependencies`.
    Peer,
}

impl std::str::FromStr for Omit {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "dev" => Ok(Self::Dev),
            "optional" => Ok(Self::Optional),
            "peer" => Ok(Self::Peer),
            other => Err(format!(
                "unknown omit value `{other}` (expected `dev`, `optional`, or `peer`)"
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn omit_parses_known_values() {
        assert_eq!("dev".parse::<Omit>(), Ok(Omit::Dev));
        assert_eq!("optional".parse::<Omit>(), Ok(Omit::Optional));
        assert_eq!("peer".parse::<Omit>(), Ok(Omit::Peer));
    }

    #[test]
    fn omit_rejects_unknown_value() {
        assert!("prod".parse::<Omit>().is_err());
    }
}
