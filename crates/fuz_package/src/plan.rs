//! The `InstallPlan` — fuzi's central, format-agnostic output (the pnpm-reader
//! seam is *this type*, not a reader trait). A lockfile reader produces it;
//! the fetch phase and materialization consume it.

use std::collections::BTreeMap;

use fuz_crypto::ContentHash;

use crate::entry::{BinCommand, BinTarget, InstallPath, LinkTarget};

/// What to fetch for one unique tarball.
///
/// Just the `resolved` URL: the fetch phase verifies bytes against the
/// content-hash key (not this) and reports skipped scripts from
/// `InstallPlan::skipped_scripts` (keyed by install path), so the per-tarball
/// `hasInstallScript` bool is dead here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchInfo {
    /// The `https://` tarball URL.
    pub resolved: String,
}

/// One package to materialize: extract the tarball keyed by `integrity` into
/// `path`, then link its `bins` into the enclosing `node_modules/.bin`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagePlacement {
    /// Where the package's tree lands (a `node_modules/…` key).
    pub path: InstallPath,
    /// The locked `version` (used by `fuzi verify`; `None` if the lock omitted it).
    pub version: Option<String>,
    /// Which unique tarball supplies it: its content hash, the `fetch_set`
    /// and cache key.
    pub integrity: ContentHash,
    /// Validated `command → in-package target` bins (parsed at classify time, so
    /// every pair is chmod/symlink-safe). Empty when the package ships no binaries.
    pub bins: BTreeMap<BinCommand, BinTarget>,
}

/// One symlink to place: `path` → the sibling directory `target`, plus the
/// target's bins to link through it.
///
/// Never fetched or extracted, and never written *into*: materialization creates
/// the symlink after every extraction has finished, and links the bins only when
/// the target file is already executable (it never chmods outside the project).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPlacement {
    /// Where the symlink lands (a depth-1 `node_modules/…` key).
    pub path: InstallPath,
    /// The validated sibling directory it points at.
    pub target: LinkTarget,
    /// The target entry's `name`, or `None` when npm omitted it as equal to its
    /// folder default (resolved by the link-target check).
    pub name: Option<String>,
    /// The target entry's `version` (a mismatch warns).
    pub version: Option<String>,
    /// Validated bins from the target entry.
    pub bins: BTreeMap<BinCommand, BinTarget>,
}

/// The dedup-by-integrity fetch list plus the depth-sorted placement list.
///
/// Both are deterministic. The remaining fields are not instructions but
/// observations worth *reporting* about the lockfile this was built from — what
/// was skipped, whose install scripts will not run, which entry fields fuzi does
/// not model. They ride here because `build_plan` is the one pass that reads
/// every entry.
#[derive(Debug, Clone, Default)]
pub struct InstallPlan {
    /// Dedup by content hash: fetch each unique tarball once.
    pub fetch_set: BTreeMap<ContentHash, FetchInfo>,
    /// Place many, sorted parent-before-child by `InstallPath::depth` (stable
    /// sort — no topo-sort).
    pub placements: Vec<PackagePlacement>,
    /// Sibling links to place, in lockfile-key order. Never in `fetch_set` or
    /// `placements`: a link has no tarball and no extraction.
    pub links: Vec<LinkPlacement>,
    /// Optional entries skipped on platform mismatch (informational).
    pub skipped: Vec<InstallPath>,
    /// `hasInstallScript` package paths whose scripts fuzi will NOT run.
    pub skipped_scripts: Vec<InstallPath>,
    /// Lockfile entry fields fuzi neither models nor has reviewed as inert —
    /// deduped, sorted. Empty for every lockfile npm produces today; non-empty
    /// means the schema moved under fuzi (see `lockfile::unknown_entry_fields`).
    pub unknown_entry_fields: Vec<String>,
}
