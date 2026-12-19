//! The package engine's error type + its stable process exit codes.
//!
//! `exit_code` groups variants into stable classes so an agent (the
//! primary consumer) can branch on failure mode; the same taxonomy backs
//! `--json`. The set is intentionally small: one class per way the caller
//! must respond. A lockfile reader's error wraps this one and delegates both
//! to it, so the taxonomy is one table across the two crates.
//!
//! The payloads carry their strings **raw** — a lockfile key, a sibling's
//! `name`, a symlink's text are whatever someone else chose — and every
//! `Display` body passes each one through `escape_untrusted`, so a rendered
//! error holds no control or invisible character and exactly the lines fuzi
//! composed. The structured `--json` payload keeps the raw values.

use serde::Serialize;
use thiserror::Error;

use fuz_sys::text::escape_untrusted;

/// One tarball that failed to download. Transient — re-running retries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FetchFailure {
    /// Human package label (the install path; users debug by name, not hash).
    pub package: String,
    /// The transport failure detail.
    pub reason: String,
}

/// One tarball whose downloaded bytes did not match the lockfile hash — a
/// supply-chain alarm.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntegrityMismatchItem {
    /// Human package label (the install path).
    pub package: String,
    /// The plan key's SRI form (`sha512-…` for an npm lock).
    pub expected: String,
    /// The digest actually computed over the downloaded bytes.
    pub actual: String,
}

/// One cached tarball that failed re-verification under `--offline`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CorruptCacheItem {
    /// Human package label (the install path).
    pub package: String,
    /// The cache entry's on-disk path — left in place for inspection.
    pub path: String,
}

/// One linked package whose sibling target failed the link-target check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkTargetProblem {
    /// The link's install path (`node_modules/…`).
    pub package: String,
    /// What is wrong with the target (teaching detail).
    pub detail: String,
}

/// An error the package engine raises: the fetch phase, the cache, the
/// staging tree, and `node_modules` materialization.
#[derive(Debug, Error)]
pub enum PackageError {
    /// An OS / filesystem operation failed.
    #[error("{what}: {}", escaped(.source))]
    Io {
        /// The operation being attempted.
        what: &'static str,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },

    /// One or more tarballs could not be downloaded. Transient — re-running is
    /// the retry (no auto-retry in v0); the partial CAS is left in place so a
    /// re-run cache-hits what landed. Accumulates every failure in one pass; the
    /// typed payload lets `--json` re-structure it (rendered at the binary edge).
    #[error("{} tarball fetch(es) failed (re-run to retry):\n  {}", .failures.len(), render_fetch_failures(.failures))]
    Fetch {
        /// Every tarball that failed transport, structured (not pre-rendered).
        failures: Vec<FetchFailure>,
    },

    /// A registry's TLS certificate failed this machine's trust (expired,
    /// untrusted issuer, wrong name, revoked …) — often a TLS-intercepting proxy
    /// whose CA the host does not trust.
    ///
    /// Deterministic, so **not** [`PackageError::Fetch`]: the same chain fails the
    /// same trust on every run. `EX_CONFIG` (78), with the client-init failures:
    /// whoever owns the host's trust store or proxy acts. The phase stops at the
    /// first one (every tarball from that host would meet it).
    #[error(
        "TLS certificate rejected for {}: {}; check the proxy or CA trust between this machine and the registry — re-running will not help",
        escape_untrusted(.host),
        escape_untrusted(.reason)
    )]
    TlsCertificate {
        /// The host whose certificate was rejected.
        host: String,
        /// rustls's verdict.
        reason: String,
    },

    /// One or more tarballs were refused by the registry definitively (a 4xx
    /// other than the "not now" 408 / 429 — yanked, renamed, or auth-required —
    /// a refused redirect, or a tarball over fuzi's per-tarball cap). **Not** transient: re-running fetches the same
    /// answer, so this is deliberately kept out of [`PackageError::Fetch`]'s
    /// `EX_TEMPFAIL` class, which promises "re-run to retry".
    #[error("{} tarball fetch(es) failed permanently (re-running will not help):\n  {}", .failures.len(), render_fetch_failures(.failures))]
    FetchPermanent {
        /// Every tarball the registry refused, structured (not pre-rendered).
        failures: Vec<FetchFailure>,
    },

    /// A *fetched* tarball's bytes did not match the lockfile hash — a
    /// supply-chain alarm. Fatal, never retried into acceptance.
    #[error("{} tarball(s) failed integrity verification (possible supply-chain tampering):\n  {}", .mismatches.len(), render_mismatches(.mismatches))]
    IntegrityMismatch {
        /// Every tarball whose bytes mismatched, structured (not pre-rendered).
        mismatches: Vec<IntegrityMismatchItem>,
    },

    /// `--offline` could not satisfy one or more tarballs from the cache: they
    /// are not cached. (A cached tarball that fails re-verification is
    /// [`PackageError::OfflineCacheCorrupt`], never this.)
    #[error("{} tarball(s) unavailable offline (re-run without --offline to fetch):\n  {}", .packages.len(), render_block(.packages, |package| escape_untrusted(package)))]
    OfflineCacheMiss {
        /// Package labels that could not be satisfied from the cache.
        packages: Vec<String>,
    },

    /// `--offline` found one or more cached tarballs failing re-verification
    /// against their key — local corruption or tampering, with no source to
    /// heal from.
    ///
    /// A security event, so it is kept apart from the quiet
    /// [`PackageError::OfflineCacheMiss`]: exit 65 with the other hash violations
    /// (`IntegrityMismatch`, `CacheTampered`), not 69's "re-run without
    /// `--offline`". Online, a verified refetch replaces the entry (the
    /// registry has the truth); offline, and online when the refetch fails, the
    /// entries are left in place so they can be inspected.
    #[error(
        "{} cached tarball(s) failed re-verification under --offline (local corruption or tampering — do not trust these bytes; re-run without --offline to discard and refetch them):\n  {}",
        .entries.len(),
        render_block(.entries, |e| format!("{}: {}", escape_untrusted(&e.package), escape_untrusted(&e.path)))
    )]
    OfflineCacheCorrupt {
        /// Every cached tarball that failed re-verification, structured.
        entries: Vec<CorruptCacheItem>,
    },

    /// Extracting a package's cached tarball into the staging tree failed.
    ///
    /// A security-class `source` — a malformed archive, a guard violation (an
    /// oversized or bomb archive, a rejected entry type, a path, a directory, or
    /// a tar or PAX header refused) — is a bad package: the tarball's bytes matched
    /// the lockfile's integrity hash, so it is the published package that
    /// fails, and re-running reads the same bytes. The digest is checked
    /// before such an error is reported: a mismatch is reported as
    /// [`PackageError::CacheTampered`] instead, and a read failure that leaves it
    /// unchecked as [`PackageError::Io`]. Anything else is a filesystem or read
    /// failure.
    #[error("{}", render_extract(.package, .source))]
    Extract {
        /// The package label (install path) whose tarball failed.
        package: String,
        /// What the extractor refused or failed on.
        #[source]
        source: fuz_archive::ArchiveError,
    },

    /// The materialization pre-flight estimated `node_modules` would not fit on
    /// the filesystem. A hint, not a reservation — `needed` is a conservative
    /// estimate; the real ENOSPC backstop still applies if it slips through.
    #[error(
        "not enough disk space to materialize node_modules: need ~{needed} bytes, {available} available"
    )]
    InsufficientSpace {
        /// Conservative estimate of the extracted tree size.
        needed: u64,
        /// Bytes free on the target filesystem at pre-flight.
        available: u64,
    },

    /// A *cached* tarball's bytes did not match its integrity key while being
    /// extracted — local corruption or tampering between the fetch phase and
    /// materialization. Distinct from the fetch-time supply-chain
    /// [`PackageError::IntegrityMismatch`]: this is the cache changing *under* fuzi.
    /// Detected by hashing exactly the bytes extracted (one fd, one pass), so it
    /// is the materialization-side TOCTOU close.
    #[error(
        "cached tarball for {} changed under fuzi (hash mismatch during extraction); clear the npm cache and re-run",
        escape_untrusted(.package)
    )]
    CacheTampered {
        /// The package label (install path) whose cached tarball mismatched.
        package: String,
    },

    /// `<project>/node_modules` exists but is not a real directory — a symlink or
    /// a regular file. fuzi owns and replaces the whole tree, but refuses to
    /// silently delete or follow something the user placed deliberately.
    #[error("node_modules exists but is {kind}; remove it and re-run")]
    NodeModulesNotDirectory {
        /// What occupies the path instead of a directory.
        kind: NodeModulesObstruction,
    },

    /// `<project>/node_modules` is a mount point — on another device than the
    /// project directory (a container volume, a tmpfs, a btrfs subvolume), or
    /// a bind mount. fuzi publishes the tree by renaming the old one aside and
    /// a fresh one into place, and a mount point can be neither renamed nor
    /// replaced. Refused before any network work by the device check, and
    /// again at the swap, where the move-aside's `EBUSY` catches a bind mount
    /// from the same filesystem (which shares its parent's device).
    #[error(
        "node_modules is a mount point (on a different device from the project directory — a container volume, a tmpfs, a btrfs subvolume — or a bind mount), and fuzi replaces node_modules by renaming a fresh tree into its place, which a mount point refuses; unmount it (for a container volume, mount the project directory instead; for a btrfs subvolume, `btrfs subvolume delete node_modules`) and re-run"
    )]
    NodeModulesMountPoint,

    /// The move-aside of `<project>/node_modules` failed with `EXDEV`: the
    /// filesystem will not rename that directory in place, though it is not a
    /// mount point. On Linux the usual source is overlayfs refusing to rename a
    /// directory from a lower layer (a `node_modules` baked into a container
    /// image by `RUN npm ci`, without overlayfs `redirect_dir`). Nothing was
    /// changed; removing the directory lets the next install create it fresh.
    #[error(
        "node_modules can't be renamed on this filesystem (e.g. an overlayfs lower layer baked into a container image), and fuzi replaces node_modules by renaming a fresh tree into its place; remove it (rm -rf node_modules) and re-run"
    )]
    NodeModulesNotRenameable,

    /// A plan entry the staging boundary refuses: a placement or link key that
    /// fails the `node_modules` key gate (a character npm package names cannot
    /// contain, a dot-leading component, an improper nesting such as a bare
    /// `@scope`), a remainder that is absolute, empty, or escapes the staging
    /// root by `..` (`Path::join` would follow it *out of* the fuzi-owned
    /// tree), or a placement or link at or under another link. Classify
    /// refuses every such key before materialization, so this fires only as
    /// defense-in-depth at the [`StagingDir`](crate::staging::StagingDir) trust
    /// boundary — a caller must not be able to subvert it with a hand-built
    /// [`InstallPath`](crate::entry::InstallPath) or plan.
    #[error(
        "unsafe node_modules placement ({}); refusing to materialize it",
        escape_untrusted(.key)
    )]
    UnsafeStagingPath {
        /// The offending plan key, as given (`node_modules/…`).
        key: String,
    },

    /// The interrupt drain acted first, so the install stopped with
    /// `node_modules` exactly as it was: either the drain claimed the staging
    /// tree before the publish rename could run, or it had already fired when
    /// the staging tree was about to be created (and none was).
    ///
    /// Rarely seen: the `fuzi` binary's signal listener drains and then exits
    /// `128 + signum`, and usually wins the race to end the process. The variant
    /// exists so the refusal travels as an ordinary error — the library refuses
    /// to create a tree no drain would remove or to publish one a drain is
    /// deleting, and never panics or exits to say so.
    #[error("install interrupted before node_modules was published; nothing was changed")]
    Interrupted,

    /// Part of the staging tree vanished while the install was building it —
    /// another process removed it (a concurrent `fuzi clean` sweeps every
    /// `.fuzi-installing-*` it finds, live or not). Reported either before the
    /// publish, by the check that every placed package, link, `.bin` link, and
    /// the install-state marker is still there, or when a write into the tree
    /// failed with `NotFound` because the directory it wrote into was gone.
    /// Either way nothing is published: `node_modules` is exactly as it was.
    ///
    /// `EX_TEMPFAIL` with [`PackageError::Fetch`]: nothing about the project is
    /// wrong, and re-running without the interference is the fix.
    #[error(
        "part of the staging tree vanished during the install ({} is missing: {}); {}, so nothing was published and node_modules is unchanged — {}",
        .missing,
        escape_untrusted(&.path.display().to_string()),
        .missing.why(),
        .missing.next_step()
    )]
    StagingIncomplete {
        /// What was missing (the first gap found).
        missing: StagingEntry,
        /// The missing path inside the staging tree.
        path: std::path::PathBuf,
    },

    /// One or more linked packages' sibling targets failed the link-target
    /// check: the target is missing, is a symlink, is not a directory, is the
    /// project itself (or the project has no parent directory to hold a
    /// sibling), or its `package.json` is absent, a symlink, oversized,
    /// unparseable, or names a different package than the lockfile.
    ///
    /// The check runs before any network or disk work, where nothing has been
    /// fetched or written, and again just before the staging tree is
    /// published, where the staging tree is discarded. Either way
    /// `node_modules` is exactly as it was.
    #[error(
        "{} linked package target(s) failed the link-target check:\n  {}",
        .problems.len(),
        render_link_problems(.problems)
    )]
    LinkTarget {
        /// Every link whose target failed, structured.
        problems: Vec<LinkTargetProblem>,
    },
}

/// What occupies the `node_modules` path when it is not a usable directory — a
/// closed set, so the error carries a typed value rather than a free-form string.
///
/// Serialized (in `fuzi clean`'s `--json`) as `"symlink"` / `"file"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeModulesObstruction {
    /// A symbolic link (deliberate pnpm-style, or pointed elsewhere by the user).
    Symlink,
    /// A regular (non-directory) file.
    File,
}

impl std::fmt::Display for NodeModulesObstruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Symlink => "a symlink",
            Self::File => "a file",
        })
    }
}

/// What the staging completeness check found missing — the
/// [`PackageError::StagingIncomplete`] payload's `code`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StagingEntry {
    /// The staging root itself.
    Root,
    /// A registry package's directory.
    PackageDir,
    /// The `package.json` a package's tarball shipped.
    PackageJson,
    /// A sibling `link: true` package's symlink.
    Link,
    /// A `node_modules/.bin/<command>` symlink.
    BinLink,
    /// The install-state marker, `node_modules/.fuzi-state.json`.
    StateMarker,
}

impl StagingEntry {
    /// The stable machine-readable code for `--json`.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Root => "staging_root",
            Self::PackageDir => "package_dir",
            Self::PackageJson => "package_json",
            Self::Link => "link",
            Self::BinLink => "bin_link",
            Self::StateMarker => "state_marker",
        }
    }

    /// Why the entry is missing — the same for every kind: fuzi does not
    /// remove anything from a tree it is still building.
    #[must_use]
    pub const fn why(self) -> &'static str {
        "another process removed part of the staging tree while fuzi was building it (e.g. a concurrent `fuzi clean`, which sweeps every .fuzi-installing-* directory)"
    }

    /// What to do about it.
    #[must_use]
    pub const fn next_step(self) -> &'static str {
        "re-run the same `fuzi install`, and don't run `fuzi clean` while an install is in progress"
    }
}

impl std::fmt::Display for StagingEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Root => "the staging root",
            Self::PackageDir => "a package directory",
            Self::PackageJson => "a package's package.json",
            Self::Link => "a linked package",
            Self::BinLink => "a .bin link",
            Self::StateMarker => "the install-state marker",
        })
    }
}

/// Build a `.map_err` closure that tags an [`io::Error`](std::io::Error) with
/// `what` and wraps it in [`PackageError::Io`].
///
/// Single-sources the
/// `.map_err(|source| PackageError::Io { what, source })` dance repeated across the
/// crate's filesystem call sites.
pub fn io_err(what: &'static str) -> impl FnOnce(std::io::Error) -> PackageError {
    move |source| PackageError::Io { what, source }
}

/// Map a cache failure to the top-level `Io` error (the design's "cache IO
/// reuses `Io`").
///
/// Callers that care about `IntegrityMismatch` / `Corrupt` match
/// those before reaching this; the defensive arm — only reachable if a future
/// variant slips through — keeps the mapping total without a panic.
pub fn io_from_cache(e: crate::cache::CacheError) -> PackageError {
    use crate::cache::CacheError;
    match e {
        CacheError::Io { what, source } => PackageError::Io { what, source },
        other => PackageError::Io {
            what: "cache",
            source: std::io::Error::other(other.to_string()),
        },
    }
}

impl PackageError {
    /// Stable process exit code for this error's class (sysexits-style).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Io { .. } => 74, // EX_IOERR
            // EX_DATAERR — well-formed-but-wrong data, none blind-retryable (the
            // input or the cache entry must be fixed): a fetched tarball whose
            // bytes don't match the lock (`IntegrityMismatch`), or a *cached*
            // tarball that fails verification at extraction (`CacheTampered`).
            // The lockfile reader's own data errors share the class.
            //
            // `CacheTampered` deliberately shares 65 with the fetch-time
            // `IntegrityMismatch`: both are a content-hash violation against the
            // lockfile's cryptographic anchor — the same *class* of "do not trust
            // these bytes" — so they share the coarse exit code, and the finer
            // at-rest-tamper-vs-supply-chain distinction an agent wants rides the
            // precise `kind()` string in `--json` (`cache_tampered` vs
            // `integrity_mismatch`), not an overloaded code. `OfflineCacheCorrupt`
            // is the same event caught at the fetch phase's re-verify under
            // `--offline` (online, that re-verify self-heals instead).
            //
            // `FetchPermanent` joins the class too
            // (the lockfile names a tarball the registry definitively will not
            // serve; the *input* must change, so it must not share `Fetch`'s
            // EX_TEMPFAIL "re-run to retry"). `LinkTarget` too: the lockfile and
            // the sibling directory disagree, and one of them must change.
            Self::IntegrityMismatch { .. }
            | Self::CacheTampered { .. }
            | Self::OfflineCacheCorrupt { .. }
            | Self::FetchPermanent { .. }
            | Self::LinkTarget { .. } => 65,
            Self::OfflineCacheMiss { .. } => 69, // EX_UNAVAILABLE
            // EX_CONFIG — the host must change (the trust a registry's
            // certificate fails); a re-run fails the same way.
            Self::TlsCertificate { .. } => 78,
            // EX_TEMPFAIL — re-running is the retry: a failed fetch may succeed
            // next time, and an interrupted install changed nothing at all.
            // (`Interrupted` rarely reaches here — the signal listener's
            // `128 + signum` exit usually ends the process first.) A staging
            // tree another process cut into changed nothing either, and the
            // re-run succeeds once that process is out of the way.
            Self::Fetch { .. } | Self::Interrupted | Self::StagingIncomplete { .. } => 75,
            // A malformed/hostile tarball is a data error (65); a filesystem
            // failure during extraction is an I/O error (74).
            Self::Extract { source, .. } => {
                if source.is_security_violation() {
                    65
                } else {
                    74
                }
            }
            // EX_CANTCREAT — a materialization target fuzi cannot safely create
            // into: no room, an obstructed, mounted, or unrenameable
            // `node_modules`, or a placement path that would escape the staging
            // tree.
            Self::InsufficientSpace { .. }
            | Self::NodeModulesNotDirectory { .. }
            | Self::NodeModulesMountPoint
            | Self::NodeModulesNotRenameable
            | Self::UnsafeStagingPath { .. } => 73,
        }
    }

    /// A stable machine-readable kind string for the `--json` error contract.
    ///
    /// Finer-grained than [`exit_code`](Self::exit_code) (several variants share a
    /// code), so an agent can branch on the precise failure mode — e.g. distinguish
    /// at-rest `cache_tampered` from a fetch-time `integrity_mismatch`, even
    /// though the pair shares exit 65.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Io { .. } => "io",
            Self::Fetch { .. } => "fetch",
            Self::FetchPermanent { .. } => "fetch_permanent",
            Self::TlsCertificate { .. } => "tls_certificate",
            Self::IntegrityMismatch { .. } => "integrity_mismatch",
            Self::OfflineCacheMiss { .. } => "offline_cache_miss",
            Self::OfflineCacheCorrupt { .. } => "offline_cache_corrupt",
            Self::Extract { .. } => "extract",
            Self::InsufficientSpace { .. } => "insufficient_space",
            Self::CacheTampered { .. } => "cache_tampered",
            Self::NodeModulesNotDirectory { .. } => "node_modules_not_directory",
            Self::NodeModulesMountPoint => "node_modules_mount_point",
            Self::NodeModulesNotRenameable => "node_modules_not_renameable",
            Self::UnsafeStagingPath { .. } => "unsafe_staging_path",
            Self::Interrupted => "interrupted",
            Self::StagingIncomplete { .. } => "staging_incomplete",
            Self::LinkTarget { .. } => "link_target",
        }
    }
}

/// Join one `line`-rendered entry per item into a `\n  `-indented block — the
/// shared shape of the per-class human renderers below (the `--json` path
/// serializes the structs directly instead).
///
/// The items' strings are lockfile, registry, or sibling text, carried raw in
/// the structs; each renderer escapes them field by field
/// ([`escape_untrusted`]), so a field can add neither a control sequence nor a
/// line to the block.
pub fn render_block<T>(items: &[T], line: impl Fn(&T) -> String) -> String {
    items.iter().map(line).collect::<Vec<_>>().join("\n  ")
}

/// A foreign error's message, escaped — an OS error or an archive error can
/// quote a path or a tarball entry name.
fn escaped(error: &dyn std::fmt::Display) -> String {
    escape_untrusted(&error.to_string())
}

/// Render [`PackageError::Extract`]: a bad package (the security class, exit 65)
/// says the bytes are the published package's and a re-run won't help; a
/// filesystem or read failure (exit 74) says only what failed.
fn render_extract(package: &str, source: &fuz_archive::ArchiveError) -> String {
    if source.is_security_violation() {
        format!(
            "the tarball for {} was refused: {}; it matches the lockfile's integrity hash, so the published package itself is bad — re-running won't help; update or replace the dependency",
            escape_untrusted(package),
            escaped(source)
        )
    } else {
        format!(
            "extracting the tarball for {} failed: {}",
            escape_untrusted(package),
            escaped(source)
        )
    }
}

/// Render structured fetch failures into the human-readable `package: reason` block.
fn render_fetch_failures(failures: &[FetchFailure]) -> String {
    render_block(failures, |f| {
        format!(
            "{}: {}",
            escape_untrusted(&f.package),
            escape_untrusted(&f.reason)
        )
    })
}

/// Render structured integrity mismatches into the human-readable
/// `package: expected … computed …` block.
fn render_mismatches(mismatches: &[IntegrityMismatchItem]) -> String {
    render_block(mismatches, |m| {
        format!(
            "{}: expected {}, computed {}",
            escape_untrusted(&m.package),
            escape_untrusted(&m.expected),
            escape_untrusted(&m.actual)
        )
    })
}

/// Render structured link-target problems into the human-readable `package · detail` block.
fn render_link_problems(problems: &[LinkTargetProblem]) -> String {
    render_block(problems, |p| {
        format!(
            "{} · {}",
            escape_untrusted(&p.package),
            escape_untrusted(&p.detail)
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_exit_code_splits_hostile_from_io() {
        // A malformed/hostile tarball is a data error (65) an agent can branch on
        // as "do not retry"; a filesystem failure during extraction is I/O (74).
        let extract = |source| PackageError::Extract {
            package: "node_modules/p".to_string(),
            source,
        };
        let bomb = extract(fuz_archive::ArchiveError::CompressionBomb(200));
        assert_eq!(bomb.exit_code(), 65);
        let io = extract(fuz_archive::ArchiveError::Io(std::io::Error::other("disk")));
        assert_eq!(io.exit_code(), 74);
        // Bytes that don't parse are a bad package; an OS read error is I/O.
        let malformed = extract(fuz_archive::ArchiveError::Malformed {
            context: "reading entry",
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, "bad header"),
        });
        assert_eq!(malformed.exit_code(), 65);
        let read = extract(fuz_archive::ArchiveError::Read {
            context: "reading entry",
            source: std::io::Error::from_raw_os_error(5),
        });
        assert_eq!(read.exit_code(), 74);
    }

    #[test]
    fn extract_names_the_package_and_teaches_by_class() {
        let malformed = PackageError::Extract {
            package: "node_modules/p".to_string(),
            source: fuz_archive::ArchiveError::Malformed {
                context: "reading entry",
                source: std::io::Error::new(std::io::ErrorKind::InvalidData, "bad header"),
            },
        };
        assert_eq!(
            malformed.to_string(),
            "the tarball for node_modules/p was refused: malformed archive (reading entry): bad header; it matches the lockfile's integrity hash, so the published package itself is bad — re-running won't help; update or replace the dependency"
        );
        let read = PackageError::Extract {
            package: "node_modules/p".to_string(),
            source: fuz_archive::ArchiveError::Read {
                context: "reading entry",
                source: std::io::Error::other("disk"),
            },
        };
        assert_eq!(
            read.to_string(),
            "extracting the tarball for node_modules/p failed: reading the archive failed (reading entry): disk"
        );
    }

    /// The step names the same command: a plain re-run after an interrupted
    /// `--force` can be a no-op over the old tree.
    #[test]
    fn staging_incomplete_says_to_re_run_the_same_install() {
        assert_eq!(
            StagingEntry::StateMarker.next_step(),
            "re-run the same `fuzi install`, and don't run `fuzi clean` while an install is in progress"
        );
    }

    #[test]
    fn display_leaves_ordinary_text_alone() {
        // The escaping is invisible for what a real lockfile and sibling hold.
        let err = PackageError::LinkTarget {
            problems: vec![LinkTargetProblem {
                package: "node_modules/@fuzdev/zap".to_string(),
                detail: "link target ../zap is package `zap`, but the lockfile names `@fuzdev/zap`"
                    .to_string(),
            }],
        };
        assert_eq!(
            err.to_string(),
            "1 linked package target(s) failed the link-target check:\n  node_modules/@fuzdev/zap · link target ../zap is package `zap`, but the lockfile names `@fuzdev/zap`"
        );
    }
}
