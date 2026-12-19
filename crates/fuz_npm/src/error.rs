//! fuzi error type + stable process exit codes.
//!
//! `exit_code` groups variants into stable classes so an agent (the
//! primary consumer) can branch on failure mode; the same taxonomy backs
//! `--json`. The set is intentionally small: one class per way the caller
//! must respond. The package engine's errors ride in
//! [`FuziError::Package`], whose code and kind are the engine's own.
//!
//! The payloads carry their strings **raw** — a lockfile key, a sibling's
//! `name`, a symlink's text are whatever someone else chose — and every
//! `Display` body passes each one through `escape_untrusted`, so a rendered
//! error holds no control or invisible character and exactly the lines fuzi
//! composed. The structured `--json` payload keeps the raw values.

use thiserror::Error;

use fuz_package::{PackageError, render_block};
use fuz_sys::text::escape_untrusted;

/// sysexits `EX_USAGE` — the exit code of [`FuziError::Usage`], and of a
/// command line the `fuzi` binary can't parse.
pub const EX_USAGE: u8 = 64;

/// sysexits `EX_NOINPUT` — the exit code of [`FuziError::MissingInput`].
pub const EX_NOINPUT: u8 = 66;

/// A project file fuzi reads from the project directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectFile {
    /// `package-lock.json` — the install source, read by every verb but
    /// `clean`.
    Lockfile,
    /// `package.json` — read only by the install's drift guard.
    Manifest,
}

impl ProjectFile {
    /// The file's name in the project directory.
    #[must_use]
    pub const fn file_name(self) -> &'static str {
        match self {
            Self::Lockfile => "package-lock.json",
            Self::Manifest => "package.json",
        }
    }

    /// What to do when the file is absent.
    #[must_use]
    pub const fn next_step(self) -> &'static str {
        match self {
            Self::Lockfile => {
                "fuzi installs from an existing lockfile and never resolves one — run fuzi in the project root, or create the lockfile with npm (npm install --package-lock-only)"
            }
            Self::Manifest => {
                "run fuzi in the project root, or pass --ignore-manifest to install the lockfile as-is without the drift check"
            }
        }
    }
}

impl std::fmt::Display for ProjectFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.file_name())
    }
}

/// Read `<dir>/<file>` to a string: an absent file is
/// [`FuziError::MissingInput`], any other failure [`PackageError::Io`].
///
/// Opened with [`fuz_sys::secure_file::open_regular_nonblocking`], following a
/// symlink as npm does: a FIFO, device, or directory at the path is refused as
/// "not a regular file" without blocking (a socket fails the open itself; a
/// FIFO with no writer would otherwise hang the open). The read is capped at
/// [`fuz_sys::limits::MAX_BUFFERED_SIZE`] — the file is parsed whole in
/// memory — and a file over it is refused, never truncated.
///
/// # Errors
///
/// Returns `MissingInput` when the file does not exist, `Io` otherwise — a
/// non-regular file and one over the cap included.
pub fn read_project_file(dir: &std::path::Path, file: ProjectFile) -> Result<String, FuziError> {
    project_file_text(file, read_project_bytes(dir, file)?)
}

/// [`read_project_file`] without the UTF-8 decode: the raw bytes, for a
/// caller that also hashes exactly what it parses (the lockfile digest the
/// install-state marker pins). Same open, cap, and errors.
///
/// # Errors
///
/// As [`read_project_file`], less the UTF-8 check.
pub fn read_project_bytes(dir: &std::path::Path, file: ProjectFile) -> Result<Vec<u8>, FuziError> {
    read_project_bytes_capped(dir, file, fuz_sys::limits::MAX_BUFFERED_SIZE)
}

/// Decode a project file's bytes as UTF-8, a failure being the read's
/// [`PackageError::Io`].
///
/// # Errors
///
/// [`PackageError::Io`] (`InvalidData`) when the bytes are not UTF-8.
pub fn project_file_text(file: ProjectFile, bytes: Vec<u8>) -> Result<String, FuziError> {
    String::from_utf8(bytes).map_err(|e| {
        PackageError::Io {
            what: project_file_read_what(file),
            source: std::io::Error::new(std::io::ErrorKind::InvalidData, e),
        }
        .into()
    })
}

/// The `what` of a failed project-file read.
const fn project_file_read_what(file: ProjectFile) -> &'static str {
    match file {
        ProjectFile::Lockfile => "read package-lock.json",
        ProjectFile::Manifest => "read package.json",
    }
}

/// [`read_project_file`] with the read cap a parameter, so a test can cross it
/// without writing the real cap's worth of bytes.
#[cfg(test)]
fn read_project_file_capped(
    dir: &std::path::Path,
    file: ProjectFile,
    cap: u64,
) -> Result<String, FuziError> {
    project_file_text(file, read_project_bytes_capped(dir, file, cap)?)
}

/// [`read_project_bytes`] with the read cap a parameter.
fn read_project_bytes_capped(
    dir: &std::path::Path,
    file: ProjectFile,
    cap: u64,
) -> Result<Vec<u8>, FuziError> {
    use std::io::Read as _;
    let io = |source| -> FuziError {
        PackageError::Io {
            what: project_file_read_what(file),
            source,
        }
        .into()
    };
    // The size found: the file's own, or a lower bound when the read itself
    // crossed the cap.
    let too_large = |found: String| {
        const MIB: u64 = 1024 * 1024;
        let human = if cap >= MIB && cap.is_multiple_of(MIB) {
            format!(" ({} MiB)", cap / MIB)
        } else {
            String::new()
        };
        io(std::io::Error::other(format!(
            "is {found} bytes, over fuzi's read cap of {cap} bytes{human}"
        )))
    };
    let path = dir.join(file.file_name());
    let (handle, meta) =
        fuz_sys::secure_file::open_regular_nonblocking(&path).map_err(|source| {
            if source.kind() == std::io::ErrorKind::NotFound {
                FuziError::MissingInput {
                    file,
                    dir: dir.to_path_buf(),
                }
            } else {
                io(source)
            }
        })?;
    if meta.len() > cap {
        return Err(too_large(meta.len().to_string()));
    }
    // `cap + 1` bytes, so a file that grew past the cap after the size check
    // (or a procfs-style file reporting size 0) is refused, not truncated.
    let mut bytes = Vec::new();
    handle
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > cap {
        return Err(too_large(format!("at least {}", bytes.len())));
    }
    Ok(bytes)
}

/// Top-level fuzi error.
#[derive(Debug, Error)]
pub enum FuziError {
    /// Bad CLI usage (e.g. an unknown `--omit` value).
    #[error("{}", escape_untrusted(.message))]
    Usage {
        /// What was wrong with the invocation.
        message: String,
    },

    /// A project file fuzi needs is absent from the project directory — no
    /// `package-lock.json`, or no `package.json` for the drift guard. Usually
    /// fuzi was run outside the project root.
    #[error(
        "no {file} in {}; {}",
        escape_untrusted(&.dir.display().to_string()),
        .file.next_step()
    )]
    MissingInput {
        /// Which file is absent.
        file: ProjectFile,
        /// The project directory it was looked for in.
        dir: std::path::PathBuf,
    },

    /// The lockfile could not be parsed or its version is unsupported.
    #[error("{}", escape_untrusted(.message))]
    Lockfile {
        /// What was wrong with the lockfile (teaching message: what · why · next step).
        message: String,
    },

    /// `package.json`'s declared dependencies differ from the lockfile. `npm ci`
    /// semantics: fuzi has no resolver, so it refuses rather than guess.
    /// `--ignore-manifest` installs the lock as-is. Carries the structured diff
    /// lines so `--json` can surface each mismatch.
    #[error(
        "package.json drifted from package-lock.json (run with --ignore-manifest to install the lock as-is):\n  {}",
        render_block(.diffs, |diff| escape_untrusted(diff))
    )]
    Drift {
        /// One human-readable line per manifest↔lock mismatch.
        diffs: Vec<String>,
    },

    /// One or more lockfile entries were refused at classify time (a shape,
    /// source, or name fuzi will not install). Carries every refusal found in a
    /// single pass (never fail-fast). Manifest drift is [`FuziError::Drift`].
    #[error("{}", crate::classify::render_refusals(.refusals))]
    Refused {
        /// Every refusal accumulated across the whole lockfile.
        refusals: Vec<crate::classify::Refusal>,
    },

    /// The HTTPS client fetching tarballs could not be built — this machine's
    /// TLS setup (its certificate trust store, say) is unusable.
    ///
    /// Deterministic, so **not** [`PackageError::Fetch`]: its `EX_TEMPFAIL`
    /// promises "re-run to retry", and a re-run builds the same client from the
    /// same configuration. `EX_CONFIG` (78) names who acts — whoever owns the
    /// host's TLS configuration — and no tarball was contacted.
    #[error(
        "could not initialize the HTTPS client fetching tarballs: {}; fix this machine's TLS setup (its CA certificate store) — re-running will not help (--offline installs from a warm cache without it)",
        escape_untrusted(.reason)
    )]
    HttpClient {
        /// The client builder's failure detail.
        reason: String,
    },

    /// This CPU lacks instructions the TLS provider needs, so the HTTPS
    /// client fetching tarballs can't be built.
    ///
    /// Its own variant rather than [`FuziError::HttpClient`], whose message
    /// points at the CA certificate store. `EX_CONFIG` (78) with it: every run
    /// on this machine fails the same way, and no tarball was contacted.
    #[error(transparent)]
    UnsupportedCpu(fuz_sys::tls::UnsupportedCpu),

    /// `fuzi verify` found the materialized `node_modules` diverging from the
    /// lockfile — no `node_modules` at all, a missing placement, a version
    /// mismatch, a host platform binary the lock cannot supply, a link (or a
    /// linked bin's `.bin` entry) that is not what install writes, or a parent
    /// directory that is not a real directory. Carries every problem in one
    /// pass; the human rendering groups them by kind and shows a few of each.
    ///
    /// The human rendering ends on [`VERIFY_FAILED_NEXT_STEP`], which the
    /// `--json` error carries as `next_step`.
    #[error(
        "node_modules does not match package-lock.json:\n  {}\n{VERIFY_FAILED_NEXT_STEP}",
        render_verify_problems(.problems)
    )]
    VerifyFailed {
        /// Every structural divergence found.
        problems: Vec<crate::verify::VerifyProblem>,
    },

    /// The registry has no package by this name: its metadata URL answered
    /// `404`.
    #[error("{} is not in the registry", escape_untrusted(.name))]
    PackageNotFound {
        /// The package name asked for.
        name: String,
    },

    /// The registry's metadata for a package has no such version, even after
    /// the one unconditional refetch a run allows per document
    /// ([`MetadataSession::version`](crate::MetadataSession::version)).
    #[error(
        "{}@{} is not in the registry's metadata (refetched once) — check the version, or wait for the registry to publish it",
        escape_untrusted(.name),
        escape_untrusted(.version)
    )]
    VersionNotFound {
        /// The package name.
        name: String,
        /// The version asked for.
        version: String,
    },

    /// The registry's metadata for a package didn't parse, or isn't the
    /// shape fuzi relies on: a name other than the one asked for, a version
    /// key that isn't a version, an `integrity` that doesn't parse, a
    /// timestamp that isn't one.
    #[error(
        "the registry's metadata for {} is malformed: {}",
        escape_untrusted(.name),
        escape_untrusted(.detail)
    )]
    PackumentMalformed {
        /// The package name.
        name: String,
        /// What was wrong, as given by the parser or the check that refused.
        detail: String,
    },

    /// `--offline` needs registry metadata the cache can't give: none is
    /// cached for the package, the cached copy failed its check, or it lacks
    /// the version asked for (which only a fetch could add). One text per
    /// cause.
    #[error("{}", render_offline_miss(.name, .cause))]
    OfflineMetadataMiss {
        /// The package name.
        name: String,
        /// Why the cache couldn't answer.
        cause: MetadataMissCause,
    },

    /// Fetching a package's registry metadata failed transiently — the
    /// connection, a timeout, a `5xx`, or a "not now" `408` / `429`. Shares
    /// [`PackageError::Fetch`]'s kind and exit code (75): re-running is the
    /// retry.
    #[error(
        "fetching the registry's metadata for {} failed (re-run to retry): {}",
        escape_untrusted(.name),
        escape_untrusted(.reason)
    )]
    MetadataFetch {
        /// The package name.
        name: String,
        /// What failed.
        reason: String,
    },

    /// The registry refused a package's metadata request outright — a refused
    /// redirect, a `4xx` other than `404` / `408` / `429`, an unsupported
    /// `Content-Encoding`, or a body over fuzi's cap. Shares
    /// [`PackageError::FetchPermanent`]'s kind and exit code (65).
    #[error(
        "fetching the registry's metadata for {} failed permanently (re-running will not help): {}",
        escape_untrusted(.name),
        escape_untrusted(.reason)
    )]
    MetadataFetchPermanent {
        /// The package name.
        name: String,
        /// What the registry answered.
        reason: String,
    },

    /// A registry signature by a key fuzi knows does not verify over
    /// `<name>@<version>:<integrity>`: the metadata changed after the
    /// registry signed it.
    #[error(
        "{}@{}: registry signature by {} does not verify — the metadata was altered after npm signed it; do not install it",
        escape_untrusted(.name),
        escape_untrusted(.version),
        escape_untrusted(.keyid)
    )]
    RegistrySignatureInvalid {
        /// The package name.
        name: String,
        /// The version.
        version: String,
        /// The signing key's id.
        keyid: String,
    },

    /// A version the lock pins by its integrity alone (an entry with no
    /// `resolved`) has another integrity in the registry's metadata: the
    /// lock came from another registry, or one of the two was altered, and
    /// the registry's is never taken in the lock's place.
    #[error(
        "{}@{}: package-lock.json pins integrity {}, but the registry's metadata gives {} — the lock came from another registry, or one of the two was altered; do not install it until you know which",
        escape_untrusted(.name),
        escape_untrusted(.version),
        escape_untrusted(.lock),
        escape_untrusted(.registry)
    )]
    LockIntegrityDiffers {
        /// The package name.
        name: String,
        /// The version.
        version: String,
        /// The lock's integrity (SRI).
        lock: String,
        /// The registry's integrity (SRI).
        registry: String,
    },

    /// `package-lock.json` gives one version copies with different
    /// integrities: the lock contradicts itself, and no copy is taken over
    /// another. Read with the lock, before anything is selected.
    #[error("{}", render_integrity_conflict(.name, .version, .copies))]
    LockIntegrityConflict {
        /// The package name.
        name: String,
        /// The version.
        version: String,
        /// Each distinct integrity with the first lock path carrying it, in
        /// lock key order: two or more.
        copies: Vec<LockIntegrityCopy>,
    },

    /// Packages that bundle their dependencies in a way fuzi does not model,
    /// found reading their tarballs as their lock is written: every problem
    /// of every such package (`resolve`'s bundle module).
    #[error("{}", crate::resolve::render_bundle_problems(.problems))]
    BundleUnmodeled {
        /// The problems, by package.
        problems: Vec<crate::resolve::BundleProblem>,
    },

    /// `fuzi.lock` refused by its reader: conflict markers, no JSON, a
    /// version this fuzi doesn't read, or a schema error. Never repaired.
    #[error(transparent)]
    FuziLock(#[from] fuz_package::LockReadError),

    /// A version's metadata carries no registry signature at all.
    #[error(
        "{}@{} carries no registry signature",
        escape_untrusted(.name),
        escape_untrusted(.version)
    )]
    RegistrySignatureMissing {
        /// The package name.
        name: String,
        /// The version.
        version: String,
    },

    /// A version is signed only by keys this fuzi doesn't ship.
    #[error(
        "{}@{} is signed by {}, a key this fuzi does not know — if npm rotated its keys, upgrade fuzi",
        escape_untrusted(.name),
        escape_untrusted(.version),
        escape_untrusted(.keyid)
    )]
    RegistryKeyUnknown {
        /// The package name.
        name: String,
        /// The version.
        version: String,
        /// The first unknown key's id.
        keyid: String,
    },

    /// A version published at or after the end of its signing key's validity
    /// — a key npm retired signed it anyway.
    #[error(
        "{}@{}: registry signature by {}, a key npm retired on {}, is on a version published after that — do not install it",
        escape_untrusted(.name),
        escape_untrusted(.version),
        escape_untrusted(.keyid),
        escape_untrusted(.expired)
    )]
    RegistryKeyExpired {
        /// The package name.
        name: String,
        /// The version.
        version: String,
        /// The retired key's id.
        keyid: String,
        /// When the key's validity ended (RFC 3339).
        expired: String,
    },

    /// The resolver refused the graph: every refusal, each with its
    /// approved text, then the one combined allowance block
    /// ([`Unresolvable`](crate::Unresolvable)'s rendering). Exit 75 when
    /// every refusal is a cooldown that waiting fixes, else 65.
    #[error("{0}")]
    Unresolvable(Box<crate::Unresolvable>),

    /// The `"fuz"` block of `package.json` is invalid: one line per problem.
    #[error("{}", render_block_lines(.issues))]
    PolicyInvalid {
        /// Every problem found.
        issues: Vec<crate::PolicyIssue>,
    },

    /// The project declares what fuzi does not model: a `package.json`
    /// field that changes how npm resolves or links (`overrides`,
    /// `workspaces`, `packageExtensions`, …), or a root `.npm-extension`
    /// file. One line each.
    #[error("{}", render_unmodeled(.fields))]
    UnmodeledField {
        /// What is present; each is named on the wire by
        /// [`Unmodeled::name`].
        fields: Vec<Unmodeled>,
    },

    /// A package-engine error — the fetch phase, the cache, the staging tree,
    /// or `node_modules` materialization. Its exit code and kind are the
    /// engine's own.
    #[error(transparent)]
    Package(#[from] PackageError),
}

/// Why [`FuziError::OfflineMetadataMiss`] found nothing usable in the cache.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataMissCause {
    /// Nothing is cached for the package.
    Absent,
    /// The cached entry failed its check (header, length, blake3, or parse) —
    /// an online run replaces it.
    Corrupt,
    /// The cached metadata lacks the version asked for; only a fetch could
    /// add it.
    Stale {
        /// The version asked for, raw.
        version: String,
    },
}

impl MetadataMissCause {
    /// The cause's `--json` name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Corrupt => "corrupt",
            Self::Stale { .. } => "stale",
        }
    }
}

/// One integrity a [`FuziError::LockIntegrityConflict`] found, raw.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LockIntegrityCopy {
    /// The lock key of the first copy carrying it
    /// (`node_modules/x/node_modules/y`).
    pub path: String,
    /// The `integrity` as that copy wrote it.
    pub integrity: String,
}

/// [`FuziError::OfflineMetadataMiss`]'s text for its cause.
fn render_offline_miss(name: &str, cause: &MetadataMissCause) -> String {
    let name = escape_untrusted(name);
    match cause {
        MetadataMissCause::Absent => {
            format!("metadata for {name} is not cached (re-run without --offline to fetch it)")
        }
        MetadataMissCause::Corrupt => format!(
            "the cached metadata for {name} failed its check (re-run without --offline to replace it)"
        ),
        MetadataMissCause::Stale { version } => format!(
            "the cached metadata for {name} lacks {} (re-run without --offline to refetch it)",
            escape_untrusted(version)
        ),
    }
}

/// [`FuziError::LockIntegrityConflict`]'s text: "two" for two copies, the
/// numeral past that.
fn render_integrity_conflict(name: &str, version: &str, copies: &[LockIntegrityCopy]) -> String {
    let count = if copies.len() == 2 {
        "two".to_string()
    } else {
        copies.len().to_string()
    };
    let listed = copies
        .iter()
        .map(|copy| {
            format!(
                "{} at {}",
                escape_untrusted(&copy.integrity),
                escape_untrusted(&copy.path)
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "{}@{}: package-lock.json pins {count} integrities for this version ({listed}) — the lock contradicts itself, so one copy was altered; do not install it until you know which",
        escape_untrusted(name),
        escape_untrusted(version),
    )
}

/// What to do about a [`FuziError::VerifyFailed`]: a forced install rebuilds
/// the whole tree, where a plain one may find the install-state marker
/// matching and change nothing.
pub const VERIFY_FAILED_NEXT_STEP: &str = "`fuzi install --force` repairs the tree";

/// Each init failure to its own variant: a CPU the TLS provider can't run on
/// is not a trust-store problem, and its message must not say it is.
impl From<crate::registry_http::ClientInitError> for FuziError {
    fn from(e: crate::registry_http::ClientInitError) -> Self {
        use crate::registry_http::ClientInitError;
        match e {
            ClientInitError::UnsupportedCpu(cpu) => Self::UnsupportedCpu(cpu),
            ClientInitError::Build { reason } => Self::HttpClient { reason },
        }
    }
}

/// The engine's fetch-and-materialize failure: an engine error as itself, the
/// source's init failure as that source's own error.
impl<E> From<fuz_package::InstallError<E>> for FuziError
where
    Self: From<E>,
{
    fn from(e: fuz_package::InstallError<E>) -> Self {
        match e {
            fuz_package::InstallError::Package(e) => Self::Package(e),
            fuz_package::InstallError::SourceInit(e) => e.into(),
        }
    }
}

/// A source that can't fail to build (the test fixture) has no init error.
impl From<std::convert::Infallible> for FuziError {
    fn from(never: std::convert::Infallible) -> Self {
        match never {}
    }
}

impl FuziError {
    /// Stable process exit code for this error's class (sysexits-style).
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage { .. } => EX_USAGE,
            // EX_DATAERR — well-formed-but-wrong data, none blind-retryable (the
            // input must be fixed): a malformed/unsupported lockfile
            // (`Lockfile`), manifest↔lock `Drift`, or content fuzi refuses
            // (`Refused`) — the class the engine's hash violations share.
            //
            // `VerifyFailed` joins the class too: a tree that diverges from the
            // lock is well-formed-but-wrong state.
            Self::Lockfile { .. }
            | Self::FuziLock(_)
            | Self::Drift { .. }
            | Self::Refused { .. }
            | Self::VerifyFailed { .. }
            // EX_DATAERR too: the registry's answer about a package — absent,
            // lacking the version, malformed, or refusing the request — which
            // a re-run gets again.
            | Self::PackageNotFound { .. }
            | Self::VersionNotFound { .. }
            | Self::PackumentMalformed { .. }
            | Self::MetadataFetchPermanent { .. }
            // And the registry's signatures: bytes not to trust.
            | Self::RegistrySignatureInvalid { .. }
            | Self::LockIntegrityDiffers { .. }
            | Self::LockIntegrityConflict { .. }
            | Self::RegistrySignatureMissing { .. }
            | Self::RegistryKeyUnknown { .. }
            | Self::RegistryKeyExpired { .. }
            // The project's own inputs, as fuzi reads them for a resolve.
            | Self::PolicyInvalid { .. }
            | Self::UnmodeledField { .. }
            | Self::BundleUnmodeled { .. } => 65,
            // 65, or 75 when waiting out the cooldown fixes every refusal.
            Self::Unresolvable(u) => u.exit_code(),
            // EX_UNAVAILABLE — what `--offline` can't reach, as the engine's
            // `offline_cache_miss`.
            Self::OfflineMetadataMiss { .. } => 69,
            // EX_TEMPFAIL, as the engine's `fetch`.
            Self::MetadataFetch { .. } => 75,
            Self::MissingInput { .. } => EX_NOINPUT,
            // EX_CONFIG — the host must change (its TLS client setup, or a CPU
            // the TLS provider can run on); a re-run fails the same way.
            Self::HttpClient { .. } | Self::UnsupportedCpu(_) => 78,
            Self::Package(e) => e.exit_code(),
        }
    }

    /// A stable machine-readable kind string for the `--json` error contract.
    ///
    /// Finer-grained than [`exit_code`](Self::exit_code) (several variants share a
    /// code), so an agent can branch on the precise failure mode — e.g. distinguish
    /// `drift` from a bad `lockfile`, or at-rest `cache_tampered` from a fetch-time
    /// `integrity_mismatch`, even though each pair shares exit 65.
    #[must_use]
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Usage { .. } => "usage",
            Self::MissingInput { .. } => "missing_input",
            Self::Lockfile { .. } | Self::FuziLock(_) => "lockfile",
            Self::Drift { .. } => "drift",
            Self::Refused { .. } => "refused",
            Self::BundleUnmodeled { .. } => "bundle_unmodeled",
            Self::HttpClient { .. } => "http_client",
            Self::UnsupportedCpu(_) => "unsupported_cpu",
            Self::VerifyFailed { .. } => "verify_failed",
            Self::PackageNotFound { .. } => "package_not_found",
            Self::VersionNotFound { .. } => "version_not_found",
            Self::PackumentMalformed { .. } => "packument_malformed",
            Self::OfflineMetadataMiss { .. } => "offline_metadata_miss",
            // The engine's fetch kinds: an agent branches on the class of
            // failure, which is the same for a tarball and a packument.
            Self::MetadataFetch { .. } => "fetch",
            Self::MetadataFetchPermanent { .. } => "fetch_permanent",
            Self::RegistrySignatureInvalid { .. } => "registry_signature_invalid",
            Self::LockIntegrityDiffers { .. } => "lock_integrity_differs",
            Self::LockIntegrityConflict { .. } => "lock_integrity_conflict",
            Self::RegistrySignatureMissing { .. } => "registry_signature_missing",
            Self::RegistryKeyUnknown { .. } => "registry_key_unknown",
            Self::RegistryKeyExpired { .. } => "registry_key_expired",
            Self::Unresolvable(_) => "unresolvable",
            Self::PolicyInvalid { .. } => "policy_invalid",
            Self::UnmodeledField { .. } => "unmodeled_field",
            Self::Package(e) => e.kind(),
        }
    }
}

/// One rendered line per policy problem.
fn render_block_lines(issues: &[crate::PolicyIssue]) -> String {
    issues
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// What [`FuziError::UnmodeledField`] names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unmodeled {
    /// A root `package.json` field, as named there.
    Field(String),
    /// `directories.bin` without `bin`: npm links every file in that
    /// directory, read from disk.
    DirectoriesBin,
    /// A root `.npm-extension.mjs` or `.npm-extension.cjs`, which npm runs
    /// to rewrite the manifests it resolves.
    ExtensionFile(&'static str),
}

impl Unmodeled {
    /// The name the wire carries: the field or `directories.bin` in
    /// `fields`, the file's name in `files` ([`unmodeled_json`]).
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Field(field) => field,
            Self::DirectoriesBin => "directories.bin",
            Self::ExtensionFile(file) => file,
        }
    }

    /// Whether this is a root file rather than a `package.json` field.
    #[must_use]
    pub const fn is_file(&self) -> bool {
        matches!(self, Self::ExtensionFile(_))
    }
}

/// [`FuziError::UnmodeledField`]'s members in a JSON error: `fields`, the
/// `package.json` fields, always; `files`, the root files, only when
/// there are any.
#[must_use]
pub fn unmodeled_json(items: &[Unmodeled]) -> serde_json::Map<String, serde_json::Value> {
    let names = |files: bool| -> Vec<serde_json::Value> {
        items
            .iter()
            .filter(|item| item.is_file() == files)
            .map(|item| item.name().into())
            .collect()
    };
    let mut members = serde_json::Map::new();
    members.insert("fields".to_string(), names(false).into());
    let files = names(true);
    if !files.is_empty() {
        members.insert("files".to_string(), files.into());
    }
    members
}

/// One line per unmodeled input, each its approved text.
fn render_unmodeled(fields: &[Unmodeled]) -> String {
    fields
        .iter()
        .map(|unmodeled| match unmodeled {
            Unmodeled::Field(field) => format!(
                "package.json declares \"{}\", which fuzi does not model — remove it, or install with npm",
                escape_untrusted(field)
            ),
            Unmodeled::DirectoriesBin => "package.json declares \"directories.bin\" without \"bin\", which fuzi does not model — declare \"bin\", or install with npm".to_string(),
            Unmodeled::ExtensionFile(file) => format!(
                "{file} at the project root changes how npm resolves, which fuzi does not model — remove it, or install with npm"
            ),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Example lines shown per problem kind in the human `fuzi verify` failure
/// before the rest collapse to `… (+N more)` — a tree missing hundreds of
/// packages reads as a summary, not a wall. `--json` carries every problem.
const VERIFY_EXAMPLE_CAP: usize = 8;

/// Render structured verify problems into the human-readable block: grouped
/// by kind in first-seen order, each group a `kind (n):` heading over at most
/// [`VERIFY_EXAMPLE_CAP`] `package · detail` lines.
fn render_verify_problems(problems: &[crate::verify::VerifyProblem]) -> String {
    use std::fmt::Write as _;
    let mut groups: Vec<(
        crate::verify::VerifyProblemKind,
        Vec<&crate::verify::VerifyProblem>,
    )> = Vec::new();
    for p in problems {
        match groups.iter_mut().find(|(kind, _)| *kind == p.kind) {
            Some((_, group)) => group.push(p),
            None => groups.push((p.kind, vec![p])),
        }
    }
    let mut out = Vec::new();
    for (kind, group) in &groups {
        let mut block = format!("{} ({}):", kind.as_str(), group.len());
        for p in group.iter().take(VERIFY_EXAMPLE_CAP) {
            // Writing to a String is infallible.
            let _ = write!(
                block,
                "\n    {} · {}",
                escape_untrusted(&p.package),
                escape_untrusted(&p.detail)
            );
        }
        if group.len() > VERIFY_EXAMPLE_CAP {
            let _ = write!(
                block,
                "\n    … (+{} more)",
                group.len() - VERIFY_EXAMPLE_CAP
            );
        }
        out.push(block);
    }
    out.join("\n  ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuz_package::{
        CorruptCacheItem, FetchFailure, IntegrityMismatchItem, LinkTargetProblem,
        NodeModulesObstruction, StagingEntry,
    };

    /// A FIFO `package-lock.json` / `package.json` is refused as not a regular
    /// file, without blocking: a plain open would wait for a writer forever.
    /// Run on a thread with a deadline so a regression fails, not hangs.
    #[test]
    fn a_fifo_project_file_is_refused_without_blocking() {
        for file in [ProjectFile::Lockfile, ProjectFile::Manifest] {
            let dir = tempfile::tempdir().unwrap();
            nix::unistd::mkfifo(
                &dir.path().join(file.file_name()),
                nix::sys::stat::Mode::S_IRWXU,
            )
            .unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let path = dir.path().to_path_buf();
            std::thread::spawn(move || tx.send(read_project_file(&path, file)).unwrap());
            let err = rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("read blocked on a FIFO project file")
                .unwrap_err();
            assert!(
                matches!(err, FuziError::Package(PackageError::Io { .. })),
                "{err:?}"
            );
            assert_eq!(err.exit_code(), 74);
            let message = err.to_string();
            assert!(message.contains("not a regular file"), "{message}");
            assert!(message.contains(file.file_name()), "{message}");
        }
    }

    /// An absent project file stays the missing-input class (66).
    #[test]
    fn an_absent_project_file_is_missing_input() {
        let dir = tempfile::tempdir().unwrap();
        let err = read_project_file(dir.path(), ProjectFile::Lockfile).unwrap_err();
        assert!(matches!(err, FuziError::MissingInput { .. }), "{err:?}");
        assert_eq!(err.exit_code(), EX_NOINPUT);
    }

    /// The cap admits a file of exactly `cap` bytes and refuses one byte more
    /// — refused, never truncated into a parse of the prefix.
    #[test]
    fn a_project_file_over_the_cap_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("package-lock.json");
        std::fs::write(&path, b"12345").unwrap();
        assert_eq!(
            read_project_file_capped(dir.path(), ProjectFile::Lockfile, 5).unwrap(),
            "12345"
        );
        std::fs::write(&path, b"123456").unwrap();
        let err = read_project_file_capped(dir.path(), ProjectFile::Lockfile, 5).unwrap_err();
        assert!(
            matches!(err, FuziError::Package(PackageError::Io { .. })),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "read package-lock.json: is 6 bytes, over fuzi's read cap of 5 bytes"
        );
    }

    /// The bound holds on the read itself, not only the size check: a procfs
    /// file reports size 0 (as a file that grew after the check would read
    /// past its reported size), and is still refused past the cap.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_cap_bounds_the_read_not_only_the_size_check() {
        let dir = tempfile::tempdir().unwrap();
        let status = std::path::Path::new("/proc/self/status");
        assert_eq!(std::fs::metadata(status).unwrap().len(), 0);
        std::os::unix::fs::symlink(status, dir.path().join("package.json")).unwrap();
        let err = read_project_file_capped(dir.path(), ProjectFile::Manifest, 16).unwrap_err();
        assert_eq!(
            err.to_string(),
            "read package.json: is at least 17 bytes, over fuzi's read cap of 16 bytes"
        );
        // Under a cap it fits, the symlink is followed and the file read whole.
        let text = read_project_file_capped(dir.path(), ProjectFile::Manifest, 1 << 20).unwrap();
        assert!(text.contains("Pid:"), "{text}");
    }

    /// The public reader carries the real cap: a sparse file one byte over
    /// `MAX_BUFFERED_SIZE` is refused.
    #[test]
    fn read_project_file_caps_at_the_buffered_ceiling() {
        let dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(dir.path().join("package-lock.json")).unwrap();
        file.set_len(fuz_sys::limits::MAX_BUFFERED_SIZE + 1)
            .unwrap();
        let err = read_project_file(dir.path(), ProjectFile::Lockfile).unwrap_err();
        assert_eq!(
            err.to_string(),
            "read package-lock.json: is 104857601 bytes, over fuzi's read cap of 104857600 bytes (100 MiB)"
        );
    }

    /// Every variant that carries text someone else chose, with that text
    /// hostile: an escape sequence, a newline that would forge a line, a bidi
    /// override, a C1 control. The rendered error holds none of it raw, and has
    /// exactly the lines fuzi composed.
    #[test]
    fn display_escapes_every_untrusted_field() {
        use crate::classify::{Refusal, RefuseReason};
        use crate::verify::{VerifyProblem, VerifyProblemKind};
        use fuz_package::InstallPath;
        use fuz_sys::text::is_unprintable;

        const EVIL: &str = "x\u{1b}[2J\n  forged · line\u{202e}\u{9b}31m\r";
        let evil = || EVIL.to_string();
        // (error, lines the message has when every field is one line)
        let cases: Vec<(FuziError, usize)> = vec![
            (FuziError::Usage { message: evil() }, 1),
            (
                FuziError::Package(PackageError::Io {
                    what: "x",
                    source: std::io::Error::other(evil()),
                }),
                1,
            ),
            (FuziError::Lockfile { message: evil() }, 1),
            (
                FuziError::MissingInput {
                    file: ProjectFile::Lockfile,
                    dir: std::path::PathBuf::from(EVIL),
                },
                1,
            ),
            (
                FuziError::Package(PackageError::StagingIncomplete {
                    missing: StagingEntry::PackageDir,
                    path: std::path::PathBuf::from(EVIL),
                }),
                1,
            ),
            (
                FuziError::Drift {
                    diffs: vec![evil(), evil()],
                },
                3,
            ),
            (
                FuziError::Refused {
                    refusals: vec![
                        Refusal {
                            path: InstallPath::new(EVIL),
                            reason: RefuseReason::InvalidNameCharacter(evil()),
                        },
                        Refusal {
                            path: InstallPath::new(EVIL),
                            reason: RefuseReason::MalformedLink(evil()),
                        },
                    ],
                },
                5,
            ),
            (
                FuziError::Package(PackageError::Fetch {
                    failures: vec![FetchFailure {
                        package: evil(),
                        reason: evil(),
                    }],
                }),
                2,
            ),
            (
                FuziError::Package(PackageError::FetchPermanent {
                    failures: vec![FetchFailure {
                        package: evil(),
                        reason: evil(),
                    }],
                }),
                2,
            ),
            (
                FuziError::Package(PackageError::IntegrityMismatch {
                    mismatches: vec![IntegrityMismatchItem {
                        package: evil(),
                        expected: evil(),
                        actual: evil(),
                    }],
                }),
                2,
            ),
            (
                FuziError::Package(PackageError::OfflineCacheMiss {
                    packages: vec![evil(), evil()],
                }),
                3,
            ),
            (
                FuziError::Package(PackageError::Extract {
                    package: evil(),
                    source: fuz_package::ArchiveError::Io(std::io::Error::other(evil())),
                }),
                1,
            ),
            (
                FuziError::Package(PackageError::CacheTampered { package: evil() }),
                1,
            ),
            (FuziError::HttpClient { reason: evil() }, 1),
            (
                FuziError::Package(PackageError::TlsCertificate {
                    host: evil(),
                    reason: evil(),
                }),
                1,
            ),
            (
                FuziError::Package(PackageError::OfflineCacheCorrupt {
                    entries: vec![CorruptCacheItem {
                        package: evil(),
                        path: evil(),
                    }],
                }),
                2,
            ),
            (
                FuziError::Package(PackageError::UnsafeStagingPath { key: evil() }),
                1,
            ),
            (
                FuziError::Package(PackageError::LinkTarget {
                    problems: vec![LinkTargetProblem {
                        package: evil(),
                        detail: evil(),
                    }],
                }),
                2,
            ),
            (
                FuziError::VerifyFailed {
                    problems: vec![VerifyProblem {
                        package: evil(),
                        kind: VerifyProblemKind::LinkMismatch,
                        detail: evil(),
                    }],
                },
                4,
            ),
            (FuziError::PackageNotFound { name: evil() }, 1),
            (
                FuziError::VersionNotFound {
                    name: evil(),
                    version: evil(),
                },
                1,
            ),
            (
                FuziError::PackumentMalformed {
                    name: evil(),
                    detail: evil(),
                },
                1,
            ),
            (
                FuziError::OfflineMetadataMiss {
                    name: evil(),
                    cause: MetadataMissCause::Corrupt,
                },
                1,
            ),
            (
                FuziError::OfflineMetadataMiss {
                    name: evil(),
                    cause: MetadataMissCause::Stale { version: evil() },
                },
                1,
            ),
            (
                FuziError::LockIntegrityConflict {
                    name: evil(),
                    version: evil(),
                    copies: vec![
                        LockIntegrityCopy {
                            path: evil(),
                            integrity: evil(),
                        },
                        LockIntegrityCopy {
                            path: evil(),
                            integrity: evil(),
                        },
                    ],
                },
                1,
            ),
            (
                FuziError::MetadataFetch {
                    name: evil(),
                    reason: evil(),
                },
                1,
            ),
            (
                FuziError::MetadataFetchPermanent {
                    name: evil(),
                    reason: evil(),
                },
                1,
            ),
        ];
        for (err, lines) in &cases {
            let shown = err.to_string();
            let kind = err.kind();
            assert!(
                !shown.chars().any(|c| c != '\n' && is_unprintable(c)),
                "{kind}: {shown:?}"
            );
            assert_eq!(shown.lines().count(), *lines, "{kind}: {shown:?}");
            assert!(shown.contains("\\u{1b}[2J\\n"), "{kind}: {shown:?}");
        }
    }

    /// The owner-approved texts, verbatim.
    #[test]
    fn registry_metadata_texts() {
        let cases = [
            (
                FuziError::PackageNotFound {
                    name: "@s/a".into(),
                },
                "@s/a is not in the registry",
            ),
            (
                FuziError::VersionNotFound {
                    name: "@s/a".into(),
                    version: "1.2.3".into(),
                },
                "@s/a@1.2.3 is not in the registry's metadata (refetched once) — check the version, or wait for the registry to publish it",
            ),
            (
                FuziError::PackumentMalformed {
                    name: "@s/a".into(),
                    detail: "version key \"x\" is not a version".into(),
                },
                "the registry's metadata for @s/a is malformed: version key \"x\" is not a version",
            ),
            (
                FuziError::OfflineMetadataMiss {
                    name: "@s/a".into(),
                    cause: MetadataMissCause::Absent,
                },
                "metadata for @s/a is not cached (re-run without --offline to fetch it)",
            ),
            (
                FuziError::OfflineMetadataMiss {
                    name: "@s/a".into(),
                    cause: MetadataMissCause::Corrupt,
                },
                "the cached metadata for @s/a failed its check (re-run without --offline to replace it)",
            ),
            (
                FuziError::OfflineMetadataMiss {
                    name: "@s/a".into(),
                    cause: MetadataMissCause::Stale {
                        version: "1.2.3".into(),
                    },
                },
                "the cached metadata for @s/a lacks 1.2.3 (re-run without --offline to refetch it)",
            ),
        ];
        for (err, text) in cases {
            assert_eq!(err.to_string(), text);
        }
    }

    /// The owner-approved text, verbatim: "two" for two integrities, the
    /// numeral past that, each with its first path.
    #[test]
    fn lock_integrity_conflict_text() {
        let copy = |path: &str, integrity: &str| LockIntegrityCopy {
            path: path.into(),
            integrity: integrity.into(),
        };
        let err = |copies| FuziError::LockIntegrityConflict {
            name: "@s/a".into(),
            version: "1.2.3".into(),
            copies,
        };
        assert_eq!(
            err(vec![
                copy("node_modules/@s/a", "sha512-AA=="),
                copy("node_modules/x/node_modules/@s/a", "sha512-BB=="),
            ])
            .to_string(),
            "@s/a@1.2.3: package-lock.json pins two integrities for this version (sha512-AA== at node_modules/@s/a, sha512-BB== at node_modules/x/node_modules/@s/a) — the lock contradicts itself, so one copy was altered; do not install it until you know which",
        );
        assert_eq!(
            err(vec![
                copy("node_modules/@s/a", "sha512-AA=="),
                copy("node_modules/x/node_modules/@s/a", "sha512-BB=="),
                copy("node_modules/y/node_modules/@s/a", "sha512-CC=="),
            ])
            .to_string(),
            "@s/a@1.2.3: package-lock.json pins 3 integrities for this version (sha512-AA== at node_modules/@s/a, sha512-BB== at node_modules/x/node_modules/@s/a, sha512-CC== at node_modules/y/node_modules/@s/a) — the lock contradicts itself, so one copy was altered; do not install it until you know which",
        );
    }

    #[test]
    fn missing_input_names_the_file_the_dir_and_the_next_step() {
        let err = FuziError::MissingInput {
            file: ProjectFile::Lockfile,
            dir: "/home/u/proj".into(),
        };
        assert_eq!(
            err.to_string(),
            format!(
                "no package-lock.json in /home/u/proj; {}",
                ProjectFile::Lockfile.next_step()
            )
        );
        assert!(err.to_string().contains("npm install --package-lock-only"));
    }

    /// The full agent-facing taxonomy: every variant's `(exit_code, kind)` pair.
    /// `kind` is the stable `--json` contract, pinned directly here:
    /// a renamed kind or a drifted code (e.g. flipping `cache_tampered`
    /// off the shared-65 with `integrity_mismatch`) turns this red. `Extract`
    /// is covered above (its code is computed, not a constant).
    #[test]
    fn exit_code_and_kind_taxonomy_is_stable() {
        let cases: &[(FuziError, u8, &str)] = &[
            (
                FuziError::Usage {
                    message: "x".into(),
                },
                64,
                "usage",
            ),
            (
                FuziError::Package(PackageError::Io {
                    what: "x",
                    source: std::io::Error::other("x"),
                }),
                74,
                "io",
            ),
            (
                FuziError::Lockfile {
                    message: "x".into(),
                },
                65,
                "lockfile",
            ),
            (
                FuziError::BundleUnmodeled {
                    problems: Vec::new(),
                },
                65,
                "bundle_unmodeled",
            ),
            (
                FuziError::FuziLock(fuz_package::LockReadError::NotObject { tool: "fuzi" }),
                65,
                "lockfile",
            ),
            (
                FuziError::MissingInput {
                    file: ProjectFile::Manifest,
                    dir: "/p".into(),
                },
                66,
                "missing_input",
            ),
            (FuziError::Drift { diffs: vec![] }, 65, "drift"),
            (FuziError::Refused { refusals: vec![] }, 65, "refused"),
            (
                FuziError::Package(PackageError::IntegrityMismatch { mismatches: vec![] }),
                65,
                "integrity_mismatch",
            ),
            (
                FuziError::Package(PackageError::CacheTampered {
                    package: "x".into(),
                }),
                65,
                "cache_tampered",
            ),
            (
                FuziError::VerifyFailed { problems: vec![] },
                65,
                "verify_failed",
            ),
            (
                FuziError::Package(PackageError::LinkTarget { problems: vec![] }),
                65,
                "link_target",
            ),
            (
                FuziError::Package(PackageError::OfflineCacheMiss { packages: vec![] }),
                69,
                "offline_cache_miss",
            ),
            // Deliberately NOT 69: a tampered entry is not a cold miss.
            (
                FuziError::Package(PackageError::OfflineCacheCorrupt { entries: vec![] }),
                65,
                "offline_cache_corrupt",
            ),
            (
                FuziError::Package(PackageError::Fetch { failures: vec![] }),
                75,
                "fetch",
            ),
            // Shares 75 with `Fetch`: an interrupted install changed nothing,
            // so re-running is the whole remedy.
            (
                FuziError::Package(PackageError::Interrupted),
                75,
                "interrupted",
            ),
            // Shares 75 too: another process cut into the staging tree, nothing
            // was published, and a re-run without it succeeds.
            (
                FuziError::Package(PackageError::StagingIncomplete {
                    missing: StagingEntry::Root,
                    path: "/p/.fuzi-installing-0".into(),
                }),
                75,
                "staging_incomplete",
            ),
            // Deliberately NOT 75: the same client config fails the same way.
            (
                FuziError::HttpClient { reason: "x".into() },
                78,
                "http_client",
            ),
            // Deliberately NOT 75: the CPU is the same on a re-run.
            (
                FuziError::UnsupportedCpu(fuz_sys::tls::UnsupportedCpu),
                78,
                "unsupported_cpu",
            ),
            // Deliberately NOT 75: a rejected certificate is rejected again on
            // a re-run — the trust (or the proxy) must change.
            (
                FuziError::Package(PackageError::TlsCertificate {
                    host: "x".into(),
                    reason: "y".into(),
                }),
                78,
                "tls_certificate",
            ),
            // Deliberately NOT 75: a 4xx is not "re-run to retry".
            (
                FuziError::Package(PackageError::FetchPermanent { failures: vec![] }),
                65,
                "fetch_permanent",
            ),
            (
                FuziError::Package(PackageError::InsufficientSpace {
                    needed: 1,
                    available: 0,
                }),
                73,
                "insufficient_space",
            ),
            (
                FuziError::Package(PackageError::NodeModulesNotDirectory {
                    kind: NodeModulesObstruction::File,
                }),
                73,
                "node_modules_not_directory",
            ),
            (
                FuziError::Package(PackageError::NodeModulesMountPoint),
                73,
                "node_modules_mount_point",
            ),
            (
                FuziError::Package(PackageError::NodeModulesNotRenameable),
                73,
                "node_modules_not_renameable",
            ),
            (
                FuziError::Package(PackageError::UnsafeStagingPath { key: "/abs".into() }),
                73,
                "unsafe_staging_path",
            ),
            (
                FuziError::PackageNotFound { name: "a".into() },
                65,
                "package_not_found",
            ),
            (
                FuziError::VersionNotFound {
                    name: "a".into(),
                    version: "1.0.0".into(),
                },
                65,
                "version_not_found",
            ),
            (
                FuziError::PackumentMalformed {
                    name: "a".into(),
                    detail: "d".into(),
                },
                65,
                "packument_malformed",
            ),
            (
                FuziError::OfflineMetadataMiss {
                    name: "a".into(),
                    cause: MetadataMissCause::Absent,
                },
                69,
                "offline_metadata_miss",
            ),
            // A packument fetch shares the tarball fetch's kinds and codes.
            (
                FuziError::MetadataFetch {
                    name: "a".into(),
                    reason: "r".into(),
                },
                75,
                "fetch",
            ),
            (
                FuziError::MetadataFetchPermanent {
                    name: "a".into(),
                    reason: "r".into(),
                },
                65,
                "fetch_permanent",
            ),
            (
                FuziError::RegistrySignatureInvalid {
                    name: "a".into(),
                    version: "1.0.0".into(),
                    keyid: "k".into(),
                },
                65,
                "registry_signature_invalid",
            ),
            (
                FuziError::LockIntegrityDiffers {
                    name: "a".into(),
                    version: "1.0.0".into(),
                    lock: "sha512-AA==".into(),
                    registry: "sha512-BB==".into(),
                },
                65,
                "lock_integrity_differs",
            ),
            (
                FuziError::LockIntegrityConflict {
                    name: "a".into(),
                    version: "1.0.0".into(),
                    copies: vec![
                        LockIntegrityCopy {
                            path: "node_modules/a".into(),
                            integrity: "sha512-AA==".into(),
                        },
                        LockIntegrityCopy {
                            path: "node_modules/b/node_modules/a".into(),
                            integrity: "sha512-BB==".into(),
                        },
                    ],
                },
                65,
                "lock_integrity_conflict",
            ),
            (
                FuziError::RegistrySignatureMissing {
                    name: "a".into(),
                    version: "1.0.0".into(),
                },
                65,
                "registry_signature_missing",
            ),
            (
                FuziError::RegistryKeyUnknown {
                    name: "a".into(),
                    version: "1.0.0".into(),
                    keyid: "k".into(),
                },
                65,
                "registry_key_unknown",
            ),
            (
                FuziError::RegistryKeyExpired {
                    name: "a".into(),
                    version: "1.0.0".into(),
                    keyid: "k".into(),
                    expired: "2025-01-29T00:00:00.000Z".into(),
                },
                65,
                "registry_key_expired",
            ),
        ];
        for (err, code, kind) in cases {
            assert_eq!(err.exit_code(), *code, "exit_code for {kind}");
            assert_eq!(err.kind(), *kind, "kind for {kind}");
        }
    }
}
