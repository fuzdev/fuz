//! fuz npm bridge — the lockfile-driven npm installer's npm half.
//!
//! Reads an existing `package-lock.json` (v2 or v3) into the package engine's
//! format-agnostic `InstallPlan` (`fuz_package`), supplies the npm registry
//! tarball source, and wires the two into `install`. The `fuzi` binary is a
//! thin CLI over this crate and the engine.
//!
//! The npm trees fuzi installs are *unsealed* (trust-anchored by npm's own
//! `integrity` metadata, not an @fuzdev signature); the fuzi binary itself
//! is sealed.
//!
//! # Pipeline and extension points
//!
//! `read_lockfile` reads the lockfile (a bounded read, then `parse_lockfile`:
//! lenient serde + the `lockfileVersion` gate; an install also digests the
//! bytes it parsed, for the install-state marker); then the pure stages:
//! `parse_lockfile` → the copies check (`lock_copies`: a lock whose copies
//! of one version disagree on integrity refuses) → `classify` (per-entry
//! disposition, accumulating refusals rather than failing fast) →
//! `build_plan` (assemble the
//! dedup-by-content-hash `fetch_set`, the depth-sorted `placements`, and the
//! sibling `links`). Then the engine's effects: the link-target and
//! `node_modules` target checks, both before any network and under
//! `--dry-run` too → the up-to-date check (unless `force`) → the fetch phase
//! (over [`NpmTarballSource`]) → materialization.
//!
//! npm's lock schema is this crate's, not the engine's: the `integrity`
//! field read down to its sha512 (`Integrity`), the classified registry and
//! link entries with npm's dependency-reason flags and the omit predicate
//! over them, and npm's bare-string `bin` (`parse_bins`, over the engine's
//! `bin` map parse). `build_plan` lowers them into the engine's types, keyed
//! on a `fuz_crypto::ContentHash`.
//!
//! `InstallPlan` is the stable, format-agnostic seam. The planned second
//! lockfile format, `fuzi.lock`, would plug in as another *producer* of
//! `InstallPlan`, not behind a reader trait. The heterogeneous lockfile entry
//! is modeled by `EntryDisposition` alone — there is deliberately no parallel
//! "kind of entry" enum to keep in sync.
//!
//! # The resolver's npm side
//!
//! Not yet wired to a verb: `registry` reads npm's metadata, `semver` is
//! npm's versions and ranges, and `resolve` (`resolve_project`) is the npm
//! adapter for `fuz_package`'s resolver: the metadata source, the project's
//! root manifest, `"fuz"` policy block, and lock preference, and the
//! rendering of a refused run.

mod bin_normalize;
mod classify;
mod collate;
mod drift;
mod entry;
mod error;
mod fetch;
mod integrity;
mod js_json;
mod lock_copies;
mod lockfile;
mod plan;
mod prune;
mod registry;
mod registry_http;
mod resolve;
mod resolved;
mod semver;
mod verify;

// Every type that appears in an exported signature is itself exported — a
// `pub` item in a private module is otherwise unnameable to a consumer.
pub use bin_normalize::{registry_bins, root_bins};
pub use classify::{EntryDisposition, Refusal, RefuseReason, classify};
pub use collate::locale_compare_en;
pub use drift::{DriftReport, drift_against, drift_check};
pub use entry::{DepFlags, LinkEntry, RegistryEntry, parse_bins, retained};
pub use error::{
    EX_NOINPUT, EX_USAGE, FuziError, LockIntegrityCopy, MetadataMissCause, ProjectFile, Unmodeled,
    VERIFY_FAILED_NEXT_STEP, unmodeled_json,
};
pub use fetch::NpmTarballSource;
pub use integrity::{Integrity, IntegrityParse};
pub use lockfile::{
    KNOWN_INERT_ENTRY_FIELDS, RawLockfile, RawPackageEntry, parse_lockfile, read_lockfile,
    unknown_entry_fields,
};
pub use plan::{build_plan, build_plan_with_drift, graph_plan};
pub use prune::reachable_set;
#[cfg(any(test, feature = "test_fixtures"))]
pub use registry::FixtureMetadata;
pub use registry::{
    ACCEPT_ABBREVIATED, ACCEPT_FULL, CacheLookup, CachedPackument, DEFAULT_REGISTRY,
    DependencySpecs, Deprecation, Dist, Doctype, InvalidPackageName, MAX_ABBREVIATED_SIZE,
    MAX_CACHE_STEM, MAX_FULL_SIZE, MAX_HEADER_LEN, MAX_PACKAGE_NAME_LEN, MAX_VERSION_DOCUMENT_SIZE,
    MetadataCache, MetadataSession, NPM_REGISTRY_KEYS, OfflineMetadata, OnlineMetadata,
    PackageName, Packument, PackumentSource, PublishTimes, Registry, RegistryKey,
    RegistrySignature, VERSION_INTEGRITY_DIFFERS, VersionDocument, VersionMeta, format_timestamp,
    parse_timestamp, publish_times, verify_registry_signatures,
};
pub use registry_http::ClientInitError;
pub use resolve::{
    BundleProblem, BundleProblemKind, BundledChild, EXTENSION_FILES, FuziLock, NpmDependency,
    NpmExtra, NpmLock, NpmLockEntry, NpmLockRoot, NpmManifest, NpmMetadata, NpmNamePattern,
    NpmPlacedTree, NpmPolicy, NpmPreference, NpmRefusal, NpmRefused, NpmResolution,
    NpmResolveInput, PACKAGE_LOCK_PROJECTION, PolicyDetail, PolicyIssue, RefusalKind, RefusalWire,
    ResolveProjectOptions, UNMODELED_FIELDS, Unresolvable, bundle_unread, bundled_flags,
    fuzi_lock_root, kept_raw, lock_preference, name_from_folder, prefer_fuzi_lock,
    project_package_lock, read_bundles, read_policy, read_resolve_input, read_root_manifest,
    record_package_lock, resolve_input, resolve_project, root_dependencies, root_extension_files,
    write_fuzi_lock,
};
pub use semver::{
    MAX_RANGE_LENGTH, MAX_SAFE_COMPONENT, NpmRange, NpmSemver, NpmSpec, NpmVersion, PrereleaseId,
    RangeError, VersionCore, VersionLine,
};
pub use verify::{VerifyProblem, VerifyProblemKind, VerifyReport, verify, verify_against};

use std::path::PathBuf;

use fuz_package::{
    CacheProbe, InstallPlan, InstallReport, InstallState, LazySource, LockSource, NpmCache, Omit,
    Platform, TarballSource, check_link_targets, check_node_modules_target, dry_run_report_with,
    fetch_and_materialize, io_from_cache, node_modules_up_to_date, up_to_date_report,
};

/// npm's hidden lockfile, which npm writes into every tree it installs — the
/// foreign-installer marker the up-to-date check looks for.
const NPM_HIDDEN_LOCKFILE: &str = ".package-lock.json";

/// Inputs for [`install`] — install exactly from the lockfile in `dir`.
// The flags mirror the CLI's install-mode switches (`--dry-run`, `--offline`,
// `--ignore-manifest`, `--force`); presentation switches (`--json`, `--quiet`,
// `--verbose`) stay in the binary — the core prints nothing.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the flags mirror the CLI's install-mode switches"
)]
pub struct InstallOptions {
    /// Project root holding `package.json` + `package-lock.json`.
    pub dir: PathBuf,
    /// Dependency classes to omit (empty = install dev + prod, matching `npm ci`).
    pub omit: Vec<Omit>,
    /// Install the lockfile as-is, skipping the `package.json` drift guard.
    pub ignore_manifest: bool,
    /// Report what would happen without writing `node_modules` or the cache.
    pub dry_run: bool,
    /// Use only cached tarballs; fail on a cache miss.
    pub offline: bool,
    /// Install even when `node_modules` is already up to date with the
    /// lockfile (`node_modules_up_to_date`): skips that check and nothing
    /// else, and the install-state marker is rewritten.
    pub force: bool,
}

/// Inputs for [`verify()`] — re-check a materialized `node_modules` against the lockfile.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    /// Project root holding `package-lock.json` + `node_modules`.
    pub dir: PathBuf,
    /// Dependency classes the tree was installed *without*. Must match the
    /// install's `--omit`: an omitted class is legitimately absent from the
    /// tree, so verifying against the full plan would report every one of its
    /// packages `Missing`.
    pub omit: Vec<Omit>,
}

/// Install exactly from the lockfile into `node_modules`, returning the
/// structured [`InstallReport`] for the binary to render.
///
/// `--dry-run` builds the [`InstallPlan`] (read → version-gate → drift →
/// classify → assemble), runs the link-target and `node_modules` target checks,
/// and reports what *would* happen — probing the cache read-only for
/// cached-vs-would-fetch — without writing `node_modules` or the cache. A dry
/// run runs every pre-network check the real run does, and under `--offline`
/// it is the real run's verdict on the cache — a would-fetch tarball is
/// [`PackageError::OfflineCacheMiss`](fuz_package::PackageError::OfflineCacheMiss),
/// a corrupt cached one
/// [`PackageError::OfflineCacheCorrupt`](fuz_package::PackageError::OfflineCacheCorrupt).
/// Online it re-hashes every cached tarball as the real run does — a corrupt
/// one is would-fetch and listed in [`InstallReport::healed`], an unreadable
/// one is [`PackageError::Io`](fuz_package::PackageError::Io) — but
/// neither creates the cache nor builds the HTTPS client, so an uncreatable
/// cache directory or a client-init failure surfaces only on the real run.
///
/// A real run additionally runs the **fetch phase** — populating the verified,
/// content-addressed cache under `~/.fuz/cache/npm/` from the plan's
/// `fetch_set` (each tarball downloaded once, hashed, and committed only on a
/// match) — then **materializes** `node_modules`: extracts every placement into
/// a fresh staging tree, places the sibling links, links the `.bin` shims,
/// re-checks the link targets, and atomically swaps the tree into place. The
/// fetch phase is an *async island*: `install` stays synchronous and owns a
/// `tokio` runtime for that phase alone (`block_on`) — the binary is not
/// `#[tokio::main]`; materialization is blocking, synchronous filesystem IO.
///
/// This is [`install_with`] over the real host, cache, and registry source,
/// each set up only once it is needed: the host is detected first; the cache
/// is opened (created, its stale download temps swept) only after every
/// pre-network check passes, the HTTPS client built only at the first
/// download (an install the cache satisfies never builds one), and neither
/// under `--dry-run`, which reads the cache through a read-only probe. A warm dry run
/// re-hashes the whole cache serially, so it can take longer than the real
/// run's concurrent re-verify.
///
/// Before either, unless `options.force`, the install asks whether
/// `node_modules` is already up to date ([`node_modules_up_to_date`]); when it
/// is, the install — dry run or real — is a no-op that opens no cache, builds
/// no client, and stages nothing, and the report says
/// [`InstallReport::up_to_date`]. The lockfile, drift, link-target, and
/// `node_modules` checks run first either way.
///
/// Presentation lives in the `fuzi` binary; this function prints nothing.
///
/// # Errors
/// Returns [`FuziError`] when the lockfile cannot be read, the manifest drifts,
/// the lockfile contradicts itself (`lock_integrity_conflict`), an entry is
/// refused, a link target or `node_modules` fails its check, the fetch phase
/// fails (transport / integrity / offline miss), or materialization fails
/// (insufficient space / bad tarball / IO), or an interrupt drain fires first
/// (`PackageError::Interrupted`).
pub fn install(options: &InstallOptions) -> Result<InstallReport, FuziError> {
    // Wiring only, twinned with `install_with`: add steps to `prepare` /
    // `fetch_and_materialize`, never here.
    let (host, libc_warning) = Platform::detect();
    let Prepared {
        plan,
        state,
        up_to_date,
        link_warnings,
    } = prepare(options, &host)?;
    let mut report = if up_to_date {
        up_to_date_report(&plan, options.dry_run)
    } else if options.dry_run {
        let probe = CacheProbe::open_default().map_err(io_from_cache)?;
        dry_run_report_with(&plan, &probe, options.offline)?
    } else {
        let cache = NpmCache::open_default().map_err(io_from_cache)?;
        // Built on the first download, so a cache-satisfied install needs no
        // HTTPS client (and runs where one can't be built).
        let source = (!options.offline).then(|| LazySource::new(NpmTarballSource::new));
        fetch_and_materialize(&plan, &options.dir, &cache, &state, source.as_ref())?
    };
    report.libc_warning = libc_warning;
    report.link_warnings = link_warnings;
    Ok(report)
}

/// [`install`] with the host, the cache, and the tarball source injected —
/// the seam a test drives end to end without the network or the user's
/// `~/.fuz`.
///
/// `source` is `None` for an offline install; `options.offline` wins over a
/// `Some` source (the run is offline either way). Under `options.dry_run` the
/// cache is only probed (read-only — presence and a re-hash) and `source` is
/// unused. The report carries no host-detection
/// warning (the host is given, not detected).
///
/// # Errors
/// As [`install`].
pub fn install_with<S>(
    options: &InstallOptions,
    host: &Platform,
    cache: &NpmCache,
    source: Option<&S>,
) -> Result<InstallReport, FuziError>
where
    S: TarballSource,
    FuziError: From<S::InitError>,
{
    // Wiring only, twinned with `install`: add steps to `prepare` /
    // `fetch_and_materialize`, never here.
    let Prepared {
        plan,
        state,
        up_to_date,
        link_warnings,
    } = prepare(options, host)?;
    let mut report = if up_to_date {
        up_to_date_report(&plan, options.dry_run)
    } else if options.dry_run {
        dry_run_report_with(&plan, &cache.probe(), options.offline)?
    } else {
        let source = if options.offline { None } else { source };
        fetch_and_materialize(&plan, &options.dir, cache, &state, source)?
    };
    report.link_warnings = link_warnings;
    Ok(report)
}

/// What the pre-network half of an install hands the rest: the plan, the
/// install-state marker an install would write, whether `node_modules` already
/// matches it, and the link-target check's non-fatal warnings.
struct Prepared {
    plan: InstallPlan,
    state: InstallState,
    /// `node_modules` is up to date and the install is a no-op (never under
    /// `--force`).
    up_to_date: bool,
    link_warnings: Vec<String>,
}

/// The pre-network half of an install, shared by the real run and the dry
/// run: read the lockfile (digesting the bytes it parses), build the plan
/// (drift guard included), check the link targets, check the `node_modules`
/// target, and — unless `--force` — ask whether `node_modules` is already up
/// to date. Every check before the last runs on a no-op too. Touches no cache
/// and no network, and writes nothing.
fn prepare(options: &InstallOptions, host: &Platform) -> Result<Prepared, FuziError> {
    let (raw, lock_blake3) = lockfile::read_lockfile_with_digest(&options.dir)?;
    let state = InstallState::new(lock_blake3, LockSource::PackageLock, host, &options.omit);
    let plan = build_plan_with_drift(&raw, host, options)?;
    // Before any network work, and under --dry-run too: a wrong or missing
    // sibling refuses before anything is fetched.
    let link_warnings = check_link_targets(&plan, &options.dir)?;
    // Fail fast — refuse a symlinked / non-directory node_modules, or a mount
    // point, before doing any network work, and under --dry-run too.
    // `StagingTree::commit` re-checks at publish time (race close).
    check_node_modules_target(&options.dir)?;
    let up_to_date = !options.force
        && node_modules_up_to_date(&options.dir, &state, &plan, &[NPM_HIDDEN_LOCKFILE]);
    Ok(Prepared {
        plan,
        state,
        up_to_date,
        link_warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use fuz_package::{
        DEFAULT_FETCH_CONCURRENCY, FixtureSource, INSTALL_STATE_FILE, Libc, MAX_INSTALL_STATE_SIZE,
        NodeModulesObstruction, PackageError, run_fetch_phase, test_support,
    };

    #[test]
    fn dry_run_counts_links_and_their_declared_bins() {
        let raw: RawLockfile = serde_json::from_value(serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/lib": {"resolved": "../lib", "link": true},
                "../lib": {"name": "lib", "bin": {"lib": "cli.js"}}
            }
        }))
        .unwrap();
        let plan = build_plan(&raw, &test_support::host_linux_x64_glibc(), &[]).unwrap();
        let absent = tempfile::tempdir().unwrap();
        let probe = CacheProbe::at(absent.path().join("npm"));
        let report = dry_run_report_with(&plan, &probe, false).unwrap();
        assert!(report.dry_run);
        assert_eq!(report.linked, 1);
        assert_eq!(report.placed, 0);
        assert_eq!(report.bins_linked, 1);
    }

    /// `<w>/app` with a `package.json` + lock linking `node_modules/lib` to a
    /// `../lib` that does not exist, beside a registry dep whose `resolved` can
    /// never be fetched (`.invalid` never resolves). Returns (workspace, app).
    fn missing_link_project() -> (tempfile::TempDir, PathBuf) {
        let w = tempfile::tempdir().unwrap();
        let app = w.path().join("app");
        std::fs::create_dir(&app).unwrap();
        let deps = serde_json::json!({"lib": "file:../lib", "x": "1.0.0"});
        std::fs::write(
            app.join("package.json"),
            serde_json::json!({"name": "app", "dependencies": deps}).to_string(),
        )
        .unwrap();
        std::fs::write(
            app.join("package-lock.json"),
            serde_json::json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "dependencies": deps},
                    "node_modules/lib": {"resolved": "../lib", "link": true},
                    "../lib": {"name": "lib", "version": "1.0.0"},
                    "node_modules/x": {
                        "version": "1.0.0",
                        "resolved": "https://registry.invalid/x/-/x-1.0.0.tgz",
                        "integrity": test_support::sha512_sri(b"x")
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        (w, app)
    }

    fn options(dir: PathBuf, dry_run: bool) -> InstallOptions {
        InstallOptions {
            dir,
            omit: Vec::new(),
            ignore_manifest: false,
            dry_run,
            offline: false,
            force: false,
        }
    }

    /// The `--ignore-manifest` path skips the drift guard, which would
    /// otherwise catch a lock with no root entry — the reader alone must refuse
    /// a lock with no `packages` map, or the install exits 0 having placed
    /// nothing.
    #[test]
    fn lock_without_packages_map_refuses_under_ignore_manifest() {
        for version in [2, 3] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join("package-lock.json"),
                serde_json::json!({"lockfileVersion": version}).to_string(),
            )
            .unwrap();
            for dry_run in [true, false] {
                let mut opts = options(dir.path().to_path_buf(), dry_run);
                opts.ignore_manifest = true;
                let err = install(&opts).unwrap_err();
                assert!(matches!(err, FuziError::Lockfile { .. }), "{err:?}");
                assert_eq!(err.exit_code(), 65);
            }
            assert!(!dir.path().join("node_modules").exists());
        }
    }

    #[test]
    fn dry_run_runs_the_link_target_check() {
        let (_w, app) = missing_link_project();
        let err = install(&options(app.clone(), true)).unwrap_err();
        assert!(
            matches!(err, FuziError::Package(PackageError::LinkTarget { .. })),
            "{err:?}"
        );
        assert!(!app.join("node_modules").exists());
    }

    #[test]
    fn link_target_check_runs_before_the_network() {
        // A real run would otherwise reach the fetch phase and fail on the
        // unfetchable registry dep (a `Fetch` error), not on the missing sibling.
        let (_w, app) = missing_link_project();
        let err = install(&options(app.clone(), false)).unwrap_err();
        assert!(
            matches!(err, FuziError::Package(PackageError::LinkTarget { .. })),
            "{err:?}"
        );
        assert!(!app.join("node_modules").exists());
    }

    /// A plan of two registry tarballs, `node_modules/b` and `node_modules/a`
    /// (lockfile order reversed, so the miss list's sort is observable).
    fn two_tarball_plan() -> InstallPlan {
        let entry = |name: &str| {
            serde_json::json!({
                "version": "1.0.0",
                "resolved": format!("https://registry.npmjs.org/{name}/-/{name}-1.0.0.tgz"),
                "integrity": test_support::sha512_sri(name.as_bytes())
            })
        };
        let raw: RawLockfile = serde_json::from_value(serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/b": entry("b"),
                "node_modules/a": entry("a")
            }
        }))
        .unwrap();
        build_plan(&raw, &test_support::host_linux_x64_glibc(), &[]).unwrap()
    }

    #[test]
    fn offline_dry_run_reports_the_real_runs_cache_miss() {
        let plan = two_tarball_plan();
        // No cache at all, and an empty one: both are the miss the real
        // `--offline` run reports — the same variant, packages sorted.
        let root = tempfile::tempdir().unwrap();
        let absent = CacheProbe::at(root.path().join("absent"));
        let empty = NpmCache::open(root.path().join("npm")).unwrap();
        for probe in [&absent, &empty.probe()] {
            let err = dry_run_report_with(&plan, probe, true).unwrap_err();
            let PackageError::OfflineCacheMiss { packages } = &err else {
                panic!("expected OfflineCacheMiss, got {err:?}");
            };
            assert_eq!(packages, &["node_modules/a", "node_modules/b"]);
            assert_eq!(err.exit_code(), 69);
        }
        // Online, the same probe is a would-fetch count, never an error.
        let report = dry_run_report_with(&plan, &absent, false).unwrap();
        assert_eq!((report.cached, report.fetched), (0, 2));
        assert!(
            !root.path().join("absent").exists(),
            "a probe creates nothing"
        );
    }

    #[test]
    fn offline_dry_run_names_only_the_uncached() {
        let plan = two_tarball_plan();
        let root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(root.path().join("npm")).unwrap();
        let temp = cache.temp_path();
        std::fs::write(&temp, b"a").unwrap();
        cache
            .commit(&temp, &test_support::integrity_of(b"a"))
            .unwrap();

        let err = dry_run_report_with(&plan, &cache.probe(), true).unwrap_err();
        assert!(
            matches!(&err, PackageError::OfflineCacheMiss { packages } if packages == &["node_modules/b"]),
            "{err:?}"
        );
        // Cache the other one too: the offline dry run then succeeds.
        let temp = cache.temp_path();
        std::fs::write(&temp, b"b").unwrap();
        cache
            .commit(&temp, &test_support::integrity_of(b"b"))
            .unwrap();
        let report = dry_run_report_with(&plan, &cache.probe(), true).unwrap();
        assert_eq!((report.cached, report.fetched), (2, 0));
    }

    /// A dry run is the real run's verdict on the cache: a cached tarball that
    /// fails its key is, under `--offline`, the real run's
    /// `OfflineCacheCorrupt` (65), and online a would-fetch listed in `healed`
    /// — never "cached" — and the entry stays in place either way.
    #[test]
    fn offline_dry_run_reports_the_real_runs_corrupt_cache() {
        let plan = two_tarball_plan();
        let root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(root.path().join("npm")).unwrap();
        for data in [b"a", b"b"] {
            let temp = cache.temp_path();
            std::fs::write(&temp, data).unwrap();
            cache
                .commit(&temp, &test_support::integrity_of(data))
                .unwrap();
        }
        let entry = cache.entry_path(&test_support::integrity_of(b"b"));
        std::fs::write(&entry, b"tampered").unwrap();

        let err = dry_run_report_with(&plan, &cache.probe(), true).unwrap_err();
        let PackageError::OfflineCacheCorrupt { entries } = &err else {
            panic!("expected OfflineCacheCorrupt, got {err:?}");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].package, "node_modules/b");
        assert_eq!(entries[0].path, entry.display().to_string());
        assert_eq!(err.exit_code(), 65);
        assert_eq!(std::fs::read(&entry).unwrap(), b"tampered");

        // The real offline run agrees.
        let real = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run_fetch_phase::<NpmTarballSource>(
                &plan,
                &cache,
                None,
                DEFAULT_FETCH_CONCURRENCY,
            ))
            .map_err(PackageError::from)
            .unwrap_err();
        assert_eq!(real.kind(), err.kind());

        let report = dry_run_report_with(&plan, &cache.probe(), false).unwrap();
        assert_eq!((report.cached, report.fetched), (1, 1));
        assert_eq!(report.healed, ["node_modules/b"]);
        assert_eq!(std::fs::read(&entry).unwrap(), b"tampered");

        // The real online run agrees: it heals the same entry.
        let source = FixtureSource::new().with("https://registry.npmjs.org/b/-/b-1.0.0.tgz", b"b");
        let real = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run_fetch_phase(
                &plan,
                &cache,
                Some(&source),
                DEFAULT_FETCH_CONCURRENCY,
            ))
            .unwrap();
        assert_eq!(real.healed, report.healed);
        assert_eq!((real.cached, real.fetched), (report.cached, report.fetched));
    }

    /// `healed` rides `--json` sorted by package, as the real run sorts it — not
    /// in the cache's integrity order, which here is the reverse (`b`'s bytes
    /// hash below `a`'s).
    #[test]
    fn online_dry_run_lists_healed_packages_in_package_order() {
        let entry = |data: &[u8]| {
            serde_json::json!({
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
                "integrity": test_support::sha512_sri(data)
            })
        };
        let raw: RawLockfile = serde_json::from_value(serde_json::json!({
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "app"},
                "node_modules/a": entry(b"b"),
                "node_modules/b": entry(b"a")
            }
        }))
        .unwrap();
        let plan = build_plan(&raw, &test_support::host_linux_x64_glibc(), &[]).unwrap();
        let root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(root.path().join("npm")).unwrap();
        for data in [b"a", b"b"] {
            let temp = cache.temp_path();
            std::fs::write(&temp, data).unwrap();
            let integrity = test_support::integrity_of(data);
            cache.commit(&temp, &integrity).unwrap();
            std::fs::write(cache.entry_path(&integrity), b"tampered").unwrap();
        }
        let report = dry_run_report_with(&plan, &cache.probe(), false).unwrap();
        assert_eq!(report.healed, ["node_modules/a", "node_modules/b"]);
    }

    /// Online, an unreadable cached tarball fails the dry run with the real
    /// run's error class (`Io`, 74), not "cached".
    #[test]
    fn online_dry_run_reports_the_real_runs_unreadable_cache_entry() {
        use std::os::unix::fs::PermissionsExt as _;
        let plan = two_tarball_plan();
        let root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(root.path().join("npm")).unwrap();
        let temp = cache.temp_path();
        std::fs::write(&temp, b"a").unwrap();
        cache
            .commit(&temp, &test_support::integrity_of(b"a"))
            .unwrap();
        let entry = cache.entry_path(&test_support::integrity_of(b"a"));
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads a mode-000 file anyway: nothing to observe there.
        if std::fs::File::open(&entry).is_ok() {
            std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o600)).unwrap();
            return;
        }
        let dry = dry_run_report_with(&plan, &cache.probe(), false);
        let source = FixtureSource::new().with("https://registry.npmjs.org/b/-/b-1.0.0.tgz", b"b");
        let real = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run_fetch_phase(
                &plan,
                &cache,
                Some(&source),
                DEFAULT_FETCH_CONCURRENCY,
            ));
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o600)).unwrap();
        let dry = dry.unwrap_err();
        assert!(matches!(dry, PackageError::Io { .. }), "{dry:?}");
        assert_eq!(dry.exit_code(), 74);
        assert_eq!(
            real.map_err(PackageError::from).unwrap_err().kind(),
            dry.kind()
        );
    }

    /// The offline dry run's precedence is the real run's: a tampered cached
    /// tarball is the corrupt-cache alarm even beside an uncached one (not the
    /// softer miss), and an unreadable one is the I/O failure over a miss.
    #[test]
    fn offline_dry_run_reports_corruption_and_unreadable_before_a_miss() {
        use std::os::unix::fs::PermissionsExt as _;
        let plan = two_tarball_plan();
        let root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(root.path().join("npm")).unwrap();
        let temp = cache.temp_path();
        std::fs::write(&temp, b"a").unwrap();
        cache
            .commit(&temp, &test_support::integrity_of(b"a"))
            .unwrap();
        let entry = cache.entry_path(&test_support::integrity_of(b"a"));
        std::fs::write(&entry, b"tampered").unwrap();

        let err = dry_run_report_with(&plan, &cache.probe(), true).unwrap_err();
        let PackageError::OfflineCacheCorrupt { entries } = &err else {
            panic!("expected OfflineCacheCorrupt, got {err:?}");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].package, "node_modules/a");

        // Unreadable: probe first, since root reads a mode-000 file anyway.
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o000)).unwrap();
        let unreadable = std::fs::File::open(&entry).is_err();
        let result = dry_run_report_with(&plan, &cache.probe(), true);
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o600)).unwrap();
        if !unreadable {
            return;
        }
        let err = result.unwrap_err();
        assert!(matches!(err, PackageError::Io { .. }), "{err:?}");
    }

    /// The real run refuses a `node_modules` that is a symlink or a file before
    /// any network work; the dry run must refuse it too, not report success.
    #[test]
    fn dry_run_refuses_an_obstructed_node_modules() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            serde_json::json!({"lockfileVersion": 3, "packages": {"": {"name": "app"}}})
                .to_string(),
        )
        .unwrap();
        let elsewhere = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(elsewhere.path(), dir.path().join("node_modules")).unwrap();
        let mut opts = options(dir.path().to_path_buf(), true);
        opts.ignore_manifest = true;
        let err = install(&opts).unwrap_err();
        assert!(
            matches!(
                err,
                FuziError::Package(PackageError::NodeModulesNotDirectory {
                    kind: NodeModulesObstruction::Symlink
                })
            ),
            "{err:?}"
        );
        assert_eq!(err.exit_code(), 73);

        std::fs::remove_file(dir.path().join("node_modules")).unwrap();
        std::fs::write(dir.path().join("node_modules"), b"").unwrap();
        let err = install(&opts).unwrap_err();
        assert!(
            matches!(
                err,
                FuziError::Package(PackageError::NodeModulesNotDirectory {
                    kind: NodeModulesObstruction::File
                })
            ),
            "{err:?}"
        );
    }

    /// A registry tarball for `name@version`: a `package/package.json`, plus
    /// an executable `package/cli.js` when `bin` is set.
    fn package_tarball(name: &str, version: &str, bin: bool) -> Vec<u8> {
        let manifest = serde_json::json!({"name": name, "version": version}).to_string();
        let mut entries = vec![test_support::reg(
            "package/package.json",
            0o644,
            manifest.as_bytes(),
        )];
        if bin {
            entries.push(test_support::reg(
                "package/cli.js",
                0o755,
                b"#!/usr/bin/env node\n",
            ));
        }
        test_support::gz_tar(&entries)
    }

    /// The whole pipeline through the [`install_with`] seam, network-free:
    /// fetch from a fixture source into a fresh cache, materialize, and the
    /// tree verifies against its own lockfile. The lockfile carries a nested
    /// placement shadowing a hoisted one, a `.bin`, a platform-variant optional
    /// set with one host match and one skip, and a sibling link. Then a forced
    /// offline reinstall is served wholly from the cache, and a forced offline
    /// dry run agrees.
    #[test]
    fn install_with_fixture_source_round_trips_through_verify() {
        let w = tempfile::tempdir().unwrap();
        let app = w.path().join("app");
        let lib = w.path().join("lib");
        std::fs::create_dir(&app).unwrap();
        std::fs::create_dir(&lib).unwrap();
        std::fs::write(
            lib.join("package.json"),
            serde_json::json!({"name": "lib", "version": "1.0.0"}).to_string(),
        )
        .unwrap();

        // (lockfile key, name, version, bin, extra lockfile fields)
        let registry = [
            (
                "node_modules/a",
                "a",
                "1.0.0",
                true,
                serde_json::json!({"bin": {"a": "cli.js"}}),
            ),
            ("node_modules/b", "b", "2.0.0", false, serde_json::json!({})),
            (
                "node_modules/a/node_modules/b",
                "b",
                "1.0.0",
                false,
                serde_json::json!({}),
            ),
            (
                "node_modules/esb",
                "esb",
                "0.1.0",
                false,
                serde_json::json!({"optionalDependencies": {
                    "@esb/linux-x64": "0.1.0",
                    "@esb/darwin-arm64": "0.1.0"
                }}),
            ),
            (
                "node_modules/@esb/linux-x64",
                "@esb/linux-x64",
                "0.1.0",
                false,
                serde_json::json!({"optional": true, "os": ["linux"], "cpu": ["x64"]}),
            ),
            (
                "node_modules/@esb/darwin-arm64",
                "@esb/darwin-arm64",
                "0.1.0",
                false,
                serde_json::json!({"optional": true, "os": ["darwin"], "cpu": ["arm64"]}),
            ),
        ];
        let deps =
            serde_json::json!({"a": "1.0.0", "b": "2.0.0", "esb": "0.1.0", "lib": "file:../lib"});
        let mut packages = serde_json::json!({
            "": {"name": "app", "dependencies": deps},
            "node_modules/lib": {"resolved": "../lib", "link": true},
            "../lib": {"name": "lib", "version": "1.0.0"}
        });
        let mut source = FixtureSource::new();
        for (key, name, version, bin, extra) in &registry {
            let tarball = package_tarball(name, version, *bin);
            let url = format!("https://registry.npmjs.org/{name}/-/{version}.tgz");
            let mut entry = serde_json::json!({
                "version": version,
                "resolved": url,
                "integrity": test_support::sha512_sri(&tarball)
            });
            for (k, v) in extra.as_object().unwrap() {
                entry[k] = v.clone();
            }
            packages[*key] = entry;
            source = source.with(url, tarball);
        }
        std::fs::write(
            app.join("package.json"),
            serde_json::json!({"name": "app", "dependencies": deps}).to_string(),
        )
        .unwrap();
        let lock = serde_json::json!({"lockfileVersion": 3, "packages": packages});
        std::fs::write(app.join("package-lock.json"), lock.to_string()).unwrap();

        let host = test_support::host_linux_x64_glibc();
        let cache_root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(cache_root.path().join("npm")).unwrap();

        let report =
            install_with(&options(app.clone(), false), &host, &cache, Some(&source)).unwrap();
        assert_eq!((report.cached, report.fetched), (0, 5), "{report:?}");
        assert_eq!(report.placed, 5);
        assert_eq!(report.linked, 1);
        assert_eq!(report.bins_linked, 1);
        assert_eq!(report.skipped_optional, 1, "the darwin variant is skipped");
        assert!(report.healed.is_empty());

        let nm = app.join("node_modules");
        assert!(nm.join("a/node_modules/b/package.json").is_file());
        assert!(nm.join("@esb/linux-x64/package.json").is_file());
        assert!(!nm.join("@esb/darwin-arm64").exists());
        assert_eq!(
            std::fs::read_link(nm.join(".bin/a")).unwrap(),
            std::path::Path::new("../a/cli.js")
        );
        assert_eq!(
            std::fs::read_link(nm.join("lib")).unwrap(),
            std::path::Path::new("../../lib")
        );

        let raw: RawLockfile = serde_json::from_value(lock).unwrap();
        let verified = verify_against(&raw, &host, &[], &app).unwrap();
        assert_eq!(verified.checked, 5);
        assert_eq!(verified.links_checked, 1);
        assert_eq!(verified.platform_parents_checked, 1);

        // A plain re-run is the no-op: the tree already matches.
        let again =
            install_with(&options(app.clone(), false), &host, &cache, Some(&source)).unwrap();
        assert!(again.up_to_date, "{again:?}");
        assert_eq!((again.cached, again.fetched, again.placed), (0, 0, 0));

        // Forced and offline (no source at all, and a source overridden by
        // `offline`): every tarball is a re-verified cache hit, and the tree
        // still verifies.
        let mut offline = options(app.clone(), false);
        offline.offline = true;
        offline.force = true;
        for source in [None, Some(&FixtureSource::new())] {
            let report = install_with(&offline, &host, &cache, source).unwrap();
            assert!(!report.up_to_date);
            assert_eq!((report.cached, report.fetched), (5, 0), "{report:?}");
            verify_against(&raw, &host, &[], &app).unwrap();
        }
        offline.dry_run = true;
        let report = install_with::<FixtureSource>(&offline, &host, &cache, None).unwrap();
        assert!(report.dry_run);
        assert_eq!((report.cached, report.fetched), (5, 0));

        // Online with a source whose client can't be built (a CPU the TLS
        // provider can't run on): the warm cache satisfies every tarball, so
        // the client is never built and the install completes; a cold cache
        // needs it, and the install stops with the client's own error.
        let unbuildable = || {
            LazySource::new(|| -> Result<FixtureSource, ClientInitError> {
                Err(fuz_sys::tls::UnsupportedCpu.into())
            })
        };
        let mut online = options(app.clone(), false);
        online.force = true;
        let report = install_with(&online, &host, &cache, Some(&unbuildable())).unwrap();
        assert_eq!((report.cached, report.fetched), (5, 0), "{report:?}");
        verify_against(&raw, &host, &[], &app).unwrap();
        let cold_root = tempfile::tempdir().unwrap();
        let cold = NpmCache::open(cold_root.path().join("npm")).unwrap();
        let err = install_with(&online, &host, &cold, Some(&unbuildable())).unwrap_err();
        assert!(matches!(err, FuziError::UnsupportedCpu(_)), "{err:?}");
        assert_eq!(err.exit_code(), 78);
        // Unforced, the up-to-date tree needs neither the cache nor a client.
        online.force = false;
        let report = install_with(&online, &host, &cold, Some(&unbuildable())).unwrap();
        assert!(report.up_to_date, "{report:?}");
    }

    /// `<dir>`'s regular files, recursively.
    fn files_under(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir).map_or(0, |entries| {
            entries
                .map(|e| e.unwrap())
                .map(|e| {
                    let kind = e.file_type().unwrap();
                    if kind.is_dir() {
                        files_under(&e.path())
                    } else {
                        usize::from(kind.is_file())
                    }
                })
                .sum()
        })
    }

    /// Two copies of `b@1.0.0` at distinct `https` tarball URLs, each
    /// served bytes matching its own integrity: the second copy's bytes
    /// differ (a bin) when `agree` is false. Returns (dir, source).
    fn two_copy_project(agree: bool) -> (tempfile::TempDir, FixtureSource) {
        let dir = tempfile::tempdir().unwrap();
        let deps = serde_json::json!({"b": "1.0.0", "x": "1.0.0"});
        let x = package_tarball("x", "1.0.0", false);
        let first = package_tarball("b", "1.0.0", false);
        let second = package_tarball("b", "1.0.0", !agree);
        let entry = |url: &str, bytes: &[u8]| {
            serde_json::json!({
                "version": "1.0.0",
                "resolved": url,
                "integrity": test_support::sha512_sri(bytes)
            })
        };
        let (url_x, url_1, url_2) = (
            "https://registry.npmjs.org/x/-/x-1.0.0.tgz",
            "https://registry.npmjs.org/b/-/b-1.0.0.tgz",
            "https://registry.npmjs.org/b/-/b-1.0.0-copy.tgz",
        );
        std::fs::write(
            dir.path().join("package.json"),
            serde_json::json!({"name": "app", "dependencies": deps}).to_string(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("package-lock.json"),
            serde_json::json!({
                "lockfileVersion": 3,
                "packages": {
                    "": {"name": "app", "dependencies": deps},
                    "node_modules/b": entry(url_1, &first),
                    "node_modules/x": entry(url_x, &x),
                    "node_modules/x/node_modules/b": entry(url_2, &second)
                }
            })
            .to_string(),
        )
        .unwrap();
        let source = FixtureSource::new()
            .with(url_x, x)
            .with(url_1, first)
            .with(url_2, second);
        (dir, source)
    }

    /// A lock whose two copies of one version carry different integrities
    /// is refused before anything is fetched, dry run or not, though each
    /// copy's bytes would pass its own check; copies that agree install.
    #[test]
    fn copies_of_one_version_with_different_integrities_refuse_before_any_fetch() {
        let host = test_support::host_linux_x64_glibc();
        let (dir, source) = two_copy_project(false);
        let cache_root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(cache_root.path().join("npm")).unwrap();
        for dry_run in [true, false] {
            let err = install_with(
                &options(dir.path().to_path_buf(), dry_run),
                &host,
                &cache,
                Some(&source),
            )
            .unwrap_err();
            assert_eq!(err.kind(), "lock_integrity_conflict", "{err}");
            assert_eq!(err.exit_code(), 65);
            let FuziError::LockIntegrityConflict {
                name,
                version,
                copies,
            } = &err
            else {
                panic!("{err:?}");
            };
            assert_eq!((name.as_str(), version.as_str()), ("b", "1.0.0"));
            let paths: Vec<&str> = copies.iter().map(|c| c.path.as_str()).collect();
            assert_eq!(paths, ["node_modules/b", "node_modules/x/node_modules/b"]);
        }
        assert_eq!(files_under(cache_root.path()), 0, "nothing fetched");
        assert!(!dir.path().join("node_modules").exists());

        let (dir, source) = two_copy_project(true);
        let report = install_with(
            &options(dir.path().to_path_buf(), false),
            &host,
            &cache,
            Some(&source),
        )
        .unwrap();
        assert_eq!((report.fetched, report.placed), (2, 3), "{report:?}");
        assert!(
            dir.path()
                .join("node_modules/x/node_modules/b/package.json")
                .is_file()
        );
    }

    /// A project for the no-op tests: `<w>/app` with registry packages `a`
    /// (bin `a`, an install script) and `@s/b`, a nested `a/node_modules/c`, and a sibling link
    /// `lib` → `<w>/lib`; the fixture source serving every tarball. Returns
    /// (workspace, app, source).
    fn noop_project() -> (tempfile::TempDir, PathBuf, FixtureSource) {
        let w = tempfile::tempdir().unwrap();
        let app = w.path().join("app");
        let lib = w.path().join("lib");
        std::fs::create_dir(&app).unwrap();
        std::fs::create_dir(&lib).unwrap();
        std::fs::write(
            lib.join("package.json"),
            serde_json::json!({"name": "lib", "version": "1.0.0"}).to_string(),
        )
        .unwrap();
        let deps = serde_json::json!({"a": "1.0.0", "@s/b": "1.0.0", "lib": "file:../lib"});
        let mut packages = serde_json::json!({
            "": {"name": "app", "dependencies": deps},
            "node_modules/lib": {"resolved": "../lib", "link": true},
            "../lib": {"name": "lib", "version": "1.0.0"}
        });
        let mut source = FixtureSource::new();
        for (key, name, bin) in [
            ("node_modules/a", "a", true),
            ("node_modules/@s/b", "@s/b", false),
            ("node_modules/a/node_modules/c", "c", false),
        ] {
            let tarball = package_tarball(name, "1.0.0", bin);
            let url = format!("https://registry.npmjs.org/{name}/-/1.0.0.tgz");
            let mut entry = serde_json::json!({
                "version": "1.0.0",
                "resolved": url,
                "integrity": test_support::sha512_sri(&tarball)
            });
            if bin {
                entry["bin"] = serde_json::json!({"a": "cli.js"});
                entry["hasInstallScript"] = serde_json::json!(true);
            }
            packages[key] = entry;
            source = source.with(url, tarball);
        }
        std::fs::write(
            app.join("package.json"),
            serde_json::json!({"name": "app", "dependencies": deps}).to_string(),
        )
        .unwrap();
        std::fs::write(
            app.join("package-lock.json"),
            serde_json::json!({"lockfileVersion": 3, "packages": packages}).to_string(),
        )
        .unwrap();
        (w, app, source)
    }

    fn new_cache() -> (tempfile::TempDir, NpmCache) {
        let root = tempfile::tempdir().unwrap();
        let cache = NpmCache::open(root.path().join("npm")).unwrap();
        (root, cache)
    }

    /// The inode of `<app>/node_modules`: a swap publishes a new directory.
    fn nm_inode(app: &std::path::Path) -> u64 {
        use std::os::unix::fs::MetadataExt as _;
        std::fs::symlink_metadata(app.join("node_modules"))
            .unwrap()
            .ino()
    }

    /// The project's entries other than the lockfile, manifest, and tree —
    /// what a staging leak would show.
    fn strays(app: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(app)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| {
                !matches!(
                    n.as_str(),
                    "package.json" | "package-lock.json" | "node_modules"
                )
            })
            .collect();
        names.sort();
        names
    }

    /// The marker records the BLAKE3 of the lockfile bytes, the lock source,
    /// the host in npm's tokens, the omit set sorted and deduplicated, and
    /// this build's version.
    #[test]
    fn install_writes_the_install_state_marker() {
        let (_w, app, source) = noop_project();
        let (_root, cache) = new_cache();
        let mut opts = options(app.clone(), false);
        opts.omit = vec![Omit::Peer, Omit::Optional, Omit::Peer];
        install_with(
            &opts,
            &test_support::host_linux_x64_glibc(),
            &cache,
            Some(&source),
        )
        .unwrap();
        let text =
            std::fs::read_to_string(app.join("node_modules").join(INSTALL_STATE_FILE)).unwrap();
        assert!(text.ends_with("}\n"), "{text:?}");
        let lock = std::fs::read(app.join("package-lock.json")).unwrap();
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "lock_blake3": fuz_crypto::ContentHash::blake3(&lock).to_hex(),
                "lock_source": "package_lock",
                "host": {"os": "linux", "cpu": "x64", "libc": "glibc"},
                "omit": ["optional", "peer"],
                "fuzi_version": env!("CARGO_PKG_VERSION"),
            })
        );
    }

    /// A second install from the same inputs is a no-op: `up_to_date`, the
    /// published tree untouched (same inode), no staging directory left — and
    /// it needs neither a warm cache nor a tarball source.
    #[test]
    fn a_matching_tree_is_a_no_op() {
        let (_w, app, source) = noop_project();
        let host = test_support::host_linux_x64_glibc();
        let (_root, cache) = new_cache();
        let first =
            install_with(&options(app.clone(), false), &host, &cache, Some(&source)).unwrap();
        assert!(!first.up_to_date);
        let inode = nm_inode(&app);

        let (_cold_root, cold) = new_cache();
        let report =
            install_with::<FixtureSource>(&options(app.clone(), false), &host, &cold, None)
                .unwrap();
        assert!(report.up_to_date, "{report:?}");
        assert!(!report.dry_run);
        assert_eq!(
            (report.cached, report.fetched, report.placed, report.linked),
            (0, 0, 0, 0)
        );
        assert_eq!(nm_inode(&app), inode, "the tree was replaced");
        assert!(strays(&app).is_empty(), "{:?}", strays(&app));

        // `--offline` against the cold cache: the same no-op.
        let mut offline = options(app.clone(), false);
        offline.offline = true;
        let report = install_with::<FixtureSource>(&offline, &host, &cold, None).unwrap();
        assert!(report.up_to_date, "{report:?}");
        assert_eq!(nm_inode(&app), inode);
    }

    /// The plan's informational fields ride a no-op report too.
    #[test]
    fn a_no_op_keeps_the_plans_report_fields() {
        let (_w, app, source) = noop_project();
        let host = test_support::host_linux_x64_glibc();
        let (_root, cache) = new_cache();
        // A link-version warning: the sibling's version differs from the lock's.
        std::fs::write(
            app.parent().unwrap().join("lib/package.json"),
            serde_json::json!({"name": "lib", "version": "2.0.0"}).to_string(),
        )
        .unwrap();
        let first =
            install_with(&options(app.clone(), false), &host, &cache, Some(&source)).unwrap();
        let report = install_with(&options(app, false), &host, &cache, Some(&source)).unwrap();
        assert!(report.up_to_date);
        assert!(!report.link_warnings.is_empty(), "{report:?}");
        assert_eq!(report.link_warnings, first.link_warnings);
        assert_eq!(report.skipped_scripts, ["a"]);
        assert_eq!(report.skipped_scripts, first.skipped_scripts);
        assert_eq!(report.skipped_optional, first.skipped_optional);
    }

    /// Each input or tree change that must defeat the no-op does: the next
    /// install runs (a new tree, `up_to_date` false) and rewrites the marker
    /// so the run after it is a no-op again.
    #[test]
    fn a_mismatch_reinstalls() {
        type Change = fn(&std::path::Path, &mut InstallOptions, &mut Platform);
        let cases: Vec<(&str, Change)> = vec![
            ("a lockfile edit", |app, _, _| {
                // The same lock, reformatted: the digest is of the bytes.
                let path = app.join("package-lock.json");
                let value: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                std::fs::write(&path, serde_json::to_string_pretty(&value).unwrap()).unwrap();
            }),
            ("an omit change", |_, opts, _| opts.omit = vec![Omit::Peer]),
            ("another host", |_, _, host| host.libc = Some(Libc::Musl)),
            ("another fuzi version", |app, _, _| {
                let path = app.join("node_modules").join(INSTALL_STATE_FILE);
                let mut json: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                json["fuzi_version"] = serde_json::json!("0.0.0-other");
                std::fs::write(&path, json.to_string()).unwrap();
            }),
            ("a garbled marker", |app, _, _| {
                std::fs::write(app.join("node_modules").join(INSTALL_STATE_FILE), b"{").unwrap();
            }),
            ("an oversized marker", |app, _, _| {
                let path = app.join("node_modules").join(INSTALL_STATE_FILE);
                let mut text = std::fs::read_to_string(&path).unwrap();
                text.push_str(&" ".repeat(usize::try_from(MAX_INSTALL_STATE_SIZE).unwrap()));
                std::fs::write(&path, text).unwrap();
            }),
            ("a symlinked marker", |app, _, _| {
                let path = app.join("node_modules").join(INSTALL_STATE_FILE);
                let real = app.join("node_modules/real-state.json");
                std::fs::rename(&path, &real).unwrap();
                std::os::unix::fs::symlink(&real, &path).unwrap();
            }),
            ("a FIFO marker", |app, _, _| {
                let path = app.join("node_modules").join(INSTALL_STATE_FILE);
                std::fs::remove_file(&path).unwrap();
                nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRWXU).unwrap();
            }),
            ("a missing marker", |app, _, _| {
                std::fs::remove_file(app.join("node_modules").join(INSTALL_STATE_FILE)).unwrap();
            }),
            ("npm's hidden lockfile", |app, _, _| {
                std::fs::write(app.join("node_modules/.package-lock.json"), b"{}").unwrap();
            }),
            ("a missing top-level package", |app, _, _| {
                std::fs::remove_dir_all(app.join("node_modules/a")).unwrap();
            }),
            ("a missing scoped package", |app, _, _| {
                std::fs::remove_dir_all(app.join("node_modules/@s/b")).unwrap();
            }),
            ("a package that is a file", |app, _, _| {
                std::fs::remove_dir_all(app.join("node_modules/@s/b")).unwrap();
                std::fs::write(app.join("node_modules/@s/b"), b"").unwrap();
            }),
            (
                "npm's hidden lockfile as a dangling symlink",
                |app, _, _| {
                    std::os::unix::fs::symlink(
                        "/nonexistent",
                        app.join("node_modules/.package-lock.json"),
                    )
                    .unwrap();
                },
            ),
            ("a link that is a directory", |app, _, _| {
                std::fs::remove_file(app.join("node_modules/lib")).unwrap();
                std::fs::create_dir(app.join("node_modules/lib")).unwrap();
            }),
            ("a missing link", |app, _, _| {
                std::fs::remove_file(app.join("node_modules/lib")).unwrap();
            }),
        ];
        // Every case runs, and the failures are reported together.
        let mut wrong = Vec::new();
        for (label, change) in cases {
            let (_w, app, source) = noop_project();
            let mut host = test_support::host_linux_x64_glibc();
            let (_root, cache) = new_cache();
            let mut opts = options(app.clone(), false);
            install_with(&opts, &host, &cache, Some(&source)).unwrap();
            let inode = nm_inode(&app);
            change(&app, &mut opts, &mut host);
            let report = install_with(&opts, &host, &cache, Some(&source)).unwrap();
            let reinstalled = !report.up_to_date
                && report.placed > 0
                && nm_inode(&app) != inode
                && !app.join("node_modules/.package-lock.json").exists();
            let again = install_with(&opts, &host, &cache, Some(&source)).unwrap();
            if !reinstalled || !again.up_to_date {
                wrong.push(label);
            }
        }
        assert!(
            wrong.is_empty(),
            "no reinstall, or no no-op after it: {wrong:?}"
        );
    }

    /// The presence check is top-level only: a removed nested package is not
    /// seen (`fuzi verify` sees it; `--force` repairs it).
    #[test]
    fn a_removed_nested_package_is_not_seen() {
        let (_w, app, source) = noop_project();
        let host = test_support::host_linux_x64_glibc();
        let (_root, cache) = new_cache();
        let opts = options(app.clone(), false);
        install_with(&opts, &host, &cache, Some(&source)).unwrap();
        std::fs::remove_dir_all(app.join("node_modules/a/node_modules/c")).unwrap();
        assert!(
            install_with(&opts, &host, &cache, Some(&source))
                .unwrap()
                .up_to_date
        );
        let mut forced = opts;
        forced.force = true;
        let report = install_with(&forced, &host, &cache, Some(&source)).unwrap();
        assert!(!report.up_to_date);
        assert!(
            app.join("node_modules/a/node_modules/c/package.json")
                .is_file()
        );
    }

    /// `--force` re-installs a matching tree and rewrites the marker.
    #[test]
    fn force_reinstalls_a_matching_tree() {
        let (_w, app, source) = noop_project();
        let host = test_support::host_linux_x64_glibc();
        let (_root, cache) = new_cache();
        let mut opts = options(app.clone(), false);
        install_with(&opts, &host, &cache, Some(&source)).unwrap();
        let inode = nm_inode(&app);
        opts.force = true;
        let report = install_with(&opts, &host, &cache, Some(&source)).unwrap();
        assert!(!report.up_to_date);
        assert_eq!((report.cached, report.placed, report.linked), (3, 3, 1));
        assert_ne!(nm_inode(&app), inode);
        assert!(app.join("node_modules").join(INSTALL_STATE_FILE).is_file());
        assert!(strays(&app).is_empty(), "{:?}", strays(&app));
    }

    /// The checks before the no-op still run: a drifted manifest refuses over
    /// a matching tree, `--ignore-manifest` lets the no-op through, and a
    /// symlinked `node_modules` refuses even with a matching marker behind it.
    #[test]
    fn the_drift_guard_runs_before_the_no_op() {
        let (_w, app, source) = noop_project();
        let host = test_support::host_linux_x64_glibc();
        let (_root, cache) = new_cache();
        let mut opts = options(app.clone(), false);
        install_with(&opts, &host, &cache, Some(&source)).unwrap();
        std::fs::write(
            app.join("package.json"),
            serde_json::json!({"name": "app", "dependencies": {"a": "2.0.0"}}).to_string(),
        )
        .unwrap();
        let err = install_with(&opts, &host, &cache, Some(&source)).unwrap_err();
        assert!(matches!(err, FuziError::Drift { .. }), "{err:?}");
        opts.ignore_manifest = true;
        assert!(
            install_with(&opts, &host, &cache, Some(&source))
                .unwrap()
                .up_to_date
        );
        let real = app.join("nm.real");
        std::fs::rename(app.join("node_modules"), &real).unwrap();
        std::os::unix::fs::symlink(&real, app.join("node_modules")).unwrap();
        let err = install_with(&opts, &host, &cache, Some(&source)).unwrap_err();
        assert!(
            matches!(
                err,
                FuziError::Package(PackageError::NodeModulesNotDirectory {
                    kind: NodeModulesObstruction::Symlink
                })
            ),
            "{err:?}"
        );
    }

    /// A dry run over a matching tree reports `up_to_date` without probing
    /// the cache (an offline dry run against a cold cache would otherwise be
    /// a miss); `--dry-run --force` is the full dry run.
    #[test]
    fn a_dry_run_over_a_matching_tree_reports_up_to_date() {
        let (_w, app, source) = noop_project();
        let host = test_support::host_linux_x64_glibc();
        let (_root, cache) = new_cache();
        install_with(&options(app.clone(), false), &host, &cache, Some(&source)).unwrap();
        let inode = nm_inode(&app);
        let (_cold_root, cold) = new_cache();
        let mut dry = options(app.clone(), true);
        dry.offline = true;
        let report = install_with::<FixtureSource>(&dry, &host, &cold, None).unwrap();
        assert!(report.up_to_date && report.dry_run, "{report:?}");
        assert_eq!((report.cached, report.fetched, report.placed), (0, 0, 0));
        dry.force = true;
        let err = install_with::<FixtureSource>(&dry, &host, &cold, None).unwrap_err();
        assert!(
            matches!(
                err,
                FuziError::Package(PackageError::OfflineCacheMiss { .. })
            ),
            "{err:?}"
        );
        dry.offline = false;
        let report = install_with::<FixtureSource>(&dry, &host, &cache, None).unwrap();
        assert!(!report.up_to_date && report.dry_run);
        assert_eq!((report.cached, report.placed), (3, 3));
        assert_eq!(nm_inode(&app), inode);
    }

    /// `--omit` is compared as a set: order and repeats don't defeat the no-op.
    #[test]
    fn omit_is_normalized_for_the_compare() {
        let (_w, app, source) = noop_project();
        let host = test_support::host_linux_x64_glibc();
        let (_root, cache) = new_cache();
        let mut opts = options(app, false);
        opts.omit = vec![Omit::Peer, Omit::Optional];
        install_with(&opts, &host, &cache, Some(&source)).unwrap();
        opts.omit = vec![Omit::Optional, Omit::Peer, Omit::Optional];
        assert!(
            install_with(&opts, &host, &cache, Some(&source))
                .unwrap()
                .up_to_date
        );
    }
}
