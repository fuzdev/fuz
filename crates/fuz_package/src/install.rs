//! The install orchestration past the plan: the fetch phase's async island,
//! materialization, the dry run's read-only verdict, and the report fields
//! every install folds in from its plan.

use std::path::Path;

use crate::cache::{CacheError, CacheProbe, NpmCache};
use crate::error::{CorruptCacheItem, PackageError, io_err, io_from_cache};
use crate::fetch::{
    DEFAULT_FETCH_CONCURRENCY, InstallError, PackageLabels, TarballSource, run_fetch_phase,
};
use crate::install_state::InstallState;
use crate::materialize::materialize;
use crate::plan::InstallPlan;
use crate::report::InstallReport;

/// The report of a no-op install: nothing fetched, placed, or linked, and the
/// plan's informational fields, as any install reports them.
#[must_use]
pub fn up_to_date_report(plan: &InstallPlan, dry_run: bool) -> InstallReport {
    let mut report = InstallReport {
        dry_run,
        up_to_date: true,
        ..InstallReport::default()
    };
    fold_plan_counts(&mut report, plan);
    report
}

/// The real run past a reader's pre-network checks: populate the verified CAS,
/// then materialize `node_modules` from it.
///
/// `source` is `None` for an offline install.
///
/// # Errors
///
/// The fetch phase's errors ([`run_fetch_phase`]) and materialization's
/// ([`materialize`]).
pub fn fetch_and_materialize<S: TarballSource>(
    plan: &InstallPlan,
    dir: &Path,
    cache: &NpmCache,
    state: &InstallState,
    source: Option<&S>,
) -> Result<InstallReport, InstallError<S::InitError>> {
    let mut report = fetch_blocking(plan, cache, source)?;
    materialize(plan, cache, dir, state, &mut report)?;
    fold_plan_counts(&mut report, plan);
    Ok(report)
}

/// The fetch phase's **async island**: build a `tokio` runtime, run the phase on
/// it, and return synchronously.
///
/// Networking is the only async work in an install, so an install stays sync and
/// owns a runtime for this call alone rather than the binary being
/// `#[tokio::main]` (materialization is blocking filesystem IO on its own thread
/// pool). `--offline` rides the `Option<&S>` seam rather than branching the
/// orchestration: no source means a cache miss is an `OfflineCacheMiss`.
fn fetch_blocking<S: TarballSource>(
    plan: &InstallPlan,
    cache: &NpmCache,
    source: Option<&S>,
) -> Result<InstallReport, InstallError<S::InitError>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(io_err("start async runtime"))?;
    runtime.block_on(run_fetch_phase(
        plan,
        cache,
        source,
        DEFAULT_FETCH_CONCURRENCY,
    ))
}

/// Build a `--dry-run` report: what *would* happen.
///
/// Probes the cache read-only
/// for cached-vs-would-fetch and counts would-place placements; no download,
/// no `node_modules` written, nothing in the cache created, swept, or removed.
///
/// The cache verdict is the real run's: every present tarball is re-hashed
/// ([`CacheProbe::verify`], no unlink). Online, a mismatch is counted
/// would-fetch and listed in [`InstallReport::healed`] (the real run discards
/// and refetches it); offline it is [`PackageError::OfflineCacheCorrupt`]. An
/// unreadable entry is [`PackageError::Io`] either way. Offline, corrupt outranks
/// unreadable as the real run's `outranking` does (the real run can report
/// only what it collected before an unreadable entry aborts it), then a
/// would-fetch tarball as [`PackageError::OfflineCacheMiss`]. Packages are named
/// as the fetch phase names them (sorted). An absent cache directory probes as
/// empty — everything would fetch — where the real run creates it.
///
/// Serial: a warm dry run hashes the whole cache on one thread, where the real
/// run hashes concurrently.
///
/// # Errors
///
/// As above: [`PackageError::OfflineCacheCorrupt`],
/// [`PackageError::OfflineCacheMiss`], or [`PackageError::Io`].
pub fn dry_run_report_with(
    plan: &InstallPlan,
    cache: &CacheProbe,
    offline: bool,
) -> Result<InstallReport, PackageError> {
    let mut report = InstallReport {
        dry_run: true,
        ..InstallReport::default()
    };
    let labels = PackageLabels::new(plan);
    let mut misses = Vec::new();
    let mut corrupt = Vec::new();
    let mut unreadable = None;
    for integrity in plan.fetch_set.keys() {
        if !cache.contains(integrity) {
            report.fetched += 1; // would fetch
            if offline {
                misses.push(labels.label(integrity));
            }
            continue;
        }
        // Re-hashed online too, as the real run re-verifies every hit.
        match cache.verify(integrity) {
            Ok(()) => report.cached += 1,
            // Online the real run discards and refetches it: would fetch, and
            // reported as healed so the tamper signal is not lost.
            Err(CacheError::Corrupt { .. }) if !offline => {
                report.fetched += 1;
                report.healed.push(labels.label(integrity));
            }
            Err(CacheError::Corrupt { .. }) => corrupt.push(CorruptCacheItem {
                package: labels.label(integrity),
                path: cache.entry_path(integrity).display().to_string(),
            }),
            Err(other) => {
                unreadable.get_or_insert_with(|| io_from_cache(other));
            }
        }
    }
    if !corrupt.is_empty() {
        corrupt.sort_by(|a, b| a.package.cmp(&b.package));
        return Err(PackageError::OfflineCacheCorrupt { entries: corrupt });
    }
    if let Some(e) = unreadable {
        return Err(e);
    }
    if !misses.is_empty() {
        misses.sort();
        return Err(PackageError::OfflineCacheMiss { packages: misses });
    }
    report.healed.sort();
    report.placed = plan.placements.len(); // would place
    report.linked = plan.links.len(); // would link
    // Would-link: every *declared* bin. An upper bound — a real run additionally
    // skips bins whose target file the tarball turns out not to ship (or, for a
    // linked package, that is not already a plain executable file) — but far
    // more honest than a flat `0`.
    report.bins_linked = plan.placements.iter().map(|p| p.bins.len()).sum::<usize>()
        + plan.links.iter().map(|l| l.bins.len()).sum::<usize>();
    fold_plan_counts(&mut report, plan);
    Ok(report)
}

/// Fold the plan's informational counts (platform-skipped optionals, skipped
/// install-script package names) into a report. Shared by the real and dry-run
/// paths so both surfaces report identically.
fn fold_plan_counts(report: &mut InstallReport, plan: &InstallPlan) {
    report.skipped_optional = plan.skipped.len();
    report
        .unknown_entry_fields
        .clone_from(&plan.unknown_entry_fields);
    // Distinct package names: a package present at multiple depths (e.g. a hoisted
    // `esbuild` and a nested `vite/node_modules/esbuild`) skips the same install
    // script, so collapse the names rather than reporting `esbuild` twice. Order
    // follows the depth-sorted plan (deterministic); the set only de-dups.
    let mut seen = std::collections::BTreeSet::new();
    report.skipped_scripts = plan
        .skipped_scripts
        .iter()
        .map(|p| p.package_portion().to_string())
        .filter(|name| seen.insert(name.clone()))
        .collect();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::entry::InstallPath;

    #[test]
    fn skipped_scripts_dedup_by_package_name() {
        // gro's real tree carries two `esbuild` copies with install scripts — a
        // hoisted one and vite's nested one. Both skip the same script, so the
        // report names `esbuild` once, not twice.
        let plan = InstallPlan {
            skipped_scripts: vec![
                InstallPath::new("node_modules/esbuild"),
                InstallPath::new("node_modules/vite/node_modules/esbuild"),
                InstallPath::new("node_modules/other"),
            ],
            ..Default::default()
        };
        let mut report = InstallReport::default();
        fold_plan_counts(&mut report, &plan);
        assert_eq!(report.skipped_scripts, vec!["esbuild", "other"]);
    }
}
