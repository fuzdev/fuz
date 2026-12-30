//! The resolution gate's fuzi side: resolve one project and print the
//! settled graph, or the refusal, as JSON (`scripts/fuzi-resolve-gate/`).
//!
//! ```text
//! cargo run -p fuz_npm --example resolve -- <dir> --cache <dir> --now <time> \
//!     [--offline] [--policy <json>] [--prefer-lock | --prefer-fuzi-lock <path>] \
//!     [--write-lock <path> [--write-package-lock <path>]] \
//!     [--place <host> [--omit <class>]…] --json
//! ```
//!
//! - The project at `<dir>` is read through `read_resolve_input`, with
//!   `--policy` in place of its `"fuz"` block and, with `--prefer-lock`,
//!   `package-lock.json` as the preference (else none).
//! - `--prefer-fuzi-lock` reads a `fuzi.lock` as the preference instead
//!   (every instance kept with the lock's manifest). A lock its reader
//!   refuses ends the run with its error; one that contradicts itself
//!   (`derive_graph`) or that `package.json` drifted from (`check_stale`)
//!   is drift: its text goes to stderr and the resolve repairs it.
//! - `--write-lock` writes the settled graph's `fuzi.lock` to `<path>`,
//!   then holds it to itself: it must read back to the same lock and the
//!   same bytes, and its derived graph must be the resolution's. A
//!   failure prints the difference and exits 70.
//! - Before the lock is written, each package that bundles dependencies and
//!   whose children are not yet known (a fresh pick; one kept from
//!   `fuzi.lock` carries them) has them read from its tarball: cached under
//!   `<cache>/tarballs`, fetched online, read from that cache alone with
//!   `--offline`, and verified against the version's integrity. A bundle
//!   fuzi does not model ends the run with its error.
//! - `--write-package-lock` (with `--write-lock`) also writes the graph's
//!   `package-lock.json` projection to `<path>` and records its digest in
//!   the `fuzi.lock`; the lock as read back, its graph placed again, must
//!   project to the same bytes, and the digest must be theirs. A
//!   projection refusal ends the run with its error.
//! - The metadata cache is `--cache` (never `~/.fuz`): online, the
//!   registry revalidated through it; `--offline`, the cache alone.
//! - `--now` (RFC 3339 in UTC, `2026-12-18T12:00:00Z`) is the time the
//!   cooldown counts back from, so a replay is reproducible.
//! - Every resolution passes `check_invariants`, and its placed
//!   `node_modules` tree (`place`) passes `check_placement`; a violation
//!   prints them and exits 70. With `--write-lock`, the lock's derived graph
//!   places to the same tree.
//! - `--place <os>-<cpu>[-<libc>]` (`linux-x64-glibc`, `darwin-arm64`) adds
//!   `placement` to the document: the tree by path (each copy's instance and
//!   its dependency-reason flags), and that host's plan under `--omit`
//!   (`dev`, `optional`, `peer`; repeatable): the paths installed in plan
//!   order, `skipped`, `skipped_scripts`, or the refusals.
//!
//! stdout is one JSON document, the same bytes for the same inputs (an
//! offline replay is compared to its online run byte for byte); stderr's
//! last line is the run's source calls and requests as one JSON object
//! (`{"fetches": …}`), which differ between the two: online every
//! document call is a request, offline a request shows as a write to the
//! cache, which a replay must not make. Exits 0 resolved; a
//! refused resolve's code (65, or 75 when waiting fixes it); another
//! failure's fuzi exit code; 64 for a bad command line.
//!
//! Not shipped: an example is built only by `cargo run --example` and the
//! workspace's `--all-targets` gates.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Mutex, PoisonError};
use std::time::SystemTime;

use argh::FromArgs;
use fuz_npm::{
    Deprecation, Doctype, EX_USAGE, FuziError, FuziLock, MetadataCache, NpmExtra, NpmMetadata,
    NpmPlacedTree, NpmRefusal, NpmResolution, NpmResolveInput, NpmSemver, NpmTarballSource,
    NpmVersion, OfflineMetadata, OnlineMetadata, PackageName, Packument, PackumentSource, Registry,
    Unresolvable, VersionDocument, bundle_unread, format_timestamp, fuzi_lock_root, graph_plan,
    name_from_folder, parse_timestamp, prefer_fuzi_lock, project_package_lock, read_bundles,
    read_resolve_input, read_root_manifest, record_package_lock, resolve_input, unmodeled_json,
    write_fuzi_lock,
};
use fuz_package::{
    Absence, Cpu, DepClass, DropReason, Dropped, EdgeMap, EdgeTarget, Exposure, HeldBack,
    InstallPath, InstanceId, LazySource, Libc, NpmCache, Omit, Origin, Os, Platform, PlatformToken,
    Requirer, ResolveNote, ResolveRefusal, ResolvedEdge, Spec, Strictness, check_invariants,
    check_placement, check_stale, copy_flags, derive_graph, graph_differences, io_from_cache,
    place,
};
use fuz_sys::text::{escape_untrusted, needs_escape};
use serde_json::{Map, Value, json};

/// `EX_SOFTWARE`: the resolver broke one of its own invariants.
const EX_SOFTWARE: u8 = 70;

/// Resolve one project for the resolution gate and print it as JSON.
#[derive(FromArgs)]
struct Args {
    /// the project directory (holding package.json)
    #[argh(positional)]
    dir: PathBuf,

    /// the metadata cache root (the gate's snapshot)
    #[argh(option)]
    cache: PathBuf,

    /// the time the cooldown counts back from (RFC 3339, UTC)
    #[argh(option)]
    now: String,

    /// read only the metadata cache
    #[argh(switch)]
    offline: bool,

    /// a "fuz" block (JSON) in place of package.json's
    #[argh(option)]
    policy: Option<String>,

    /// prefer the versions package-lock.json holds
    #[argh(switch)]
    prefer_lock: bool,

    /// prefer the versions a fuzi.lock holds (dev-only)
    #[argh(option)]
    prefer_fuzi_lock: Option<PathBuf>,

    /// write the settled graph's fuzi.lock here (dev-only)
    #[argh(option)]
    write_lock: Option<PathBuf>,

    /// with --write-lock, also write the graph's package-lock.json here (dev-only)
    #[argh(option)]
    write_package_lock: Option<PathBuf>,

    /// print the placed tree and this host's plan: <os>-<cpu>[-<libc>] (dev-only)
    #[argh(option)]
    place: Option<String>,

    /// a dependency class the --place plan omits: dev, optional, peer (repeatable)
    #[argh(option)]
    omit: Vec<String>,

    /// print the result as JSON
    #[argh(switch)]
    json: bool,
}

fn main() -> ExitCode {
    let args = match fuz_sys::cli::parse_env_args::<Args>(EX_USAGE) {
        Ok(args) => args,
        Err(code) => return code,
    };
    let Some(now) = parse_timestamp(&args.now) else {
        eprintln!(
            "error: --now {} is not an RFC 3339 UTC time (2026-12-18T12:00:00Z)",
            escape_untrusted(&args.now)
        );
        return ExitCode::from(EX_USAGE);
    };
    let policy = match args.policy.as_deref().map(serde_json::from_str::<Value>) {
        None => None,
        Some(Ok(policy)) => Some(policy),
        Some(Err(e)) => {
            eprintln!("error: --policy is not JSON: {e}");
            return ExitCode::from(EX_USAGE);
        }
    };
    if args.prefer_lock && args.prefer_fuzi_lock.is_some() {
        eprintln!("error: --prefer-lock and --prefer-fuzi-lock are one or the other");
        return ExitCode::from(EX_USAGE);
    }
    let host = match args.place.as_deref().map(parse_host) {
        None => None,
        Some(Ok(host)) => Some(host),
        Some(Err(problem)) => {
            eprintln!("error: --place {problem}");
            return ExitCode::from(EX_USAGE);
        }
    };
    let omit = match args
        .omit
        .iter()
        .map(|o| o.parse::<Omit>())
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(omit) => omit,
        Err(problem) => {
            eprintln!("error: --omit: {}", escape_untrusted(&problem));
            return ExitCode::from(EX_USAGE);
        }
    };
    if args.write_package_lock.is_some() && args.write_lock.is_none() {
        eprintln!("error: --write-package-lock needs --write-lock");
        return ExitCode::from(EX_USAGE);
    }
    if host.is_none() && !omit.is_empty() {
        eprintln!("error: --omit needs --place");
        return ExitCode::from(EX_USAGE);
    }
    let (outcome, fetches) = run(&args, now, policy.as_ref());
    let (document, code) = match outcome {
        Ok((input, resolution)) => match check_invariants(&input, &resolution) {
            Ok(()) => settled(&args, &input, &resolution, host.as_ref(), &omit),
            Err(violations) => (
                json!({
                    "status": "invariant_violation",
                    "violations": violations
                        .iter()
                        .map(|v| escape_untrusted(&format!("{v:?}")))
                        .collect::<Vec<_>>(),
                }),
                EX_SOFTWARE,
            ),
        },
        Err(FuziError::Unresolvable(unresolvable)) => {
            let code = unresolvable.exit_code();
            (unresolvable_json(&unresolvable), code)
        }
        Err(e) => (error_json(&e, policy.is_some()), e.exit_code()),
    };
    if args.json {
        match serde_json::to_string_pretty(&document) {
            Ok(text) => println!("{}", terminal_safe_json(&text)),
            Err(e) => {
                eprintln!("error: the result did not serialize: {e}");
                return ExitCode::from(EX_SOFTWARE);
            }
        }
    } else {
        print_human(&document);
    }
    eprintln!(
        "{}",
        terminal_safe_json(&json!({ "fetches": fetches }).to_string())
    );
    ExitCode::from(code)
}

/// A resolution that passed `check_invariants`: placed and held to
/// `check_placement`, its lock written when asked, and its document, with
/// the placement for `host` when `--place` asked for one.
fn settled(
    args: &Args,
    input: &NpmResolveInput,
    resolution: &NpmResolution,
    host: Option<&Platform>,
    omit: &[Omit],
) -> (Value, u8) {
    let tree = place(resolution);
    if let Err(violations) = check_placement(resolution, &tree) {
        let document = json!({
            "status": "placement_violation",
            "violations": violations
                .iter()
                .map(|v| escape_untrusted(&v.to_string()))
                .collect::<Vec<_>>(),
        });
        return (document, EX_SOFTWARE);
    }
    if let Some(path) = args.write_lock.as_deref()
        && let Err(problem) = write_lock(args, path, input, resolution, &tree)
    {
        return problem;
    }
    let mut document = resolution_json(resolution);
    if let (Some(host), Some(spec), Value::Object(map)) =
        (host, args.place.as_deref(), &mut document)
    {
        map.insert(
            "placement".into(),
            placement_json(resolution, &tree, host, spec, omit),
        );
    }
    (document, 0)
}

/// Read the input and resolve it over the cache (online or offline),
/// counting the source's calls.
fn run(
    args: &Args,
    now: SystemTime,
    policy: Option<&Value>,
) -> (Result<(NpmResolveInput, NpmResolution), FuziError>, Value) {
    let mut input = match read_resolve_input(&args.dir, args.prefer_lock, policy, now) {
        Ok(input) => input,
        Err(e) => return (Err(e), Value::Null),
    };
    if let Some(path) = &args.prefer_fuzi_lock {
        match read_fuzi_lock(path, &args.dir, &input) {
            Ok(lock) => prefer_fuzi_lock(&mut input, &lock),
            Err(e) => return (Err(e), Value::Null),
        }
    }
    let cache = MetadataCache::at(args.cache.clone());
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(source) => {
            return (
                Err(fuz_package::PackageError::Io {
                    what: "start async runtime",
                    source,
                }
                .into()),
                Value::Null,
            );
        }
    };
    if args.offline {
        let metadata = NpmMetadata::new(Counted::new(
            OfflineMetadata::new(cache.clone()),
            cache,
            false,
        ));
        let result = runtime.block_on(resolve_input(&input, &metadata));
        let fetches = metadata.session().source().report();
        (result.map(|r| (input, r)), fetches)
    } else {
        let metadata = NpmMetadata::new(Counted::new(
            OnlineMetadata::new(cache.clone()),
            cache,
            true,
        ));
        let result = runtime.block_on(resolve_input(&input, &metadata));
        let fetches = metadata.session().source().report();
        (result.map(|r| (input, r)), fetches)
    }
}

/// Read the `fuzi.lock` at `path`: a refusal is the run's error; drift
/// (a graph that contradicts itself, or a `package.json` that moved) goes
/// to stderr, and the resolve with the lock as its preference repairs it.
fn read_fuzi_lock(
    path: &std::path::Path,
    dir: &std::path::Path,
    input: &NpmResolveInput,
) -> Result<FuziLock, FuziError> {
    let bytes = std::fs::read(path).map_err(|source| fuz_package::PackageError::Io {
        what: "read fuzi.lock",
        source,
    })?;
    let lock = FuziLock::read(&bytes)?;
    if let Err(drift) = derive_graph(&lock) {
        eprintln!("{drift}");
    }
    let manifest = read_root_manifest(dir)?;
    if let Err(stale) = check_stale(&lock, &fuzi_lock_root(&manifest), &input.policy) {
        eprintln!("{stale}");
    }
    Ok(lock)
}

/// Write the settled graph's `fuzi.lock` to `path` and hold it to itself:
/// it reads back to the same lock and bytes, derives the resolution's
/// graph, and that graph places to the resolution's `tree`. With
/// `package_lock`, the projection is written there and its digest
/// recorded in the lock, and the derived graph must project to the same
/// bytes. `Err` is the run's JSON document and exit code: a violation's
/// 70, a projection refusal's own.
fn write_lock(
    args: &Args,
    path: &std::path::Path,
    input: &NpmResolveInput,
    resolution: &NpmResolution,
    tree: &NpmPlacedTree,
) -> Result<(), (Value, u8)> {
    let package_lock = args.write_package_lock.as_deref();
    let dir = args.dir.as_path();
    let problem = |what: &str, detail: Vec<String>| {
        (
            json!({
                "status": "lock_violation",
                "what": what,
                "detail": detail.iter().map(|d| escape_untrusted(d)).collect::<Vec<_>>(),
            }),
            EX_SOFTWARE,
        )
    };
    let manifest =
        read_root_manifest(dir).map_err(|e| problem("package.json", vec![e.to_string()]))?;
    let read =
        read_bundled(args, resolution, tree).map_err(|e| (error_json(&e, false), e.exit_code()))?;
    let resolution = read.as_ref().unwrap_or(resolution);
    let mut lock = write_fuzi_lock(resolution, &manifest, &input.policy)
        .map_err(|e| problem("write", vec![e.to_string()]))?;
    // The projection's inputs: package.json's bytes and the folder's name.
    let projection_input = || -> Result<(Vec<u8>, String), (Value, u8)> {
        let bytes = std::fs::read(dir.join("package.json"))
            .map_err(|e| problem("package.json", vec![e.to_string()]))?;
        let folder =
            std::fs::canonicalize(dir).map_err(|e| problem("package.json", vec![e.to_string()]))?;
        Ok((bytes, name_from_folder(&folder)))
    };
    let projected = match package_lock {
        None => None,
        Some(target) => {
            let (package_json, folder) = projection_input()?;
            let bytes = project_package_lock(resolution, tree, &package_json, &folder)
                .map_err(|e| (error_json(&e, false), e.exit_code()))?;
            record_package_lock(&mut lock, &bytes);
            std::fs::write(target, &bytes).map_err(|e| problem("write", vec![e.to_string()]))?;
            Some((bytes, package_json, folder))
        }
    };
    let bytes = lock.to_bytes();
    std::fs::write(path, &bytes).map_err(|e| problem("write", vec![e.to_string()]))?;
    let read = FuziLock::read(&bytes).map_err(|e| problem("read back", vec![e.to_string()]))?;
    if read != lock || read.to_bytes() != bytes {
        return Err(problem(
            "read back",
            vec!["the lock read back differs".into()],
        ));
    }
    let derived =
        derive_graph(&read).map_err(|drift| problem("derive", vec![drift.to_string()]))?;
    let differences = graph_differences(resolution, &derived);
    if !differences.is_empty() {
        return Err(problem("derive", differences));
    }
    let derived_tree = place(&derived);
    if derived_tree != *tree {
        return Err(problem(
            "place",
            vec!["the derived graph places to another tree".into()],
        ));
    }
    if let Err(stale) = check_stale(&read, &fuzi_lock_root(&manifest), &input.policy) {
        return Err(problem("stale", vec![stale.to_string()]));
    }
    if let Some((projected, package_json, folder)) = projected {
        // fuzi.lock and package.json alone: the lock as read, placed again.
        let again = project_package_lock(&derived, &derived_tree, &package_json, &folder)
            .map_err(|e| problem("project", vec![e.to_string()]))?;
        if again != projected {
            return Err(problem(
                "project",
                vec!["the lock's derived graph projects to other bytes".into()],
            ));
        }
        let mut recorded = read.clone();
        record_package_lock(&mut recorded, &again);
        if recorded.projections != read.projections {
            return Err(problem(
                "project",
                vec!["the lock records another digest".into()],
            ));
        }
    }
    Ok(())
}

/// The resolution with every unread bundle's children read from its
/// tarball (`read_bundles`), or `None` when nothing bundles: tarballs are
/// cached under `<cache>/tarballs`, opened only when one is read, and
/// fetched only online.
fn read_bundled(
    args: &Args,
    resolution: &NpmResolution,
    tree: &NpmPlacedTree,
) -> Result<Option<NpmResolution>, FuziError> {
    if !resolution
        .instances
        .values()
        .any(|instance| bundle_unread(&instance.manifest.extra))
    {
        return Ok(None);
    }
    let io = |what: &'static str| {
        move |source: std::io::Error| fuz_package::PackageError::Io { what, source }
    };
    let cache = NpmCache::open(args.cache.join("tarballs")).map_err(io_from_cache)?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(io("start async runtime"))?;
    let mut read = resolution.clone();
    let source = (!args.offline).then(|| LazySource::new(NpmTarballSource::new));
    runtime.block_on(read_bundles(&mut read, tree, &cache, source.as_ref()))?;
    Ok(Some(read))
}

/// A source that counts what it is asked, which asks went past the cache,
/// and what they wrote to it.
#[derive(Debug)]
struct Counted<P> {
    inner: P,
    cache: MetadataCache,
    registry: Registry,
    online: bool,
    counts: Mutex<Counts>,
}

/// One run's calls, by kind.
#[derive(Debug, Default)]
struct Counts {
    /// `(name, doctype)` → calls, and how many of them a `200` answered.
    documents: BTreeMap<(String, &'static str), (u32, u32)>,
    /// Unconditional refetches, by `(name, doctype)`.
    refetches: BTreeMap<(String, &'static str), u32>,
    /// Per-version documents asked for; the subset not in the cache before
    /// the call; and the subset the call wrote to the cache.
    version_calls: u32,
    version_absent: BTreeSet<String>,
    version_written: BTreeSet<String>,
    /// Per-version documents the registry refused (`name@version` → kind).
    version_refused: BTreeMap<String, &'static str>,
}

impl<P> Counted<P> {
    fn new(inner: P, cache: MetadataCache, online: bool) -> Self {
        Self {
            inner,
            cache,
            registry: Registry::npmjs(),
            online,
            counts: Mutex::new(Counts::default()),
        }
    }

    fn counts(&self) -> std::sync::MutexGuard<'_, Counts> {
        self.counts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The entry file's identity, to tell a `304` (untouched) from a
    /// `200` (replaced).
    fn stamp(&self, name: &PackageName, doctype: Doctype) -> Option<(SystemTime, u64)> {
        file_stamp(&self.cache.entry_path(&self.registry, name, doctype))
    }

    /// The counts as the stderr report, with each full document's size.
    fn report(&self) -> Value {
        let counts = self.counts();
        let mut by_doctype: BTreeMap<&str, (u32, u32)> = BTreeMap::new();
        let mut full = Map::new();
        for ((name, doctype), (calls, downloads)) in &counts.documents {
            let entry = by_doctype.entry(doctype).or_default();
            entry.0 += calls;
            entry.1 += downloads;
            if *doctype == "full" {
                let size = PackageName::parse(name)
                    .ok()
                    .and_then(|n| {
                        std::fs::metadata(self.cache.entry_path(&self.registry, &n, Doctype::Full))
                            .ok()
                    })
                    .map(|m| m.len());
                full.insert(name.clone(), json!(size));
            }
        }
        let documents: Map<String, Value> = by_doctype
            .into_iter()
            .map(|(doctype, (calls, downloads))| {
                // Online every call revalidates; offline no call can reach
                // the registry, so a request shows only as a cache write.
                let requests = if self.online { calls } else { downloads };
                (
                    doctype.to_string(),
                    json!({ "calls": calls, "requests": requests, "downloaded": downloads }),
                )
            })
            .collect();
        let refetches: u32 = counts.refetches.values().sum();
        json!({
            "mode": if self.online { "online" } else { "offline" },
            "documents": documents,
            "refetches": refetches,
            "version_documents": {
                "calls": counts.version_calls,
                "requests": if self.online {
                    counts.version_absent.len()
                } else {
                    counts.version_written.len()
                },
                "refused": counts.version_refused,
            },
            "full_documents": full,
        })
    }
}

/// A file's `(mtime, length)`, or `None` when it is absent.
fn file_stamp(path: &std::path::Path) -> Option<(SystemTime, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.modified().ok()?, meta.len()))
}

const fn doctype_tag(doctype: Doctype) -> &'static str {
    match doctype {
        Doctype::Abbreviated => "abbrev",
        Doctype::Full => "full",
    }
}

impl<P: PackumentSource + Sync> PackumentSource for Counted<P> {
    async fn packument(
        &self,
        name: &PackageName,
        doctype: Doctype,
    ) -> Result<Packument, FuziError> {
        let before = self.stamp(name, doctype);
        let result = self.inner.packument(name, doctype).await;
        let replaced = self.stamp(name, doctype) != before;
        let mut counts = self.counts();
        let entry = counts
            .documents
            .entry((name.to_string(), doctype_tag(doctype)))
            .or_default();
        entry.0 += 1;
        entry.1 += u32::from(replaced);
        drop(counts);
        result
    }

    async fn refetch(
        &self,
        name: &PackageName,
        doctype: Doctype,
        missing: &str,
    ) -> Result<Packument, FuziError> {
        *self
            .counts()
            .refetches
            .entry((name.to_string(), doctype_tag(doctype)))
            .or_default() += 1;
        self.inner.refetch(name, doctype, missing).await
    }

    async fn version_document(
        &self,
        name: &PackageName,
        version: &NpmVersion,
        integrity: &str,
    ) -> Result<VersionDocument, FuziError> {
        let id = format!("{name}@{version}");
        let path = self.cache.version_entry_path(&self.registry, name, version);
        let before = file_stamp(&path);
        {
            let mut counts = self.counts();
            counts.version_calls += 1;
            if before.is_none() {
                counts.version_absent.insert(id.clone());
            }
        }
        let result = self.inner.version_document(name, version, integrity).await;
        if file_stamp(&path) != before {
            self.counts().version_written.insert(id.clone());
        }
        if self.online
            && let Err(e) = &result
        {
            self.counts().version_refused.insert(id, e.kind());
        }
        result
    }
}

// --- JSON ------------------------------------------------------------------

const fn class_name(class: DepClass) -> &'static str {
    match class {
        DepClass::Prod => "prod",
        DepClass::Optional => "optional",
        DepClass::Peer => "peer",
        DepClass::OptionalPeer => "optional_peer",
        DepClass::Dev => "dev",
    }
}

fn id_text(id: &InstanceId<NpmSemver, PackageName>) -> String {
    id.to_string()
}

fn requirer_json(requirer: &Requirer<NpmSemver, PackageName>) -> Value {
    match requirer {
        Requirer::Root => Value::Null,
        Requirer::Instance(id) => json!(id_text(id)),
    }
}

fn spec_json(spec: &Spec<NpmSemver>, out: &mut Map<String, Value>) {
    match spec {
        Spec::Range(range) => {
            out.insert("spec".into(), json!(range.to_string()));
        }
        Spec::NotRegistry { spec } => {
            out.insert("spec".into(), json!(spec));
            out.insert("spec_kind".into(), json!("not_registry"));
        }
        Spec::Tag { tag } => {
            out.insert("spec".into(), json!(tag));
            out.insert("spec_kind".into(), json!("tag"));
        }
        Spec::Invalid {
            spec, strictness, ..
        } => {
            out.insert("spec".into(), json!(spec));
            out.insert(
                "spec_kind".into(),
                json!(match strictness {
                    Strictness::Shared => "invalid",
                    Strictness::Stricter => "invalid_stricter",
                }),
            );
        }
    }
}

fn drop_reason_json(reason: &DropReason<NpmSemver>) -> Value {
    match reason {
        DropReason::NotRegistry { spec } => json!({ "kind": "not_registry", "spec": spec }),
        DropReason::InvalidRange { spec, reason } => {
            json!({ "kind": "invalid_range", "spec": spec, "reason": reason })
        }
        DropReason::NoVersion { range } => {
            json!({ "kind": "no_version", "range": range.to_string() })
        }
    }
}

fn edge_json(edge: &ResolvedEdge<NpmSemver, PackageName>) -> Value {
    let mut out = Map::new();
    spec_json(&edge.spec, &mut out);
    match &edge.target {
        EdgeTarget::Instance(id) => {
            out.insert("target".into(), json!(id_text(id)));
        }
        EdgeTarget::Absent(Absence::NotRequired) => {
            out.insert("absent".into(), json!("not_required"));
        }
        EdgeTarget::Absent(Absence::Unsatisfied { selected }) => {
            out.insert("absent".into(), json!("unsatisfied"));
            out.insert(
                "selected".into(),
                json!(selected.iter().map(id_text).collect::<Vec<_>>()),
            );
        }
        EdgeTarget::Absent(Absence::Dropped(reason)) => {
            out.insert("absent".into(), json!("dropped"));
            out.insert("reason".into(), drop_reason_json(reason));
        }
    }
    Value::Object(out)
}

fn edges_json(edges: &EdgeMap<NpmSemver, PackageName>) -> Value {
    let mut out = Map::new();
    for (class, by_name) in edges {
        let names: Map<String, Value> = by_name
            .iter()
            .map(|(name, edge)| (name.to_string(), edge_json(edge)))
            .collect();
        out.insert(class_name(*class).into(), Value::Object(names));
    }
    Value::Object(out)
}

fn token_json<T>(tokens: &[PlatformToken<T>], text: impl Fn(&T) -> String) -> Value {
    json!(
        tokens
            .iter()
            .map(|t| match t {
                PlatformToken::Is(x) => text(x),
                PlatformToken::Not(x) => format!("!{}", text(x)),
            })
            .collect::<Vec<_>>()
    )
}

fn extra_json(extra: &NpmExtra, out: &mut Map<String, Value>) {
    out.insert("integrity".into(), json!(extra.integrity.to_sri()));
    out.insert("resolved".into(), json!(extra.resolved));
    out.insert("has_install_script".into(), json!(extra.has_install_script));
    out.insert("bundled".into(), json!(extra.bundled));
    out.insert(
        "deprecated".into(),
        json!(extra.deprecated.as_ref().map(Deprecation::message)),
    );
}

fn held_json(held: &[HeldBack<NpmSemver>]) -> Value {
    json!(
        held.iter()
            .map(|h| json!({
                "version": h.version.to_string(),
                "published": h.published.map(format_timestamp),
                "qualifies_at": h.qualifies_at.map(format_timestamp),
            }))
            .collect::<Vec<_>>()
    )
}

fn note_json(note: &ResolveNote<NpmSemver, PackageName>) -> Value {
    match note {
        ResolveNote::Deprecated { instance } => {
            json!({ "kind": "deprecated", "instance": id_text(instance) })
        }
        ResolveNote::AbovePromoted { instance, promoted } => json!({
            "kind": "above_promoted",
            "instance": id_text(instance),
            "promoted": promoted.to_string(),
        }),
        ResolveNote::CooldownHeldBack { instance, held } => json!({
            "kind": "cooldown_held_back",
            "instance": id_text(instance),
            "held": held_json(held),
        }),
        ResolveNote::OptionalDropped { requirer, dropped } => match dropped {
            Dropped::Named { name, reason } => json!({
                "kind": "optional_dropped",
                "requirer": requirer_json(requirer),
                "name": name.to_string(),
                "reason": drop_reason_json(reason),
            }),
            Dropped::BadName { raw, reason } => json!({
                "kind": "optional_dropped",
                "requirer": requirer_json(requirer),
                "raw": raw,
                "reason": { "kind": "bad_name", "reason": reason },
            }),
        },
        ResolveNote::UnusedAllowance { name, slots } => json!({
            "kind": "unused_allowance",
            "name": name.to_string(),
            "slots": slots.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
        ResolveNote::UnusedSlot { name, slot } => json!({
            "kind": "unused_slot",
            "name": name.to_string(),
            "slot": slot.to_string(),
        }),
    }
}

fn resolution_json(resolution: &NpmResolution) -> Value {
    let mut instances = Map::new();
    for (id, instance) in &resolution.instances {
        let manifest = &instance.manifest;
        let mut out = Map::new();
        out.insert("name".into(), json!(id.name.to_string()));
        out.insert("version".into(), json!(id.version.to_string()));
        out.insert(
            "origin".into(),
            json!(match instance.origin {
                Origin::Locked => "locked",
                Origin::New => "new",
            }),
        );
        extra_json(&manifest.extra, &mut out);
        let platform = &manifest.platform;
        out.insert("os".into(), token_json(&platform.os, |o| o.as_npm().into()));
        out.insert(
            "cpu".into(),
            token_json(&platform.cpu, |c| c.as_npm().into()),
        );
        out.insert(
            "libc".into(),
            token_json(&platform.libc, |l| {
                match l {
                    Libc::Glibc => "glibc",
                    Libc::Musl => "musl",
                    Libc::Unrecognized => "?",
                }
                .into()
            }),
        );
        let bins: Map<String, Value> = manifest
            .bins
            .iter()
            .map(|(command, target)| (command.as_str().to_string(), json!(target.as_str())))
            .collect();
        out.insert("bin".into(), Value::Object(bins));
        out.insert("edges".into(), edges_json(&instance.edges));
        instances.insert(id_text(id), Value::Object(out));
    }
    json!({
        "status": "resolved",
        "root": edges_json(&resolution.root),
        "instances": instances,
        "notes": resolution.notes.iter().map(note_json).collect::<Vec<_>>(),
    })
}

/// A refusal's data beyond its text, where the gate classifies by it.
fn refusal_detail(refusal: &NpmRefusal) -> Value {
    match refusal {
        ResolveRefusal::RangeInvalid {
            requirer,
            class,
            spec,
            reason,
            strictness,
            ..
        } => json!({
            "requirer": requirer_json(requirer),
            "class": class_name(*class),
            "spec": spec,
            "reason": reason,
            "stricter": matches!(strictness, Strictness::Stricter),
        }),
        ResolveRefusal::PeerConflict { selected, peer, .. } => json!({
            "selected": selected.to_string(),
            "requirer": requirer_json(&peer.requirer),
            "range": peer.range.to_string(),
        }),
        ResolveRefusal::PeerNeedsContext {
            peer, candidates, ..
        } => json!({
            "requirer": requirer_json(&peer.requirer),
            "class": class_name(peer.class),
            "range": peer.range.to_string(),
            "candidates": candidates.iter().map(id_text).collect::<Vec<_>>(),
        }),
        ResolveRefusal::Cooldown { held, .. } => json!({ "held": held_json(held) }),
        ResolveRefusal::NotRegistrySpec {
            requirer,
            class,
            spec,
            ..
        } => json!({
            "requirer": requirer_json(requirer),
            "class": class_name(*class),
            "spec": spec,
        }),
        ResolveRefusal::OptionalPeerExposed {
            peer,
            exposed,
            holder,
            at,
            ..
        } => json!({
            "requirer": requirer_json(&peer.requirer),
            "range": peer.range.to_string(),
            "exposed": id_text(exposed),
            "holder": requirer_json(&holder.requirer),
            "holder_class": class_name(holder.class),
            "holder_range": holder.range.to_string(),
            "at": match at {
                Exposure::Top { through } => json!({
                    "top": { "through": through.as_ref().map(id_text) },
                }),
                Exposure::Beside { via, via_class } => json!({
                    "beside": { "via": id_text(via), "class": class_name(*via_class) },
                }),
            },
        }),
        ResolveRefusal::TopSlotConflict { holders, .. } => json!({
            "holders": holders
                .iter()
                .map(|top| json!({
                    "instance": id_text(&top.instance),
                    "requirer": requirer_json(&top.holder.requirer),
                    "class": class_name(top.holder.class),
                    "range": top.holder.range.to_string(),
                    "through": top.through.as_ref().map(id_text),
                    "bringers": top.bringers.iter().map(requirer_json).collect::<Vec<_>>(),
                }))
                .collect::<Vec<_>>(),
        }),
        ResolveRefusal::NoLayout {
            peers,
            bound,
            violations,
        } => json!({
            "peers": peers
                .iter()
                .map(|(name, peer)| json!({
                    "name": name.to_string(),
                    "requirer": requirer_json(&peer.requirer),
                    "range": peer.range.to_string(),
                }))
                .collect::<Vec<_>>(),
            "bound": bound
                .iter()
                .map(|b| json!({
                    "name": b.name.to_string(),
                    "requirer": requirer_json(&b.peer.requirer),
                    "range": b.peer.range.to_string(),
                    "instance": id_text(&b.instance),
                }))
                .collect::<Vec<_>>(),
            "violations": violations
                .iter()
                .map(|v| escape_untrusted(&v.to_string()))
                .collect::<Vec<_>>(),
        }),
        _ => Value::Null,
    }
}

fn unresolvable_json(unresolvable: &Unresolvable) -> Value {
    let refusals: Vec<Value> = unresolvable
        .rendered()
        .into_iter()
        .map(|(kind, refusal, message)| {
            json!({
                "kind": kind,
                "package": refusal_package(refusal),
                "message": message,
                "detail": refusal_detail(refusal),
            })
        })
        .collect();
    let mut document = json!({
        "status": "unresolvable",
        "exit": unresolvable.exit_code(),
        "refusals": refusals,
        "allowance": unresolvable.allowance_wire(),
        "notes": unresolvable.refused.notes.iter().map(note_json).collect::<Vec<_>>(),
        "text": unresolvable.to_string(),
    });
    // The block as a policy writes it, for the gate to pass back.
    if let Value::Object(map) = &mut document
        && !unresolvable.refused.allowance.is_empty()
    {
        map.insert(
            "policy".into(),
            json!({ "allow_versions": unresolvable.allowance_wire() }),
        );
    }
    document
}

/// The package a refusal concerns, as `RefusalWire` reports it.
fn refusal_package(refusal: &NpmRefusal) -> Option<String> {
    match refusal {
        ResolveRefusal::RangeUnsatisfiable { name, .. }
        | ResolveRefusal::RangeInvalid { name, .. }
        | ResolveRefusal::NotRegistrySpec { name, .. }
        | ResolveRefusal::TagSpec { name, .. }
        | ResolveRefusal::LineConflict { name, .. }
        | ResolveRefusal::RangeConflict { name, .. }
        | ResolveRefusal::PeerConflict { name, .. }
        | ResolveRefusal::PeerNeedsContext { name, .. }
        | ResolveRefusal::Cooldown { name, .. }
        | ResolveRefusal::OptionalPeerExposed { name, .. }
        | ResolveRefusal::TopSlotConflict { name, .. } => Some(name.to_string()),
        ResolveRefusal::NoLayout { peers, bound, .. } => peers
            .first()
            .map(|(name, _)| name.to_string())
            .or_else(|| bound.first().map(|b| b.name.to_string())),
        ResolveRefusal::NameInvalid { .. } | ResolveRefusal::Unsettled { .. } => None,
    }
}

/// A failed run's document; an unmodeled input adds `fields` and `files`
/// as `fuzi` writes them (`unmodeled_json`).
fn error_json(error: &FuziError, policy_from_flag: bool) -> Value {
    let mut document = json!({
        "status": "error",
        "kind": error.kind(),
        "exit": error.exit_code(),
        "message": error_message(error, policy_from_flag),
    });
    if let (FuziError::UnmodeledField { fields }, Some(object)) = (error, document.as_object_mut())
    {
        object.extend(unmodeled_json(fields));
    }
    document
}

/// An error's text as this example's command line has it: no next step
/// naming fuzi's own flags (`--ignore-manifest`), and a policy problem
/// placed in `--policy` when the block came from there.
fn error_message(error: &FuziError, from_flag: bool) -> String {
    match error {
        FuziError::MissingInput { file, dir } => format!(
            "no {} in {}",
            file.file_name(),
            escape_untrusted(&dir.display().to_string())
        ),
        FuziError::PolicyInvalid { issues } if from_flag => issues
            .iter()
            .map(|issue| {
                format!(
                    "--policy{} is invalid: {}",
                    escape_untrusted(&issue.path),
                    issue.detail
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => fuz_sys::cli::format_error_chain_lines(error),
    }
}

/// `--place`'s host: `<os>-<cpu>[-<libc>]` in npm's tokens. `Err` is the
/// problem, the spec quoted escaped.
fn parse_host(spec: &str) -> Result<Platform, String> {
    let parts: Vec<&str> = spec.split('-').collect();
    let libc = match parts.get(2) {
        None => None,
        Some(token) => Some(
            Libc::from_npm(token)
                .ok_or_else(|| format!("{}: libc is glibc or musl", escape_untrusted(spec)))?,
        ),
    };
    match parts[..] {
        [os, cpu] | [os, cpu, _] if !os.is_empty() && !cpu.is_empty() => Ok(Platform {
            os: Os::from_npm(os),
            cpu: Cpu::from_npm(cpu),
            libc,
        }),
        _ => Err(format!(
            "{}: not <os>-<cpu>[-<libc>]",
            escape_untrusted(spec)
        )),
    }
}

/// The placed tree with each copy's flags, and `host`'s plan under `omit`.
fn placement_json(
    resolution: &NpmResolution,
    tree: &NpmPlacedTree,
    host: &Platform,
    spec: &str,
    omit: &[Omit],
) -> Value {
    let flags = copy_flags(resolution, tree);
    let mut copies = Map::new();
    for copy in &tree.copies {
        let set: Vec<&str> = flags.get(&copy.path).map_or_else(Vec::new, |f| {
            [
                (f.dev, "dev"),
                (f.optional, "optional"),
                (f.dev_optional, "dev_optional"),
                (f.peer, "peer"),
                (f.extraneous, "extraneous"),
            ]
            .into_iter()
            .filter_map(|(on, name)| on.then_some(name))
            .collect()
        });
        copies.insert(
            copy.path.as_str().to_string(),
            json!({ "instance": id_text(&copy.instance), "flags": set }),
        );
    }
    let paths =
        |paths: &[InstallPath]| json!(paths.iter().map(InstallPath::as_str).collect::<Vec<_>>());
    let mut out = Map::new();
    out.insert("host".into(), json!(escape_untrusted(spec)));
    out.insert(
        "omit".into(),
        json!(
            omit.iter()
                .map(|o| match o {
                    Omit::Dev => "dev",
                    Omit::Optional => "optional",
                    Omit::Peer => "peer",
                })
                .collect::<Vec<_>>()
        ),
    );
    out.insert("tree".into(), Value::Object(copies));
    match graph_plan(resolution, tree, host, omit) {
        Ok(plan) => {
            out.insert(
                "install".into(),
                json!(
                    plan.placements
                        .iter()
                        .map(|p| p.path.as_str())
                        .collect::<Vec<_>>()
                ),
            );
            out.insert("skipped".into(), paths(&plan.skipped));
            out.insert("skipped_scripts".into(), paths(&plan.skipped_scripts));
        }
        Err(FuziError::Refused { refusals }) => {
            out.insert(
                "refused".into(),
                json!(
                    refusals
                        .iter()
                        .map(|r| json!({ "path": r.path.as_str(), "kind": r.reason.code() }))
                        .collect::<Vec<_>>()
                ),
            );
        }
        Err(e) => {
            out.insert("error".into(), json!(e.kind()));
        }
    }
    Value::Object(out)
}

/// Without `--json`: a line or two for a person.
fn print_human(document: &Value) {
    match document.get("status").and_then(Value::as_str) {
        Some("resolved") => {
            let count = document
                .get("instances")
                .and_then(Value::as_object)
                .map_or(0, Map::len);
            let notes = document
                .get("notes")
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            println!("resolved: {count} instances, {notes} notes");
        }
        Some("unresolvable") => {
            if let Some(text) = document.get("text").and_then(Value::as_str) {
                println!("{text}");
            }
        }
        _ => println!("{}", terminal_safe_json(&document.to_string())),
    }
}

/// JSON with every non-printing character as `\uXXXX`: the same value to a
/// parser, inert to a terminal (fuzi's own `--json` rule).
fn terminal_safe_json(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    for c in json.chars() {
        if c == '\n' || !needs_escape(c) {
            out.push(c);
        } else {
            for unit in c.encode_utf16(&mut [0; 2]) {
                // Writing to a String is infallible.
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use fuz_npm::Unmodeled;

    use super::*;

    /// An unmodeled input's document carries `fields` (the `package.json`
    /// fields, always) and `files` (root files, only when there are any),
    /// as `fuzi`'s error JSON does.
    #[test]
    fn an_unmodeled_input_lists_its_fields_and_files() {
        let document =
            |fields: Vec<Unmodeled>| error_json(&FuziError::UnmodeledField { fields }, false);
        let v = document(vec![Unmodeled::Field("workspaces".to_string())]);
        assert_eq!(v["kind"], json!("unmodeled_field"));
        assert_eq!(v["exit"], json!(65));
        assert_eq!(v["fields"], json!(["workspaces"]));
        assert!(v.get("files").is_none());
        let v = document(vec![
            Unmodeled::Field("packageExtensions".to_string()),
            Unmodeled::ExtensionFile(".npm-extension.mjs"),
        ]);
        assert_eq!(v["fields"], json!(["packageExtensions"]));
        assert_eq!(v["files"], json!([".npm-extension.mjs"]));
        assert_eq!(
            v["message"],
            json!(
                "package.json declares \"packageExtensions\", which fuzi does not model — remove it, or install with npm\n  \
                 .npm-extension.mjs at the project root changes how npm resolves, which fuzi does not model — remove it, or install with npm"
            )
        );
        let v = document(vec![Unmodeled::ExtensionFile(".npm-extension.cjs")]);
        assert_eq!(v["fields"], json!([]));
        assert_eq!(v["files"], json!([".npm-extension.cjs"]));
    }
}
