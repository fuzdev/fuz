# fuzi

`fuzi` installs exactly what a `package-lock.json` names into `node_modules`,
with npm-ci semantics: it resolves nothing, and runs no install or lifecycle
scripts and no compilation. fuzi is a first-party fuz tool (signed, installed with `fuz tool
install fuzi` once published; `cargo xtask install` installs a dev build); the
npm trees it installs are trust-anchored only by npm's `integrity` metadata.
The libraries are the package engine `fuz_package` and the npm bridge
`fuz_npm` (./crates.md § `fuz_package`, § `fuz_npm`), which print nothing;
`fuzi` is their CLI.

## Commands

Run in the project directory. Each verb takes `--help`.

```bash
fuzi install [--omit dev|optional|peer]… [--ignore-manifest] [--dry-run] [--offline] [--force] [--json] [-q] [-v]
fuzi verify [--omit …] [--json]   # structural check: presence, versions, links and their bins, platform variants
fuzi clean [--dry-run] [--json]   # sweep crash-leaked staging trees
```

- `install --dry-run` writes neither `node_modules` nor the cache, and
  re-hashes every cached tarball it would use — unless `node_modules` is up to
  date (§ Up to date), which it reports without touching the cache.
  `--dry-run --force` is the full dry run.
- `install --force` re-installs even when `node_modules` is up to date; it
  changes nothing else.
- `verify --omit` must match the install's. A failed verify names
  `fuzi install --force` as the repair: a plain install over the tree can be
  a no-op.
- `clean` never touches `node_modules` or the cache. Don't run it during an
  install in the same project: it would sweep that install's live staging tree.

## Inputs

- **Lockfile** — `package-lock.json` v2 or v3, read through its `packages`
  map; v1, a missing version, or an unknown one is refused. Other lockfile
  formats are not read. fuzi's own `fuzi.lock` (format, reader and writer)
  is built in the libraries, and no verb reads it yet.
- **Drift guard** — `package.json` must agree with the lockfile;
  `--ignore-manifest` skips the check. Both files must be regular files under a
  size cap.
- **No other configuration** — no `.npmrc` and no registry auth; the
  environment it reads is `FUZ_HOME` (else `HOME`) and the standard
  `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` proxy variables.

## Fetching and placement

- Fetches exactly each entry's `resolved` URL, https only; redirects are
  refused. Every tarball is checked against its sha512 `integrity`.
- A lock that gives one version copies with different sha512 integrities
  contradicts itself and is refused before anything is fetched
  (`lock_integrity_conflict`, 65), counting copies the install wouldn't
  place (off-platform optional, omitted dev).
- Platform packages are selected by os / cpu / libc (libc is probed on Linux
  only) and placed, never built. Skipped install scripts are reported.
- Only depth-1 sibling `link: true` entries are linked, as relative symlinks; a
  link target is local source fuzi never writes to. `.bin` links are created.

## Up to date

Every install writes `node_modules/.fuzi-state.json`, the install-state
marker, into the tree before the swap:

```json
{
  "lock_blake3": "<blake3 hex of the package-lock.json bytes>",
  "lock_source": "package_lock",
  "host": { "os": "linux", "cpu": "x64", "libc": "glibc" },
  "omit": ["dev"],
  "fuzi_version": "<version>"
}
```

`libc` is `null` when the host has no libc filter; `omit` is sorted and
deduplicated. An install is a no-op when all of these hold:

- the marker equals the one this install would write: the same lockfile
  bytes, host, `--omit` set, and fuzi version;
- npm's `node_modules/.package-lock.json` is absent (npm writes it on every
  install; fuzi never does);
- every top-level package the lockfile places is there — `node_modules/<name>`
  or `node_modules/@scope/<name>` as a directory, a link as a symlink.

A marker that is missing, a symlink, not a regular file, over 64 KiB, or not
the schema is a mismatch, never an error. The drift guard, the link-target
check, and the `node_modules` check still run first. A no-op prints
`fuzi: node_modules is up to date with package-lock.json · --force re-installs`
(`"up_to_date": true` under `--json`), keeps the plan's warnings, and opens
neither the cache nor an HTTPS client, so it succeeds `--offline` with a cold
cache. It does not look below the top level or inside a package: `fuzi verify`
checks the structure, and `--force` rebuilds the tree.

fuzi does not fsync the files it extracts: after a host crash or power loss
soon after an install, the marker can outlive file contents that never
reached the disk, and `fuzi install --force` rebuilds the tree.

## Cache and swap

- Tarballs are cached by integrity at
  `~/.fuz/cache/npm/sha512-<hex>/package.tgz` (./fuz_home.md); `--offline` uses
  only the cache.
- An install its cache satisfies builds no HTTPS client (a no-op opens no
  cache at all), so it runs on a CPU
  the TLS provider can't run on (./platform_support.md § TLS CPU floor);
  `--dry-run` never builds one, so it doesn't predict that refusal.
- The tree is built in a `.fuzi-installing-*` staging directory, then renamed
  over `node_modules`, keeping the previous tree as `.fuzi-old-*` until the
  swap completes. `node_modules` must be renameable in place: a symlink, a
  non-directory, or a mount point is refused.
- During an install (not `--dry-run`), SIGINT, SIGTERM, or (on Linux) SIGHUP
  drains the staging tree and exits `128 + signum`; an inherited ignore stays
  ignored. `fuzi clean` handles what a hard kill leaves behind.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | ok |
| `64` | usage |
| `65` | bad data: lockfile, drift, a lock that contradicts itself, a refused entry, an integrity or cache mismatch, a permanent fetch failure, a link target, a failed verify, a hostile tarball |
| `66` | missing input |
| `69` | `--offline` cache miss |
| `73` | not enough disk space, or `node_modules` can't be created or replaced |
| `74` | I/O, including an oversized project file and a tarball that won't extract because of the disk |
| `75` | transient fetch failure, interrupted, or staging cut into |
| `78` | TLS configuration, or a CPU the TLS provider can't run on |
| `129` / `130` / `143` | SIGHUP / SIGINT / SIGTERM |

## Gate and bench

- `scripts/fuzi-gate.sh` — the empirical acceptance gate: a script-skipped
  install that still builds with esbuild and vite
  (../scripts/fuzi-gate/README.md).
- `scripts/fuzi-bench.sh [--compare <other-fuzi>]` — performance claims about
  fuzi come from here; `TMPDIR` picks the filesystem it measures.
- `scripts/fuzi-resolve-gate/` — the resolver held to npm over a frozen
  metadata snapshot: fuzi's side is `fuz_npm`'s `resolve` example, every
  difference from `npm install --package-lock-only` must be a named kind;
  local only (../scripts/fuzi-resolve-gate/README.md).
