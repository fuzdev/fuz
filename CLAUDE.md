# Fuz

> the fuz CLI, fuzd daemon, and Rust crates beneath the Fuz stack's servers

A Rust workspace: the `fuz` CLI (installs signed first-party tools), the
optional `fuzd` daemon (demand-driven workloads), the `fuzi` npm installer,
and the shared spine crates that server apps build on.

Conventions and standing rules: the
[fuz-stack skill](https://docs.fuz.dev/skills/fuz-stack).

## Status

Pre-alpha. Built: daemon lifecycle, the workload registry with its observer and
watcher kinds, the dormant sidecar machinery, artifact management, Ed25519
signing (producer side in `fuz_sign`; `fuz` verifies only), storage backends
(local / `forge://` / `ssh://` / read-only `https://`; deliberately no S3), and
distribution (fetch/verify/upgrade on `fuz`; producing on `fuzf` — the
[fuz_forge](https://github.com/fuzdev/fuz_forge) CLI — and `xtask`).

- **Validated end to end**: the `ssh://` loop on a real OpenSSH host (signed
  publish → fetch → verify → install; the `#[ignore]` `fuz_storage`
  `test_ssh_round_trip` and `fuz_sign` `signed_trust_ssh` suites), and the
  `forge://` read path against a live fuz_forge.
- **Not yet**: `install.sh` on a clean host (implemented, with a local e2e
  harness); the hosted install channel (nothing published to fetch); the
  `https://` backend against a live TLS host (loopback tests only); a public
  release log (the check is built and inactive unless `FUZ_RELEASE_LOG_URL` is
  set).

## Checks

```bash
# local equivalents of the CI gates (exact list: docs/testing.md § CI)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace                # DB tests on pglet, in-process (a `pglet` checkout beside this one)
(umask 000; cargo test --workspace)   # CI's umask leg: the ~/.fuz mode assertions
# the PostgreSQL leg (db-tests): the recipe in docs/testing.md § Postgres suites
cargo xtask check-release        # release audit: forbidden crates, layering, test_* features on release edges, re-declared lint tables, test files no target runs
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features --document-private-items
```

What that leaves out:

- **The PostgreSQL leg.** Plain `cargo test` reports the Postgres-only tests
  ignored. A change to a row lock, a locking read or a `RETURNING` order runs
  the leg (./docs/testing.md § Postgres suites).
- **fuz_app's cross-backend suite.** A change to a spine crate that
  `testing_spine_stub` links runs it too: the Rust tests can all be green with
  a cell handler broken (./docs/testing.md § Cross-backend suite).
- **The `#[ignore]` suites no CI job runs either**: `fuz_eval`'s `real_gro` and
  `uid_drop`, and the `ssh://` suites (./docs/testing.md § CI).
- **The script suites**, for a change to `fuzi`, `fuz_package`, `fuz_npm`, or
  `fuz_archive`, or to `scripts/install.sh`. CI runs the fuzi gate's glibc leg,
  the semver table's regeneration, and the install.sh suites, not the musl leg,
  the resolve gate, or the collation table's regeneration (./docs/testing.md
  § CI):

```bash
scripts/fuzi-gate.sh [--glibc-only | --musl-only]   # acceptance gate (scripts/fuzi-gate/README.md)
scripts/fuzi-bench.sh [--compare <other-fuzi>]      # perf claims about fuzi come from here, not reasoning; TMPDIR picks the filesystem it measures
node scripts/fuzi-resolve-gate/run.mjs fill|replay --gate <dir> <project-dir>…   # resolver vs npm over a frozen snapshot (scripts/fuzi-resolve-gate/README.md)
node scripts/semver-diff/gen.mjs   # after changing it or its inputs: regenerates fuz_npm's node-semver table (scripts/semver-diff/README.md)
node scripts/collate-diff/gen.mjs  # after changing it, or under a new node or ICU: regenerates fuz_npm's collation table (scripts/collate-diff/README.md)
# install.sh end-to-end + mutation gate (scripts/install-test/README.md)
scripts/install-test.sh && scripts/install-test-mutants.sh
```

## Docs

- **Working in a crate**: read its section of ./docs/crates.md and its rustdoc
  first (§ Crates)
- **An error, a hint, or untrusted text in output**: ./docs/crates.md § Error
  rendering
- **Tests or CI**, a crate's first DB test included: ./docs/testing.md
- **Anything under `~/.fuz/`**, its modes, `PATH`, or `FUZ_HOME`:
  ./docs/fuz_home.md
- **fuzd's lifecycle**: ./docs/daemon_lifecycle.md
- **`fuz artifact`, content hashes, or store entries**: ./docs/artifacts.md
- **Fetching, verifying, or installing a release**, the manifest, the tarball,
  or storage keys: ./docs/release_format.md
- **`--storage` or a backend**: ./docs/storage_backends.md
- **Signing or the release keys**: ./docs/signing.md
- **What fuz distribution protects against**: ./docs/security-model.md
- **A gate, a limit, a credential, a row lock, or cell access in the spine**:
  fuz_app's
  [docs/security.md](https://github.com/fuzdev/fuz_app/blob/main/docs/security.md),
  which covers both spines
- **Adding a spine action**: ./docs/crates.md § Adding an action
- **The release log**: ./docs/release_log_check.md for the check `fuz` makes,
  ./docs/release_log.md for the writers
- **Publishing or pruning a release**: ./docs/release_workflow.md
- **`fuzi`**: ./docs/fuzi.md
- **Platform-specific code**: ./docs/platform_support.md, which has the rules
  and the inventory
- **Something that looks missing**: ./docs/deferred.md and
  ./docs/deferred_security.md, evaluated and deferred, with revisit triggers

## Scope

**fuz is a tool that installs other tools** — minimal, Rust-only, no HTTP
server, no embedded JS runtime. It installs only what is inside its **seal**:
signed, blake3-pinned, audited @fuzdev artifacts. Things that look like part of
fuz from outside are *separate binaries fuz installs*:

- `fuzd` — the daemon. Built in this repo but installed separately: the fuz
  self artifact is fuz-only, and fuzd lands under `~/.fuz/tools/fuzd/` via
  `cargo xtask install` (dev) or `fuz tool install fuzd`. An **optional dep**:
  `fuz self` / `tool` / `artifact` work standalone; `fuz workload observe`, the
  one fuzd-backed surface, fails with a `fuzd start` hint when the daemon isn't
  reachable.
- `fuzi` — pragmatic npm package manager (pnpm's mold). `fuzi install`
  reads npm's `package-lock.json` v2 and v3 (through their shared
  `packages` map; a lock without one refuses) and resolves nothing yet. The
  resolver, fuzi's own `fuzi.lock`, placement and the `package-lock.json`
  projection are built as libraries in `fuz_package` and `fuz_npm`, not
  yet behind a verb. The lockfile surface is closed at `package-lock.json`
  and `fuzi.lock` (no pnpm/bun/deno). fuzi sits on the seal's edge: it is a
  first-party tool (signed, installed with `fuz tool install fuzi` once
  published; `cargo xtask install` installs a dev build), but the npm trees
  it installs are trust-anchored only by npm's integrity metadata.
- Planned, not built: `fuzp` (a pure-registry package manager, installs only
  inside the seal), `fuzb` (a Vite replacement), and the `fuz_registry` crate.
- `zap`, `zzz`, `tsv` — installable via `fuz tool install` once published (the
  `FIRST_PARTY_TOOLS` allowlist, which also reserves names for unbuilt tools).

fuzd's organizing primitive is the **workload** — a long-running thing tied to
client demand, over a generic registry (refcount / idle-grace / sharing) with
streaming responses. Built kinds: the **observer** (poll-driven process /
network / services sampler) and the **watcher** (event-driven
`notify`/inotify filesystem watch, one watcher serving many clients). The
sidecar kind is dormant (§ Sidecar workload); other kinds wait on a consumer.

**No surprising hidden behavior.** fuz never installs, modifies, or runs
anything the user didn't explicitly request: a config change doesn't trigger
an install, a workload registration doesn't auto-install its dependencies (it
errors with an actionable hint), `fuz self bootstrap` doesn't chain a fuzd
install. fuz doesn't **proxy** another binary's CLI under `fuz <noun>` (no
`fuz daemon start`), and doesn't **delegate** — it never shells out to another
tool on the user's behalf. Its subprocesses are the dev-path `fuz artifact
build`'s toolchain (`cargo`, `rustc`, `git`), the `ssh` / `scp` transport
of an `ssh://` store, and a `fish --version` probe in `self bootstrap`. Out of
scope → name the right tool in the error and stop.

**fuz vs Zap trust boundary is strict.** fuz installs only inside its seal; Zap
bridges to arbitrary code with the supply-chain surface that entails. The
boundary holds because fuz declines to grow general-installer capability.

**CLI grammar: noun-first uniform.** Every `fuz` verb hangs off a typed noun —
`self`, `tool`, `artifact`, `workload` — with no bare-verb top-level forms.
Signing is publisher-only (`cargo xtask key …`, `cargo xtask publish`); end
users only verify, automatically, during install/upgrade. Daemon lifecycle is
fuzd's own CLI. No command aliases: predictable mistakes (`fuz install <name>`,
`fuz bootstrap`, `fuz daemon …`) print "did you mean …?" and exit 2.

## Values and policy

- **Self-hosted, local-first** — infrastructure you can own; works offline;
  sensitive data in local files, not network storage.
- **Security first, then performance** — minimize information leakage; lazy
  is secure; power users get control with clear visibility. Fast startup,
  minimal overhead, efficient IPC; measure rather than guess.
- **Honest** — say "planned" when things aren't built.
- **Extract early when reuse is known** — lift a primitive a sibling module
  will need on first use (common in the spine's parallel handlers: timing
  floors, audit-emit helpers, error mapping).
- **Twin-impl convergence.** The Rust spine and fuz_app's TS are observably
  equivalent implementations; whichever lands the better shape (security,
  correctness, abstraction, forensic detail) becomes canonical and the other
  ports (fuz_forge runs both and is held to both). Parity runs
  **migration-identity-deep** — namespaces, migration names, SQL texts,
  and per-namespace partitioning match so `schema_version` trackers are
  byte-identical and a consumer can swap TS↔Rust over one DB (gated by the
  `_testing_migration_tracker` parity check). Migration names are descriptive
  (`full_<domain>_schema` + named appends, no `_vN`). **Before settling a Rust
  shape on a TS-existing subsystem, read the fuz_app implementation** — it
  often encodes a deliberate choice the nearest Rust precedent doesn't.
- **Commons, not a product** — 0BSD, free forever.

## Test injection

**Test injection** is concrete impls in the `fuz_testing` crate, never
`cfg(test)` shadows. The one sanctioned exception, for a seam in the
production path itself or for fixtures another crate's tests share, is a
**dev-dependency-only `test_*` feature**:
`fuz_crypto/test_trust_anchor` (a runtime trusted-key registry),
`fuz_home/test_home_override` (a `FUZ_HOME` redirect, since
`unsafe_code = "forbid"` rules out `set_var`),
`fuz_http/test_router_access` (`GatedRouter::send_for_testing`,
`into_router_for_testing` and `TEST_PEER`, for in-process router tests),
`fuz_artifact/test_binary_stubs` (minimal executables per target for the
publish and install suites, kept beside the header parser they invert),
`fuz_package/test_fixtures` (the engine's `test_support` fixtures, for
`fuz_npm`'s tests — fixtures, not a seam), and `fuz_npm/test_fixtures`
(`FixtureMetadata`, the in-memory packument source, for a dependent's
resolver tests — fixtures, not a seam). `cargo xtask check-release`
refuses any `test_*` feature enabled on a normal or build edge. Don't "fix"
these into separate crates.

## Commands

```bash
cargo xtask install   # build fuz + fuzd + fuzi, install, restart the daemon — after any change
cargo xtask clean     # not a build clean: stops the daemon and deletes ~/.fuz/, config/signing.key included
fuz self status       # version, current artifact, daemon presence
```

`fuz artifact build` rebuilds and switches the fuz CLI only — it neither
rebuilds fuzd nor restarts it. Every shipped binary, `cargo xtask`, and their
verbs take `--help`, which has the surface and flags. Never run `fuzi clean`
during an install in the same project: it would sweep that install's live
staging tree.

Every shipped binary (and `xtask`) parses through
`fuz_sys::cli::parse_env_args`: an unparseable command line exits `2` (`fuzi`:
`64`, `EX_USAGE`) with argh's message on stderr, never `1`; `--help` prints to
stdout and exits `0`. `testing_spine_stub` hand-parses its `--port` to the same
contract.

`fuz`'s exit codes are the classes in ./docs/release_format.md § Version Safety:
`2` for a command line, a release log configuration, or a fuz home the caller
must change, `65` for bytes not to trust (don't retry), `75` for a held lock or
an unconfirmed release log check. `fuzd` exits `75` when another fuzd holds the
socket, and `2` for a fuz home that can't be used as configured
(./docs/daemon_lifecycle.md). `fuzi` uses the sysexits classes and
`128 + signum` on signals (./docs/fuzi.md § Exit codes).

## Crates

./docs/crates.md is the per-crate reference (boundaries, the rules a change must
keep, consumers); module invariants, gate orders, and error cases are each
crate's rustdoc. Put new detail there, not here.

**Cross-crate invariants** (★ = enforced by `cargo xtask check-release` via
`fuz_audit`):

- ★ `fuz` is consumer-only — fetches and verifies, never signs or publishes.
  `fuz_sign` is forbidden in every production binary (`xtask` is
  `dev_only`-exempt); signing is a crate, not a feature, so feature
  unification can't route it in.
- ★ `fuz`/`fuzd` never depend on `fuzi`/`fuz_package`/`fuz_npm`; the planned
  `fuzp` never on `fuz_npm` (inert, and reported so, until `fuzp` exists).
- ★ `fuz_testing` and `fuz_audit` never reach a production binary: no local
  package outside `testing_*`/`dev_only` declares a normal or build dep on
  them.
- ★ A local `test_*` feature is enabled only from `[dev-dependencies]`.
- ★ Layering (`BUILTIN_CRATE_LAYERING`): `fuz_fact` ⊥ `{axum, fuz_http,
  fuz_cell, fuz_auth, fuz_actions}`; `fuz_cell` ⊥ `fuz_actions`; `fuz_sys` ⊥
  `{axum, fuz_http}`; `fuz_home` ⊥ `{axum, fuz_db, fuz_http}`; `fuz_package` ⊥
  `{reqwest, url}`.
- ★ A member that re-declares its own `[lints.<tool>]` tables keeps the
  workspace's, `unsafe_code` at `deny` or `forbid` (./docs/crates.md §
  `fuz_audit`).
- `testing_`-prefixed binaries never ship (packaging filter +
  `check_no_test_binaries`).
- The spine crates are **twins of fuz_app** — wire literals, close codes, DDL,
  and error bodies match it (§ Values and policy). The migration `.sql` files,
  the shared JSON tables, `db_invariants.sql`, and `cell_access_fragments.sql`
  are byte-identical copies of fuz_app's: make the change there first, then
  copy it here (./docs/testing.md § Cross-backend suite).
- `fuz_pty` is the one crate allowed `unsafe`: `unsafe_code = "deny"`, lifted
  per item with `#[expect(unsafe_code, reason = "…")]`, and a `// SAFETY:`
  comment on every `unsafe` block (`clippy::undocumented_unsafe_blocks`).
- `fuz` never drives fuzd's lifecycle: it doesn't link `fuz_daemon`, probes
  fuzd passively, and speaks the wire only for `workload observe`.

**Binaries** — `fuz` (the CLI client) · `fuzd` (the daemon; lifecycle in
`fuz_daemon`) · `xtask` (dev + publisher automation, the bootstrap signer) ·
`fuzi` (the npm installer over `fuz_npm` and `fuz_package`) ·
`testing_spine_stub` (test-only spine server for fuz_app's cross-backend
suites; never shipped) ·
`testing_fake_gro` (`fuz_eval`'s stand-in for `gro eval` in its suites; never
shipped).

**Foundation and distribution**

- `fuz_sys` — home-agnostic OS primitives; the one `$HOME` lookup and the
  untrusted-text escaping.
- `fuz_home` — the `~/.fuz` layer: paths, `daemon.json`, logs.
- `fuz_artifact` — content-addressed artifacts, tool installs, the store-entry
  policy.
- `fuz_crypto` — verify-only Ed25519, canonical JSON, `ContentHash`.
- `fuz_sign` — the producer side: keys, signing, publish, prune, release log
  writers.
- `fuz_storage` — the `Storage` backends. Only a publish may create a local store
  (`parse_storage`); everything else parses with `parse_existing_storage`.
- `fuz_archive` — hardened streaming `.tar.gz` extraction.
- `fuz_release` — fetch / verify / install and the release log reader.
- `fuz_audit` — the `check-release` audit: the dep graph, re-declared lint
  tables held to the workspace's, and test files and CI's PostgreSQL leg held
  to the tree.

**Daemon**

- `fuz_daemon` — fuzd lifecycle, behind `fuzd`'s own CLI.
- `fuzd_server` — the UDS server and the workload registry.
- `fuz_wire` / `fuz_client` — the UDS protocol and its async client.
- `fuz_sidecar`, `fuz_deno`, `fuz_python` — the dormant sidecar workload.

**Libraries for other workspaces**

- `fuz_eval` — one-shot config eval through a pinned `gro eval`; sole consumer
  zap.
- `fuz_pty` — Linux-only PTY library; sole consumer `zzz_server`.

**Spine** (twins of fuz_app)

- `fuz_db` — pool, migrations, query helpers (commit with `commit_checked`).
- `fuz_http` — JSON-RPC envelopes, gates, and `compose_stack`, the one
  composition root.
- `fuz_auth` — credentials, sessions, roles, rate limits, audit.
- `fuz_realtime` — WS + SSE transport, and rooms and presence sets over the
  WS registry.
- `fuz_actions` — `ActionSpec` / `perform_action`, the top of the spine;
  `server` (the toolkit a spine server's `run_app` composes), `room` (the
  room verbs and their ICE servers), and `presence` (the presence verbs).
- `fuz_cell` / `fuz_cell_actions` — cell storage and authz / the cell RPC verbs.
- `fuz_fact` / `fuz_fact_serving` — the content-addressed byte store / its
  cell-gated and admin-only routes.
- `fuz_db_admin` — the allowlist-gated table browser.
- `fuz_testing` — test-only spine fixtures, the test-database harness, and
  the shared request-reads, rate, pool, id-access, and find-paging censuses
  beside the id seeding runner.

**Package engine and npm bridge** — `fuz_package` (the engine: plan types,
cache, staging, materialize, the resolver core, placement, and the generic
lock schema) and `fuz_npm` (the `package-lock.json` reader and projection,
`fuzi.lock`'s npm arm, the registry tarball source, the registry metadata
client and signature check, node-semver versions and ranges, and the
resolver's npm adapter) behind `fuzi`: both print nothing and never run
package code; `fuz_npm` depends on `fuz_package`, never the reverse.

## Sidecar workload

Dormant and feature-gated off (`cargo build -p fuzd --features sidecar`
revives it); ./docs/sidecars.md.

## Wire protocol

fuzd binds a Unix domain socket at `~/.fuz/run/socket` (mode 0600), speaks a
postcard envelope, and authenticates by `SO_PEERCRED` UID match — fail-closed:
a cross-uid peer or one whose credential can't be read is dropped at accept
(`fuzd_server::conn::should_accept_peer`, the daemon's sole auth boundary).
fuzd speaks no HTTP; HTTP/JSON-RPC lives in *consumer* binaries on the spine
crates, keeping fuz's own binaries free of web-framework deps.

The `ActionId` constants and id ranges are in `fuz_wire` (`actions.rs`); the
frame layout and stream flags are the header of
`crates/fuz_wire/src/codec.rs`; the version history is
`fuz_wire::PROTOCOL_VERSION`'s doc — **bump it with any wire-shape change**.
The `WORKLOAD_*` pairs are wire-only (the `fuz workload list/status/stop` verbs
are planned), and the `SIDECAR_*` pairs are dormant (dispatched, never sent,
answered from the empty pool).

## Environment variables

For `fuz`, `fuzd`, and `scripts/install.sh`. The spine servers' shared
variables (`FUZ_ALLOWED_ORIGINS`, `FUZ_ALLOW_ORIGIN_WILDCARDS`,
`FUZ_TRUSTED_PROXIES`, the cookie keys, …) are read by consumer servers and
`testing_spine_stub`; `fuz_http::server_env` has the list and rules,
`fuz_actions::room` has the room ICE server variables (`FUZ_ICE_URLS`,
`SECRET_FUZ_TURN_SECRET`, `FUZ_TURN_TTL_SECONDS`), and the stub's rustdoc has
its own test knobs.

- `FUZ_HOME` (default `~/.fuz`) and the `HOME` rules: ./docs/fuz_home.md
  § Environment. fuzd's only other knob is `RUST_LOG`.
- `FUZ_DEV_REPO` — the checkout `fuz artifact build` builds: `~/dev/fuz` when
  unset, never inferred from the working directory.
- `FUZ_FORGE_TOKEN`, `FUZ_FORGE_HOME`, `FUZ_FORGE_BASE_URL` — shared with
  `fuzf`: ./docs/storage_backends.md § Per-backend notes.
- `FUZ_RELEASE_LOG_URL`, `FUZ_RELEASE_LOG` — read by `scripts/install.sh` too:
  ./docs/release_log_check.md § Configuration.
- `FUZ_INSTALL_BASE_URL` — `install.sh` only: its header.

## Used by

Other repos path-depend on these crates from an adjacent checkout (nothing is
published):

- [fuz_forge](https://github.com/fuzdev/fuz_forge) — `fuz_forge_server`
  (`fuzfd`) mounts the spine incl. cells and facts, plus `fuz_storage` and
  `fuz_db_admin` (its sole consumer); the `fuzf` client publishes with
  `fuz_release` / `fuz_sign` / `fuz_storage` / `fuz_artifact`, over `fuz_sys`,
  `fuz_crypto` and `fuz_http`; both crates take `fuz_home` as a dev-dep. It
  runs both twins (the TS reference server and the Rust production one) — the
  canonical cross-backend consumer.
- Other app servers on the spine mount `fuz_actions`, `fuz_auth`, `fuz_db`,
  `fuz_http`, `fuz_sys` (most also `fuz_realtime`; for cells and facts,
  `fuz_cell`, `fuz_cell_actions`, `fuz_crypto`, `fuz_fact`, `fuz_fact_serving`).
  One of them also takes the fuzd client surface (`fuz_client` + `fuz_wire`,
  plus `fuzd_server` and `fuz_sidecar` as dev-deps for an isolated-fuzd test),
  so a wire change reaches it. Everywhere, `fuz_testing` is confined to
  `testing_*` binaries and dev-deps and `fuz_audit` to xtasks.
- `zzz` — `zzz_server` mounts the spine and is the **sole consumer of
  `fuz_pty`**.
- `zap` — the **sole consumer of `fuz_eval`** (plus `fuz_audit` for its
  xtask); its engine is spine-free.

A breaking change sweeps every consumer.

## Build configuration

`clippy.toml` disallows `std::env::home_dir` — every `$HOME` read goes through
`fuz_sys::home_dir` — and the lenient request readers (axum's `Path`,
`RawPathParams`, `Query` and `Form`, `form_urlencoded::parse`,
`Url::query_pairs`): a handler reads through `fuz_http::RouteParams`, which
carries the one production `#[expect]`, and `fuz_http::read_query_pairs`. The
request-reads census (`fuz_testing`'s `assert_*` census checks, shared with the
consumer workspaces) pins those entries in every `clippy.toml` and lists every
in-source suppression; `fuz_testing/tests/request_reads_census.rs` runs it here
and holds the positive controls. `fuz_package`, `fuz_npm`, `fuzi` and
`fuz_archive` carry their own `clippy.toml` (the exec-free disallows), which
replaces the root one rather than merging; `fuzi/tests/exec_free.rs` checks they
carry its settings and stay byte-identical.

Release profile: `lto`, `codegen-units = 1`, `panic = "abort"` (`catch_unwind` is
dead), `strip` — abort fits this workspace's binaries (CLIs, the local daemon,
test stubs); the consumer workspaces that build spine servers set
`panic = "unwind"` so `compose_stack`'s catch-panic layer can answer a request
panic `500`.

Moving one crate in `Cargo.lock` (version moves are the maintainer's call):
`cargo update -p <crate> --precise <version> --dry-run` and read every
`Updating` / `Downgrading` / `Adding` / `Removing` line, then run it without
`--dry-run`, then check that `git diff Cargo.lock` moves only that crate plus
what its new version requires — revert any other movement. Prefer a networked
run: `--offline` resolves from the locally cached index and can pick different
versions.

## Error handling

Typed `thiserror` errors, a few with a hand-written `Display` (`PtyError`);
binaries render them with hints and exit codes. Untrusted text is escaped in the
`Display` of the type that holds it; `fuz`, `fuzd`, `fuzf`, `xtask`, and the
spine servers print the whole source chain;
`is_security_violation` / `is_unconfirmed` / `is_unusable_home` stay complete at
every wrapper level. The rules: ./docs/crates.md § Error rendering.

## Platform support

Linux. The `fuz` CLI is POSIX-only and expected to work on macOS (untested);
`fuzd` does not run there; Windows is unsupported; `fuzi` alone also builds on
musl. ./docs/platform_support.md.
