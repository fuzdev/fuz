# Crates

The per-crate reference: what each crate is for, its boundary, the rules that
span crates, and the consumers a change must reach. ../CLAUDE.md § Crates is
the short map. Module-level invariants, gate orders, and error cases live in
each crate's rustdoc (`cargo doc -p <crate> --document-private-items`) — put
new ones there, and keep cross-crate rules here.

Enforced boundaries (`cargo xtask check-release`, via `fuz_audit`) are marked
**(audited)**.

## Binaries

### `fuz`

The CLI client: `self`, `tool`, `artifact`, and `workload observe`.

- **Consumer-only** — fetches and verifies, never signs or publishes; `fuz_sign`
  stays out of its graph **(audited)**.
- Never drives fuzd's lifecycle and doesn't link `fuz_daemon`. Only
  `workload observe` speaks the wire protocol (over `fuz_client` + `fuz_wire`,
  degrading with a hint when fuzd isn't running); `self status` and
  `tool install|upgrade fuzd` only test whether the socket accepts a connection
  (`src/fuzd.rs`), to report the daemon or print a `fuzd restart` note.
- Its `release_log` module is the edge of the release log check: it reads
  `FUZ_RELEASE_LOG_URL` / `FUZ_RELEASE_LOG` into a `ReleaseLogPolicy` before any
  request and before `--storage` is parsed, and renders the outcome; the exit
  mapping is `ReleaseCommandError::exit_code` / `CliError::exit_code`
  (./release_log_check.md).
- `self version` / `status` are diagnostics: an unresolvable fuz home is a
  warning there (exit 0), the daemon reported unknown.
- Text another process chose (observe output) is printed through
  `escape_untrusted` and cut to its column.

### `fuzd`

The daemon (binds `~/.fuz/run/socket`). Bare `fuzd` runs in the foreground;
`fuzd {start,stop,restart,status,logs}` manage a backgrounded one through
`fuz_daemon`. Links `fuz_sidecar` for the empty pool; the runtimes sit behind
the off-by-default `sidecar` feature.

### `xtask`

Dev + publisher automation, absent from the `fuz`/`fuzd` graph and
`dev_only`-exempt from `check-release`: `install` (builds `fuz`, `fuzd`, and
`fuzi`, one cargo run each; installs the `fuz` self artifact and the `fuzd`
and `fuzi` tools), `clean`, `check-release`
(adding this workspace's forbids: `fuz_sign` in production binaries,
`fuz`/`fuzd` reaching `fuzi`/`fuz_package`/`fuz_npm`, `fuzp` reaching
`fuz_npm`), `key …`, `publish {self,tool}` (the bootstrap signer;
`--log-repo` records the release),
`release-log {backfill,revoke}`, and `prune` — the last two dry-run unless
`--wetrun`.

### `fuzi`

The lockfile-driven npm installer: a verb-first CLI over `fuz_npm` and
`fuz_package`; its surface, inputs, and exit codes are ./fuzi.md. It renders
the libraries' `InstallReport` and errors, and owns the **interrupt drain**
(`src/signal.rs`),
which exits `128 + signum` rather than dying by the signal, since re-raising
under the default disposition would need `unsafe`. `install --force` skips the
core's up-to-date check, and the install `--json` report always carries
`up_to_date`; a no-op prints one up-to-date line in place of the summary. A
failed `verify` ends on the `fuzi install --force` repair hint (`next_step`
under `--json`). `install` never sweeps at startup, which would race a
concurrent install; `clean` reaps what an exit that can't unwind leaves.
Unless `node_modules` is a real directory, `clean` keeps every `.fuzi-old-*`
tree (it may be the user's only copy) and reports a restore command.
`fuz`/`fuzd` must not depend on it **(audited)**.

### `testing_spine_stub`

**Test-only, never shipped** (the packaging filter, and `check_no_test_binaries`
at publish and at manifest read). A domain-free spine server — the auth /
account / admin / audit / role-grant-offer surface, the cell verbs, the room
verbs (`TestRoomAuthorize` deciding by the room id's
prefix, cleared by `_testing_reset`, joins answering the `TEST_ROOM_ICE_*`
env), the presence verbs (`TestPresenceAuthorize` deciding by the set id's
prefix, cleared by `_testing_reset`), each registry's join or hold and watch
taking a session only and its authorizer parking a `gate:<name>:<rest>` key on
a `fuz_testing::TestingGate` its gate backdoor drives, and cell-gated fact
serving — its own
`run_app` over the `fuz_actions::server` toolkit, with `fuz_testing`'s hasher
and every `_testing_*` spec. Default port 1177; its command line is the
harness's `--port <port>`, no arguments, or `--help` / `-h`. Driven by
fuz_app's cross-backend suites (./testing.md § Cross-backend suite); like its
TS twin it schedules no auth cleanup (`AuthCleanupSchedule::Off`) and starts
with its limiters off.

### `testing_fake_gro`

**Test-only, never shipped**; a binary target of `fuz_eval`. Its stand-in for
`gro eval` in the integration suites (§ `fuz_eval`).

## Foundation

### `fuz_sys`

Home-agnostic OS primitives — the leaf beneath `fuz_home`, so the HTTP spine
can depend on it without inheriting `~/.fuz` (`fuz_sys` ⊥ `{axum, fuz_http}`
**(audited)**). The default build is sync-only and tokio-free; features add
`logging`, `signal`, `periodic` (`spawn_periodic`, the loop every scheduled
upkeep task runs on), `capture`, `argh` (`cli::parse_env_args`), and `tls`
(outbound rustls clients only: graviola's pure-Rust provider, X25519MLKEM768
first, and `ensure_crypto_provider`'s refusal of a CPU it can't run on;
./platform_support.md § TLS CPU floor).

The one home for values crates must agree on: the size ceilings in `limits`; the
escaping of text the program didn't write (`text::escape_untrusted`, `quoted`,
`truncate`, `escape_message`; § Error rendering); `home_dir`, the one `$HOME`
lookup; and the no-follow vocabulary the stores classify entries with
(`fs::probe_real_dir`, `secure_file::open_nofollow_regular`, …).
`secure_file::burn_secure_file` is the burn of a one-shot secret: unlink the
entry, never following or recursing, a missing one counted as burned
(`BurnOutcome`), then fsync the parent so the unlink survives a crash.
`secure_file::load_secure_file_with` is the secure read under
`SecureReadOptions`: `require_single_link` refuses a link count other than 1
(`SecureFileError::UnexpectedLinkCount`): a second hard link a burn would leave
readable under its other name, or 0, an entry already unlinked;
`load_secure_file` reads with the defaults and refuses no link count. Both
refuse a file owned by anyone but the effective uid or root
(`SecureFileError::UnexpectedOwner`), as ssh's `StrictModes` does, so another
user able to write the directory can't plant a secret there.
`fs::sweep_stale_staging_dirs` is the age-gated sweep of crash-leaked staging
dirs. `ProcessGroup` kills the process group a child leads, on demand and on
drop, for a caller that spawns with `process_group(0)`: its owner disarms it
once the child is reaped.

### `fuz_home`

The `~/.fuz` layer over `fuz_sys` (`fuz_home` ⊥ `{axum, fuz_db, fuz_http}`
**(audited)**): directory and socket paths, the CLI-owned `daemon.json`, logs
and rotation, `verify_pid_is_fuzd`, and the lifecycle timing constants.
./fuz_home.md.

### `fuz_crypto`

The verify-only trust floor and the single hashing home; no workspace-crate
deps.

- Ed25519 verification against the embedded release keys (`PUBLIC_KEYS`).
  Signed bytes are domain-separated per document kind, so a manifest signature
  never verifies as a release log head (./signing.md § Signed Bytes).
- `ContentHash`, the digest type content is hashed and compared through
  (`fuz_auth` hashes credentials directly — a token hash is a lookup key, not
  content addressing). Hex is written lowercase and read lowercase only:
  `from_lower_hex`, the `blake3_hex` / `blake3_hex_map` adapters, and
  `parse_prefixed` all refuse uppercase and any other length; `from_hex` is
  the one lenient parse, for hex from outside fuz. A fact address goes through
  `parse_fact_hash` (or the `fact_hash` serde adapter): `blake3:` + 64
  lowercase hex, nothing else — `parse_prefixed` also takes `sha256:` /
  `sha512:`, and the default `Deserialize` the SRI form too. The adapters
  that write bare hex refuse a non-BLAKE3 digest. Every digest form fuz
  writes or reads: ./release_format.md § Digest formats. Equality is
  constant-time; `Ord` (algorithm, then bytes) is for ordered keys only and
  is not.
- `unique_map`: every map in a signed document is read through it, so a
  repeated key refuses the document.
- The verify-only `sshsig` parser and the `witness` co-signer keys. **A witness
  key is never a release key**: `is_trusted_key` reads `PUBLIC_KEYS` alone, and
  the build refuses a key listed as both.

### `fuz_audit`

**Build tooling only — never in a production binary (audited,
self-protecting).** The `check-release` audit over
`cargo metadata --all-features`: forbidden crates on a normal or build edge
outside `testing_*` / `dev_only`, `BUILTIN_CRATE_LAYERING`, and any local
`test_*` feature on a release edge. It prints the subjects it checked, so a
renamed crate shows up rather than passing silently. Each workspace's xtask
enters through `run_check_release_cli`, `xtask_main`, or
`run_check_release_cli_with_rules`; a package opts out with
`[package.metadata.fuz_audit] dev_only = true`.

It holds each member's `tests/` to its test targets, so a crate whose tests
share a binary can't hold a file that never runs, and the `--include-ignored`
step of a workspace's `check.yml` to the members that dev-depend on
`fuz_testing`.

It also holds every workspace member that re-declares its own
`[lints.<tool>]` tables (instead of `[lints] workspace = true`) to the
workspace's, since Cargo replaces a crate's `[lints]` whole and a hand-kept
copy drifts:

- the same set of tool tables as `[workspace.lints.*]`;
- every workspace lint at the same level and priority, except
  `rust.unsafe_code` (`fuz_audit::UNSAFE_CODE`): where the workspace sets it,
  the crate declares it at `deny` or `forbid`, at the workspace's priority.
  `deny` is the boundary-crate setting, each item that needs `unsafe` lifting
  it with `#[expect(unsafe_code, reason = "…")]`; `allow` or `warn` fails, and
  there is no opt-out;
- lints the crate adds pass and are listed with its `unsafe_code` difference
  in the output;
- a crate whose `unsafe_code` isn't `forbid` carries no inner attribute at the
  top of a lib or bin crate root whose `allow(…)` / `expect(…)` / `warn(…)`
  argument list names `unsafe_code`, a `cfg_attr` of one included. The
  boundary is the crate root: a lift at the top of a submodule file or on a
  `mod` declaration isn't seen (a module that is entirely ABI surface may lift
  the lint for itself).

`cargo metadata` has no lint tables, so the manifests are read by a
line-based reader that fails the audit as a tooling error, never a pass, on a
lint-table shape it doesn't understand; the shapes it reads and refuses are
`fuz_audit::lint_tables`'s module doc and `read_lints`'s.

A member with no `[lints]` at all fails, since no workspace lint reaches it.
The root manifest is read only once a member doesn't inherit, so a workspace
where every member does never depends on the reader understanding its
`[workspace.lints]`. A workspace with no `[workspace.lints]` doesn't check its
members (the output names the re-declaring ones).

Exit codes: `0` clean, `65` a policy violation, `69` `cargo metadata`
unavailable, `70` its output unusable, a manifest or crate root it names
unreadable, or a lint table in a shape the audit doesn't understand.

## Distribution

### `fuz_artifact`

Content-addressed artifacts and tool installs (over `fuz_sys` + `fuz_home` +
`fuz_crypto`).

- `switch_to_artifact` — the locked verify → switch `current` → link `bin/` →
  record composition behind `fuz artifact build` / `use`, `fuz self upgrade`,
  and `cargo xtask install`; its `&FileLock` parameter witnesses the artifact
  lock.
- `store` — the one store-entry policy (./artifacts.md § Store Entries).
- `is_content_hash`, the one check of `v1-<64 lowercase hex>`, and
  `is_release_token`, the one rule for a release's name, version, target, and
  binary names — shared by manifest validation, the release log's row rules,
  the log writers, and both tool installs. A binary name that is a token holds
  no `:` or `\n`, which keeps `content_hash_from_binaries` unambiguous.
- `cargo_build_release` — the release build behind `fuz artifact build` and
  `cargo xtask install`, one package per cargo run (feature unification across
  packages changes the binaries): the binary's path comes from cargo's JSON
  messages, never a guessed `target/release/`; `check_built_for` holds it to
  the host's target (./artifacts.md § Build and verification).
- `tools` — the per-tool install model and the `FIRST_PARTY_TOOLS` allowlist;
  `install_local_tool` is the no-storage install `cargo xtask install` uses
  (the fetching one is `fuz_release::install_tool`).
- `platform` — the one reading of what a binary is for: `ReleaseTarget` (the
  closed set of supported triples), `inspect_binary` (a hand-rolled ELF /
  Mach-O header reader over a bounded prefix), and `check_binary_target` (the
  policy every producer and `fuz` apply). Its `test_stubs` (minimal
  executables per target) are behind the dev-dependency-only
  `test_binary_stubs` feature, for the suites that publish or install.

### `fuz_storage`

The `Storage` trait and its backends — local, `forge://`, `ssh://`, read-only
`https://` (./storage_backends.md). Dumb byte pipes: signing and verifying live
above, so trust is independent of transport.

- `parse_storage` (a publish) vs `parse_existing_storage` (everything else).
- `validate_forge_key` is the one on-store key contract, applied before a key
  becomes a path, URL, or remote command, and shared with the forge server.
- `forge_home` is the one resolver of the forge home, bearer token, and
  `FUZ_FORGE_BASE_URL`, shared with `fuzf`.
- `base_url` (`validate_base_url`, `BaseUrl`, `BaseUrlRefusal`) is public, and
  the crate-private `http_client` policy (proxies, `https_only`, redirects, no
  `Referer`) is reached through `forge_client_builder` and `Redirects` — so
  `fuzf` takes the base-URL and client policy from here, with
  `forge_base_url_refusal_message` for its wording, rather than mirroring it.

Consumers: `fuz_release`, `fuz_sign`, `xtask`; outside, `fuzf` and the forge
server.

### `fuz_archive`

Hardened streaming `.tar.gz` extraction (`safe_extract`: zip-slip, null byte,
path length, size and compression-ratio caps over the whole stream, a
header-window cap, setuid and symlink refusal; every gzip member decoded and
the tar end-of-archive marker required), parameterized by `Placement`,
`ExtractLimits`, and `SymlinkPolicy`. `safe_read` walks a stream under the
same guards and keeps the files a placement places in memory instead of
writing them, their total capped (`ReadTooLarge`, a security violation),
each file counting its body, its path, and a fixed overhead. A
manifest-free leaf with no forbidden crates, so `fuz_release` and
`fuz_package` both use it.

- **The root is never created.** Each file's parents are made strictly below
  the extraction root (`create_dir_all_below`, also exported for `fuz_package`'s
  staging mkdirs); a root removed mid-extraction fails it with `NotFound`
  rather than being put back.
- **One reading of the stream** — an archive node-tar would split differently
  is refused (the crate rustdoc § One reading of the stream).
- **Error classes.** `ArchiveError::is_security_violation` covers every guard
  and `Malformed` (bytes that don't parse — both callers check the digest
  first, so re-reading fails the same way); `Read` (an OS error from the
  reader, or any reader error past the gzip stream), `Io`, and `Empty` are not
  violations.

### `fuz_release`

Fetch / verify / install; publishing is `fuz_sign`.

- Manifests (`tool: None` = the self artifact), tarball extraction,
  `fetch_*` / `install_tool`, `ReleaseLayout` (the one source of storage-key
  naming), and pure prune retention.
- Re-exports `parse_existing_storage` as the one parse a consumer binary
  reaches.
- The release log reader (`log_check`, **fail-closed**, `Unconfirmed` the one
  soft failure) and `co_sign` (a beacon, not a gate). The check runs before the
  cache-hit branch, so a revoked installed release isn't reported current.
- `check_no_test_binaries`, run at publish and at manifest validation.
- Every installed binary is held to `current_release_target()` after its
  hashes verify and before the install lands (`MislabelledBinary`: exit 1,
  not a security violation).
- Each stream's version pointer is per target (`latest-<target>.json`); a
  client reads its own.
- Prints nothing and never reads the release log variables itself
  (`ReleaseLogPolicy::from_env_values` takes their values).

Consumers: `fuz`, `fuz_sign`, `xtask`, `fuzf`; a spine server only as a
dev-dependency.

### `fuz_sign`

Everything that holds the private key. **A crate, not a feature** (feature
unification could route signing into `fuz`), forbidden in every production
binary **(audited)**.

- `load_signing_key`, the one key resolver, shared by `xtask` and `fuzf`.
- `sign_manifest` / `sign_head` — no sign-any-bytes entry point.
- The `publish_*` flows, which label a release with `PublishOptions::target`
  (else the publisher's own) and hold every binary — the bytes they sign — to
  it before anything is logged, signed, or uploaded; and `prune`, which
  deletes only keys it derives from `ReleaseLayout` (never
  `fuz-latest-<target>`), keeps every version a `latest-<target>.json` names,
  and refuses a manifest whose unsigned fields don't match its key before any
  delete.
- The release log writers — the only writers of a head: publish's entry,
  `backfill`, and `revoke`, over one shared clone / commit / push / read-back
  path (./release_log.md).

Consumers: `xtask` and `fuzf`; a spine server only as a dev-dependency.

## Daemon

### `fuz_daemon`

fuzd lifecycle — spawn, signal, health-poll, stale pid, logs — behind
**`fuzd`'s own CLI only**. `DaemonState` uses the socket lock to tell an
unresponsive daemon from a gone one. ./daemon_lifecycle.md.

### `fuzd_server`

The UDS server (postcard codec, dispatch, a `flock`-exclusive bind, graceful
shutdown) and the **demand-driven workload registry** (refcount, idle grace,
sharing), with the `observer` (process / network / services) and `watcher`
(inotify) kinds behind the `ObserverSource` / `WatchSource` seams.

- **A collector never waits on a subscriber**: a full channel drops that
  subscriber's frames and owes it a fresh snapshot.
- Forwarded output is bounded: outside strings are cut, and every frame fits
  `MAX_FRAME` (oversize batches split; an oversize snapshot goes out as a
  prefix plus `continues` deltas that `fuz_client` reassembles).

### `fuz_wire` / `fuz_client`

`fuz_wire` is the UDS protocol — the postcard envelope and the daemon /
sidecar / workload DTOs; `PROTOCOL_VERSION`'s doc is the version history, and
any shape change bumps it. `fuz_client` is its async client (`check_health`,
`daemon_status`, `shutdown`, the subscribe streams); a subscription ended
before its first snapshot is an error, never an empty success. Outside this
workspace, one app server takes both (and `fuzd_server` + `fuz_sidecar` as
dev-deps for an isolated-fuzd test), so a wire, `fuzd_server`, or
`fuz_sidecar` API change reaches it.

### `fuz_sidecar`, `fuz_deno`, `fuz_python`

The dormant sidecar workload: the controller framework and the runtime
definitions (`fuz_deno`, `fuz_python`) behind fuzd's `sidecar` feature. No
runtime consumer; outside, one app server's isolated-fuzd test takes
`fuz_sidecar` as a dev-dep (§ `fuz_wire` / `fuz_client`). ./sidecars.md.

## Libraries for other workspaces

### `fuz_eval`

**One-shot** config eval through `gro eval`, which owns the
walls (its kernel box, determinism, timeout). `eval_module`:

- settles the config's trust root and the run-as user — never root: under
  euid 0 it drops to the project's owner (with `SUDO_GID` when that owner ran
  `sudo`) and refuses a root-owned project; a project that is or holds the
  run-as user's home is refused either way;
- verifies `gro` against a blake3 pin (`gro_verify`, optional stat-keyed hash
  cache) and execs it through the held descriptor in the trust root, with only
  `TZ=UTC` in its environment and its own process group;
- returns the value and module graph (`GraphDump`) from gro's envelope, read
  fail-closed (`ProtocolViolation`), or gro's failure kind (`EvalErrorKind`).

Rules and residuals are its rustdoc. `testing_fake_gro` stands in for gro in
the integration suites; the real-gro suites are `#[ignore]` and take
`FUZ_EVAL_TEST_GRO`, and `uid_drop` is `#[ignore]` and runs as root
(./testing.md). Sole consumer: Zap.

### `fuz_pty`

A PTY API over libc. **Linux-only** (kernel ≥ 4.13; `execvpe` is a GNU
extension). The one crate allowed `unsafe`: `unsafe_code = "deny"` in its
re-declared lint tables (otherwise the workspace's, plus
`clippy::undocumented_unsafe_blocks`), each item that needs it lifting the lint
with `#[expect]`, and a `// SAFETY:` comment on every block. `Pty` is not
sound as written: its methods act on a public, unowned descriptor and pid,
`close` takes `&self`, and the type is `Send + Sync`, so a second `close`, a
use after `close` (on any thread), or a hand-built `Pty` reaches a descriptor
or process it doesn't own, and `resize` on a reused descriptor can make another
driver write through its pointer (its rustdoc's Soundness section). Sole
consumer `zzz_server`.

## Spine

The Rust twin of fuz_app's `db/`, `auth/`, `http/`, `realtime/`, `actions/`,
`server/`, cell and fact layers. Wire literals, close codes, DDL, and error
bodies match the TS twin; read it before settling a shape (../CLAUDE.md § Values
and policy).

### `fuz_db`

The base: the pool, the identity-tracked migration runner, query helpers,
schema readiness (`check_schema_drift`, behind `/ready`;
`merge_expected_schemas` for a server whose namespaces follow what it
mounts), and the `db-status` CLI (`status::run_db_status_cli`). **Commit
with `commit_checked`**: a bare `COMMIT` silently rolls back a transaction
an earlier error aborted; `commit_checked` reports it
(`DbError::TransactionAborted`).
The runner records each migration's `migration_checksum` and compares it at
boot: an entry edited after a database ran it refuses there, or warns in a
namespace declared `MigrationNamespace::editable`, as `fuz_cell` is.
`query_opt_prepared` runs a fixed statement through deadpool's
per-connection statement cache (`prepare_cached`); it takes `&'static str`,
so a text built per call, which the never-evicting cache would grow on,
doesn't compile. Twin of fuz_app's `prepared_sql`.

`find_page` is keyset paging, for the `*_find` verbs that page by cursor: the
server-minted cursor and its grammar, the SQL that reads the rows after it, and
the `{rows, next_cursor}` page. Twin of fuz_app's `db/find_page.ts`. How each
spine find pages is `fuz_testing`'s `SPINE_FIND_PAGING`. Which layer builds the
page differs:

- The `fuz_auth` finds take the page's `limit`, read one row past it and return
  the page from the query (`query_session_find_all_active`,
  `query_invite_find_all_with_usernames`).
- The cell finds return rows, since other code reads some of them too, and take
  an optional limit (`None` reads them all), though `query_cell_find` requires
  one. The handler asks for `limit + 1` and calls `to_find_page`, or
  `to_find_page_natural` for a natural-key cursor.

`ColumnProjections` names the `*_COLUMNS` const each table's rows are read
through, or exempts the table. Each migration chain exports its set, and a
guard test (`fuz_testing::assert_column_projections`) holds the sets for the
chains it runs, plus any tables of its own, to the live schema.

`ActionDb` is a request's handle — a pooled client, or the request
transaction for a side-effecting action. `GenericClient` is sealed and not
dyn-safe, so the handle is this concrete enum, and `action_db_dispatch!` runs
a generic `query_*` over whichever client it holds; `action_db_call!(ctx,
handler(args…))` and `action_db_call_ctx!` (which passes `&ctx` too, for a
mutation's audit) are its shape for a query-layer handler over a context's
`db`, beside `fuz_actions::action_handler`, which gives an unannotated handler
closure its higher-ranked signature. Being concrete, it rides
object-safe traits — the hooks that receive it are in § `fuz_cell` /
`fuz_cell_actions`.

### `fuz_http`

HTTP primitives: JSON-RPC envelopes and the `JsonrpcError` taxonomy, flat REST
error bodies, client-IP resolution (trusted proxies, right-to-left XFF that
stops at the first malformed entry; `rate_limit_ip_key` keys an IPv6 client by
its `/64` at limiter call sites only, so audit rows keep the full address), the
gates (the Origin-only allowlist with no Referer fallback, the `Host` gate,
the CORS simple-request gate), strict param / query / JSON-body
decoding that doesn't fingerprint the backend, and `/ready`.

- **An HTTP RPC error is rendered once** (`jsonrpc_error_http_response`): the
  envelope at its code's status, and on a `rate_limited` error carrying a
  `data.retry_after`, `Retry-After: ceil(retry_after)`, as REST's 429. A WS
  frame has no headers and carries `data.retry_after` alone.
- **`compose_stack` is the one composition root**: route groups, each with a
  body cap and an origin scope, behind one fixed layer order, so an over-cap
  body is 413 before 403 and unrouted paths pass the same gates. The stack
  mounts every gate; none is mounted by hand. It returns a `GatedRouter`, the
  only thing `serve_with_shutdown` serves, and logs how client IPs resolve
  (trusted proxies or the TCP peer), so no server repeats it.
- **A request no route answers gets one answer, the TS twin's.** Every
  group's routed paths answer a method they don't serve with `405
  {"error":"method_not_allowed"}` and `Allow`, behind the group's gates and
  ahead of authentication; the composed router keeps `Allow` only on a `405`
  (axum would put it on a gate's `403` or `413` too). So route each path in
  one group: two groups' method routers for one path don't merge, and
  `compose_stack` panics at boot, naming the path and both groups.
  `fuz_actions`' `fallback_group` answers an unmatched path through `unmatched_route_response`: `404
  {"error":"route_not_found"}` under the auth scope, the plain-text
  `404 Not Found` elsewhere, decided on the raw path. A server with its own
  fallback hands an unmatched `/api/` path to that function.
- **One strict reader per gate header** (`request_headers`, twin of
  fuz_app's `http/request_headers.ts`), over every line of the header:
  `read_origin`, `read_host` and `read_content_type` each answer a
  `HeaderRead` — absent, one well-formed line, or refused — and an empty
  line, a second line, a byte off the grammar, or a comma anywhere is
  refused, so a repeat reads the same line by line as it does joined by a
  runtime with no per-line view. `is_browser_context` is any `Origin` or
  `Referer` line, an empty one included. Both spines are held to
  `request_header_conformance.json`, a byte-identical copy of fuz_app's.
  The line primitives the credential readers share (`single_line`,
  `trim_optional_whitespace`) live here too.
- **A declared body length has one reader**, `read_content_length`
  (`body_limit`): one line of ASCII digits, else `None`. A handler reading a
  body against a cap of its own takes it to refuse or budget early, and still
  counts what arrives.
- **The request target is decoded strictly** (`request_target`, twin of
  fuz_app's `http/request_target.ts`): `read_query_pairs` over the raw query
  and `read_path_segment` refuse an escape that doesn't decode — a `%` not
  followed by two hex digits, or bytes that are not UTF-8
  (`PercentDecodeError`) — where `serde_urlencoded` writes U+FFFD and axum's
  `Path` leaves a malformed escape as text. The spine's handlers take
  `RawQuery` and the `RouteParams<T>` extractor, whose every rejection is the
  flat `invalid_route_params` body, never axum's plain text. Each surface
  refuses an undecodable query in its own shape: `invalid_query_params` on a
  REST route and the WS upgrade, the `invalid_request` envelope on the RPC
  `GET`. Both spines are held to `request_target_conformance.json`, a
  byte-identical copy of fuz_app's. A consumer's own handler reads through
  these too; axum's `Query` and `Path` decode leniently. In this workspace
  clippy and the request-reads census hold it (../CLAUDE.md § Build
  configuration; § `fuz_testing` below).
- A request panic answers a generic `500` only under a `panic = "unwind"`
  release profile in the server's workspace.
- **`serve_with_shutdown`** — its own hyper accept loop, with write-progress
  and header-read deadlines the TS twin lacks. It takes no closer: the router
  carries its `ServeDuties` (the `Upkeep` tasks run beside it, a
  `ShutdownCloser` that closes every WS / SSE connection, and the
  `BackgroundWrites` drained last), set on `StackOptions::serve_duties` and
  kept by the `GatedRouter`. The serve spawns the duties' upkeep when it
  starts and joins it, with any extra task it is handed, within the one drain
  bound. A spine server composes over `AppBackend::stack_options`, which sets
  the backend's auth cleanup (`fuz_auth::AuthCleanup`, unless its
  `AuthCleanupSchedule` is `Off`), closer and `BackgroundWrites`, so a router
  is always served with the duties it was composed with, and the stack's
  origin check and the auth gate's read one allowlist. The hole the types
  leave: a live router composed over a bare `StackOptions::without_backend`
  carries none and is served with no cleanup, no close and no drain.
- **The auth cleanup's schedule has no default.** `SpineBackendOptions` (and
  `production`, `SpineRunOptions::production`, and
  `fuz_testing::testing_backend_options`) take an `AuthCleanupSchedule`, so
  every server writes out whether it sweeps, and with `Every` how long it keeps
  audit rows (`fuz_auth::AuditRetention`; `DEFAULT_AUDIT_RETENTION` keeps
  failures 90 days, successes 365). A zero interval refuses the boot, and so
  does a retention outside `1..=AUDIT_RETENTION_MAX_DAYS` days
  (`fuz_auth::audit_retention_is_valid`, which the cleanup's own entry points
  check too).
- **A shutdown that gives up fails the process.** `serve_until_shutdown`
  returns `StartupError::ShutdownGivenUp` with the `ServeShutdown` counts
  (exit `1`, and no `shutdown complete` line) when the drain bound ran out.
- **The stack clears an invalid session cookie.** `StackOptions::cookie_clear`
  is an opaque `CookieClearHook` — request path and headers in, an optional
  clearing `Set-Cookie` out — since `fuz_http` can't name a keyring;
  `AppBackend::stack_options` sets it. Its layer sits inside the origin check in
  every checked group, the fallback included, so a refusal by the host or
  origin gate carries no clear. It leaves a `101` alone and puts the clear
  ahead of any `Set-Cookie` the handler wrote, so a login carrying a stale
  cookie keeps its new session. A group carved out of the origin check has no
  clear layer, and neither does a stack built from a bare
  `StackOptions::without_backend`.
- **Action params** — `params` holds:
  - the hand-decode helpers a handler reads `params` with (field parsers,
    `reject_unknown_keys` / `reject_null_keys`, `require_text_len`,
    `serialize_result`);
  - the `InputShape` every `ActionSpec` declares, with its void rule
    (`require_void_params`);
  - the wire UUID grammar (`is_valid_uuid`), with the readers that put it in
    front of `Uuid`'s permissive parser: `parse_wire_uuid` for a string, and
    the `deserialize_*wire_uuid*` serde adapters;
  - the `deserialize_*wire_int` adapters, which read a typed integer as
    `pipe(number, integer)` does (any integral spelling, within the safe-integer
    range);
  - `scan_json_value`, the one walk behind the dispatcher's
    `params_proto_key` and `params_nul` refusals and `parse_json_body`'s
    NUL refusal.

  `strict_params` is the typed half (`parse_strict_params`). Field rules that
  name auth-owned fields (role names, the paging reasons) stay in `fuz_auth`,
  and a text field's limit with the crate that owns the field.
- **Logged causes** — `internal_error_with_source` and
  `db_unavailable_with_source`, and their flat-REST twins
  `internal_error_response_with_source` / `db_unavailable_response_with_source`,
  log at `error` the error's `format_error_chain` (plus a `sqlstate` field,
  `fuz_db::sqlstate_in_chain`, when a driver error carries one) and answer a
  fixed text (`INTERNAL_ERROR_MESSAGE` over JSON-RPC, `internal_error` over
  REST), or the 503's for a failed checkout, a timed-out statement, or a
  deadlock's victim (`is_unavailable_in_chain`). The label a caller passes is
  for the log and never reaches the client. `internal_error_with_public_message`
  logs the same and, unless the answer is that 503, sends the message it is
  given, for a text meant for a person. `internal_error_with_logged_context`
  takes a label alone, for a fault with no error value: it logs the label and
  answers `INTERNAL_ERROR_MESSAGE`. A `tokio_postgres::Error` or
  `fuz_db::DbError` prints only its kind, so a direct log of one uses
  `error = ?e`.
- **`BaseServerEnv`** — the env every spine server reads the same way, twin of
  fuz_app's `BaseServerEnv`; the vars and their rules are
  `fuz_http::server_env`'s rustdoc. A server reads the process env through
  `EnvLookup`, which refuses a value that isn't UTF-8 rather than reading it as
  unset; a consumer with vars of its own reads them through the same lookup.
- **Wildcard origins are opt-in** — the boot, the boot-only branch included,
  refuses a wildcard allowlist entry (`:*`, a `*` label) before any database
  work unless `FUZ_ALLOW_ORIGIN_WILDCARDS=true`, and an admitted one warns on
  every boot; `fuz_http::origin_wildcard` owns the rules.

fuz_app's `RouteSpec` / `AppSurface` have no Rust twin (`axum::Router` covers
both).

### `fuz_auth`

The auth surface (twin of fuz_app's `auth/`): ingress validation (the TS schema
grammar twins for usernames, emails, token ids, role names, and fact hashes),
`AuthGate` (origin check, then credential resolution: daemon token → cookie →
bearer), token scopes, global roles, capped sessions and tokens, Argon2id
passwords, rate limiting, the REST routes (`/status`, `/login`, `/logout`,
`/password`, `/bootstrap`, `/signup`), auth cleanup, and the audit registry. The
rules a change must keep:

- The non-cookie credential legs (daemon token, bearer) discard their
  credential on a browser-context request (any `Origin` or `Referer` line,
  `fuz_http::is_browser_context`): the walk goes on without it, never a
  refusal.
- **One strict reader per credential header** (`credential_headers`, twin of
  fuz_app's `auth/credential_headers.ts`), over every line of the header
  (the line primitives are `fuz_http::request_headers`'): a
  value reads exactly or it is not that credential — nothing is decoded,
  unquoted, or repaired. `Cookie` lines read as their `; ` join (bytes, so a
  non-ASCII sibling cookie hides nothing): split on `;`, each pair stripped of
  SP and HTAB only, the first pair beginning `<name>=` wins, its value
  verbatim. `Authorization` and `X-Daemon-Token` must be one line of the exact
  shape; sent twice, the header is discarded and the walk goes on without it.
  The daemon token's shape (`is_daemon_token_shaped`) is checked before the
  constant-time compare.
- **A session cookie that is present and does not verify is cleared**
  (`SessionCookieRead::Invalid` — malformed, a bad MAC, its signed expiry
  passed, an empty value), by the stack layer `AuthGate::cookie_clear_hook`
  feeds, under the auth scope only: `AUTH_MIDDLEWARE_PATH` (`/api/*`, twin of
  fuz_app's; `auth_middleware_applies` is its matcher). Whichever credential
  authenticates the request, the clear is sent. A cookie that verifies but
  names no live session row is not cleared — the cookie alone doesn't show it.
- A session cookie is written by `format_session_set_cookie` /
  `format_session_clear_cookie` alone, in one fixed string
  (`Path=/; HttpOnly; Secure; SameSite=Strict`), the value raw. A name or
  value outside RFC 6265 is a `SessionCookieError`: the route answers 500
  instead of dropping the header, and a bad cookie name refuses the boot.
- **The session cookie is host-only.** Its name starts with `__Host-`
  (`HOST_COOKIE_PREFIX`; the default is `__Host-fuz_session`), and
  `create_app_backend` refuses to boot on a name that doesn't. A browser
  takes a `__Host-` cookie only when it is `Secure`, `Path=/`, and has no
  `Domain`, so a sibling subdomain can't plant or shadow the session cookie.
  The reader still takes the first matching pair.
- Every `AuthSpec` names a `CredentialGate`; gate order is credential → scope
  → role. A scope-narrowed token is RPC-only, and the surfaces that answer
  anonymous callers (`fuz_fact_serving`'s cell-scoped read, `/status`) answer it
  as anonymous.
- Builtin roles are global-only (refused with a scope, offered only by a
  global admin, never self-service); the dispatcher's role gate and every
  builtin-role check read the **global** grant. REST `?acting=` goes through
  `route_helpers::require_acting_actor`, and a route that requires a role calls
  `route_helpers::require_acting_role`, which reads it from the resolved
  actor's grants.
- **The role registry decides both grantabilities**: `GrantPath::Admin` for the
  offer, assign and revoke verbs, `GrantPath::SelfService` for
  `self_service_role_set`, which takes no eligible list of its own.
- On the REST routes a failed pool checkout, a timed-out statement, or a deadlock's victim answers `fuz_http`'s flat 503
  `service_unavailable` and any other internal failure its flat 500 — a refused
  success audit row included, since it is written in the request's transaction.
  A failure row is spawned on the pool, never holding the answer, and so is the
  bearer leg's `api_token` use (`spawn_api_token_touch`) and the bootstrap's
  burn-and-commit — all on the one tracker of detached writes,
  `fuz_http::BackgroundWrites`, that `AppBackend` owns, its audit emitter is
  built over, and its `AuthGate` holds. An action's post-commit effects run on
  it too (`PostCommitEffects`, built over the emitter's tracker), so a socket
  closed at shutdown, dropping its in-flight dispatches, leaves their committed
  effects counted and awaited. The spine's shutdown (`serve_until_shutdown`) and
  `_testing_drain_effects` wait for those still running. The shutdown waits for
  them after every request it was serving has answered and the upkeep has
  stopped, so it sees the writes those spawned, all within one drain timeout
  from when the serve sees the signal, logging the requests, connections,
  closes, upkeep tasks and writes it gives up on. An in-flight WS dispatch still
  before its first commit is dropped with its socket at shutdown and rolls back;
  the TS twin waits for an in-flight WS handler and refuses its reply. One whose
  commit has started finishes on the tracker, its later work included — as does
  any request or dispatch dropped past its first commit (below).
  `testing_spine_stub` also settles them before each HTTP answer
  (`await_background_writes_layer`), as the TS test binary does with
  `await_pending_effects`. A failed credential read ends the walk with
  `CredentialReadFault`'s answer — the 503 for a failed checkout, a timed-out query, or a deadlock's victim,
  the plain-text 500 (the TS twin's Hono default) for any other failed query — never a lower credential
  or anonymous.
- **A limiter left `None` is loud.** The route-state limiters (login IP /
  account / success, signup IP / account, bootstrap IP) are built through
  `RateLimiterMode::limiter`, whose `DisabledForTesting` prints the
  once-per-process `RATE LIMITERS DISABLED` stderr banner (the TS twin's
  text); whichever way one ends up `None`, the router built over it
  (`account_router`, `signup_router`, `bootstrap_router`) logs
  `<label> rate limiter disabled (None)` — the twin's per-null warning. The
  action limiters (`fuz_actions::ActionRateLimits`) have private fields,
  minted only through the mode.
- **One piece of long work per account** is `InFlightAccounts`: a claim is
  held for as long as the work runs and given back when dropped, for a route
  such as an upload, where a rate limit alone lets an account run many at once.
- `create_capped_session` is the only production session minter
  (`fuz_testing`'s fixtures insert uncapped rows directly).
- `create_capped_api_token` mints an API token for a signed-in user, for
  `account_token_create` and for a server's own token verb: it takes the
  account lock, re-reads the session, inserts, evicts past the cap, queues the
  evicted tokens' closes and writes the `token_create` row. A server's own row
  for the token goes in after it, in the same transaction. The raw insert
  (`query_create_api_token`) stays public for fixtures.
- **A credential is minted under the account's row lock.** Login and
  `create_capped_api_token` run first, in their mint transaction, a
  `FOR NO KEY UPDATE` re-check of the account (`query_account_lock_verified`:
  live and still the hash that was verified; `query_account_lock_live`, then
  `query_session_is_live` for the session that authorized the token). A
  password change and a delete write the account row before they revoke, so
  a mint in flight across either waits and is refused — the login exactly as
  a wrong password is — or commits first and is revoked. Two mints of one
  account take turns on the lock, so a cap's count and eviction never run
  against a stale count. A server that mints a session or a token through its
  own code takes the same lock. A password change verifies against the
  hash read through its own live session (`query_session_live_password_hash`),
  never a later change's; its transaction then takes the account row
  (`query_account_lock_live`) and reads the session again
  (`query_session_is_live`) before its conditional update, so a change, a
  delete or a purge, or a logout or revoke of that session, committed before
  the lock was granted makes it a lost race (`concurrent_change`) — an
  undelete since included.
- **Every writer of an account takes its row first.** A mint and a password
  change do it through their first lock or write, `self_service_role_set`
  through `query_account_lock_live` (a toggle on a removed account is the
  dead credential's 401); a delete after its last-admin guard
  (`query_account_lock_live`, then the guards again — never before the guard,
  which an admin target's row is locked within in id order); a revoke takes
  its revokee's (`query_account_lock_for_revoke`); a purge first takes
  the advisory lock only purges take (`query_account_purge_advisory_lock`,
  holding no row, so two purges take turns), then — for an admin target — its
  last-admin guard, then `query_account_lock_for_purge` (`FOR UPDATE`,
  tombstoned or not), then the guards again (whether the target is an admin
  is read unlocked, and an accept making it one can commit in that window),
  then revokes the account's sessions and tokens before its `DELETE`. Its
  cascade writes no other account's rows through a provenance stamp:
  `granted_by`, `revoked_by`, `source_offer_id`,
  `actor.updated_by` / `deleted_by`, `cell.updated_by` and
  `cell_grant.granted_by` carry no foreign key, and keep a purged actor's id.
  One authorization decision reads the role-grant stamps: the self-service
  toggle refuses to re-enable a role while an admin's revoke of the
  account's global grant of it stands (`role_self_service_revoked`,
  `query_account_global_role_revoke_stands`) — a `revoked_by` outside the
  account with no `granted_by` outside it since. A dangling stamp (a purged
  revoker) matches no actor of the account, so its revoke still stands.
  Every multi-row delete of `auth_session` or `api_token` rows (revoke-alls,
  cap evictions, the expiry sweep) locks them through an id-ordered
  subselect, so two of them never lock in opposite orders, whatever plan the
  database picks.
- **An offer, an invite, an assign and a cell grant are created under their
  parties' locks too.** Each takes `query_account_lock_live_parties`:
  `FOR SHARE` on the parties' live accounts — named by account id, or by
  actor id and resolved in the same statement — in one statement in id
  order, then a read of the parties' actors under the lock.
  `query_role_grant_offer_create` takes it on its recipient's and its
  grantor's accounts, and refuses a recipient or a grantor
  that is not an active account (`RoleGrantOfferError::RecipientNotActive`,
  `GrantorNotActive`) — a deleted recipient is refused exactly as a missing
  one; `query_create_invite` locks its issuer's account the same way and
  refuses an issuer that is not an active account
  (`InviteCreateError::IssuerNotActive`). `role_grant_assign` takes the
  same lock on its recipient and its caller, and refuses a removed recipient
  as a missing one and a removed caller as a dead credential.
  `cell_grant_create` takes it on an actor-shaped grantee and answers a
  missing, tombstoned, or soft-deleted-account actor the same `404`
  `actor not found`, after the manage mask. An account
  delete, and a purge, supersedes the pending offers made by the account
  and those made to it — a purge before its cascade, so each is audited —
  notifying each offer's live party (`queue_supersede_notifications` with
  its `SupersedeAudience`), and deletes the unclaimed invites its actors
  issued. Role grants are kept and come back with the undelete; superseded
  offers, deleted invites and revoked credentials stay ended. A server that
  creates offers or invites through the queries gets the rule; one that
  holds a lock on the issuer's actor or a grant row before it mints an
  invite takes the issuer's account row first
  (`query_account_lock_live_many`, the primitive for accounts known by id),
  the last-admin guard's order.
- **One class order: accounts, then offers, then grants and actors**, each
  in id order. The last-admin guard
  (`query_count_active_accounts_with_global_role_locked`) locks its rows
  `FOR NO KEY UPDATE` in account-id order, never blocking an insert's
  foreign-key key share on a counted row (which can only add an admin). An
  accept locks both parties' accounts, lower id first
  (`query_account_lock_for_offer_accept`: the recipient's `FOR NO KEY UPDATE`
  and the grantor's `FOR SHARE`, under which it re-checks the grantor's
  authority — every revoke of a grantor's grant and every removal takes that
  row first, except a scope teardown, which revokes under the scope's lock
  exclusive, against the accept's shared take of it, and supersedes every
  offer at its scope), then claims its offer and its pending siblings in one
  id-ordered statement. Every transaction that writes more than one offer
  row locks them all first, in id order (`offer_rows_locked_in_id_order`:
  delete and purge, a revoke before its grant update, scope teardown, the
  sweep), and writes only rows it holds. A scope teardown's grant revoke locks
  the grants at its scope the same way, in its one statement.
- **A scope lock comes before every row.**
  `query_role_grant_revoke_for_scope` takes the scope's advisory lock
  (`scope_advisory_lock_key`) exclusive as its first statement. A scoped
  `role_grant_offer_create` and `role_grant_assign` take it shared before
  the `OfferCreateAuthorize` runs, `query_role_grant_offer_create` and
  `query_create_role_grant` first thing, and `query_accept_offer` after its
  unlocked head read, before any row. A write whose predicate reads the
  scope after a teardown committed is refused
  (`role_grant_offer_not_authorized`), and a teardown after a write waits
  for it and then ends what it wrote. A re-take in the same transaction is
  free; a direct caller of these queries takes the lock before any row too,
  unless its transaction already holds it; a transaction that created the
  scope itself and has not committed is exempt, since no teardown can reach
  the scope yet (a create verb that inserts its scope row and grants its
  creator), but an insert at an existing scope is not: its foreign key holds
  the scope row a teardown deletes. A consumer path that reads its scope row
  and then brings something into the scope takes
  `query_scope_lock_shared` first; a consumer teardown calls the cascade
  before it touches its scope row, or takes `query_scope_lock_exclusive`
  first. `cell_delete` takes it exclusive before it soft-deletes a cell,
  since a cell may be a scope (`CellScopeExists`); a cell of a registered
  scope kind's cell kind (`RoleRegistry::cell_kind_is_scope`) is torn down in
  the delete's transaction — its grants revoked and its offers superseded,
  reason `scope_destroyed`, with the rows `emit_scope_teardown_audits`
  writes.
- **A mutation commits only on the role snapshot it was authorized on.**
  `confirm_role_grants_active` locks every grant of the request's snapshot
  `FOR SHARE` (`query_role_grant_lock_active`: by id in one id-ordered
  statement, `FOR SHARE` because a revoke's `FOR NO KEY UPDATE` passes
  `FOR KEY SHARE`), last before the commit and after every lock the handler
  took, and refuses 403 `role_revoked` unless each still stands — or was
  revoked in this transaction by the acting actor itself (`revoked_by` it and
  `revoked_at = NOW()`). `fuz_actions`'s `dispatch_in_tx` runs it between a
  handler's `Ok` and its commit; a REST route — `fuz_db_admin`'s delete, a
  consumer's own transactional route — calls
  `route_helpers::reconfirm_route_role_snapshot` last before
  `commit_checked`, which answers the refusal as a `Response`. A refusal
  rolls the transaction back and leaves one `role_snapshot_refused` failure
  row on the pool (`refuse_role_snapshot` for an action,
  `reconfirm_route_role_snapshot` for a route, each writing it where the
  refusal is built — the TS twin writes it where its dispatcher or route
  runner catches the refusal). A read
  runs none; an account-grain context or an actor holding no grants reads
  nothing; a
  deadlock at the lock is the 503 of any `40P01`, with no retry in the
  server. The trade-offs and what stays uncovered: fuz_app's
  `docs/security.md` §Authorization.
- **An offer carries its grantor's authority.** An accept re-checks the
  grantor against its current grants (`OfferGrantorCheck`: the registry's
  grant path, a builtin's global `admin`, else the mounting's
  `OfferCreateAuthorize::reauthorize`, which defaults to `authorize`), and
  refuses a stale offer `role_grant_offer_not_authorized`, leaving it
  pending. Every grant revoke (`query_revoke_role_grant`) re-checks the
  revokee's outgoing pending offers against the grants it keeps and
  supersedes exactly the refused ones; an account removal supersedes them
  all. The revoke-time check runs under the offer rows' locks, not the scope
  lock. A consumer whose own verbs mint offers outside the RPC's policy
  overrides `reauthorize` to admit them.
- **A role may be revoked with another** (`RoleSpec::revoked_with`): the
  admin `role_grant_revoke` of a global anchor grant revokes the actor's
  grants of every dependent role in the same transaction, each audited with
  the anchor as `cause_id` and reason `role_grant_revoked_with`. Never on a
  self-service disable, a scoped anchor, or a direct query call.
- Every rate-limited attempt reserves its slot before it runs, and an attempt
  abandoned after its Argon2 work started is still charged.
- `AuditEventType` is the spine-wide closed registry (auth and cell events):
  each variant fixes its wire literal and its `RevocationScope`
  (`AuditEventType::revocation_scope`). An audit row is routed by its outcome
  alone (`route_audit_emit`), a consumer's custom event included: a success in
  the transaction of its change, a failure on the pool.
- The daemon token's consuming half is here; its producer is `fuz_testing`, so
  production assemblies leave it `None`.

Credential formats, byte-identical with fuz_app so a credential either spine
mints works on both:

- **Session token**: 32 random bytes, base64url without padding. Stored as
  `auth_session.id`, the BLAKE3 of the token as 64 lowercase hex
  (`hash_session_token`).
- **API token**: `secret_fuz_token_` + 32 random bytes in unpadded base64url;
  its public id is `tok_` + the first 12 body characters. Stored as
  `api_token.token_hash`, the BLAKE3 of the whole token as 64 lowercase hex
  (`hash_api_token`).
- **Session cookie**: `{token}:{expires_at}.{signature}`, with `expires_at` in
  Unix seconds as ASCII digits and the signature an HMAC-SHA256 in padded
  standard base64. Keys come from `SECRET_FUZ_COOKIE_KEYS`, split on `__`,
  each at least 32 UTF-16 code units; the first signs and every key verifies
  (`Keyring`'s rustdoc covers rotation). On the wire it is the raw value in
  `Set-Cookie` and `Cookie`, never percent-encoded, on both spines.
- **Password**: an Argon2id PHC string (m=19456, t=2, p=1).

The bootstrap token is an operator-written file, not a minted credential: the
expected value is the file's bytes minus one optional trailing LF, compared in
constant time against the submitted token — no other trimming. A value under
`BOOTSTRAP_TOKEN_MIN_BYTES` (32) reads as an unreadable file, at boot and at
request time, with an error log.

Bootstrap, the same on both spines:

- **The token is burned before the commit.** `BootstrapTokenStore::burn_token`
  is a required burn, the last step inside the bootstrap transaction: the
  lock, the account and grants, the session (`create_capped_session`), the
  signed cookie, then the burn (`fuz_sys::secure_file::burn_secure_file` —
  unlink the entry, a missing one counted as burned, fsync the parent). The
  token's read asks for a single hard link, at boot (`is_bootstrap_available`)
  and on a request (`FileBootstrapTokenStore::read_token`) alike, so a token
  file with a second link is refused as unreadable — no other secure read
  asks, and a signing key hard-linked by a snapshot tool still loads. A
  failed burn rolls everything back and answers 500 `token_file_undeletable`
  with the attempt charged and audited and the window left open; a commit
  that fails after the burn logs that the token is gone. No session or cookie
  exists for a bootstrap that didn't commit.
- **The write runs on a task of its own**, which the handler awaits, so a client
  that disconnects can't split the burn from the commit (the process exiting
  between the two still can, as on the twin).
- **A per-IP limiter** (`BootstrapOptions::bootstrap_ip_rate_limiter`, on
  under `Enforced`, off under `DisabledForTesting`): a refusal is charged, a
  success and the lock race loser are not, and an exhausted budget answers
  429 `rate_limit_exceeded` with `retry_after` and `Retry-After`. The race
  loser closes its window and writes no audit row.
- **`is_bootstrap_available` is the boot report.** It reads the lock first: a
  token file still present on a bootstrapped database warns, naming the path
  (it would reopen bootstrap on an empty database); an unreadable file on an
  open window warns with the reason; a missing lock row reads as unavailable
  with an error. A lock read that fails is an `Err`, and the boot stops on it.

Revocation: § Spine cross-crate rules.

### `fuz_realtime`

WS and SSE transport. **Boundary**: no `ActionSpec` knowledge — origin and auth
resolve in the consumer's upgrade handler, and per-message dispatch is the
callback `fuz_actions` supplies.

- `ConnectionRegistry` (WS) and `SseRegistry` (SSE): per-account / per-session
  caps (evict-oldest), **two-phase registration** (pending → re-check →
  admit), and a byte budget per connection, responses included. A send never waits; one that
  doesn't fit closes that connection.
- **Every WS write has a deadline** and is one arm of its connection's loop, so a
  client that stops reading holds its socket and queue for one write deadline
  while its handlers run on; connections close at the credential deadline.
- `audit_stream_router` (`GET /api/admin/audit/stream`) — the non-RPC gate
  pipeline over SSE.
- `RealtimeCloser` fans each close to both registries; it's the closer every
  consumer mounting the audit stream binds, and the closer it passes
  `serve_with_shutdown`.
- `RoomRegistry` (`room_registry`) — rooms over one `ConnectionRegistry`, a
  call's members: seats, each member one addressable endpoint with one state by
  its random id in the room (a connection id never reaches the wire), relayed
  payloads, and watches, all in memory; seats are keyed by connection and actor,
  so under `acting` each actor's seat operations touch only its own. Who is
  present, a person present while any tab is, is `PresenceRegistry`'s, not a
  room's. What a change must keep: one lock over rooms and indexes, every event
  queued under it with a per-room `seq` (lock order: rooms, then connections,
  which never calls back); the two-phase join (reserve before the consumer's
  authorizer, admit after), so an eviction reaches a join in flight; the
  two-phase watch (`reserve_watch`, `admit_watch`), its per-connection bound
  counted at both, a watch evicted in flight refused; eviction
  covering seats, watches, and joins in flight; a departure telling the room
  only who left (`room_member_left` carries no reason), and why only to the
  connection that lost the seat or watch (`room_seat_lost`, `room_watch_ended`);
  one disconnect waiter per connection on its socket token, which the registry
  reads crate-privately; one seat per actor across the registry with the newest
  admitted winning, and the rejoin tombstone that keeps a dead seat from taking
  back its actor's newer one. The verbs are `fuz_actions`'. The registry is
  composed of crate-private building blocks (`hub`: the work in flight, the
  eviction target, the disconnect waiter, the watchers, a batch's bound and its
  admissible entries, the key's bounds, the fan-out), each with its own state
  the registry holds under its one lock; what is a room's alone (seats, members,
  `seq`, the one seat per actor, tombstones) stays in `room_registry`.
- `PresenceRegistry` (`presence_registry`) — presence sets over one
  `ConnectionRegistry`, composed of the same blocks: a set's watchers hear
  the set's publishes and who is present. A hold is an actor's place in a
  set on one connection, keyed by connection and actor, and an actor is
  present while it has any hold, so a person's tabs are one member (where a
  room's newer join takes over the seat). What a change must keep: one lock,
  every event queued under it with a per-set `seq` bumped by
  `presence_joined` and `presence_left` alone; an actor's first hold joining
  and its last hold's end leaving, a call ending several of its holds in a
  set leaving once, so nothing on the wire counts holds; the cap counting
  actors, a verdict's `max_present` lowering it only for a new actor; the
  two phases for batches of holds and of watches, each all or none against
  its per-connection bound, an entry evicted in flight left out; a scope
  eviction matching each hold by its own scope; `withdraw` (an actor's holds
  in one set, its watches kept); the set told only who left, why told only
  to each connection whose hold or watch the server ended
  (`presence_hold_lost` once for each hold, naming the actor;
  `presence_watch_ended`); a disconnect releasing
  everything; publish and `publish_to_actors` reaching watches alone, under
  the lock evict takes, and async: each waits out the set's publish fence
  (`PresenceFence`), an in-process read-write lock per set that a removal
  holds from last in its transaction until its eviction has run, so a write
  committing after a removal never reaches the removed; a consumer takes it
  through `fuz_actions::presence::queue_presence_evict`, and `fence` hands
  one out bare for test seams. A set with
  no fence held or awaited has no entry and its publish waits on nothing;
  an entry goes with its last holder or waiter. The rule (fence last, after
  every database lock; drop only in the revocation; publish only after
  commit; one fence per set per request, neither lock reentrant) and the
  lock-order argument are the module doc's "The publish fence". The verbs are `fuz_actions::presence`'.

### `fuz_actions`

The dispatch framework, top of the spine: `ActionSpec`, `ActionRegistry`,
`ActionContext`, and `perform_action` (one enforcement order on HTTP and WS;
a transaction iff `side_effects`, committed with `commit_checked`, post-commit
effects drained only after it, and the queued revocations — closes, and a
consumer's own (`push_revocation`, a room eviction's `queue_room_evict`, a
presence eviction's `queue_presence_evict` or withdrawal's
`queue_presence_withdraw`) —
run too when the `COMMIT` itself fails; no client at all for a no-database
handler, the only kind that can send its client a request), the `/rpc`
router, the WS endpoint (`register_action_ws`), the protocol actions, and the
`run_app` seams.

`fuz_actions::server` is the spine-consumer server toolkit — the twin of
fuz_app's `server/app_backend.ts` + `server/app_server.ts`. Its module doc maps
the pieces; `create_app_backend`'s doc owns the boot order. What a change must
keep:

- A server keeps only its own domain state, action specs, and final `Router`;
  everything else is the toolkit's. Its registry is
  `assemble_action_registry`: its specs, then the testing binary's extra
  factory's, then the final factory's over the whole list (the manifest), then
  the compile. A server whose `/` is its own mounts `health_router` in place
  of `probe_router`.
- `ActionRateLimits` is one budget per rate class across RPC, WS, and the
  auth set. A per-method budget (`with_method`) lives on the server's limiter
  set, not the spec: it stacks on the class budget, keys what the class keys,
  and `action_dispatch` refuses to boot when it names an unmounted method or
  a spec classed none or `both`, or when a method is declared twice.
- `StartupError` carries the exit codes (configuration, a refused database URL, and a
  wrong transaction isolation → 2, else 1).
- A server refuses to boot unless Postgres's `default_transaction_isolation` is
  `read committed` (`REQUIRED_TRANSACTION_ISOLATION` has why).
- Every `ActionSpec` declares its `fuz_http::InputShape` (no default): `Void`
  for a method whose twin's input is `void`, `Object` otherwise.
  `perform_action` holds a `Void` method to the no-arg call (absent, `null`,
  or `{}`) after the authority gates and before the handler, so a
  parameterless handler never checks `params` itself;
  `_testing_action_manifest` reports the shape as `input`, which the
  cross-backend manifest parity gate diffs.
- `GET /rpc` refuses a side-effecting method. Match the WS inbound message cap
  to the RPC body limit.
- `ConnectionRegistry::broadcast` applies no per-recipient filter, so the WS
  endpoint's role gate is a consumer's ACL over broadcasts unless it uses
  `broadcast_filtered`. The gate is a `WsRoleGate`: a socket open to any account
  says `AnyAccount`, and a list naming no role doesn't compile.
- `room` is the room verb set (`build_room_spec_set`, its seams on
  `RoomSpecSetOptions`, whose `new` takes the registry and authorizer and
  defaults the rest, failing closed): WS-only, actor-required specs without
  side effects; join and watch take only the credentials the
  `admit_credentials` gate admits, a cookie session by default
  (`CredentialGate::Any` widens it), the rest any credential. A
  consumer's `RoomAuthorize` decides each join and watch, a deny
  answering `room_not_found` like a missing room; it gets the caller's ids
  and the database, never the request's role grants, which the dispatcher
  loaded before the registry's reserve, so authority is read live inside
  the reserve window. The consumer evicts through the registry after its own
  change commits, queued with `queue_room_evict`, a revocation that also
  runs when the commit step fails.
  A watch names one room; watching many groups in one request is
  `presence`'s job. The verbs' flow pieces (the caller, the cancelled
  answer) are the crate-private `hub_flow`. `room_join` and `room_watch` carry the per-account
  rate-limit class (each runs the consumer's database authorizer); joins,
  sends, and state sets charge a `RoomRateLimiter` the set builds from
  `limit` (`DEFAULT_ROOM_RATE_LIMIT` by default, `None` for none), per
  connection, with a byte budget beside the count, charged at each
  payload's or state's JSON-escaped length and sized under the outbound
  queue a room-wide send fills in every member; `build_room_spec_set`
  refuses a limit that can never cover a max-size payload or state. A join answers the consumer's
  `join_extra` as `extra`; `IceEnv` is the spine's, the ICE servers a mesh
  connects through, read from `FUZ_ICE_URLS`, `SECRET_FUZ_TURN_SECRET`, and
  `FUZ_TURN_TTL_SECONDS` beside `BaseServerEnv`, minting a TURN REST
  credential (coturn's `use-auth-secret`) per seat, the member id its user.
  The secret never reaches `Debug` or an error. `_testing_action_manifest` lists
  WS-only domain specs with `transport: "ws"` and omits the key for the
  rest, so a mount without one dumps only the keys every entry carries.
- `presence` is the presence verb set (`build_presence_spec_set`, its seams
  on `PresenceSpecSetOptions`, whose `new` defaults as the room one's
  does): `presence_watch`, `presence_unwatch`, `presence_hold`, and
  `presence_release`, WS-only, actor-required specs without side effects,
  each taking a batch (`set_ids`, at most `PRESENCE_SET_IDS_MAX`, repeats
  included, refused at params past it as the twin's `max_length` refuses,
  then each set once). Watch and hold take only the credentials
  `admit_credentials` admits, a cookie session by default, and carry
  the per-account rate-limit class, charged once per request; a consumer's
  `PresenceAuthorize` decides a batch with one read, live inside the
  reserve window, a denied set absent from the answer. A hold the
  connection has already as the actor is answered with no read. A batch
  past a connection's bound refuses whole (`presence_watch_limit`,
  `presence_hold_limit`). The consumer evicts and withdraws through the
  registry after its own change commits, queued with `queue_presence_evict`
  (async, awaited last in the transaction: a `PresenceEviction` whose
  `fence` sets it fences in set-id order, deduped, before queueing the
  revocation that evicts its `targets` and then drops the fences; it
  answers an `internal_error` for a set the request already fences, which
  `PostCommitEffects` records until the fence drops, refused before anything
  is acquired) and `queue_presence_withdraw` (an actor's holds of several sets),
  revocations like the room ones, and publishes after its own commit with
  `queue_presence_publish` (behind the fence, an optional audience, a
  refusal logged).
- WS upgrade admission: § Spine cross-crate rules.

### `fuz_cell` / `fuz_cell_actions`

The cell layer, split like the fact layer. `fuz_cell` is storage and authz: DDL
byte-identical with the TS twin, the query modules, and the cell rule in one
form, SQL. `cell_access_sql` holds its fragments (the view predicate, the
caller's `CellAccess` level, the `shared_with` rule), byte-held to fuz_app's renders by
`src/cell_access_fragments.sql`. The level: view = global admin ‖ owner ‖
scope-matched grant ‖ public; edit = global admin ‖ owner ‖ such an `editor`
grant on an owned cell; manage = global admin ‖ owner (a scoped `admin` row bypasses
nothing). `query_cell_for_caller` reads a cell with the caller's level in one
statement, and a gate that needs the row decides on it; the edit gate and the
gate on a link's far end read the level alone (`query_cell_access_for_caller`).
A missing id and a hidden one answer the same 404. Under a row lock the level is
a second statement after the lock, never a column of the locking `SELECT`. Relation finds keep only edges whose far end the caller
can see, before `LIMIT`; the `cell_get` bundle reads the same way, so
`*_truncated` means more edges the caller may view. Slot verbs act by slot:
`cell_item_move` reaches only the slots forward `cell_item_find` shows (a
hidden or soft-deleted item cell's slot answers as an empty one), while
item and field removes and `cell_item_position_taken` reveal occupancy,
never the item cell.
`fuz_cell` ⊥ `fuz_actions` **(audited)**, so a serving-only consumer gates on
the one read without the verbs.

`fuz_cell_actions` is the RPC verb set (`build_cell_spec_set`, its seams on
`CellSpecSetOptions`): the core, ACL, field, item, and audit verbs. Its error
mapping mirrors TS, every write emits its audit event in-tx, and
`CellCreateAuthorize` covers every cell `cell_clone` writes too. A clone
is bounded in edges and in the bytes it writes (`ERROR_CELL_CLONE_TOO_LARGE`).
`revision` moves once per applied content write (a `cell_update` touching
more than `visibility`, a field write on the cell, an item write under it),
each under the cell's row lock. A `CellCreateAuthorize` allows or denies a
create (and every cell a clone writes) from the kind, the parent's kind and
the governing root. A `CellGrantCreateAuthorize` narrows a
manager's `cell_grant_create` after the spine's own gates; a
`CellGrantRevokeAuthorize` widens `cell_grant_revoke` to a scope's steward,
asked only for a non-manager, non-grantee caller revoking a role-shaped grant
with a scope (a refusal keeps the 404 mask; an allowed revoke audits
`steward: true`, and its delete matches the level the hook saw). The authorize
hooks — `CellCreateAuthorize`, `CellGrantCreateAuthorize`,
`CellGrantRevokeAuthorize`, and `fuz_auth`'s `OfferCreateAuthorize` — get the
request's `ActionDb`, the request transaction, as each gated verb has side
effects, and must only read through it; nothing enforces that
(`CellDataValidator` is pure and takes none). **Fact refs are
possession-gated**: a non-admin write introducing a ref to a fact its acting
actor holds no `fact_holder` row for is 403 `cell_ref_not_held`, answered from
holder rows alone (no existence oracle), through `fuz_fact`'s public lock and
possession reads (`query_fact_lock_key_share`, `query_fact_holder_unheld`),
which an app's own typed references to facts run too.

### `fuz_fact` / `fuz_fact_serving`

`fuz_fact` is the content-addressed byte store: **un-authz'd, with no HTTP,
cell, or auth** (`fuz_fact` ⊥ `{axum, fuz_http, fuz_cell, fuz_auth,
fuz_actions}` **(audited)**), so it serves nothing itself.
Embedded `bytea` or disk CAS, verify-on-read, a `fact_holder` row on every put
that names a holder (a system put names none). Its migrations run after
`fuz_auth`'s (`fact_holder` references `actor`). Every long-running disk-CAS
consumer spawns `spawn_orphan_temp_sweeper` beside its server and joins it on
shutdown.
The orphan queries count a fact as referenced by a live cell's `refs` or by a
row of any `FactReferenceColumn` the caller passes (an app's typed reference:
a foreign key to `fact(hash)`, indexed; identifiers refused unless valid,
and the fact store's own tables refused).
`query_orphan_facts_delete` deletes rows only: once its transaction commits, the
caller passes the rows it returned to `unlink_deleted_fact_files`, which removes
their disk files and skips a hash put again since. Unlink through it, never by
hand.

- **A fact id is `blake3:` + 64 lowercase hex**, the TS `FactHashSchema`
  grammar. Every ingress (a route segment, an RPC param, a cell field naming a
  fact) must read it through `ContentHash::parse_fact_hash`, or
  `fuz_auth::is_valid_fact_hash` where the string is kept (cell `refs`, a
  declared ref) — the same grammar, held equal by a test.
- A disk-backed row's `external_url` is `file:<shard>/<rest>` over the same
  lowercase hex, and a reader resolves it only when it is the address of the
  row's own hash (`ParsedFileFactUrl::addresses`), since the streaming read and
  the serving routes don't re-hash. A row that fails either check is a
  logged not-found on `get` and `open` alike (`Ok(None)`, as the TS `get`
  answers `null`), not an error.
- Fact refs are the ones a put declares; the store never scans content for
  addresses.

`fuz_fact_serving` is the cell-gated reader: the cell route (authz on the
`(cell, hash)` edge through the one cell read: view) and the admin-only bare
route, byte-for-byte with the TS twin. An app can also serve facts through a
route of its own, under its own rule, such as those its own tables reference.
`XAccelConfig` makes un-validated
X-Accel unconstructible: it parses the nginx config and refuses any facts
location that isn't a server-level `location ^~ … { internal; }` carrying the
fact security headers, and any `ssi` or headers-more that could undo them (the
`nginx` module's rustdoc).

### `fuz_db_admin`

The allowlist-gated table browser under `/api/db`: `browsable_tables` minus
the unoverridable `NON_BROWSABLE_TABLES` credential floor, a
`NON_DELETABLE_TABLES` floor, and audited deletes. The role is checked on the
**resolved acting actor's** grants (`?acting=`, as the TS db routes declare
`actor: 'required'`), and that actor's active grants, of every role, are a
delete's role snapshot, reconfirmed last before its commit (403
`role_revoked`; its `role_snapshot_refused` row names the route by axum's
matched path, spelled with `:params` as the TS spine spells it).
Sole consumer:
`fuz_forge_server`.

### `fuz_testing`

**Test-only spine fixtures — never in a production binary (audited).** A crate,
not a `fuz_auth` feature, so unification can't route it into production. Its
modules are private and its API is the crate root, one path per item
(`fuz_testing::seed_account_actor`, never through a module).

- What production must be unable to reach: the test hasher, the daemon-token
  producer, and the daemon-token-gated `_testing_*` specs. A consumer's
  `testing_*` binary mounts `_testing_*` specs only together with their TS
  twins, since the cross-backend action-manifest diff is exact.
- `_testing_credential_read` (`testing_credential_read`) reads a list of raw
  header lines as the credential legs would, for fuz_app's credential
  conformance suite — a bounded count of bounded lines, since `HeaderMap`
  panics past its own entry limit; every refusal of `lines` carries
  `invalid_header_line`. `credential_conformance.json` beside it is a
  byte-identical copy of fuz_app's table, embedded with `include_str!` and run
  by the module's unit test; fuz_app's `conformance_table_copies` cross test fails when
  the two copies differ, so a row is edited in both. `TESTING_DAEMON_TOKEN`,
  like any daemon token a test presents, is 43 base64url characters — the
  daemon leg discards any other shape before its compare.
- The room and presence backdoors, built together with
  `create_testing_room_action_specs(registry)` and
  `create_testing_presence_action_specs(registry, gate)`: an eviction, and
  for presence a withdrawal and a publish, on the registry, a presence
  eviction optionally fenced (`fence: {set_id, gate}`: the set's publish
  fence held, parked on the gate, then the eviction and the drop); and the one gate
  backdoor, `create_testing_gate_action_spec(gate)` (`_testing_gate`,
  `{gate, op}`), over a `TestingGate`, the one the binary's test room and
  presence authorizers park a `gate:<name>:<rest>` key on
  (`split_testing_gate_key`), mounted once beside either and released on
  the binary's reset, so a cross case lands an eviction, a leave, or a
  close while a join, watch, or hold is in flight, or publishes while a
  fenced eviction is.
  `wait` answers `{parked}` once one is parked, or refuses with `timeout`
  (reason `testing_gate_wait_timeout`) after a bounded wait;
  `release` frees every one parked then, answering `{released}`. A parked
  future that's dropped (its socket closed) stops counting as parked.
- `_testing_db_invariants` (`testing_db_invariants`) runs fuz_app's
  database-invariant statement — the auth schema's end-state and
  `audit_log` history checks — on a pooled client and answers the violating
  rows, read-only and unaudited, so fuz_app's harness checks a spawned
  backend after every test. `db_invariants.sql` beside it is generated in
  fuz_app and copied here byte for byte (`include_str!`); edit it there,
  never here.
- The test-database harness, `fresh_test_db` (a suite's const opens with
  `TestingDbOptions::open`) — a pglet server per test, in-process, forked
  from a base migrated once per process for the suite's migration set, or a
  database of its own on PostgreSQL under `FUZ_TEST_POSTGRES_URL`
  (./testing.md § Postgres suites) — with `assert_expected_schema_fixture`, a
  server's `/ready` fixture drift guard, `assert_expected_schema_fragment`,
  the guard over what one optional namespace adds to it, and
  `assert_schema_description`, the guard over a server's committed
  `schema_description.txt`: its whole schema, a line per object as PostgreSQL
  18 renders it, so a changed type, default, constraint, or index shows where
  the fixture holds only column names. It is PostgreSQL only, and
  `UPDATE_SCHEMA_DESCRIPTION=1` rewrites the file, refused under `CI`.
  `schema_describe.sql`, the one statement behind it, also runs from `psql` to
  compare two databases.
- The race kit: `TestingTableLock` stalls a handler at one table read, and the
  lock-wait observers (`until_lock_waiters`, `until_blocked_by`, their `_or`
  forms ending on a finished call, `backend_pid`, `LOCK_WAIT_DEADLINE`) read a
  wait off `pg_stat_activity` rather than inferring it from a sleep.
  `slow_commit_sql` holds a table's commits open with a deferred trigger, and
  `until_commit_sleeps` waits for one to be asleep there, for a test of a
  request dropped mid-commit. The waits and the trigger are PostgreSQL only:
  pglet has no triggers, no `pg_stat_activity`, and no `pg_blocking_pids`. The
  `in_tx!` and `race!` macros run a call in its own transaction and race a held
  transaction against a second call; both commit as the dispatcher does
  (`commit_as_dispatcher`, over `commit_checked`), so a call that swallows a
  failed statement panics there instead of answering `Ok`.
- One statement on a checkout of its own: `query_scalar` (one row's one
  column) and `execute_sql` (the rows affected; several statements when it takes
  no parameters). A failure panics with the caller's location, the SQL, and
  the whole error chain.
- Fixtures and doubles: the seeding (`seed_account_actor`, its `_with_email`
  form, `seed_actor` for the actor's id alone, `seed_extra_actor`,
  `grant_role` / `grant_scoped_role` returning the grant id, `refuse_audit_rows` over `AuditEventType`), the credential mints
  (`mint_session_cookie`, `mint_api_token`, `resolve_test_credential`),
  `unreachable_pool` over `UNREACHABLE_DATABASE_URL`, `budgeted_pool`,
  `RecordingConnectionCloser`, `InertActionPeer` (a client that never
  replies, counting each request), and `MemoryBootstrapTokenStore` (a
  bootstrap token held in memory, its burn modeled).
- `LogCapture`: the `tracing` events at `INFO` and above a test logs on its
  own thread, while the capture lives, each a `CapturedEvent` (level,
  target, message, fields, and each span around it as a `CapturedSpan`) — what
  a test pins a log line with.
- The dispatcher harness, for a suite that drives `perform_action` without a
  transport: `dispatch_options` (inert side channels over a spec list),
  `perform_as` (a fresh credential for an account) and `perform_call` (an
  `RpcCall`: a credential resolved by the test, or none, and optionally a
  client IP and a connection id), their `RpcResult` read with
  `assert_rpc_ok`, `assert_rpc_err`, and `rpc_refusal`, and an error held to
  the fixed input-validation refusal with `assert_invalid_input_params`. Below it,
  `handler_context` and `account_handler_context` are what a handler receives,
  with the credential and the client IP of an ordinary session.
- A `testing_*` server's toolkit wiring: `testing_spine_run_options` (over
  `testing_backend_options` — the test hasher, limiters off — on
  `AuthCleanupSchedule::DEFAULT`), `require_daemon_token_from_env` and
  `require_daemon_token` (a directory the binary already resolved),
  `testing_standard_specs` — `_testing_reset`, `_testing_drain_effects` and
  `_testing_db_invariants`, over the backend's daemon-token state and
  `truncate_reset_state` (the spine's `fuz_cell::CELL_DROP_TABLES` /
  `fuz_fact::FACT_DROP_TABLES` joined with the server's own tables), then the
  conformance backdoors — `testing_action_manifest_factory`, the final factory
  mounting `_testing_action_manifest`, and `TESTING_STANDARD_BACKDOOR_METHODS`,
  what the two mount (`fuz_app`'s `RUST_STANDARD_TESTING_BACKDOOR_METHODS` is
  its twin); and `testing_server_start`, what its `main` does between its
  command line and its `run_app`: `db-status`, the line naming the test hasher,
  the daemon token, whose directory it answers beside the state for a server
  that keeps the run's other files there. `testing_spine_stub` mounts the kit too. `projection_tables`
  is a server's own tables for that reset, read off the `ColumnProjections` its
  columns guard holds to the live schema. A test that boots a server's router
  reads its env from `testing_server_vars` and takes its backend options from
  `testing_boot_options`; `serve_router` puts the router on a loopback socket,
  served as production serves it (`ServedRouter`: its address, its shutdown
  token, its task). A server binary's own suite, `testing_*` or production,
  holds its command line with `assert_server_argv` over a `ServerArgv`
  (`assert_strict_server_argv` when it is `server_invocation`'s and no more) and
  a refusal to start with `refused_server_start`. For in-process router tests,
  `rpc_request` builds the JSON-RPC `POST`, `response_json` and `response_text`
  read the answer, `test_app_backend` builds a spine core over
  `TestAppBackendOptions` (the allowlist, a lazy pool's URL and size, the
  limiters, a bootstrap token path), `inert_app_backend` is its form without a
  database, and `census_app_backend` its one-client form over a database, which
  the pool census and id seeding run on. `TESTING_ACTION_AUTH` is the auth every
  `_testing_*` spec takes, a consumer's own included. Each spine table const,
  `fuz_auth::AUTH_INTEGRATION_TRUNCATE_TABLES` (the auth tables the reset
  deletes from) among them, is held to its chain's DDL by
  `migration_created_tables`, and each spine chain's SQL to the hashes both
  spines keep by `assert_migration_sql_hashes`.
- The request-reads census (`assert_clippy_configs_disallow_lenient_readers`,
  `assert_suppressions_listed`, `assert_no_lints_table_allows_disallows`): the
  checks that hold a workspace's lenient-reader disallows in place — every
  `clippy.toml` carries each canonical entry, every in-source suppression is
  listed, no `[lints]` table allows them — run by the spine and the consumer
  workspaces that adopt it, each over its own root through
  `request_reads_census!` (the three tests, the invoking file's own
  suppression sites listed through `file!()`), beside the positive controls,
  which stay in the invoking file: they must compile under its own clippy
  config as its own code, since an expectation inside another crate's macro
  that clippy never fulfills goes unreported.
- The rate census (`assert_rate_limit_census`, `check_rate_limit_census`):
  every spec with side effects or callable without an account (any account
  axis but `Required`) carries a rate class or a `(method, reason)`
  exemption — the spine's `SPINE_RATE_LIMIT_EXEMPTIONS`, inherited, or the
  consumer's own — and no exemption is stale; `_testing_*` specs are skipped. The spine runs it over
  its own specs (`fuz_cell_actions/tests/rate_limit_census.rs`); it is the
  census for a consumer with no TS cross suite.
- The pool census (`assert_pool_census`, `check_pool_census`,
  `PoolCensusOptions`): every spec, built over a backend whose pool holds one
  client, answers within a few seconds when dispatched with a
  connection id and an `InertActionPeer` — so no handler checks a second
  client out of a pool it captured while the dispatcher holds the first, or
  holds one while it awaits its caller. Exemptions follow the rate census's
  rules (the spine's own inherited), stale once their method
  answers; `inputs` gives the params that carry a method past its input checks
  (`SPINE_POOL_CENSUS_INPUTS` inherited, a consumer row replacing an inherited
  one). A call answering `invalid_params` never reached its handler, so it
  fails unless `unexercised` lists it with a reason, an entry stale once its
  method answers anything else; a call that panics fails. Rust only. The
  spine runs it over its own specs (`fuz_cell_actions/tests/pool_census.rs`),
  and each consumer server beside its rate census.
- The id seeding runner (`assert_id_seeding`, `check_id_seeding`,
  `IdSeedingOptions`, `IdSeeder`, `SPINE_ID_SEEDERS`): on the pool census's
  backend, each masked id field (`view`, `edit`, `manage`, `member`, `own`,
  `self_or_admin`, or `bound` to one) answers another world's row as it
  answers a nil id, and the owner's own row otherwise; every call is held
  to the pool census's offenses. A consumer passes seeders for its own
  masked methods or a reasoned skip, replacing an inherited seeder only with
  `replaces_inherited`; the coverage lines it shares with `fuz_app`'s twin
  match word for word (the TS twin's name-detected nil line needs an input
  schema, so here such a field fails when it runs). The spine runs it over its own specs
  (`fuz_cell_actions/tests/id_seeding.rs`), with a planted existence oracle.
  Rows a method's run left are cleared after it, from every table that was
  empty when the runner began, so a seeder can't share a world across
  methods, and a run's time doesn't grow with what ran before it.
- `TestDir`: a `0700` directory under the system temp directory, removed on
  drop, for a test that writes files.
- The id-access census (`assert_id_access_census`, `check_id_access_census`):
  each spec's `id_access` declarations (`fuz_auth::IdAccess` per id field,
  set by `ActionSpec::with_id_access` or an `AuthActionEntry`) declare each
  field once, in the path grammar; `admin:role` sits on an admin-gated
  method (at least one role, every one `admin` or `keeper`, since gates are
  any-of) and `admin:field` on one that isn't; a
  `bound` field binds to another declared, non-`bound` field of the same
  spec. `_testing_*` specs are skipped; no exemption or override table, since
  a Rust spec has no schema to find an undeclared field in — `fuz_app`'s twin
  census does that, and the `admin`/`bound` lines match it word for word. The
  spine runs it over its own specs
  (`fuz_cell_actions/tests/id_access_census.rs`). `_testing_action_manifest`
  reports the declarations as each entry's `id_access` column.
- The find-paging census (`assert_find_paging_census`,
  `check_find_paging_census`, `FindPagingEntry`): every `*_find` method a
  backend mounts, the `_testing_*` ones aside, has an entry naming how it
  pages — a `cursor` entry its cursor tags, any other shape a reason — in the
  spine's `SPINE_FIND_PAGING`, inherited, or the consumer's own; no two finds
  share a tag, and no own entry is stale. A list named otherwise (a
  `_history`) is declared by hand: one with no entry passes. The spine runs it
  over its own specs (`fuz_cell_actions/tests/find_paging_census.rs`).
- A dev-dependency of the other spine crates, those it depends on included, and
  of consumer servers, and a normal dependency of `testing_spine_stub`
  (`fuz_audit` walks runtime edges only, so the dev cycles are allowed).

## Package engine and npm bridge

### `fuz_package`

The package engine behind `fuzi`: it consumes an `InstallPlan` — the
format-agnostic seam a lockfile reader produces — and does everything
downstream: the up-to-date check → fetch into the CAS under
`~/.fuz/cache/npm/` → extract via `fuz_archive` into a staging tree → place
sibling links, link `.bin` → write the install-state marker → completeness
check → atomic swap. No spine, fuzd, or signing deps, and no HTTP client: it
fetches through its `TarballSource` trait. Linked by `fuzi` (and, later,
`fuzp`). `fuz`/`fuzd` must not depend on it **(audited)**, nor it on `reqwest`
or `url` **(audited)**.

- **No code path runs package code** (no lifecycle scripts, no compilation); a
  seccomp no-exec filter is deferred (./deferred_security.md).
- The plan, the CAS (`<algo>-<hex>/package.tgz`), and the fetch key on a
  bare `fuz_crypto::ContentHash`, and every check hashes with the key's own
  algorithm; which digests a lock may name is the reader's rule. The plan's
  vocabulary — `InstallPath`, `LinkTarget`, `BinCommand` / `BinTarget` and
  the `bin` parse (`parse_bin_map`, and `parse_bin_pair` for one pair, its
  caller picking the duplicate rule), `Omit`, the platform tokens — is the
  engine's; a foreign lockfile's entry shapes are its reader's.
- **The lock** (`lock`): the generic schema of a tool's own lock (the
  envelope, `name@version` keys, `source`, the dependency maps, `slots`,
  the platform axes, `bin`), with an ecosystem's fields behind a `LockArm`
  (fuzi's is `fuz_npm`'s `NpmLock`). The writer is deterministic: sorted
  keys, a fixed layout, empty fields left out, invisible and bidi
  characters written as `\uXXXX` (`lock_escapes`, the `fuz_sys`
  unprintable set less C0, which JSON escapes already). The reader takes
  the version key first, refuses unknown keys, duplicate keys at any depth,
  merge-conflict markers and a BOM, and every refusal is a `LockReadError`
  naming the path it stopped at. `derive_graph` reads the graph back
  without the source — each edge from the entry's declared spec and its
  `slots` — and holds it to `check_invariants` plus the lock's own rules
  (a slot per edge to a name with several instances, matching exactly one,
  no stray slots, a required peer bound to one instance), then, when it
  breaks none of those, to `placement_refusals` (a hand edit can encode a
  graph the resolver refuses; each refusal is a line, in the arm's text,
  `LockArm::placement_text`); its violations are data (`GraphDrift`),
  separate from schema refusals. `check_stale` compares
  the lock's root with the project's manifest and allowances (never the
  cooldown). `prefer_lock` makes a lock the resolver's preference: every
  instance kept with the lock's manifest, and each edge to a name with
  several instances routed to the slot the lock gave it
  (`ResolveInput::routes`).
- The `node_modules` key gate (`validate_nm_key`) is the engine's: a reader
  runs it on every entry it places, and the staging entry points again on every
  plan key; a refusal is a `KeyRefusal` the reader maps into its own type.
  A link target is never written to.
- **The install-state marker** (`install_state`):
  `node_modules/.fuzi-state.json`, written into the staging tree so it is
  published with the tree it describes. A match makes the install a no-op
  (`up_to_date`); the caller names the foreign installers' markers whose
  presence voids the match. Contents and rules: ./fuzi.md § Up to date.
- The dry run (`dry_run_report_with`) writes nothing but gives the real run's
  verdict on the cache: it re-hashes every cached tarball, serially, so a warm
  dry run can take longer than the install. Online a corrupt entry is
  would-fetch and listed in `healed`; offline it is `offline_cache_corrupt`
  (65).
- An extraction error names its package: a security-class `ArchiveError` is a
  bad package (exit 65 — the bytes matched the lockfile), the rest I/O (74).
- A staging tree another process cut into (a concurrent `fuzi clean` sweeps
  live `.fuzi-installing-*` trees too) is refused at publish when it is missing
  a placed package directory, shipped `package.json`, link, `.bin` link, or
  the install-state marker, and a write that fails `NotFound` because its
  directory went is read the same way — `staging_incomplete`, exit 75,
  `node_modules` unchanged. It is a cheap
  check, not an exclusion: a sweep landing between it and the publish rename
  still gets through, and files within a package are not checked, so a sweep
  that stops part-way can publish a package missing files; the planned
  project-level install lock is the real exclusion.
- `node_modules` is replaced by renames, so one that can't be renamed is
  refused (exit 73): a mount point (`node_modules_mount_point` — the device
  check, or the move-aside's `EBUSY`), or a directory the filesystem won't
  rename in place (`node_modules_not_renameable` — the move-aside's `EXDEV`,
  e.g. an overlayfs lower layer).
- Fetch failures split transient / permanent / I/O, which `fuzi` maps to
  sysexits; a rejected certificate and a source that can't be built abort the
  phase. A source's build failure is its own type (`TarballSource::InitError`),
  carried through untouched as `InstallError::SourceInit` for the reader to
  classify. `LazySource` builds the source at the first download, so a
  cache-satisfied install never builds one.
- **The resolver** (`resolve`, not yet wired to a verb): the core
  (`resolve`, whose rustdoc carries the rules) over two traits a bridge
  implements: `VersionScheme` (versions, ranges, lines, and policy slots; a
  line's order is its versions' order) and `MetadataSource` (a name's
  versions with the promoted one and per-version deprecated and unusable
  marks (`Unusable`: no integrity, or the artifact refused), one version's
  parsed manifest, a per-candidate release age against the cooldown's
  cutoff, the trust check on a new selection, and the check of a locked
  version's manifest against the content hash the lock holds for it;
  RPITIT, not object-safe, with its own `Error` like `TarballSource`). A
  locked version (`LockedManifest`) carries its manifest (kept with no
  source call), only its content hash (the source's manifest held to it; a
  mismatch ends the run whatever later rounds select), or neither (the
  source's manifest verified like a new selection's). The lock's word counts
  only for a version kept from it: a fresh pick of the same version reads
  the source's manifest and is verified. One version per package unless
  the policy allows slots (`Policy::new` returns every allowance with fewer
  than two slots, overlapping slots, or an unreadable slot as data).
  Settles by rounds over the changed names, each reading the state as of
  the round's start; refusals and source errors count only for what the
  settled graph reaches; metadata reads run concurrently and apply in name
  order, so the output is independent of their timing. A name whose locked
  version still satisfies is never listed. An optional peer's edge keeps
  nothing alive: the settled graph drops an instance only optional peers
  reach. A settled graph no `node_modules` tree placement builds holds is
  refused (`placement_refusals`, below) before the new instances are
  verified. Refusals and notes are data with
  no `Display`, the bridge's to render; one refused run carries the
  whole paste-ready allowance block. `check_invariants` holds a settled graph
  to its input without the source: one edge per declared dependency (by
  class and name) carrying the declared spec, and none undeclared; each
  target in the graph and satisfying the declared range; non-optional edges
  present; each absence's reason consistent with the graph (never required
  only with no instance, unsatisfied only naming every instance and none
  satisfying, dropped only on an optional dependency and for a reason its
  spec gives); two or more instances only under an allowance, each in its
  own slot; everything reachable. It doesn't check that the selection is
  the one the candidate order picks.
  Ecosystem-neutral, and pure but for the source: `now` is an input.
- **Placement** (`place`, not yet wired to a verb): a settled graph laid
  out as a `node_modules` tree (`PlacedTree`, a list of `PlacedCopy`, each
  an `InstallPath` holding an `InstanceId`), as npm lays one out so Node's
  walk up the directories finds each edge's target. `place` never fails;
  its rustdoc carries the rules (root slots, nesting, the prune).
  `check_placement` is the bar, independent of the placer and stated in
  paths: from every dependent, Node's walk reaches exactly each present
  edge's target, a peer is never its requirer's own child, no
  unsatisfied optional peer's requirer reaches any copy of the name, every
  instance is placed, every copy is reached from the root by some path
  with no optional peer's edge on it (as npm's flags walk it, a dropped
  optional dependency that resolves to a copy counts; npm calls a copy
  only optional peers keep extraneous, and `npm ci` leaves it out), and
  no path holds two instances; its violations are data
  (`PlacementViolation`).
  `placement_refusals` is the resolver's last step on a settled graph,
  before verification: the shapes no tree holds, read from the graph (an
  unsatisfied optional peer's name in its requirer's reach,
  `OptionalPeerExposed`; two instances the top of `node_modules` must hold,
  `TopSlotConflict`), then `NoLayout` for a graph whose placed tree fails
  the check (none may exist, or one placement's rules don't build),
  naming the unsatisfied optional peers it involves and any optional peer
  bound to a copy only optional peers keep. Each carries what its text
  names: whether an exposure's `via` is a dependency or a peer of the
  requirer, and for a holder at the top through peers, the `package.json`
  dependency it hangs from; each `TopHolder` also lists what brings its
  line in. None adds to the allowance block. `copy_flags`
  gives each copy npm's dependency-reason flags (`CopyFlags`: dev,
  optional, devOptional, peer, extraneous) by npm's walk over every edge
  that resolves to a copy, and `CopyFlags::omitted_under` is the one omit
  predicate. `host_plan`
  lowers a tree to an `InstallPlan` for a host under `omit`: an off-host
  required copy refuses, an off-host optional one is skipped with every
  copy only it keeps, and the ecosystem supplies each copy's tarball
  (`Artifact`) through a closure. Bundled children are not placed yet.
- **Vendored manifests** (`read_vendored_manifests`,
  `read_cached_vendored_manifests`): the `package.json` of every folder
  under a package tarball's `node_modules/` (nested and scoped ones, never a
  dot folder), the folders npm's loader reads as the package's bundle, read
  through `safe_read` with the npm extraction limits and a total cap
  (`MAX_VENDORED_MANIFESTS`). The cached form reads a CAS tarball through
  the integrity tee: a digest that doesn't match is `CacheTampered`, never
  a parse error.
- The `test_fixtures` feature exposes `test_support` (the engine's test
  fixtures, the resolver's toy version scheme and `FixtureRegistry` among
  them, and placement's two-sided check: `place_checked` holds a tree the
  check refuses to an exhaustive search, `search_tree`, which must find
  none within placement's rules, and names the graph's shape
  (`Unplaceable`); `confirm_placement_refusals` holds the resolver's
  placement refusals to the same search); only `fuz_npm`'s
  `[dev-dependencies]` enable it.
- Errors are `PackageError`; the reader's error wraps it and delegates its exit
  code and `kind`. Prints nothing; payload strings stay raw in the structs and
  are escaped in every human rendering.

### `fuz_npm`

The npm bridge behind `fuzi`: `package-lock.json` read (digested) → classify
(with the resolved-URL policy) → plan (`build_plan`, with the drift guard),
then `install` wires the engine's checks, the up-to-date check, the fetch phase
over `NpmTarballSource` (HTTPS, redirects refused), and materialization.
`prune` and `verify` live here while they read the lockfile's raw entries.
Depends on `fuz_package`, never the reverse; sole consumer `fuzi`. `fuz`/`fuzd`
must not depend on it **(audited)**, nor the planned `fuzp` **(audited, inert
until `fuzp` exists)**.

- **npm's lock schema is here**: `Integrity` (the multi-token `integrity`
  field read down to its one sha512; sha1-only, malformed, and two different
  sha512s refuse), the classified `RegistryEntry` / `LinkEntry`, npm's
  dependency-reason flags (`DepFlags`) and `retained`, which reads them
  through the engine's omit predicate (`CopyFlags::omitted_under`), and
  `parse_bins` (npm's bare-string `bin` with its
  unscoped-name default, the object form through the engine's
  `parse_bin_map`). `build_plan` lowers them to the engine's types,
  keyed on the sha512's `ContentHash`.
- Only sibling `link: true` entries (depth 1, `resolved` exactly `../<dir>`)
  are linked; other link shapes are refused. Every placed key passes the
  engine's `validate_nm_key`.
- A lock whose copies of one version carry different sha512 integrities
  contradicts itself: `build_plan` refuses it (`lock_integrity_conflict`,
  65) before classifying, so an install and a dry run stop before any
  fetch, and `verify` refuses too. `lock_copies` is the one rule for which
  copies count, shared with the resolver's preference: every registry copy
  with a `resolved` the policy accepts (or none) and a sha512 integrity,
  whether or not the plan places it (off-host optional, omitted dev, a bin
  it refuses).
- `verify` is structural (presence, version, links, bins).
- The up-to-date check runs after the drift guard and the link-target and
  `node_modules` checks, before any cache, client, or staging; `force` skips
  it. npm's `node_modules/.package-lock.json` voids a match.
- `package-lock.json` and `package.json` are opened non-blocking and must be
  regular files (a symlink is followed, as npm does); each read is capped at
  `fuz_sys::limits::MAX_BUFFERED_SIZE` and a file over it is refused (`io`,
  74), never truncated. `verify`'s per-package `package.json` read is the same
  but no-follow.
- **The registry metadata client** (`registry`, not yet wired to a verb; the
  resolver's npm source is its caller): `PackageName` (npm's grammar for
  existing packages, checked before any URL or path is built), the
  `Packument` model (unknown fields ignored — a third party's wire format —
  and what fuzi relies on checked at load), the `MetadataCache` under
  `~/.fuz/cache/npm-meta/<registry-host>/` (one header line + the decoded
  body, blake3-checked on read; no lock, no eviction), and the
  `PackumentSource` trait with `OnlineMetadata` (ETag revalidation, npm's
  `Accept` strings, gzip asked for and decoded by hand under a decoded-size
  cap), `OfflineMetadata`, and `FixtureMetadata`. `MetadataSession` holds a
  run's memo and the refetch-once rule. The registry base is held to the
  same policy as a lockfile's `resolved` when it is built, and a
  packument's `dist.tarball` is readable only through
  `VersionMeta::checked_tarball`, which applies that policy.
- **Registry signatures** (`verify_registry_signatures`): ECDSA P-256 over
  `<name>@<version>:<integrity>`, checked with graviola against npm's keys,
  which **ship in fuzi** (`NPM_REGISTRY_KEYS`; a test recomputes each keyid).
  A version passes when a known key's signature verifies and no known key's
  fails (unknown keys' are ignored); a retired key refuses a version
  published at or after its end (checked only when the full document's
  unsigned `time` is at hand). Every graviola call is gated on its CPU check
  (`unsupported_cpu`, 78), since graviola aborts otherwise.
- **npm's version and range semantics** (`semver`, not yet wired to a verb;
  the resolver's npm side is its caller): `NpmVersion` (node-semver's `SemVer`:
  build metadata outside `Eq`/`Ord`, numbers at most 2^53−1; `line()` is the
  caret line, a prerelease taking its base's), `NpmRange` (node-semver's
  `Range`: `as_str` equals `new Range(r).range` and is its equality,
  `Display` is the range as written less surrounding whitespace, `test`
  applies its prerelease rule, `max_satisfying` takes the first of equal
  versions), and
  `NpmSpec::classify` (npm-package-arg's registry-spec reading: version,
  range, tag, or not a registry spec). The parse is node-semver's own regex
  pipeline over its own patterns, run by a small backtracking matcher with
  JS's matching rules. The grammar is strict; `RangeError`'s named
  differences (`is_npm_difference`) are refusals on grounds npm does not
  apply. npm accepts loose-only input (it reads every spec loosely) and a
  prerelease number above 2^53−1 (as a lossy float); it reads an empty
  `||` alternative (as `*`), non-ASCII input it trims or partly drops (JS
  whitespace, a comparator its loose parse can't read), or a range over
  `MAX_RANGE_LENGTH` (256 bytes), on its other merits. A major, minor, or
  patch above 2^53−1 (incl. a desugared upper bound), and other non-ASCII,
  npm refuses too. Its
  `Display` texts are reason fragments for a caller's message. `NpmSemver`
  is the three as the resolver's `VersionScheme`: a policy slot in line
  form (`3`, `0.30`) is a line, a full version spelled as npm prints it an
  exact version, and `0.0.p` the line. Packument
  version keys parse through `NpmVersion` and must be spelled canonically. Held to npm by the
  `semver_diff` test over a table generated from npm's bundled semver
  (`scripts/semver-diff/README.md`), regenerated in CI.
- **The resolver's npm side** (`resolve`, not yet wired to a verb):
  `NpmMetadata`, the `MetadataSource` over a `MetadataSession` (versions from
  the abbreviated document; a manifest read in arborist's load order, one
  edge per name, `peerDependenciesMeta` marking optional peers, dev
  dependencies ignored, bundled names left out and recorded in `NpmExtra`
  as npm's normalized `bundleDependencies` array (declared order, `true`
  the dependencies' keys in the document's order, `DependencySpecs`),
  `bin` normalized as npm normalizes a manifest it picks (`registry_bins`:
  `./bin/x.js` is `bin/x.js`, so the lock, the projection and the `.bin`
  link agree; a `package-lock.json` entry's `bin` is kept as written, as
  npm keeps it);
  `libc` from the version's own document, read only for a version with `os`
  or `cpu` and held to the abbreviated document's integrity, or from the
  full document's entry when the registry refuses the version's own; the
  cooldown's ages from `modified` when that predates the cutoff, else from
  the full document's `time`, a version it lacks having an unknown age;
  registry signatures checked on new selections and on locked versions the
  lock leaves unanchored),
  the root manifest reader (`overrides`, `workspaces`, and npm 12's
  `packageExtensions` and `patchedDependencies` refuse as
  `unmodeled_field`, as does a root `.npm-extension.mjs` or
  `.npm-extension.cjs`; a JSON error lists the fields in `fields` and the
  files in `files`, present only when there are any, `unmodeled_json`; a
  leading byte order mark is skipped), the
  `"fuz"` block (`allow_versions`, `cooldown.days`, `cooldown.exempt`;
  every unknown key and bad value is `policy_invalid`, one line each), the
  preference read from `package-lock.json`'s registry
  entries (an entry with `integrity` and no `resolved` anchors the pin by
  its integrity, and a registry manifest with another one is
  `lock_integrity_differs`, which ends the run; copies of one version that
  disagree on integrity refuse the lock as `lock_integrity_conflict`, before
  anything is selected), and `Unresolvable` (kind `unresolvable`), which
  renders each refusal and the one combined allowance block (the placement
  refusals, `optional_peer_exposed`, `top_slot_conflict` and `no_layout`,
  name the requirer, the copy and its holder, and suggest no allowance).
  Its exit is 75 when every refusal is a cooldown that waiting fixes, else
  65.
  `resolve_project` is the entry point; `read_resolve_input` and
  `resolve_input` split it for a caller with its own source, as the
  `resolve` example does: the resolution gate's fuzi side
  (`scripts/fuzi-resolve-gate/README.md`), never shipped. Its
  `--write-lock` writes a `fuzi.lock` and checks it reads back to the same
  bytes and graph, and `--write-package-lock` its `package-lock.json`
  projection, which the lock's derived graph must project to again;
  `--prefer-fuzi-lock` resolves with one as the preference. Every run
  places its graph and holds the tree to `check_placement`; `--place`
  prints the tree and a host's plan
  (`graph_plan`: the engine's `host_plan` with each copy's tarball from its
  `NpmExtra`, and a package that bundles dependencies refused, as a lock's
  bundled entry is). Before the lock is written, `read_bundles` reads each
  bundling package's children from its tarball (`bundle_unread`: a fresh
  pick; one kept from `fuzi.lock` carries them), fetched through the fetch
  phase and its cache, offline from the cache alone. It keeps what npm's
  second run keeps: the folders reached through Node's walk inside the
  bundle from the package's own edges to its bundled names (never a dev
  one) and then the kept children's, optional peers aside. A read that
  keeps none is still read (`bundled: {}` in `fuzi.lock`). It refuses, as
  `bundle_unmodeled` (65, every problem as `problems`), a bundled name the
  tarball lacks, a child dependency the bundle doesn't carry (npm's first
  lock leaves it missing and its next run installs it outside the bundle),
  a carried copy of a dependency the package doesn't bundle, and a child
  manifest fuzi doesn't model (nested bundling, `directories.bin`,
  `acceptDependencies`, `workspaces`, a loose version).
- **`fuzi.lock`** (`NpmLock`, not yet wired to a verb): npm's arm of the
  engine's lock. Its entry fields are `resolved` (held to the resolved-URL
  policy), `integrity` (one canonical sha512 through `Integrity`; a lone
  sha256 or blake3 refuses), `has_install_script`, `engines`, `deprecated`,
  `peer_dependencies_meta` (as the registry wrote it, kept when JS reads it
  as truthy and not empty), and `bundle_dependencies` (in declared order)
  with `bundled` (each child under a `node_modules/` key, its `license`
  and `funding` raw; absent until the tarball is read, `{}` when the read
  keeps none); the root adds
  `peer_dependencies_meta`.
  `write_fuzi_lock` writes one from a resolution and the project's
  manifest, `prefer_fuzi_lock` makes one the resolver's preference (every
  instance `Held`), and a read refusal is `FuziError::FuziLock` (kind
  `lockfile`, 65). `NpmExtra` carries what the lock writes beyond the
  graph: the declared maps, `deprecated` (`Deprecation`: a message or a
  bare flag), `engines`, the raw `peerDependenciesMeta`, the platform axes
  as declared (`libc` keeping a `null` element, written raw as npm writes
  it), and bundled children; a version kept from `package-lock.json`
  carries the entry's `engines` and `libc` too, so it writes what a fresh
  pick would.
- **The `package-lock.json` projection** (`project_package_lock`, not yet
  wired to a verb): the v3 lock npm writes for a settled graph's placed
  tree, from the graph and the root `package.json` alone, so a `fuzi.lock`
  decides it (`record_package_lock` keeps its blake3 in the lock's
  `projections`). npm's serialization (`json-stringify-nice` order:
  scalars before objects, npm's preferred keys, then ICU `en` collation,
  which `locale_compare_en` hand-implements over ASCII and the
  `collate_diff` test holds to node's, `scripts/collate-diff/README.md`;
  `JSON.stringify`'s escapes and JS number text; indent and line ending
  read from `package.json` as npm reads them), the root entry as npm
  normalizes `package.json`, and an entry per placed copy, every
  platform's (`resolved`, `integrity`, `copy_flags`' flags, the platform
  axes, `bin`, `engines`, `deprecated`, `hasInstallScript`, the maps as
  declared; no `license` or `funding`). A bundling copy writes
  `bundleDependencies` and an entry per child under it, as npm writes a
  package loaded from a tarball: `inBundle`, flags by npm's walk inside the
  bundle (`bundled_flags`), `license` (an object's `type`) and `funding` (a
  string as `{url}`), no `resolved` or `integrity`. A bundling package whose
  children were never read refuses (`bundled_unsupported`), a copy placed
  inside a bundle's `node_modules/` is `bundle_unmodeled`, and a root that
  bundles or takes its `bin` from `directories.bin` refuses
  (`unmodeled_field`). Its rustdoc carries the rules.
- The metadata cache reads an entry's header first: the request is
  conditional on its `ETag`, and the body is read and checked only after a
  `304` or offline, so a `200` replaces a corrupt body without reading it;
  a `304` counts only for an entry still carrying the `ETag` sent. A
  version's own document is cached beside the package's, immutable (no
  `ETag`), and only once it matches the package document's integrity.
  Cache I/O and parsing run on the blocking pool.
- The `test_fixtures` feature exposes `FixtureMetadata` (the in-memory
  packument and version-document source) to a dependent's tests; only a
  `[dev-dependencies]` edge may enable it, and none does yet.
- **One HTTPS client** (`registry_http`): metadata and tarballs share a
  lazily built client and the status classes (no redirects, timeouts, the
  TLS verdicts); a tarball request still sends no `Accept-Encoding`.
- `FuziError` holds the reader's own failures (usage, missing input, lockfile,
  drift, refusals, the HTTPS client's build failures, verify, the registry
  metadata kinds, the resolver's refusals and the project's policy and
  unmodeled fields) and wraps `PackageError` transparently, so the exit codes
  and `kind`s are one table. A packument fetch failure takes the tarball
  fetch's kinds (`fetch`, `fetch_permanent`, `tls_certificate`). Prints
  nothing.

## Spine cross-crate rules

### WebSocket close codes

Wire twins of fuz_app's (`fuz_realtime::ws_close_codes`):

| Code | Const | When |
| --- | --- | --- |
| 1001 | `WS_CLOSE_GOING_AWAY` | server shutdown, or a registration it closed or preceded |
| 1009 | `WS_CLOSE_MESSAGE_TOO_BIG` | inbound message over the cap |
| 1011 | `WS_CLOSE_INTERNAL_ERROR` | the admission re-check itself failed (fail closed), or a live connection was removed from the registry without a close (`WS_CLOSE_CONNECTION_UNREGISTERED_REASON`) |
| 4001 | `WS_CLOSE_SESSION_REVOKED` | credential revoked or expired (`WS_CLOSE_CREDENTIAL_EXPIRED_REASON`), or the acting actor deleted during the upgrade |
| 4003 | `WS_CLOSE_SERVER_HEARTBEAT_TIMEOUT` | client silent past the receive timeout |
| 4004 | `WS_CLOSE_CONNECTION_LIMIT` | superseded by the per-account cap (its credential is still good) |
| 4005 | `WS_CLOSE_OUTBOUND_OVERFLOW` | outbound queue over its byte budget |
| 4006 | `WS_CLOSE_PERMISSION_REVOKED` | a role the connection's endpoint required was revoked |

### Revocation

- In-transaction revocation handlers close sockets on the post-commit queue
  (`queue_connection_close`), never before the commit — a client rechecking on a
  4001 can't find the revoked row still there. An in-transaction revocation
  audit row queues its own close there too, on the closer
  `register_revocation_guard` bound; it is a role revoke's only queued close.
  Duplicates (same closer, equal target) are queued once.
- A commit step that fails — the `COMMIT` refused, or its answer lost
  (`DbError::CommitFailed`) — may have landed the revocation, so the queued
  closes run then too, with the consumer's own revocations
  (`PostCommitEffects::push_revocation`: a room eviction after a removal),
  and only they: broadcasts and listener fan-out stay dropped. A handler
  error, a refused audit row, or a failed `commit_checked` probe (the `COMMIT`
  never sent) revokes nothing. A close or eviction queued as a raw effect
  rather than through `queue_connection_close` or `push_revocation` is not
  covered.
- REST `/logout` and `/password` write their audit row in the revocation's
  transaction and close inline once it commits, then drain the row's listeners
  (the revocation guard repeats the close). A rollback — a refused audit row
  included — closes nothing; a failed commit step closes before the 500, as
  `/login` does for the sessions its cap evicted. The closer must reach SSE: a stream never
  rechecks its credential. `/logout` closes only the session it ends (its
  row names it, `metadata.session_id`, and declares `RevocationScope::Session`)
  — the account's other sessions and tokens stay valid; `/password` closes
  the account.
- A request dropped once its commit has started finishes rather than being
  cancelled, so a committed revocation always closes: `fuz_db::commit_checked`
  marks the `CommitWatch` in scope, and the owners of the drop — the serve
  loop for every HTTP request (`/password`, `/logout`, `/login`'s eviction
  close, an RPC dispatch), the WebSocket loop for every dispatch — wrap each
  in `BackgroundWrites::finish_past_commit`, which hands a request dropped
  past that mark to the tracker to finish (the shutdown drain waits for it),
  everything after its first commit included. One dropped before its first
  commit rolls back. The TS twin never cancels a request, so both finish
  there; served outside `serve_with_shutdown` or with no serve duties,
  nothing wraps the request. The mark is seen only by `commit_checked` on the
  request's own task: a commit in a task the request spawns is not marked
  (keep the post-commit tail on the request's task, as the bootstrap does),
  and a pooled client's autocommit writes never are. Work running after a
  commit within a request is tracked work once handed off, and a
  `BackgroundWrites::drain` called inside the tracker's own work returns at
  once — there is no barrier there.
- The revocation guard (WS and SSE alike) dispatches on
  `AuditEventType::revocation_scope` and fires only on a written audit row. A
  global `role_grant_revoke` closes the account's connections gated on the role
  (WS with 4006) — through the close the emitter queues for the row, and again
  from the listener.
- Cap evictions (`/login` past the session cap, `account_token_create` past the
  token cap) write no revoking audit row, so the login handler and
  `create_capped_api_token` close the evicted credential's connections
  themselves, after the commit.
- Expiry: every WS and SSE connection closes at its credential's deadline in
  the process holding it; the session sweep closes each session it deletes
  again, for the connections the sweeping process holds. Expired API-token rows
  are not swept.

### WS upgrade admission

`fuz_actions::admit_upgrade` (public, for a consumer's own upgrade handler)
runs after the gates origin → 401 → token scope → acting actor (on every
endpoint, `?acting=` through `require_acting_actor`) → `required_roles` (the
resolved actor's active global grants, counted only while the actor and its
account are active, so an actor soft-deleted mid-upgrade is refused). Any
method but `GET` / `HEAD` on the path is the stack's 405 ahead of all of
these; a query holding an escape that doesn't decode is 400
`invalid_query_params` after the scope gate; a `GET` the gates admit that
asks for no upgrade is the path's unrouted 404
(`fuz_actions::server::unmatched_route_response`). Then:

1. register pending;
2. re-read the credential, the acting actor, and the roles;
3. admit, where the per-account cap evicts.

A revocation either preceded registration (the re-read sees it) or followed it
(and found the pending entry), so the socket is refused before any loop runs:
4001 for the credential or the acting actor, 4006 for a role, 1011 when the
re-read failed, 1001 when shutdown closed or preceded registration. A deleted
acting actor is caught by the re-read alone, since its delete closes no
connection. A refused request never closes another socket. Per-message dispatch
re-authorizes the actor, not the session or token, so admission is where a
revoked credential is caught.

### Non-RPC gate pipeline

The audit stream, `fuz_db_admin`, and `fuz_fact_serving`'s bare route run one
pipeline: origin → params (`RouteParams`) → query (strict, `read_query_pairs`)
→ credential (session-only by default) → `?acting=` → role, read from the
**resolved actor's** global grants. `fuz_db_admin` and the bare route take the
last two together through `require_acting_role`; the audit stream resolves
through `require_acting_actor` and reads the role with its actor and account
still active.

## Error rendering

How errors reach the user:

- **Untrusted text** — text from outside the program (a storage key from an
  unsigned pointer, a manifest field read before its signature is checked, a
  response body, a remote command's stderr, a parser's message) is escaped where
  it is rendered, in the `Display` of the type that holds it
  (`fuz_sys::text::escape_untrusted` / `quoted`, over `truncate`). The struct
  keeps the value as given. A wrapper embeds an inner message as is; one needing
  a whole message on one bounded line uses `escape_message`, which leaves
  existing escapes alone. `fuz_crypto` (no workspace deps) renders its
  canonical-JSON error's string as bounded ASCII.
- **Source chains** — `fuz`, `fuzd`, `fuzf`, `xtask`, and the spine servers
  print the chain on their `error:` line via `format_error_chain` (`xtask` and a
  server's `main` through `report_failure`, a server with `StartupError`'s hint
  and exit code): each cause `: `-joined, skipping one the text so far already
  ends with, each cut to a bounded length and escaped. A cause that must not be
  printed — a URL that can carry a credential, text its own message shows
  bounded — stays out of `source()`.
- **Hints** — `.hint()` exists only where some binary renders it (`fuz`, `fuzf`,
  `fuzd`, the `cargo xtask` commands, the spine servers' `StartupError`). It
  returns `Option<&'static str>` on a leaf whose hints are constants
  (`&'static str` where every variant has one) and `Option<Cow<'static, str>>`
  once one interpolates; the first aggregator lifts a leaf's with
  `.map(Cow::Borrowed)`, and the print site passes `e.hint().as_deref()`.
  `fuz_package`'s `FetchError::is_permanent` drives retry classification.
- **Classification** — `is_security_violation` (`ArchiveError` →
  `TarballError` → `ReleaseError`, plus the release log and co-signature
  errors) stays complete at every wrapper level, even an uncalled one, so a
  future caller never inherits an incomplete fail-closed classification.
  `is_unconfirmed` (`ReleaseLogError` → `ReleaseError`) forwards the release
  log check's soft failure the same way; `fuz` maps it to exit 75.
  `is_unusable_home` (`FuzHomeError` → `ArtifactError`, `ClientError`,
  `DaemonError`, `KeyFileError`, `ReleaseError`) marks a fuz home that cannot
  be used as configured; `fuz`, `fuzd`, and `xtask` map it to exit 2 on every
  path, checked before `is_security_violation` (a world-writable home is
  both). Each of the three stays complete at every wrapper level.
