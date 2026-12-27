//! `fuz_testing` — test-only fixtures for the fuz spine.
//!
//! **NEVER link this crate from a production binary.** Types here
//! deliberately weaken security-critical parameters (e.g. argon2 cost)
//! for fast cross-process integration test feedback. The crate lives
//! separately from `fuz_auth` (not behind a feature flag) so Cargo's
//! workspace feature unification can't accidentally route the
//! weakened forms into a production build graph — no production binary
//! crate lists `fuz_testing` under `[dependencies]`, so no symbol here is
//! reachable from one. A `[dev-dependencies]` entry (the Postgres suites of
//! the spine crates and of consumer servers) reaches test targets only.
//! `cargo xtask check-release` refuses a runtime edge to this crate from any
//! crate that isn't `testing_`-prefixed or `dev_only`.
//!
//! A `testing_*` server binary may link it, and must never ship: `fuzf`
//! refuses to publish a tool release naming a `testing_*` binary
//! (`fuz_release::is_test_binary_name`). One running anyway says so: the
//! hasher warns when it is built ([`TestingArgon2idHasher::new`]) and
//! [`testing_server_start`] prints a line whatever the log filter.
//!
//! Naming doesn't enumerate the test-only surface — the crate boundary does.
//! The swap-in fixtures and option structs carry a `Testing` prefix
//! (`TestingArgon2idHasher`, `TestingDbOptions`, `TestingResetOptions`), the
//! `_testing_*` action specs come from `create_testing_*_action_spec`
//! factories, and the rest — the seeding and credential helpers, the
//! daemon-token producer, the reset callback aliases — mostly take ordinary
//! names.
//!
//! The API is the crate root, one path per item: the modules are private, and
//! each public item is named at the root (`fuz_testing::seed_account_actor`).
//! What it holds:
//!
//! - **Databases** — [`fresh_test_db`] / [`TestingDbOptions::open`], a pglet
//!   fork per test or a PostgreSQL database of its own; [`budgeted_pool`] and
//!   [`unreachable_pool`] for checkout faults; the schema guards
//!   ([`assert_column_projections`], [`assert_expected_schema_fixture`],
//!   [`assert_expected_schema_fragment`], [`assert_schema_description`],
//!   [`migration_created_tables`], [`assert_migration_sql_hashes`]).
//! - **Fixtures** — the seeding ([`seed_account_actor`], [`seed_actor`],
//!   [`grant_role`], [`refuse_audit_rows`]), one statement on a checkout of its
//!   own ([`query_scalar`], [`execute_sql`]), the credential mints
//!   ([`mint_session_cookie`], [`mint_api_token`],
//!   [`resolve_test_credential`]), and [`TestDir`], a temp directory removed on
//!   drop.
//! - **Races** — [`TestingTableLock`], the lock-wait observers
//!   ([`until_lock_waiters`], [`until_blocked_by`]), the [`in_tx!`] and
//!   [`race!`] macros, which commit as the dispatcher does
//!   ([`commit_as_dispatcher`]), and a `COMMIT` held open
//!   ([`slow_commit_sql`], [`until_commit_sleeps`]).
//! - **Doubles and the dispatcher harness** — [`RecordingConnectionCloser`],
//!   [`InertActionPeer`], [`MemoryBootstrapTokenStore`],
//!   [`dispatch_options`], [`perform_as`], [`perform_call`],
//!   [`assert_rpc_ok`], [`assert_rpc_err`], [`assert_invalid_input_params`].
//! - **Logs** — [`LogCapture`], the `tracing` events a test triggers on its
//!   thread, each a [`CapturedEvent`] (level, target, message, fields,
//!   the spans around it).
//! - **Servers** — a `testing_*` binary's wiring ([`testing_spine_run_options`],
//!   [`testing_standard_specs`], [`testing_action_manifest_factory`], the
//!   `_testing_*` specs, and its `main`'s [`testing_server_start`]), any server
//!   binary's command line ([`assert_server_argv`], and
//!   [`assert_strict_server_argv`] for the toolkit's own) and its refusals to
//!   start ([`refused_server_start`]), a server's own boot in a test
//!   ([`testing_server_vars`], [`testing_boot_options`]), and an in-process
//!   router test's core ([`test_app_backend`], [`inert_app_backend`], and
//!   [`census_app_backend`], the one-client core the pool census and id seeding
//!   run on) with its request and response ([`rpc_request`],
//!   [`response_json`], [`response_text`]), or the router on a loopback socket
//!   ([`serve_router`]).
//! - **The request-reads census** —
//!   [`assert_clippy_configs_disallow_lenient_readers`] and its siblings.
//! - **The rate census** — [`assert_rate_limit_census`].
//! - **The pool census** — [`assert_pool_census`].
//! - **The id-access census** — [`assert_id_access_census`].
//! - **The find-paging census** — [`assert_find_paging_census`].
//! - **The id seeding runner** — [`assert_id_seeding`].
//!
//! ## Lock waits
//!
//! A race test holds a lock in one transaction, starts the call under test,
//! and needs to know the call has reached the lock before it changes anything
//! else. A sleep followed by `!is_finished()` passes for a call that never
//! reached the lock but was merely slow; these waits pass only once the
//! server reports the wait.
//!
//! Two scopes, for the two shapes the suites take:
//!
//! - **This database** ([`until_lock_waiters`], [`until_lock_waiters_or`]):
//!   every session of the test's database waiting on a lock. Each test has a
//!   database of its own, so the count is the test's own sessions; a wait for
//!   `n` waiters observes a chain (a call waiting on the holder, a second
//!   waiting on the first).
//! - **One holder** ([`blocked_by`], [`until_blocked_by`],
//!   [`until_blocked_by_or`]): sessions blocked by the backend `holder_pid`
//!   names ([`backend_pid`] reads it off the holding transaction), so another
//!   session's wait can't pass for the one under test.
//!
//! The `_or` forms also end when the caller's `finished` returns `true` — the
//! call under test finished without waiting — and report which happened, for
//! a case that holds in either order. Every wait is bounded by
//! [`LOCK_WAIT_DEADLINE`], a bound on a hang only, and panics naming what it
//! awaited. [`in_tx!`](crate::in_tx) and [`race!`](crate::race) are the
//! transaction kit the race suites build on these.
//!
//! ### PostgreSQL only
//!
//! pglet has neither view nor function these read: `pg_stat_activity` and
//! `pg_locks` are unknown relations (`42P01`), and `pg_blocking_pids` and
//! `pg_backend_pid` are unsupported functions (`0A000`), so a test that
//! observes a lock wait opens its database with
//! [`crate::TestEngine::Postgres`] and carries
//! `#[ignore = "postgres-only: observes a lock wait"]`. The same goes for a
//! commit held open: pglet has no triggers.
//!
//! ## The dispatcher harness
//!
//! [`dispatch_options`] builds the dispatcher's options over a registry with
//! inert side channels; [`perform_as`] mints and resolves a real credential
//! for an account ([`crate::resolve_test_credential`]) and dispatches one call
//! as it; [`perform_call`] dispatches an [`RpcCall`]: a credential the test
//! resolved itself, or none, and where the test is about them, the client's
//! address and its connection. [`assert_rpc_ok`], [`assert_rpc_err`], and
//! [`rpc_refusal`] read the result, and [`assert_invalid_input_params`] holds
//! an error to the fixed input-validation refusal. Below the dispatcher,
//! [`request_actor_context`], [`handler_context`], and
//! [`account_handler_context`] build what a handler receives, for a test that
//! calls a spine handler phase directly in a transaction it holds.
//!
//! Each call carries what an HTTP request does: request id `1`, a fresh
//! [`fuz_realtime::SignalToken`], no span, the HTTP no-op notify, and no
//! client IP or connection id unless its [`RpcCall`] names them. Without an
//! address every call spends one shared bucket of an IP-keyed limiter, so a
//! test of a per-IP budget names two.
//!
//! ## The request-reads census
//!
//! A handler reads its query and its path params only through `fuz_http`'s
//! strict readers — `fuz_http::read_query_pairs` over axum's `RawQuery`, and
//! `fuz_http::RouteParams` — never a lenient extractor that leaves an escape
//! that doesn't decode as text or writes U+FFFD for it. Twin of the query and
//! path-param half of `fuz_app`'s `request_reads_census.test.ts` (its header
//! half has no Rust twin here).
//!
//! The enforcement is clippy's `disallowed-types` / `disallowed-methods` in a
//! workspace's `clippy.toml` (`-D warnings` makes a hit an error), each entry
//! one of the lenient readers the census names. Clippy resolves the paths, so an aliased or
//! grouped import is caught. These checks hold that enforcement in place, each
//! over a workspace root (the directory holding its `Cargo.toml` and
//! `crates/`):
//!
//!  - **the config** ([`assert_clippy_configs_disallow_lenient_readers`]): the
//!    root `clippy.toml` and every one under `crates/` or a crate directory, by
//!    either name (a nearer one replaces the root file rather than merging with
//!    it), lists each lenient reader with its canonical reason, spelled exactly
//!    — a misspelled path is only a clippy warning (`does not refer to a
//!    reachable type`) that `-D warnings` does not promote, and a dropped entry
//!    turns the census off with clippy green;
//!  - **suppressions** ([`assert_suppressions_listed`]): every `.rs` file under
//!    `crates/` that names the disallow lints, a clippy group holding them, or
//!    `warnings` in an `allow`/`expect` is one the workspace's [`Suppression`]
//!    list names, with its count of sites and its reason;
//!  - **`[lints]` tables** ([`assert_no_lints_table_allows_disallows`]): no
//!    `Cargo.toml` `[lints]` table, root or crate, allows them.
//!
//! A workspace runs the three through [`request_reads_census!`](macro@crate::request_reads_census), which lists
//! the invoking file's own suppression sites through `file!()`.
//!
//! What stays in each workspace's own test crate is **resolution**: positive
//! controls that use each disallowed item under an `#[expect]`, so a path that
//! stops resolving (an axum upgrade moving it) leaves the expectation
//! unfulfilled — an error under `-D warnings`. A control proves resolution
//! only under the clippy config of the workspace it compiles in, and only as
//! that crate's own code: an expectation written inside another crate's macro
//! that is never fulfilled goes unreported, so the controls can't live here,
//! not even in the macro. Their `#[expect]`s are the census file's
//! `control_sites`.
//!
//! What it cannot see:
//!
//!  - a hand-split query or path — `RawQuery`, `Uri::query()`, `OriginalUri`
//!    or `Uri::path()` read and decoded by hand outside the strict readers;
//!  - a lenient reader no entry names (another crate's query decoder), and a
//!    suppression from outside the source (`-A` flags, `CLIPPY_CONF_DIR`);
//!  - a `lints` key written under `[workspace]` or at a manifest's root rather
//!    than under a `[lints…]` header;
//!  - a lint written as its own sub-table (`[lints.clippy.all]` with
//!    `level = "allow"` under it) or a header spelled with spaces
//!    (`[ lints ]`);
//!  - a `"` in a trailing comment inside a multi-line `allow(…)` list, which
//!    unbalances the string scan;
//!  - a workspace member outside `crates/<name>/`, which is neither scanned
//!    nor config-checked;
//!  - a workspace that doesn't run it — each workspace opts in with its
//!    own census test, as the spine does.
//!
//! ## The rate census
//!
//! [`assert_rate_limit_census`] (over [`check_rate_limit_census`]) holds a
//! spec set to the rule that every spec that is side-effecting or callable
//! without an account (any account axis but `Required`), and not a
//! [`RATE_LIMIT_CENSUS_SKIPPED_PREFIX`] backdoor, declares a rate class, or
//! appears with a non-empty reason in [`SPINE_RATE_LIMIT_EXEMPTIONS`] or the
//! caller's own `(method, reason)` table. A stale exemption fails too (a
//! consumer entry whose method is unmounted or needs none, an inherited one
//! whose mounted method needs none), as does a consumer entry repeating an
//! inherited one, and a failure lists every offense. The spine runs it over
//! its own spec set; `fuz_app`'s cross suites run the same rule over a
//! consumer's live action manifest, and this is the helper for a consumer with
//! no TS cross suite.
//!
//! ## The pool census
//!
//! [`assert_pool_census`] (over [`check_pool_census`]) dispatches every spec
//! of a server, one at a time, on a pool of one client with an
//! [`InertActionPeer`], and holds each to answering within a few seconds. A
//! handler that checks a second client out of the pool it captured while the
//! dispatcher holds the first waits there for the whole checkout timeout, and
//! in production a few such calls at once take every client; one that holds a
//! captured client while it awaits its caller parks that client for as long as
//! the caller stays silent. On a pool of one either shows as a call that
//! hangs. The fix is to query through the context's own database handle
//! (`ctx.db`).
//!
//! The census builds the specs itself, from the caller's factory over the
//! census backend, since a handler only waits on itself when the pool it
//! captured is the dispatcher's. The backend is [`test_app_backend`] over a
//! migrated database with [`TestAppBackendOptions::pool_max_size`] at one;
//! [`PoolCensusOptions`] carries the exemptions (the rate census's rules, plus
//! staleness once a method answers), the params for a method whose handler
//! only reaches the database past its input checks, and the methods the census
//! can't call past those checks. A call answering `invalid_params` never
//! reached its handler's work, so it fails as unexercised unless that table
//! names it, and a call that panics fails. The spine's own exemptions and
//! [`SPINE_POOL_CENSUS_INPUTS`] are inherited, and the
//! [`RATE_LIMIT_CENSUS_SKIPPED_PREFIX`] backdoors are skipped. Rust only: the
//! TS spine's pool takes no size, and its test databases already serialize
//! every query.
//!
//! What it cannot see: the census covers each handler only up to its first
//! answer. The inputs use ids that name nothing, so an id-keyed handler
//! answers from its first lookup, and the database work that would follow a
//! lookup that finds a row never runs. Nor does it see a handler that answers
//! some other error before it queries (a not-found or forbidden ahead of the
//! lookup the params were meant to reach); a client taken outside an action
//! (a REST route's own checkout); or a handler holding a pool other than the backend's — on an unreachable
//! pool its checkout fails fast and the call answers, and on a separate live
//! pool it gets a client and answers, so neither looks like a wait.
//!
//! ## The id-access census
//!
//! [`assert_id_access_census`] (over [`check_id_access_census`]) checks the
//! id-access declarations each spec carries (`ActionSpec::id_access`, the
//! `fuz_auth::IdAccess` kind per id field, reported as the
//! `_testing_action_manifest` `id_access` column). It refuses a field declared
//! twice in one spec; a path outside the grammar (keys joined by `.`, each
//! `[A-Za-z_][A-Za-z0-9_]*`, then `[]` after an array and `{}` after a record,
//! once per level); `admin:role` on a method that isn't admin-gated
//! (admin-gated: at least one role, every one `admin` or `keeper`, since gates
//! are any-of), and `admin:field` on one that is; and a `bound` field bound to
//! itself, to a field the spec doesn't declare, or to another `bound` field.
//! Lines sort by `{method}.{path}` in byte order, the `_testing_` backdoors
//! are skipped, and a failure lists every offense.
//!
//! It takes no exemption or override table: a Rust spec carries no input
//! schema, so the census can't find an id field the spec leaves undeclared.
//! `fuz_app`'s twin census walks the TS input schemas for that, with the
//! consumer's exemptions and overrides, and emits the shared lines (the
//! `admin` and `bound` rules) word for word; the manifest parity tests hold
//! the two spines' columns equal. What it cannot see: whether a handler
//! runs the check its declaration claims.
//!
//! ## The find-paging census
//!
//! [`assert_find_paging_census`] (over [`check_find_paging_census`]) holds
//! every find method a backend mounts (a name ending in `_find`, the
//! `_testing_` backdoors skipped) to a paging table naming its shape
//! ([`FindPagingShape`]): `cursor`, the keyset page shape of
//! `fuz_db::find_page` that a growing find converts to; `offset` and
//! `unbounded`, to convert; `capped`, to convert unless a narrower query
//! reaches the rest; `natural_key`, a keyset on the find's own monotonic key
//! carried as a plain input; or `bounded` by construction. Every shape but
//! `cursor` gives its reason, and a `cursor` entry names its cursor tags, no
//! tag shared by two finds. A consumer passes its own entries and inherits
//! [`SPINE_FIND_PAGING`], loosely (an inherited entry its server doesn't mount
//! is not stale), and an own entry repeating an inherited one is refused. It
//! reads method names only: a list named otherwise, such as a `_history`, is
//! declared by hand, and escapes until someone does. It can't see whether a
//! `cursor` entry's verb answers the page shape. `fuz_app`'s twin runs the same
//! rule over the same table, word for word.
//!
//! ## The id seeding runner
//!
//! [`assert_id_seeding`] (over [`check_id_seeding`]) checks what the id-access
//! census can't: that a handler runs the check its declaration claims. Per
//! spec with a masked field, a seeder ([`IdSeeder`]) builds two worlds, through
//! the public verbs where it can, and the runner calls as one world's owner with
//! the other world's id, then a nil id: the two answers must be equal, and the owner's
//! own call must answer otherwise. It runs on the pool census's backend, every
//! call held to the census's offenses, so a handler that misuses the pool past
//! its first lookup fails here too. [`SPINE_ID_SEEDERS`] is inherited; the
//! coverage lines it shares with `fuz_app`'s twin match word for word (the TS
//! twin's name-detected nil line has no Rust input schema to run on). The
//! module doc of `id_seeding` has the rules.

use fuz_auth::{AuthSpec, CredentialGate, CredentialType};

/// Shared `auth` axis for every `_testing_*` action: keeper-only via the
/// daemon-token credential, no acting actor.
///
/// This is the only authority check on the backdoor surface (these actions run
/// direct DB writes the production wire never exposes), so every `_testing_*`
/// action spec references this one const rather than re-declaring it. Mirrors
/// `fuz_app`'s TS `TESTING_ACTION_AUTH`.
pub const TESTING_ACTION_AUTH: AuthSpec =
    AuthSpec::account_grain(CredentialGate::Only(&[CredentialType::DaemonToken]));

mod column_guard;
mod credentials;
mod daemon_token;
mod dispatch;
mod doubles;
mod find_paging_census;
mod fresh_db;
mod http_exchange;
mod id_access_census;
mod id_seeding;
mod lock_wait;
mod log_capture;
mod migration_sql_hashes;
mod migration_tables;
mod password_argon2;
mod pool_census;
mod rate_limit_census;
mod rate_limit_gates;
mod request_reads_census;
mod schema_description;
mod schema_fixture;
mod seed;
mod served_router;
mod server_argv;
mod sql;
mod table_lock;
mod test_dir;
mod testing_action_manifest;
mod testing_credential_read;
mod testing_db_invariants;
mod testing_drain;
mod testing_flood_notifications;
mod testing_gate;
mod testing_migration_tracker;
mod testing_mint_session;
mod testing_origin_check;
mod testing_presence;
mod testing_put_fact;
mod testing_reset;
mod testing_rooms;
mod testing_schema_snapshot;
mod testing_server;
mod testing_shorten_credential_expiry;

pub use column_guard::{assert_column_projections, projection_tables};
pub use credentials::{
    TESTING_ALLOWED_ORIGIN, TESTING_DAEMON_TOKEN, daemon_token_state, mint_api_token,
    mint_session_cookie, narrowed_scope, resolve_test_credential, testing_auth_gate,
    testing_keyring,
};
pub use daemon_token::init_daemon_token;
pub use dispatch::{
    RpcCall, RpcResult, account_handler_context, assert_invalid_input_params, assert_rpc_err,
    assert_rpc_ok, dispatch_options, handler_context, perform_as, perform_call,
    request_actor_context, rpc_refusal,
};
pub use doubles::{
    InertActionPeer, MemoryBootstrapTokenStore, RecordingConnectionCloser,
    UNREACHABLE_DATABASE_URL, unreachable_pool,
};
pub use find_paging_census::{
    FindPagingEntry, FindPagingShape, SPINE_FIND_PAGING, assert_find_paging_census,
    check_find_paging_census, check_find_paging_census_inheriting,
};
pub use fresh_db::{
    FUZ_TEST_POSTGRES_URL, TestDb, TestEngine, TestingDbOptions, budgeted_pool, fresh_test_db,
};
pub use http_exchange::{response_json, response_text, rpc_request};
pub use id_access_census::{assert_id_access_census, check_id_access_census};
pub use id_seeding::{
    IdSeededWorld, IdSeeder, IdSeedingAccount, IdSeedingContext, IdSeedingOptions, IdWorldSeeder,
    SPINE_ID_SEEDERS, assert_id_seeding, check_id_seeding,
};
pub use lock_wait::{
    LOCK_WAIT_DEADLINE, backend_pid, blocked_by, commit_as_dispatcher, slow_commit_sql,
    until_blocked_by, until_blocked_by_or, until_commit_sleeps, until_lock_waiters,
    until_lock_waiters_or,
};
pub use log_capture::{CapturedEvent, CapturedSpan, LogCapture};
pub use migration_sql_hashes::assert_migration_sql_hashes;
pub use migration_tables::migration_created_tables;
pub use password_argon2::{TESTING_DUMMY_HASH, TestingArgon2idHasher};
pub use pool_census::{
    PoolCensusOptions, SPINE_POOL_CENSUS_INPUTS, assert_pool_census, check_pool_census,
};
pub use rate_limit_census::{
    RATE_LIMIT_CENSUS_SKIPPED_PREFIX, SPINE_RATE_LIMIT_EXEMPTIONS, assert_rate_limit_census,
    check_rate_limit_census,
};
pub use rate_limit_gates::{
    ActionRateLimitGate, action_rate_limit_cap_from_var, action_rate_limit_gate_from_vars,
    login_rate_limiter_mode_from_vars,
};
pub use request_reads_census::{
    Suppression, assert_clippy_configs_disallow_lenient_readers,
    assert_no_lints_table_allows_disallows, assert_suppressions_listed, request_reads_census_file,
    request_reads_census_workspace_root,
};
pub use schema_description::{UPDATE_SCHEMA_DESCRIPTION, assert_schema_description};
pub use schema_fixture::{
    UPDATE_SCHEMA_READY, assert_expected_schema_fixture, assert_expected_schema_fragment,
};
pub use seed::{
    grant_role, grant_scoped_role, refuse_audit_rows, seed_account_actor, seed_actor,
    seed_extra_actor,
};
pub use served_router::{ServedRouter, serve_router};
pub use server_argv::{
    ServerArgv, assert_server_argv, assert_strict_server_argv, refused_server_start,
};
pub use sql::{execute_sql, query_scalar};
pub use table_lock::TestingTableLock;
pub use test_dir::TestDir;
pub use testing_flood_notifications::{
    TESTING_FLOOD_NOTIFICATION_METHOD, create_testing_flood_notifications_action_spec,
};
pub use testing_gate::{TestingGate, create_testing_gate_action_spec, split_testing_gate_key};
pub use testing_migration_tracker::create_testing_migration_tracker_action_spec;
pub use testing_mint_session::create_testing_mint_session_action_spec;
pub use testing_presence::create_testing_presence_action_specs;
pub use testing_put_fact::create_testing_put_fact_action_spec;
pub use testing_reset::{
    BoxFutureResetResult, ResetStateFn, TestingResetOptions, create_testing_reset_action_spec,
};
pub use testing_rooms::create_testing_room_action_specs;
pub use testing_schema_snapshot::create_testing_schema_snapshot_action_spec;
pub use testing_server::{
    TESTING_STANDARD_BACKDOOR_METHODS, TestAppBackendOptions, census_app_backend,
    inert_app_backend, require_daemon_token, require_daemon_token_from_env, test_app_backend,
    testing_action_manifest_factory, testing_backend_options, testing_boot_options,
    testing_server_start, testing_server_vars, testing_spine_run_options, testing_standard_specs,
    truncate_reset_state,
};

#[cfg(test)]
mod auth_gate_tests {
    //! Pins that **every** `_testing_*` backdoor spec carries the
    //! daemon-token gate (`TESTING_ACTION_AUTH`) — the Rust twin of
    //! `fuz_app`'s
    //! `src/test/testing/cross_backend/testing_reset_actions.auth.test.ts`.
    //! Each constructor passes the shared const today; a future edit handing
    //! one a different `AuthSpec` (e.g. dropping the daemon-token credential
    //! gate or admitting an actor) fails loud here. The cross-backend suite
    //! (`describe_testing_backdoor_cross_tests`) fires the backdoors a backend
    //! declares with the refused credentials; this reads every spec's `auth`
    //! with no server.

    use std::sync::Arc;

    use fuz_auth::{AuthAxis, CredentialGate, CredentialType, DaemonTokenState, Keyring};
    use parking_lot::RwLock;

    use super::testing_action_manifest::create_testing_action_manifest_action_spec;
    use super::testing_credential_read::create_testing_credential_read_action_spec;
    use super::testing_db_invariants::create_testing_db_invariants_action_spec;
    use super::testing_drain::create_testing_drain_effects_action_spec;
    use super::testing_origin_check::create_testing_origin_check_action_spec;
    use super::testing_shorten_credential_expiry::create_testing_shorten_credential_expiry_action_spec;
    use super::{
        TESTING_ACTION_AUTH, TestingArgon2idHasher, TestingResetOptions,
        create_testing_flood_notifications_action_spec,
        create_testing_migration_tracker_action_spec, create_testing_mint_session_action_spec,
        create_testing_presence_action_specs, create_testing_put_fact_action_spec,
        create_testing_reset_action_spec, create_testing_room_action_specs,
        create_testing_schema_snapshot_action_spec,
    };

    /// Keyring needed to build the reset / mint specs; never exercised (the
    /// tests only read `.auth`).
    fn test_keyring() -> Arc<Keyring> {
        Arc::new(crate::testing_keyring())
    }

    fn daemon_token_state() -> Arc<RwLock<DaemonTokenState>> {
        // Never validated here — these tests read only `.auth` off the specs.
        super::daemon_token_state("", None)
    }

    /// Build every spec the way a test binary's registry does. The manifest
    /// action takes the assembled mount; an empty slice suffices here (the
    /// tests read only its `.method` / `.auth`, not the manifest it serves).
    fn all_testing_specs() -> Vec<fuz_actions::ActionSpec> {
        let mut specs = vec![
            create_testing_reset_action_spec(TestingResetOptions {
                password_hasher: Arc::new(TestingArgon2idHasher),
                keyring: test_keyring(),
                daemon_token_state: daemon_token_state(),
                session_cookie_name: "__Host-fuz_session",
                reset_state: None,
            }),
            create_testing_drain_effects_action_spec(Arc::default()),
            create_testing_mint_session_action_spec(test_keyring(), "__Host-fuz_session"),
            create_testing_put_fact_action_spec(),
            create_testing_schema_snapshot_action_spec(),
            create_testing_migration_tracker_action_spec(),
            create_testing_db_invariants_action_spec(),
            create_testing_flood_notifications_action_spec(),
            create_testing_origin_check_action_spec(),
            create_testing_credential_read_action_spec(test_keyring(), "__Host-fuz_session"),
            create_testing_shorten_credential_expiry_action_spec(),
            create_testing_action_manifest_action_spec(&[]),
        ];
        specs.extend(create_testing_room_action_specs(Arc::new(
            fuz_realtime::RoomRegistry::new(
                Arc::new(fuz_realtime::ConnectionRegistry::new()),
                fuz_realtime::RoomRegistryOptions::default(),
            ),
        )));
        specs.extend(create_testing_presence_action_specs(
            Arc::new(fuz_realtime::PresenceRegistry::new(
                Arc::new(fuz_realtime::ConnectionRegistry::new()),
                fuz_realtime::PresenceRegistryOptions::default(),
            )),
            Arc::default(),
        ));
        specs.push(super::create_testing_gate_action_spec(Arc::new(
            super::TestingGate::new(),
        )));
        specs
    }

    #[test]
    fn testing_action_auth_is_daemon_token_only() {
        // The single shared fence: keeper-only via daemon token, no acting
        // actor, no role axis. Mirrors fuz_app's TS `TESTING_ACTION_AUTH`.
        assert_eq!(TESTING_ACTION_AUTH.account, AuthAxis::Required);
        assert_eq!(TESTING_ACTION_AUTH.actor, AuthAxis::None);
        assert_eq!(TESTING_ACTION_AUTH.roles, None);
        assert_eq!(
            TESTING_ACTION_AUTH.credentials,
            CredentialGate::Only(&[CredentialType::DaemonToken]),
        );
    }

    #[test]
    fn every_testing_spec_carries_the_daemon_token_gate() {
        let specs = all_testing_specs();
        assert_eq!(specs.len(), 17, "every _testing_* spec must be covered");
        for spec in &specs {
            assert!(
                spec.method.starts_with("_testing_"),
                "{}: method must carry the reserved _testing_ backdoor prefix",
                spec.method,
            );
            assert_eq!(
                spec.auth, TESTING_ACTION_AUTH,
                "{}: auth must be the daemon-token gate (TESTING_ACTION_AUTH)",
                spec.method,
            );
        }
    }

    /// The parameterless introspection reads declare a void input, as their
    /// TS twins' `s.void` inputs do, and the whole set still compiles: the
    /// daemon-token gate resolves no actor, so `VoidInputWithActor` holds off.
    #[test]
    fn parameterless_reads_declare_a_void_input() {
        let specs = all_testing_specs();
        for method in [
            "_testing_migration_tracker",
            "_testing_db_invariants",
            "_testing_action_manifest",
        ] {
            let spec = specs
                .iter()
                .find(|s| s.method == method)
                .unwrap_or_else(|| panic!("{method} is built"));
            assert_eq!(spec.input, fuz_http::InputShape::Void, "{method}");
        }
        fuz_actions::ActionRegistry::compile(specs)
            .unwrap_or_else(|e| panic!("every _testing_* spec compiles: {e}"));
    }
}
