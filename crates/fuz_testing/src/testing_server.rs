//! What a `testing_*` server binary wires into the spine server toolkit.
//!
//! For `fuz_actions::server`: the test backend options (the test hasher,
//! limiters off) and the run options over them, the
//! daemon-token credential it can't run without, and the harness's backdoors
//! — `_testing_reset`, `_testing_drain_effects` and `_testing_db_invariants`
//! with the domain truncate the reset runs, the conformance backdoors beside
//! them ([`testing_standard_specs`]), and `_testing_action_manifest` last
//! ([`testing_action_manifest_factory`]).
//!
//! A consumer's binary is then its own choices over the kit:
//!
//! ```ignore
//! let extra: ExtraActionSpecsFactory = Box::new(move |_app, backend| {
//!     let mut specs = fuz_testing::testing_standard_specs(
//!         backend,
//!         Some(fuz_testing::truncate_reset_state(&[CELL, OWN].concat())),
//!     )?;
//!     specs.push(my_own_testing_spec()); // what only this server mounts
//!     Ok(specs)
//! });
//! let (daemon_token_state, _dir) =
//!     fuz_testing::testing_server_start(NAME, invocation, &migrations, TOKEN_DIR_ENV).await?;
//! run_app(RunAppOptions {
//!     spine: fuz_testing::testing_spine_run_options(daemon_token_state, TESTING_DEFAULT_ADDR),
//!     extra_action_specs_factory: Some(extra),
//!     final_action_specs_factory: Some(fuz_testing::testing_action_manifest_factory()),
//! })
//! ```

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use fuz_actions::server::{
    AppBackend, AppBackendSpec, ServerInvocation, SpineBackendOptions, SpineRunOptions,
    StartupError, build_app_backend_with_pool_size,
};
use fuz_actions::{ActionSpec, FinalActionSpecsFactory};
use fuz_auth::SharedDaemonTokenState;

use crate::testing_action_manifest::create_testing_action_manifest_action_spec;
use crate::testing_credential_read::create_testing_credential_read_action_spec;
use crate::testing_db_invariants::create_testing_db_invariants_action_spec;
use crate::testing_drain::create_testing_drain_effects_action_spec;
use crate::testing_origin_check::create_testing_origin_check_action_spec;
use crate::testing_reset::{ResetStateFn, TestingResetOptions, create_testing_reset_action_spec};
use crate::testing_shorten_credential_expiry::create_testing_shorten_credential_expiry_action_spec;

/// The backend options every `testing_*` server binary runs with.
///
/// - [`crate::TestingArgon2idHasher`], fast argon2 (it announces itself);
/// - every spine limiter built through
///   [`fuz_auth::RateLimiterMode::DisabledForTesting`] — the cross-backend
///   suites log in and sign up many times per process, past any per-IP
///   budget — with the once-per-process banner announcing the nulls;
/// - `daemon_token_state`, the keeper credential `_testing_reset`
///   authenticates with;
/// - `auth_cleanup`, the caller's, as in production: a consumer's test binary
///   runs its production server's schedule, and `testing_spine_stub`, held
///   to a TS test server that schedules none, runs `Off`.
///
/// A server that differs sets the field with struct-update syntax: a suite
/// that drives the limiters selects `rate_limiters` from its env gate, and a
/// server's own login bound is its own (`login_ip_rate_limit`).
#[must_use]
pub fn testing_backend_options(
    daemon_token_state: SharedDaemonTokenState,
    auth_cleanup: fuz_auth::AuthCleanupSchedule,
) -> SpineBackendOptions {
    SpineBackendOptions {
        rate_limiters: fuz_auth::RateLimiterMode::DisabledForTesting,
        daemon_token_state: Some(daemon_token_state),
        ..SpineBackendOptions::production(
            Arc::new(crate::TestingArgon2idHasher::new()),
            auth_cleanup,
        )
    }
}

/// The backend options a test boots a server's own router with, where
/// [`testing_backend_options`] is what a `testing_*` binary runs on.
///
/// [`crate::TestingArgon2idHasher`], no daemon token, and no auth cleanup, with
/// the limiters built through `rate_limiters`: `Enforced` as in production, for
/// a test a limiter's answer belongs in, and `DisabledForTesting` for one it
/// would get in the way of.
#[must_use]
pub fn testing_boot_options(rate_limiters: fuz_auth::RateLimiterMode) -> SpineBackendOptions {
    SpineBackendOptions {
        rate_limiters,
        ..SpineBackendOptions::production(
            Arc::new(crate::TestingArgon2idHasher::new()),
            fuz_auth::AuthCleanupSchedule::Off,
        )
    }
}

/// The environment a test boots a server from, for its `from_vars`.
///
/// Over `database_url`: the key [`crate::testing_keyring`] signs with, so a
/// minted cookie resolves, [`crate::TESTING_ALLOWED_ORIGIN`] alone allowed, and
/// no trusted proxies, so the test's peer is the client. `None` is the boot-only
/// environment, with neither a database nor a cookie key.
///
/// A server with vars of its own, or a test of one of these, matches its own
/// names first and falls through to this:
///
/// ```ignore
/// let vars = testing_server_vars(Some(db.url()));
/// AppEnv::from_vars(&|k| match k {
///     "APP_FACTS_DIR" => Some(facts_dir.clone()),
///     _ => vars(k),
/// })
/// ```
pub fn testing_server_vars(database_url: Option<&str>) -> impl Fn(&str) -> Option<String> + use<> {
    let database_url = database_url.map(str::to_owned);
    move |name| match name {
        "DATABASE_URL" => database_url.clone(),
        "SECRET_FUZ_COOKIE_KEYS" => database_url
            .is_some()
            .then(crate::credentials::testing_cookie_key),
        "FUZ_ALLOWED_ORIGINS" => Some(crate::TESTING_ALLOWED_ORIGIN.to_owned()),
        "FUZ_TRUSTED_PROXIES" => Some(",".to_owned()),
        _ => None,
    }
}

/// The run options a `testing_*` binary serves with.
///
/// [`testing_backend_options`] on the production auth cleanup schedule
/// ([`fuz_auth::AuthCleanupSchedule::DEFAULT`]), at `default_addr` (a port
/// beside the production binary's, so both can run), with the spine's drain
/// timeout.
///
/// A consumer's test binary runs its production server's cleanup, so the
/// sweeps run beside the suites as they would in production. A binary that
/// differs sets the field with struct-update syntax (`backend:
/// SpineBackendOptions { rate_limiters, ..options.backend }`).
#[must_use]
pub fn testing_spine_run_options(
    daemon_token_state: SharedDaemonTokenState,
    default_addr: SocketAddr,
) -> SpineRunOptions {
    SpineRunOptions {
        backend: testing_backend_options(
            daemon_token_state,
            fuz_auth::AuthCleanupSchedule::DEFAULT,
        ),
        default_addr,
        drain_timeout: fuz_http::DEFAULT_DRAIN_TIMEOUT,
    }
}

/// Every method a `testing_*` binary built on the kit mounts:
/// [`testing_standard_specs`]' then [`testing_action_manifest_factory`]'s.
///
/// What a consumer's cross-backend config declares as its testing backdoors,
/// before any of its own. The twin of `fuz_app`'s
/// `RUST_STANDARD_TESTING_BACKDOOR_METHODS`, which a `fuz_app` test reads out
/// of this source and holds equal.
pub const TESTING_STANDARD_BACKDOOR_METHODS: &[&str] = &[
    "_testing_reset",
    "_testing_drain_effects",
    "_testing_db_invariants",
    "_testing_credential_read",
    "_testing_origin_check",
    "_testing_shorten_credential_expiry",
    "_testing_flood_notifications",
    "_testing_action_manifest",
];

/// The backdoors every `testing_*` server mounts.
///
/// First what `fuz_app`'s cross-process setups call around each test:
/// `_testing_reset` wipes the auth tables and seeds a fresh keeper as the
/// backend's daemon-token state, running `reset_state` (the server's domain
/// state — [`truncate_reset_state`] over its tables) on the same transaction;
/// `_testing_drain_effects` awaits the backend's detached writes
/// ([`AppBackend::background_writes`]);
/// `_testing_db_invariants` answers the rows breaking a database invariant,
/// which the setup checks after each test. Then the ones its conformance suites
/// drive — `_testing_credential_read` (over the backend's keyring and cookie
/// name), `_testing_origin_check`, `_testing_shorten_credential_expiry`, and
/// `_testing_flood_notifications`.
///
/// A server's own backdoors (`_testing_mint_session`, `_testing_put_fact`,
/// its domain seams) go after these; `_testing_action_manifest` comes last,
/// through [`testing_action_manifest_factory`].
///
/// # Errors
///
/// [`StartupError::Config`] (exit `2`) when `backend` was built without a
/// daemon-token state, so the reset has no keeper credential to authenticate.
pub fn testing_standard_specs(
    backend: &AppBackend,
    reset_state: Option<ResetStateFn>,
) -> Result<Vec<ActionSpec>, StartupError> {
    let daemon_token_state = backend.daemon_token_state.clone().ok_or_else(|| {
        StartupError::Config(
            "_testing_reset needs a daemon-token credential: the backend was built without one \
             (see `fuz_testing::testing_backend_options`)"
                .into(),
        )
    })?;
    Ok(vec![
        create_testing_reset_action_spec(TestingResetOptions {
            password_hasher: Arc::clone(&backend.password_hasher),
            keyring: Arc::clone(&backend.keyring),
            daemon_token_state,
            session_cookie_name: backend.session_cookie_name,
            reset_state,
        }),
        create_testing_drain_effects_action_spec(Arc::clone(backend.background_writes())),
        create_testing_db_invariants_action_spec(),
        create_testing_credential_read_action_spec(
            Arc::clone(&backend.keyring),
            backend.session_cookie_name,
        ),
        create_testing_origin_check_action_spec(),
        create_testing_shorten_credential_expiry_action_spec(),
        crate::create_testing_flood_notifications_action_spec(),
    ])
}

/// The final factory a `testing_*` binary passes `run_app`: it mounts
/// `_testing_action_manifest` over the assembled spec list, so the manifest
/// reports every method mounted before it, plus its own entry.
pub fn testing_action_manifest_factory() -> FinalActionSpecsFactory {
    Box::new(|mounted| vec![create_testing_action_manifest_action_spec(mounted)])
}

/// Mint the daemon-token credential under the dir `var` names — the channel
/// the binary's `_testing_reset` authenticates as keeper over, so a test
/// binary refuses to start without it.
///
/// # Errors
///
/// [`StartupError::Config`] (exit `2`) when `var` is unset or empty, its
/// value names no usable directory, or the credential can't be written under
/// it ([`require_daemon_token`]'s error, naming the directory).
pub async fn require_daemon_token_from_env(
    var: &str,
) -> Result<SharedDaemonTokenState, StartupError> {
    require_daemon_token(&daemon_token_dir_required(var)?).await
}

/// The directory `var` names for the daemon token, as
/// [`require_daemon_token_from_env`] refuses an unset or unusable one.
fn daemon_token_dir_required(var: &str) -> Result<PathBuf, StartupError> {
    match crate::daemon_token::daemon_token_dir_from_env(var) {
        Ok(Some(dir)) => Ok(dir),
        Ok(None) => Err(StartupError::Config(format!(
            "{var} is required (the daemon-token credential _testing_reset authenticates as \
             keeper with)"
        ))),
        // the value names no usable dir; the error names `var`
        Err(e) => Err(StartupError::Config(e.to_string())),
    }
}

/// Mint the daemon-token credential under `dir` (`{dir}/run/daemon_token`).
///
/// For a binary whose token directory is one it already resolved — its own
/// app directory, say — rather than a `*_DAEMON_TOKEN_DIR` var
/// ([`require_daemon_token_from_env`]).
///
/// # Errors
///
/// [`StartupError::Config`] (exit `2`) when the credential can't be written
/// under `dir`; the message names `dir`.
pub async fn require_daemon_token(dir: &Path) -> Result<SharedDaemonTokenState, StartupError> {
    crate::init_daemon_token(dir).await.map_err(|e| {
        StartupError::Config(format!(
            "daemon token init under {} failed: {e}",
            dir.display()
        ))
    })
}

/// What a `testing_*` server's `main` does between reading its command line
/// and calling its `run_app`.
///
/// For `db-status`, it prints the report over `migrations` and ends there. To
/// serve, it says on stderr that `name` is starting on the test hasher,
/// whatever the log filter, and mints the daemon token under the directory
/// `daemon_token_dir_env` names, as [`require_daemon_token_from_env`] does.
///
/// It answers the token's state, for [`testing_spine_run_options`], and that
/// directory, `~` expanded: the run's own, so a server that keeps other files
/// for the run puts them under it rather than read the variable again.
///
/// `name` is the binary's, as its usage prints it. `invocation` is what
/// `fuz_actions::server::server_invocation` answered; a `main` installs its log
/// subscriber before this and keeps the guard until it returns.
///
/// # Errors
///
/// The exit code when the process ends here, for `main` to return as is: the
/// report's, or `2`, its error printed, when the daemon token can't be minted.
pub async fn testing_server_start(
    name: &str,
    invocation: ServerInvocation,
    migrations: &[fuz_db::MigrationNamespace],
    daemon_token_dir_env: &str,
) -> Result<(SharedDaemonTokenState, PathBuf), ExitCode> {
    if invocation == ServerInvocation::DbStatus {
        return Err(fuz_db::status::run_db_status_cli(migrations).await);
    }
    eprintln!("{name} starting (test-mode argon2 active)");
    let report = |e: StartupError| fuz_sys::cli::report_failure(&e, e.hint(), e.exit_code());
    let dir = daemon_token_dir_required(daemon_token_dir_env).map_err(report)?;
    let state = require_daemon_token(&dir).await.map_err(report)?;
    Ok((state, dir))
}

/// A `_testing_reset` domain callback that empties `tables` in one
/// `TRUNCATE … RESTART IDENTITY CASCADE` on the reset transaction.
///
/// `tables` is the domain state a server's substrates hold: the spine's
/// consts (`fuz_cell::CELL_DROP_TABLES`, `fuz_fact::FACT_DROP_TABLES`) and the
/// server's own tables, joined with `[SPINE, OWN].concat()`. One statement
/// has no order, so CASCADE and FK edges need none; listing the spine's
/// first is only convention.
#[must_use]
pub fn truncate_reset_state(tables: &[&str]) -> ResetStateFn {
    let sql = format!("TRUNCATE {} RESTART IDENTITY CASCADE", tables.join(", "));
    Arc::new(move |db| {
        let sql = sql.clone();
        Box::pin(async move {
            db.execute(&sql, &[]).await.map_err(|e| {
                fuz_http::internal_error_with_source("_testing_reset domain truncate", &e)
            })?;
            Ok(())
        })
    })
}

/// What [`test_app_backend`] builds a spine core over — the inputs an
/// in-process router test varies, each defaulting to the inert core through
/// [`Self::inert`].
#[derive(Debug, Clone)]
pub struct TestAppBackendOptions<'a> {
    /// The origin allowlist the core's gates enforce.
    pub allowed_origins: fuz_http::AllowedOrigins,
    /// The database the core's lazy pool points at:
    /// [`crate::UNREACHABLE_DATABASE_URL`] for a test without one, a
    /// [`crate::TestDb::url`] for one with a database.
    pub database_url: &'a str,
    /// The spine limiters: disabled by default, enforced for a test of a
    /// limiter.
    pub rate_limiters: fuz_auth::RateLimiterMode,
    /// The bootstrap token file, for a test of the bootstrap surface; `None`
    /// mounts none.
    pub bootstrap_token_path: Option<PathBuf>,
    /// The pool's client cap: the spine's fixed size by default, one for the
    /// pool census ([`crate::check_pool_census`]). A test knob only: a server's
    /// pool size is fixed, not configured.
    pub pool_max_size: std::num::NonZeroUsize,
}

impl TestAppBackendOptions<'static> {
    /// The inert core over `allowed_origins`: the unreachable database, the
    /// limiters disabled, no bootstrap token, the spine's pool size.
    #[must_use]
    pub const fn inert(allowed_origins: fuz_http::AllowedOrigins) -> Self {
        Self {
            allowed_origins,
            database_url: crate::UNREACHABLE_DATABASE_URL,
            rate_limiters: fuz_auth::RateLimiterMode::DisabledForTesting,
            bootstrap_token_path: None,
            pool_max_size: fuz_db::DEFAULT_POOL_MAX_SIZE,
        }
    }
}

/// A spine core for an in-process router test, built without booting.
///
/// Built through the production `build_app_backend` over `spec` (its pool at
/// [`TestAppBackendOptions::pool_max_size`]), so the fields are the ones a
/// server boots with, on [`crate::TestingArgon2idHasher`],
/// no daemon token, no auth cleanup, no trusted proxy (the test peer is the
/// client), and a fixture cookie key. The pool is lazy: nothing connects until
/// a request checks a connection out, so over the unreachable database
/// anything that touches it fails, while a gate that refuses first (origin,
/// cap) answers as in production.
///
/// # Panics
///
/// When the core doesn't build (a spec the toolkit refuses).
#[expect(clippy::expect_used, reason = "a core that won't build is a test bug")]
#[must_use]
pub fn test_app_backend(spec: &AppBackendSpec, options: TestAppBackendOptions<'_>) -> AppBackend {
    let env = fuz_http::BaseServerEnv {
        database_url: Some(options.database_url.to_owned()),
        cookie_keys: Some(crate::credentials::testing_cookie_key()),
        host: None,
        port: None,
        allowed_origins: options.allowed_origins,
        allow_origin_wildcards: false,
        trusted_proxies: Vec::new(),
        bootstrap_token_path: options.bootstrap_token_path,
        db_checkout_timeout: fuz_db::DEFAULT_CHECKOUT_TIMEOUT,
        db_audit_checkout_timeout: fuz_db::DEFAULT_AUDIT_CHECKOUT_TIMEOUT,
    };
    build_app_backend_with_pool_size(
        &env,
        spec,
        &testing_boot_options(options.rate_limiters),
        options.pool_max_size,
    )
    .expect("a test core builds without connecting")
}

/// A spine core over inert handles, for a test without a database:
/// [`test_app_backend`] over [`TestAppBackendOptions::inert`], with
/// `allowed_origins` parsed as `FUZ_ALLOWED_ORIGINS` is.
///
/// For a test that composes a server's routers or reads its spec table.
///
/// # Panics
///
/// When `allowed_origins` doesn't parse.
#[expect(
    clippy::expect_used,
    reason = "a malformed test allowlist is a test bug"
)]
#[must_use]
pub fn inert_app_backend(spec: &AppBackendSpec, allowed_origins: &str) -> AppBackend {
    test_app_backend(
        spec,
        TestAppBackendOptions::inert(
            fuz_http::AllowedOrigins::parse(allowed_origins).expect("the test allowlist parses"),
        ),
    )
}

/// A spine core on a pool of one client over `db`.
///
/// The setup the pool census ([`crate::check_pool_census`]) and the
/// seeded-foreign runner ([`crate::assert_id_seeding`]) take: one client, so
/// a handler that waits on a second before its first answer is seen waiting.
///
/// # Panics
///
/// Never in practice: the allowlist is the fixed `http://localhost`.
#[expect(clippy::expect_used, reason = "the fixed test allowlist always parses")]
#[must_use]
pub fn census_app_backend(spec: &AppBackendSpec, db: &crate::TestDb) -> AppBackend {
    test_app_backend(
        spec,
        TestAppBackendOptions {
            database_url: db.url(),
            pool_max_size: std::num::NonZeroUsize::MIN,
            ..TestAppBackendOptions::inert(
                fuz_http::AllowedOrigins::parse("http://localhost")
                    .expect("the test allowlist parses"),
            )
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_server_booted_from_the_test_vars_resolves_a_minted_cookie() {
        let vars = testing_server_vars(Some("postgres://unused"));
        let key = vars("SECRET_FUZ_COOKIE_KEYS").expect("a cookie key");
        let server = fuz_auth::keyring::Keyring::new(&key).expect("a keyring");
        let signed = crate::testing_keyring().sign("session");
        assert_eq!(server.verify(&signed), Some(("session".to_owned(), 0)));
        assert_eq!(testing_server_vars(None)("SECRET_FUZ_COOKIE_KEYS"), None);
    }

    #[tokio::test]
    async fn an_unset_daemon_token_dir_refuses_to_start() {
        let error = require_daemon_token_from_env("FUZ_TESTING_UNSET_DAEMON_TOKEN_DIR_FOR_TEST")
            .await
            .expect_err("unset");
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .to_string()
                .contains("FUZ_TESTING_UNSET_DAEMON_TOKEN_DIR_FOR_TEST is required"),
            "{error}"
        );
    }

    /// The token dir's variable, which only the re-run of
    /// [`the_start_child`] has set.
    const START_CHILD_DIR_ENV: &str = "FUZ_TESTING_START_CHILD_DAEMON_TOKEN_DIR";

    /// Printed by the child once its assertions hold.
    const START_CHILD_PASSED: &str = "start-child: the dir is the token's";

    /// The answered directory is the one the token went under, `~` expanded.
    /// The variables are read from the environment, which a test can't set in
    /// its own process, so the parent re-runs this test binary with them set.
    #[test]
    fn the_start_answers_the_token_dir_it_resolved() {
        let home = crate::TestDir::new("testing_server_start");
        let output = std::process::Command::new(std::env::current_exe().expect("this binary"))
            .args([
                "--exact",
                "testing_server::tests::the_start_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("HOME", home.path())
            .env(START_CHILD_DIR_ENV, "~/tokens")
            .output()
            .expect("the child runs");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{stdout}\n{stderr}");
        assert!(stdout.contains(START_CHILD_PASSED), "{stdout}\n{stderr}");
        assert!(home.path().join("tokens/run/daemon_token").is_file());
    }

    /// The child half: a no-op outside the parent's re-run.
    #[tokio::test]
    async fn the_start_child() {
        if std::env::var_os(START_CHILD_DIR_ENV).is_none() {
            return;
        }
        let (state, dir) = testing_server_start(
            "testing_start_child",
            ServerInvocation::Start,
            &[],
            START_CHILD_DIR_ENV,
        )
        .await
        .expect("started");
        let home = std::env::var_os("HOME").map(PathBuf::from).expect("HOME");
        assert_eq!(dir, home.join("tokens"));
        assert_eq!(state.read().token_path, dir.join("run/daemon_token"));
        println!("{START_CHILD_PASSED}");
    }

    const TEST_SPEC: AppBackendSpec = AppBackendSpec {
        session_cookie_name: "__Host-testing_server_session",
        migration_namespaces: &[],
        expected_schema_json: None,
        audit_sse: None,
        browser_gates: fuz_actions::server::BrowserGateSpec::DEFAULT,
    };

    /// The kit mounts exactly [`TESTING_STANDARD_BACKDOOR_METHODS`], in its
    /// order, the manifest last — the list `fuz_app`'s twin is held to.
    #[test]
    fn the_standard_kit_mounts_the_standard_backdoors() {
        let mut backend = inert_app_backend(&TEST_SPEC, "http://localhost");
        backend.daemon_token_state =
            Some(crate::daemon_token_state(crate::TESTING_DAEMON_TOKEN, None));
        let mut specs = testing_standard_specs(&backend, None).expect("the standard specs");
        let manifest = testing_action_manifest_factory()(&specs);
        specs.extend(manifest);
        let methods: Vec<&str> = specs.iter().map(|spec| spec.method).collect();
        assert_eq!(methods, TESTING_STANDARD_BACKDOOR_METHODS);
    }

    /// `assemble_action_registry` hands an extra factory the server's own
    /// backend, so a backdoor acts on the instances the live routes read, and
    /// mounts what the factory returns beside the server's specs.
    #[test]
    fn the_extra_factory_gets_the_servers_backend() {
        let mut backend = inert_app_backend(&TEST_SPEC, "http://localhost");
        backend.daemon_token_state =
            Some(crate::daemon_token_state(crate::TESTING_DAEMON_TOKEN, None));
        let served = backend.clone();
        let extra: fuz_actions::ExtraActionSpecsFactory<()> = Box::new(move |_app, backend| {
            assert!(Arc::ptr_eq(&backend.realtime, &served.realtime));
            assert!(Arc::ptr_eq(&backend.keyring, &served.keyring));
            testing_standard_specs(backend, None)
        });
        let registry = fuz_actions::server::assemble_action_registry(
            fuz_actions::protocol_action_specs(),
            &backend,
            || Arc::new(()),
            Some(extra),
            Some(testing_action_manifest_factory()),
        )
        .expect("the registry compiles");
        for method in TESTING_STANDARD_BACKDOOR_METHODS
            .iter()
            .chain(&["heartbeat"])
        {
            assert!(registry.get(method).is_some(), "{method} is mounted");
        }
    }

    #[test]
    fn the_run_options_run_the_production_cleanup() {
        let addr = SocketAddr::from(([127, 0, 0, 1], 4999));
        let options = testing_spine_run_options(
            crate::daemon_token_state(crate::TESTING_DAEMON_TOKEN, None),
            addr,
        );
        assert_eq!(options.default_addr, addr);
        assert_eq!(options.drain_timeout, fuz_http::DEFAULT_DRAIN_TIMEOUT);
        assert_eq!(
            options.backend.auth_cleanup,
            fuz_auth::AuthCleanupSchedule::DEFAULT
        );
        assert!(options.backend.daemon_token_state.is_some());
    }

    #[tokio::test]
    async fn the_dir_daemon_token_names_its_dir_on_failure() {
        // a path under a regular file can't be created
        let file = tempfile::NamedTempFile::new().expect("a temp file");
        let dir = file.path().join("under_a_file");
        let error = require_daemon_token(&dir).await.expect_err("unwritable");
        assert_eq!(error.exit_code(), 2);
        assert!(
            error.to_string().contains(&dir.display().to_string()),
            "{error}"
        );
        let dir = tempfile::tempdir().expect("a temp dir");
        let state = require_daemon_token(dir.path()).await.expect("minted");
        assert_eq!(
            state.read().token_path,
            dir.path().join("run").join("daemon_token")
        );
    }

    /// A backend with no daemon-token state refuses the boot (exit `2`)
    /// rather than mounting a reset with no keeper credential.
    #[tokio::test]
    async fn the_reset_specs_refuse_a_backend_with_no_daemon_token() {
        // the inert backend mounts no daemon token
        let backend = inert_app_backend(&TEST_SPEC, "http://localhost");
        assert!(backend.daemon_token_state.is_none());
        let error = testing_standard_specs(&backend, None).expect_err("no daemon token");
        assert_eq!(error.exit_code(), 2);
        assert!(
            error
                .to_string()
                .contains("needs a daemon-token credential"),
            "{error}"
        );
    }
}
