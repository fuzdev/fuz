//! The pool census over the spine's own action specs (`common::spine_specs`):
//! every one answers on a pool of one client with a client that never
//! replies, so none waits on a second client while the dispatcher holds the
//! first, or holds a client while it awaits its caller. Each is called with
//! `fuz_testing::SPINE_POOL_CENSUS_INPUTS`, which carry it past its input
//! checks to its database work. Then planted offenders, each caught.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup"
)]

mod common;

use std::num::NonZeroUsize;
use std::sync::Arc;

use fuz_actions::ActionSpec;
use fuz_actions::server::{AppBackend, AppBackendSpec, BrowserGateSpec};
use fuz_auth::{AUTH_MIGRATIONS, AuthSpec, CredentialGate};
use fuz_cell::CELL_MIGRATIONS;
use fuz_db::Pool;
use fuz_fact::FACT_MIGRATIONS;
use fuz_http::InputShape;
use fuz_testing::{
    PoolCensusOptions, TestAppBackendOptions, TestDb, TestEngine, TestingDbOptions,
    assert_pool_census, check_pool_census, test_app_backend,
};
use serde_json::{Value, json};

const MIGRATIONS: &[fuz_db::MigrationNamespace] =
    &[AUTH_MIGRATIONS, CELL_MIGRATIONS, FACT_MIGRATIONS];

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_cell_pool_census",
    migrations: MIGRATIONS,
    setup_sql: None,
    engine: TestEngine::Any,
};

const SPEC: AppBackendSpec = AppBackendSpec {
    session_cookie_name: fuz_auth::SESSION_COOKIE_NAME,
    migration_namespaces: MIGRATIONS,
    expected_schema_json: None,
    audit_sse: None,
    browser_gates: BrowserGateSpec::DEFAULT,
};

/// A spine core on a pool of one client over `db`.
fn census_backend(db: &TestDb) -> AppBackend {
    test_app_backend(
        &SPEC,
        TestAppBackendOptions {
            database_url: db.url(),
            pool_max_size: NonZeroUsize::MIN,
            ..TestAppBackendOptions::inert(
                fuz_http::AllowedOrigins::parse("http://localhost").unwrap(),
            )
        },
    )
}

#[tokio::test]
async fn the_spine_passes_the_pool_census() {
    let db = DB.open().await;
    assert_pool_census(
        &census_backend(&db),
        |backend| {
            common::spine_specs(
                Arc::clone(&backend.audit_emitter),
                backend.connection_closer(),
                Arc::clone(&backend.realtime),
            )
        },
        &PoolCensusOptions::default(),
    )
    .await;
}

/// A read that queries through a second client of the pool it captured.
fn nested_read(method: &'static str, pool: &Pool) -> ActionSpec {
    let pool = pool.clone();
    ActionSpec::read_only(
        method,
        AuthSpec::public(),
        InputShape::Object,
        Arc::new(move |_params, _ctx| {
            let pool = pool.clone();
            Box::pin(async move {
                let _second = pool.get().await;
                Ok(Value::Null)
            })
        }),
    )
}

/// A no-db action that awaits its caller, holding a client of the pool it
/// captured when `hold`.
fn asking(method: &'static str, pool: &Pool, hold: bool) -> ActionSpec {
    let pool = pool.clone();
    ActionSpec::no_db(
        method,
        AuthSpec::authenticated(CredentialGate::Any),
        InputShape::Object,
        false,
        Arc::new(move |params, ctx| {
            let pool = pool.clone();
            Box::pin(async move {
                let _held = if hold { Some(pool.get().await) } else { None };
                let _ = ctx.request_client("ask", &params).await;
                Ok(Value::Null)
            })
        }),
    )
}

/// A read through the dispatcher's own client, `{"n": <int>}` its params.
fn ctx_read(method: &'static str) -> ActionSpec {
    ActionSpec::read_only(
        method,
        AuthSpec::authenticated(CredentialGate::Any),
        InputShape::Object,
        Arc::new(|params, ctx| {
            Box::pin(async move {
                let Some(n) = params.get("n").and_then(Value::as_i64) else {
                    return Err(fuz_http::invalid_params("n", None));
                };
                let row = ctx
                    .db
                    .query_opt("SELECT $1::int8", &[&n])
                    .await
                    .unwrap()
                    .unwrap();
                Ok(json!(row.get::<_, i64>(0)))
            })
        }),
    )
}

/// A no-db action that panics instead of answering.
#[expect(
    clippy::panic,
    reason = "the planted offender's panic is what the census must catch"
)]
fn panicking(method: &'static str) -> ActionSpec {
    ActionSpec::no_db(
        method,
        AuthSpec::public(),
        InputShape::Object,
        false,
        Arc::new(|_params, _ctx| Box::pin(async { panic!("planted panic") })),
    )
}

#[tokio::test]
async fn planted_offenders_fail_the_census_and_innocents_pass() {
    let db = DB.open().await;
    let backend = census_backend(&db);
    let inputs = [("ctx_read", json!({"n": 1}))];
    let problems = check_pool_census(
        &backend,
        |backend| {
            vec![
                nested_read("nested_read", &backend.pool),
                asking("held_ask", &backend.pool, true),
                asking("idle_ask", &backend.pool, false),
                panicking("panicking"),
                ctx_read("ctx_read"),
            ]
        },
        &PoolCensusOptions {
            exemptions: &[],
            inputs: &inputs,
            unexercised: &[],
        },
    )
    .await;
    assert_eq!(
        problems,
        [
            "second client: nested_read — waited on the pool while the dispatcher held its client",
            "held across peer: held_ask — the pool stayed empty while it awaited its client",
            "panicked: panicking — the call panicked instead of answering",
        ]
    );
}

/// An exemption admits its offender, and is stale once the method answers.
#[tokio::test]
async fn an_exemption_admits_an_offender_until_it_passes() {
    let db = DB.open().await;
    let backend = census_backend(&db);
    let problems = check_pool_census(
        &backend,
        |backend| {
            vec![
                nested_read("nested_read", &backend.pool),
                asking("idle_ask", &backend.pool, false),
            ]
        },
        &PoolCensusOptions {
            exemptions: &[("nested_read", "planted"), ("idle_ask", "planted")],
            inputs: &[],
            unexercised: &[],
        },
    )
    .await;
    assert_eq!(
        problems,
        ["stale exemption: idle_ask — it answered on a pool of one"]
    );
}

/// A no-db action that takes a client of the pool it captured and hands it to
/// a task that outlives the call.
fn keeping(method: &'static str, pool: &Pool) -> ActionSpec {
    let pool = pool.clone();
    ActionSpec::no_db(
        method,
        AuthSpec::public(),
        InputShape::Object,
        false,
        Arc::new(move |_params, _ctx| {
            let pool = pool.clone();
            Box::pin(async move {
                let client = pool.get().await.unwrap();
                tokio::spawn(async move {
                    let _kept = client;
                    std::future::pending::<()>().await;
                });
                Ok(Value::Null)
            })
        }),
    )
}

/// A call that ends with a client still out of the pool is reported, even
/// when exempted, and the census stops there: the offender after it goes
/// uncalled.
#[tokio::test]
async fn a_kept_client_fails_the_census_and_stops_it() {
    let db = DB.open().await;
    let backend = census_backend(&db);
    let problems = check_pool_census(
        &backend,
        |backend| {
            vec![
                keeping("keeping", &backend.pool),
                nested_read("nested_read", &backend.pool),
            ]
        },
        &PoolCensusOptions {
            exemptions: &[("keeping", "planted")],
            inputs: &[],
            unexercised: &[],
        },
    )
    .await;
    assert_eq!(
        problems,
        [
            "kept a client: keeping — the pool stayed empty after its call ended; the census stopped there"
        ]
    );
}

/// A planted spec answering `invalid_params` to `{}` is unexercised until an
/// inputs row carries it to its query or the unexercised table lists it.
#[tokio::test]
async fn an_unexercised_spec_fails_the_census() {
    let db = DB.open().await;
    let backend = census_backend(&db);
    let problems = check_pool_census(
        &backend,
        |_| vec![ctx_read("ctx_read")],
        &PoolCensusOptions::default(),
    )
    .await;
    assert_eq!(
        problems,
        [
            "unexercised: ctx_read answered invalid_params (n); add an inputs row or list it in unexercised"
        ]
    );
    let fresh = DB.open().await;
    let listed = check_pool_census(
        &census_backend(&fresh),
        |_| vec![ctx_read("ctx_read")],
        &PoolCensusOptions {
            unexercised: &[("ctx_read", "planted")],
            ..PoolCensusOptions::default()
        },
    )
    .await;
    assert!(listed.is_empty(), "{listed:?}");
}

/// The census dispatches over the backend it was given, so it refuses one
/// whose pool holds more than one client.
#[tokio::test]
#[should_panic(expected = "the pool census runs on a pool of one client")]
async fn a_pool_of_more_than_one_is_refused() {
    let db = DB.open().await;
    let backend = test_app_backend(
        &SPEC,
        TestAppBackendOptions {
            database_url: db.url(),
            ..TestAppBackendOptions::inert(
                fuz_http::AllowedOrigins::parse("http://localhost").unwrap(),
            )
        },
    );
    check_pool_census(&backend, |_| Vec::new(), &PoolCensusOptions::default()).await;
}
