//! Integration test for the `/ready` route against a live database, a fresh
//! one per test (`fuz_testing::fresh_test_db`).

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use fuz_db::Pool;
use fuz_db::deadpool_postgres::Manager;
use fuz_db::tokio_postgres::{Config, NoTls};
use fuz_http::{READY_ANSWER_TTL, ReadyRouteState, ready_router};
use fuz_testing::{CapturedEvent, LogCapture, TestEngine, TestingDbOptions, execute_sql};
use http_body_util::BodyExt;
use tower::ServiceExt; // for `oneshot`
use tracing::Level;

/// A bare database with the probe table the expected maps name.
const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_http",
    migrations: &[],
    setup_sql: Some("CREATE TABLE ready_http_probe (id SERIAL PRIMARY KEY, name TEXT)"),
    engine: TestEngine::Any,
};

async fn get_ready(state: ReadyRouteState) -> (StatusCode, serde_json::Value) {
    request_ready(ready_router(state)).await
}

async fn request_ready(router: Router) -> (StatusCode, serde_json::Value) {
    let response = router
        .oneshot(
            Request::builder()
                .uri("/ready")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, body)
}

fn expected(cols: &[&str]) -> Arc<BTreeMap<String, Vec<String>>> {
    let mut map = BTreeMap::new();
    map.insert(
        "ready_http_probe".to_owned(),
        cols.iter().map(|c| (*c).to_owned()).collect(),
    );
    Arc::new(map)
}

#[test]
#[should_panic(expected = "empty")]
fn ready_router_rejects_empty_expected() {
    // Boot-time fail-loud (twin of the TS factory throw): an empty expected map
    // would answer 200 for any live DB. The pool is never used — the assert
    // fires at router construction — so this needs no database.
    let pool = fuz_testing::unreachable_pool();
    let _ = ready_router(ReadyRouteState {
        pool,
        expected: Arc::new(BTreeMap::new()),
    });
}

#[tokio::test]
async fn ready_returns_200_on_match_and_503_on_drift() {
    let pool = DB.open().await;

    // Live schema covers the expected columns → 200 {ready: true}.
    let (status, body) = get_ready(ReadyRouteState {
        pool: pool.clone(),
        expected: expected(&["id", "name"]),
    })
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!({ "ready": true }));

    // An expected column the live DB lacks → 503 schema_drift (minimal body —
    // detailed drift is logged server-side only).
    let (status, body) = get_ready(ReadyRouteState {
        pool: pool.clone(),
        expected: expected(&["id", "absent_col"]),
    })
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, serde_json::json!({ "error": "schema_drift" }));
}

/// A pool on `config`, whose connections are handed out again as they are
/// left.
fn pool_on(config: Config) -> Pool {
    Pool::builder(Manager::new(config, NoTls)).build().unwrap()
}

/// Asks a router over `pool`, whose check fails, and returns the one line it
/// logs.
async fn unreachable_line(pool: Pool) -> CapturedEvent {
    let log = LogCapture::start();
    let (status, body) = get_ready(ReadyRouteState {
        pool,
        expected: expected(&["id", "name"]),
    })
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, serde_json::json!({ "error": "db_unreachable" }));
    let mut lines = log.at(Level::ERROR);
    assert_eq!(lines.len(), 1, "{lines:#?}");
    lines.remove(0)
}

#[tokio::test]
async fn a_checkout_nothing_answered_logs_its_chain_and_no_sqlstate() {
    let line = unreachable_line(fuz_testing::unreachable_pool()).await;
    assert_eq!(line.message, "ready: db pool error");
    assert!(line.field("error").is_some(), "{line:#?}");
    assert_eq!(line.field("sqlstate"), None, "{line:#?}");
}

#[tokio::test]
#[ignore = "postgres-only: refuses a login to a missing database"]
async fn a_checkout_the_server_refuses_logs_its_sqlstate() {
    let db = DB.postgres_only().open().await;
    let mut config: Config = db.url().parse().unwrap();
    config.dbname("fuz_testing_ready_missing");
    let line = unreachable_line(pool_on(config)).await;
    assert_eq!(line.message, "ready: db pool error");
    assert_eq!(line.field("sqlstate"), Some("3D000"), "{line:#?}");
}

/// The pool's one open connection is left in a failed transaction, where the
/// server refuses the check's read.
#[tokio::test]
async fn a_failed_introspection_logs_its_sqlstate() {
    let db = DB.open().await;
    let pool = pool_on(db.url().parse().unwrap());
    let client = pool.get().await.unwrap();
    client.batch_execute("BEGIN").await.unwrap();
    client.batch_execute("SELECT 1 / 0").await.unwrap_err();
    drop(client);
    let line = unreachable_line(pool).await;
    assert_eq!(line.message, "ready: schema introspection failed");
    assert_eq!(line.field("sqlstate"), Some("25P02"), "{line:#?}");
}

/// The answer outlives a change to the schema until its time is up, so the
/// requests in between reached no database.
#[tokio::test]
async fn one_check_answers_for_a_while() {
    let pool = DB.open().await;
    let router = ready_router(ReadyRouteState {
        pool: pool.clone(),
        expected: expected(&["id", "name"]),
    });
    let (status, _) = request_ready(router.clone()).await;
    assert_eq!(status, StatusCode::OK);
    execute_sql(&pool, "ALTER TABLE ready_http_probe DROP COLUMN name", &[]).await;

    tokio::time::pause();
    let (status, _) = request_ready(router.clone()).await;
    assert_eq!(status, StatusCode::OK);
    tokio::time::advance(READY_ANSWER_TTL).await;
    tokio::time::resume();

    let (status, body) = request_ready(router).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, serde_json::json!({ "error": "schema_drift" }));
}
