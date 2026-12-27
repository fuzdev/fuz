//! A statement the server ends for taking too long answers 503, from an action
//! and from the helpers a REST route answers with. The credential walk's is `fuz_auth`'s `resolve_auth`.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;
use std::time::Duration;

use axum::http::StatusCode;
use fuz_actions::ActionSpec;
use fuz_auth::{AUTH_MIGRATIONS, AuthSpec, CredentialGate};
use fuz_db::Pool;
use fuz_http::{InputShape, JsonrpcErrorCode};
use fuz_testing::{
    RpcCall, TestEngine, TestingDbOptions, dispatch_options, perform_call, resolve_test_credential,
    seed_account_actor,
};
use serde_json::json;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "fuz_actions",
    migrations: &[AUTH_MIGRATIONS],
    setup_sql: Some("CREATE TABLE held (id INTEGER PRIMARY KEY); INSERT INTO held VALUES (1)"),
    engine: TestEngine::Any,
};

/// A pool whose lock waits end at once.
fn impatient_pool(url: &str) -> Pool {
    fuz_db::create_pool(
        url,
        &fuz_db::PoolOptions {
            session_timeouts: fuz_db::SessionTimeouts {
                lock: Duration::from_millis(250),
                ..fuz_db::DEFAULT_SESSION_TIMEOUTS
            },
            ..fuz_db::PoolOptions::default()
        },
    )
    .unwrap()
}

#[tokio::test]
async fn a_timed_out_statement_is_the_503_from_an_action_and_the_route_helpers() {
    let db = DB.open().await;
    let (account_id, _) = seed_account_actor(&db, "db_timeouts").await;
    let auth = resolve_test_credential(&db, account_id, fuz_auth::CredentialType::Session).await;
    let mut holder = db.get().await.unwrap();
    let tx = holder.transaction().await.unwrap();
    tx.execute("UPDATE held SET id = id", &[]).await.unwrap();

    let pool = impatient_pool(db.url());
    let write = |method: &'static str, sql: &'static str| {
        ActionSpec::with_side_effects(
            method,
            AuthSpec::account_grain(CredentialGate::Any),
            InputShape::Object,
            Arc::new(move |_params, ctx| {
                Box::pin(async move {
                    ctx.db
                        .execute(sql, &[])
                        .await
                        .map_err(|e| fuz_http::internal_error_with_source("write failed", &e))?;
                    Ok(json!({}))
                })
            }),
        )
    };
    let options = dispatch_options(
        &pool,
        vec![
            write("held_write", "UPDATE held SET id = id"),
            write("broken_read", "SELECT 1 FROM absent"),
        ],
    );
    let error = perform_call(&options, RpcCall::new("held_write", json!({}), Some(&auth)))
        .await
        .expect_err("the lock is held");
    assert_eq!(error.code, JsonrpcErrorCode::ServiceUnavailable);
    assert_eq!(error.message, fuz_http::DB_UNAVAILABLE_MESSAGE);
    assert!(error.data.is_none());
    // the control: any other failed statement keeps its 500 (a read, since on
    // pglet a write waits for the holder before it looks its table up)
    let error = perform_call(
        &options,
        RpcCall::new("broken_read", json!({}), Some(&auth)),
    )
    .await
    .expect_err("no such table");
    assert_eq!(error.code, JsonrpcErrorCode::InternalError);
    assert_eq!(error.message, "internal server error");

    let client = pool.get().await.unwrap();
    for (sql, status) in [
        ("UPDATE held SET id = id", StatusCode::SERVICE_UNAVAILABLE),
        ("SELECT 1 FROM absent", StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let e = client.execute(sql, &[]).await.unwrap_err();
        let response = fuz_http::internal_error_response_with_source("route", &e);
        assert_eq!(response.status(), status, "{sql}");
        // an audit emit hides the driver error behind the answer it mapped to
        let emit = fuz_http::internal_error_with_source("audit emit failed", &e);
        let response = fuz_http::audit_emit_failed_response(&emit);
        assert_eq!(response.status(), status, "{sql}");
        let response = fuz_http::internal_error_response_with_source("route", &emit);
        assert_eq!(response.status(), status, "{sql}");
    }
    drop(tx);
}
