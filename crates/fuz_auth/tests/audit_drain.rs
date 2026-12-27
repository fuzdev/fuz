//! DB-backed tests of [`fuz_auth::AuditEmitter`]'s writes: which rows survive a
//! rollback ([`fuz_auth::route_audit_emit`]), the pool write's checkout bound,
//! the dropped row's log line, and [`fuz_auth::AuditEmitter::drain_inflight`].
//!
//! An `emit` whose listener panics still settles the in-flight count, so the
//! drain — the barrier the `_testing_drain_effects` action awaits — resolves
//! rather than hanging, and the panic, caught in `notify`, is logged rather
//! than ending the emit's task. That needs a database because a listener only
//! hears a row the emit wrote. The aborted-before-it-ran case needs no row and
//! is a unit test beside the emitter.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fuz_auth::{
    AuditEmitter, AuditEventType, AuditListenerFn, AuditLogInput, NoopAuditPostCommit,
    route_audit_emit,
};
use fuz_testing::query_scalar;

#[tokio::test]
async fn a_panicking_listener_still_settles_the_drain() {
    let pool = common::fresh_db().await;
    let emitter = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let heard = Arc::new(AtomicBool::new(false));
    let listener: AuditListenerFn = {
        let heard = Arc::clone(&heard);
        Arc::new(move |_event| {
            let heard = Arc::clone(&heard);
            Box::pin(async move {
                heard.store(true, Ordering::SeqCst);
                panic!("intentional listener panic");
            })
        })
    };
    emitter.add_listener(listener);

    let log = fuz_testing::LogCapture::start();
    let handle = emitter.emit(AuditLogInput::for_event(AuditEventType::Login));
    tokio::time::timeout(Duration::from_secs(10), emitter.drain_inflight())
        .await
        .expect("drain_inflight resolves after a listener panics");

    assert!(
        heard.load(Ordering::SeqCst),
        "the row was written and the listener ran"
    );
    handle
        .await
        .expect("the panic is caught in notify, not on the emit's task");
    let errors = log.at(tracing::Level::ERROR);
    assert_eq!(errors.len(), 1, "{errors:#?}");
    assert_eq!(errors[0].message, "audit log listener failed");
    assert_eq!(errors[0].field("panic"), Some("intentional listener panic"));
}

/// Count the rows of `event_type` in `audit_log`.
async fn rows_of(pool: &fuz_db::Pool, event_type: &str) -> i64 {
    query_scalar(
        pool,
        "SELECT count(*) FROM audit_log WHERE event_type = $1",
        &[&event_type],
    )
    .await
}

/// A pool write waits for the emitter's own checkout bound, not the pool's:
/// with the pool's one client held past the pool's 50 ms, a row emitted under
/// a 5 s audit bound lands once the client comes back, and one under a 50 ms
/// audit bound is dropped.
#[tokio::test]
async fn a_pool_write_waits_for_the_audit_checkout_bound() {
    let db = common::fresh_db().await;
    // the pool's own checkout gives up after 50 ms of waiting — the request
    // bound, made short
    let pool = common::one_client_pool(db.url(), Duration::from_millis(50));

    // the long bound: the write outlasts the held client
    let emitter = Arc::new(
        AuditEmitter::new(pool.clone(), Arc::default())
            .with_checkout_timeout(Duration::from_secs(5)),
    );
    let held = pool.get().await.expect("the one client");
    let handle = emitter.emit(AuditLogInput::for_event(AuditEventType::Login).failure());
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(held);
    handle.await.expect("the write task ends");
    assert_eq!(
        rows_of(&db, "login").await,
        1,
        "the row landed after the wait"
    );

    // the short bound: the write gives up while the client is held
    let emitter = Arc::new(
        AuditEmitter::new(pool.clone(), Arc::default())
            .with_checkout_timeout(Duration::from_millis(50)),
    );
    let held = pool.get().await.expect("the one client");
    emitter
        .emit(AuditLogInput::for_event(AuditEventType::Logout).failure())
        .await
        .expect("the write task ends");
    drop(held);
    assert_eq!(rows_of(&db, "logout").await, 0, "the row was dropped");
}

/// The outcome alone decides where a row is written, for a spine event and a
/// consumer's own: rolled back, a transaction takes the success rows with it,
/// and the failure rows emitted inside it stay.
#[tokio::test]
async fn a_rollback_takes_the_success_rows_and_leaves_the_failure_rows() {
    let pool = common::fresh_db().await;
    let emitter = Arc::new(AuditEmitter::new(pool.clone(), Arc::default()));
    let spine = || AuditLogInput::for_event(AuditEventType::TokenRevoke);
    let custom = || AuditLogInput::for_custom_event("app_event");

    let mut client = pool.get().await.expect("a client");
    let tx = client.transaction().await.expect("a transaction");
    for input in [spine(), spine().failure(), custom(), custom().failure()] {
        route_audit_emit(&emitter, &NoopAuditPostCommit, &tx, input)
            .await
            .expect("the row is written");
    }
    tx.rollback().await.expect("the rollback");
    emitter.drain_inflight().await;

    let rows = client
        .query(
            "SELECT event_type, outcome FROM audit_log ORDER BY event_type",
            &[],
        )
        .await
        .expect("the rows");
    let rows: Vec<(String, String)> = rows.iter().map(|r| (r.get(0), r.get(1))).collect();
    assert_eq!(
        rows,
        [("app_event", "failure"), ("token_revoke", "failure")]
            .map(|(event_type, outcome)| (event_type.to_owned(), outcome.to_owned()))
    );
}

/// The dropped-row log line carries the whole row.
#[test]
fn the_dropped_row_carries_every_column() {
    let account = uuid::Uuid::nil();
    let row = fuz_auth::dropped_row_json(
        &AuditLogInput::for_event(AuditEventType::Login)
            .failure()
            .account(account)
            .ip(Some("203.0.113.9".to_owned()))
            .metadata(serde_json::json!({"username": "alice"})),
    );
    assert_eq!(
        row,
        serde_json::json!({
            "event_type": "login",
            "outcome": "failure",
            "actor_id": null,
            "account_id": account,
            "target_account_id": null,
            "target_actor_id": null,
            "ip": "203.0.113.9",
            "metadata": {"username": "alice"},
        })
    );
}
