//! `account_lockout_clear` — clears the target's login and password-change
//! failure buckets once the request commits, and nothing else; a missing
//! target is a 404 with a failure row. Twin of `fuz_app`'s
//! `admin_actions.lockout_clear.db.test.ts`.

#![expect(
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use fuz_auth::account_rate_keys::{
    login_account_rate_key, login_name_rate_key, password_change_rate_key,
};
use fuz_auth::admin_action_specs::AdminActionSpecs;
use fuz_auth::{
    AuthenticatedActionContext, CollectingAuditPostCommit, CredentialType, RateLimiter,
    RateLimiterOptions, RoleRegistry,
};
use fuz_http::JsonrpcErrorCode;
use serde_json::{Value, json};

use crate::common;
use common::{build_audit, closer, fresh_db, noop_notification_sender, seed_account, seed_admin};

const MAX_ATTEMPTS: u32 = 3;

fn limiter() -> Arc<RateLimiter> {
    Arc::new(RateLimiter::new(RateLimiterOptions {
        max_attempts: MAX_ATTEMPTS,
        window_ms: 60_000,
        max_keys: None,
    }))
}

fn spend(limiter: &RateLimiter, key: &str) {
    for _ in 0..MAX_ATTEMPTS {
        limiter.record(key);
    }
}

async fn audit_rows(pool: &fuz_db::Pool, outcome: &str) -> Vec<(Option<uuid::Uuid>, Value)> {
    let client = pool.get().await.expect("pool.get");
    client
        .query(
            "SELECT target_account_id, metadata::text FROM audit_log
             WHERE event_type = 'account_lockout_clear' AND outcome = $1",
            &[&outcome],
        )
        .await
        .expect("audit rows")
        .iter()
        .map(|row| {
            (
                row.get(0),
                row.get::<_, Option<String>>(1).map_or(Value::Null, |t| {
                    serde_json::from_str(&t).expect("metadata json")
                }),
            )
        })
        .collect()
}

#[tokio::test]
async fn clears_the_targets_login_and_password_change_buckets_after_the_commit() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let closer = closer();
    let post_commit = CollectingAuditPostCommit::default();
    let ctx = AuthenticatedActionContext {
        auth: &auth,
        credential_type: Some(CredentialType::Session),
        audit: &audit,
        post_commit: &post_commit,
        connection_closer: &closer,
        notification_sender: noop_notification_sender(),
        client_ip: Some("127.0.0.1".to_owned()),
    };
    let target = seed_account(&pool, "locked_out", None).await;
    let other = seed_account(&pool, "still_locked", None).await;
    let limiter = limiter();
    for key in [
        login_account_rate_key(target),
        password_change_rate_key(target),
        login_name_rate_key(&target.to_string()),
        login_account_rate_key(other),
    ] {
        spend(&limiter, &key);
    }

    let client = pool.get().await.expect("pool.get");
    let out = AdminActionSpecs::dispatch(
        "account_lockout_clear",
        json!({"account_id": target}),
        &ctx,
        &client,
        &RoleRegistry::default(),
        Some(&limiter),
    )
    .await
    .expect("account_lockout_clear");
    assert_eq!(out, json!({"ok": true}));
    assert!(
        !limiter.check(&login_account_rate_key(target)).is_allowed(),
        "nothing clears before the commit"
    );

    post_commit.drain().await;
    assert!(limiter.check(&login_account_rate_key(target)).is_allowed());
    assert!(
        limiter
            .check(&password_change_rate_key(target))
            .is_allowed()
    );
    assert!(
        !limiter
            .check(&login_name_rate_key(&target.to_string()))
            .is_allowed(),
        "a missed login identifier is not the account"
    );
    assert!(
        !limiter.check(&login_account_rate_key(other)).is_allowed(),
        "another account stays locked"
    );

    let rows = audit_rows(&pool, "success").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, Some(target));
}

#[tokio::test]
async fn a_missing_target_answers_404_writes_a_failure_row_and_clears_nothing() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let closer = closer();
    let post_commit = CollectingAuditPostCommit::default();
    let ctx = AuthenticatedActionContext {
        auth: &auth,
        credential_type: Some(CredentialType::Session),
        audit: &audit,
        post_commit: &post_commit,
        connection_closer: &closer,
        notification_sender: noop_notification_sender(),
        client_ip: Some("127.0.0.1".to_owned()),
    };
    let missing = uuid::Uuid::parse_str("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").expect("uuid");
    let limiter = limiter();
    spend(&limiter, &login_account_rate_key(missing));

    let client = pool.get().await.expect("pool.get");
    let err = AdminActionSpecs::dispatch(
        "account_lockout_clear",
        json!({"account_id": missing}),
        &ctx,
        &client,
        &RoleRegistry::default(),
        Some(&limiter),
    )
    .await
    .expect_err("a missing account");
    assert_eq!(err.code, JsonrpcErrorCode::NotFound);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str),
        Some("account_not_found")
    );
    post_commit.drain().await;
    assert!(!limiter.check(&login_account_rate_key(missing)).is_allowed());

    audit.drain_inflight().await;
    let rows = audit_rows(&pool, "failure").await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0, None);
    assert_eq!(
        rows[0].1["attempted_account_id"],
        json!(missing.to_string())
    );
}
