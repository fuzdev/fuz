//! Every admin mutation's audit row names the acting admin's actor beside its
//! account, on the refusal of a missing target as on a success. The
//! self-service revoke-all resolves no actor, so its row names none.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use fuz_auth::admin_action_specs::AdminActionSpecs;
use fuz_auth::{
    AccountActionSpecs, AuditEmitter, RequestActorContext, RequestContext, RoleRegistry,
};
use fuz_http::JsonrpcErrorCode;
use fuz_testing::{account_handler_context, handler_context};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::common;
use common::{build_audit, fresh_db, seed_account, seed_admin};

/// The admin verbs that take a target account and leave it in place.
const TARGETED_VERBS: [(&str, &str); 3] = [
    ("admin_session_revoke_all", "session_revoke_all"),
    ("admin_token_revoke_all", "token_revoke_all"),
    ("account_lockout_clear", "account_lockout_clear"),
];

/// `(actor_id, account_id, target_account_id)` of the one row of `event_type`.
async fn audit_identities(
    pool: &fuz_db::Pool,
    event_type: &str,
    outcome: &str,
) -> (Option<Uuid>, Option<Uuid>, Option<Uuid>) {
    let client = pool.get().await.unwrap();
    let row = client
        .query_one(
            "SELECT actor_id, account_id, target_account_id FROM audit_log
             WHERE event_type = $1 AND outcome = $2",
            &[&event_type, &outcome],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

async fn dispatch(
    pool: &fuz_db::Pool,
    auth: &RequestActorContext,
    audit: &Arc<AuditEmitter>,
    method: &str,
    params: Value,
) -> Result<Value, fuz_http::JsonrpcError> {
    let client = pool.get().await.unwrap();
    let ctx = handler_context(auth, audit);
    AdminActionSpecs::dispatch(
        method,
        params,
        &ctx,
        &client,
        &RoleRegistry::default(),
        None,
    )
    .await
}

#[tokio::test]
async fn a_targeted_admin_verbs_row_names_the_acting_actor() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let target = seed_account(&pool, "target", None).await;
    for (method, event_type) in TARGETED_VERBS {
        dispatch(&pool, &auth, &audit, method, json!({"account_id": target}))
            .await
            .unwrap();
        assert_eq!(
            audit_identities(&pool, event_type, "success").await,
            (Some(auth.actor.id), Some(auth.account.id), Some(target)),
            "{method}"
        );
    }
}

/// The probed id goes in the metadata, so the row targets no account.
#[tokio::test]
async fn a_missing_targets_failure_row_names_the_acting_actor() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let missing = Uuid::from_u128(0xaaaa_aaaa_aaaa_4aaa_8aaa_aaaa_aaaa_aaaa);
    for (method, event_type) in TARGETED_VERBS {
        let error = dispatch(&pool, &auth, &audit, method, json!({"account_id": missing}))
            .await
            .unwrap_err();
        assert_eq!(error.code, JsonrpcErrorCode::NotFound, "{method}");
        audit.drain_inflight().await;
        assert_eq!(
            audit_identities(&pool, event_type, "failure").await,
            (Some(auth.actor.id), Some(auth.account.id), None),
            "{method}"
        );
    }
}

#[tokio::test]
async fn an_app_settings_update_row_names_the_acting_actor() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    dispatch(
        &pool,
        &auth,
        &audit,
        "app_settings_update",
        json!({"open_signup": true}),
    )
    .await
    .unwrap();
    assert_eq!(
        audit_identities(&pool, "app_settings_update", "success").await,
        (Some(auth.actor.id), Some(auth.account.id), None)
    );
}

#[tokio::test]
async fn a_self_service_revoke_all_row_names_no_actor() {
    let pool = fresh_db().await;
    let admin = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let auth = RequestContext {
        account: admin.account,
    };
    let client = pool.get().await.unwrap();
    let ctx = account_handler_context(&auth, &audit);
    AccountActionSpecs::dispatch("account_session_revoke_all", &json!({}), &ctx, &client)
        .await
        .unwrap();
    assert_eq!(
        audit_identities(&pool, "session_revoke_all", "success").await,
        (None, Some(auth.account.id), None)
    );
}
