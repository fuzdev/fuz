//! `route_helpers::require_acting_role` against a live database: the role gate
//! of an actor-resolving REST route reads the **global** grant of the actor
//! `acting` resolved to, never a sibling's and never a scoped row, and admits
//! with the actor's whole active snapshot.

use axum::http::StatusCode;
use fuz_auth::ROLE_ADMIN;
use fuz_auth::account_queries::query_account_by_id;
use fuz_auth::route_helpers::require_acting_role;
use fuz_testing::{
    grant_role, grant_scoped_role, response_json, seed_account_actor, seed_extra_actor,
};
use serde_json::json;
use uuid::Uuid;

use crate::common;
use common::fresh_db;

#[tokio::test]
async fn the_acting_actors_global_grant_decides() {
    let pool = fresh_db().await;
    let (account_id, holder) = seed_account_actor(&pool, "acting_role").await;
    let sibling = seed_extra_actor(&pool, account_id, "sibling").await;
    let scoped = seed_extra_actor(&pool, account_id, "scoped").await;
    let admin_grant = grant_role(&pool, holder, ROLE_ADMIN).await;
    let other_grant = grant_role(&pool, holder, "editor").await;
    let scoped_grant = grant_scoped_role(&pool, holder, "editor", "space", Uuid::new_v4()).await;
    grant_scoped_role(&pool, scoped, ROLE_ADMIN, "space", Uuid::new_v4()).await;
    let client = pool.get().await.unwrap();
    let account = query_account_by_id(&client, &account_id)
        .await
        .unwrap()
        .expect("the account is live");

    for (case, acting) in [
        ("a sibling holds the role", sibling),
        ("a scoped row", scoped),
    ] {
        let refusal = require_acting_role(&client, &account, Some(acting), ROLE_ADMIN, "test")
            .await
            .expect_err(case);
        assert_eq!(
            response_json(refusal).await,
            (
                StatusCode::FORBIDDEN,
                json!({"error": "insufficient_permissions", "required_roles": [ROLE_ADMIN]})
            ),
            "{case}"
        );
    }

    let ctx = require_acting_role(&client, &account, Some(holder), ROLE_ADMIN, "test")
        .await
        .expect("the actor holds the global grant");
    assert_eq!(ctx.account.id, account_id);
    assert_eq!(ctx.actor.id, holder);
    let mut snapshot: Vec<Uuid> = ctx.role_grants.iter().map(|g| g.id).collect();
    snapshot.sort();
    let mut every_active = vec![admin_grant, other_grant, scoped_grant];
    every_active.sort();
    assert_eq!(snapshot, every_active);

    // The selector's own denial comes ahead of the role gate.
    let refusal = require_acting_role(&client, &account, None, ROLE_ADMIN, "test")
        .await
        .expect_err("a multi-actor account must pick");
    let (status, body) = response_json(refusal).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "actor_required");
}
