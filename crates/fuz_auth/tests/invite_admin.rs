//! Integration tests for the `invite_create` / `invite_find` /
//! `invite_delete` admin RPC actions against a live database.

use fuz_auth::admin_action_specs::{
    ERROR_INVITE_ACCOUNT_EXISTS_EMAIL, ERROR_INVITE_ACCOUNT_EXISTS_USERNAME,
    ERROR_INVITE_DUPLICATE, ERROR_INVITE_NOT_FOUND, INVITE_FIND_LIMIT_MAX,
};
use fuz_auth::params_helpers::{ERROR_CURSOR_INVALID, ERROR_LIMIT_INVALID};
use fuz_http::JsonrpcErrorCode;
use fuz_testing::handler_context;
use serde_json::{Value, json};

use crate::common;
use common::{build_audit, fresh_db, seed_account, seed_admin};

#[tokio::test]
async fn invite_create_success() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    let params = json!({"email": "new@example.com", "username": "new_user"});
    let out = common::admin_dispatch("invite_create", &params, &ctx, &client)
        .await
        .expect("invite_create");

    assert_eq!(out["ok"], Value::Bool(true));
    assert_eq!(
        out["invite"]["email"],
        Value::String("new@example.com".into())
    );
    assert_eq!(out["invite"]["username"], Value::String("new_user".into()));
    assert_eq!(out["invite"]["claimed_at"], Value::Null);
}

#[tokio::test]
async fn invite_create_requires_email_or_username() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    let err = common::admin_dispatch("invite_create", &json!({}), &ctx, &client)
        .await
        .expect_err("must reject empty input");
    assert_eq!(err.code, JsonrpcErrorCode::InvalidParams);
}

#[tokio::test]
async fn invite_create_rejects_username_collision() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);
    seed_account(&pool, "taken_user", None).await;

    let client = pool.get().await.expect("pool.get");
    let err = common::admin_dispatch(
        "invite_create",
        &json!({"username": "TAKEN_USER"}), // case-insensitive
        &ctx,
        &client,
    )
    .await
    .expect_err("must reject username collision");
    assert_eq!(err.code, JsonrpcErrorCode::Conflict);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str),
        Some(ERROR_INVITE_ACCOUNT_EXISTS_USERNAME)
    );
}

#[tokio::test]
async fn invite_create_rejects_email_collision() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);
    seed_account(&pool, "user_with_email", Some("collide@example.com")).await;

    let client = pool.get().await.expect("pool.get");
    let err = common::admin_dispatch(
        "invite_create",
        &json!({"email": "COLLIDE@example.com"}), // case-insensitive
        &ctx,
        &client,
    )
    .await
    .expect_err("must reject email collision");
    assert_eq!(err.code, JsonrpcErrorCode::Conflict);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str),
        Some(ERROR_INVITE_ACCOUNT_EXISTS_EMAIL)
    );
}

#[tokio::test]
async fn invite_create_rejects_duplicate_unclaimed_invite() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    common::admin_dispatch(
        "invite_create",
        &json!({"username": "dup_user"}),
        &ctx,
        &client,
    )
    .await
    .expect("first create");

    let err = common::admin_dispatch(
        "invite_create",
        &json!({"username": "dup_user"}),
        &ctx,
        &client,
    )
    .await
    .expect_err("must reject duplicate unclaimed invite");
    assert_eq!(err.code, JsonrpcErrorCode::Conflict);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str),
        Some(ERROR_INVITE_DUPLICATE)
    );
}

#[tokio::test]
async fn invite_find_returns_rows_with_usernames() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    common::admin_dispatch(
        "invite_create",
        &json!({"username": "find_user_a"}),
        &ctx,
        &client,
    )
    .await
    .expect("first create");
    common::admin_dispatch(
        "invite_create",
        &json!({"email": "find_b@example.com"}),
        &ctx,
        &client,
    )
    .await
    .expect("second create");

    let out = common::admin_dispatch("invite_find", &json!({}), &ctx, &client)
        .await
        .expect("invite_find");

    let invites = out["rows"].as_array().expect("rows array");
    assert_eq!(out["next_cursor"], Value::Null, "two invites, one page");
    assert_eq!(invites.len(), 2, "two unclaimed invites visible");
    // ORDER BY created_at DESC → second create (email-only) comes first.
    assert_eq!(
        invites[0]["email"],
        Value::String("find_b@example.com".into())
    );
    assert_eq!(
        invites[0]["created_by_username"],
        Value::String("admin_keeper".into())
    );
    assert_eq!(invites[0]["claimed_by_username"], Value::Null);
    assert_eq!(invites[1]["username"], Value::String("find_user_a".into()));
}

#[tokio::test]
async fn invite_delete_removes_unclaimed() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    let created = common::admin_dispatch(
        "invite_create",
        &json!({"username": "del_user"}),
        &ctx,
        &client,
    )
    .await
    .expect("create");
    let invite_id = created["invite"]["id"].as_str().expect("invite id");

    let out = common::admin_dispatch(
        "invite_delete",
        &json!({"invite_id": invite_id}),
        &ctx,
        &client,
    )
    .await
    .expect("delete");
    assert_eq!(out, json!({"ok": true}));

    let listed = common::admin_dispatch("invite_find", &json!({}), &ctx, &client)
        .await
        .expect("invite_find");
    assert_eq!(listed["rows"].as_array().expect("array").len(), 0);
}

#[tokio::test]
async fn invite_delete_rejects_missing_invite() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    let err = common::admin_dispatch(
        "invite_delete",
        &json!({"invite_id": uuid::Uuid::new_v4().to_string()}),
        &ctx,
        &client,
    )
    .await
    .expect_err("missing invite");
    assert_eq!(err.code, JsonrpcErrorCode::NotFound);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str),
        Some(ERROR_INVITE_NOT_FOUND)
    );
}

#[tokio::test]
async fn invite_delete_rejects_claimed_invite() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    let claimer_id = seed_account(&pool, "claimer", None).await;
    let invite_row = client
        .query_one(
            "INSERT INTO invite (username, claimed_by, claimed_at)
             VALUES ('claimed_user', $1, NOW()) RETURNING id",
            &[&claimer_id],
        )
        .await
        .expect("insert claimed invite");
    let invite_id: uuid::Uuid = invite_row.get(0);

    let err = common::admin_dispatch(
        "invite_delete",
        &json!({"invite_id": invite_id.to_string()}),
        &ctx,
        &client,
    )
    .await
    .expect_err("must reject claimed invite delete");
    assert_eq!(err.code, JsonrpcErrorCode::NotFound);
    assert_eq!(
        err.data
            .as_ref()
            .and_then(|d| d.get("reason"))
            .and_then(Value::as_str),
        Some(ERROR_INVITE_NOT_FOUND)
    );
}

/// `query_create_invite` refuses an issuer that is not an active actor of a
/// live account — a missing actor, a tombstoned actor of a live account, an
/// actor of a soft-deleted account — inserting nothing, and answers a second
/// unclaimed invite for one username as `Duplicate`. Twin of `fuz_app`'s
/// `invite_queries.db.test.ts` `issuer` and unique-index cases.
#[tokio::test]
async fn query_create_invite_refuses_an_inactive_issuer_and_a_duplicate() {
    use fuz_auth::actor_queries::query_actor_soft_delete;
    use fuz_auth::{CreateInviteInput, InviteCreateError, query_create_invite};

    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let invites = async || -> i64 {
        client
            .query_one("SELECT COUNT(*) FROM invite", &[])
            .await
            .expect("count")
            .get(0)
    };

    let missing = uuid::Uuid::new_v4();
    let tombstoned = fuz_testing::seed_actor(&pool, "tombstoned_actor").await;
    assert!(
        query_actor_soft_delete(&client, &tombstoned, None)
            .await
            .expect("soft-delete the actor")
    );
    let (deleted_account, of_deleted) =
        fuz_testing::seed_account_actor(&pool, "deleted_account").await;
    client
        .execute(
            "UPDATE account SET deleted_at = NOW() WHERE id = $1",
            &[&deleted_account],
        )
        .await
        .expect("soft-delete the account");
    for (issuer, label) in [
        (missing, "a missing actor"),
        (tombstoned, "a tombstoned actor"),
        (of_deleted, "an actor of a deleted account"),
    ] {
        let result = query_create_invite(
            &client,
            CreateInviteInput {
                email: None,
                username: Some("refused_invitee"),
                created_by: issuer,
            },
        )
        .await;
        assert!(
            matches!(result, Err(InviteCreateError::IssuerNotActive)),
            "{label}: {result:?}"
        );
    }
    assert_eq!(invites().await, 0, "nothing inserted");

    let issuer = fuz_testing::seed_actor(&pool, "live_issuer").await;
    let invite = query_create_invite(
        &client,
        CreateInviteInput {
            email: None,
            username: Some("dup_user"),
            created_by: issuer,
        },
    )
    .await
    .expect("the first invite");
    assert_eq!(invite.created_by, Some(issuer));
    let result = query_create_invite(
        &client,
        CreateInviteInput {
            email: None,
            username: Some("DUP_USER"),
            created_by: issuer,
        },
    )
    .await;
    assert!(
        matches!(result, Err(InviteCreateError::Duplicate)),
        "a second unclaimed invite for the username: {result:?}"
    );
    assert_eq!(invites().await, 1);
}

/// Invites that share one `created_at` to the microsecond page newest first
/// and by id: each walk visits every invite once.
#[tokio::test]
async fn invite_find_walks_every_invite_once() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);

    let client = pool.get().await.expect("pool.get");
    for i in 0..7 {
        common::admin_dispatch(
            "invite_create",
            &json!({"username": format!("walk_user_{i}")}),
            &ctx,
            &client,
        )
        .await
        .expect("create");
    }
    client
        .execute("UPDATE invite SET created_at = '2026-01-01T00:00:00Z'", &[])
        .await
        .expect("one created_at");
    let expected: Vec<String> = client
        .query("SELECT id FROM invite ORDER BY id DESC", &[])
        .await
        .expect("ids")
        .iter()
        .map(|r| r.get::<_, uuid::Uuid>(0).to_string())
        .collect();
    assert_eq!(expected.len(), 7);

    for limit in [1, 2, 3, 7, 8] {
        let seen: Vec<String> = common::admin_find_walk("invite_find", limit, 10, &ctx, &client)
            .await
            .iter()
            .map(|i| i["id"].as_str().expect("id").to_owned())
            .collect();
        assert_eq!(seen, expected, "limit {limit}");
    }
}

#[tokio::test]
async fn invite_find_refuses_a_malformed_cursor_or_limit() {
    let pool = fresh_db().await;
    let auth = seed_admin(&pool).await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&auth, &audit);
    let client = pool.get().await.expect("pool.get");

    for (params, reason) in [
        // a digest id under the find's tag: invite ids are UUIDs
        (
            json!({"cursor": format!("v1.invite_cd.1.{}", "0".repeat(64))}),
            ERROR_CURSOR_INVALID,
        ),
        // another find's tag, an untagged cursor, micros past the range
        (
            json!({"cursor": "v1.cell_cd.1.0b1e9c3a-5d7f-4e21-9a6b-3c8d2f4e5a10"}),
            ERROR_CURSOR_INVALID,
        ),
        (
            json!({"cursor": "v1.1.0b1e9c3a-5d7f-4e21-9a6b-3c8d2f4e5a10"}),
            ERROR_CURSOR_INVALID,
        ),
        (
            json!({"cursor": "v1.invite_cd.253402300800000000.0b1e9c3a-5d7f-4e21-9a6b-3c8d2f4e5a10"}),
            ERROR_CURSOR_INVALID,
        ),
        (
            json!({"cursor": "v1.invite_cd.01.0b1e9c3a-5d7f-4e21-9a6b-3c8d2f4e5a10"}),
            ERROR_CURSOR_INVALID,
        ),
        (json!({"cursor": {}}), ERROR_CURSOR_INVALID),
        (json!({"limit": 0}), ERROR_LIMIT_INVALID),
        (
            json!({"limit": INVITE_FIND_LIMIT_MAX + 1}),
            ERROR_LIMIT_INVALID,
        ),
    ] {
        let err = common::admin_dispatch("invite_find", &params, &ctx, &client)
            .await
            .expect_err("refused");
        assert_eq!(err.code, JsonrpcErrorCode::InvalidParams, "{params}");
        assert_eq!(common::error_reason(&err), Some(reason), "{params}");
    }
    let err = common::admin_dispatch("invite_find", &json!({"offset": 0}), &ctx, &client)
        .await
        .expect_err("offset is not a key of a keyset page");
    assert_eq!(err.code, JsonrpcErrorCode::InvalidParams);
}
