//! Integration tests for `query_role_grant_offer_create` and
//! `query_accept_offer` against a live database.

use std::time::{Duration, SystemTime};

use crate::common;
use common::{
    AdmitAll, build_audit, fresh_db, fresh_postgres_db, permissive_check, reason,
    seed_actor_context, seed_admin, seed_role_grant_direct,
};
use futures::future::BoxFuture;
use fuz_auth::actor_queries::{CreateRoleGrantInput, query_create_role_grant};
use fuz_auth::request_context::RequestActorContext;
use fuz_auth::role_grant_offer_action_specs::{
    ERROR_ROLE_GRANT_BUILTIN_SCOPED, ERROR_ROLE_GRANT_OFFER_ACTOR_ACCOUNT_MISMATCH,
    ERROR_ROLE_GRANT_OFFER_EXPIRED, ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED,
    ERROR_ROLE_GRANT_OFFER_NOT_FOUND, ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE,
    ERROR_ROLE_GRANT_OFFER_SELF_TARGET, ERROR_ROLE_GRANT_OFFER_TERMINAL,
    ERROR_ROLE_NOT_WEB_GRANTABLE,
};
use fuz_auth::role_grant_schema::RoleGrantRow;
use fuz_auth::{
    AcceptOfferInput, AdminOfferAuthorize, AuditEmitter, AuthenticatedActionContext,
    BuiltinOfferRefusal, CreateRoleGrantOfferInput, OfferCreateAuthorize,
    OfferCreateAuthorizeInput, OfferGrantorCheck, ROLE_ADMIN, RoleGrantOfferActionSpecs,
    RoleGrantOfferError, RoleRegistry, default_expiry_from_now, query_accept_offer,
    query_role_grant_offer_create,
};
use fuz_db::ActionDb;
use fuz_http::{JsonrpcError, JsonrpcErrorCode};
use fuz_testing::{
    assert_invalid_input_params, execute_sql, handler_context, query_scalar, seed_account_actor,
    seed_actor, seed_extra_actor, until_lock_waiters,
};
use serde_json::{Value, json};

/// Dispatch an offer verb with the builtin registry and the default
/// admin-only create predicate.
///
/// The lifecycle verbs (`_decline` / `_retract`) ignore the `authorize`
/// argument entirely — it gates `_create` only — so the seam keeps the
/// terminal-state cases down to the one line each of them is.
async fn offer_dispatch(
    method: &str,
    params: &Value,
    ctx: &AuthenticatedActionContext<'_>,
    db: ActionDb<'_>,
) -> Result<Value, JsonrpcError> {
    RoleGrantOfferActionSpecs::dispatch(
        method,
        params,
        ctx,
        &db,
        &AdminOfferAuthorize,
        &RoleRegistry::default(),
    )
    .await
}

/// Give a seeded context an in-memory active grant of `role` at `scope`.
///
/// The handler-level suites dispatch directly (no dispatcher role gate), so a
/// context carries exactly the grants a test hands it — `role_grant_assign`
/// re-checks the **global** admin grant in-handler, and the find/history
/// verbs gate cross-account reads on it.
fn with_grant(
    mut auth: RequestActorContext,
    role: &str,
    scope: Option<uuid::Uuid>,
) -> RequestActorContext {
    auth.role_grants.push(RoleGrantRow {
        id: uuid::Uuid::new_v4(),
        actor_id: auth.actor.id,
        role: role.to_owned(),
        scope_id: scope,
    });
    auth
}

/// A consumer registry with one admin-grantable app role, the shape a
/// classroom- or space-scoped consumer declares.
fn app_registry() -> RoleRegistry {
    common::scoped_test_registry(&["teacher"])
}

/// The `metadata.reason` of the failed `role_grant_offer_accept` audit row for
/// `offer_id`, if one was written.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn accept_failure_reason(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    offer_id: uuid::Uuid,
) -> Option<String> {
    client
        .query_opt(
            "SELECT metadata->>'reason' FROM audit_log
             WHERE event_type = 'role_grant_offer_accept' AND outcome = 'failure'
               AND metadata->>'offer_id' = $1",
            &[&offer_id.to_string()],
        )
        .await
        .expect("audit lookup")
        .map(|row| row.get(0))
}

/// Whether the offer is still pending (not accepted).
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn is_pending(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    offer_id: uuid::Uuid,
) -> bool {
    client
        .query_one(
            "SELECT accepted_at IS NULL FROM role_grant_offer WHERE id = $1",
            &[&offer_id],
        )
        .await
        .expect("offer row")
        .get(0)
}

/// Stand up a pending offer of `role` from `grantor_actor` to `to_account` by
/// direct query — the query layer has no builtin guard on create (the verb
/// does), so this is how the accept-side refusals get their rows.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn offer_directly(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    grantor_actor: uuid::Uuid,
    to_account: uuid::Uuid,
    role: &str,
) -> uuid::Uuid {
    query_role_grant_offer_create(
        client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: to_account,
            to_actor_id: None,
            role: role.to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("direct offer")
    .id
}

/// Count `role_grant` rows for `actor_id` with `role`, split by scope.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn count_grants(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    actor_id: uuid::Uuid,
    role: &str,
    scoped: bool,
) -> i64 {
    client
        .query_one(
            "SELECT count(*) FROM role_grant
             WHERE actor_id = $1 AND role = $2 AND (scope_id IS NOT NULL) = $3",
            &[&actor_id, &role, &scoped],
        )
        .await
        .expect("count role_grant")
        .get(0)
}

// Use `default_expiry_from_now()` directly in the test inputs — there's
// no test-specific expiry shape worth a local helper.

#[tokio::test]
async fn role_grant_offer_create_succeeds_with_minimal_input() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let (recipient_account, _) = seed_account_actor(&pool, "recipient").await;

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: Some("welcome".to_owned()),
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create ok");

    assert_eq!(offer.from_actor_id, grantor_actor);
    assert_eq!(offer.to_account_id, recipient_account);
    assert_eq!(offer.role, "admin");
    assert_eq!(offer.message.as_deref(), Some("welcome"));
    assert!(offer.scope_id.is_none());
    assert!(offer.scope_kind.is_none());
    assert!(offer.accepted_at.is_none());
    assert!(offer.declined_at.is_none());
    assert!(offer.retracted_at.is_none());
    assert!(offer.superseded_at.is_none());
    assert!(offer.resulting_role_grant_id.is_none());
}

#[tokio::test]
async fn role_grant_assign_grants_admin_grantable_role() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let (recipient_account, _) = seed_account_actor(&pool, "recipient").await;
    let client = pool.get().await.expect("pool.get");

    // `admin` is admin-grantable in the default registry; the recipient is a
    // single-actor account, so `to_actor_id` is resolved.
    let out = offer_dispatch(
        "role_grant_assign",
        &json!({ "to_account_id": recipient_account, "role": "admin" }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("assign admin role");

    assert_eq!(out["ok"], json!(true));
    assert!(out["role_grant_id"].is_string(), "returns the new grant id");
}

#[tokio::test]
async fn role_grant_assign_rejects_non_grantable_role() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let (recipient_account, _) = seed_account_actor(&pool, "recipient").await;
    let client = pool.get().await.expect("pool.get");

    // `keeper` carries the bootstrap grant path only — never web-assignable.
    let err = offer_dispatch(
        "role_grant_assign",
        &json!({ "to_account_id": recipient_account, "role": "keeper" }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("keeper is not admin-grantable");

    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
}

#[tokio::test]
async fn role_grant_offer_create_rejects_self_target() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let (grantor_account, grantor_actor) = seed_account_actor(&pool, "loner").await;

    let err = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: grantor_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect_err("self-target should reject");

    assert!(matches!(err, RoleGrantOfferError::SelfTarget));
}

#[tokio::test]
async fn role_grant_offer_create_rejects_actor_account_mismatch() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let (recipient_account, _) = seed_account_actor(&pool, "recipient").await;
    // The "wrong" actor — lives on a different account than `recipient_account`.
    let stranger_actor = seed_actor(&pool, "stranger").await;

    let err = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: Some(stranger_actor),
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect_err("actor not on recipient account should reject");

    assert!(matches!(err, RoleGrantOfferError::ActorAccountMismatch));
}

/// An offer to a deleted account, or naming its tombstoned actor, answers
/// exactly what one to an account or actor that doesn't exist answers — the
/// answers `role_grant_assign` gives the same requests — and writes no offer.
#[tokio::test]
async fn role_grant_offer_create_answers_a_deleted_recipient_as_a_missing_one() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let client = pool.get().await.expect("pool.get");
    let (deleted, deleted_actor) = seed_account_actor(&pool, "deleted_recipient").await;
    let (live, _) = seed_account_actor(&pool, "live_recipient").await;
    common::admin_dispatch(
        "account_delete",
        &json!({ "account_id": deleted }),
        &ctx,
        &client,
    )
    .await
    .expect("account_delete");
    let missing = uuid::Uuid::new_v4();

    let refuse = async |method: &str, params: Value| {
        offer_dispatch(method, &params, &ctx, ActionDb::Pool(&client))
            .await
            .expect_err(method)
    };
    let account_refusal = refuse(
        "role_grant_offer_create",
        json!({ "to_account_id": missing, "role": "admin" }),
    )
    .await;
    assert_eq!(account_refusal.code, JsonrpcErrorCode::NotFound);
    let actor_refusal = refuse(
        "role_grant_offer_create",
        json!({ "to_account_id": live, "to_actor_id": missing, "role": "admin" }),
    )
    .await;
    assert_eq!(actor_refusal.code, JsonrpcErrorCode::InvalidParams);
    assert_eq!(
        reason(&actor_refusal),
        ERROR_ROLE_GRANT_OFFER_ACTOR_ACCOUNT_MISMATCH
    );

    for method in ["role_grant_offer_create", "role_grant_assign"] {
        for (params, expected) in [
            (
                json!({ "to_account_id": deleted, "role": "admin" }),
                &account_refusal,
            ),
            (
                json!({ "to_account_id": missing, "role": "admin" }),
                &account_refusal,
            ),
            (
                json!({ "to_account_id": deleted, "to_actor_id": deleted_actor, "role": "admin" }),
                &actor_refusal,
            ),
            (
                json!({ "to_account_id": live, "to_actor_id": missing, "role": "admin" }),
                &actor_refusal,
            ),
        ] {
            let got = refuse(method, params.clone()).await;
            assert_eq!(
                serde_json::to_value(&got).expect("error json"),
                serde_json::to_value(expected).expect("error json"),
                "{method} {params}"
            );
        }
    }

    // A grantor with no authority to confer learns nothing of the recipient.
    let unauthorized = seed_actor_context(&pool, "unauthorized_grantor").await;
    let unauthorized_ctx = handler_context(&unauthorized, &audit);
    let mut refusals = Vec::new();
    for to_account_id in [deleted, missing, live] {
        let err = offer_dispatch(
            "role_grant_offer_create",
            &json!({ "to_account_id": to_account_id, "role": "admin" }),
            &unauthorized_ctx,
            ActionDb::Pool(&client),
        )
        .await
        .expect_err("refused");
        assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
        assert_eq!(reason(&err), ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED);
        refusals.push(serde_json::to_value(&err).expect("error json"));
    }
    assert_eq!(
        refusals[0], refusals[2],
        "a deleted recipient: as a live one"
    );
    assert_eq!(
        refusals[1], refusals[2],
        "a missing recipient: as a live one"
    );

    // The self-target check comes first, whatever actor is named.
    let live_actor = seed_actor(&pool, "self_target_stranger").await;
    let self_target = refuse(
        "role_grant_offer_create",
        json!({ "to_account_id": admin.account.id, "to_actor_id": live_actor, "role": "admin" }),
    )
    .await;
    assert_eq!(reason(&self_target), ERROR_ROLE_GRANT_OFFER_SELF_TARGET);

    let offers: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM role_grant_offer WHERE to_account_id = $1",
            &[&deleted],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(offers, 0, "no offer to the deleted account was written");
}

/// An offer from `from` to `to_account` (naming `to_actor`), as the query
/// answers it — called directly, with no handler around it.
async fn offer_query(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    from: uuid::Uuid,
    to_account: uuid::Uuid,
    to_actor: Option<uuid::Uuid>,
) -> Result<fuz_auth::RoleGrantOffer, RoleGrantOfferError> {
    query_role_grant_offer_create(
        client,
        CreateRoleGrantOfferInput {
            from_actor_id: from,
            to_account_id: to_account,
            to_actor_id: to_actor,
            role: "teacher".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
}

/// Tombstone an account and its actor, as the delete does.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn tombstone(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    account: uuid::Uuid,
    actor: uuid::Uuid,
) {
    fuz_auth::account_queries::query_account_soft_delete(client, &account, None)
        .await
        .expect("account soft delete");
    fuz_auth::actor_queries::query_actor_soft_delete(client, &actor, None)
        .await
        .expect("actor soft delete");
}

/// The query itself refuses a recipient that is not an active account — a
/// deleted one, a missing one, one with no active actor — as one refusal, and
/// a named actor that is no active actor of it; a caller creating offers on
/// its own path gets the rule. Twin of the TS `role_grant_offer_queries.create`
/// cases.
#[tokio::test]
async fn the_create_query_refuses_a_recipient_that_is_not_an_active_account() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor = seed_actor(&pool, "query_grantor").await;
    let (deleted, deleted_actor) = seed_account_actor(&pool, "query_deleted").await;
    tombstone(&client, deleted, deleted_actor).await;
    let (actorless, actorless_actor) = seed_account_actor(&pool, "query_actorless").await;
    fuz_auth::actor_queries::query_actor_soft_delete(&client, &actorless_actor, None)
        .await
        .expect("actor soft delete");
    let missing = uuid::Uuid::new_v4();

    for (to_account, to_actor, label) in [
        (deleted, None, "a deleted recipient"),
        (missing, None, "a missing recipient"),
        (actorless, None, "a live account with no active actor"),
        (
            deleted,
            Some(deleted_actor),
            "an actor of a deleted recipient",
        ),
        (missing, Some(missing), "an actor of a missing recipient"),
    ] {
        let err = offer_query(&client, grantor, to_account, to_actor)
            .await
            .expect_err(label);
        assert!(
            matches!(err, RoleGrantOfferError::RecipientNotActive),
            "{label}: {err:?}"
        );
    }

    let (recipient, _) = seed_account_actor(&pool, "query_recipient").await;
    let stranger_actor = seed_actor(&pool, "query_stranger").await;
    let gone_actor = seed_extra_actor(&pool, recipient, "gone").await;
    fuz_auth::actor_queries::query_actor_soft_delete(&client, &gone_actor, None)
        .await
        .expect("actor soft delete");
    for (to_actor, label) in [
        (stranger_actor, "another account's actor"),
        (missing, "a missing actor"),
        (gone_actor, "a tombstoned actor of a live account"),
    ] {
        let err = offer_query(&client, grantor, recipient, Some(to_actor))
            .await
            .expect_err(label);
        assert!(
            matches!(err, RoleGrantOfferError::ActorAccountMismatch),
            "{label}: {err:?}"
        );
    }

    // The self-target check comes first, whatever actor is named.
    let grantor_account: uuid::Uuid = client
        .query_one("SELECT account_id FROM actor WHERE id = $1", &[&grantor])
        .await
        .expect("grantor account")
        .get(0);
    let err = offer_query(&client, grantor, grantor_account, Some(stranger_actor))
        .await
        .expect_err("self target");
    assert!(matches!(err, RoleGrantOfferError::SelfTarget), "{err:?}");

    let written: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM role_grant_offer WHERE to_account_id = ANY($1)",
            &[&vec![deleted, missing, actorless]],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(written, 0, "nothing written");
}

/// The query refuses a grantor that is not an active account — a deleted one,
/// a tombstoned actor of a live account, a missing actor.
#[tokio::test]
async fn the_create_query_refuses_a_grantor_that_is_not_an_active_account() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let (recipient, _) = seed_account_actor(&pool, "query_recipient_of_gone").await;
    let (deleted, deleted_actor) = seed_account_actor(&pool, "query_grantor_deleted").await;
    tombstone(&client, deleted, deleted_actor).await;
    let tombstoned_actor = seed_actor(&pool, "query_grantor_actor_gone").await;
    fuz_auth::actor_queries::query_actor_soft_delete(&client, &tombstoned_actor, None)
        .await
        .expect("actor soft delete");

    for (from, label) in [
        (deleted_actor, "a deleted grantor"),
        (
            tombstoned_actor,
            "a tombstoned grantor actor on a live account",
        ),
        (uuid::Uuid::new_v4(), "a missing grantor actor"),
    ] {
        let err = offer_query(&client, from, recipient, None)
            .await
            .expect_err(label);
        assert!(
            matches!(err, RoleGrantOfferError::GrantorNotActive),
            "{label}: {err:?}"
        );
    }
    let written: i64 = client
        .query_one(
            "SELECT COUNT(*) FROM role_grant_offer WHERE to_account_id = $1",
            &[&recipient],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(written, 0, "nothing written");
}

#[tokio::test]
async fn role_grant_offer_create_upserts_existing_pending() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let (recipient_account, _) = seed_account_actor(&pool, "recipient").await;

    let first = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: Some("first message".to_owned()),
            expires_at: SystemTime::now() + Duration::from_secs(60),
        },
    )
    .await
    .expect("first offer");

    let second = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: Some("refreshed".to_owned()),
            expires_at: SystemTime::now() + Duration::from_hours(24),
        },
    )
    .await
    .expect("upsert second offer");

    // Same row — id preserved across the upsert.
    assert_eq!(first.id, second.id);
    assert_eq!(second.message.as_deref(), Some("refreshed"));
    // expires_at refreshed to the second value (later than the first).
    assert!(second.expires_at >= first.expires_at);
}

#[tokio::test]
async fn accept_offer_creates_role_grant_and_marks_offer_accepted() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    // a builtin-role offer needs a grantor who still holds a global admin
    fuz_testing::grant_role(&pool, grantor_actor, ROLE_ADMIN).await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    let result = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("accept ok");

    assert!(result.created);
    assert_eq!(result.offer.id, offer.id);
    assert!(result.offer.accepted_at.is_some());
    assert_eq!(
        result.offer.resulting_role_grant_id,
        Some(result.role_grant_id)
    );
    assert!(result.superseded_offers.is_empty());

    // Sanity: the role_grant row exists, binds the recipient actor +
    // role, and points back at the offer.
    let role_grant_row = client
        .query_one(
            "SELECT actor_id, role, source_offer_id FROM role_grant WHERE id = $1",
            &[&result.role_grant_id],
        )
        .await
        .expect("role_grant lookup");
    let actor_id: uuid::Uuid = role_grant_row.get(0);
    let role: String = role_grant_row.get(1);
    let source_offer_id: Option<uuid::Uuid> = role_grant_row.get(2);
    assert_eq!(actor_id, recipient_actor);
    assert_eq!(role, "admin");
    assert_eq!(source_offer_id, Some(offer.id));
}

/// An expired, unrevoked grant still holds the slot the offer confers: the
/// accept revokes it and mints a fresh grant, so `resulting_role_grant_id`
/// names a live grant rather than the dead one.
#[tokio::test]
async fn accept_offer_over_expired_grant_mints_fresh_grant() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;
    let past = SystemTime::now() - Duration::from_secs(60);
    let expired = query_create_role_grant(
        &client,
        CreateRoleGrantInput {
            expires_at: Some(past),
            ..CreateRoleGrantInput::new(recipient_actor, "teacher", None)
        },
    )
    .await
    .expect("seed expired grant");

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "teacher".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");
    let result = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("accept ok");

    assert_ne!(
        result.role_grant_id, expired.id,
        "the accept mints a fresh grant over the expired row",
    );
    let row = client
        .query_one(
            "SELECT revoked_at IS NULL, expires_at IS NULL, source_offer_id FROM role_grant WHERE id = $1",
            &[&result.role_grant_id],
        )
        .await
        .expect("resulting grant lookup");
    assert!(row.get::<_, bool>(0), "the resulting grant is unrevoked");
    assert!(row.get::<_, bool>(1), "and non-expiring");
    assert_eq!(row.get::<_, Option<uuid::Uuid>>(2), Some(offer.id));
    let reason: Option<String> = client
        .query_one(
            "SELECT revoked_reason FROM role_grant WHERE id = $1",
            &[&expired.id],
        )
        .await
        .expect("expired grant lookup")
        .get(0);
    assert_eq!(reason.as_deref(), Some("expired"));
}

#[tokio::test]
async fn accept_offer_idempotent_on_second_call() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    // a builtin-role offer needs a grantor who still holds a global admin
    fuz_testing::grant_role(&pool, grantor_actor, ROLE_ADMIN).await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    let first = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("first accept");
    let second = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("second accept idempotent");

    assert!(first.created);
    assert!(!second.created);
    assert_eq!(first.role_grant_id, second.role_grant_id);
}

#[tokio::test]
async fn accept_offer_rejects_terminal_offer() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    // Force the offer into a terminal `declined` state directly.
    client
        .execute(
            "UPDATE role_grant_offer SET declined_at = NOW() WHERE id = $1",
            &[&offer.id],
        )
        .await
        .expect("manual decline");

    let err = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect_err("terminal offer must reject");

    assert!(matches!(err, RoleGrantOfferError::AlreadyTerminal(id) if id == offer.id));
}

/// An accepted offer outlives a delete of its grant alone, keeping the id, and a
/// replay of the accept is refused as terminal.
///
/// Nothing in the spine deletes a grant alone; an operator's SQL can.
/// `resulting_role_grant_id` has no foreign key, so nothing sets it null, which
/// `role_grant_offer_role_grant_iff_accepted` refuses on an accepted offer. Twin
/// of the TS case.
#[tokio::test]
async fn an_accepted_offer_outlives_a_delete_of_its_grant() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    fuz_testing::grant_role(&pool, grantor_actor, ROLE_ADMIN).await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;
    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");
    let accept = || AcceptOfferInput {
        offer_id: offer.id,
        to_account_id: recipient_account,
        actor_id: recipient_actor,
    };
    let accepted = query_accept_offer(
        &client,
        accept(),
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("the accept");

    client
        .execute(
            "DELETE FROM role_grant WHERE id = $1",
            &[&accepted.role_grant_id],
        )
        .await
        .expect("the grant is deleted");

    let row = client
        .query_one(
            "SELECT resulting_role_grant_id, accepted_at IS NOT NULL
             FROM role_grant_offer WHERE id = $1",
            &[&offer.id],
        )
        .await
        .expect("the offer stands");
    assert_eq!(
        (row.get(0), row.get(1)),
        (Some(accepted.role_grant_id), true)
    );
    let err = query_accept_offer(
        &client,
        accept(),
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect_err("the replay is refused");
    assert!(matches!(err, RoleGrantOfferError::AlreadyTerminal(id) if id == offer.id));
}

#[tokio::test]
async fn accept_offer_rejects_expired_offer() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            // Create with a non-expired stamp first to satisfy the
            // initial CHECK; then manually backdate.
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    client
        .execute(
            "UPDATE role_grant_offer SET expires_at = NOW() - INTERVAL '1 minute' WHERE id = $1",
            &[&offer.id],
        )
        .await
        .expect("backdate expiry");

    let err = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect_err("expired offer must reject");

    assert!(matches!(err, RoleGrantOfferError::Expired(id) if id == offer.id));
}

#[tokio::test]
async fn accept_offer_rejects_wrong_actor_on_actor_targeted_offer() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    // a builtin-role offer needs a grantor who still holds a global admin
    fuz_testing::grant_role(&pool, grantor_actor, ROLE_ADMIN).await;
    let (recipient_account, primary_actor) = seed_account_actor(&pool, "primary").await;
    // Second actor on the same recipient account.
    let secondary_actor = seed_extra_actor(&pool, recipient_account, "secondary").await;

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: Some(primary_actor),
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("actor-targeted offer create");

    // Try to accept as the wrong actor on the same account.
    let err = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: secondary_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect_err("wrong actor must reject");

    assert!(matches!(err, RoleGrantOfferError::ActorMismatch(id) if id == offer.id));

    // The named actor can still accept.
    let ok_result = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient_account,
            actor_id: primary_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("named actor accepts");
    assert!(ok_result.created);
}

#[tokio::test]
async fn decline_offer_rejects_wrong_actor_on_actor_targeted_offer() {
    use fuz_auth::role_grant_offer_queries::{DeclineOfferInput, query_role_grant_offer_decline};

    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let (recipient_account, primary_actor) = seed_account_actor(&pool, "primary").await;
    let secondary_actor = seed_extra_actor(&pool, recipient_account, "secondary").await;

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: Some(primary_actor),
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("actor-targeted offer create");
    let decline_as = |actor_id| DeclineOfferInput {
        offer_id: offer.id,
        to_account_id: recipient_account,
        actor_id,
        reason: None,
    };

    let err = query_role_grant_offer_decline(&client, decline_as(secondary_actor))
        .await
        .expect_err("wrong actor must reject");
    assert!(matches!(err, RoleGrantOfferError::ActorMismatch(id) if id == offer.id));
    let pending: bool = client
        .query_one(
            "SELECT declined_at IS NULL FROM role_grant_offer WHERE id = $1",
            &[&offer.id],
        )
        .await
        .expect("read offer")
        .get(0);
    assert!(pending, "the refused decline left the offer pending");

    let declined = query_role_grant_offer_decline(&client, decline_as(primary_actor))
        .await
        .expect("named actor declines");
    assert!(declined.offer.declined_at.is_some());

    // terminal answers before mismatch, as on accept
    let err = query_role_grant_offer_decline(&client, decline_as(secondary_actor))
        .await
        .expect_err("a declined offer is terminal");
    assert!(matches!(err, RoleGrantOfferError::AlreadyTerminal(id) if id == offer.id));

    // expired answers before mismatch, as on accept
    let expiring = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient_account,
            to_actor_id: Some(primary_actor),
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("second actor-targeted offer create");
    client
        .execute(
            "UPDATE role_grant_offer SET expires_at = NOW() - interval '1 minute' WHERE id = $1",
            &[&expiring.id],
        )
        .await
        .expect("expire the offer");
    let err = query_role_grant_offer_decline(
        &client,
        DeclineOfferInput {
            offer_id: expiring.id,
            to_account_id: recipient_account,
            actor_id: secondary_actor,
            reason: None,
        },
    )
    .await
    .expect_err("an expired offer refuses a sibling as expired");
    assert!(matches!(err, RoleGrantOfferError::Expired(id) if id == expiring.id));
}

#[tokio::test]
async fn accept_offer_supersedes_sibling_pending_offers() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let (grantor_a_account, grantor_a_actor) = seed_account_actor(&pool, "grantor_a").await;
    let grantor_b_actor = seed_actor(&pool, "grantor_b").await;
    // a builtin-role offer needs a grantor who still holds a global admin
    fuz_testing::grant_role(&pool, grantor_a_actor, ROLE_ADMIN).await;
    fuz_testing::grant_role(&pool, grantor_b_actor, ROLE_ADMIN).await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;

    let offer_a = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_a_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer a");

    let offer_b = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_b_actor,
            to_account_id: recipient_account,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer b");

    // Accept A — B should be superseded with grantor_a's account_id
    // on the result.
    let result = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer_a.id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("accept offer a");

    assert!(result.created);
    assert_eq!(result.superseded_offers.len(), 1);
    let superseded = &result.superseded_offers[0];
    assert_eq!(superseded.offer.id, offer_b.id);
    // Grantor B's account is on the row (not A's — A is the accepter side).
    assert_ne!(superseded.from_account_id, grantor_a_account);

    // Sanity: row in DB shows superseded_at set on B.
    let b_row = client
        .query_one(
            "SELECT superseded_at IS NOT NULL FROM role_grant_offer WHERE id = $1",
            &[&offer_b.id],
        )
        .await
        .expect("offer b lookup");
    let b_superseded: bool = b_row.get(0);
    assert!(b_superseded);
}

#[tokio::test]
async fn decline_of_already_declined_offer_reports_terminal() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let recipient_ctx = handler_context(&recipient, &audit);

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor.actor.id,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    let params = json!({ "offer_id": offer.id });
    let declined = offer_dispatch(
        "role_grant_offer_decline",
        &params,
        &recipient_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("first decline");
    // the decline answers the terminal offer, as accept answers its own
    assert_eq!(declined["offer"]["id"], json!(offer.id));
    assert!(declined["offer"]["declined_at"].is_string());
    assert!(declined["offer"]["retracted_at"].is_null());

    // The retry (double-click, client retry) — the conditional UPDATE
    // misses on a row that exists AND belongs to the caller, the one
    // shape that reaches `classify_missed_transition`'s row-present
    // branch. Must surface as the terminal wire error, never a decode
    // panic.
    let err = offer_dispatch(
        "role_grant_offer_decline",
        &params,
        &recipient_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("declining a declined offer is terminal");

    assert_eq!(err.code, JsonrpcErrorCode::InvalidRequest);
    assert_eq!(
        err.data,
        Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_TERMINAL }))
    );
}

/// A pending offer past `expires_at` refuses its decline as accept refuses it:
/// 400 `role_grant_offer_expired`, the offer left undeclined.
#[tokio::test]
async fn decline_of_an_expired_offer_reports_expired() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let recipient_ctx = handler_context(&recipient, &audit);

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor.actor.id,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");
    client
        .execute(
            "UPDATE role_grant_offer SET expires_at = NOW() - interval '1 minute' WHERE id = $1",
            &[&offer.id],
        )
        .await
        .expect("expire the offer");

    let err = offer_dispatch(
        "role_grant_offer_decline",
        &json!({ "offer_id": offer.id }),
        &recipient_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("an expired offer refuses its decline");
    assert_eq!(err.code, JsonrpcErrorCode::InvalidRequest);
    assert_eq!(
        err.data,
        Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_EXPIRED }))
    );
    let undeclined: bool = client
        .query_one(
            "SELECT declined_at IS NULL FROM role_grant_offer WHERE id = $1",
            &[&offer.id],
        )
        .await
        .expect("read offer")
        .get(0);
    assert!(undeclined, "the refused decline left the offer undeclined");
}

#[tokio::test]
async fn retract_of_already_retracted_offer_reports_terminal() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let grantor_ctx = handler_context(&grantor, &audit);

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor.actor.id,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    let params = json!({ "offer_id": offer.id });
    let retracted = offer_dispatch(
        "role_grant_offer_retract",
        &params,
        &grantor_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("first retract");
    // the retract answers the terminal offer, as accept answers its own
    assert_eq!(retracted["offer"]["id"], json!(offer.id));
    assert!(retracted["offer"]["retracted_at"].is_string());
    assert!(retracted["offer"]["declined_at"].is_null());

    let err = offer_dispatch(
        "role_grant_offer_retract",
        &params,
        &grantor_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("retracting a retracted offer is terminal");

    assert_eq!(err.code, JsonrpcErrorCode::InvalidRequest);
    assert_eq!(
        err.data,
        Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_TERMINAL }))
    );
}

#[tokio::test]
async fn retract_of_accepted_offer_reports_terminal() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    // a builtin-role offer needs a grantor who still holds a global admin
    fuz_testing::grant_role(&pool, grantor.actor.id, ROLE_ADMIN).await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let grantor_ctx = handler_context(&grantor, &audit);

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor.actor.id,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient.account.id,
            actor_id: recipient.actor.id,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect("recipient accepts");

    // Grantor retracts an offer the recipient already took — the other
    // terminal column (`accepted_at`) on the same resolution path.
    let err = offer_dispatch(
        "role_grant_offer_retract",
        &json!({ "offer_id": offer.id }),
        &grantor_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("retracting an accepted offer is terminal");

    assert_eq!(err.code, JsonrpcErrorCode::InvalidRequest);
    assert_eq!(
        err.data,
        Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_TERMINAL }))
    );
}

/// Accept answers the two refusals every transition out of `pending` shares
/// the way decline and retract do: an offer the caller already declined is
/// the terminal `invalid_request`, and one that is not in the caller's inbox
/// — another account's, or no offer at all — is the masked `not_found`.
#[tokio::test]
async fn accept_reports_a_terminal_offer_and_masks_foreign_and_unknown_ones() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let stranger = seed_actor_context(&pool, "stranger").await;
    let recipient_ctx = handler_context(&recipient, &audit);
    let stranger_ctx = handler_context(&stranger, &audit);

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor.actor.id,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");
    let params = json!({ "offer_id": offer.id });

    // Still pending, and not the stranger's; then an id that never existed.
    for params in [&params, &json!({ "offer_id": uuid::Uuid::new_v4() })] {
        let err = offer_dispatch(
            "role_grant_offer_accept",
            params,
            &stranger_ctx,
            ActionDb::Pool(&client),
        )
        .await
        .expect_err("a stranger's accept must not succeed");
        assert_eq!(err.code, JsonrpcErrorCode::NotFound, "{params}");
        assert_eq!(
            err.data,
            Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_NOT_FOUND })),
            "{params}"
        );
    }
    assert!(
        is_pending(&client, offer.id).await,
        "the offer is untouched"
    );

    offer_dispatch(
        "role_grant_offer_decline",
        &params,
        &recipient_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("the recipient declines");
    let err = offer_dispatch(
        "role_grant_offer_accept",
        &params,
        &recipient_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("accepting a declined offer is terminal");
    assert_eq!(err.code, JsonrpcErrorCode::InvalidRequest);
    assert_eq!(
        err.data,
        Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_TERMINAL }))
    );
    // the stranger never learns the foreign offer is now terminal
    let err = offer_dispatch(
        "role_grant_offer_accept",
        &params,
        &stranger_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("a stranger's accept of a terminal offer must not succeed");
    assert_eq!(err.code, JsonrpcErrorCode::NotFound);
    assert_eq!(
        err.data,
        Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_NOT_FOUND }))
    );
}

#[tokio::test]
async fn decline_and_retract_mask_foreign_unknown_and_terminal_offers() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let stranger = seed_actor_context(&pool, "stranger").await;
    let recipient_ctx = handler_context(&recipient, &audit);
    let stranger_ctx = handler_context(&stranger, &audit);

    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor.actor.id,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");

    // The IDOR masks: a real, still-pending offer that belongs to
    // neither the stranger's inbox nor their outbox reads exactly like an
    // id that never existed. Both legs exercise the owner-filter
    // placeholder wiring on the terminal-state resolution query.
    for (method, params) in [
        ("role_grant_offer_decline", json!({ "offer_id": offer.id })),
        ("role_grant_offer_retract", json!({ "offer_id": offer.id })),
        (
            "role_grant_offer_decline",
            json!({ "offer_id": uuid::Uuid::new_v4() }),
        ),
        (
            "role_grant_offer_retract",
            json!({ "offer_id": uuid::Uuid::new_v4() }),
        ),
    ] {
        let err = offer_dispatch(method, &params, &stranger_ctx, ActionDb::Pool(&client))
            .await
            .expect_err("a stranger's offer verb must not succeed");
        assert_eq!(err.code, JsonrpcErrorCode::NotFound, "{method}");
        assert_eq!(
            err.data,
            Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_NOT_FOUND })),
            "{method}"
        );
    }

    // A terminal offer is masked too: the stranger never learns that a
    // foreign offer has been resolved (the owner filter, not the row's state,
    // decides between `not_found` and the terminal error).
    offer_dispatch(
        "role_grant_offer_decline",
        &json!({ "offer_id": offer.id }),
        &recipient_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("the recipient declines");
    for method in ["role_grant_offer_decline", "role_grant_offer_retract"] {
        let err = offer_dispatch(
            method,
            &json!({ "offer_id": offer.id }),
            &stranger_ctx,
            ActionDb::Pool(&client),
        )
        .await
        .expect_err("a stranger's verb on a terminal offer must not succeed");
        assert_eq!(err.code, JsonrpcErrorCode::NotFound, "{method}");
        assert_eq!(
            err.data,
            Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_NOT_FOUND })),
            "{method}"
        );
    }
}

/// The `metadata` of the one `event_type` audit row whose `metadata.<key>`
/// is `id`.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn audit_row_metadata(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    event_type: &str,
    key: &str,
    id: uuid::Uuid,
) -> Value {
    let row = client
        .query_one(
            "SELECT metadata::text FROM audit_log WHERE event_type = $1 AND metadata->>$2 = $3",
            &[&event_type, &key, &id.to_string()],
        )
        .await
        .expect("one audit row");
    serde_json::from_str(row.get::<_, &str>(0)).expect("metadata is JSON")
}

/// A decline or revoke without a reason records no `reason` key — absent, as
/// the TS spine writes it and the audit schema declares it, never `null`.
/// With one, the key carries it.
#[tokio::test]
async fn decline_and_revoke_audit_metadata_omit_an_absent_reason() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let recipient_ctx = handler_context(&recipient, &audit);

    // one pending offer at a time: a grantor's second pending offer of a
    // role to one account upserts the first
    for reason in [None, Some("not now")] {
        let offer_id =
            offer_directly(&client, grantor.actor.id, recipient.account.id, "admin").await;
        let mut params = json!({ "offer_id": offer_id });
        if let Some(reason) = reason {
            params["reason"] = json!(reason);
        }
        offer_dispatch(
            "role_grant_offer_decline",
            &params,
            &recipient_ctx,
            ActionDb::Pool(&client),
        )
        .await
        .expect("decline");
        let mut expected = json!({ "offer_id": offer_id, "role": "admin", "scope_id": null });
        if let Some(reason) = reason {
            expected["reason"] = json!(reason);
        }
        assert_eq!(
            audit_row_metadata(&client, "role_grant_offer_decline", "offer_id", offer_id).await,
            expected,
            "decline reason {reason:?}"
        );
    }

    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    // a second active admin, so the revokee's grant isn't the last admin's
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let admin_ctx = handler_context(&admin, &audit);
    let revokee_actor = seed_actor(&pool, "revokee").await;
    for reason in [None, Some("cleanup")] {
        let role_grant_id =
            seed_role_grant_direct(&pool, revokee_actor, ROLE_ADMIN, Some(admin.actor.id)).await;
        let mut params = json!({ "actor_id": revokee_actor, "role_grant_id": role_grant_id });
        if let Some(reason) = reason {
            params["reason"] = json!(reason);
        }
        offer_dispatch(
            "role_grant_revoke",
            &params,
            &admin_ctx,
            ActionDb::Pool(&client),
        )
        .await
        .expect("revoke");
        let mut expected = json!({
            "role": ROLE_ADMIN,
            "role_grant_id": role_grant_id,
            "scope_kind": null,
            "scope_id": null,
        });
        if let Some(reason) = reason {
            expected["reason"] = json!(reason);
        }
        assert_eq!(
            audit_row_metadata(&client, "role_grant_revoke", "role_grant_id", role_grant_id).await,
            expected,
            "revoke reason {reason:?}"
        );
    }
}

// --- builtin roles are global-only; scoped app-role assigns ----------------

/// **The escalation vector, handler-side.** A caller holding only a scoped
/// `admin` can't `role_grant_assign` anything — least of all a global `admin`
/// to itself. The dispatcher's gate refuses it first; the handler re-checks.
#[tokio::test]
async fn role_grant_assign_refuses_a_scoped_admin_caller() {
    let pool = fresh_db().await;
    let scoped_admin = with_grant(
        seed_actor_context(&pool, "scoped_admin").await,
        ROLE_ADMIN,
        Some(uuid::Uuid::new_v4()),
    );
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&scoped_admin, &audit);
    let client = pool.get().await.expect("pool.get");

    let err = offer_dispatch(
        "role_grant_assign",
        &json!({ "to_account_id": scoped_admin.account.id, "role": ROLE_ADMIN }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("a scoped admin can't assign");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), "insufficient_permissions");
    assert_eq!(
        count_grants(&client, scoped_admin.actor.id, ROLE_ADMIN, false).await,
        0,
        "no global admin grant was written"
    );
}

/// A builtin role is never granted with a scope: `role_grant_assign` refuses a
/// scoped `admin` (`-32602` `role_grant_builtin_scoped`) and still
/// answers a scoped `keeper` with the grant-path denial it always had.
#[tokio::test]
async fn role_grant_assign_refuses_a_scoped_builtin_role() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "recipient").await;
    let client = pool.get().await.expect("pool.get");
    let scope = uuid::Uuid::new_v4();

    let err = offer_dispatch(
        "role_grant_assign",
        &json!({
            "to_account_id": recipient_account,
            "role": ROLE_ADMIN,
            "scope_kind": "space",
            "scope_id": scope,
        }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("a scoped admin grant is refused");
    assert_eq!(err.code, JsonrpcErrorCode::InvalidParams);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_BUILTIN_SCOPED);
    assert_eq!(
        count_grants(&client, recipient_actor, ROLE_ADMIN, true).await,
        0
    );
    let keeper = offer_dispatch(
        "role_grant_assign",
        &json!({
            "to_account_id": recipient_account,
            "role": "keeper",
            "scope_kind": "space",
            "scope_id": scope,
        }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("keeper is never web-assignable");
    assert_eq!(keeper.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&keeper), ERROR_ROLE_NOT_WEB_GRANTABLE);
}

/// A consumer policy: an app role exists only scoped to a `classroom`. Records
/// every input it sees.
struct ClassroomScopedOnly(std::sync::Mutex<Vec<OfferCreateAuthorizeInput>>);

impl OfferCreateAuthorize for ClassroomScopedOnly {
    #[expect(
        clippy::expect_used,
        reason = "a test predicate outside a `#[test]` fn panics on a failed check"
    )]
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        input: &'a OfferCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        self.0.lock().expect("lock").push(input.clone());
        let admits = input.scope_kind.as_deref() == Some("classroom") && input.scope_id.is_some();
        Box::pin(async move { Ok(admits) })
    }
}

/// `role_grant_assign` runs the consumer's offer predicate: a grant it refuses
/// is refused with `role_grant_offer_not_authorized` — as offer-create refuses
/// it — and writes nothing; an admitted scoped grant lands, the predicate
/// having seen its `scope_kind`.
#[tokio::test]
async fn role_grant_assign_runs_the_offer_authorize_predicate() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "pupil").await;
    let client = pool.get().await.expect("pool.get");
    let registry = app_registry();
    let policy = ClassroomScopedOnly(std::sync::Mutex::new(Vec::new()));

    let global = json!({"to_account_id": recipient_account, "role": "teacher"});
    for method in ["role_grant_assign", "role_grant_offer_create"] {
        let err = RoleGrantOfferActionSpecs::dispatch(
            method,
            &global,
            &ctx,
            &ActionDb::Pool(&client),
            &policy,
            &registry,
        )
        .await
        .expect_err("the policy refuses an unscoped teacher");
        assert_eq!(err.code, JsonrpcErrorCode::Forbidden, "{method}");
        assert_eq!(
            reason(&err),
            ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED,
            "{method}"
        );
    }
    let written: i64 = client
        .query_one(
            "SELECT count(*) FROM role_grant WHERE actor_id = $1 AND role = 'teacher'",
            &[&recipient_actor],
        )
        .await
        .expect("count")
        .get(0);
    assert_eq!(written, 0, "the refused assign wrote no grant");

    policy.0.lock().expect("lock").clear();
    let scope = uuid::Uuid::new_v4();
    RoleGrantOfferActionSpecs::dispatch(
        "role_grant_assign",
        &json!({"to_account_id": recipient_account, "role": "teacher",
                "scope_kind": "classroom", "scope_id": scope}),
        &ctx,
        &ActionDb::Pool(&client),
        &policy,
        &registry,
    )
    .await
    .expect("the policy admits a classroom-scoped teacher");
    let seen = policy.0.lock().expect("lock");
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].scope_kind.as_deref(), Some("classroom"));
    assert_eq!(seen[0].scope_id, Some(scope));
    assert_eq!(seen[0].to_account_id, recipient_account);
}

/// A scoped **app** role assigns: the row carries the `(scope_kind, scope_id)`
/// pair the input named (satisfying `role_grant_scope_kind_paired`, where a
/// lone `scope_id` is a constraint violation), re-assigning is idempotent, and
/// the global grant of the same role is a distinct row.
#[tokio::test]
async fn role_grant_assign_scoped_app_role_writes_the_paired_scope() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "teacher").await;
    let client = pool.get().await.expect("pool.get");
    let registry = app_registry();
    let scope = uuid::Uuid::new_v4();
    let assign = |params: Value| {
        let ctx = &ctx;
        let client = &client;
        let registry = &registry;
        async move {
            RoleGrantOfferActionSpecs::dispatch(
                "role_grant_assign",
                &params,
                ctx,
                &ActionDb::Pool(client),
                &AdminOfferAuthorize,
                registry,
            )
            .await
        }
    };
    let scoped_params = json!({
        "to_account_id": recipient_account,
        "role": "teacher",
        "scope_kind": "classroom",
        "scope_id": scope,
    });

    let first = assign(scoped_params.clone()).await.expect("scoped assign");
    let row = client
        .query_one(
            "SELECT scope_kind, scope_id FROM role_grant WHERE id = $1::text::uuid",
            &[&first["role_grant_id"].as_str().expect("id")],
        )
        .await
        .expect("grant row");
    assert_eq!(
        row.get::<_, Option<String>>(0).as_deref(),
        Some("classroom")
    );
    assert_eq!(row.get::<_, Option<uuid::Uuid>>(1), Some(scope));

    // The audit row names the scope pair the grant carries.
    let audited_kind: Option<String> = client
        .query_one(
            "SELECT metadata->>'scope_kind' FROM audit_log
             WHERE event_type = 'role_grant_create' AND outcome = 'success'
               AND metadata->>'role_grant_id' = $1",
            &[&first["role_grant_id"].as_str().expect("id")],
        )
        .await
        .expect("audit row")
        .get(0);
    assert_eq!(audited_kind.as_deref(), Some("classroom"));

    let again = assign(scoped_params).await.expect("idempotent re-assign");
    assert_eq!(again["role_grant_id"], first["role_grant_id"]);

    let global = assign(json!({ "to_account_id": recipient_account, "role": "teacher" }))
        .await
        .expect("global assign");
    assert_ne!(global["role_grant_id"], first["role_grant_id"]);
    assert_eq!(
        count_grants(&client, recipient_actor, "teacher", true).await,
        1
    );
    assert_eq!(
        count_grants(&client, recipient_actor, "teacher", false).await,
        1
    );

    // A half-scoped input is `-32602`, never the paired-CHECK 500.
    let unpaired = assign(json!({
        "to_account_id": recipient_account,
        "role": "teacher",
        "scope_id": uuid::Uuid::new_v4(),
    }))
    .await
    .expect_err("scope_id without scope_kind");
    assert_invalid_input_params(&unpaired, None);
}

/// The index's `'GLOBAL'` token as a `scope_kind`, with the all-zeros uuid —
/// a global grant's key in the partial unique index — is off the scope-kind
/// grammar and refused `-32602` on an actor holding the role globally, not
/// the 500 of an idempotent re-select that misses; and it plants no row, so a
/// later global grant still lands.
#[tokio::test]
async fn role_grant_assign_refuses_the_index_token_as_a_scope_kind() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let (held_account, held_actor) = seed_account_actor(&pool, "held").await;
    let (fresh_account, fresh_actor) = seed_account_actor(&pool, "fresh").await;
    let client = pool.get().await.expect("pool.get");
    let registry = app_registry();
    let assign = |params: Value| {
        let ctx = &ctx;
        let client = &client;
        let registry = &registry;
        async move {
            RoleGrantOfferActionSpecs::dispatch(
                "role_grant_assign",
                &params,
                ctx,
                &ActionDb::Pool(client),
                &AdminOfferAuthorize,
                registry,
            )
            .await
        }
    };
    let token = |account: uuid::Uuid| {
        json!({
            "to_account_id": account,
            "role": "teacher",
            "scope_kind": "GLOBAL",
            "scope_id": "00000000-0000-0000-0000-000000000000",
        })
    };
    let kinds = |actor: uuid::Uuid| {
        let client = &client;
        async move {
            client
                .query(
                    "SELECT scope_kind FROM role_grant WHERE actor_id = $1 AND role = 'teacher'",
                    &[&actor],
                )
                .await
                .expect("grant rows")
                .iter()
                .map(|row| row.get::<_, Option<String>>(0))
                .collect::<Vec<_>>()
        }
    };

    assign(json!({ "to_account_id": held_account, "role": "teacher" }))
        .await
        .expect("global assign");
    let err = assign(token(held_account))
        .await
        .expect_err("the token on an actor holding the role globally");
    assert_invalid_input_params(&err, None);
    assert_eq!(kinds(held_actor).await, vec![None], "only the global grant");

    let err = assign(token(fresh_account))
        .await
        .expect_err("the token on a fresh actor");
    assert_invalid_input_params(&err, None);
    assign(json!({ "to_account_id": fresh_account, "role": "teacher" }))
        .await
        .expect("a later global assign lands");
    assert_eq!(
        kinds(fresh_actor).await,
        vec![None],
        "only the global grant"
    );
}

/// `role_grant_offer_create` refuses a scoped builtin role **before** the
/// injected predicate — even an admit-everything consumer authorizer can't
/// open that door — and writes no offer.
#[tokio::test]
async fn role_grant_offer_create_refuses_a_scoped_builtin_role() {
    let pool = fresh_db().await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&admin, &audit);
    let (recipient_account, _) = seed_account_actor(&pool, "recipient").await;
    let client = pool.get().await.expect("pool.get");

    let err = RoleGrantOfferActionSpecs::dispatch(
        "role_grant_offer_create",
        &json!({
            "to_account_id": recipient_account,
            "role": ROLE_ADMIN,
            "scope_kind": "space",
            "scope_id": uuid::Uuid::new_v4(),
        }),
        &ctx,
        &ActionDb::Pool(&client),
        &AdmitAll,
        &RoleRegistry::default(),
    )
    .await
    .expect_err("a scoped admin offer is refused");
    assert_eq!(err.code, JsonrpcErrorCode::InvalidParams);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_BUILTIN_SCOPED);
    let offers: i64 = client
        .query_one("SELECT count(*) FROM role_grant_offer", &[])
        .await
        .expect("offer count")
        .get(0);
    assert_eq!(offers, 0);
}

/// A pending scoped builtin offer — legacy data, since create refuses one —
/// never becomes a grant: the query refuses it (`BuiltinRefused` / `Scoped`), the verb
/// answers `role_grant_builtin_scoped`, and the offer stays pending.
#[tokio::test]
async fn accept_refuses_a_legacy_scoped_builtin_offer() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    let recipient = seed_actor_context(&pool, "recipient").await;

    // The query layer has no builtin guard on create (the verb does), so it
    // stands up the legacy row directly.
    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: ROLE_ADMIN.to_owned(),
            scope_kind: Some("space".to_owned()),
            scope_id: Some(uuid::Uuid::new_v4()),
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("legacy scoped admin offer");

    let direct = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: offer.id,
            to_account_id: recipient.account.id,
            actor_id: recipient.actor.id,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect_err("the query refuses it");
    assert!(matches!(
        direct,
        RoleGrantOfferError::BuiltinRefused { ref offer, refusal: BuiltinOfferRefusal::Scoped }
            if offer.role == ROLE_ADMIN
    ));

    let audit = build_audit(pool.clone());
    let ctx = handler_context(&recipient, &audit);
    let err = offer_dispatch(
        "role_grant_offer_accept",
        &json!({ "offer_id": offer.id }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("the verb refuses it");
    assert_eq!(err.code, JsonrpcErrorCode::InvalidRequest);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_BUILTIN_SCOPED);

    assert_eq!(
        count_grants(&client, recipient.actor.id, ROLE_ADMIN, true).await,
        0
    );
    let accepted: bool = client
        .query_one(
            "SELECT accepted_at IS NOT NULL FROM role_grant_offer WHERE id = $1",
            &[&offer.id],
        )
        .await
        .expect("offer row")
        .get(0);
    assert!(!accepted, "the offer stays pending");
}

/// Cross-account inbox reads are global-admin authority: a scoped `admin`
/// can't find or page another account's offers.
#[tokio::test]
async fn offer_inbox_reads_of_another_account_require_a_global_admin() {
    let pool = fresh_db().await;
    let scoped_admin = with_grant(
        seed_actor_context(&pool, "scoped_admin").await,
        ROLE_ADMIN,
        Some(uuid::Uuid::new_v4()),
    );
    let (other_account, _) = seed_account_actor(&pool, "other").await;
    let audit = build_audit(pool.clone());
    let ctx = handler_context(&scoped_admin, &audit);
    let client = pool.get().await.expect("pool.get");

    for method in ["role_grant_offer_find", "role_grant_offer_history"] {
        let err = offer_dispatch(
            method,
            &json!({ "account_id": other_account }),
            &ctx,
            ActionDb::Pool(&client),
        )
        .await
        .expect_err("a scoped admin can't read another inbox");
        assert_eq!(err.code, JsonrpcErrorCode::Forbidden, "{method}");
    }
}

/// Offering a builtin role is global-admin authority the spine decides, not
/// the consumer predicate: a caller whose only `admin` is scoped is refused a
/// **global** `admin` offer even under an admit-everything predicate (the
/// shape of a consumer answering with a scope-blind role check), while a
/// global admin still offers under the same predicate.
#[tokio::test]
async fn offering_a_builtin_role_requires_a_global_admin_caller() {
    let pool = fresh_db().await;
    let scoped_admin = with_grant(
        seed_actor_context(&pool, "scoped_admin").await,
        ROLE_ADMIN,
        Some(uuid::Uuid::new_v4()),
    );
    let global_admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let (puppet_account, _) = seed_account_actor(&pool, "puppet").await;
    let audit = build_audit(pool.clone());
    let client = pool.get().await.expect("pool.get");
    let offer_admin = |auth| {
        let ctx = handler_context(auth, &audit);
        let client = &client;
        async move {
            RoleGrantOfferActionSpecs::dispatch(
                "role_grant_offer_create",
                &json!({ "to_account_id": puppet_account, "role": ROLE_ADMIN }),
                &ctx,
                &ActionDb::Pool(client),
                &AdmitAll,
                &RoleRegistry::default(),
            )
            .await
        }
    };

    let err = offer_admin(&scoped_admin)
        .await
        .expect_err("a scoped admin can't offer a global admin");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED);
    let offers: i64 = client
        .query_one("SELECT count(*) FROM role_grant_offer", &[])
        .await
        .expect("offer count")
        .get(0);
    assert_eq!(offers, 0, "no offer was written");

    offer_admin(&global_admin)
        .await
        .expect("a global admin still offers admin");
}

/// Accepting a builtin-role offer re-checks the grantor: the grant is minted
/// only while the grantor holds an active **global** `admin`. A pending global
/// `admin` offer from a grantor whose only `admin` is scoped (an offer made
/// under a since-closed path) is refused and stays pending; once the grantor
/// holds the global grant, the same offer accepts.
#[tokio::test]
async fn accepting_a_builtin_offer_rechecks_the_grantor() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    fuz_testing::grant_scoped_role(
        &pool,
        grantor_actor,
        ROLE_ADMIN,
        "space",
        uuid::Uuid::new_v4(),
    )
    .await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let offer = query_role_grant_offer_create(
        &client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: recipient.account.id,
            to_actor_id: None,
            role: ROLE_ADMIN.to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("pending global admin offer");

    let audit = std::sync::Arc::new(AuditEmitter::new(pool.clone(), std::sync::Arc::default()));
    let ctx = handler_context(&recipient, &audit);
    let err = offer_dispatch(
        "role_grant_offer_accept",
        &json!({ "offer_id": offer.id }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("a grantor without a global admin confers nothing");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED);
    audit.drain_inflight().await;
    assert_eq!(
        accept_failure_reason(&client, offer.id).await.as_deref(),
        Some(ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED),
        "the refusal is audited as a failed accept"
    );
    assert_eq!(
        count_grants(&client, recipient.actor.id, ROLE_ADMIN, false).await,
        0
    );

    fuz_testing::grant_role(&pool, grantor_actor, ROLE_ADMIN).await;
    offer_dispatch(
        "role_grant_offer_accept",
        &json!({ "offer_id": offer.id }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("the refused offer stayed pending and now accepts");
    assert_eq!(
        count_grants(&client, recipient.actor.id, ROLE_ADMIN, false).await,
        1
    );
}

/// `keeper` is bootstrap-only: a pending offer of it never accepts, even from
/// a grantor who holds a global admin. The query refuses it
/// (`BootstrapOnly`), the verb answers the offer-create denial for a role no
/// offer may confer, the refusal is audited, and the offer stays pending.
#[tokio::test]
async fn accept_refuses_a_keeper_offer_even_from_a_global_admin() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "grantor").await;
    fuz_testing::grant_role(&pool, grantor_actor, ROLE_ADMIN).await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let offer_id = offer_directly(&client, grantor_actor, recipient.account.id, "keeper").await;

    let direct = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id,
            to_account_id: recipient.account.id,
            actor_id: recipient.actor.id,
        },
        &permissive_check(&ActionDb::Pool(&client)),
    )
    .await
    .expect_err("the query refuses a keeper offer");
    assert!(matches!(
        direct,
        RoleGrantOfferError::BuiltinRefused {
            refusal: BuiltinOfferRefusal::BootstrapOnly,
            ..
        }
    ));

    let audit = std::sync::Arc::new(AuditEmitter::new(pool.clone(), std::sync::Arc::default()));
    let ctx = handler_context(&recipient, &audit);
    let err = offer_dispatch(
        "role_grant_offer_accept",
        &json!({ "offer_id": offer_id }),
        &ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("the verb refuses a keeper offer");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE);
    audit.drain_inflight().await;
    assert_eq!(
        accept_failure_reason(&client, offer_id).await.as_deref(),
        Some(ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE)
    );
    assert_eq!(
        count_grants(&client, recipient.actor.id, "keeper", false).await,
        0
    );
    assert!(
        is_pending(&client, offer_id).await,
        "the offer stays pending"
    );
}

/// Every branch of the grantor re-check refuses an accept: a
/// grantor whose global `admin` was revoked, has expired, sits on a
/// tombstoned actor, or on a tombstoned account. Each offer stays pending.
#[tokio::test]
async fn accept_rechecks_every_grantor_branch() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let cases: [(&str, &str); 4] = [
        (
            "revoked",
            "UPDATE role_grant SET revoked_at = NOW() WHERE actor_id = $1",
        ),
        (
            "expired",
            "UPDATE role_grant SET expires_at = NOW() - INTERVAL '1 second' WHERE actor_id = $1",
        ),
        (
            "actor_tombstoned",
            "UPDATE actor SET deleted_at = NOW() WHERE id = $1",
        ),
        (
            "account_tombstoned",
            "UPDATE account SET deleted_at = NOW()
             WHERE id = (SELECT account_id FROM actor WHERE id = $1)",
        ),
    ];
    for (label, lapse) in cases {
        let grantor_actor = seed_actor(&pool, &format!("grantor_{label}")).await;
        fuz_testing::grant_role(&pool, grantor_actor, ROLE_ADMIN).await;
        let (recipient_account, recipient_actor) =
            seed_account_actor(&pool, &format!("recipient_{label}")).await;
        let offer_id = offer_directly(&client, grantor_actor, recipient_account, ROLE_ADMIN).await;
        client
            .execute(lapse, &[&grantor_actor])
            .await
            .expect("lapse the grantor");

        let err = query_accept_offer(
            &client,
            AcceptOfferInput {
                offer_id,
                to_account_id: recipient_account,
                actor_id: recipient_actor,
            },
            &permissive_check(&ActionDb::Pool(&client)),
        )
        .await
        .expect_err(label);
        assert!(
            matches!(err, RoleGrantOfferError::GrantorNotAuthorized(_)),
            "{label}: {err:?}"
        );
        assert!(
            is_pending(&client, offer_id).await,
            "{label}: stays pending"
        );
        assert_eq!(
            count_grants(&client, recipient_actor, ROLE_ADMIN, false).await,
            0,
            "{label}"
        );
    }
}

/// The grantor re-check covers app roles too: under the default admin-only
/// policy, an app-role offer from a grantor who holds no admin is refused at
/// accept and stays pending — `reauthorize` defaults to `authorize`.
#[tokio::test]
async fn accept_of_an_app_role_offer_rechecks_the_default_policy() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "teacher").await;
    let (recipient_account, recipient_actor) = seed_account_actor(&pool, "student").await;
    let offer_id = offer_directly(&client, grantor_actor, recipient_account, "student").await;

    let db = ActionDb::Pool(&client);
    let check = OfferGrantorCheck {
        authorize: &AdminOfferAuthorize,
        roles: &common::PERMISSIVE_ROLES,
        db: &db,
    };
    let err = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id,
            to_account_id: recipient_account,
            actor_id: recipient_actor,
        },
        &check,
    )
    .await
    .expect_err("the grantor holds no admin");
    assert!(
        matches!(err, RoleGrantOfferError::GrantorNotAuthorized(_)),
        "{err:?}"
    );
    assert!(is_pending(&client, offer_id).await, "stays pending");
    assert_eq!(
        count_grants(&client, recipient_actor, "student", false).await,
        0
    );
}

/// A predicate whose `reauthorize` admits what its `authorize` refuses — the
/// shape of a consumer whose own verb mints offers its RPC policy wouldn't.
struct ReauthorizeOnly;

impl OfferCreateAuthorize for ReauthorizeOnly {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        _input: &'a OfferCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        Box::pin(async { Ok(false) })
    }

    fn reauthorize<'a>(
        &'a self,
        grantor: &'a RequestActorContext,
        input: &'a OfferCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        // the grantor holds the offered role at the offer's scope
        let admits = grantor.has_scoped_role(&input.role, input.scope_id);
        Box::pin(async move { Ok(admits) })
    }
}

/// The accept asks `reauthorize`, not `authorize`, and judges the grantor's
/// grants as they stand at accept: an offer whose grantor holds the role
/// accepts, and once that grant lapses the next offer is refused.
#[tokio::test]
async fn accept_asks_reauthorize_against_the_grantors_current_grants() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let grantor_actor = seed_actor(&pool, "lead").await;
    let held = seed_role_grant_direct(&pool, grantor_actor, "student", None).await;
    let (first_account, first_actor) = seed_account_actor(&pool, "first").await;
    let (second_account, second_actor) = seed_account_actor(&pool, "second").await;
    let first = offer_directly(&client, grantor_actor, first_account, "student").await;
    let second = offer_directly(&client, grantor_actor, second_account, "student").await;

    let db = ActionDb::Pool(&client);
    let check = OfferGrantorCheck {
        authorize: &ReauthorizeOnly,
        roles: &common::PERMISSIVE_ROLES,
        db: &db,
    };
    let accepted = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: first,
            to_account_id: first_account,
            actor_id: first_actor,
        },
        &check,
    )
    .await
    .expect("the grantor holds the role");
    assert!(accepted.created);

    client
        .execute(
            "UPDATE role_grant SET expires_at = NOW() - INTERVAL '1 second' WHERE id = $1",
            &[&held],
        )
        .await
        .expect("lapse the grantor's grant");
    let err = query_accept_offer(
        &client,
        AcceptOfferInput {
            offer_id: second,
            to_account_id: second_account,
            actor_id: second_actor,
        },
        &check,
    )
    .await
    .expect_err("an expired grant confers nothing");
    assert!(
        matches!(err, RoleGrantOfferError::GrantorNotAuthorized(_)),
        "{err:?}"
    );
    assert!(is_pending(&client, second).await, "stays pending");
}

/// How many `audit_log` rows there are, of any event.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn count_audit_rows(client: &(impl deadpool_postgres::GenericClient + ?Sized)) -> i64 {
    client
        .query_one("SELECT count(*) FROM audit_log", &[])
        .await
        .expect("count audit_log")
        .get(0)
}

/// Role strings outside the `RoleName` grammar: an authenticated caller can
/// send any of them as a grant input's `role`.
fn off_grammar_roles() -> Vec<String> {
    vec![
        String::new(),
        "Admin".to_owned(),
        "not a role".to_owned(),
        "role-name".to_owned(),
        "_admin".to_owned(),
        "admin_".to_owned(),
        "ad__min".to_owned(),
        "admin\n".to_owned(),
        "r\u{f4}le".to_owned(),
        format!("{} ", "x".repeat(64 * 1024)),
    ]
}

/// A `role` outside the role-name grammar is a malformed input on both grant
/// verbs — `invalid_params` with no `reason`, the answer the twin's `RoleName`
/// input schema gives — refused before any gate that audits its refusal, so
/// the string a caller chose never reaches `audit_log`. A well-formed role
/// that is not grantable is still the audited denial.
#[tokio::test]
async fn an_off_grammar_role_is_invalid_params_and_is_not_audited() {
    let pool = fresh_db().await;
    let caller = seed_actor_context(&pool, "caller").await;
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let (recipient_account, _) = seed_account_actor(&pool, "recipient").await;
    let audit = std::sync::Arc::new(AuditEmitter::new(pool.clone(), std::sync::Arc::default()));
    let caller_ctx = handler_context(&caller, &audit);
    let admin_ctx = handler_context(&admin, &audit);
    let client = pool.get().await.expect("pool.get");
    audit.drain_inflight().await;
    let before = count_audit_rows(&client).await;

    for role in off_grammar_roles() {
        for (method, ctx) in [
            ("role_grant_offer_create", &caller_ctx),
            ("role_grant_offer_create", &admin_ctx),
            ("role_grant_assign", &admin_ctx),
        ] {
            let err = offer_dispatch(
                method,
                &json!({ "to_account_id": recipient_account, "role": role }),
                ctx,
                ActionDb::Pool(&client),
            )
            .await
            .expect_err(&format!(
                "{method} refuses an off-grammar role: {:?}",
                role.chars().take(32).collect::<String>()
            ));
            assert_invalid_input_params(&err, None);
        }
    }
    audit.drain_inflight().await;
    assert_eq!(
        count_audit_rows(&client).await,
        before,
        "a malformed role wrote an audit row"
    );

    // Well-formed and not grantable: the denial, with its forensic row.
    let err = offer_dispatch(
        "role_grant_offer_create",
        &json!({ "to_account_id": recipient_account, "role": "no_such_role" }),
        &caller_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("an unregistered role is not grantable");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_OFFER_ROLE_NOT_GRANTABLE);
    audit.drain_inflight().await;
    let row = client
        .query_one(
            "SELECT metadata->>'role' FROM audit_log
             WHERE event_type = 'role_grant_offer_create' AND outcome = 'failure'",
            &[],
        )
        .await
        .expect("the one failed create row");
    assert_eq!(row.get::<_, String>(0), "no_such_role");
    assert_eq!(count_audit_rows(&client).await, before + 1);
}

/// Counts what a handler queues for after its commit — the audit listener
/// fan-out, the WS notifications, and any connection close all go through it.
#[derive(Default)]
struct CountingPostCommit(std::sync::atomic::AtomicUsize);

impl fuz_auth::AuditPostCommit for CountingPostCommit {
    fn queue_notify(&self, _notify: fuz_auth::AuditNotifyFn) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    fn queue_close(
        &self,
        _closer: &std::sync::Arc<dyn fuz_auth::ConnectionCloser>,
        _target: fuz_auth::ConnectionCloseTarget,
    ) {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// An admin offer from `grantor` to `recipient`, accepted once through the verb.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn offer_accepted_once(
    client: &deadpool_postgres::Client,
    grantor: &RequestActorContext,
    recipient_ctx: &AuthenticatedActionContext<'_>,
) -> (uuid::Uuid, Value) {
    let offer = query_role_grant_offer_create(
        client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor.actor.id,
            to_account_id: recipient_ctx.auth.account.id,
            to_actor_id: None,
            role: "admin".to_owned(),
            scope_kind: None,
            scope_id: None,
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("offer create");
    let accepted = offer_dispatch(
        "role_grant_offer_accept",
        &json!({ "offer_id": offer.id }),
        recipient_ctx,
        ActionDb::Pool(client),
    )
    .await
    .expect("first accept");
    (offer.id, accepted)
}

/// Re-accepting an accepted offer whose grant still stands answers the same
/// grant and writes nothing: no audit row, nothing queued for after the
/// commit (no audit fan-out, no `role_grant_offer_accepted` to the grantor).
#[tokio::test]
async fn accept_replay_answers_the_same_grant_and_writes_nothing() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    fuz_testing::grant_role(&pool, grantor.actor.id, ROLE_ADMIN).await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let first_post_commit = CountingPostCommit::default();
    let mut first_ctx = handler_context(&recipient, &audit);
    first_ctx.post_commit = &first_post_commit;
    let (offer_id, accepted) = offer_accepted_once(&client, &grantor, &first_ctx).await;
    assert!(
        first_post_commit
            .0
            .load(std::sync::atomic::Ordering::SeqCst)
            > 0,
        "the accept itself queues its fan-out"
    );
    let rows_after_accept = count_audit_rows(&client).await;

    let replay_post_commit = CountingPostCommit::default();
    let mut replay_ctx = handler_context(&recipient, &audit);
    replay_ctx.post_commit = &replay_post_commit;
    let replayed = offer_dispatch(
        "role_grant_offer_accept",
        &json!({ "offer_id": offer_id }),
        &replay_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("a replay of a held grant succeeds");

    assert_eq!(replayed["role_grant_id"], accepted["role_grant_id"]);
    assert_eq!(count_audit_rows(&client).await, rows_after_accept);
    assert_eq!(
        replay_post_commit
            .0
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a replay queues no audit fan-out and no notification"
    );
}

/// Once the grant an accept minted is revoked, replaying the accept is
/// terminal — never an OK carrying the revoked grant's id.
#[tokio::test]
async fn accept_replay_after_the_grant_is_revoked_is_terminal() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let grantor = seed_actor_context(&pool, "grantor").await;
    fuz_testing::grant_role(&pool, grantor.actor.id, ROLE_ADMIN).await;
    let recipient = seed_actor_context(&pool, "recipient").await;
    let recipient_ctx = handler_context(&recipient, &audit);
    let (offer_id, accepted) = offer_accepted_once(&client, &grantor, &recipient_ctx).await;
    let role_grant_id: uuid::Uuid = accepted["role_grant_id"]
        .as_str()
        .and_then(|id| id.parse().ok())
        .expect("role_grant_id");
    client
        .execute(
            "UPDATE role_grant SET revoked_at = NOW() WHERE id = $1",
            &[&role_grant_id],
        )
        .await
        .expect("revoke");
    let rows_after_revoke = count_audit_rows(&client).await;

    let err = offer_dispatch(
        "role_grant_offer_accept",
        &json!({ "offer_id": offer_id }),
        &recipient_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect_err("a replay after revoke must be refused");

    assert_eq!(err.code, JsonrpcErrorCode::InvalidRequest);
    assert_eq!(
        err.data,
        Some(json!({ "reason": ERROR_ROLE_GRANT_OFFER_TERMINAL }))
    );
    assert_eq!(count_audit_rows(&client).await, rows_after_revoke);
}

// --- role_grant_revoke: the revokee's outgoing offers, the admin guards ----

/// Whether the offer is still pending (no terminal column set).
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn offer_is_open(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    offer_id: uuid::Uuid,
) -> bool {
    client
        .query_one(
            "SELECT accepted_at IS NULL AND declined_at IS NULL
                AND retracted_at IS NULL AND superseded_at IS NULL
             FROM role_grant_offer WHERE id = $1",
            &[&offer_id],
        )
        .await
        .expect("offer row")
        .get(0)
}

/// Revoking the grant that authorized the revokee's offers supersedes them —
/// the re-check refuses each against the grants it keeps — each audited
/// `role_grant_revoked` with the revoked grant as its cause. Another
/// grantor's offer and the revokee's decided offers are untouched.
#[tokio::test]
async fn role_grant_revoke_supersedes_the_revokees_outgoing_offers() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let admin_ctx = handler_context(&admin, &audit);
    let grantor = seed_actor_context(&pool, "revoked_grantor").await;
    let grant = seed_role_grant_direct(&pool, grantor.actor.id, ROLE_ADMIN, None).await;
    let (recipient_a, _) = seed_account_actor(&pool, "recipient_a").await;
    let (recipient_b, _) = seed_account_actor(&pool, "recipient_b").await;

    let outgoing = [
        offer_directly(&client, grantor.actor.id, recipient_a, ROLE_ADMIN).await,
        offer_directly(&client, grantor.actor.id, recipient_b, ROLE_ADMIN).await,
    ];
    let declined = offer_directly(&client, grantor.actor.id, admin.account.id, ROLE_ADMIN).await;
    client
        .execute(
            "UPDATE role_grant_offer SET declined_at = NOW() WHERE id = $1",
            &[&declined],
        )
        .await
        .expect("decline");
    let control = offer_directly(&client, admin.actor.id, recipient_a, ROLE_ADMIN).await;

    offer_dispatch(
        "role_grant_revoke",
        &json!({"actor_id": grantor.actor.id, "role_grant_id": grant}),
        &admin_ctx,
        ActionDb::Pool(&client),
    )
    .await
    .expect("revoke");

    for offer in outgoing {
        assert!(
            !offer_is_open(&client, offer).await,
            "the revokee's offer is superseded"
        );
        let superseded: bool = client
            .query_one(
                "SELECT superseded_at IS NOT NULL FROM role_grant_offer WHERE id = $1",
                &[&offer],
            )
            .await
            .expect("offer")
            .get(0);
        assert!(superseded);
        let metadata =
            audit_row_metadata(&client, "role_grant_offer_supersede", "offer_id", offer).await;
        assert_eq!(metadata["reason"], json!("role_grant_revoked"));
        assert_eq!(metadata["cause_id"], json!(grant.to_string()));
    }
    assert!(
        offer_is_open(&client, control).await,
        "another grantor's offer stays pending"
    );
    let declined_superseded: bool = client
        .query_one(
            "SELECT superseded_at IS NOT NULL FROM role_grant_offer WHERE id = $1",
            &[&declined],
        )
        .await
        .expect("declined")
        .get(0);
    assert!(!declined_superseded, "a decided offer is left as it was");
}

/// `role_grant_revoke` refuses the keeper account's global `admin` grant — no
/// web path grants it back — and the last active admin's; a second active
/// admin lifts the last-admin guard, never the keeper one. A refusal leaves
/// the grant active.
#[tokio::test]
async fn role_grant_revoke_guards_the_keeper_and_the_last_admin() {
    use fuz_auth::role::ROLE_KEEPER;
    use fuz_auth::role_grant_offer_action_specs::{
        ERROR_CANNOT_REVOKE_KEEPER_ADMIN, ERROR_CANNOT_REVOKE_LAST_ADMIN,
    };
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    // the caller holds admin in memory only: the DB's admins are seeded below
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let admin_ctx = handler_context(&admin, &audit);
    let revoke = |actor_id: uuid::Uuid, role_grant_id: uuid::Uuid| {
        let admin_ctx = &admin_ctx;
        let client = &client;
        async move {
            offer_dispatch(
                "role_grant_revoke",
                &json!({"actor_id": actor_id, "role_grant_id": role_grant_id}),
                admin_ctx,
                ActionDb::Pool(client),
            )
            .await
        }
    };
    let active = |role_grant_id: uuid::Uuid| {
        let client = &client;
        async move {
            client
                .query_one(
                    "SELECT revoked_at IS NULL FROM role_grant WHERE id = $1",
                    &[&role_grant_id],
                )
                .await
                .expect("grant")
                .get::<_, bool>(0)
        }
    };

    // the keeper, the only admin: the keeper guard answers first
    let keeper_actor = seed_actor(&pool, "the_keeper").await;
    seed_role_grant_direct(&pool, keeper_actor, ROLE_KEEPER, None).await;
    let keeper_admin = seed_role_grant_direct(&pool, keeper_actor, ROLE_ADMIN, None).await;
    let err = revoke(keeper_actor, keeper_admin)
        .await
        .expect_err("keeper");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_CANNOT_REVOKE_KEEPER_ADMIN);
    assert!(active(keeper_admin).await);

    // a sole non-keeper admin (the keeper's admin aside, tombstoned here so it
    // doesn't count)
    client
        .execute(
            "UPDATE account SET deleted_at = NOW()
             WHERE id = (SELECT account_id FROM actor WHERE id = $1)",
            &[&keeper_actor],
        )
        .await
        .expect("tombstone the keeper");
    let sole_actor = seed_actor(&pool, "sole_admin").await;
    let sole_admin = seed_role_grant_direct(&pool, sole_actor, ROLE_ADMIN, None).await;
    let err = revoke(sole_actor, sole_admin)
        .await
        .expect_err("last admin");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_CANNOT_REVOKE_LAST_ADMIN);
    assert!(active(sole_admin).await);

    // a second active admin lifts the last-admin guard
    let second_actor = seed_actor(&pool, "second_admin").await;
    seed_role_grant_direct(&pool, second_actor, ROLE_ADMIN, None).await;
    revoke(sole_actor, sole_admin)
        .await
        .expect("not the last admin now");
    assert!(!active(sole_admin).await);

    // and never the keeper's: with other admins around it still refuses
    client
        .execute(
            "UPDATE account SET deleted_at = NULL
             WHERE id = (SELECT account_id FROM actor WHERE id = $1)",
            &[&keeper_actor],
        )
        .await
        .expect("restore the keeper");
    let err = revoke(keeper_actor, keeper_admin)
        .await
        .expect_err("keeper again");
    assert_eq!(reason(&err), ERROR_CANNOT_REVOKE_KEEPER_ADMIN);
    assert!(active(keeper_admin).await);
}

/// The last-admin guard counts admin accounts without the grant being revoked:
/// on the sole admin account, an admin grant on a second actor — active or
/// tombstoned — goes while the first actor's remains, and the last remaining
/// one is refused.
#[tokio::test]
async fn role_grant_revoke_last_admin_counts_without_the_revoked_grant() {
    use fuz_auth::role_grant_offer_action_specs::ERROR_CANNOT_REVOKE_LAST_ADMIN;
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    // the caller holds admin in memory only: the DB's admins are seeded below
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let admin_ctx = handler_context(&admin, &audit);
    let revoke = |actor_id: uuid::Uuid, role_grant_id: uuid::Uuid| {
        let admin_ctx = &admin_ctx;
        let client = &client;
        async move {
            offer_dispatch(
                "role_grant_revoke",
                &json!({"actor_id": actor_id, "role_grant_id": role_grant_id}),
                admin_ctx,
                ActionDb::Pool(client),
            )
            .await
        }
    };
    let active = |role_grant_id: uuid::Uuid| {
        let client = &client;
        async move {
            client
                .query_one(
                    "SELECT revoked_at IS NULL FROM role_grant WHERE id = $1",
                    &[&role_grant_id],
                )
                .await
                .expect("grant")
                .get::<_, bool>(0)
        }
    };

    // the sole admin account, its admin grant on three actors
    let (account_id, first_actor) = seed_account_actor(&pool, "multi_actor_admin").await;
    let first_admin = seed_role_grant_direct(&pool, first_actor, ROLE_ADMIN, None).await;
    let second_actor = seed_extra_actor(&pool, account_id, "second_persona").await;
    let second_admin = seed_role_grant_direct(&pool, second_actor, ROLE_ADMIN, None).await;
    let tombstoned_actor = seed_extra_actor(&pool, account_id, "tombstoned_persona").await;
    let tombstoned_admin = seed_role_grant_direct(&pool, tombstoned_actor, ROLE_ADMIN, None).await;
    client
        .execute(
            "UPDATE actor SET deleted_at = NOW() WHERE id = $1",
            &[&tombstoned_actor],
        )
        .await
        .expect("tombstone the actor");

    revoke(tombstoned_actor, tombstoned_admin)
        .await
        .expect("a tombstoned actor's grant, an active admin remaining");
    assert!(!active(tombstoned_admin).await);

    revoke(second_actor, second_admin)
        .await
        .expect("the first actor's grant keeps the account an admin");
    assert!(!active(second_admin).await);

    let err = revoke(first_actor, first_admin)
        .await
        .expect_err("the last remaining admin grant");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_CANNOT_REVOKE_LAST_ADMIN);
    assert!(active(first_admin).await);
}

/// Revoking a global `admin` grant, by another admin or by its holder, deletes
/// the unclaimed invites that actor issued, each with an `invite_delete` row as
/// the revoker's, and answers how many. A claimed invite, one of the account's
/// other admin actor and one of another account stay, and a revoke of another
/// role touches none and answers no count. Twin of
/// `role_grant_offer_actions.revoke_invites.db.test.ts`.
#[tokio::test]
async fn revoking_admin_deletes_the_actors_unclaimed_invites() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let roles = app_registry();
    let invite = async |username: &str, created_by: uuid::Uuid| -> uuid::Uuid {
        fuz_auth::query_create_invite(
            &client,
            fuz_auth::CreateInviteInput {
                email: None,
                username: Some(username),
                created_by,
            },
        )
        .await
        .expect("invite")
        .id
    };
    let invite_ids = async || -> Vec<uuid::Uuid> {
        client
            .query("SELECT id FROM invite ORDER BY id", &[])
            .await
            .expect("invites")
            .iter()
            .map(|row| row.get(0))
            .collect()
    };
    let revoke = async |caller: &RequestActorContext, actor_id: uuid::Uuid, grant: uuid::Uuid| {
        RoleGrantOfferActionSpecs::dispatch(
            "role_grant_revoke",
            &json!({"actor_id": actor_id, "role_grant_id": grant}),
            &handler_context(caller, &audit),
            &ActionDb::Pool(&client),
            &AdminOfferAuthorize,
            &roles,
        )
        .await
        .expect("revoke")
    };
    let mut kept = vec![invite("kept_admin", admin.actor.id).await];

    for by_self in [false, true] {
        let issuer = with_grant(
            seed_actor_context(&pool, &format!("demoted_{by_self}")).await,
            ROLE_ADMIN,
            None,
        );
        let issuer_actor = issuer.actor.id;
        let admin_grant = seed_role_grant_direct(&pool, issuer_actor, ROLE_ADMIN, None).await;
        let persona = seed_extra_actor(&pool, issuer.account.id, "persona").await;
        seed_role_grant_direct(&pool, persona, ROLE_ADMIN, None).await;
        let teacher = seed_role_grant_direct(&pool, issuer_actor, "teacher", None).await;
        let unclaimed = [
            invite(&format!("unclaimed_a_{by_self}"), issuer_actor).await,
            invite(&format!("unclaimed_b_{by_self}"), issuer_actor).await,
        ];
        let claimed = invite(&format!("claimed_{by_self}"), issuer_actor).await;
        assert!(
            fuz_auth::query_invite_claim_unscoped(&client, &claimed, &admin.account.id)
                .await
                .expect("claim")
        );
        kept.push(claimed);
        kept.push(invite(&format!("kept_persona_{by_self}"), persona).await);
        kept.sort();

        let output = revoke(&admin, issuer_actor, teacher).await;
        assert_eq!(output, json!({"ok": true, "revoked": true}));
        assert_eq!(invite_ids().await.len(), kept.len() + unclaimed.len());

        let caller = if by_self { &issuer } else { &admin };
        let output = revoke(caller, issuer_actor, admin_grant).await;
        assert_eq!(
            output,
            json!({"ok": true, "revoked": true, "invites_deleted": 2})
        );
        assert_eq!(invite_ids().await, kept);
        for id in unclaimed {
            let rows: Vec<(Option<uuid::Uuid>, Option<uuid::Uuid>)> = client
                .query(
                    "SELECT actor_id, account_id FROM audit_log
                     WHERE event_type = 'invite_delete' AND metadata->>'invite_id' = $1",
                    &[&id.to_string()],
                )
                .await
                .expect("audit rows")
                .iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect();
            assert_eq!(rows, vec![(Some(caller.actor.id), Some(caller.account.id))]);
        }
    }
}

/// Two concurrent `role_grant_revoke`s of each other's global `admin` grant,
/// the last two admin accounts: the last-admin guard's locked count serializes
/// them, so exactly one lands and the other is refused 403
/// `cannot_revoke_last_admin` — never a deadlock surfacing as an internal
/// error. A holder transaction locks both accounts first so both revokes park
/// inside the guard's count, then releases them together. Twin of `fuz_app`'s
/// `role_grant_offer_actions.revoke_race.db.test.ts`.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn cross_revokes_of_the_last_two_admins_serialize() {
    use fuz_auth::role_grant_offer_action_specs::ERROR_CANNOT_REVOKE_LAST_ADMIN;
    let pool = fresh_postgres_db().await;
    let audit = build_audit(pool.clone());
    // the caller holds admin in memory only: the DB's admins are seeded below
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let admin_ctx = handler_context(&admin, &audit);
    let (one_account, one_actor) = seed_account_actor(&pool, "cross_admin_one").await;
    let one_admin = seed_role_grant_direct(&pool, one_actor, ROLE_ADMIN, None).await;
    let (two_account, two_actor) = seed_account_actor(&pool, "cross_admin_two").await;
    let two_admin = seed_role_grant_direct(&pool, two_actor, ROLE_ADMIN, None).await;

    // hold both accounts so each revoke parks inside the guard's locked count
    let mut holder_client = pool.get().await.expect("pool.get");
    let holder = holder_client.transaction().await.expect("begin");
    holder
        .execute(
            "SELECT id FROM account WHERE id = ANY($1) FOR UPDATE",
            &[&vec![one_account, two_account]],
        )
        .await
        .expect("hold the accounts");

    let revoke = |actor_id: uuid::Uuid, role_grant_id: uuid::Uuid| {
        let pool = pool.clone();
        let admin_ctx = &admin_ctx;
        async move {
            let mut client = pool.get().await.expect("pool.get");
            let tx = client.transaction().await.expect("begin");
            let result = offer_dispatch(
                "role_grant_revoke",
                &json!({"actor_id": actor_id, "role_grant_id": role_grant_id}),
                admin_ctx,
                ActionDb::Tx(&tx),
            )
            .await;
            if result.is_ok() {
                tx.commit().await.expect("commit");
            } else {
                tx.rollback().await.expect("rollback");
            }
            result
        }
    };
    let release = async {
        until_lock_waiters(&pool, 2, "both revokes wait on the holder's row locks").await;
        holder.commit().await.expect("release");
    };
    let (first, second, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            revoke(two_actor, two_admin),
            revoke(one_actor, one_admin),
            release
        )
    })
    .await
    .expect("the revokes complete");

    let results = [first, second];
    assert_eq!(
        results.iter().filter(|r| r.is_ok()).count(),
        1,
        "exactly one revoke lands: {results:?}"
    );
    let refusal = results
        .iter()
        .find_map(|r| r.as_ref().err())
        .expect("one refusal");
    assert_eq!(refusal.code, JsonrpcErrorCode::Forbidden, "{refusal:?}");
    assert_eq!(reason(refusal), ERROR_CANNOT_REVOKE_LAST_ADMIN);

    let active: i64 = query_scalar(
        &pool,
        "SELECT count(*) FROM role_grant WHERE id = ANY($1) AND revoked_at IS NULL",
        &[&vec![one_admin, two_admin]],
    )
    .await;
    assert_eq!(active, 1, "one admin grant survives");
}

/// `role_grant_revoke` of `role_grant_id` on `actor_id` by `admin_ctx`, in its
/// own transaction, committed on success.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn revoke_in_tx(
    pool: &fuz_db::Pool,
    admin_ctx: &AuthenticatedActionContext<'_>,
    actor_id: uuid::Uuid,
    role_grant_id: uuid::Uuid,
) -> Result<Value, JsonrpcError> {
    let mut client = pool.get().await.expect("pool.get");
    let tx = client.transaction().await.expect("begin");
    let result = offer_dispatch(
        "role_grant_revoke",
        &json!({"actor_id": actor_id, "role_grant_id": role_grant_id}),
        admin_ctx,
        ActionDb::Tx(&tx),
    )
    .await;
    if result.is_ok() {
        tx.commit().await.expect("commit");
    } else {
        tx.rollback().await.expect("rollback");
    }
    result
}

/// The live admin accounts: an active global `admin` grant on an active actor
/// of an active account.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn live_admin_accounts(client: &(impl deadpool_postgres::GenericClient + ?Sized)) -> i64 {
    client
        .query_one(
            "SELECT COUNT(DISTINCT a.id) FROM account a
             JOIN actor act ON act.account_id = a.id
             JOIN role_grant rg ON rg.actor_id = act.id
             WHERE a.deleted_at IS NULL AND act.deleted_at IS NULL AND rg.role = $1
               AND rg.scope_id IS NULL AND rg.revoked_at IS NULL",
            &[&ROLE_ADMIN],
        )
        .await
        .expect("count the live admins")
        .get(0)
}

/// A revoke of a tombstoned admin's grant across its undelete, the caller
/// tombstoned with it, is refused.
///
/// The caller is a live admin, the revokee a tombstoned one. A held
/// transaction undeletes the revokee and tombstones the caller (its `UPDATE`s
/// hold both account rows). The caller's revoke of the revokee's grant waits
/// on it at the guard's first count, which locks the caller's row among the
/// active admins'. On the commit the count drops the now-tombstoned caller,
/// and the revoke reads the revokee live under its row, counts no other
/// admin, and refuses. A read taken before the count's wait would see the
/// tombstone, skip the guard, and revoke the last admin's grant — the
/// dispatcher's reconfirm checks the caller's grant, not its account, so
/// nothing else stops it. Twin of the TS case.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_revoke_of_a_tombstoned_admin_across_its_undelete_the_caller_tombstoned_is_refused() {
    use fuz_auth::role_grant_offer_action_specs::ERROR_CANNOT_REVOKE_LAST_ADMIN;
    let pool = fresh_postgres_db().await;
    let audit = build_audit(pool.clone());
    let caller = seed_actor_context(&pool, "caller_admin").await;
    let caller_admin = seed_role_grant_direct(&pool, caller.actor.id, ROLE_ADMIN, None).await;
    let mut caller = caller;
    caller.role_grants.push(RoleGrantRow {
        id: caller_admin,
        actor_id: caller.actor.id,
        role: ROLE_ADMIN.to_owned(),
        scope_id: None,
    });
    let admin_ctx = handler_context(&caller, &audit);
    let (target_account, target_actor) = seed_account_actor(&pool, "undeleted_admin").await;
    let target_admin = seed_role_grant_direct(&pool, target_actor, ROLE_ADMIN, None).await;
    let client = pool.get().await.expect("pool.get");
    client
        .execute(
            "UPDATE account SET deleted_at = NOW() WHERE id = $1",
            &[&target_account],
        )
        .await
        .expect("tombstone the target");

    let mut held_client = pool.get().await.expect("pool.get");
    let held = held_client.transaction().await.expect("begin");
    held.execute(
        "UPDATE account SET deleted_at = NULL, deleted_by = NULL WHERE id = $1",
        &[&target_account],
    )
    .await
    .expect("undelete the target");
    held.execute(
        "UPDATE account SET deleted_at = NOW() WHERE id = $1",
        &[&caller.account.id],
    )
    .await
    .expect("tombstone the caller");
    let release = async {
        until_lock_waiters(&pool, 1, "the revoke waits at the caller's row").await;
        held.commit().await.expect("release");
    };
    let (revoked, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            revoke_in_tx(&pool, &admin_ctx, target_actor, target_admin),
            release
        )
    })
    .await
    .expect("the revoke completes");

    let err = revoked.expect_err("the revoke is refused");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden, "{err:?}");
    assert_eq!(reason(&err), ERROR_CANNOT_REVOKE_LAST_ADMIN);
    let active: bool = client
        .query_one(
            "SELECT revoked_at IS NULL FROM role_grant WHERE id = $1",
            &[&target_admin],
        )
        .await
        .expect("grant")
        .get(0);
    assert!(active, "the last admin's grant stands");
    assert_eq!(live_admin_accounts(&client).await, 1, "an admin is left");
}

/// A revoke of a tombstoned admin's global `admin` grant, across the account's
/// undelete, is refused when the undelete leaves it the last admin.
///
/// A held transaction undeletes the account (its `UPDATE` holds the account
/// row). The revoke takes the revokee's row before it reads whether the
/// revokee is an active admin, so it waits for the undelete, reads the revokee
/// live on the commit, counts no other admin, and refuses. A read before the
/// row lock would see the tombstone, skip the guard, and revoke the last
/// admin's grant. No other admin row is held, so the revokee's row is the only
/// wait: without its lock the read runs before the commit.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_revoke_of_a_tombstoned_admin_undeleted_as_the_last_admin_is_refused() {
    use fuz_auth::role_grant_offer_action_specs::ERROR_CANNOT_REVOKE_LAST_ADMIN;
    let pool = fresh_postgres_db().await;
    let audit = build_audit(pool.clone());
    // the caller holds admin in memory only: the DB's one admin is seeded below
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let admin_ctx = handler_context(&admin, &audit);
    let (target_account, target_actor) = seed_account_actor(&pool, "undeleted_admin").await;
    let target_admin = seed_role_grant_direct(&pool, target_actor, ROLE_ADMIN, None).await;
    let client = pool.get().await.expect("pool.get");
    client
        .execute(
            "UPDATE account SET deleted_at = NOW() WHERE id = $1",
            &[&target_account],
        )
        .await
        .expect("tombstone the target");

    let mut held_client = pool.get().await.expect("pool.get");
    let held = held_client.transaction().await.expect("begin");
    held.execute(
        "UPDATE account SET deleted_at = NULL, deleted_by = NULL WHERE id = $1",
        &[&target_account],
    )
    .await
    .expect("undelete the target");
    let release = async {
        until_lock_waiters(&pool, 1, "the revoke waits at its revokee's row").await;
        held.commit().await.expect("release");
    };
    let (revoked, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            revoke_in_tx(&pool, &admin_ctx, target_actor, target_admin),
            release
        )
    })
    .await
    .expect("the revoke completes");

    let err = revoked.expect_err("the revoke is refused");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden, "{err:?}");
    assert_eq!(reason(&err), ERROR_CANNOT_REVOKE_LAST_ADMIN);
    assert_eq!(
        live_admin_accounts(&client).await,
        1,
        "the last admin stands"
    );
}

/// A revoke across an undelete counts the revokee's other admin actor.
///
/// The revokee is a tombstoned account holding the global `admin` grant on
/// two actors. A held transaction undeletes it, and the revoke of one grant
/// waits at its row; on the commit the revokee reads live, and the count run
/// under the row lock counts it through its other actor's grant, so the revoke
/// goes through. A count taken only before the row lock would see the
/// tombstone and count no one.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_revoke_across_an_undelete_counts_the_revokees_other_admin_actor() {
    let pool = fresh_postgres_db().await;
    let audit = build_audit(pool.clone());
    // the caller holds admin in memory only: the DB's one admin is seeded below
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let admin_ctx = handler_context(&admin, &audit);
    let (target_account, target_actor) = seed_account_actor(&pool, "two_actor_admin").await;
    let target_admin = seed_role_grant_direct(&pool, target_actor, ROLE_ADMIN, None).await;
    let other_actor = seed_extra_actor(&pool, target_account, "two_actor_admin_b").await;
    let other_admin = seed_role_grant_direct(&pool, other_actor, ROLE_ADMIN, None).await;
    execute_sql(
        &pool,
        "UPDATE account SET deleted_at = NOW() WHERE id = $1",
        &[&target_account],
    )
    .await;

    let mut held_client = pool.get().await.expect("pool.get");
    let held = held_client.transaction().await.expect("begin");
    held.execute(
        "UPDATE account SET deleted_at = NULL, deleted_by = NULL WHERE id = $1",
        &[&target_account],
    )
    .await
    .expect("undelete the target");
    let release = async {
        until_lock_waiters(&pool, 1, "the revoke waits at its revokee's row").await;
        held.commit().await.expect("release");
    };
    let (revoked, ()) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            revoke_in_tx(&pool, &admin_ctx, target_actor, target_admin),
            release
        )
    })
    .await
    .expect("the revoke completes");

    revoked.expect("the other actor's grant keeps the revokee counted");
    let other_active: bool = query_scalar(
        &pool,
        "SELECT revoked_at IS NULL FROM role_grant WHERE id = $1",
        &[&other_admin],
    )
    .await;
    assert!(other_active, "the other actor's grant stands");
}

/// A revoke of a tombstoned admin's global `admin` grant takes the active
/// admins' account rows before its revokee's: waiting on another admin's account row
/// (held, as another removal's guard holds it), it holds nothing of the
/// revokee's yet — the guard's id order, with the revokee's row after it.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_revoke_of_a_tombstoned_admin_takes_the_admins_rows_before_its_revokees() {
    let pool = fresh_postgres_db().await;
    let audit = build_audit(pool.clone());
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    let admin_ctx = handler_context(&admin, &audit);
    let (live_account, live_actor) = seed_account_actor(&pool, "live_admin").await;
    seed_role_grant_direct(&pool, live_actor, ROLE_ADMIN, None).await;
    let (target_account, target_actor) = seed_account_actor(&pool, "tombstoned_admin").await;
    let target_admin = seed_role_grant_direct(&pool, target_actor, ROLE_ADMIN, None).await;
    execute_sql(
        &pool,
        "UPDATE account SET deleted_at = NOW() WHERE id = $1",
        &[&target_account],
    )
    .await;

    let mut held_client = pool.get().await.expect("pool.get");
    let held = held_client.transaction().await.expect("begin");
    held.execute(
        "SELECT id FROM account WHERE id = $1 FOR NO KEY UPDATE",
        &[&live_account],
    )
    .await
    .expect("hold the live admin's row");
    let holder_pid = fuz_testing::backend_pid(&held).await;
    let release = async {
        fuz_testing::until_blocked_by(&pool, holder_pid, "the revoke waits at the admins' rows")
            .await;
        let mut probe_client = pool.get().await.expect("pool.get");
        let probe = probe_client.transaction().await.expect("begin");
        let free = probe
            .query(
                "SELECT id FROM account WHERE id = $1 FOR NO KEY UPDATE NOWAIT",
                &[&target_account],
            )
            .await;
        probe.rollback().await.expect("rollback");
        held.commit().await.expect("release");
        free.is_ok()
    };
    let (revoked, free) = tokio::time::timeout(Duration::from_secs(30), async {
        tokio::join!(
            revoke_in_tx(&pool, &admin_ctx, target_actor, target_admin),
            release
        )
    })
    .await
    .expect("the revoke completes");

    assert!(free, "the revoke held the revokee's row while it waited");
    revoked.expect("an active admin remains");
}

/// Stand up a pending offer of `role` at `scope_id` (kind `test_scope`) from
/// `grantor_actor` to `to_account` by direct query.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn offer_directly_at(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    grantor_actor: uuid::Uuid,
    to_account: uuid::Uuid,
    role: &str,
    scope_id: uuid::Uuid,
) -> uuid::Uuid {
    query_role_grant_offer_create(
        client,
        CreateRoleGrantOfferInput {
            from_actor_id: grantor_actor,
            to_account_id: to_account,
            to_actor_id: None,
            role: role.to_owned(),
            scope_kind: Some("test_scope".to_owned()),
            scope_id: Some(scope_id),
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("direct scoped offer")
    .id
}

/// Seed a grant of `role` at `scope_id` (kind `test_scope`) on `actor_id`.
#[expect(
    clippy::expect_used,
    reason = "a test helper outside a `#[test]` fn panics on a failed setup or check"
)]
async fn seed_scoped_grant(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    actor_id: uuid::Uuid,
    role: &str,
    scope_id: uuid::Uuid,
) -> uuid::Uuid {
    client
        .query_one(
            "INSERT INTO role_grant (actor_id, role, scope_kind, scope_id)
             VALUES ($1, $2, 'test_scope', $3) RETURNING id",
            &[&actor_id, &role, &scope_id],
        )
        .await
        .expect("insert scoped role_grant")
        .get(0)
}

/// `role_grant_revoke` by `ctx` under `authorize` and `roles`.
async fn revoke_under(
    authorize: &dyn OfferCreateAuthorize,
    roles: &RoleRegistry,
    ctx: &AuthenticatedActionContext<'_>,
    client: &deadpool_postgres::Client,
    actor_id: uuid::Uuid,
    role_grant_id: uuid::Uuid,
) -> Result<Value, JsonrpcError> {
    RoleGrantOfferActionSpecs::dispatch(
        "role_grant_revoke",
        &json!({"actor_id": actor_id, "role_grant_id": role_grant_id}),
        ctx,
        &ActionDb::Pool(client),
        authorize,
        roles,
    )
    .await
}

/// A revoke re-checks the revokee's outgoing offers against the grants it
/// keeps and ends exactly the refused ones: an admin's offers outlive the
/// revoke of one of its app-role grants, and end with its `admin`.
#[tokio::test]
async fn role_grant_revoke_keeps_the_offers_the_revokees_other_grants_authorize() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let admin_ctx = handler_context(&admin, &audit);
    let grantor = seed_actor_context(&pool, "two_grant_grantor").await;
    let admin_grant = seed_role_grant_direct(&pool, grantor.actor.id, ROLE_ADMIN, None).await;
    let teacher_grant = seed_role_grant_direct(&pool, grantor.actor.id, "teacher", None).await;
    let (recipient, _) = seed_account_actor(&pool, "two_grant_recipient").await;
    let offers = [
        offer_directly(&client, grantor.actor.id, recipient, ROLE_ADMIN).await,
        offer_directly(&client, grantor.actor.id, recipient, "teacher").await,
    ];
    let roles = app_registry();

    revoke_under(
        &AdminOfferAuthorize,
        &roles,
        &admin_ctx,
        &client,
        grantor.actor.id,
        teacher_grant,
    )
    .await
    .expect("revoke teacher");
    for offer in offers {
        assert!(
            offer_is_open(&client, offer).await,
            "the grantor still holds admin, which authorizes both offers"
        );
    }

    revoke_under(
        &AdminOfferAuthorize,
        &roles,
        &admin_ctx,
        &client,
        grantor.actor.id,
        admin_grant,
    )
    .await
    .expect("revoke admin");
    for offer in offers {
        assert!(
            !offer_is_open(&client, offer).await,
            "superseded with admin"
        );
        let metadata =
            audit_row_metadata(&client, "role_grant_offer_supersede", "offer_id", offer).await;
        assert_eq!(metadata["reason"], json!("role_grant_revoked"));
        assert_eq!(metadata["cause_id"], json!(admin_grant.to_string()));
    }
}

/// The revoke asks the mounting's `reauthorize`: under a policy whose offers
/// stand on the grantor holding the role at the offer's scope, revoking the
/// grant at one scope ends the offer there and leaves the one at another.
#[tokio::test]
async fn role_grant_revoke_asks_reauthorize_per_offer() {
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let admin_ctx = handler_context(&admin, &audit);
    let grantor = seed_actor_context(&pool, "scoped_grantor").await;
    let (scope_a, scope_b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let grant_a = seed_scoped_grant(&client, grantor.actor.id, "student", scope_a).await;
    seed_scoped_grant(&client, grantor.actor.id, "student", scope_b).await;
    let (recipient, _) = seed_account_actor(&pool, "scoped_recipient").await;
    let at_a = offer_directly_at(&client, grantor.actor.id, recipient, "student", scope_a).await;
    let at_b = offer_directly_at(&client, grantor.actor.id, recipient, "student", scope_b).await;

    revoke_under(
        &ReauthorizeOnly,
        &common::PERMISSIVE_ROLES,
        &admin_ctx,
        &client,
        grantor.actor.id,
        grant_a,
    )
    .await
    .expect("revoke at a");
    assert!(!offer_is_open(&client, at_a).await, "the offer at a ends");
    assert!(offer_is_open(&client, at_b).await, "the offer at b stands");
}

/// An admin's revoke of a global anchor grant takes the actor's grants of
/// every role declared `revoked_with` it — global and at every scope — each
/// stamped and audited as its own revoke with the anchor as `cause_id`, and
/// the revokee told of each. The actor's other roles and another actor's
/// dependents stand; a scoped anchor's revoke cascades nothing.
#[tokio::test]
async fn role_grant_revoke_of_an_anchor_revokes_its_dependents() {
    use fuz_auth::ROLE_GRANT_REVOKED_WITH_REASON;
    use fuz_auth::role::{GrantPath, RoleSpec};
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let admin = with_grant(seed_admin(&pool).await, ROLE_ADMIN, None);
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let observed = Observed::new();
    let admin_ctx =
        common::ctx_observed(&admin, &audit, &observed.post_commit, &observed.as_sender);
    let roles = RoleRegistry::new(vec![
        RoleSpec::new("participant", vec![GrantPath::Admin]),
        RoleSpec::new("participant_lead", vec![GrantPath::Admin]).revoked_with("participant"),
        RoleSpec::new("other", vec![GrantPath::Admin]),
    ])
    .expect("valid registry");

    let member = seed_actor_context(&pool, "anchor_member").await;
    let anchor = seed_role_grant_direct(&pool, member.actor.id, "participant", None).await;
    let (scope_a, scope_b) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let dependents = [
        seed_role_grant_direct(&pool, member.actor.id, "participant_lead", None).await,
        seed_scoped_grant(&client, member.actor.id, "participant_lead", scope_a).await,
        seed_scoped_grant(&client, member.actor.id, "participant_lead", scope_b).await,
    ];
    let other = seed_role_grant_direct(&pool, member.actor.id, "other", None).await;
    let bystander = seed_actor_context(&pool, "anchor_bystander").await;
    let bystander_lead =
        seed_role_grant_direct(&pool, bystander.actor.id, "participant_lead", None).await;
    // a scoped anchor: its revoke cascades nothing
    let scoped_anchor =
        seed_scoped_grant(&client, bystander.actor.id, "participant", scope_a).await;

    revoke_under(
        &AdminOfferAuthorize,
        &roles,
        &admin_ctx,
        &client,
        member.actor.id,
        anchor,
    )
    .await
    .expect("revoke the anchor");

    for dependent in dependents {
        let row = client
            .query_one(
                "SELECT revoked_at IS NOT NULL, revoked_by, revoked_reason FROM role_grant WHERE id = $1",
                &[&dependent],
            )
            .await
            .expect("dependent");
        assert!(row.get::<_, bool>(0), "the dependent is revoked");
        assert_eq!(row.get::<_, Option<uuid::Uuid>>(1), Some(admin.actor.id));
        assert_eq!(
            row.get::<_, Option<String>>(2).as_deref(),
            Some(ROLE_GRANT_REVOKED_WITH_REASON)
        );
        let metadata =
            audit_row_metadata(&client, "role_grant_revoke", "role_grant_id", dependent).await;
        assert_eq!(metadata["reason"], json!(ROLE_GRANT_REVOKED_WITH_REASON));
        assert_eq!(metadata["cause_id"], json!(anchor.to_string()));
        assert_eq!(metadata["role"], json!("participant_lead"));
    }
    let anchor_metadata =
        audit_row_metadata(&client, "role_grant_revoke", "role_grant_id", anchor).await;
    assert!(
        anchor_metadata.get("cause_id").is_none(),
        "{anchor_metadata}"
    );

    let still_active = |grant: uuid::Uuid| {
        let client = &client;
        async move {
            client
                .query_one(
                    "SELECT revoked_at IS NULL FROM role_grant WHERE id = $1",
                    &[&grant],
                )
                .await
                .expect("grant")
                .get::<_, bool>(0)
        }
    };
    assert!(still_active(other).await, "another role stands");
    assert!(
        still_active(bystander_lead).await,
        "another actor's dependent stands"
    );

    // the revokee is told of the anchor and each dependent
    let sent = observed.drained().await;
    let revoked: Vec<&Value> = sent
        .iter()
        .filter(|(account, frame)| {
            *account == member.account.id && frame["method"] == json!("role_grant_revoked")
        })
        .map(|(_, frame)| &frame["params"])
        .collect();
    assert_eq!(revoked.len(), 4, "{sent:?}");
    assert_eq!(
        revoked
            .iter()
            .filter(|params| params["reason"] == json!(ROLE_GRANT_REVOKED_WITH_REASON))
            .count(),
        3
    );

    revoke_under(
        &AdminOfferAuthorize,
        &roles,
        &admin_ctx,
        &client,
        bystander.actor.id,
        scoped_anchor,
    )
    .await
    .expect("revoke the scoped anchor");
    assert!(
        still_active(bystander_lead).await,
        "a scoped anchor's revoke cascades nothing"
    );
}

/// A self-service disable of an anchor cascades nothing — the cascade is the
/// admin verb's.
#[tokio::test]
async fn a_self_service_disable_of_an_anchor_cascades_nothing() {
    use fuz_auth::SelfServiceRoleActionSpecs;
    use fuz_auth::role::{GrantPath, RoleSpec};
    let pool = fresh_db().await;
    let client = pool.get().await.expect("pool.get");
    let audit = build_audit(pool.clone());
    let member = seed_actor_context(&pool, "self_anchor").await;
    seed_role_grant_direct(&pool, member.actor.id, "participant", Some(member.actor.id)).await;
    let dependent = seed_role_grant_direct(&pool, member.actor.id, "participant_lead", None).await;
    let member = with_grant(member, "participant", None);
    let member_ctx = handler_context(&member, &audit);
    let roles = RoleRegistry::new(vec![
        RoleSpec::new(
            "participant",
            vec![GrantPath::Admin, GrantPath::SelfService],
        ),
        RoleSpec::new("participant_lead", vec![GrantPath::Admin]).revoked_with("participant"),
    ])
    .expect("valid registry");

    SelfServiceRoleActionSpecs::dispatch(
        "self_service_role_set",
        &json!({"role": "participant", "enabled": false}),
        &member_ctx,
        &ActionDb::Pool(&client),
        &AdminOfferAuthorize,
        &roles,
    )
    .await
    .expect("disable");
    let active: bool = client
        .query_one(
            "SELECT revoked_at IS NULL FROM role_grant WHERE id = $1",
            &[&dependent],
        )
        .await
        .expect("dependent")
        .get(0);
    assert!(active, "the dependent stands");
}

/// What a handler sent once its post-commit effects drained.
struct Observed {
    sender: std::sync::Arc<common::RecordingNotificationSender>,
    as_sender: std::sync::Arc<dyn fuz_auth::NotificationSender>,
    post_commit: fuz_auth::CollectingAuditPostCommit,
}

impl Observed {
    fn new() -> Self {
        let sender = std::sync::Arc::new(common::RecordingNotificationSender::default());
        let as_sender: std::sync::Arc<dyn fuz_auth::NotificationSender> =
            std::sync::Arc::<common::RecordingNotificationSender>::clone(&sender);
        Self {
            as_sender,
            sender,
            post_commit: fuz_auth::CollectingAuditPostCommit::default(),
        }
    }

    async fn drained(&self) -> Vec<(uuid::Uuid, Value)> {
        self.post_commit.drain().await;
        self.sender.take()
    }
}
