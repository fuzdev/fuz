//! The scope rules the spine holds every scoped grant and offer to, whatever
//! the mounting's `OfferCreateAuthorize` decides (`fuz_auth::scope_kind`):
//!
//! - **the kind applies** — `role_grant_offer_create` and `role_grant_assign`
//!   refuse an unregistered kind, one the role doesn't list, or the global
//!   scope for a role with a scope authority, `-32602`
//!   `role_grant_scope_kind_not_applicable`, before the predicate runs;
//! - **the scope exists** — both refuse a scope its kind's `ScopeExists`
//!   denies, 404 `role_grant_scope_not_found`, after the predicate admits the
//!   grant (a refused caller never learns the scope's state);
//! - **a pending offer is held to both again** — the accept refuses an offer
//!   whose scope is gone (404, audited, left pending) or whose kind the role
//!   no longer lists (403, as a grantor that can't confer it), and a grant
//!   revoke supersedes the revokee's outgoing offers at a dead scope, the
//!   self-service disable's revoke included; a resolver that errs aborts the
//!   revoke.
//!
//! Twin of TS `role_grant_offer_actions.scope_rules.db.test.ts`.

#![expect(
    clippy::expect_used,
    reason = "integration tests panic on a failed setup or check"
)]

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use fuz_auth::request_context::RequestActorContext;
use fuz_auth::role::{GrantPath, RoleRegistryError, RoleSpec, ScopeAuthority};
use fuz_auth::role_grant_offer_action_specs::{
    ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED, ERROR_ROLE_GRANT_SCOPE_KIND_NOT_APPLICABLE,
    ERROR_ROLE_GRANT_SCOPE_NOT_FOUND,
};
use fuz_auth::role_grant_schema::RoleGrantRow;
use fuz_auth::{
    AdminOfferAuthorize, CreateRoleGrantOfferInput, OfferCreateAuthorize,
    OfferCreateAuthorizeInput, ROLE_ADMIN, RoleGrantOfferActionSpecs, RoleRegistry, ScopeExists,
    ScopeKindRegistry, ScopeKindSpec, SelfServiceRoleActionSpecs, default_expiry_from_now,
    query_role_grant_offer_create,
};
use fuz_db::ActionDb;
use fuz_http::{JsonrpcError, JsonrpcErrorCode, internal_error};
use serde_json::{Value, json};
use uuid::Uuid;
mod common;
use common::{
    AnyScope, build_audit, closer, ctx, fresh_db, seed_actor_context, seed_admin,
    seed_role_grant_direct,
};

/// Applies at `space`.
const SCOPED_ROLE: &str = "member";
/// Global-only: lists no scope kind. Self-service too, for the disable's
/// re-check.
const GLOBAL_ROLE: &str = "helper";
/// A scope authority, so scoped-only: applies at the cell-backed `forum`.
const MODERATOR_ROLE: &str = "moderator";

/// A cell-backed kind whose every scope exists — its scopes are `forum` cells.
struct AnyForumCell;

impl ScopeExists for AnyForumCell {
    fn exists<'a>(
        &'a self,
        _scope_id: Uuid,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        Box::pin(async { Ok(true) })
    }

    fn cell_kind(&self) -> Option<&str> {
        Some("forum")
    }
}

/// The `space` kind's scopes: the ids in `live`. Counts its runs; `fail`
/// makes it err.
#[derive(Default)]
struct LiveScopes {
    live: Mutex<HashSet<Uuid>>,
    calls: AtomicUsize,
    fail: AtomicBool,
}

impl LiveScopes {
    fn add(&self, id: Uuid) {
        self.live.lock().expect("lock").insert(id);
    }
    fn remove(&self, id: Uuid) {
        self.live.lock().expect("lock").remove(&id);
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

/// A shared handle, so the registry and the test both reach the scopes.
struct Shared(Arc<LiveScopes>);

impl ScopeExists for Shared {
    fn exists<'a>(
        &'a self,
        scope_id: Uuid,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        self.0.calls.fetch_add(1, Ordering::SeqCst);
        let answer = if self.0.fail.load(Ordering::SeqCst) {
            Err(internal_error("scope resolver down"))
        } else {
            Ok(self.0.live.lock().expect("lock").contains(&scope_id))
        };
        Box::pin(async move { answer })
    }
}

/// `member` at `space`, `helper` global-only, `moderator` at the cell-backed
/// `forum`; a `room` kind no role lists.
fn world() -> (Arc<LiveScopes>, RoleRegistry) {
    let scopes = Arc::new(LiveScopes::default());
    let kinds = ScopeKindRegistry::new(vec![
        ScopeKindSpec::new("space", Shared(Arc::clone(&scopes))),
        // every `room` scope exists
        ScopeKindSpec::new("room", AnyScope),
        ScopeKindSpec::new("forum", AnyForumCell),
    ])
    .expect("valid kinds");
    let roles = RoleRegistry::with_scope_kinds(
        vec![
            RoleSpec::new(SCOPED_ROLE, vec![GrantPath::Admin]).applicable_scope_kinds(["space"]),
            RoleSpec::new(GLOBAL_ROLE, vec![GrantPath::Admin, GrantPath::SelfService]),
            RoleSpec::new(MODERATOR_ROLE, vec![GrantPath::Admin])
                .applicable_scope_kinds(["forum"])
                .scope_authority(ScopeAuthority::Moderator),
        ],
        kinds,
    )
    .expect("valid registry");
    (scopes, roles)
}

/// A predicate answering `admits`, counting its runs.
struct Fixed(bool, AtomicUsize);

impl OfferCreateAuthorize for Fixed {
    fn authorize<'a>(
        &'a self,
        _auth: &'a RequestActorContext,
        _input: &'a OfferCreateAuthorizeInput,
        _db: &'a ActionDb<'a>,
    ) -> BoxFuture<'a, Result<bool, JsonrpcError>> {
        self.1.fetch_add(1, Ordering::SeqCst);
        let admits = self.0;
        Box::pin(async move { Ok(admits) })
    }
}

fn with_global_admin(mut auth: RequestActorContext) -> RequestActorContext {
    auth.role_grants.push(RoleGrantRow {
        id: Uuid::new_v4(),
        actor_id: auth.actor.id,
        role: ROLE_ADMIN.to_owned(),
        scope_id: None,
    });
    auth
}

fn reason(err: &JsonrpcError) -> &str {
    err.data
        .as_ref()
        .and_then(|d| d.get("reason"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

async fn failure_count(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    event_type: &str,
) -> i64 {
    client
        .query_one(
            "SELECT count(*) FROM audit_log WHERE event_type = $1 AND outcome = 'failure'",
            &[&event_type],
        )
        .await
        .expect("count")
        .get(0)
}

async fn offer_state(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    offer_id: Uuid,
) -> (bool, bool) {
    let row = client
        .query_one(
            "SELECT accepted_at IS NOT NULL, superseded_at IS NOT NULL
             FROM role_grant_offer WHERE id = $1",
            &[&offer_id],
        )
        .await
        .expect("offer row");
    (row.get(0), row.get(1))
}

/// A pending offer written past the create verb, as a direct writer would.
async fn write_offer(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    from_actor_id: Uuid,
    to_account_id: Uuid,
    role: &str,
    scope_kind: &str,
    scope_id: Uuid,
) -> Uuid {
    query_role_grant_offer_create(
        client,
        CreateRoleGrantOfferInput {
            from_actor_id,
            to_account_id,
            to_actor_id: None,
            role: role.to_owned(),
            scope_kind: Some(scope_kind.to_owned()),
            scope_id: Some(scope_id),
            message: None,
            expires_at: default_expiry_from_now(),
        },
    )
    .await
    .expect("direct offer")
    .id
}

/// A pending global offer written past the create verb.
async fn write_global_offer(
    client: &(impl deadpool_postgres::GenericClient + ?Sized),
    from_actor_id: Uuid,
    to_account_id: Uuid,
    role: &str,
) -> Uuid {
    query_role_grant_offer_create(
        client,
        CreateRoleGrantOfferInput {
            from_actor_id,
            to_account_id,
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

const VERBS: [(&str, &str); 2] = [
    ("role_grant_offer_create", "role_grant_offer_create"),
    ("role_grant_assign", "role_grant_create"),
];

/// An unregistered kind, and a registered one the role doesn't list, are
/// refused before the predicate and any resolver read, and audited.
#[tokio::test]
async fn an_inapplicable_kind_is_refused_before_the_predicate() {
    let pool = fresh_db().await;
    let admin = with_global_admin(seed_admin(&pool).await);
    let audit = build_audit(pool.clone());
    let closer = closer();
    let ctx = ctx(&admin, &audit, &closer);
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let client = pool.get().await.expect("pool.get");
    let (scopes, roles) = world();
    let scope_id = Uuid::new_v4();
    scopes.add(scope_id);
    let policy = Fixed(true, AtomicUsize::new(0));
    for (verb, event_type) in VERBS {
        for (role, kind) in [
            (SCOPED_ROLE, "classroom"),
            (SCOPED_ROLE, "room"),
            (GLOBAL_ROLE, "space"),
        ] {
            let err = RoleGrantOfferActionSpecs::dispatch(
                verb,
                &json!({"to_account_id": recipient.account.id, "role": role,
                        "scope_kind": kind, "scope_id": scope_id}),
                &ctx,
                &ActionDb::Pool(&client),
                &policy,
                &roles,
            )
            .await
            .expect_err("refused");
            assert_eq!(
                err.code,
                JsonrpcErrorCode::InvalidParams,
                "{verb} {role}@{kind}"
            );
            assert_eq!(reason(&err), ERROR_ROLE_GRANT_SCOPE_KIND_NOT_APPLICABLE);
        }
        audit.drain_inflight().await;
        assert_eq!(
            failure_count(&client, event_type).await,
            3,
            "{verb} audited"
        );
    }
    assert_eq!(
        policy.1.load(Ordering::SeqCst),
        0,
        "no consumer policy can admit it"
    );
    assert_eq!(scopes.calls(), 0, "no resolver read");
}

/// A global grant or offer of a role with a scope authority is refused before
/// the predicate, and audited; at its kind the role is granted.
#[tokio::test]
async fn a_global_grant_of_a_scope_authority_role_is_refused() {
    let pool = fresh_db().await;
    let admin = with_global_admin(seed_admin(&pool).await);
    let audit = build_audit(pool.clone());
    let closer = closer();
    let ctx = ctx(&admin, &audit, &closer);
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let client = pool.get().await.expect("pool.get");
    let (_scopes, roles) = world();
    for (verb, event_type) in VERBS {
        let policy = Fixed(true, AtomicUsize::new(0));
        let err = RoleGrantOfferActionSpecs::dispatch(
            verb,
            &json!({"to_account_id": recipient.account.id, "role": MODERATOR_ROLE}),
            &ctx,
            &ActionDb::Pool(&client),
            &policy,
            &roles,
        )
        .await
        .expect_err("refused");
        assert_eq!(err.code, JsonrpcErrorCode::InvalidParams, "{verb}");
        assert_eq!(
            reason(&err),
            ERROR_ROLE_GRANT_SCOPE_KIND_NOT_APPLICABLE,
            "{verb}"
        );
        assert_eq!(
            policy.1.load(Ordering::SeqCst),
            0,
            "{verb}: no consumer policy can admit it"
        );
        audit.drain_inflight().await;
        assert_eq!(
            failure_count(&client, event_type).await,
            1,
            "{verb} audited"
        );
        RoleGrantOfferActionSpecs::dispatch(
            verb,
            &json!({"to_account_id": recipient.account.id, "role": MODERATOR_ROLE,
                    "scope_kind": "forum", "scope_id": Uuid::new_v4()}),
            &ctx,
            &ActionDb::Pool(&client),
            &policy,
            &roles,
        )
        .await
        .expect("granted at its kind");
        assert_eq!(policy.1.load(Ordering::SeqCst), 1, "{verb}");
    }
}

/// The accept refuses a global offer of a role with a scope authority, as an
/// offer its grantor can't confer.
#[tokio::test]
async fn accept_refuses_a_global_offer_of_a_scope_authority_role() {
    let pool = fresh_db().await;
    let admin = seed_admin(&pool).await;
    // a grantor that could confer the role, so only the placement refuses
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let audit = build_audit(pool.clone());
    let closer = closer();
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let recipient_ctx = ctx(&recipient, &audit, &closer);
    let client = pool.get().await.expect("pool.get");
    let (_scopes, roles) = world();
    let offer_id = write_global_offer(
        &client,
        admin.actor.id,
        recipient.account.id,
        MODERATOR_ROLE,
    )
    .await;
    let err = RoleGrantOfferActionSpecs::dispatch(
        "role_grant_offer_accept",
        &json!({"offer_id": offer_id}),
        &recipient_ctx,
        &ActionDb::Pool(&client),
        &AdminOfferAuthorize,
        &roles,
    )
    .await
    .expect_err("refused");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED);
    assert_eq!(
        offer_state(&client, offer_id).await,
        (false, false),
        "nothing minted"
    );
}

/// A revoke supersedes the revokee's pending global offer of a role with a
/// scope authority, and leaves a scoped one pending.
#[tokio::test]
async fn a_revoke_supersedes_a_global_offer_of_a_scope_authority_role() {
    let pool = fresh_db().await;
    let admin = with_global_admin(seed_admin(&pool).await);
    let audit = build_audit(pool.clone());
    let closer = closer();
    let admin_ctx = ctx(&admin, &audit, &closer);
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let (_scopes, roles) = world();
    let grantor = seed_actor_context(&pool, "grantor").await;
    seed_role_grant_direct(&pool, grantor.actor.id, ROLE_ADMIN, None).await;
    let helper = seed_role_grant_direct(&pool, grantor.actor.id, GLOBAL_ROLE, None).await;
    let client = pool.get().await.expect("pool.get");
    let global = write_global_offer(
        &client,
        grantor.actor.id,
        recipient.account.id,
        MODERATOR_ROLE,
    )
    .await;
    let scoped = write_offer(
        &client,
        grantor.actor.id,
        recipient.account.id,
        MODERATOR_ROLE,
        "forum",
        Uuid::new_v4(),
    )
    .await;
    RoleGrantOfferActionSpecs::dispatch(
        "role_grant_revoke",
        &json!({"actor_id": grantor.actor.id, "role_grant_id": helper}),
        &admin_ctx,
        &ActionDb::Pool(&client),
        &AdminOfferAuthorize,
        &roles,
    )
    .await
    .expect("revoked");
    assert_eq!(
        offer_state(&client, global).await,
        (false, true),
        "the global offer ends"
    );
    assert_eq!(
        offer_state(&client, scoped).await,
        (false, false),
        "the scoped offer stays pending"
    );
}

/// `admin_account_list` leaves a role with a scope authority out of
/// `grantable_roles` — the UI's control offers globally.
#[tokio::test]
async fn admin_account_list_omits_a_scope_authority_role() {
    let pool = fresh_db().await;
    let admin = with_global_admin(seed_admin(&pool).await);
    let audit = build_audit(pool.clone());
    let closer = closer();
    let admin_ctx = ctx(&admin, &audit, &closer);
    let (_scopes, roles) = world();
    let client = pool.get().await.expect("pool.get");
    let out = fuz_auth::admin_action_specs::AdminActionSpecs::dispatch(
        "admin_account_list",
        json!({}),
        &admin_ctx,
        &client,
        &roles,
        None,
    )
    .await
    .expect("admin_account_list");
    assert_eq!(
        out["grantable_roles"],
        json!([ROLE_ADMIN, GLOBAL_ROLE, SCOPED_ROLE])
    );
    assert!(
        roles.is_admin_grantable(MODERATOR_ROLE),
        "still grantable, scoped"
    );
}

/// A scope that doesn't exist is not found whatever the predicate says; a
/// caller the predicate refuses never reaches the scope; a live scope passes,
/// and a global grant reads no scope.
#[tokio::test]
async fn the_scope_must_exist_after_the_predicate() {
    let pool = fresh_db().await;
    let admin = with_global_admin(seed_admin(&pool).await);
    let audit = build_audit(pool.clone());
    let closer = closer();
    let ctx = ctx(&admin, &audit, &closer);
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let client = pool.get().await.expect("pool.get");
    for (verb, event_type) in VERBS {
        let (scopes, roles) = world();
        let dead = json!({"to_account_id": recipient.account.id, "role": SCOPED_ROLE,
                          "scope_kind": "space", "scope_id": Uuid::new_v4()});

        let refusing = Fixed(false, AtomicUsize::new(0));
        let err = RoleGrantOfferActionSpecs::dispatch(
            verb,
            &dead,
            &ctx,
            &ActionDb::Pool(&client),
            &refusing,
            &roles,
        )
        .await
        .expect_err("refused");
        assert_eq!(
            reason(&err),
            ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED,
            "{verb}"
        );
        assert_eq!(
            scopes.calls(),
            0,
            "{verb}: the scope is not read for a refused caller"
        );

        audit.drain_inflight().await;
        let before = failure_count(&client, event_type).await;
        let admitting = Fixed(true, AtomicUsize::new(0));
        let err = RoleGrantOfferActionSpecs::dispatch(
            verb,
            &dead,
            &ctx,
            &ActionDb::Pool(&client),
            &admitting,
            &roles,
        )
        .await
        .expect_err("not found");
        assert_eq!(err.code, JsonrpcErrorCode::NotFound, "{verb}");
        assert_eq!(reason(&err), ERROR_ROLE_GRANT_SCOPE_NOT_FOUND, "{verb}");
        audit.drain_inflight().await;
        assert_eq!(
            failure_count(&client, event_type).await,
            before + 1,
            "{verb} audited"
        );

        let live = Uuid::new_v4();
        scopes.add(live);
        let calls = scopes.calls();
        RoleGrantOfferActionSpecs::dispatch(
            verb,
            &json!({"to_account_id": recipient.account.id, "role": SCOPED_ROLE,
                    "scope_kind": "space", "scope_id": live}),
            &ctx,
            &ActionDb::Pool(&client),
            &AdminOfferAuthorize,
            &roles,
        )
        .await
        .expect("a live scope passes");
        assert_eq!(scopes.calls(), calls + 1);
        RoleGrantOfferActionSpecs::dispatch(
            verb,
            &json!({"to_account_id": recipient.account.id, "role": SCOPED_ROLE}),
            &ctx,
            &ActionDb::Pool(&client),
            &AdminOfferAuthorize,
            &roles,
        )
        .await
        .expect("a global grant passes");
        assert_eq!(
            scopes.calls(),
            calls + 1,
            "a global grant has no scope to check"
        );
    }
}

/// The accept refuses an offer whose scope is gone — 404, audited, left
/// pending — and admits it once the scope is back.
#[tokio::test]
async fn accept_refuses_an_offer_whose_scope_is_gone() {
    let pool = fresh_db().await;
    let admin = with_global_admin(seed_admin(&pool).await);
    // the grantor's authority as the accept's re-check reads it
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let audit = build_audit(pool.clone());
    let closer = closer();
    let admin_ctx = ctx(&admin, &audit, &closer);
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let recipient_ctx = ctx(&recipient, &audit, &closer);
    let client = pool.get().await.expect("pool.get");
    let (scopes, roles) = world();
    let scope_id = Uuid::new_v4();
    scopes.add(scope_id);
    let created = RoleGrantOfferActionSpecs::dispatch(
        "role_grant_offer_create",
        &json!({"to_account_id": recipient.account.id, "role": SCOPED_ROLE,
                "scope_kind": "space", "scope_id": scope_id}),
        &admin_ctx,
        &ActionDb::Pool(&client),
        &AdminOfferAuthorize,
        &roles,
    )
    .await
    .expect("offer");
    let offer_id: Uuid = serde_json::from_value(created["offer"]["id"].clone()).expect("id");
    scopes.remove(scope_id);

    let params = json!({"offer_id": offer_id});
    let db = ActionDb::Pool(&client);
    let accept = || {
        RoleGrantOfferActionSpecs::dispatch(
            "role_grant_offer_accept",
            &params,
            &recipient_ctx,
            &db,
            &AdminOfferAuthorize,
            &roles,
        )
    };
    let err = accept().await.expect_err("the scope is gone");
    assert_eq!(err.code, JsonrpcErrorCode::NotFound);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_SCOPE_NOT_FOUND);
    assert_eq!(
        offer_state(&client, offer_id).await,
        (false, false),
        "left pending"
    );
    audit.drain_inflight().await;
    let audited: Option<String> = client
        .query_opt(
            "SELECT metadata->>'reason' FROM audit_log
             WHERE event_type = 'role_grant_offer_accept' AND outcome = 'failure'
               AND metadata->>'offer_id' = $1",
            &[&offer_id.to_string()],
        )
        .await
        .expect("audit lookup")
        .map(|row| row.get(0));
    assert_eq!(audited.as_deref(), Some(ERROR_ROLE_GRANT_SCOPE_NOT_FOUND));

    scopes.add(scope_id);
    accept()
        .await
        .expect("the scope back, the same offer accepts");
}

/// The accept refuses an offer at a kind its role doesn't list, as an offer
/// its grantor can't confer.
#[tokio::test]
async fn accept_refuses_an_offer_at_an_inapplicable_kind() {
    let pool = fresh_db().await;
    let admin = seed_admin(&pool).await;
    // a grantor that could confer the role, so only the kind refuses
    seed_role_grant_direct(&pool, admin.actor.id, ROLE_ADMIN, None).await;
    let audit = build_audit(pool.clone());
    let closer = closer();
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let recipient_ctx = ctx(&recipient, &audit, &closer);
    let client = pool.get().await.expect("pool.get");
    let (_scopes, roles) = world();
    let offer_id = write_offer(
        &client,
        admin.actor.id,
        recipient.account.id,
        SCOPED_ROLE,
        "room",
        Uuid::new_v4(),
    )
    .await;
    let err = RoleGrantOfferActionSpecs::dispatch(
        "role_grant_offer_accept",
        &json!({"offer_id": offer_id}),
        &recipient_ctx,
        &ActionDb::Pool(&client),
        &AdminOfferAuthorize,
        &roles,
    )
    .await
    .expect_err("refused");
    assert_eq!(err.code, JsonrpcErrorCode::Forbidden);
    assert_eq!(reason(&err), ERROR_ROLE_GRANT_OFFER_NOT_AUTHORIZED);
}

/// A revoke supersedes the revokee's outgoing offers at a dead scope and
/// leaves the live one pending; a resolver that errs aborts the revoke.
#[tokio::test]
async fn a_revoke_rechecks_the_scopes_of_the_revokees_offers() {
    let pool = fresh_db().await;
    let admin = with_global_admin(seed_admin(&pool).await);
    let audit = build_audit(pool.clone());
    let closer = closer();
    let admin_ctx = ctx(&admin, &audit, &closer);
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let (scopes, roles) = world();

    for fail in [false, true] {
        let grantor =
            seed_actor_context(&pool, if fail { "grantor_down" } else { "grantor" }).await;
        seed_role_grant_direct(&pool, grantor.actor.id, ROLE_ADMIN, None).await;
        let helper = seed_role_grant_direct(&pool, grantor.actor.id, GLOBAL_ROLE, None).await;
        let mut client = pool.get().await.expect("pool.get");
        let dead = Uuid::new_v4();
        let alive = Uuid::new_v4();
        scopes.add(alive);
        let at_dead = write_offer(
            &client,
            grantor.actor.id,
            recipient.account.id,
            SCOPED_ROLE,
            "space",
            dead,
        )
        .await;
        let at_alive = write_offer(
            &client,
            grantor.actor.id,
            recipient.account.id,
            SCOPED_ROLE,
            "space",
            alive,
        )
        .await;
        scopes.fail.store(fail, Ordering::SeqCst);

        let tx = client.transaction().await.expect("tx");
        let result = RoleGrantOfferActionSpecs::dispatch(
            "role_grant_revoke",
            &json!({"actor_id": grantor.actor.id, "role_grant_id": helper}),
            &admin_ctx,
            &ActionDb::Tx(&tx),
            &AdminOfferAuthorize,
            &roles,
        )
        .await;
        if fail {
            let err = result.expect_err("the resolver errs");
            assert_eq!(err.code, JsonrpcErrorCode::InternalError);
            tx.rollback().await.expect("rollback");
            let revoked: bool = client
                .query_one(
                    "SELECT revoked_at IS NOT NULL FROM role_grant WHERE id = $1",
                    &[&helper],
                )
                .await
                .expect("grant")
                .get(0);
            assert!(!revoked, "the revoke revoked nothing");
            assert_eq!(offer_state(&client, at_dead).await, (false, false));
        } else {
            result.expect("revoked");
            tx.commit().await.expect("commit");
            assert_eq!(
                offer_state(&client, at_dead).await,
                (false, true),
                "the dead scope ends"
            );
            assert_eq!(
                offer_state(&client, at_alive).await,
                (false, false),
                "the live scope stays pending"
            );
        }
        scopes.fail.store(false, Ordering::SeqCst);
    }
}

/// A self-service disable is a revoke too: it supersedes the caller's
/// outgoing offers at a dead scope and leaves the live one pending, the
/// caller keeping its admin authority.
#[tokio::test]
async fn a_self_service_disable_rechecks_the_scopes_of_the_callers_offers() {
    let pool = fresh_db().await;
    let audit = build_audit(pool.clone());
    let closer = closer();
    let recipient = seed_actor_context(&pool, "scope_recipient").await;
    let (scopes, roles) = world();
    let grantor = seed_actor_context(&pool, "grantor_self").await;
    let admin_grant = seed_role_grant_direct(&pool, grantor.actor.id, ROLE_ADMIN, None).await;
    let helper = seed_role_grant_direct(&pool, grantor.actor.id, GLOBAL_ROLE, None).await;
    let mut grantor = grantor;
    for (id, role) in [(admin_grant, ROLE_ADMIN), (helper, GLOBAL_ROLE)] {
        grantor.role_grants.push(RoleGrantRow {
            id,
            actor_id: grantor.actor.id,
            role: role.to_owned(),
            scope_id: None,
        });
    }
    let mut client = pool.get().await.expect("pool.get");
    let dead = Uuid::new_v4();
    let alive = Uuid::new_v4();
    scopes.add(alive);
    let at_dead = write_offer(
        &client,
        grantor.actor.id,
        recipient.account.id,
        SCOPED_ROLE,
        "space",
        dead,
    )
    .await;
    let at_alive = write_offer(
        &client,
        grantor.actor.id,
        recipient.account.id,
        SCOPED_ROLE,
        "space",
        alive,
    )
    .await;

    let tx = client.transaction().await.expect("tx");
    let result = SelfServiceRoleActionSpecs::dispatch(
        "self_service_role_set",
        &json!({"role": GLOBAL_ROLE, "enabled": false}),
        &ctx(&grantor, &audit, &closer),
        &ActionDb::Tx(&tx),
        &HashSet::from([GLOBAL_ROLE.to_owned()]),
        &AdminOfferAuthorize,
        &roles,
    )
    .await
    .expect("disabled");
    tx.commit().await.expect("commit");
    assert_eq!(result["changed"], json!(true));
    assert_eq!(
        offer_state(&client, at_dead).await,
        (false, true),
        "the dead scope ends"
    );
    assert_eq!(
        offer_state(&client, at_alive).await,
        (false, false),
        "the live scope stays pending"
    );
}

/// The registry refuses a role listing a kind it doesn't hold — always, for
/// `RoleRegistry::new` — and a scope-kind registry refuses a bad or repeated
/// name.
#[test]
fn the_registries_refuse_an_unregistered_or_bad_kind() {
    let err = RoleRegistry::new(vec![
        RoleSpec::new("teacher", vec![GrantPath::Admin]).applicable_scope_kinds(["classroom"]),
    ])
    .expect_err("no kinds registered");
    assert_eq!(
        err,
        RoleRegistryError::UnregisteredScopeKind {
            role: "teacher".to_owned(),
            kind: "classroom".to_owned()
        }
    );
    assert!(matches!(
        ScopeKindRegistry::new(vec![ScopeKindSpec::new("GLOBAL", AnyScope)]),
        Err(fuz_auth::ScopeKindRegistryError::InvalidName(_))
    ));
    assert!(matches!(
        ScopeKindRegistry::new(vec![
            ScopeKindSpec::new("room", AnyScope),
            ScopeKindSpec::new("room", AnyScope)
        ]),
        Err(fuz_auth::ScopeKindRegistryError::Duplicate(_))
    ));
    let (_scopes, roles) = world();
    assert!(roles.scope_kind_applies(SCOPED_ROLE, None));
    assert!(roles.scope_kind_applies(SCOPED_ROLE, Some("space")));
    assert!(!roles.scope_kind_applies(SCOPED_ROLE, Some("room")));
    assert!(!roles.scope_kind_applies(GLOBAL_ROLE, Some("space")));
    assert!(!roles.scope_kind_applies(ROLE_ADMIN, Some("space")));
    assert!(!roles.scope_kind_applies("nobody", Some("space")));
    assert!(!roles.scope_kind_applies(SCOPED_ROLE, Some("classroom")));
    assert!(roles.scope_kind_applies(MODERATOR_ROLE, Some("forum")));
    assert!(!roles.scope_kind_applies(MODERATOR_ROLE, None));
}

/// A role with a scope authority lists at least one scope kind, every one
/// cell-backed, and is never self-service; a builtin name collides first.
#[test]
fn the_registry_refuses_a_misplaced_scope_authority() {
    let kinds = || {
        ScopeKindRegistry::new(vec![
            ScopeKindSpec::new("forum", AnyForumCell),
            ScopeKindSpec::new("classroom", AnyScope),
        ])
        .expect("valid kinds")
    };
    let moderator = |name: &str| {
        RoleSpec::new(name, vec![GrantPath::Admin]).scope_authority(ScopeAuthority::Moderator)
    };

    let roles = RoleRegistry::with_scope_kinds(
        vec![moderator(MODERATOR_ROLE).applicable_scope_kinds(["forum"])],
        kinds(),
    )
    .expect("a cell-backed kind admits it");
    assert_eq!(
        roles
            .spec(MODERATOR_ROLE)
            .and_then(|spec| spec.scope_authority),
        Some(ScopeAuthority::Moderator)
    );
    for builtin in [ROLE_ADMIN, fuz_auth::ROLE_KEEPER] {
        assert_eq!(
            roles.spec(builtin).and_then(|spec| spec.scope_authority),
            None
        );
    }

    let err = RoleRegistry::with_scope_kinds(
        vec![moderator(ROLE_ADMIN).applicable_scope_kinds(["forum"])],
        kinds(),
    )
    .expect_err("a builtin");
    assert_eq!(
        err,
        RoleRegistryError::BuiltinCollision(ROLE_ADMIN.to_owned())
    );

    let err = RoleRegistry::with_scope_kinds(vec![moderator(MODERATOR_ROLE)], kinds())
        .expect_err("no kind");
    assert_eq!(
        err,
        RoleRegistryError::ScopeAuthorityWithoutScopeKind(MODERATOR_ROLE.to_owned())
    );
    assert_eq!(
        err.to_string(),
        "role \"moderator\" declares scope_authority but lists no applicable_scope_kinds"
    );

    let err = RoleRegistry::with_scope_kinds(
        vec![moderator(MODERATOR_ROLE).applicable_scope_kinds(["forum", "classroom"])],
        kinds(),
    )
    .expect_err("a kind that is not cell-backed");
    assert_eq!(
        err,
        RoleRegistryError::ScopeAuthorityAtNonCellKind {
            role: MODERATOR_ROLE.to_owned(),
            kind: "classroom".to_owned()
        }
    );
    assert_eq!(
        err.to_string(),
        "role \"moderator\" declares scope_authority at applicable_scope_kinds=\"classroom\", \
         which is not a cell-backed scope kind"
    );

    let err = RoleRegistry::with_scope_kinds(
        vec![
            RoleSpec::new(
                MODERATOR_ROLE,
                vec![GrantPath::Admin, GrantPath::SelfService],
            )
            .applicable_scope_kinds(["forum"])
            .scope_authority(ScopeAuthority::Moderator),
        ],
        kinds(),
    )
    .expect_err("self-service");
    assert_eq!(
        err,
        RoleRegistryError::ScopeAuthoritySelfService(MODERATOR_ROLE.to_owned())
    );
}
