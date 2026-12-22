//! `self_service_role_set` against a live database: the toggle in both
//! directions, and an admin's revoke sticking.
//!
//! An admin's revoke of an account's global grant of a role keeps the toggle
//! from handing it back (`role_self_service_revoked`) until an admin grants it
//! again — keyed by account, read as transitions. An expiry, a self-disable,
//! and a scoped grant's revoke never stick; a revoker purged since still does.
//!
//! Twin of `fuz_app`'s `src/test/auth/self_service_role_actions.revoke_sticks.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::collections::HashSet;

use fuz_auth::request_context::RequestActorContext;
use fuz_auth::role::{GrantPath, ROLE_ADMIN, RoleSpec};
use fuz_auth::role_grant_schema::RoleGrantRow;
use fuz_auth::{
    AdminOfferAuthorize, AuditEmitter, ERROR_ROLE_SELF_SERVICE_REVOKED, RoleGrantOfferActionSpecs,
    RoleRegistry, SelfServiceRoleActionSpecs,
};
use fuz_db::{ActionDb, Pool};
use fuz_http::{JsonrpcError, JsonrpcErrorCode};
use fuz_testing::seed_extra_actor;
use serde_json::{Value, json};
use std::sync::Arc;

use crate::common;
use common::{build_audit, closer, ctx, fresh_db, seed_actor_context, seed_role_grant_direct};

/// The self-service role under test — admin-grantable too, so an admin can
/// revoke, assign and offer it.
const ROLE: &str = "volunteer";

fn registry() -> RoleRegistry {
    RoleRegistry::new(vec![RoleSpec::new(
        ROLE,
        vec![GrantPath::Admin, GrantPath::SelfService],
    )])
    .unwrap()
}

/// `auth` with an in-memory active global grant of `role` — the handlers are
/// called directly, so a context carries exactly what a test hands it.
fn with_grant(mut auth: RequestActorContext, role: &str, id: uuid::Uuid) -> RequestActorContext {
    auth.role_grants.push(RoleGrantRow {
        id,
        actor_id: auth.actor.id,
        role: role.to_owned(),
        scope_id: None,
    });
    auth
}

/// An admin, in the database and in hand.
async fn seed_admin_actor(pool: &Pool, username: &str) -> RequestActorContext {
    let auth = seed_actor_context(pool, username).await;
    let id = seed_role_grant_direct(pool, auth.actor.id, ROLE_ADMIN, None).await;
    with_grant(auth, ROLE_ADMIN, id)
}

/// The caller's context as the dispatcher would resolve it now: its active
/// grants read from the database.
async fn resolved(pool: &Pool, mut auth: RequestActorContext) -> RequestActorContext {
    let client = pool.get().await.unwrap();
    auth.role_grants =
        fuz_auth::actor_queries::query_role_grant_find_active_for_actor(&client, &auth.actor.id)
            .await
            .unwrap();
    auth
}

struct Harness {
    pool: fuz_testing::TestDb,
    audit: Arc<AuditEmitter>,
    closer: Arc<dyn fuz_auth::ConnectionCloser>,
    roles: RoleRegistry,
}

impl Harness {
    async fn new() -> Self {
        let pool = fresh_db().await;
        Self {
            audit: build_audit(pool.clone()),
            closer: closer(),
            roles: registry(),
            pool,
        }
    }

    /// `self_service_role_set` by `auth` (re-resolved from the database).
    async fn toggle(
        &self,
        auth: &RequestActorContext,
        enabled: bool,
    ) -> Result<Value, JsonrpcError> {
        let auth = resolved(&self.pool, auth.clone()).await;
        let client = self.pool.get().await.unwrap();
        let ctx = ctx(&auth, &self.audit, &self.closer);
        SelfServiceRoleActionSpecs::dispatch(
            "self_service_role_set",
            &json!({ "role": ROLE, "enabled": enabled }),
            &ctx,
            &ActionDb::Pool(&client),
            &HashSet::from([ROLE.to_owned()]),
            &AdminOfferAuthorize,
            &self.roles,
        )
        .await
    }

    /// A role-grant-offer verb by `auth`.
    async fn offer_verb(
        &self,
        auth: &RequestActorContext,
        method: &str,
        params: Value,
    ) -> Result<Value, JsonrpcError> {
        let client = self.pool.get().await.unwrap();
        let ctx = ctx(auth, &self.audit, &self.closer);
        RoleGrantOfferActionSpecs::dispatch(
            method,
            &params,
            &ctx,
            &ActionDb::Pool(&client),
            &AdminOfferAuthorize,
            &self.roles,
        )
        .await
    }

    /// `admin` revokes `grant` of `actor_id`.
    async fn admin_revoke(
        &self,
        admin: &RequestActorContext,
        actor_id: uuid::Uuid,
        grant: uuid::Uuid,
    ) {
        self.offer_verb(
            admin,
            "role_grant_revoke",
            json!({"actor_id": actor_id, "role_grant_id": grant}),
        )
        .await
        .expect("the admin's revoke");
    }

    /// `actor_id`'s active global grant of [`ROLE`], if any.
    async fn active_grant(&self, actor_id: uuid::Uuid) -> Option<uuid::Uuid> {
        let client = self.pool.get().await.unwrap();
        client
            .query_opt(
                "SELECT id FROM role_grant
                 WHERE actor_id = $1 AND role = $2 AND scope_id IS NULL AND revoked_at IS NULL",
                &[&actor_id, &ROLE],
            )
            .await
            .unwrap()
            .map(|row| row.get(0))
    }

    /// The failure rows of `role_grant_create` naming `account_id`, as their
    /// metadata, once the pool's writes landed.
    async fn create_failures(&self, account_id: uuid::Uuid) -> Vec<Value> {
        self.audit.drain_inflight().await;
        let client = self.pool.get().await.unwrap();
        client
            .query(
                "SELECT metadata::text FROM audit_log
                 WHERE event_type = 'role_grant_create' AND outcome = 'failure' AND account_id = $1",
                &[&account_id],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| serde_json::from_str(row.get::<_, &str>(0)).unwrap())
            .collect()
    }
}

fn assert_changed(result: Result<Value, JsonrpcError>, enabled: bool, changed: bool, label: &str) {
    let value = result.expect(label);
    assert_eq!(
        value,
        json!({"ok": true, "enabled": enabled, "changed": changed}),
        "{label}"
    );
}

fn assert_revoked_refusal(result: Result<Value, JsonrpcError>, label: &str) {
    let error = result.expect_err(label);
    assert_eq!(error.code, JsonrpcErrorCode::Forbidden, "{label}");
    assert_eq!(error.message, "role was revoked by an admin", "{label}");
    assert_eq!(
        error.data,
        Some(json!({"reason": ERROR_ROLE_SELF_SERVICE_REVOKED})),
        "{label}"
    );
}

#[tokio::test]
async fn a_self_disable_then_enable_regrants() {
    let h = Harness::new().await;
    let caller = seed_actor_context(&h.pool, "self_cycle").await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
    assert_changed(h.toggle(&caller, false).await, false, true, "disable");
    assert_changed(h.toggle(&caller, true).await, true, true, "enable again");
    assert!(h.active_grant(caller.actor.id).await.is_some());
}

#[tokio::test]
async fn an_admin_revoke_sticks_writing_a_failure_row() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "stick_admin").await;
    let caller = seed_actor_context(&h.pool, "stick_caller").await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
    let grant = h.active_grant(caller.actor.id).await.unwrap();
    h.admin_revoke(&admin, caller.actor.id, grant).await;

    assert_revoked_refusal(h.toggle(&caller, true).await, "the enable after the revoke");
    assert!(h.active_grant(caller.actor.id).await.is_none(), "no grant");
    assert_eq!(
        h.create_failures(caller.account.id).await,
        vec![json!({
            "role": ROLE,
            "scope_kind": null,
            "scope_id": null,
            "self_service": true,
            "reason": ERROR_ROLE_SELF_SERVICE_REVOKED,
        })],
        "one failure row"
    );
}

#[tokio::test]
async fn an_admin_assign_clears_the_revoke() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "assign_admin").await;
    let caller = seed_actor_context(&h.pool, "assign_caller").await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
    let grant = h.active_grant(caller.actor.id).await.unwrap();
    h.admin_revoke(&admin, caller.actor.id, grant).await;
    h.offer_verb(
        &admin,
        "role_grant_assign",
        json!({"to_account_id": caller.account.id, "role": ROLE}),
    )
    .await
    .expect("the assign");
    assert_changed(h.toggle(&caller, false).await, false, true, "disable");
    assert_changed(
        h.toggle(&caller, true).await,
        true,
        true,
        "enable after the assign",
    );
}

#[tokio::test]
async fn an_accepted_admin_offer_clears_the_revoke() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "offer_admin").await;
    let caller = seed_actor_context(&h.pool, "offer_caller").await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
    let grant = h.active_grant(caller.actor.id).await.unwrap();
    h.admin_revoke(&admin, caller.actor.id, grant).await;
    let offer = h
        .offer_verb(
            &admin,
            "role_grant_offer_create",
            json!({"to_account_id": caller.account.id, "role": ROLE}),
        )
        .await
        .expect("the offer");
    let offer_id = offer["offer"]["id"].clone();
    h.offer_verb(
        &caller,
        "role_grant_offer_accept",
        json!({"offer_id": offer_id}),
    )
    .await
    .expect("the accept");
    assert_changed(h.toggle(&caller, false).await, false, true, "disable");
    assert_changed(
        h.toggle(&caller, true).await,
        true,
        true,
        "enable after the accept",
    );
}

#[tokio::test]
async fn an_admin_revoke_of_one_actor_sticks_for_the_accounts_other_actor() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "two_admin").await;
    let first = seed_actor_context(&h.pool, "two_actors").await;
    let second_id = seed_extra_actor(&h.pool, first.account.id, "second").await;
    let mut second = first.clone();
    second.actor.id = second_id;
    "second".clone_into(&mut second.actor.name);
    assert_changed(
        h.toggle(&first, true).await,
        true,
        true,
        "the first enables",
    );
    let grant = h.active_grant(first.actor.id).await.unwrap();
    h.admin_revoke(&admin, first.actor.id, grant).await;
    assert_revoked_refusal(h.toggle(&second, true).await, "the second's enable");
}

#[tokio::test]
async fn an_expiry_does_not_stick() {
    let h = Harness::new().await;
    let caller = seed_actor_context(&h.pool, "expiry_caller").await;
    let client = h.pool.get().await.unwrap();
    client
        .execute(
            "INSERT INTO role_grant (actor_id, role, revoked_at, revoked_reason)
             VALUES ($1, $2, NOW(), 'expired')",
            &[&caller.actor.id, &ROLE],
        )
        .await
        .unwrap();
    assert_changed(
        h.toggle(&caller, true).await,
        true,
        true,
        "enable after an expiry",
    );
}

#[tokio::test]
async fn a_held_role_answers_unchanged_despite_an_older_admin_revoke() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "held_admin").await;
    let caller = seed_actor_context(&h.pool, "held_caller").await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
    let grant = h.active_grant(caller.actor.id).await.unwrap();
    h.admin_revoke(&admin, caller.actor.id, grant).await;
    // held by a grant written before this rule, as a seed would
    seed_role_grant_direct(&h.pool, caller.actor.id, ROLE, Some(caller.actor.id)).await;
    assert_changed(h.toggle(&caller, true).await, true, false, "the held no-op");
}

#[tokio::test]
async fn a_purged_revokers_revoke_still_sticks() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "purged_revoker").await;
    let caller = seed_actor_context(&h.pool, "purged_caller").await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
    let grant = h.active_grant(caller.actor.id).await.unwrap();
    h.admin_revoke(&admin, caller.actor.id, grant).await;
    let client = h.pool.get().await.unwrap();
    // the stamps carry no foreign key: the revoker's rows go, its stamp stays
    client
        .execute(
            "DELETE FROM role_grant WHERE actor_id = $1",
            &[&admin.actor.id],
        )
        .await
        .unwrap();
    client
        .execute("DELETE FROM actor WHERE id = $1", &[&admin.actor.id])
        .await
        .unwrap();
    assert_revoked_refusal(h.toggle(&caller, true).await, "the enable");
}

#[tokio::test]
async fn a_scoped_grants_admin_revoke_does_not_stick() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "scoped_admin").await;
    let caller = seed_actor_context(&h.pool, "scoped_caller").await;
    let client = h.pool.get().await.unwrap();
    let scoped: uuid::Uuid = client
        .query_one(
            "INSERT INTO role_grant (actor_id, role, scope_kind, scope_id)
             VALUES ($1, $2, 'test_scope', $3) RETURNING id",
            &[&caller.actor.id, &ROLE, &uuid::Uuid::new_v4()],
        )
        .await
        .unwrap()
        .get(0);
    h.admin_revoke(&admin, caller.actor.id, scoped).await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
}
