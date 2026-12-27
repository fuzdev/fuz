//! `self_service_role_set` against a live database: the toggle in both
//! directions, and an admin's revoke sticking.
//!
//! An admin's revoke of an account's global grant of a role keeps the toggle
//! from handing it back (`role_self_service_revoked`) until an admin grants it
//! again — keyed by account, read as transitions. An expiry, a self-disable,
//! and a scoped grant's revoke never stick; a revoker purged since still does.
//! A role the registry gives no self-service path is refused
//! (`role_not_self_service_eligible`).
//!
//! Twin of `fuz_app`'s `src/test/auth/self_service_role_actions.revoke_sticks.db.test.ts`,
//! and for the refused role of `src/test/auth/self_service_role_actions.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use fuz_auth::request_context::RequestActorContext;
use fuz_auth::role::{GrantPath, RoleSpec};
use fuz_auth::{
    AdminOfferAuthorize, AuditEmitter, ERROR_ROLE_NOT_SELF_SERVICE_ELIGIBLE,
    ERROR_ROLE_SELF_SERVICE_REVOKED, RoleGrantOfferActionSpecs, RoleRegistry,
    SelfServiceRoleActionSpecs,
};
use fuz_db::{ActionDb, Pool};
use fuz_http::{JsonrpcError, JsonrpcErrorCode};
use fuz_testing::{execute_sql, handler_context, seed_extra_actor};
use serde_json::{Value, json};
use std::sync::Arc;

use crate::common;
use common::{build_audit, fresh_db, seed_actor_context, seed_admin_actor, seed_role_grant_direct};

/// The self-service role under test — admin-grantable too, so an admin can
/// revoke, assign and offer it.
const ROLE: &str = "volunteer";

/// Registered, but conferred by an admin alone.
const ADMIN_ONLY_ROLE: &str = "reviewer";

/// Registered with no grant path.
const NO_PATH_ROLE: &str = "cell_editor";

fn registry() -> RoleRegistry {
    RoleRegistry::new(vec![
        RoleSpec::new(ROLE, vec![GrantPath::Admin, GrantPath::SelfService]),
        RoleSpec::new(ADMIN_ONLY_ROLE, vec![GrantPath::Admin]),
        RoleSpec::new(NO_PATH_ROLE, vec![]),
    ])
    .unwrap()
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
    roles: RoleRegistry,
}

impl Harness {
    async fn new() -> Self {
        let pool = fresh_db().await;
        Self {
            audit: build_audit(pool.clone()),
            roles: registry(),
            pool,
        }
    }

    /// `self_service_role_set` of [`ROLE`] by `auth` ([`Self::toggle_role`]).
    async fn toggle(
        &self,
        auth: &RequestActorContext,
        enabled: bool,
    ) -> Result<Value, JsonrpcError> {
        self.toggle_role(auth, ROLE, enabled).await
    }

    /// `self_service_role_set` by `auth` (re-resolved from the database).
    async fn toggle_role(
        &self,
        auth: &RequestActorContext,
        role: &str,
        enabled: bool,
    ) -> Result<Value, JsonrpcError> {
        let auth = resolved(&self.pool, auth.clone()).await;
        let client = self.pool.get().await.unwrap();
        let ctx = handler_context(&auth, &self.audit);
        SelfServiceRoleActionSpecs::dispatch(
            "self_service_role_set",
            &json!({ "role": role, "enabled": enabled }),
            &ctx,
            &ActionDb::Pool(&client),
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
        let ctx = handler_context(auth, &self.audit);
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

/// The registry decides eligibility: a role without the self-service path is
/// refused both ways, a builtin and an unregistered name included, and the
/// refusal writes no grant and no audit row.
#[tokio::test]
async fn a_role_without_the_self_service_path_is_refused() {
    let h = Harness::new().await;
    let caller = seed_actor_context(&h.pool, "ineligible_caller").await;
    for role in [
        ADMIN_ONLY_ROLE,
        NO_PATH_ROLE,
        fuz_auth::ROLE_ADMIN,
        fuz_auth::ROLE_KEEPER,
        "unregistered",
    ] {
        for enabled in [true, false] {
            let label = format!("{role}, enabled: {enabled}");
            let error = h
                .toggle_role(&caller, role, enabled)
                .await
                .expect_err(&label);
            assert_eq!(error.code, JsonrpcErrorCode::Forbidden, "{label}");
            assert_eq!(
                error.message, "role not eligible for self-service",
                "{label}"
            );
            assert_eq!(
                error.data,
                Some(json!({"reason": ERROR_ROLE_NOT_SELF_SERVICE_ELIGIBLE})),
                "{label}"
            );
        }
    }
    h.audit.drain_inflight().await;
    let client = h.pool.get().await.unwrap();
    for sql in [
        "SELECT COUNT(*) FROM role_grant WHERE actor_id = $1",
        "SELECT COUNT(*) FROM audit_log WHERE actor_id = $1",
    ] {
        let rows: i64 = client
            .query_one(sql, &[&caller.actor.id])
            .await
            .unwrap()
            .get(0);
        assert_eq!(rows, 0, "{sql}");
    }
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
    execute_sql(
        &h.pool,
        "INSERT INTO role_grant (actor_id, role, revoked_at, revoked_reason)
         VALUES ($1, $2, NOW(), 'expired')",
        &[&caller.actor.id, &ROLE],
    )
    .await;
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
    // held by a grant written straight to the table, past the rule, as a seed's is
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
    // the stamps carry no foreign key: the revoker's rows go, its stamp stays
    execute_sql(
        &h.pool,
        "DELETE FROM role_grant WHERE actor_id = $1",
        &[&admin.actor.id],
    )
    .await;
    execute_sql(
        &h.pool,
        "DELETE FROM actor WHERE id = $1",
        &[&admin.actor.id],
    )
    .await;
    assert_revoked_refusal(h.toggle(&caller, true).await, "the enable");
}

#[tokio::test]
async fn a_scoped_grants_admin_revoke_does_not_stick() {
    let h = Harness::new().await;
    let admin = seed_admin_actor(&h.pool, "scoped_admin").await;
    let caller = seed_actor_context(&h.pool, "scoped_caller").await;
    let scoped = fuz_testing::grant_scoped_role(
        &h.pool,
        caller.actor.id,
        ROLE,
        "test_scope",
        uuid::Uuid::new_v4(),
    )
    .await;
    h.admin_revoke(&admin, caller.actor.id, scoped).await;
    assert_changed(h.toggle(&caller, true).await, true, true, "enable");
}
