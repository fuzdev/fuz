//! `cell_delete` against a scoped grant at the cell it deletes, against a
//! live database.
//!
//! A cell may be a scope ([`fuz_cell::CellScopeExists`]), so `cell_delete`
//! takes the cell's scope lock exclusive
//! ([`fuz_auth::query_scope_lock_exclusive`]) before its row, after its edit
//! gate. Every write that brings a grant or an offer into a scope takes it
//! shared first, so a delete across an uncommitted grant at the cell waits on
//! it, then deletes the cell; the grant committed first stays (the delete
//! revokes nothing — a teardown's job,
//! [`fuz_auth::query_role_grant_revoke_for_scope`]). The other order — a
//! grant waiting on an uncommitted delete, then refused — needs the delete's
//! handler held at its commit, which the dispatcher doesn't offer; the
//! `fuz_app` twin plays both orders through its handlers, and a scoped write
//! waiting on the lock held exclusive is `fuz_auth`'s
//! `tests/scope_teardown_races.rs`.
//!
//! Twin of `fuz_app`'s `src/test/auth/cell_actions.scope_lock.races.db.test.ts`.

#![expect(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test helpers outside `#[test]` fns panic on a failed setup or check"
)]

use std::sync::Arc;

use fuz_actions::perform_action::PerformActionOptions;
use fuz_auth::actor_queries::query_create_role_grant;
use fuz_auth::{AUTH_MIGRATIONS, CredentialType, GrantPath, RoleRegistry, RoleSpec};
use fuz_cell::cell_queries::query_cell_create;
use fuz_cell::{CELL_MIGRATIONS, CellVisibility};
use fuz_cell_actions::{CellSpecSetOptions, build_cell_spec_set};
use fuz_db::Pool;
use fuz_testing::{
    TestEngine, TestingDbOptions, assert_rpc_ok, dispatch_options, perform_as, race,
    seed_account_actor,
};
use serde_json::json;
use uuid::Uuid;

const DB: TestingDbOptions<'static> = TestingDbOptions {
    suite: "cell_scope_lock",
    migrations: &[AUTH_MIGRATIONS, CELL_MIGRATIONS],
    setup_sql: None,
    engine: TestEngine::Any,
};

/// The scope kind, and the `cell.kind` of its scopes.
const SCOPE_KIND: &str = "space";

/// A role granted at the cell.
const ROLE: &str = "member";

fn options(pool: &Pool) -> PerformActionOptions {
    let roles = Arc::new(
        RoleRegistry::new(vec![RoleSpec::new(ROLE, vec![GrantPath::Admin])]).expect("the roles"),
    );
    dispatch_options(
        pool,
        build_cell_spec_set(CellSpecSetOptions {
            roles,
            ..Default::default()
        }),
    )
}

/// Unrevoked grants at `scope_id`.
async fn active_grants(pool: &Pool, scope_id: Uuid) -> i64 {
    pool.get()
        .await
        .unwrap()
        .query_one(
            "SELECT count(*) FROM role_grant WHERE scope_id = $1 AND revoked_at IS NULL",
            &[&scope_id],
        )
        .await
        .unwrap()
        .get(0)
}

/// A delete across an uncommitted scoped grant at the cell waits on the grant's
/// shared scope lock, then deletes the cell; the grant stays.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_delete_waits_on_an_uncommitted_grant_at_the_cell_and_revokes_nothing() {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool);
    let (owner, owner_actor) = seed_account_actor(&pool, "scope_lock_owner").await;
    let (_, grantee_actor) = seed_account_actor(&pool, "scope_lock_grantee").await;
    let space = query_cell_create(
        &pool.get().await.unwrap(),
        &json!({}),
        Some(SCOPE_KIND),
        Some(CellVisibility::Private),
        None,
        None,
        None,
        None,
        None,
        Some(owner_actor),
    )
    .await
    .expect("the space")
    .id;
    let (granted, deleted, waited) = race!(
        &pool,
        first: |tx| query_create_role_grant(&tx, &grantee_actor, ROLE, Some(SCOPE_KIND), Some(&space), None, None),
        second: perform_as(&options, "cell_delete", json!({ "cell_id": space }), owner, CredentialType::Session).await
    );
    granted.expect("the grant");
    assert!(waited, "the delete waits on the grant's scope lock");
    assert_rpc_ok(deleted);
    let live: bool = pool
        .get()
        .await
        .unwrap()
        .query_one(
            "SELECT deleted_at IS NULL FROM cell WHERE id = $1",
            &[&space],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!live, "the cell is deleted");
    assert_eq!(
        active_grants(&pool, space).await,
        1,
        "the delete revokes nothing"
    );
}
