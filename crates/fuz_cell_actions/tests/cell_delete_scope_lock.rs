//! `cell_delete` against a scoped grant at the cell it deletes, against a
//! live database.
//!
//! A cell may be a scope ([`fuz_cell::CellScopeExists`]), so `cell_delete`
//! takes the cell's scope lock exclusive
//! ([`fuz_auth::query_scope_lock_exclusive`]) before its row, after its edit
//! gate. Every write that brings a grant or an offer into a scope takes it
//! shared first, so a delete across an uncommitted grant at the cell waits on
//! it, then deletes the cell. A cell of a registered scope kind is torn down
//! with it, so the grant committed first is revoked
//! ([`fuz_auth::query_role_grant_revoke_for_scope`]); any other cell's delete
//! revokes nothing, and the grant stays. The other order — a grant waiting on
//! an uncommitted delete, then refused — needs the delete's handler held at
//! its commit, which the dispatcher doesn't offer; the `fuz_app` twin plays
//! both orders through its handlers, and a scoped write waiting on the lock
//! held exclusive is `fuz_auth`'s `tests/scope_teardown_races.rs`. The
//! teardown's rows and the cells it spares are
//! `tests/cell_delete_scope_teardown.rs`.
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
use fuz_auth::{
    AUTH_MIGRATIONS, CredentialType, GrantPath, RoleRegistry, RoleSpec, ScopeKindRegistry,
    ScopeKindSpec,
};
use fuz_cell::cell_queries::query_cell_create;
use fuz_cell::{CELL_MIGRATIONS, CellScopeExists, CellVisibility};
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

/// The cell verbs, with `space` a registered cell-backed scope kind when
/// `scope_registered`, else no scope kind at all.
fn options(pool: &Pool, scope_registered: bool) -> PerformActionOptions {
    let role = RoleSpec::new(ROLE, vec![GrantPath::Admin]);
    let roles = if scope_registered {
        RoleRegistry::with_scope_kinds(
            vec![role.applicable_scope_kinds([SCOPE_KIND])],
            ScopeKindRegistry::new(vec![ScopeKindSpec::new(
                SCOPE_KIND,
                CellScopeExists::new(SCOPE_KIND),
            )])
            .expect("the scope kinds"),
        )
    } else {
        RoleRegistry::new(vec![role])
    };
    dispatch_options(
        pool,
        build_cell_spec_set(CellSpecSetOptions {
            roles: Arc::new(roles.expect("the roles")),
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

/// Race a delete of a `space` cell against an uncommitted scoped grant at it;
/// returns the grants left active at it.
async fn race_delete_across_grant(scope_registered: bool) -> i64 {
    let pool = DB.postgres_only().open().await;
    let options = options(&pool, scope_registered);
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
    active_grants(&pool, space).await
}

/// A delete of a scope cell across an uncommitted grant at it waits on the
/// grant's shared scope lock, then deletes the cell and revokes the grant.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_scope_delete_waits_on_an_uncommitted_grant_at_the_cell_then_revokes_it() {
    assert_eq!(
        race_delete_across_grant(true).await,
        0,
        "the teardown revokes the grant committed first"
    );
}

/// A delete of a cell no scope kind names waits on the grant the same way and
/// revokes nothing.
#[tokio::test]
#[ignore = "postgres-only: observes a lock wait (pg_stat_activity, pg_backend_pid)"]
async fn a_non_scope_delete_waits_on_an_uncommitted_grant_at_the_cell_and_revokes_nothing() {
    assert_eq!(
        race_delete_across_grant(false).await,
        1,
        "the delete revokes nothing"
    );
}
